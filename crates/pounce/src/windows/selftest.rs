//! `pounce selftest-vss`: does the raw NTFS reader agree with the file API
//! on a live snapshot?

use std::io::{self, Read};
use std::path::PathBuf;
use std::time::Instant;

use forensicat_core::pick::NTFS_METADATA;
use forensicat_core::targets as core_targets;
use serde_json::json;

use super::{api, open_raw};
use crate::log::now_utc;
use crate::source::{DirSource, Source};
use crate::{parse_opts, usage_err, VERSION};

/// Phase 1 spike: create a snapshot, read files through the file API and
/// through sootmark-disk from the same snapshot, and compare.
pub fn cmd_selftest_vss(args: &[String]) -> i32 {
    let o = match parse_opts(args) {
        Ok(o) => o,
        Err(e) => return usage_err(&e),
    };
    if !api::is_elevated() {
        return usage_err("run as administrator (or SYSTEM)");
    }
    let _ = api::enable_privilege("SeBackupPrivilege");
    let volume = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
    let windir = std::env::var("SystemRoot")
        .ok()
        .and_then(|r| r.get(3..).map(|x| x.to_string()))
        .unwrap_or_else(|| "Windows".into());
    let mut out = serde_json::Map::new();
    out.insert("pounce".into(), json!(VERSION));
    out.insert("os".into(), json!(api::os_description()));
    out.insert("started_utc".into(), json!(now_utc()));
    let t = Instant::now();
    let shadow = match api::create_shadow(&volume) {
        Ok(s) => s,
        Err(e) => {
            out.insert("snapshot_error".into(), json!(e));
            out.insert("result".into(), json!("FAIL"));
            let text = serde_json::to_string_pretty(&out).unwrap_or_default();
            println!("{text}");
            if let Some(d) = &o.out {
                let _ = std::fs::create_dir_all(d);
                let _ = std::fs::write(d.join("selftest-vss.json"), &text);
            }
            return 1;
        }
    };
    out.insert(
        "snapshot".into(),
        json!({"id": shadow.id, "device": shadow.device, "seconds": t.elapsed().as_secs_f64()}),
    );
    let mut ok = true;
    let t = Instant::now();
    let raw = open_raw(&shadow.device, &volume, "snapshot");
    out.insert("raw_open_seconds".into(), json!(t.elapsed().as_secs_f64()));
    let api = DirSource::new(
        PathBuf::from(format!("{}\\", shadow.device)),
        &volume,
        "snapshot",
    );
    out.insert(
        "api_root_listing".into(),
        match core_targets::Lister::list(&api, "") {
            Ok(l) => json!(format!("{} entries", l.len())),
            Err(e) => {
                ok = false;
                json!(format!("failed: {e}"))
            }
        },
    );
    let hash_of = |r: &mut dyn Read| -> io::Result<(u64, String)> {
        use sha2::Digest;
        let mut h = sha2::Sha256::new();
        let mut buf = vec![0u8; 1 << 20];
        let mut n = 0u64;
        loop {
            let k = r.read(&mut buf)?;
            if k == 0 {
                break;
            }
            h.update(&buf[..k]);
            n += k as u64;
        }
        Ok((n, forensicat_core::writer::hex(&h.finalize())))
    };
    let mut checks = Vec::new();
    match &raw {
        Err(e) => {
            ok = false;
            out.insert("raw_error".into(), json!(e.to_string()));
        }
        Ok(raw) => {
            for (name, path, stream) in NTFS_METADATA {
                let t = Instant::now();
                let mut res = None;
                let r = raw.read_metadata(path, *stream, &mut |r, size, _| {
                    res = Some((size, hash_of(r)?));
                    Ok(())
                });
                // $UsnJrnl may not exist on a volume; the other three always do
                if r.is_err() && stream.is_none() {
                    ok = false;
                }
                checks.push(json!({
                    "raw": name,
                    "declared": res.as_ref().map(|x| x.0),
                    "read": res.as_ref().map(|x| x.1 .0),
                    "sha256": res.as_ref().map(|x| x.1 .1.clone()),
                    "seconds": t.elapsed().as_secs_f64(),
                    "error": r.err().map(|e| e.to_string()),
                }));
            }
            let files = [
                "System32/config/SYSTEM",
                "System32/config/SOFTWARE",
                "System32/config/SAM",
                "System32/config/SECURITY",
                "System32/winevt/Logs/System.evtx",
                "System32/winevt/Logs/Security.evtx",
                "System32/winevt/Logs/Application.evtx",
                "System32/drivers/etc/hosts",
            ];
            for f in files {
                let rel = format!("{}/{f}", windir.replace('\\', "/"));
                let comps: Vec<&str> = rel.split('/').collect();
                let mut a = None;
                let ea = api.read(&rel, &mut |r, size, _| {
                    a = Some((size, hash_of(r)?));
                    Ok(())
                });
                let mut b = None;
                let eb = raw.read_metadata(&comps, None, &mut |r, size, _| {
                    b = Some((size, hash_of(r)?));
                    Ok(())
                });
                let same = matches!((&a, &b), (Some(x), Some(y)) if x == y);
                if !same {
                    ok = false;
                }
                checks.push(json!({
                        "file": rel,
                        "api": a.as_ref().map(|x| json!({"size": x.0, "read": x.1 .0, "sha256": x.1 .1})),
                        "api_error": ea.err().map(|e| e.to_string()),
                        "raw": b.as_ref().map(|x| json!({"size": x.0, "read": x.1 .0, "sha256": x.1 .1})),
                        "raw_error": eb.err().map(|e| e.to_string()),
                        "same": same,
                    }));
            }
        }
    }
    out.insert("checks".into(), json!(checks));
    let del = api::delete_shadow(&shadow.id);
    if del.is_err() {
        ok = false;
    }
    out.insert("snapshot_removed".into(), json!(del.is_ok()));
    out.insert("snapshot_remove_error".into(), json!(del.err()));
    out.insert("result".into(), json!(if ok { "pass" } else { "FAIL" }));
    let text = serde_json::to_string_pretty(&out).unwrap_or_default();
    println!("{text}");
    if let Some(d) = &o.out {
        let _ = std::fs::create_dir_all(d);
        let _ = std::fs::write(d.join("selftest-vss.json"), &text);
    }
    if ok {
        0
    } else {
        1
    }
}
