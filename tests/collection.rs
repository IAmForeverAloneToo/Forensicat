//! A pounce collection (`<name>.tar.zst` or `.tar.xz` with its manifest
//! beside it) read by forensicat must give the same results as the directory it
//! unpacks to; files the collector recorded as partial or failed are
//! reported; and a collection that does not match its manifest is not read
//! at all. Synthetic inputs only; no downloaded samples.

mod common;
use common::hive::*;
use common::*;
use forensicat_core::crypt::Recipients;
use forensicat_core::manifest::*;
use forensicat_core::verify;
use forensicat_core::writer::{Codec, CollectionWriter, Output};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;

const NAME: &str = "pounce_WS042_20261214T010101Z";
const LOG: &[u8] = b"2026-12-14T01:01:01Z INFO pounce starting\n";

fn files() -> Vec<(String, Vec<u8>)> {
    let mft = fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/mft/synth.MFT"
    ))
    .unwrap();
    let root = key("ROOT", T0)
        .child(key("Select", T0 + 1).dword("Current", 1))
        .child(key("Run", T0 + 9).sz("evil", "C:\\x.exe"));
    let mut garbage = b"ElfFile\0".to_vec();
    garbage.extend(std::iter::repeat_n(0xA5u8, 300));
    vec![
        ("01_FileSystem/$MFT".into(), mft),
        (
            "02_Registry/SOFTWARE".into(),
            hive(&root, (3, 3), "SOFTWARE"),
        ),
        ("03_EventLogs/broken.evtx".into(), garbage),
        ("04_Execution/notes.txt".into(), b"not an artifact".to_vec()),
        (
            "09_LiveData/live/process.jsonl".into(),
            br#"{"record":"header","format":"forensicat.live/1","list":"process","platform":"windows","host":"WS042","taken_utc":"2026-12-14T01:01:01Z","collector":{"name":"pounce","version":"0","pid":9},"collected_as":{"elevated":true},"method":"test"}
{"record":"process","pid":8,"name":"x.exe","image_path":"C:\\x.exe","start_utc":"2026-12-14T01:00:00Z"}
{"record":"end","records":1,"problems":0,"finished_utc":"2026-12-14T01:01:02Z"}
"#
            .to_vec(),
        ),
        (
            "05_UserData/Jos\u{e9} \u{30e6}\u{30fc}\u{30b6}/x.txt".into(),
            b"x".to_vec(),
        ),
    ]
}

fn record(path: &str, status: FileStatus) -> FileRecord {
    FileRecord {
        path: path.into(),
        source: format!("C:\\{}", path.replace('/', "\\")),
        method: "api".into(),
        origin: "snapshot".into(),
        target: match path {
            "04_Execution/notes.txt" => "persistence.hosts",
            _ => "test",
        }
        .into(),
        status,
        ..FileRecord::default()
    }
}

/// Write `files` as a collection in `dir`, plus a partial and a failed
/// record when `recorded_problems`. Returns the collection's path and the
/// manifest's bytes.
fn build(dir: &Path, codec: Codec, recorded_problems: bool) -> (PathBuf, Vec<u8>) {
    build_from(files(), dir, codec, recorded_problems)
}

fn build_from(
    files: Vec<(String, Vec<u8>)>,
    dir: &Path,
    codec: Codec,
    recorded_problems: bool,
) -> (PathBuf, Vec<u8>) {
    build_as(files, dir, codec, None, None, recorded_problems)
}

/// `build_from`, in parts of `part_size` and encrypted to `to`. The path is
/// the first part's.
fn build_as(
    files: Vec<(String, Vec<u8>)>,
    dir: &Path,
    codec: Codec,
    part_size: Option<u64>,
    to: Option<&str>,
    recorded_problems: bool,
) -> (PathBuf, Vec<u8>) {
    let path = dir.join(format!("{NAME}{}", codec.extension()));
    // a small segment target, so the files span several segments
    let out = Output {
        part_size,
        recipients: to.map(|k| Recipients::parse(&[k]).unwrap()),
        ..Output::default()
    };
    let mut w = CollectionWriter::create_as(&path, codec, 2048, out).unwrap();
    let mut recs = Vec::new();
    for (rel, b) in files {
        let n = b.len() as u64;
        let (s, _) = match w.add_or_again(&rel, n, 1_765_000_000, &mut &b[..]).unwrap() {
            Some(s) => s,
            None => w.add(&rel, n, 1_765_000_000, &mut &b[..]).unwrap(),
        };
        let mut r = record(&rel, FileStatus::Complete);
        r.size = Some(s.size);
        r.bytes_read = Some(s.bytes_read);
        r.sha256 = Some(s.sha256);
        r.segment = Some(s.segment);
        r.same_as = s.same_as;
        recs.push(r);
    }
    if recorded_problems {
        struct Fails(usize);
        impl Read for Fails {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.0 == 0 {
                    return Err(std::io::Error::other("lock violation"));
                }
                let n = buf.len().min(self.0);
                buf[..n].fill(b'p');
                self.0 -= n;
                Ok(n)
            }
        }
        let rel = "03_EventLogs/Security.evtx";
        let (s, _) = w.add(rel, 900, 1_765_000_000, &mut Fails(300)).unwrap();
        let mut r = record(rel, FileStatus::Partial);
        r.size = Some(s.size);
        r.bytes_read = Some(s.bytes_read);
        r.sha256 = Some(s.sha256);
        r.segment = Some(s.segment);
        r.error = s.source_error;
        recs.push(r);
        let mut r = record("02_Registry/SAM", FileStatus::Failed);
        r.error = Some("access denied".into());
        recs.push(r);
    }
    let m = Manifest {
        format: FORMAT.into(),
        format_version: FORMAT_VERSION,
        collection: NAME.into(),
        collector: Collector {
            name: "pounce".into(),
            version: "0.0.0-test".into(),
            binary_sha256: None,
            binary_path: None,
        },
        case: Some("CASE-1".into()),
        operator: Some("analyst".into()),
        host: Host {
            name_reported: "WS042".into(),
            name_sanitised: "WS042".into(),
            os: Some("Windows 11 Pro".into()),
            source: "live".into(),
            system_volume: "C:".into(),
        },
        started_utc: "2026-12-14T01:01:01Z".into(),
        finished_utc: "2026-12-14T01:02:01Z".into(),
        settings: Default::default(),
        compression: Compression {
            method: codec.method().into(),
            level: 3,
            extreme: false,
            threads: 1,
            segment_target_bytes: 2048,
        },
        file_name: path.file_name().unwrap().to_string_lossy().into_owned(),
        parts: vec![],
        encryption: to.map(|k| Encryption {
            format: forensicat_core::crypt::FORMAT.into(),
            recipients: vec![k.into()],
        }),
        segments: vec![],
        final_segment_offset: 0,
        files: recs,
        sensitive_files: vec![],
        links: vec![],
        targets: vec![],
        phases: vec![],
        snapshots: vec![],
        free_space: Default::default(),
        clock: None,
        warnings: vec![],
    };
    let done = w
        .finish(LOG, |s| {
            let mut m = m.clone();
            m.segments = s.segments.to_vec();
            m.parts = s.parts.to_vec();
            m.final_segment_offset = s.final_segment_offset;
            m.to_bytes()
        })
        .unwrap();
    let bytes = done.manifest;
    let first = dir.join(&done.parts[0].file_name);
    let layout = forensicat_core::layout::Layout::of(&first).unwrap();
    let beside = match to {
        Some(k) => Recipients::parse(&[k]).unwrap().encrypt(&bytes).unwrap(),
        None => bytes.clone(),
    };
    fs::write(layout.manifest(to.is_some()), beside).unwrap();
    (first, bytes)
}

fn codes_of(out: &Path) -> Vec<String> {
    lines(&out.join("errors.jsonl"))
        .iter()
        .map(|e| e["code"].as_str().unwrap().to_string())
        .collect()
}

/// Outputs comparable between a collection run and a directory run: the
/// manifest without `input`, the report without its Collection section.
fn comparable(out: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut m = comparable_outputs(out);
    let mut v: Value = serde_json::from_slice(&m["manifest.json"]).unwrap();
    v.as_object_mut().unwrap().remove("input");
    // report.md is compared below, without its Collection section
    v["outputs"].as_object_mut().unwrap().remove("report.md");
    m.insert(
        "manifest.json".into(),
        serde_json::to_vec_pretty(&v).unwrap(),
    );
    let report = String::from_utf8(m["report.md"].clone()).unwrap();
    let stripped = match report.find("## Collection\n") {
        Some(i) => {
            let rest = &report[i + 3..];
            let end = rest
                .find("\n## ")
                .map(|j| i + 3 + j + 1)
                .unwrap_or(report.len());
            format!("{}{}", &report[..i], &report[end..])
        }
        None => report,
    };
    m.insert("report.md".into(), stripped.into_bytes());
    m
}

#[test]
fn collection_and_its_unpacked_directory_give_the_same_outputs() {
    let base = tmp("collection-same");
    for codec in [
        Codec::Zstd { level: 3 },
        Codec::Xz {
            preset: 6,
            extreme: false,
        },
    ] {
        let cdir = base.join(codec.method());
        fs::create_dir_all(&cdir).unwrap();
        let (coll, manifest_bytes) = build(&cdir, codec, false);
        let r = verify::verify(&coll, None);
        assert!(r.intact(), "{:#?}", r.problems);
        assert!(r.segments_checked > 2, "files span several segments");
        // the directory the collection unpacks to: its files, the
        // collection log and this collection's manifest, written here from
        // the inputs rather than by unpacking
        let dir = cdir.join("unpacked").join(NAME);
        for (rel, b) in files() {
            let p = dir.join(&rel);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, b).unwrap();
        }
        fs::write(dir.join(LOG_ENTRY), LOG).unwrap();
        fs::write(dir.join(MANIFEST_ENTRY), &manifest_bytes).unwrap();
        let o = run(&dir, &cdir.join("out-dir"), &[]);
        let c = code(&o);
        assert!(c == 0 || c == 3, "{}", String::from_utf8_lossy(&o.stderr));
        let want = comparable(&cdir.join("out-dir"));
        assert!(want.contains_key("live/processes.jsonl"));
        let out = base.join(format!("out-{}", codec.method()));
        let o = run(&coll, &out, &["--workers", "2"]);
        let c = code(&o);
        assert!(c == 0 || c == 3, "{}", String::from_utf8_lossy(&o.stderr));
        let m = manifest(&out);
        assert_eq!(m["input"]["kind"], "forensicat_collection");
        assert_eq!(m["input"]["verify"]["intact"], true);
        assert_eq!(m["input"]["collection"]["host"], "WS042");
        assert_eq!(m["input"]["collection"]["case"], "CASE-1");
        assert_eq!(
            m["input"]["sha256"],
            forensicat_core::writer::sha256_file(&coll).unwrap()
        );
        // what no reader takes says why, by the target it came from
        for (rel, why) in [
            (
                "04_Execution/notes.txt",
                "not read: it is a setting, a script",
            ),
            ("x.txt", "not a recognised artifact ("),
            (LOG_ENTRY, "pounce's log of the collection"),
            (MANIFEST_ENTRY, "pounce's manifest of the collection"),
        ] {
            let mut files = m["files"].as_array().unwrap().iter();
            let f = files.find(|f| f["relative_path"].as_str().unwrap().ends_with(rel));
            let f = f.unwrap_or_else(|| panic!("no {rel}"));
            assert_eq!(f["disposition"], "unsupported", "{f}");
            assert!(f["reason"].as_str().unwrap().starts_with(why), "{f}");
        }
        let report = fs::read_to_string(out.join("report.md")).unwrap();
        assert!(report.contains("## Collection\n"), "{report}");
        assert!(report.contains("- Verify: intact;"), "{report}");
        let got = comparable(&out);
        assert_eq!(
            got.keys().collect::<Vec<_>>(),
            want.keys().collect::<Vec<_>>()
        );
        for (k, v) in &want {
            assert!(
                got[k] == *v,
                "{k} differs between the {} collection and the directory:\n--- dir\n{}\n--- collection\n{}",
                codec.method(),
                String::from_utf8_lossy(v),
                String::from_utf8_lossy(&got[k])
            );
        }
        // nothing is left behind in the output's work area
        assert!(!out.join(".forensicat-work").exists());
    }
}

/// Memory is verified with the rest and never unpacked: an image is as large
/// as the host's memory, and nothing here reads it.
#[test]
fn memory_is_verified_but_not_unpacked() {
    let base = tmp("collection-memory");
    let mut all = files();
    for (n, len) in [
        ("physical_memory.raw", 9000),
        ("processes/a.exe_12.dmp", 500),
        ("files/C/pagefile.sys", 4096),
        ("physical_memory.json", 20),
    ] {
        all.push((format!("12_Memory/{n}"), vec![b'm'; len]));
    }
    let (coll, _) = build_from(all, &base, Codec::Zstd { level: 3 }, false);
    let out = base.join("out");
    let o = run(&coll, &out, &[]);
    let c = code(&o);
    assert!(c == 0 || c == 3, "{}", String::from_utf8_lossy(&o.stderr));
    let m = manifest(&out);
    assert_eq!(m["input"]["verify"]["intact"], true);
    assert_eq!(
        m["input"]["memory_not_read"],
        serde_json::json!([
            {"path": "12_Memory/physical_memory.raw", "size": 9000},
            {"path": "12_Memory/processes/a.exe_12.dmp", "size": 500},
            {"path": "12_Memory/files/C/pagefile.sys", "size": 4096},
        ])
    );
    let report = fs::read_to_string(out.join("report.md")).unwrap();
    assert!(
        report.contains("page files: 3 file(s), 13596 bytes, verified but not read"),
        "{report}"
    );
    let listed = m["files"].to_string();
    assert!(listed.contains("12_Memory/physical_memory.json"));
    assert!(!listed.contains("physical_memory.raw"));
}

#[test]
fn recorded_partial_and_failed_files_are_reported() {
    let base = tmp("collection-recorded");
    let (coll, _) = build(&base, Codec::Zstd { level: 3 }, true);
    let out = base.join("out");
    let o = run(&coll, &out, &[]);
    assert_eq!(code(&o), 3, "{}", String::from_utf8_lossy(&o.stderr));
    let errs = lines(&out.join("errors.jsonl"));
    let partial = errs
        .iter()
        .find(|e| e["code"] == "collection.file_partial")
        .expect("partial recorded");
    assert!(partial.to_string().contains("Security.evtx"), "{partial}");
    let failed = errs
        .iter()
        .find(|e| e["code"] == "collection.file_failed")
        .expect("failed recorded");
    assert!(failed.to_string().contains("SAM"), "{failed}");
    let m = manifest(&out);
    assert_eq!(m["input"]["verify"]["files_partial"], 1);
    assert_eq!(m["input"]["verify"]["files_failed"], 1);
    // the rest of the collection was still read
    assert!(!codes_of(&out).contains(&"collection.not_intact".to_string()));
}

#[test]
fn a_damaged_collection_is_not_read() {
    let base = tmp("collection-damaged");
    let (coll, _) = build(&base, Codec::Zstd { level: 3 }, false);
    // one flipped byte inside the first segment's compressed data
    let mut b = fs::read(&coll).unwrap();
    let i = b.len() / 4;
    b[i] ^= 0x40;
    fs::write(&coll, &b).unwrap();
    assert!(!verify::verify(&coll, None).intact());
    let out = base.join("out");
    let o = run(&coll, &out, &[]);
    assert_eq!(code(&o), 3, "{}", String::from_utf8_lossy(&o.stderr));
    let codes = codes_of(&out);
    assert!(
        codes.iter().any(|c| c == "collection.not_intact"),
        "{codes:?}"
    );
    let m = manifest(&out);
    assert_eq!(m["input"]["verify"]["intact"], false);
    // nothing in it was read: no events, no files listed
    assert!(
        lines(&out.join("timeline.jsonl")).is_empty(),
        "a damaged collection produced events"
    );
    let report = fs::read_to_string(out.join("report.md")).unwrap();
    assert!(report.contains("NOT intact, nothing was read"), "{report}");
    // and the manifest beside it is missing: also not read
    let base2 = tmp("collection-no-manifest");
    let (coll2, _) = build(&base2, Codec::Zstd { level: 3 }, false);
    fs::remove_file(verify::manifest_path(&coll2).unwrap()).unwrap();
    let out2 = base2.join("out");
    let o = run(&coll2, &out2, &[]);
    assert_eq!(code(&o), 3, "{}", String::from_utf8_lossy(&o.stderr));
    assert!(codes_of(&out2).iter().any(|c| c == "collection.not_intact"));
}

/// Bytes no compressor makes smaller.
fn noise(n: usize) -> Vec<u8> {
    let mut x = 0x9E37_79B9_7F4A_7C15u64;
    let mut v = Vec::with_capacity(n + 8);
    while v.len() < n {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        v.extend_from_slice(&x.to_le_bytes());
    }
    v.truncate(n);
    v
}

/// A key pair: the public key, and the private one in a file.
fn key_pair(dir: &Path, name: &str) -> (String, PathBuf) {
    use age::secrecy::ExposeSecret;
    let id = age::pq::Identity::generate();
    let file = dir.join(name);
    fs::write(&file, id.to_string().expose_secret()).unwrap();
    (id.to_public().to_string(), file)
}

/// Files stored once, parts and encryption change nothing about what is read:
/// each form gives what the folder it unpacks to gives.
#[test]
fn parts_encryption_and_identical_files_change_no_output() {
    let base = tmp("collection-output");
    let (public, private) = key_pair(&base, "right.key");
    let (_, wrong) = key_pair(&base, "wrong.key");
    let mut all = files();
    let again = |i: usize| all[i].1.clone();
    let more = [
        ("06_Browser/noise.bin".to_string(), noise(2_600_000)),
        ("07_More/$MFT".into(), again(0)),
        ("07_More/SOFTWARE".into(), again(1)),
        ("07_More/broken.evtx".into(), again(2)),
        ("07_More/noise.bin".into(), noise(2_600_000)),
    ];
    all.extend(more);
    let codec = Codec::Zstd { level: 3 };
    for (what, part, to) in [
        ("whole", None, None),
        ("parts", Some(1 << 20), None),
        ("locked", None, Some(&public[..])),
        ("both", Some(1 << 20), Some(&public[..])),
    ] {
        let cdir = base.join(what);
        fs::create_dir_all(&cdir).unwrap();
        let (first, manifest_bytes) = build_as(all.clone(), &cdir, codec, part, to, false);
        let m: Manifest = serde_json::from_slice(&manifest_bytes).unwrap();
        let linked = m.files.iter().filter(|f| f.same_as.is_some()).count();
        assert_eq!(linked, 4, "{what}");
        let dir = cdir.join("unpacked").join(NAME);
        for (rel, b) in &all {
            let p = dir.join(rel);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, b).unwrap();
        }
        fs::write(dir.join(LOG_ENTRY), LOG).unwrap();
        fs::write(dir.join(MANIFEST_ENTRY), &manifest_bytes).unwrap();
        let o = run(&dir, &cdir.join("out-dir"), &[]);
        assert_eq!(code(&o), 3, "{}", String::from_utf8_lossy(&o.stderr));
        let want = comparable(&cdir.join("out-dir"));

        // named by its first part, or as if it were one file
        let whole = cdir.join(format!("{NAME}.tar.zst"));
        let names = if part.is_some() && to.is_none() {
            vec![first.clone(), whole]
        } else {
            vec![first.clone()]
        };
        let k = private.to_str().unwrap();
        let args = if to.is_some() {
            vec!["--identity", k]
        } else {
            vec![]
        };
        for (i, name) in names.iter().enumerate() {
            let out = cdir.join(format!("out-{i}"));
            let o = run(name, &out, &args);
            assert_eq!(code(&o), 3, "{}", String::from_utf8_lossy(&o.stderr));
            let got = comparable(&out);
            assert_eq!(
                got.keys().collect::<Vec<_>>(),
                want.keys().collect::<Vec<_>>()
            );
            for (k, v) in &want {
                assert!(got[k] == *v, "{what}: {k} differs from the directory's");
            }
            let input = manifest(&out)["input"].clone();
            assert_eq!(input["verify"]["intact"], true);
            assert_eq!(input["collection"]["links_to_identical_files"], 4);
            assert_eq!(
                input["manifest_sha256"],
                forensicat_core::writer::sha256_bytes(&manifest_bytes)
            );
            let n = input["parts"].as_array().map_or(1, Vec::len);
            assert_eq!(n, m.parts.len().max(1), "{what}");
            assert_eq!(n >= 3, part.is_some(), "{what}");
            let report = fs::read_to_string(out.join("report.md")).unwrap();
            assert_eq!(report.contains(&format!("in {n} parts")), part.is_some());
        }

        if to.is_some() {
            // without the key nothing starts, and no output folder is made
            let out = cdir.join("out-no-key");
            let o = run(&first, &out, &[]);
            assert_eq!(code(&o), 64);
            let said = String::from_utf8_lossy(&o.stderr).into_owned();
            assert!(said.contains("--identity"), "{said}");
            assert!(!out.exists());
            // another key opens nothing, and nothing is read
            let out = cdir.join("out-wrong-key");
            let o = run(&first, &out, &["--identity", wrong.to_str().unwrap()]);
            assert_eq!(code(&o), 3);
            assert!(codes_of(&out).contains(&"collection.not_intact".to_string()));
            assert!(lines(&out.join("timeline.jsonl")).is_empty());
        }

        // verify: the same exit codes as pounce's
        let check = |key: Option<&Path>| {
            let mut c = Command::new(env!("CARGO_BIN_EXE_forensicat"));
            c.arg("verify").arg(&first);
            if let Some(k) = key {
                c.arg("--identity").arg(k);
            }
            let o = c.output().unwrap();
            let v: Value = serde_json::from_slice(&o.stdout).unwrap();
            (code(&o), v)
        };
        let (c, v) = check(to.map(|_| private.as_path()));
        assert_eq!(c, 0, "{what}: {v:#}");
        if to.is_some() {
            // (no status file here, so nothing at all vouches for the files)
            assert_ne!(check(None).0, 0);
            assert_eq!(check(Some(&wrong)).0, 2);
        }
        // a part that is gone: not read, and its files are named
        if part.is_some() {
            let second = cdir.join(&m.parts[1].file_name);
            fs::remove_file(&second).unwrap();
            let (c, v) = check(to.map(|_| private.as_path()));
            assert_eq!(c, 2);
            let lost = v["files_affected"].to_string();
            assert!(lost.contains("06_Browser/noise.bin"), "{lost}");
            assert!(lost.contains("07_More/noise.bin"), "{lost}");
            let out = cdir.join("out-lost");
            let o = run(&first, &out, &args);
            assert_eq!(code(&o), 3);
            assert!(codes_of(&out).contains(&"collection.not_intact".to_string()));
            assert!(lines(&out.join("timeline.jsonl")).is_empty());
        }
    }
}
