//! Live-data lists (docs/live-data.md) read by the forensicat program: every list, damaged
//! and hostile files, and the same result from a folder, a ZIP and any number of workers.
//! The joins' own cases are unit tests in src/live/join.rs; tools/live-eval/samples.sh joins
//! real event logs, Prefetch files, SRUM and Amcache.

mod common;
use common::hive::*;
use common::*;
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};

const TAKEN: &str = "2026-12-23T12:00:00.0000001Z";

fn header(list: &str, platform: &str) -> Value {
    json!({"record": "header", "format": "forensicat.live/1", "list": list, "platform": platform,
        "host": "WS042", "taken_utc": TAKEN, "boot_utc": "2026-12-20T00:00:00.0000000Z",
        "collector": {"name": "pounce", "version": "0", "pid": 9}, "collected_as": {"elevated": true},
        "method": "test"})
}

fn text(list: &str, platform: &str, records: &[Value]) -> String {
    let mut s = format!("{}\n", header(list, platform));
    let problems = records.iter().filter(|r| r["record"] == "problem").count();
    for r in records {
        s.push_str(&format!("{r}\n"));
    }
    s.push_str(&format!(
        "{}\n",
        json!({"record": "end", "records": records.len() - problems, "problems": problems,
            "finished_utc": TAKEN})
    ));
    s
}

fn put(root: &Path, rel: &str, bytes: &[u8]) {
    let p = root.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, bytes).unwrap();
}

fn process(pid: u32, start: Option<&str>) -> Value {
    let mut p = json!({"record": "process", "pid": pid, "name": "tool.exe",
        "image_path": "C:\\Tools\\tool.exe", "command_line": "tool.exe -p \"日本語\""});
    if let Some(s) = start {
        p["start_utc"] = s.into();
    }
    p
}

/// A small collection with a process list, a file list and an Amcache hive.
fn collection(name: &str) -> PathBuf {
    let dir = tmp(name);
    let procs = [
        process(8, Some("2026-12-23T11:00:00.1234567Z")),
        process(12, None),
        json!({"record": "problem", "about": {"pid": 12}, "message": "access denied"}),
    ];
    put(
        &dir,
        "09_LiveData/live/process.jsonl",
        text("process", "windows", &procs).as_bytes(),
    );
    let file = json!({"record": "file", "path": "C:\\Tools\\tool.exe", "named_by": ["process"],
        "size_bytes": 5, "sha1": "ab".repeat(20), "created_utc": "2026-12-01T00:00:00Z"});
    put(
        &dir,
        "09_LiveData/live/file.jsonl",
        text("file", "windows", &[file]).as_bytes(),
    );
    let root = key("ROOT", T0).child(
        key("Root", T0 + 1).child(
            key("InventoryApplicationFile", T0 + 2).child(
                key("tool.exe|1", T0 + 3)
                    .sz("LowerCaseLongPath", "c:\\tools\\tool.exe")
                    .sz("FileId", &format!("0000{}", "ab".repeat(20))),
            ),
        ),
    );
    put(
        &dir,
        "02_Registry/Amcache.hve",
        &hive(&root, (3, 3), "\\AppCompat\\Programs\\Amcache.hve"),
    );
    dir
}

fn live_events(out: &Path) -> Vec<Value> {
    lines(&out.join("timeline.jsonl"))
        .into_iter()
        .filter(|e| e["source"]["artifact"] == "live_data")
        .collect()
}

fn codes(out: &Path) -> Vec<String> {
    lines(&out.join("errors.jsonl"))
        .iter()
        .map(|e| e["code"].as_str().unwrap().to_string())
        .collect()
}

#[test]
fn processes_are_events_and_are_joined() {
    let dir = collection("live-basic");
    let out = tmp("live-basic-out").join("o");
    let o = run(&dir, &out, &[]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    let ev = live_events(&out);
    let kinds: Vec<_> = ev
        .iter()
        .map(|e| {
            let b = &e["live_data"];
            (
                b["list"].as_str().unwrap(),
                b["kind"].as_str().unwrap(),
                e["time"]["value"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        kinds,
        [
            ("file", "file_created", "2026-12-01T00:00:00.0000000Z"),
            ("process", "system_started", "2026-12-20T00:00:00.0000000Z"),
            ("process", "process_started", "2026-12-23T11:00:00.1234567Z"),
            ("process", "seen", TAKEN),
        ]
    );
    let mut stored = process(8, Some("2026-12-23T11:00:00.1234567Z"));
    stored.as_object_mut().unwrap().remove("record");
    assert_eq!(ev[2]["live_data"]["record"], stored);
    assert_eq!(ev[2]["locator"], json!({"line": 2, "item": 1}));

    let rows = lines(&out.join("live/processes.jsonl"));
    assert_eq!(rows.len(), 2);
    for r in &rows {
        assert_eq!(r["amcache"]["status"], "joined");
        assert_eq!(r["amcache"]["entries"][0]["sha1_matches"], true);
        assert_eq!(r["prefetch"]["status"], "not_in_input");
    }
    let m = manifest(&out);
    assert_eq!(m["verification"]["live_readback"], "passed");
    assert_eq!(m["outputs"]["live/processes.jsonl"]["lines"], 2);
    // what the collector could not read is a warning, not a failure
    let f = m["files"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["relative_path"] == "09_LiveData/live/process.jsonl")
        .unwrap();
    assert_eq!(f["disposition"], "parsed_with_events");
    assert_eq!(f["details"]["live"]["not_read"], 1);
    assert_eq!(codes(&out), ["live.not_read"]);
}

#[test]
fn a_zip_and_any_number_of_workers_give_the_same_result() {
    let dir = collection("live-same");
    let outs = tmp("live-same-out");
    let mut entries = Vec::new();
    for rel in [
        "02_Registry/Amcache.hve",
        "09_LiveData/live/file.jsonl",
        "09_LiveData/live/process.jsonl",
    ] {
        entries.push(zipw::Entry::new(rel, &fs::read(dir.join(rel)).unwrap()));
    }
    let zip = outs.join("c.zip");
    fs::write(&zip, zipw::build(&entries)).unwrap();
    let label = ["--evidence-instance", "x"];
    let mut seen = Vec::new();
    for (n, input, w) in [(0, &dir, "1"), (1, &dir, "8"), (2, &zip, "3")] {
        let out = outs.join(n.to_string());
        let o = run(input, &out, &[label[0], label[1], "--workers", w]);
        assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
        let mut c = comparable_outputs(&out);
        if n == 2 {
            // the manifest and the report describe the archive
            c.remove("manifest.json");
            c.remove("report.md");
            assert!(c.contains_key("live/processes.jsonl"));
            for (k, v) in &c {
                assert_eq!(Some(v), seen_get(&seen, k), "{k}");
            }
        } else {
            seen.push(c);
        }
    }
    assert!(seen[0] == seen[1], "1 and 8 workers differ");

    fn seen_get<'a>(
        seen: &'a [std::collections::BTreeMap<String, Vec<u8>>],
        k: &str,
    ) -> Option<&'a Vec<u8>> {
        seen[0].get(k)
    }
}

#[test]
fn every_list_is_read_and_no_list_file_is_needed_for_a_join() {
    let dir = tmp("live-lists");
    let t = "2026-12-22T01:02:03.0000004Z";
    let cases = [
        (
            "module",
            json!({"pid": 8, "path": "C:\\a.dll", "base": "0x1", "size_bytes": 1}),
            "seen",
            TAKEN,
        ),
        (
            "socket",
            json!({"protocol": "tcp", "family": "ipv4", "local_address": "192.0.2.1", "local_port": 1,
            "created_utc": t}),
            "socket_opened",
            t,
        ),
        ("named_pipe", json!({"name": "x"}), "seen", TAKEN),
        (
            "service",
            json!({"name": "x", "service_type": "own_process", "state": "stopped", "key_modified_utc": t}),
            "service_key_modified",
            t,
        ),
        (
            "kernel_module",
            json!({"name": "x.sys", "size_bytes": 1}),
            "seen",
            TAKEN,
        ),
        (
            "wmi_subscription",
            json!({"part": "consumer", "namespace": "root", "class": "C", "properties": {}}),
            "seen",
            TAKEN,
        ),
        (
            "defender",
            json!({"namespace": "root", "class": "MSFT_MpThreatDetection",
            "properties": {"InitialDetectionTime": "20261222020203.000000+060"}}),
            "threat_detected",
            "2026-12-22T01:02:03.0000000Z",
        ),
        (
            "software",
            json!({"scope": "machine", "source": "registry_uninstall", "key": "k", "key_modified_utc": t}),
            "software_key_modified",
            t,
        ),
        ("hotfix", json!({"id": "KB1"}), "seen", TAKEN),
        (
            "shadow_copy",
            json!({"id": "1", "volume": "v", "device": "d", "created_utc": t, "own": false}),
            "shadow_copy_created",
            t,
        ),
        (
            "file",
            json!({"path": "C:\\a.dll", "named_by": ["module"], "modified_utc": t}),
            "file_modified",
            t,
        ),
    ];
    for (list, record, _, _) in &cases {
        let mut r = record.clone();
        r["record"] = (*list).into();
        put(
            &dir,
            &format!("09_LiveData/live/{list}.jsonl"),
            text(list, "windows", &[r]).as_bytes(),
        );
    }
    let out = tmp("live-lists-out").join("o");
    let o = run(&dir, &out, &["--bodyfile"]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    let ev = live_events(&out);
    assert_eq!(ev.len(), cases.len());
    for (list, record, kind, time) in &cases {
        let e = ev.iter().find(|e| e["live_data"]["list"] == *list).unwrap();
        assert_eq!(e["live_data"]["kind"], *kind, "{list}");
        assert_eq!(e["live_data"]["record"], *record, "{list}");
        assert_eq!(e["time"]["value"], *time, "{list}");
    }
    // no process list: nothing to join, and no empty file that says otherwise
    assert!(!out.join("live").exists());
    assert_eq!(manifest(&out)["live_processes"], Value::Null);
}

#[test]
fn linux_processes_are_joined_with_the_system_log() {
    let dir = tmp("live-linux");
    let p = |pid: u32, start: &str| {
        json!({"record": "process", "pid": pid, "name": "sshd", "image_path": "/usr/sbin/sshd",
            "start_utc": start})
    };
    let procs = [
        p(700, "2026-12-23T10:00:00.123456789Z"),
        p(701, "2026-12-23T11:30:00Z"),
    ];
    put(
        &dir,
        "09_LiveData/live/process.jsonl",
        text("process", "linux", &procs).as_bytes(),
    );
    put(
        &dir,
        "rootfs/var/log/auth.log",
        b"2026-12-23T09:00:00+00:00 ws042 sshd[700]: an earlier process\n\
          2026-12-23T10:00:05+00:00 ws042 sshd[700]: Server listening on 0.0.0.0 port 22.\n\
          2026-12-23T11:00:00+00:00 ws042 sshd[701]: an earlier process\n",
    );
    let out = tmp("live-linux-out").join("o");
    let o = run(&dir, &out, &[]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    let ev = live_events(&out);
    // nanoseconds are cut to 100 ns and kept as written
    let first = ev
        .iter()
        .find(|e| e["live_data"]["record"]["pid"] == 700)
        .unwrap();
    assert_eq!(first["time"]["value"], "2026-12-23T10:00:00.1234567Z");
    assert_eq!(first["time"]["raw"], "2026-12-23T10:00:00.123456789Z");
    let rows = lines(&out.join("live/processes.jsonl"));
    let l = |i: usize| &rows[i]["linux_logs"];
    assert_eq!(l(0)["syslog"]["count"], 1);
    assert_eq!(l(0)["not_joined"]["before_its_start"], 1);
    assert_eq!(l(1)["syslog"]["status"], "no_match");
    assert_eq!(l(1)["not_joined"]["before_its_start"], 1);
    assert_eq!(l(1)["journal"]["status"], "not_in_input");
}

#[test]
fn damaged_lists_are_reported_and_do_not_stop_the_others() {
    let good = text(
        "process",
        "windows",
        &[
            process(8, Some("2026-12-23T11:00:00Z")),
            process(12, Some("2026-12-23T11:00:01Z")),
        ],
    );
    let l: Vec<&str> = good.lines().collect();
    let many = format!("{}\n{}\n{}\n", l[0], "x\n".repeat(150).trim_end(), l[3]);
    #[allow(clippy::type_complexity)] // name, content, disposition, codes, processes still read
    let cases: Vec<(&str, Vec<u8>, &str, Vec<&str>, usize)> = vec![
        ("empty", vec![], "failed", vec!["live.unreadable"], 0),
        ("zeros", vec![0; 5000], "failed", vec!["live.unreadable"], 0),
        (
            "text",
            b"hello\n".to_vec(),
            "failed",
            vec!["live.unreadable"],
            0,
        ),
        (
            "newer",
            good.replace("live/1", "live/2").into_bytes(),
            "failed",
            vec!["live.unreadable"],
            0,
        ),
        (
            "unknown list",
            good.replace("\"process\"", "\"martian\"").into_bytes(),
            "failed",
            vec!["live.unreadable"],
            0,
        ),
        (
            "header only",
            format!("{}\n", l[0]).into_bytes(),
            "partial",
            vec!["live.incomplete"],
            0,
        ),
        (
            "cut in a line",
            good.as_bytes()[..l[0].len() + l[1].len() + 20].to_vec(),
            "partial",
            vec!["live.bad_line", "live.incomplete"],
            1,
        ),
        (
            "no end",
            format!("{}\n{}\n{}\n", l[0], l[1], l[2]).into_bytes(),
            "partial",
            vec!["live.incomplete"],
            2,
        ),
        (
            "bad line",
            format!("{}\n{}\n{{\"pid\": }}\n{}\n{}\n", l[0], l[1], l[2], l[3]).into_bytes(),
            "partial",
            vec!["live.bad_line"],
            2,
        ),
        (
            "not UTF-8",
            [
                good.as_bytes().split_at(l[0].len() + 40).0,
                b"\xff\xfe",
                good.as_bytes().split_at(l[0].len() + 40).1,
            ]
            .concat(),
            "partial",
            vec!["live.bad_line"],
            1,
        ),
        (
            "a missing record",
            format!("{}\n{}\n{}\n", l[0], l[1], l[3]).into_bytes(),
            "partial",
            vec!["live.incomplete"],
            1,
        ),
        (
            "150 bad lines",
            many.into_bytes(),
            "partial",
            vec!["live.bad_line"; 101],
            0,
        ),
    ];
    let dir = tmp("live-damaged");
    for (name, bytes, ..) in &cases {
        put(
            &dir,
            &format!("{name}/09_LiveData/live/process.jsonl"),
            bytes,
        );
    }
    put(
        &dir,
        "whole/09_LiveData/live/process.jsonl",
        good.as_bytes(),
    );
    let out = tmp("live-damaged-out").join("o");
    let o = run(&dir, &out, &[]);
    assert_eq!(code(&o), 3, "{}", String::from_utf8_lossy(&o.stderr));
    let m = manifest(&out);
    assert_eq!(m["status"], "complete");
    let errors = lines(&out.join("errors.jsonl"));
    let rows = lines(&out.join("live/processes.jsonl"));
    let count = |rel: &str| {
        rows.iter()
            .filter(|r| r["source"]["relative_path"] == rel)
            .count()
    };
    for (name, _, disposition, want, left) in &cases {
        let rel = format!("{name}/09_LiveData/live/process.jsonl");
        assert_eq!(disposition_of(&m, &rel), *disposition, "{name}");
        let mut got: Vec<&str> = errors
            .iter()
            .filter(|e| e["source"]["relative_path"] == rel.as_str())
            .map(|e| e["code"].as_str().unwrap())
            .collect();
        got.sort_unstable();
        assert_eq!(&got, want, "{name}");
        assert_eq!(count(&rel), *left, "{name}");
    }
    assert_eq!(count("whole/09_LiveData/live/process.jsonl"), 2);
}

/// Bytes changed, cut and repeated at random places: the run ends, says what
/// it could not read, and its outputs reconcile (exit 2 would mean they do
/// not).
#[test]
fn random_damage_never_breaks_a_run() {
    let good = collection("live-fuzz-in");
    let list = fs::read(good.join("09_LiveData/live/process.jsonl")).unwrap();
    let mut seed = 0x2545_f491_4f6c_dd1du64;
    let mut next = |n: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        (seed % n as u64) as usize
    };
    let dir = tmp("live-fuzz");
    for i in 0..400 {
        let mut b = list.clone();
        for _ in 0..=next(4) {
            let at = next(b.len());
            match next(4) {
                0 => b[at] = next(256) as u8,
                1 => b[at] ^= 1 << next(8),
                2 => b.truncate(at.max(1)),
                _ => {
                    let end = (at + next(200)).min(b.len());
                    let part = b[at..end].to_vec();
                    let to = next(b.len());
                    b.splice(to..to, part);
                }
            }
        }
        put(&dir, &format!("{i}/09_LiveData/live/process.jsonl"), &b);
    }
    let out = tmp("live-fuzz-out").join("o");
    let o = run(&dir, &out, &[]);
    let err = String::from_utf8_lossy(&o.stderr);
    assert_eq!(code(&o), 3, "{err}");
    assert!(!codes(&out).iter().any(|c| c.contains("panic")));
    let m = manifest(&out);
    assert_eq!(m["verification"]["problems"], json!([]));
    assert_eq!(m["totals"]["files_discovered"], 400);
}
