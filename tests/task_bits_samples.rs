//! Scheduled task and BITS tests on the pinned public samples
//! (tests/fixtures/task-bits-samples.lock: Task Scheduler folders of Windows
//! 10 and Server 2022, three `.job` files, and the BITS queues of Windows
//! 8.1, 10, 11, Server 2019 and Server 2025).
//!
//! `#[ignore]`d so a plain `cargo test` reports them as ignored, never as
//! passed. CI fetches the samples and runs them with `--include-ignored`,
//! where a missing tree makes them fail. The value-by-value comparisons are
//! in tools/task-bits-eval; tools/verify_output.py checks every event
//! against the bytes of its file.

mod common;
use common::*;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

fn tree() -> PathBuf {
    let p = std::env::var_os("FORENSICAT_TASK_BITS_SAMPLES")
        .map(PathBuf::from)
        .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join(".samples-task-bits"));
    assert!(
        p.join("server2025/Downloader/qmgr.db").is_file(),
        "task and BITS samples missing in {}: run scripts/fetch-samples.sh .samples-task-bits tests/fixtures/task-bits-samples.lock",
        p.display()
    );
    p
}

fn want(pairs: &[(&str, u64)]) -> BTreeMap<String, u64> {
    pairs.iter().map(|(k, v)| (k.to_string(), *v)).collect()
}

fn count(m: &mut BTreeMap<String, u64>, key: String) {
    *m.entry(key).or_insert(0) += 1;
}

#[test]
#[ignore = "needs the samples (scripts/fetch-samples.sh .samples-task-bits tests/fixtures/task-bits-samples.lock)"]
fn public_samples_decode_with_exact_counts() {
    let t = tree();
    let before = snapshot(&t);
    let base = tmp("task-bits-samples");
    let out = base.join("out");
    let o = run(&t, &out, &["--evidence-instance", "task-bits-samples"]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(snapshot(&t), before, "inputs changed");
    let m = manifest(&out);
    assert_eq!(m["status"], "complete");
    assert_eq!(m["verification"]["readback"], "passed");
    assert_eq!(m["totals"]["files_discovered"], 220);
    let d = &m["totals"]["by_disposition"];
    assert_eq!(d["parsed_with_events"], 214);
    // the edb.log, edb.chk and qmgr.jfm beside two of the databases
    assert_eq!(d["unsupported"], 6);
    assert_eq!(d["failed"], 0);
    assert_eq!(d["partial"], 0);

    // three databases were copied while the BITS service had them open
    let notes = lines(&out.join("errors.jsonl"));
    let mut dirty: Vec<&str> = notes
        .iter()
        .map(|e| {
            assert_eq!(e["code"], "bits.dirty_database");
            e["source"]["relative_path"].as_str().unwrap()
        })
        .collect();
    dirty.sort_unstable();
    assert_eq!(
        dirty,
        [
            "artemis-win10/Downloader/qmgr.db",
            "artemis-win11/Downloader/qmgr.db",
            "velociraptor/Downloader/qmgr.db",
        ]
    );

    let events = lines(&out.join("timeline.jsonl"));
    assert_eq!(events.len(), 837);
    let (mut per, mut kinds, mut jobs) = (BTreeMap::new(), BTreeMap::new(), BTreeMap::new());
    let mut seen = std::collections::BTreeSet::new();
    for e in &events {
        let rel = e["source"]["relative_path"].as_str().unwrap();
        let status = e["time"]["status"].as_str().unwrap();
        if e["source"]["artifact"] == "bits" {
            let b = &e["bits"];
            count(&mut per, rel.to_string());
            count(
                &mut kinds,
                format!("bits {} {status}", b["event"].as_str().unwrap()),
            );
            if b["record"] == "job"
                && seen.insert((rel, e["locator"].to_string(), b["job_id"].to_string()))
            {
                // one job gives several events, told apart by locator.item
                let mut l = e["locator"].clone();
                l.as_object_mut().unwrap().remove("item");
                if seen.insert((rel, l.to_string(), String::new())) {
                    let how = if b["recovered"] == true {
                        "recovered"
                    } else {
                        "live"
                    };
                    count(
                        &mut jobs,
                        format!("{} {how}", rel.split('/').next().unwrap()),
                    );
                }
            }
        } else {
            assert_eq!(e["source"]["artifact"], "scheduled_task");
            let b = &e["scheduled_task"];
            if b["format"] == "job" {
                count(&mut per, rel.to_string());
            }
            count(
                &mut kinds,
                format!(
                    "{} {} {status}",
                    b["format"].as_str().unwrap(),
                    b["kind"].as_str().unwrap()
                ),
            );
        }
    }
    assert_eq!(
        per,
        want(&[
            ("artemis-win10/Downloader/qmgr.db", 139),
            ("artemis-win11/Downloader/qmgr.db", 40),
            ("artemis-win81/Downloader/qmgr0.dat", 69),
            ("jobs/At1.job", 2),
            ("jobs/AtTask.job", 9),
            ("jobs/wintask.job", 2),
            ("server2019/Downloader/qmgr.db", 65),
            ("server2025/Downloader/qmgr.db", 95),
            ("velociraptor/Downloader/qmgr.db", 163),
        ])
    );
    assert_eq!(
        jobs,
        want(&[
            ("artemis-win10 live", 1),
            ("artemis-win10 recovered", 56),
            ("artemis-win11 live", 4),
            ("artemis-win11 recovered", 10),
            ("artemis-win81 live", 1),
            ("artemis-win81 recovered", 27),
            ("server2019 live", 9),
            ("server2019 recovered", 32),
            ("server2025 live", 15),
            ("server2025 recovered", 39),
            ("velociraptor live", 1),
            ("velociraptor recovered", 47),
        ])
    );
    assert_eq!(
        kinds,
        want(&[
            ("bits file missing", 44),
            ("bits file_source_modified valid", 117),
            ("bits job_completed valid", 38),
            ("bits job_created valid", 118),
            ("bits job_modified valid", 239),
            ("bits job_second_modified valid", 15),
            // no SYSTEM hive in the samples, so local times stay local
            ("job last_run local", 2),
            ("job last_run missing", 1),
            ("job trigger_end local", 4),
            ("job trigger_start local", 6),
            ("xml registered local", 24),
            ("xml registered missing", 180),
            ("xml registered valid", 1),
            ("xml trigger_end valid", 1),
            // `$(Arg0)` style placeholders in place of a time
            ("xml trigger_start invalid", 4),
            ("xml trigger_start local", 29),
            ("xml trigger_start valid", 14),
        ])
    );

    // ---- one record of each kind, read by hand from the files ----
    let system_sounds = events
        .iter()
        .find(|e| {
            e["source"]["relative_path"]
                == "win10-aptsimulator/Windows/System32/Tasks/Microsoft/Windows/Multimedia/SystemSoundsService"
                && e["scheduled_task"]["kind"] == "registered"
        })
        .unwrap();
    assert_eq!(system_sounds["time"]["raw"], "2005-06-23T13:48:00-08:00");
    assert_eq!(
        system_sounds["time"]["value"],
        "2005-06-23T21:48:00.0000000Z"
    );
    let notify = events
        .iter()
        .filter(|e| e["bits"]["has_notify_command"] == true)
        .count();
    assert_eq!(notify, 15);
    let p = &m["pivots"];
    assert!(p.is_object() || p.is_array(), "no pivots in the manifest");

    // ---- the same output with one worker ----
    let one = base.join("one");
    let o = run(
        &t,
        &one,
        &["--evidence-instance", "task-bits-samples", "--workers", "1"],
    );
    assert_eq!(code(&o), 0);
    assert_eq!(comparable_outputs(&out), comparable_outputs(&one));
    fs::remove_dir_all(&base).unwrap();
}

#[test]
#[ignore = "needs the samples (scripts/fetch-samples.sh .samples-task-bits tests/fixtures/task-bits-samples.lock)"]
fn damaged_queues_fail_or_decode_partly_without_panicking() {
    let t = tree();
    let base = tmp("task-bits-damaged");
    let input = base.join("in");
    let mut names = Vec::new();
    // deterministic byte changes (xorshift)
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    for (rel, name) in [
        ("server2025/Downloader/qmgr.db", "qmgr.db"),
        ("velociraptor/Downloader/qmgr.db", "qmgr.db"),
        ("artemis-win81/Downloader/qmgr0.dat", "qmgr0.dat"),
    ] {
        let src = fs::read(t.join(rel)).unwrap();
        let n = src.len();
        let host = rel.split('/').next().unwrap();
        let mut cases: Vec<(String, Vec<u8>)> = Vec::new();
        for (num, den) in [(1usize, 1000usize), (1, 100), (1, 4), (1, 2), (9, 10)] {
            cases.push((format!("trunc_{num}_{den}"), src[..n * num / den].to_vec()));
        }
        for k in 0..8 {
            let mut b = src.clone();
            for _ in 0..400 {
                let i = 512 + (next() as usize) % (n - 512);
                b[i] ^= (next() as u8) | 1;
            }
            cases.push((format!("mutated_{k}"), b));
        }
        let mut zeroed = src.clone();
        zeroed[n / 10..n / 2].fill(0);
        cases.push(("zeroed".into(), zeroed));
        for (case, b) in cases {
            let dir = format!("{host}_{case}");
            fs::create_dir_all(input.join(&dir)).unwrap();
            fs::write(input.join(&dir).join(name), b).unwrap();
            names.push(format!("{dir}/{name}"));
        }
    }
    // one whole file, which must not be affected by the damaged ones
    fs::create_dir_all(input.join("whole")).unwrap();
    fs::copy(
        t.join("server2019/Downloader/qmgr.db"),
        input.join("whole/qmgr.db"),
    )
    .unwrap();
    let out = base.join("out");
    let started = Instant::now();
    let o = run(&input, &out, &[]);
    let took = started.elapsed();
    assert!(took < Duration::from_secs(300), "took {took:?}");
    // files that cannot be read are errors, so the exit code says so
    assert_eq!(code(&o), 3, "{}", String::from_utf8_lossy(&o.stderr));
    let m = manifest(&out);
    assert_eq!(m["status"], "complete");
    assert_eq!(m["verification"]["readback"], "passed");
    let errors = lines(&out.join("errors.jsonl"));
    let file = |rel: &str| -> Value {
        m["files"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["relative_path"] == rel)
            .unwrap_or_else(|| panic!("{rel} not in manifest"))
            .clone()
    };
    for rel in &names {
        let mine: Vec<&Value> = errors
            .iter()
            .filter(|e| e["source"]["relative_path"] == rel.as_str())
            .collect();
        assert!(
            mine.iter()
                .all(|e| e["code"].as_str().unwrap().starts_with("bits.")),
            "{rel}: {mine:?}"
        );
        let f = file(rel);
        let disp = f["disposition"].as_str().unwrap();
        println!(
            "{rel}: {disp}, {} events, {} notes",
            f["events"],
            mine.len()
        );
        if disp != "parsed_with_events" {
            assert!(!mine.is_empty(), "{rel}: {disp} with nothing said");
        }
    }
    let whole = file("whole/qmgr.db");
    assert_eq!(whole["disposition"], "parsed_with_events");
    assert_eq!(whole["events"], 65);
    fs::remove_dir_all(&base).unwrap();
}
