//! systemd journal tests on the pinned public samples
//! (tests/fixtures/journal-samples.lock: Plaso's test journals, systemd's own
//! test journals and the generated ones of Sootmark's journal crate).
//!
//! `#[ignore]`d so a plain `cargo test` reports them as ignored, never as
//! passed. CI fetches the samples and runs them with `--include-ignored`,
//! where a missing tree makes them fail. Here every entry is compared with
//! the `sootmark-journal` crate, which runs on Windows too; the comparisons
//! with journalctl and Plaso are in tools/journal-eval.

mod common;
use common::*;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};

fn tree() -> PathBuf {
    let p = std::env::var_os("FORENSICAT_JOURNAL_SAMPLES")
        .map(PathBuf::from)
        .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join(".samples-journal"));
    assert!(
        p.join("plaso/system.journal").is_file(),
        "journal samples missing in {}: run scripts/fetch-samples.sh .samples-journal tests/fixtures/journal-samples.lock",
        p.display()
    );
    p
}

/// A value of ours as (size, start of the bytes).
fn bytes_of(v: &Value) -> (usize, Vec<u8>) {
    if let Some(t) = v.as_str() {
        return (t.len(), t.as_bytes().to_vec());
    }
    let start = match v["text"].as_str() {
        Some(t) => t.as_bytes().to_vec(),
        None => {
            let h = v["hex"].as_str().unwrap();
            (0..h.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
                .collect()
        }
    };
    (v["size"].as_u64().unwrap() as usize, start)
}

/// Every entry of one file against `sootmark-journal`'s. Returns how many
/// were equal, and how many values that crate leaves compressed (XZ).
fn compare(rel: &str, data: &[u8], ours: &[&Value]) -> (usize, usize) {
    let theirs = journal::Journal::parse(data).unwrap_or_else(|e| panic!("{rel}: {e}"));
    let ours: HashMap<u64, &Value> = ours
        .iter()
        .map(|e| (e["locator"]["file_offset"].as_u64().unwrap(), *e))
        .collect();
    let mut xz = 0;
    for t in &theirs.entries {
        let e = ours
            .get(&t.offset)
            .unwrap_or_else(|| panic!("{rel}: entry at {} is not ours", t.offset));
        let p = &e["systemd_journal"];
        assert_eq!(p["seqnum"], t.seqnum, "{rel}");
        assert_eq!(p["realtime_us"], t.realtime, "{rel}");
        assert_eq!(p["monotonic_us"], t.monotonic, "{rel}");
        assert_eq!(p["boot_id"], t.boot_id.to_string(), "{rel}");
        assert_eq!(p["xor_hash"], format!("{:016x}", t.xor_hash), "{rel}");
        assert_eq!(p["linked"], t.linked, "{rel}");
        let mut want: BTreeMap<&str, Vec<&[u8]>> = BTreeMap::new();
        for f in &t.fields {
            match f.bytes() {
                Some(b) => want.entry(&f.name).or_default().push(b),
                None => xz += 1,
            }
        }
        for (name, values) in want {
            let v = &p["fields"][name];
            let got: Vec<_> = match v {
                Value::Array(a) => a.iter().map(bytes_of).collect(),
                v => vec![bytes_of(v)],
            };
            assert_eq!(got.len(), values.len(), "{rel} {name} at {}", t.offset);
            for ((size, start), b) in got.iter().zip(values) {
                assert_eq!(*size, b.len(), "{rel} {name} at {}", t.offset);
                assert!(b.starts_with(start), "{rel} {name} at {}", t.offset);
            }
        }
    }
    (theirs.entries.len(), xz)
}

#[test]
#[ignore = "needs the journal samples (scripts/fetch-samples.sh .samples-journal tests/fixtures/journal-samples.lock)"]
fn public_journals_decode_with_exact_counts() {
    let t = tree();
    let before = snapshot(&t);
    let base = tmp("journal-samples");
    let out = base.join("out");
    let o = run(&t, &out, &["--evidence-instance", "journal-samples"]);
    assert_eq!(code(&o), 3, "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(snapshot(&t), before, "inputs changed");
    let m = manifest(&out);

    // entries in the chain, entries recovered, errors, warnings, entries of
    // sootmark-journal, state. An entry the header counts and that is not
    // there ("unused") was never written to the disk before its machine died.
    #[rustfmt::skip]
    let want = [
        ("plaso/lz4.journal", 85, 0, 0, 0, "online"),
        ("plaso/system.journal", 2101, 0, 0, 0, "online"),
        ("plaso/system@00053f9c9a4c1e0e-2e18a70e8b327fed.journal~", 2212, 0, 46, 1, "offline"),
        ("plaso/user-1000.journal", 1, 0, 0, 0, "online"),
        ("sootmark/compact-lz4.journal", 24, 0, 0, 0, "offline"),
        ("sootmark/compact.journal", 24, 0, 0, 0, "offline"),
        ("sootmark/corrupt.journal~", 0, 24, 4, 2, "offline"),
        ("sootmark/lz4.journal", 24, 0, 0, 0, "offline"),
        ("sootmark/online.journal", 24, 0, 0, 0, "online"),
        ("sootmark/regular.journal", 24, 0, 0, 0, "offline"),
        ("sootmark/truncated.journal", 14, 0, 12, 0, "offline"),
        ("sootmark/unkeyed.journal", 24, 0, 0, 0, "offline"),
        ("sootmark/xz.journal", 24, 0, 0, 0, "offline"),
        ("sootmark/zstd.journal", 24, 0, 0, 0, "offline"),
        ("systemd/corrupted/zstd-truncated-frame.journal", 1, 0, 1, 0, "archived"),
        ("systemd/no-rtc/system.journal", 1922, 0, 0, 0, "online"),
        ("systemd/no-rtc/system@0005ebbfd42fc981-39a8842ec948769a.journal~", 2648, 0, 0, 0, "offline"),
        ("systemd/no-rtc/system@0005ebbfd4346b9f-43185b46162d9fa5.journal~", 2736, 0, 0, 0, "offline"),
        ("systemd/no-rtc/system@0005ebbfd4385848-2e5dff5354ab9bcf.journal~", 1836, 0, 68, 1, "online"),
        ("systemd/no-rtc/user-1000.journal", 296, 0, 17, 1, "online"),
        ("systemd/no-rtc/user-1000@0005ebbfd660bcbe-dbef2eee11f4b575.journal~", 502, 0, 0, 0, "offline"),
        ("systemd/no-rtc/user-1000@0005ebbfe89faec4-a5e890e7b00bedd1.journal~", 817, 0, 9, 1, "online"),
    ];
    let events = lines(&out.join("timeline.jsonl"));
    let mut by_file: HashMap<&str, Vec<&Value>> = HashMap::new();
    for e in &events {
        let rel = e["source"]["relative_path"].as_str().unwrap();
        by_file.entry(rel).or_default().push(e);
    }
    let files = m["files"].as_array().unwrap();
    assert_eq!(files.len(), want.len() + 2, "and the two fuzzed ones");
    let (mut equal, mut xz) = (0, 0);
    for (rel, linked, recovered, errors, warnings, state) in want {
        let f = files.iter().find(|f| f["relative_path"] == rel).unwrap();
        let d = &f["details"]["journal"];
        assert_eq!(
            json!([
                d["entries"],
                d["entries_recovered"],
                f["errors"],
                f["warnings"],
                d["state"]
            ]),
            json!([linked, recovered, errors, warnings, state]),
            "{rel}"
        );
        assert_eq!(d["field_hashes"]["mismatch"], 0, "{rel}");
        assert_eq!(d["entry_hashes"]["mismatch"], 0, "{rel}");
        if errors == 0 {
            // every hash journald stored is the one we computed
            assert_eq!(d["entry_hashes"]["checked"], linked, "{rel}");
        }
        let data = fs::read(t.join(rel)).unwrap();
        let (n, x) = compare(rel, &data, &by_file[rel]);
        assert_eq!(n, linked + recovered, "{rel}: entries of sootmark-journal");
        equal += n;
        xz += x;
    }
    assert_eq!(equal, 15_387);
    // four values used by 169 entries
    assert_eq!(xz, 169, "XZ values, which sootmark-journal does not read");

    // every message of these kinds is decoded, held against a plain text search
    for (action, n, sign) in [
        ("ssh_login_accepted", 21, "Accepted "),
        ("ssh_login_failed", 38, "Failed password for "),
        ("session_opened", 374, "session opened for user "),
        ("session_closed", 326, "session closed for user "),
        ("sudo_command", 36, " ; COMMAND="),
        ("pkexec_command", 17, "Executing command [USER="),
        ("cron_command", 280, ") CMD ("),
    ] {
        let of = |e: &&Value| e["systemd_journal"]["parsed"]["action"] == action;
        let says = |e: &&Value| {
            let m = e["systemd_journal"]["fields"]["MESSAGE"].as_str();
            m.is_some_and(|m| m.contains(sign))
        };
        assert_eq!(events.iter().filter(of).count(), n, "{action}");
        assert_eq!(
            events.iter().filter(|e| of(e) && says(e)).count(),
            events.iter().filter(says).count(),
            "{action}"
        );
    }
}

#[test]
#[ignore = "needs the journal samples (scripts/fetch-samples.sh .samples-journal tests/fixtures/journal-samples.lock)"]
fn known_entries() {
    let t = tree();
    let base = tmp("journal-known");
    let out = base.join("out");
    run(&t.join("plaso"), &out, &[]);
    let events = lines(&out.join("timeline.jsonl"));
    // Plaso's own test expects this entry (tests/parsers/systemd_journal.py)
    let e = events
        .iter()
        .find(|e| {
            e["source"]["relative_path"] == "system.journal"
                && e["systemd_journal"]["fields"]["MESSAGE"] == "Started User Manager for UID 1000."
        })
        .unwrap();
    assert_eq!(e["time"]["value"], "2017-01-27T09:40:55.9132580Z");
    let f = &e["systemd_journal"]["fields"];
    assert_eq!(f["_HOSTNAME"], "test-VirtualBox");
    assert_eq!(f["SYSLOG_IDENTIFIER"], "systemd");
    assert_eq!(f["_PID"], "1");
}
