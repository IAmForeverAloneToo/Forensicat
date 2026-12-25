//! Folder indexes, `$LogFile` and names left in `$MFT` records on the pinned
//! public samples (tests/fixtures/ntfs-samples.lock).
//!
//! `#[ignore]`d so a plain `cargo test` reports them as ignored, never as
//! passed. CI fetches the samples and runs them with `--include-ignored`,
//! where a missing tree makes them fail. The comparison of every name and
//! change with dfir_ntfs and The Sleuth Kit is tools/ntfs-eval/run.sh.

mod common;
use common::*;
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};

fn tree() -> PathBuf {
    let p = std::env::var_os("FORENSICAT_NTFS_SAMPLES")
        .map(PathBuf::from)
        .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join(".samples-ntfs"));
    assert!(
        p.join("images/ntfs_index.raw").is_file(),
        "NTFS samples missing in {}: run scripts/fetch-samples.sh .samples-ntfs tests/fixtures/ntfs-samples.lock",
        p.display()
    );
    p
}

/// One line per file: name, disposition, events, and what `keys` of its
/// details say.
fn summary(out: &Path) -> Vec<String> {
    let m = manifest(out);
    assert_eq!(m["status"], "complete");
    assert_eq!(m["verification"]["readback"], "passed");
    m["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            let (keys, d): (&[&str], &Value) = match f["artifact"].as_str().unwrap_or("") {
                "mft" => (&["names_in_slack", "names_in_slack_repeated"], &f["mft"]),
                "ntfs_index" => (
                    &["names_listed", "names_recovered", "repeats_left_out"],
                    &f["details"]["ntfs"],
                ),
                "ntfs_log" => (
                    &["transactions", "unbroken_runs_of_records", "usn_records"],
                    &f["details"]["ntfs"],
                ),
                _ => (&[], &Value::Null),
            };
            let d: Vec<_> = keys.iter().map(|k| d[k].to_string()).collect();
            format!(
                "{} {} {} [{}]",
                f["relative_path"].as_str().unwrap(),
                f["disposition"].as_str().unwrap(),
                f["events"],
                d.join(" ")
            )
        })
        .collect()
}

#[test]
#[ignore = "needs the pinned samples (scripts/fetch-samples.sh)"]
fn exported_files_give_exact_counts() {
    let s = tree();
    let base = tmp("ntfs-samples");
    let inp = base.join("in");
    // without the images: those are read on their own
    for d in ["mftecmd", "szechuan", "dfir_ntfs"] {
        copy(&s.join(d), &inp.join(d));
    }
    let before = snapshot(&inp);
    let out = base.join("out");
    let o = run(&inp, &out, &["--evidence-instance", "ntfs"]);
    // one record of nist-hacking-case.mft is marked bad by NTFS
    assert_eq!(code(&o), 3, "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(before, snapshot(&inp), "inputs unchanged");
    assert_eq!(
        summary(&out),
        [
            "dfir_ntfs/LogFile_10/$LogFile parsed_with_events 35 [89 3 0]",
            "dfir_ntfs/LogFile_10_downgraded/$LogFile parsed_with_events 26 [64 2 0]",
            "dfir_ntfs/LogFile_10_large/$LogFile parsed_with_events 26 [44 1 0]",
            "dfir_ntfs/LogFile_7/$LogFile parsed_with_events 35 [79 1 0]",
            "dfir_ntfs/LogFile_empty/$LogFile parsed_no_events 0 [0 0 0]",
            "dfir_ntfs/deleted.mft parsed_with_events 106 [0 1]",
            "dfir_ntfs/nist-hacking-case.mft partial 62317 [531 3]",
            "dfir_ntfs/slack-2.mft parsed_with_events 102 [1 2]",
            "dfir_ntfs/slack-3.mft parsed_with_events 102 [1 1]",
            "dfir_ntfs/slack.mft parsed_with_events 167 [3 1]",
            "mftecmd/$I30 parsed_with_events 44 [43 1 15]",
            "szechuan/C/$Extend/$J parsed_with_events 82151 []",
            "szechuan/C/$LogFile parsed_with_events 38584 [38676 7 54]",
            "szechuan/C/$MFT parsed_with_events 115563 [6131 512]"
        ]
    );
    fs::remove_dir_all(&base).unwrap();
}

fn copy(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for e in fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let t = to.join(e.file_name());
        if e.path().is_dir() {
            copy(&e.path(), &t);
        } else {
            fs::copy(e.path(), t).unwrap();
        }
    }
}

#[test]
#[ignore = "needs the pinned samples (scripts/fetch-samples.sh)"]
fn images_give_exact_counts() {
    let s = tree();
    let base = tmp("ntfs-sample-images");
    let mut got = Vec::new();
    for image in ["test.ntfs.dd", "ntfs_index.raw", "ntfs3_attrlist.raw"] {
        let out = base.join(image);
        let o = run(&s.join("images").join(image), &out, &[]);
        assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
        got.extend(summary(&out).into_iter().map(|l| format!("{image} {l}")));
    }
    assert_eq!(
        got,
        [
            "test.ntfs.dd volume/$Boot unsupported 0 []",
            "test.ntfs.dd volume/$I30 parsed_no_events 0 [16 0 0]",
            "test.ntfs.dd volume/$LogFile parsed_with_events 61 [454 2 0]",
            "test.ntfs.dd volume/$MFT parsed_with_events 86 [0 1]",
            "test.ntfs.dd volume/$RECYCLE.BIN/S-1-5-21-2378245050-552909339-522783033-1001/desktop.ini unsupported 0 []",
            "ntfs_index.raw p1/$Boot unsupported 0 []",
            "ntfs_index.raw p1/$I30 parsed_with_events 4 [41 2 8]",
            "ntfs_index.raw p1/$LogFile parsed_with_events 147 [220 2 0]",
            "ntfs_index.raw p1/$MFT parsed_with_events 192 [3 1]",
            "ntfs_index.raw p1/$RECYCLE.BIN/S-1-5-21-2341207468-2645333676-3461800803-1001/desktop.ini unsupported 0 []",
            "ntfs3_attrlist.raw volume/$Boot unsupported 0 []",
            "ntfs3_attrlist.raw volume/$I30 parsed_with_events 14 [108 14 0]",
            "ntfs3_attrlist.raw volume/$LogFile parsed_no_events 0 [0 0 0]",
            "ntfs3_attrlist.raw volume/$MFT parsed_with_events 447 [0 0]"
        ]
    );

    // the deleted file of ntfs_index.raw: only its folder's index has it, and
    // the start of the entry is gone
    let e = lines(&base.join("ntfs_index.raw/timeline.jsonl"))
        .into_iter()
        .find(|e| e["ntfs_index"]["name"] == "BBBBBBBBBBBBB-del.txt")
        .expect("the deleted name");
    let x = &e["ntfs_index"];
    assert_eq!(x["path"], "\\test_dir\\BBBBBBBBBBBBB-del.txt");
    assert_eq!(x["found_in"], "slack");
    assert_eq!(x["name_still_listed"], false);
    assert_eq!(x["mft_state"], "unknown");
    fs::remove_dir_all(&base).unwrap();
}
