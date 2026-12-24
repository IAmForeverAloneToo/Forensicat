//! Windows databases and files on made-up input, laid out as pounce collects
//! them: app permissions (database and registry), Recall with a write-ahead
//! log, Notepad tabs and error reports, with what is damaged, encrypted or only
//! named like one of them. User Access Logging and EventTranscript, and all of
//! these on public samples: tests/windb_samples.rs.

mod common;
use common::hive::{hive, key};
use common::*;
use rusqlite::Connection;
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};

const RECALL: &str = "05_UserData/ann/Recall/{DA73A0DB-DDF4-4A81-9506-CCB5DE8B0F14}/ukg.db";
/// 2024-09-05T08:53:20Z
const T: u64 = 133_700_000_000_000_000;

fn put(root: &Path, rel: &str, data: impl AsRef<[u8]>) {
    let p = root.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, data).unwrap();
}

/// A database with `sql` in the file and `log` only in its `-wal`.
fn database(work: &Path, root: &Path, rel: &str, sql: &str, log: &str) {
    let p = work.join("made.db");
    let _ = fs::remove_file(&p);
    let c = Connection::open(&p).unwrap();
    c.query_row("PRAGMA journal_mode=WAL", [], |_| Ok(()))
        .unwrap();
    c.execute_batch(&format!(
        "PRAGMA wal_autocheckpoint=0; BEGIN; {sql} COMMIT;"
    ))
    .unwrap();
    c.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
        .unwrap();
    c.execute_batch(&format!("BEGIN; {log} COMMIT;")).unwrap();
    // read while open: closing it would fold the log into the file
    put(root, rel, fs::read(&p).unwrap());
    put(
        root,
        &format!("{rel}-wal"),
        fs::read(work.join("made.db-wal")).unwrap(),
    );
}

fn crc32(data: &[u8]) -> [u8; 4] {
    let mut c = !0u32;
    for b in data {
        c ^= u32::from(*b);
        for _ in 0..8 {
            c = (c >> 1) ^ (0xEDB8_8320 & (c & 1).wrapping_neg());
        }
    }
    (!c).to_be_bytes()
}

fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// A tab without a file, and what was typed after it was written.
fn tab(text: &str, changes: &[(u8, u8, &str)]) -> Vec<u8> {
    let n = text.encode_utf16().count() as u8;
    // sequence number, type, a constant, the selection, word wrap, right to
    // left, control characters, two more options, the text, changes follow
    let mut body = vec![0, 1, n, n, 1, 0, 0, 2, 1, 1, n];
    body.extend(utf16(text));
    body.push(1);
    let mut out = b"NP\0".to_vec();
    out.extend(&body);
    out.extend(crc32(&body));
    for (at, gone, new) in changes {
        let mut b = vec![*at, *gone, new.encode_utf16().count() as u8];
        b.extend(utf16(new));
        out.extend(&b);
        out.extend(crc32(&b));
    }
    out
}

fn report(lines: &[&str]) -> Vec<u8> {
    utf16(&format!("\u{feff}{}\r\n", lines.join("\r\n")))
}

fn read(name: &str, make: impl Fn(&Path, &Path)) -> (PathBuf, i32) {
    let t = tmp(name);
    let input = t.join("in");
    fs::create_dir_all(&input).unwrap();
    make(&t, &input);
    let before = snapshot(&input);
    let out = t.join("out");
    let o = run(&input, &out, &["--bodyfile"]);
    assert_eq!(snapshot(&input), before, "inputs changed");
    (out, code(&o))
}

fn events(out: &Path, artifact: &str) -> Vec<Value> {
    lines(&out.join("timeline.jsonl"))
        .into_iter()
        .filter(|e| e["source"]["artifact"] == artifact)
        .collect()
}

fn codes(out: &Path) -> Vec<String> {
    lines(&out.join("errors.jsonl"))
        .iter()
        .map(|e| e["code"].as_str().unwrap().to_string())
        .collect()
}

#[test]
fn recall_with_and_without_its_log() {
    let (out, c) = read("windb-recall", |t, i| {
        database(
            t,
            i,
            RECALL,
            include_str!("fixtures/windb/recall.sql"),
            include_str!("fixtures/windb/recall-wal.sql"),
        );
        // encrypted, as Recall's are since its release
        let noise: Vec<u8> = (0..65536u32).map(|n| (n * n % 251) as u8).collect();
        put(i, &RECALL.replace("ann", "bob"), noise);
    });
    assert_eq!(c, 0);
    let m = manifest(&out);
    assert_eq!(
        disposition_of(&m, &RECALL.replace("ann", "bob")),
        "unsupported"
    );
    let ev = events(&out, "windows_recall");
    let got: Vec<_> = ev
        .iter()
        .map(|e| {
            let b = &e["windows_recall"];
            json!([
                e["time"]["value"],
                b["event"],
                b["window_title"],
                b["app_name"],
                b["window_app_path"],
                b["sqlite_view"]
            ])
        })
        .collect();
    let at = |s: &str| format!("2024-06-06T14:{s}0000Z");
    let notepad = "C:\\Windows\\System32\\notepad.exe";
    let want = [
        json!([at("00:00.000"), null, null, null, null, "file_and_wal"]),
        json!([at("00:00.000"), null, null, null, null, "file_and_wal"]),
        json!([
            at("00:00.123"),
            "WindowCreatedEvent",
            "Untitled - Notepad",
            "Notepad",
            null,
            "file_and_wal"
        ]),
        json!([
            at("00:05.123"),
            "WindowCaptureEvent",
            "plan.txt - Notepad",
            "Notepad",
            null,
            "file_and_wal"
        ]),
        // the event names no program itself; its window has only had one
        json!([
            at("00:06.123"),
            "WindowTitleChangedEvent",
            "plan (1).txt - Notepad",
            null,
            notepad,
            "wal"
        ]),
        json!([
            at("00:06.123"),
            "WindowTitleChangedEvent",
            "plan.txt - Notepad",
            null,
            notepad,
            "file_superseded_by_wal"
        ]),
        json!([
            at("01:00.123"),
            "WindowCaptureEvent",
            "Bücher – Example",
            "Microsoft Edge",
            null,
            "file_and_wal"
        ]),
        json!([
            at("01:01.123"),
            "ForegroundChangedEvent",
            null,
            null,
            null,
            "file_and_wal"
        ]),
        json!([
            at("01:10.123"),
            "WindowCreatedEvent",
            "first",
            "Notepad",
            null,
            "file_and_wal"
        ]),
        json!([
            at("01:20.123"),
            "WindowCreatedEvent",
            "second",
            "Microsoft Edge",
            null,
            "wal"
        ]),
        // two programs had this window number, so none is named
        json!([
            at("01:21.123"),
            "WindowDestroyedEvent",
            null,
            null,
            null,
            "wal"
        ]),
    ];
    assert_eq!(got, want);
    let b = &ev[3]["windows_recall"];
    assert_eq!(b["ocr_text"], "the plan\nmeet at nine");
    assert_eq!(b["files"], json!(["C:\\Users\\u\\Documents\\plan.txt"]));
    assert_eq!(b["image"], "0f1c-2");
    assert_eq!(
        ev[6]["windows_recall"]["urls"],
        json!(["https://example.org/b%C3%BCcher", "https://example.org/"])
    );
}

#[test]
fn app_permissions_from_the_database_and_the_registry() {
    let (out, c) = read("windb-permissions", |t, i| {
        database(
            t,
            i,
            "05_UserData/_System/CapabilityAccessManager/CapabilityAccessManager.db",
            include_str!("fixtures/windb/permissions.sql"),
            "UPDATE NonPackagedUsageHistory SET LastUsedTimeStop=133700000600000000 WHERE ID=1;",
        );
        let ft = |n: u64| n.to_le_bytes();
        let mut run = key("C:#Users#ann#cam.exe", T);
        run.values
            .push(("LastUsedTimeStart".into(), 11, ft(T).into()));
        run.values
            .push(("LastUsedTimeStop".into(), 11, ft(0).into()));
        let mut packaged = key("Some.App_123", T);
        packaged
            .values
            .push(("LastUsedTimeStart".into(), 11, ft(T + 10).into()));
        packaged
            .values
            .push(("LastUsedTimeStop".into(), 11, ft(T + 20).into()));
        let store = key("ConsentStore", T).child(
            key("webcam", T)
                .sz("Value", "Allow")
                .child(key("NonPackaged", T).child(run))
                .child(packaged.sz("Value", "Deny"))
                .child(key("Never.Used_1", T).sz("Value", "Allow")),
        );
        let mut k = store;
        for name in [
            "CapabilityAccessManager",
            "CurrentVersion",
            "Windows",
            "Microsoft",
            "Software",
            "ROOT",
        ] {
            k = key(name, T).child(k);
        }
        put(
            i,
            "05_UserData/ann/NTUSER.DAT",
            hive(&k, (1, 1), "\\??\\C:\\Users\\ann\\ntuser.dat"),
        );
    });
    assert_eq!(c, 0);
    let db: Vec<_> = events(&out, "windows_app_permissions")
        .iter()
        .map(|e| {
            let b = &e["windows_app_permissions"];
            json!([
                e["time"]["filetime"].as_i64().unwrap() - T as i64,
                b["kind"],
                b["capability"],
                b["path"],
                b["access_blocked"],
                b["sqlite_view"]
            ])
        })
        .collect();
    let cam = "C:\\Users\\ann\\AppData\\Local\\Temp\\cam.exe";
    let host = "C:\\Windows\\System32\\svchost.exe";
    let (start, stop) = ("permission_use_started", "permission_use_stopped");
    // the prompt, ten seconds before
    assert_eq!(
        db[0],
        json!([
            -100_000_000,
            "permission_prompt_shown",
            "webcam",
            null,
            null,
            "file_and_wal"
        ])
    );
    for want in [
        json!([0, start, "webcam", cam, false, "wal"]),
        json!([0, start, "webcam", cam, false, "file_superseded_by_wal"]),
        json!([600_000_000, stop, "webcam", cam, false, "wal"]),
        json!([100_000_000, start, "webcam", cam, true, "file_and_wal"]),
        json!([100_000_000, stop, "webcam", cam, true, "file_and_wal"]),
        json!([200_000_000, start, "location", host, false, "file_and_wal"]),
        json!([300_000_000, stop, "location", host, false, "file_and_wal"]),
        json!([
            400_000_000,
            start,
            "location",
            "ID 9",
            false,
            "file_and_wal"
        ]),
        json!([500_000_000, stop, "location", "ID 9", false, "file_and_wal"]),
    ] {
        assert!(db.contains(&want), "{want} not in {db:#?}");
    }
    assert_eq!(db.len(), 10);

    let reg: Vec<_> = events(&out, "registry_hive")
        .into_iter()
        .filter(|e| e["registry"]["event_type"] == "app_permission_use")
        .map(|e| {
            let p = &e["registry"]["parsed"];
            json!([
                e["time"]["filetime"].as_i64().unwrap() - T as i64,
                e["registry"]["value_name"],
                p["capability"],
                p["path"],
                p["package_family_name"],
                p["consent"],
                p["in_use"]
            ])
        })
        .collect();
    assert_eq!(
        reg,
        [
            json!([
                0,
                "LastUsedTimeStart",
                "webcam",
                "C:\\Users\\ann\\cam.exe",
                null,
                null,
                true
            ]),
            json!([
                10,
                "LastUsedTimeStart",
                "webcam",
                null,
                "Some.App_123",
                "Deny",
                null
            ]),
            json!([
                20,
                "LastUsedTimeStop",
                "webcam",
                null,
                "Some.App_123",
                "Deny",
                null
            ]),
        ]
    );
    // the pivot has one row per use, from either source
    let rows: Vec<_> = lines(&out.join("pivots/execution.jsonl"))
        .iter()
        .map(|r| r["rules"][0].as_str().unwrap().to_string())
        .filter(|r| r.contains("app_permission"))
        .collect();
    assert_eq!(rows.len(), 2 + 5, "{rows:?}");
}

#[test]
fn notepad_tabs() {
    let id = |n: u8| format!("05_UserData/ann/Notepad/00000000-0000-0000-0000-00000000000{n}.bin");
    let (out, c) = read("windb-notepad", |_, i| {
        let typed = [(5, 0, " wörld"), (0, 1, "J"), (4, 3, "")];
        put(i, &id(1), tab("hello", &typed));
        let t = tab("hello", &typed);
        put(i, &id(2), &t[..t.len() - 3]);
        put(i, &id(3), &t[..16]);
        let mut wrong = tab("hello", &[]);
        wrong[16] ^= 1;
        put(i, &id(4), wrong);
        put(i, &id(5), "");
        // the folder also has files that are not tabs
        put(i, "05_UserData/ann/Notepad/settings.dat", b"settings");
        put(i, "05_UserData/ann/Other/00.bin", b"NPxxxxxxxxxxxxxxxx");
    });
    assert_eq!(c, 3);
    let m = manifest(&out);
    for (n, want) in [
        (1, "parsed_with_events"),
        (2, "partial"),
        (3, "failed"),
        (4, "partial"),
        (5, "unsupported"),
    ] {
        assert_eq!(disposition_of(&m, &id(n)), want, "tab {n}");
    }
    assert_eq!(
        disposition_of(&m, "05_UserData/ann/Other/00.bin"),
        "unsupported"
    );
    let got: Vec<_> = events(&out, "windows_notepad")
        .iter()
        .map(|e| {
            let b = &e["windows_notepad"];
            assert_eq!(b["kind"], "notepad_unsaved_tab");
            assert_eq!(b["user"], "ann");
            assert_eq!(e["time"]["status"], "missing");
            json!([
                b["content"],
                b["content_before_changes"],
                b["changes"],
                b["checksum_ok"]
            ])
        })
        .collect();
    assert_eq!(
        got,
        [
            json!(["Jellörld", "hello", 3, null]),
            json!(["Jello wörld", "hello", 2, null]),
            json!(["hdllo", null, 0, false]),
        ]
    );
    assert_eq!(
        events(&out, "windows_notepad")[0]["windows_notepad"]["removed_text"],
        json!([{"at": 0, "text": "h"}, {"at": 4, "text": "o w"}])
    );
    let mut e = codes(&out);
    e.sort();
    assert_eq!(
        e,
        ["notepad.changes", "notepad.checksum", "notepad.truncated"]
    );
}

#[test]
fn error_reports() {
    let wer = |n: &str| format!("04_Execution/WER/Users/ann/ReportQueue/{n}/Report.wer");
    let (out, c) = read("windb-wer", |_, i| {
        let head = ["Version=1", "EventType=APPCRASH"];
        let times = [
            "EventTime=133700000000000000",
            "UploadTime=133700000100000000",
        ];
        let app = [
            "Sig[0].Name=Application Name",
            "Sig[0].Value=evil.exe",
            "AppPath=C:\\Users\\ann\\evil.exe",
        ];
        put(i, &wer("both"), report(&[&head[..], &times, &app].concat()));
        put(i, &wer("no times"), report(&[&head[..], &app].concat()));
        put(i, &wer("not one"), report(&["something=else"]));
    });
    assert_eq!(c, 0);
    let m = manifest(&out);
    assert_eq!(disposition_of(&m, &wer("not one")), "unsupported");
    let got: Vec<_> = events(&out, "windows_error_report")
        .iter()
        .map(|e| {
            let b = &e["windows_error_report"];
            json!([e["time"]["filetime"], b["kind"], b["app_path"], b["user"]])
        })
        .collect();
    let evil = "C:\\Users\\ann\\evil.exe";
    assert_eq!(
        got,
        [
            json!([T, "error_report", evil, "ann"]),
            json!([T + 100_000_000, "error_report_sent", evil, "ann"]),
            json!([null, "error_report", evil, "ann"]),
        ]
    );
}
