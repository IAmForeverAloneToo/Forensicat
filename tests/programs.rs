//! The table of one row per program (docs/programs.md): made-up timelines whose rows are
//! known, the same rows from the parser and from tools/verify_programs.py for timelines made
//! at random, and the files as the forensicat program writes them.

mod common;
use common::*;
use forensicat::output::{read_lines, Written};
use forensicat::programs;
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const T: i64 = 133_500_000_000_000_000;
const SEC: i64 = 10_000_000;

fn event(at: Option<i64>, file: &str, artifact: &str, key: &str, body: Value) -> (i64, Value) {
    let time = match at {
        Some(t) => json!({"status": "valid", "value": "x", "filetime": t, "field": "f"}),
        None => json!({"status": "missing", "value": null, "field": "f"}),
    };
    (
        at.unwrap_or(i64::MAX),
        json!({"forensicat_schema": "forensicat.timeline.event/1", "time": time,
            "source": {"source_id": format!("id-{file}"), "relative_path": file,
                "evidence_instance": "x", "artifact": artifact},
            "locator": {"file_offset": 0}, key: body}),
    )
}

fn log(
    at: i64,
    file: &str,
    provider: &str,
    id: &str,
    record: u64,
    p: &[(&str, &str)],
) -> (i64, Value) {
    let payload: Vec<Value> = p
        .iter()
        .map(|(n, v)| json!({"path": "EventData/Data", "name": n, "value": v}))
        .collect();
    event(
        Some(at),
        file,
        "evtx",
        "event",
        json!({"provider": provider, "event_id": id, "event_record_id": record.to_string(),
            "channel": "c", "computer": "WS1.corp.example", "payload": payload}),
    )
}

fn created(at: i64, file: &str, record: u64, path: &str, pid: &str) -> (i64, Value) {
    log(
        at,
        file,
        "Microsoft-Windows-Security-Auditing",
        "4688",
        record,
        &[("NewProcessName", path), ("NewProcessId", pid)],
    )
}

fn prefetch(at: i64, file: &str, slot: u64, count: u64, path: &str) -> (i64, Value) {
    let name = path.rsplit('\\').next().unwrap().to_uppercase();
    let mut b = json!({"kind": "run", "executable": name, "prefetch_hash": "0x1", "run_count": count,
        "run_slot": slot});
    if slot == 0 {
        b["loaded_files"] = json!([{"path": r"\VOLUME{01}\WINDOWS\NTDLL.DLL"}, {"path": path}]);
    }
    event(Some(at), file, "prefetch", "prefetch", b)
}

fn live(at: i64, file: &str, pid: u32, path: &str) -> (i64, Value) {
    event(
        Some(at),
        file,
        "live_data",
        "live_data",
        json!({"kind": "process_started", "list": "process", "host": "ws1",
            "record": {"pid": pid, "name": "n", "image_path": path, "command_line": "seen live"}}),
    )
}

/// Builds the table of a timeline on disk, as the program does.
fn build(dir: &Path) -> (programs::Programs, Written) {
    let w = read_lines(&dir.join("timeline.jsonl"), |_, _| Ok(())).unwrap();
    // little memory, so that long timelines are sorted on disk
    let p = programs::build(dir, &w, 64 << 10, 3).unwrap();
    assert_eq!(programs::reconcile(dir, &p), Vec::<String>::new());
    let left: Vec<_> = fs::read_dir(dir.join("programs"))
        .unwrap()
        .map(|f| f.unwrap().file_name().into_string().unwrap())
        .filter(|n| n != "programs.jsonl" && n != "programs.csv")
        .collect();
    assert_eq!(left, Vec::<String>::new(), "work files left");
    (p, w)
}

fn table(name: &str, mut events: Vec<(i64, Value)>) -> (Vec<Value>, Value) {
    let dir = tmp(name);
    events.sort_by_key(|e| e.0);
    let text: String = events.iter().map(|e| format!("{}\n", e.1)).collect();
    fs::write(dir.join("timeline.jsonl"), text).unwrap();
    let (p, _) = build(&dir);
    let rows = lines(&dir.join(programs::FILE));
    fs::remove_dir_all(dir).unwrap();
    (rows, p.manifest())
}

fn group<'a>(row: &'a Value, source: &str) -> &'a Value {
    row["signs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["source"] == source)
        .unwrap_or_else(|| panic!("no {source} in {row}"))
}

#[test]
fn one_run_in_four_sources_is_one_run() {
    let (rows, m) = table(
        "programs-one-run",
        vec![
            created(T, "Security.evtx", 1, r"C:\Tools\a.exe", "0x10"),
            log(
                T + SEC / 10,
                "Sysmon.evtx",
                "Microsoft-Windows-Sysmon",
                "1",
                1,
                &[
                    ("Image", r"C:\Tools\A.exe"),
                    ("ProcessId", "16"),
                    ("User", r"WS1\ann"),
                    ("Hashes", "SHA1=AA,SHA256=BB"),
                ],
            ),
            prefetch(T + SEC, "A.EXE-1.pf", 0, 7, r"\VOLUME{01}\TOOLS\A.EXE"),
            live(T, "09_LiveData/live/process.jsonl", 16, r"C:\Tools\a.exe"),
            // the same program again, a minute later
            created(
                T + 60 * SEC,
                "Security.evtx",
                2,
                r"\Device\HarddiskVolume3\Tools\a.exe",
                "0x20",
            ),
        ],
    );
    assert_eq!(rows.len(), 1);
    let r = &rows[0];
    assert_eq!(
        (&r["kind"], &r["program"], &r["name"]),
        (&json!("path"), &json!(r"\tools\a.exe"), &json!("a.exe"))
    );
    assert_eq!(r["runs"]["count"], 2);
    let run = &r["runs"]["shown"][0];
    assert_eq!(run["signs"].as_array().unwrap().len(), 4);
    assert_eq!(
        (&run["pid"], &run["user"], &run["command_line"]),
        (&json!(16), &json!(r"WS1\ann"), &json!("seen live"))
    );
    assert_eq!(r["reported_run_counts"][0]["run_count"], 7);
    assert_eq!(r["paths_total"], 4);
    assert_eq!(r["hashes"], json!(["sha1:aa", "sha256:bb"]));
    assert_eq!((&m["rows"], &m["runs"]), (&json!(1), &json!(2)));
}

#[test]
fn process_ids_computers_and_time_keep_runs_apart() {
    let p = r"C:\a.exe";
    let count = |name: &str, e: Vec<(i64, Value)>| table(name, e).0[0]["runs"]["count"].clone();
    // two processes at the same time, one in a list only
    assert_eq!(
        count(
            "programs-pid",
            vec![created(T, "S", 1, p, "0x10"), live(T, "L", 17, p)]
        ),
        2
    );
    // the same process a little later than the window
    assert_eq!(
        count(
            "programs-late",
            vec![
                created(T, "S", 1, p, "0x10"),
                live(T + 5 * SEC + 1, "L", 16, p)
            ]
        ),
        2
    );
    assert_eq!(
        count(
            "programs-near",
            vec![created(T, "S", 1, p, "0x10"), live(T + 5 * SEC, "L", 16, p)]
        ),
        1
    );
    // another computer
    let mut other = live(T, "L", 16, p);
    other.1["live_data"]["host"] = json!("WS2");
    assert_eq!(
        count("programs-host", vec![created(T, "S", 1, p, "0x10"), other]),
        2
    );
    // two quick starts, each in both sources: the second Prefetch time is not the first run's
    let v = r"\VOLUME{01}\A.EXE";
    let quick = vec![
        created(T, "S", 1, p, "0x10"),
        prefetch(T + 1, "P", 1, 2, v),
        created(T + SEC, "S", 2, p, "0x11"),
        prefetch(T + SEC + 1, "P", 0, 2, v),
    ];
    let (rows, _) = table("programs-quick", quick);
    assert_eq!(rows[0]["runs"]["count"], 2);
    assert_eq!(
        rows[0]["runs"]["shown"][1]["signs"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
}

#[test]
fn a_copy_in_a_snapshot_is_counted_once() {
    let v = r"\VOLUME{01}\A.EXE";
    let (rows, m) = table(
        "programs-copies",
        vec![
            created(T, "p1/Security.evtx", 5, r"C:\a.exe", "0x10"),
            created(T, "p1-vss1/Security.evtx", 5, r"C:\a.exe", "0x10"),
            // the older copy has one run less, and its latest run is the other's second
            prefetch(T, "p1/A.EXE-1.pf", 1, 9, v),
            prefetch(T + 60 * SEC, "p1/A.EXE-1.pf", 0, 9, v),
            prefetch(T, "p1-vss1/A.EXE-1.pf", 0, 8, v),
        ],
    );
    let r = &rows[0];
    assert_eq!(rows.len(), 1);
    assert_eq!(r["runs"]["count"], 2);
    for (s, n, copies) in [("security_4688", 1, 1), ("prefetch", 2, 1)] {
        assert_eq!(
            (&group(r, s)["count"], &group(r, s)["copies"]),
            (&json!(n), &json!(copies)),
            "{s}"
        );
    }
    assert_eq!(r["reported_run_counts"][0]["run_count"], 9);
    assert_eq!(m["signs"]["prefetch"], json!({"signs": 2, "copies": 1}));
}

#[test]
fn equal_lines_of_one_log_are_two_records() {
    let line = |file: &str| {
        event(
            Some(T),
            file,
            "linux_syslog",
            "linux_syslog",
            json!({"host": "h", "pid": null, "message": "m", "parsed": {"action": "sudo_command",
                "target_user": "root", "command": "/usr/bin/id -u"}}),
        )
    };
    let (rows, _) = table(
        "programs-lines",
        vec![line("a"), line("a"), line("b"), line("b")],
    );
    let g = group(&rows[0], "syslog_sudo");
    assert_eq!((&g["count"], &g["copies"]), (&json!(2), &json!(2)));
    assert_eq!(rows[0]["runs"]["count"], 2);
}

fn scan(name: &str) -> (i64, Value) {
    event(
        Some(T),
        "MPLog",
        "defender_log",
        "defender_log",
        json!({"kind": "scan_time", "process": name, "pid": 9, "text": "t"}),
    )
}

fn shimcache(path: &str) -> (i64, Value) {
    event(
        Some(T),
        "SYSTEM",
        "registry_hive",
        "registry",
        json!({"event_type": "appcompatcache_entry",
        "parsed": {"path": path, "file_modification_time": {"value": "2020-01-01T00:00:00.0000000Z"}}}),
    )
}

#[test]
fn a_name_goes_to_a_path_only_when_there_is_one() {
    let (rows, _) = table(
        "programs-name",
        vec![created(T, "S", 1, r"C:\x\a.exe", "9"), scan("A.exe")],
    );
    assert_eq!(rows.len(), 1);
    assert_eq!(group(&rows[0], "defender_scan_time")["matched_by"], "name");
    // a second file of that name, even one that is only known to exist, makes it a guess
    let (rows, m) = table(
        "programs-names",
        vec![
            created(T, "S", 1, r"C:\x\a.exe", "9"),
            scan("A.exe"),
            shimcache(r"C:\y\a.exe"),
        ],
    );
    assert_eq!(rows.len(), 2);
    assert_eq!(
        (&rows[1]["kind"], &rows[1]["program"]),
        (&json!("name"), &json!("a.exe"))
    );
    assert_eq!(rows[1]["same_name"], json!([r"\x\a.exe", r"\y\a.exe"]));
    assert_eq!(m["files_listed_without_a_sign"], 1);
}

#[test]
fn a_store_app_is_one_program_across_updates() {
    let app = |v: &str| {
        format!(r"C:\Program Files\WindowsApps\Micro.Calc_{v}_x64__8wekyb3d8bbwe\Calc.exe")
    };
    let bam = event(
        Some(T),
        "SYSTEM",
        "registry_hive",
        "registry",
        json!({"event_type": "bam_entry",
        "parsed": {"sid": "S-1", "path": "Micro.Calc_8wekyb3d8bbwe"}}),
    );
    let (rows, _) = table(
        "programs-app",
        vec![
            created(T, "S", 1, &app("1.0.0.0"), "9"),
            created(T + 60 * SEC, "S", 2, &app("2.0.0.0"), "9"),
            bam,
        ],
    );
    assert_eq!(rows.len(), 1);
    assert_eq!(
        rows[0]["program"],
        r"\program files\windowsapps\micro.calc_8wekyb3d8bbwe\calc.exe"
    );
    assert_eq!(rows[0]["paths_total"], 3);
    assert_eq!(group(&rows[0], "bam")["matched_by"], "package");
}

#[test]
fn what_is_no_sign_makes_no_row() {
    let audit = |b: Value| event(Some(T), "audit.log", "linux_audit", "linux_audit", b);
    let syslog = |action: &str, c: &str| {
        event(
            Some(T),
            "syslog",
            "linux_syslog",
            "linux_syslog",
            json!({"message": c, "parsed": {"action": action, "command": c}}),
        )
    };
    let assist = |name: &str, n: u64| {
        event(
            Some(T),
            "NTUSER.DAT",
            "registry_hive",
            "registry",
            json!({"event_type": "userassist_entry",
            "hive_file_name": r"\??\C:\Users\ann\ntuser.dat", "parsed": {"name": name, "guid": "g", "run_count": n}}),
        )
    };
    let (rows, m) = table(
        "programs-none",
        vec![
            shimcache(r"C:\x.exe"),
            audit(
                json!({"kind": "program_executed", "success": "no", "exe": "/usr/bin/id", "pid": 1}),
            ),
            syslog("sudo_denied", "/usr/bin/id"),
            syslog("sudo_command", "id"),
            syslog("cron_command", "/bin/$X"),
            assist(r"C:\a.exe", 0),
            assist(r"C:\a.lnk", 3),
            log(
                T,
                "TS.evtx",
                "Microsoft-Windows-TaskScheduler",
                "200",
                1,
                &[("ActionName", "Some COM Handler")],
            ),
            log(
                T,
                "S.evtx",
                "Microsoft-Windows-Security-Auditing",
                "4624",
                1,
                &[("ProcessName", "-")],
            ),
        ],
    );
    assert_eq!(rows, Vec::<Value>::new());
    assert_eq!(
        m["not_used"],
        json!({"syslog_cron": 1, "syslog_sudo": 1, "task_scheduler_200": 1, "userassist": 1})
    );
}

#[test]
fn tasks_crashes_and_records_without_a_time() {
    let task = |id: &str, n: u64, p: &[(&str, &str)]| {
        log(T, "TS.evtx", "Microsoft-Windows-TaskScheduler", id, n, p)
    };
    let crash = |pid: &str, start: &str| {
        let mut e = log(
            T + 60 * SEC,
            "App.evtx",
            "Application Error",
            "1000",
            1,
            &[],
        );
        let v = [
            "b.exe",
            "",
            "",
            "",
            "",
            "",
            "",
            "",
            pid,
            start,
            r"C:\b.exe",
            "",
        ];
        e.1["event"]["payload"] = v
            .iter()
            .map(|v| json!({"name": null, "value": v}))
            .collect();
        e
    };
    let undated = event(
        None,
        "NTUSER.DAT",
        "registry_hive",
        "registry",
        json!({"event_type": "userassist_entry",
        "hive_file_name": r"\??\C:\Users\ann\ntuser.dat",
        "parsed": {"name": r"%APPDATA%\c.exe", "guid": "g", "run_count": 4}}),
    );
    let (rows, _) = table(
        "programs-tasks",
        vec![
            task(
                "129",
                1,
                &[("Path", r"%windir%\a.exe"), ("ProcessID", "77")],
            ),
            task("200", 2, &[("ActionName", r"C:\Windows\a.exe")]),
            crash("4d2", &format!("{T:x}")),
            undated,
        ],
    );
    let names: Vec<_> = rows
        .iter()
        .map(|r| r["program"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        [
            r"\b.exe",
            r"\users\ann\appdata\roaming\c.exe",
            r"\windows\a.exe"
        ]
    );
    // a crash record says when the process began
    assert_eq!(
        (
            &rows[0]["runs"]["shown"][0]["pid"],
            &rows[0]["runs"]["count"]
        ),
        (&json!(1234), &json!(1))
    );
    assert_eq!(rows[0]["runs"]["first"], "2024-01-17T21:20:00.0000000Z");
    let g = group(&rows[1], "userassist");
    assert_eq!(
        (&g["class"], &g["count"], &g["without_time"]),
        (&json!("seen"), &json!(1), &json!(1))
    );
    assert_eq!(
        (&rows[1]["first_sign"], &rows[1]["runs"]["count"]),
        (&Value::Null, &json!(0))
    );
    assert_eq!(
        (
            &rows[2]["runs"]["count"],
            &rows[2]["runs"]["shown"][0]["pid"]
        ),
        (&json!(1), &json!(77))
    );
}

#[test]
fn app_session_ids_give_the_process_and_its_start() {
    // 16 and the bytes of T
    let b = T.to_le_bytes().map(|b| format!("{b:02x}")).concat();
    let id = format!("00000010-0001-000A-{}-{}", &b[..4], &b[4..]);
    let summary = |at: i64| {
        event(
            Some(at),
            "EventTranscript.db",
            "windows_event_transcript",
            "windows_event_transcript",
            json!({"event_name": "Win32kTraceLogging.AppInteractivitySummary", "user_sid": "S-1",
                "application": {"file_name": "a.exe", "sha1": "11".to_string() + &"0".repeat(38)},
                "payload": {"data": {"AppSessionId": id}}}),
        )
    };
    let report = |file: &str, target: &str| {
        event(
            Some(T + 90 * SEC),
            file,
            "windows_error_report",
            "windows_error_report",
            json!({"kind": "error_report", "report_id": file, "app_path": r"C:\a.exe",
                "target": {"file_name": target, "sha1": "AB"}, "app_session_guid": id}),
        )
    };
    let events = vec![
        created(T + 1, "S", 1, r"C:\a.exe", "0x10"),
        summary(T + 60 * SEC),
        summary(T + 120 * SEC),
        report("1", "A.exe"),
        report("2", "b.exe"),
        // from before the clock was put forward: the start is in its future
        summary(T - 60 * SEC),
    ];
    let (rows, _) = table("programs-session", events);
    assert_eq!(rows.len(), 1);
    let r = &rows[0];
    assert_eq!(r["runs"]["count"], 1);
    assert_eq!(r["runs"]["shown"][0]["signs"].as_array().unwrap().len(), 5);
    assert_eq!(r["runs"]["shown"][0]["pid"], 16);
    assert_eq!(r["hashes"], json!(["sha1:ab"]));
    let seen = r["signs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["class"] == "seen")
        .unwrap();
    assert_eq!(
        (&seen["source"], &seen["count"]),
        (&json!("app_interactivity"), &json!(1))
    );
}

#[test]
fn permissions_and_recall_show_a_running_program() {
    let use_of = |kind: &str, path: Value| {
        event(
            Some(T),
            "CapabilityAccessManager.db",
            "windows_app_permissions",
            "windows_app_permissions",
            json!({"kind": kind, "capability": "webcam", "path": path, "package_family_name": "ID 9", "user_sid": "S-1"}),
        )
    };
    let consent = |at: Option<i64>, app: Value| {
        event(
            at,
            "NTUSER.DAT",
            "registry_hive",
            "registry",
            json!({"event_type": "app_permission_use",
            "hive_file_name": r"\??\C:\Users\Ann\ntuser.dat", "key_path": "k", "value_name": "v", "parsed": app}),
        )
    };
    let recall = |kind: &str, body: Value| {
        let mut b = json!({"kind": kind, "profile": {"user": "ann"}});
        b.as_object_mut()
            .unwrap()
            .extend(body.as_object().unwrap().clone());
        event(Some(T), "ukg.db", "windows_recall", "windows_recall", b)
    };
    let (rows, m) = table(
        "programs-permissions",
        vec![
            use_of("permission_use_started", json!(r"C:\a.exe")),
            use_of("program_last_observed", json!(r"C:\b.exe")),
            use_of("permission_use_started", Value::Null),
            consent(Some(T), json!({"path": r"C:\a.exe"})),
            consent(
                Some(T),
                json!({"package_family_name": "Micro.Calc_8wekyb3d8bbwe"}),
            ),
            consent(None, json!({"path": r"C:\c.exe"})),
            recall(
                "window_event",
                json!({"id": 1, "event": "e", "app_path": r"C:\a.exe"}),
            ),
            recall(
                "window_event",
                json!({"id": 2, "event": "e", "window_app_path": r"C:\d.exe"}),
            ),
            recall("app_dwell_time", json!({"app_id": "MSEdge"})),
        ],
    );
    let names: Vec<_> = rows
        .iter()
        .map(|r| r["program"].as_str().unwrap())
        .collect();
    assert_eq!(names, [r"\a.exe", "micro.calc_8wekyb3d8bbwe", "msedge"]);
    assert_eq!(rows[0]["users"], json!(["S-1", "ann"]));
    assert_eq!(m["not_used"], json!({"app_permission_database": 1}));
    assert_eq!(m["runs"], 0);
}

#[test]
fn long_lists_are_cut_and_counted() {
    let e = (0..50)
        .map(|i| {
            created(
                T + i * 60 * SEC,
                "S",
                i as u64,
                r"C:\a.exe",
                &format!("{}", 100 + i),
            )
        })
        .collect();
    let (rows, _) = table("programs-long", e);
    let runs = &rows[0]["runs"];
    let pids: Vec<_> = runs["shown"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["pid"].as_u64().unwrap())
        .collect();
    assert_eq!(pids, (100..110).chain(140..150).collect::<Vec<_>>());
    assert_eq!(
        (&runs["count"], &runs["not_shown"]),
        (&json!(50), &json!(30))
    );
}

fn python() -> &'static str {
    ["python3", "python"]
        .into_iter()
        .find(|p| {
            Command::new(p)
                .arg("--version")
                .output()
                .is_ok_and(|o| o.status.success())
        })
        .expect("python3 or python is needed to compare the two tables")
}

/// Runs tools/verify_programs.py on an output folder.
fn verified(out: &Path, more: &[&str]) {
    let o = Command::new(python())
        .args(["-I", "tools/verify_programs.py"])
        .arg(out)
        .args(more)
        .output()
        .unwrap();
    assert!(
        o.status.success(),
        "{}: {}{}",
        out.display(),
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
}

/// Two programs written from one document must agree on input neither was written for.
#[test]
#[ignore = "needs Python; run by scripts/ci/sample-tests.sh"]
fn random_timelines_give_the_same_rows_twice() {
    let root = tmp("programs-random");
    let made = Command::new(python())
        .args(["-I", "tools/program-eval/make_timeline.py"])
        .arg(&root)
        .args([
            std::env::var("FORENSICAT_PROGRAM_SEED").unwrap_or_else(|_| "1".into()),
            std::env::var("FORENSICAT_PROGRAM_SEEDS").unwrap_or_else(|_| "80".into()),
        ])
        .status()
        .unwrap();
    assert!(made.success());
    let mut dirs: Vec<PathBuf> = fs::read_dir(&root)
        .unwrap()
        .map(|d| d.unwrap().path())
        .collect();
    dirs.sort();
    assert!(!dirs.is_empty());
    let (mut rows, mut copies) = (0, 0);
    for d in &dirs {
        let (p, w) = build(d);
        let m = p.manifest();
        rows += m["rows"].as_u64().unwrap();
        copies += m["signs"]
            .as_object()
            .unwrap()
            .values()
            .map(|c| c["copies"].as_u64().unwrap())
            .sum::<u64>();
        let manifest = json!({"outputs": {"timeline.jsonl": w}, "programs": m,
            "verification": {"programs_readback": "passed"}});
        fs::write(d.join("manifest.json"), manifest.to_string()).unwrap();
        verified(d, &[]);
    }
    assert!(
        rows as usize > dirs.len() && copies > 0,
        "{rows} rows, {copies} copies"
    );
    fs::remove_dir_all(root).unwrap();
}

fn collection(dir: &Path) {
    let put = |rel: &str, text: String| {
        let p = dir.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, text).unwrap();
    };
    let taken = "2026-12-23T12:00:00Z";
    let list = [
        json!({"record": "header", "format": "forensicat.live/1", "list": "process", "platform": "windows",
            "host": "WS1", "taken_utc": taken, "collector": {"name": "pounce", "version": "0", "pid": 9},
            "collected_as": {"elevated": true}, "method": "test"}),
        json!({"record": "process", "pid": 8, "name": "tool.exe", "start_utc": "2026-12-23T11:00:00.5000000Z",
            "image_path": r"C:\Tools\tool.exe", "user": {"sid": "S-1-5-21-1", "name": "=ann\"x"}}),
        json!({"record": "end", "records": 1, "problems": 0, "finished_utc": taken}),
    ];
    put(
        "09_LiveData/live/process.jsonl",
        list.iter().map(|l| format!("{l}\n")).collect(),
    );
    let pca = "C:\\Tools\\tool.exe|2026-12-23 11:00:01.000\r\nC:\\Tools\\other, too.exe|2026-12-22 08:00:00.000\r\n";
    put("appcompat/pca/PcaAppLaunchDic.txt", pca.into());
    put(
        "copy/PcaAppLaunchDic.txt",
        format!("{pca}C:\\Tools\\third.exe|2026-12-22 09:00:00.000\r\n"),
    );
}

#[test]
fn the_program_writes_both_files() {
    let dir = tmp("programs-cli");
    let input = dir.join("in");
    collection(&input);
    let mut before = None;
    for workers in ["1", "5"] {
        let out = dir.join(format!("out{workers}"));
        let o = run(&input, &out, &["--workers", workers]);
        assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
        let files = [programs::FILE, programs::CSV].map(|f| fs::read(out.join(f)).unwrap());
        assert!(
            before.as_ref().is_none_or(|b| *b == files),
            "{workers} workers"
        );
        before = Some(files);
    }
    let out = dir.join("out1");
    let m = manifest(&out);
    assert_eq!(m["verification"]["programs_readback"], "passed");
    assert_eq!(
        (&m["programs"]["rows"], &m["programs"]["runs"]),
        (&json!(3), &json!(3))
    );
    assert_eq!(
        m["programs"]["signs"]["pca_app_launch"],
        json!({"signs": 3, "copies": 2})
    );
    assert_eq!(m["outputs"][programs::FILE]["lines"], 3);
    let csv = fs::read_to_string(out.join(programs::CSV)).unwrap();
    let csv: Vec<_> = csv.split("\r\n").collect();
    assert!(
        csv[1].starts_with(r#"path,"\tools\other, too.exe","other, too.exe",2026-12-22T08"#),
        "{}",
        csv[1]
    );
    // text that a spreadsheet would run as a formula
    assert!(csv[3].contains(r#","'=ann""x","#), "{}", csv[3]);
    let report = fs::read_to_string(out.join("report.md")).unwrap();
    assert!(report.contains("3 programs, 3 of them with a known start, 3 different starts in all"));
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_changed_table_is_noticed() {
    let dir = tmp("programs-changed");
    let e = created(T, "S", 1, r"C:\a.exe", "9");
    fs::write(dir.join("timeline.jsonl"), format!("{}\n", e.1)).unwrap();
    let (p, _) = build(&dir);
    for f in [programs::FILE, programs::CSV] {
        let path = dir.join(f);
        let good = fs::read(&path).unwrap();
        let mut bad = good.clone();
        let i = bad.iter().rposition(|b| *b == b'a').unwrap();
        bad[i] = b'b';
        fs::write(&path, bad).unwrap();
        assert_eq!(programs::reconcile(&dir, &p).len(), 1, "{f}");
        fs::write(&path, good).unwrap();
    }
    fs::remove_dir_all(dir).unwrap();
}
