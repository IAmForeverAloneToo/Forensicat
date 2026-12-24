//! Windows application logs on the made-up files of tests/fixtures/applogs,
//! laid out as a collection has them: Defender's support logs, AnyDesk,
//! TeamViewer, ScreenConnect, PowerShell's history and Intune's log. Whose
//! clock a time is, what stays local, damage, files that only have the name,
//! what is left out, and the exports.

mod common;
use common::hive::{hive, key, Key};
use common::zipw;
use common::*;
use rusqlite::Connection;
use serde_json::Value;
use std::fs;
use std::path::Path;

const MPLOG: &str = include_str!("fixtures/applogs/MPLog-20240701-080000.log");
const MPLOG_NO_ZONE: &str = include_str!("fixtures/applogs/MPLog-20260701-080000.log");
const MPCMDRUN: &str = include_str!("fixtures/applogs/MpCmdRun.log");
const AD_SVC: &str = include_str!("fixtures/applogs/ad_svc.trace");
const AD_CONNECTIONS: &str = include_str!("fixtures/applogs/connection_trace.txt");
const AD_FILES: &str = include_str!("fixtures/applogs/file_transfer_trace.txt");
const TV_LOG: &str = include_str!("fixtures/applogs/TeamViewer15_Logfile.log");
const TV_IN: &str = include_str!("fixtures/applogs/Connections_incoming.txt");
const TV_OUT: &str = include_str!("fixtures/applogs/Connections.txt");
const HISTORY: &str = include_str!("fixtures/applogs/ConsoleHost_history.txt");
const INTUNE: &str = include_str!("fixtures/applogs/AppWorkload.log");
const SC_USERS: &str = include_str!("fixtures/applogs/User.xml");
const SC_CONFIG: &str = include_str!("fixtures/applogs/user.config");
const SC_SQL: &str = include_str!("fixtures/applogs/session.sql");

fn put(root: &Path, rel: &str, data: impl AsRef<[u8]>) {
    let p = root.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, data).unwrap();
}

/// CRLF line ends, as the programs write them.
fn crlf(s: &str) -> String {
    s.replace("\r\n", "\n").replace('\n', "\r\n")
}

/// UTF-16 with a byte order mark and CRLF line ends.
fn utf16(s: &str) -> Vec<u8> {
    [0xfeff]
        .into_iter()
        .chain(crlf(s).encode_utf16())
        .flat_map(u16::to_le_bytes)
        .collect()
}

fn session_db(root: &Path, rel: &str) {
    put(root, rel, b"");
    let c = Connection::open(root.join(rel)).unwrap();
    c.execute_batch(SC_SQL).unwrap();
}

/// A SYSTEM hive of a computer in Berlin's time zone.
fn berlin_hive() -> Vec<u8> {
    const T: u64 = 133_600_000_000_000_000;
    let date = |month: u16, hour: u16| -> Vec<u8> {
        // the last Sunday of the month
        [0, month, 5, hour, 0, 0, 0, 0]
            .iter()
            .flat_map(|v: &u16| v.to_le_bytes())
            .collect()
    };
    let zone: Key = key("TimeZoneInformation", T)
        .dword("Bias", (-60i32) as u32)
        .dword("StandardBias", 0)
        .bin("StandardStart", &date(10, 3))
        .dword("DaylightBias", (-60i32) as u32)
        .bin("DaylightStart", &date(3, 2))
        .dword("ActiveTimeBias", (-120i32) as u32)
        .sz("TimeZoneKeyName", "W. Europe Standard Time");
    let root = key("ROOT", T)
        .child(key("Select", T).dword("Current", 1))
        .child(key("ControlSet001", T).child(key("Control", T).child(zone)));
    hive(&root, (1, 1), "SYSTEM")
}

const DEF: &str = "09_LiveData/Defender";
const RMM: &str = "04_Execution/RemoteAccess";

/// The made-up files where pounce puts them.
fn collection(root: &Path) {
    put(
        root,
        &format!("{DEF}/Support/MPLog-20240701-080000.log"),
        utf16(MPLOG),
    );
    put(root, &format!("{DEF}/MpCmdRun.log"), utf16(MPCMDRUN));
    let ad = format!("{RMM}/AnyDesk");
    put(
        root,
        &format!("{ad}/ProgramData/ad_svc.trace"),
        crlf(AD_SVC),
    );
    put(
        root,
        &format!("{ad}/ProgramData/connection_trace.txt"),
        crlf(AD_CONNECTIONS),
    );
    put(
        root,
        &format!("{ad}/ana/file_transfer_trace.txt"),
        utf16(AD_FILES),
    );
    let tv = format!("{RMM}/TeamViewer");
    put(
        root,
        &format!("{tv}/Program Files/TeamViewer15_Logfile.log"),
        crlf(TV_LOG),
    );
    put(
        root,
        &format!("{tv}/Program Files/Connections_incoming.txt"),
        crlf(TV_IN),
    );
    put(root, &format!("{tv}/ana/Connections.txt"), crlf(TV_OUT));
    let sc = format!("{RMM}/ScreenConnect/Program Files (x86)");
    put(root, &format!("{sc}/User.xml"), crlf(SC_USERS));
    session_db(root, &format!("{sc}/Session.db"));
    put(
        root,
        &format!("{RMM}/ScreenConnect/ScreenConnect Client (0123456789abcdef)/user.config"),
        crlf(SC_CONFIG),
    );
    put(
        root,
        "05_UserData/ana/PSReadLine/ConsoleHost_history.txt",
        crlf(HISTORY),
    );
    put(
        root,
        "04_Execution/IntuneManagementExtension_Logs/AppWorkload.log",
        crlf(INTUNE),
    );
}

/// The events of the file whose path ends in `name`, in file order.
fn events(out: &Path, name: &str) -> Vec<Value> {
    let mut v: Vec<Value> = lines(&out.join("timeline.jsonl"))
        .into_iter()
        .filter(|e| {
            e["source"]["relative_path"]
                .as_str()
                .unwrap()
                .ends_with(name)
        })
        .collect();
    v.sort_by_key(|e| e["locator"]["item"].as_u64());
    v
}

/// Kind and time: UTC to the second, or the status and the local time.
fn told(e: &[Value]) -> Vec<String> {
    e.iter()
        .map(|e| {
            let a = e["source"]["artifact"].as_str().unwrap();
            let t = &e["time"];
            let time = match t["value"].as_str() {
                Some(v) => v[..19].to_string(),
                None => format!(
                    "{} {}",
                    t["status"].as_str().unwrap(),
                    t["local"]["wall_clock"].as_str().map_or("-", |w| &w[..19])
                ),
            };
            format!("{} {time}", e[a]["kind"].as_str().unwrap())
        })
        .collect()
}

fn codes(out: &Path) -> Vec<String> {
    lines(&out.join("errors.jsonl"))
        .iter()
        .map(|e| {
            format!(
                "{} {}",
                e["severity"].as_str().unwrap(),
                e["code"].as_str().unwrap()
            )
        })
        .collect()
}

#[test]
fn a_collection_without_a_time_zone_converts_only_what_the_logs_state() {
    let root = tmp("applogs-collection");
    let inp = root.join("in");
    collection(&inp);
    let before = snapshot(&inp);
    let out = root.join("out");
    let o = run(&inp, &out, &["--bodyfile"]);
    // two damaged lines
    assert_eq!(code(&o), 3, "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(snapshot(&inp), before, "inputs changed");
    assert_eq!(manifest(&out)["verification"]["readback"], "passed");
    assert_eq!(
        codes(&out),
        ["error cmtrace.line", "error mplog.invalid_time"]
    );

    // The header names both clocks: a block's local time is converted.
    let d = events(&out, "MPLog-20240701-080000.log");
    assert_eq!(
        told(&d),
        [
            "log_started 2024-07-01T06:00:00",
            "message 2024-07-01T06:00:01",
            "scan_time 2024-07-01T06:01:00",
            "file_blocked 2024-07-01T06:01:01",
            "detection 2024-07-01T06:01:01",
            "detection_added 2024-07-01T06:01:01",
            "resource_scan 2024-07-01T06:01:02",
            "threat_actions 2024-07-01T06:01:05",
            "message invalid -",
            "log_stopped 2024-07-01T07:00:00",
        ]
    );
    assert_eq!(d[6]["time"]["local"]["utc_offset"], "+02:00");
    // MpCmdRun.log has the local time and nothing else.
    assert_eq!(
        told(&events(&out, "MpCmdRun.log")),
        [
            "mpcmdrun_started local 2024-07-01T08:05:00",
            "mpcmdrun_ended local 2024-07-01T08:05:02",
            "mpcmdrun_started invalid -",
        ]
    );

    let a = events(&out, "ad_svc.trace");
    assert_eq!(a[4]["anydesk_log"]["kind"], "remote_address");
    assert_eq!(a[4]["anydesk_log"]["remote_address"], "198.51.100.7");
    assert_eq!(a[4]["anydesk_log"]["remote_port"], 41314);
    assert_eq!(a[2]["anydesk_log"]["own_address"], "192.0.2.10");
    assert_eq!(a[5]["anydesk_log"]["remote_name"], "bo");
    assert_eq!(
        told(&events(&out, "connection_trace.txt")),
        [
            "incoming_session 2024-07-01T06:10:00",
            "session_rejected 2024-07-01T07:15:00",
            "incoming_session invalid -",
        ]
    );
    let f = events(&out, "file_transfer_trace.txt");
    assert_eq!(f[1]["anydesk_log"]["file"], "tool.zip");
    assert_eq!(f[1]["anydesk_log"]["user"], "ana");

    // TeamViewer: the Start line states the offset for the lines around it.
    assert_eq!(
        told(&events(&out, "TeamViewer15_Logfile.log")),
        [
            "log_started 2024-07-01T05:59:59",
            "program_started 2024-07-01T06:00:00",
            "incoming_session 2024-07-01T06:20:00",
            "authentication 2024-07-01T06:20:01",
            "participant_added 2024-07-01T06:20:02",
        ]
    );
    // the lists are UTC; 31 June keeps its text and is no error
    let c = events(&out, "Connections_incoming.txt");
    assert_eq!(
        told(&c),
        [
            "session_started 2024-07-01T06:20:02",
            "session_ended 2024-07-01T06:35:00",
            "session_started invalid -",
            "session_ended 2024-07-01T06:35:00",
        ]
    );
    assert_eq!(c[2]["time"]["raw"], "31-06-2024 06:20:02");
    assert_eq!(c[0]["teamviewer_log"]["direction"], "incoming");
    let c = events(&out, "/Connections.txt");
    assert_eq!(c[0]["teamviewer_log"]["direction"], "outgoing");
    assert_eq!(c[0]["teamviewer_log"]["connection_type"], "FileTransfer");

    // CMTrace: a bare time is local; "-120" is Windows' bias (two hours
    // ahead of UTC), "+-120" what scripts write (two hours behind).
    let i = events(&out, "AppWorkload.log");
    assert_eq!(
        told(&i),
        [
            "message local 2024-07-01T08:30:00",
            "warning 2024-07-01T06:30:01",
            "error 2024-07-01T10:30:02",
            "message invalid -",
        ]
    );
    assert_eq!(i[1]["cmtrace_log"]["message"], "first line\nsecond line");

    // PSReadLine: no times, a backtick continues a command
    let h = events(&out, "ConsoleHost_history.txt");
    assert_eq!(told(&h), ["command missing -"; 3]);
    assert_eq!(
        h[1]["powershell_history"]["command"],
        "Get-ChildItem \n  C:\\Users"
    );
    assert_eq!(h[2]["powershell_history"]["number"], 3);
    assert_eq!(h[2]["powershell_history"]["user"], "ana");

    assert_eq!(
        told(&events(&out, "Session.db")),
        [
            "command_queued 2024-07-01T06:05:20",
            "command_run 2024-07-01T06:05:21",
            "session_event 2024-07-01T06:05:22",
            "files_run missing -",
            "connected 2024-07-01T06:05:01",
            "disconnected 2024-07-01T06:06:39",
            "session_created 2024-07-01T06:05:00",
        ]
    );
    assert_eq!(
        told(&events(&out, "User.xml")),
        [
            "account_created 2024-01-02T03:04:05",
            "account_last_login 2024-07-01T06:15:00",
            "account missing -",
        ]
    );

    // the analyst rules find them
    let r = fs::read_to_string(out.join("report.md")).unwrap();
    for rule in [
        "execution.defender_scan_record",
        "execution.screenconnect_command",
        "logon.screenconnect_account",
        "lateral_movement.anydesk_session",
        "lateral_movement.teamviewer_session",
        "lateral_movement.screenconnect_session",
        "network.anydesk_file_transfer",
        "powershell.command_history",
    ] {
        assert!(r.contains(rule), "{rule} not in report.md");
    }
    let l2t = fs::read_to_string(out.join("timeline.l2t.csv")).unwrap();
    assert!(l2t.contains("AnyDesk"), "{l2t}");
    let rows: Vec<&str> = l2t.lines().filter(|l| l.contains("MpCmdRun.log")).collect();
    // the invalid one, as "Not a time"; the two local ones are left out
    assert_eq!(rows.len(), 1, "a local time was exported: {rows:?}");
    assert!(rows[0].starts_with("00/00/0000,"), "{rows:?}");
}

#[test]
fn password_hashes_and_tokens_are_named_and_never_written() {
    let root = tmp("applogs-secrets");
    let inp = root.join("in");
    collection(&inp);
    let out = root.join("out");
    run(&inp, &out, &["--bodyfile"]);
    for (name, data) in comparable_outputs(&out) {
        let text = String::from_utf8_lossy(&data);
        for secret in ["MADE-UP-HASH", "MADE-UP-SALT", "MADE-UP-TOKEN"] {
            assert!(!text.contains(secret), "{secret} in {name}");
        }
    }
    let u = events(&out, "User.xml");
    assert_eq!(
        u[0]["screenconnect_config"]["left_out"],
        serde_json::json!(["PasswordHash", "PasswordSalt"])
    );
    let c = events(&out, "user.config");
    assert_eq!(
        c[0]["screenconnect_config"]["left_out"],
        serde_json::json!(["ScreenConnect.UserSettings/AccessToken"])
    );
    assert_eq!(
        c[0]["screenconnect_config"]["settings"]["ScreenConnect.UserSettings/LastHost"],
        "relay.example.net"
    );
}

#[test]
fn the_computers_own_zone_converts_the_rest() {
    let root = tmp("applogs-zone");
    let inp = root.join("in");
    collection(&inp);
    put(&inp, "Windows/System32/config/SYSTEM", berlin_hive());
    let out = root.join("out");
    run(&inp, &out, &[]);
    assert_eq!(
        told(&events(&out, "MpCmdRun.log"))[..2],
        [
            "mpcmdrun_started 2024-07-01T06:05:00",
            "mpcmdrun_ended 2024-07-01T06:05:02",
        ]
    );
    // "+-120" cannot be this computer's clock two hours behind UTC, so the
    // number is read the way that agrees with the zone.
    assert_eq!(
        told(&events(&out, "AppWorkload.log")),
        [
            "message 2024-07-01T06:30:00",
            "warning 2024-07-01T06:30:01",
            "error 2024-07-01T06:30:02",
            "message invalid -",
        ]
    );
    // what a log states itself is not changed by the zone
    assert_eq!(
        told(&events(&out, "TeamViewer15_Logfile.log"))[1],
        "program_started 2024-07-01T06:00:00"
    );
}

#[test]
fn a_zip_gives_the_same_events_as_the_folder() {
    let root = tmp("applogs-zip");
    let inp = root.join("in");
    collection(&inp);
    let entries: Vec<zipw::Entry> = snapshot(&inp)
        .keys()
        .map(|rel| zipw::Entry::new(&rel.replace('\\', "/"), &fs::read(inp.join(rel)).unwrap()))
        .collect();
    fs::write(root.join("in.zip"), zipw::build(&entries)).unwrap();
    let same = ["--evidence-instance", "x"];
    let (a, b) = (root.join("dir"), root.join("zip"));
    run(&inp, &a, &same);
    let o = run(&root.join("in.zip"), &b, &same);
    assert_eq!(code(&o), 3, "{}", String::from_utf8_lossy(&o.stderr));
    let body = |out: &Path| -> Vec<Value> {
        lines(&out.join("timeline.jsonl"))
            .into_iter()
            .map(|e| {
                let a = e["source"]["artifact"].as_str().unwrap();
                serde_json::json!([e["source"]["relative_path"], e["time"], e["locator"], e[a]])
            })
            .collect()
    };
    let (a, b) = (body(&a), body(&b));
    assert_eq!(a.len(), 54);
    assert_eq!(a, b);
}

#[test]
fn renamed_cut_empty_and_wrong_files() {
    let root = tmp("applogs-damage");
    let inp = root.join("in");
    let mplog = utf16(MPLOG);
    // in the middle of the resource scan and of a UTF-16 unit
    let at = "Threat Name"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect::<Vec<u8>>();
    let cut = mplog.windows(at.len()).position(|w| w == at).unwrap() + 7;
    put(&inp, "cut/MPLog-20240702-080000.log", &mplog[..cut]);
    put(&inp, "empty/MPLog-20240703-080000.log", b"");
    put(
        &inp,
        "wrong/MPDetection-20240703-080000.log",
        b"not a log\r\n",
    );
    put(&inp, "wrong/ad.trace", (0..=255u8).collect::<Vec<_>>());
    put(&inp, "wrong/User.xml", b"<other><User/></other>");
    put(&inp, "renamed/defender.txt", &mplog);
    put(&inp, "renamed/anydesk-copy.log", crlf(AD_SVC));
    put(&inp, "renamed/tv.bak", crlf(TV_LOG));
    put(&inp, "renamed/ime-copy.txt", crlf(INTUNE));
    // the name the older DFIR collector gives a history
    put(
        &inp,
        "05_UserData/ana/PSReadLine_history.txt",
        crlf(HISTORY),
    );
    let out = root.join("out");
    let o = run(&inp, &out, &[]);
    assert_eq!(code(&o), 3, "{}", String::from_utf8_lossy(&o.stderr));
    let m = manifest(&out);
    for (rel, disposition) in [
        ("cut/MPLog-20240702-080000.log", "parsed_with_events"),
        ("empty/MPLog-20240703-080000.log", "parsed_no_events"),
        ("renamed/anydesk-copy.log", "parsed_with_events"),
        ("renamed/defender.txt", "partial"),
        ("renamed/ime-copy.txt", "partial"),
        ("renamed/tv.bak", "parsed_with_events"),
        ("wrong/MPDetection-20240703-080000.log", "unsupported"),
        ("wrong/User.xml", "unsupported"),
        ("wrong/ad.trace", "unsupported"),
    ] {
        assert_eq!(disposition_of(&m, rel), disposition, "{rel}");
    }
    // everything before the cut, the last block marked, the half unit told
    let c = events(&out, "MPLog-20240702-080000.log");
    assert_eq!(c.len(), 7);
    assert_eq!(c[6]["defender_log"]["kind"], "resource_scan");
    assert!(c[6]["notes"][0]
        .as_str()
        .unwrap()
        .contains("no \"End Scan\" line"));
    assert!(codes(&out).contains(&"warning text.invalid_encoding".to_string()));
    let h = events(&out, "PSReadLine_history.txt");
    assert_eq!(h.len(), 3);
    assert_eq!(h[0]["powershell_history"]["user"], "ana");
    assert!(h[0]["powershell_history"]["host"].is_null());
    // the content decides, not the name
    let r = events(&out, "renamed/defender.txt");
    assert_eq!(r.len(), 10);
    assert_eq!(r[0]["source"]["artifact"], "defender_log");
}

/// Newer Defender versions write no `Z`, and a log can lack the header that
/// would settle it. A command line keeps its own line ends.
#[test]
fn a_defender_log_without_zone_and_header() {
    let root = tmp("applogs-no-zone");
    let (inp, out) = (root.join("in"), root.join("out"));
    let rel = format!("{DEF}/Support/MPLog-20260701-080000.log");
    put(&inp, &rel, utf16(MPLOG_NO_ZONE));
    // under a header whose local time the lines go on from, they are local
    let local = MPLOG
        .replace("2024-07-01T06:", "2024-07-01T08:")
        .replace("Z ", " ");
    put(&inp, "local/MPLog-20240704-080000.log", utf16(&local));
    let o = run(&inp, &out, &[]);
    assert_eq!(code(&o), 3, "{}", String::from_utf8_lossy(&o.stderr));
    let d = events(&out, "MPLog-20260701-080000.log");
    assert_eq!(
        told(&d),
        [
            "scan_time 2026-07-01T06:00:01",
            "command_line_lowfi 2026-07-01T06:00:02",
            "message 2026-07-01T06:00:02",
            "command_line_lowfi 2026-07-01T06:00:03",
            "message 2026-07-01T06:00:03",
            "command_line_lowfi 2026-07-01T06:00:04",
            "memory_scan 2026-07-01T06:00:05",
        ]
    );
    assert!(d[0]["notes"][0].as_str().unwrap().contains("read as UTC"));
    assert_eq!(d[1]["locator"]["lines"], 6);
    let c = d[1]["defender_log"]["command_line"].as_str().unwrap();
    assert!(c.ends_with("    'made up'\n\n}\nGet-Made x\")"), "{c}");
    assert_eq!(d[2]["defender_log"]["text"], "a line without a time");
    assert_eq!(d[2]["time"]["field"], "mplog.time_above");
    assert_eq!(
        d[3]["locator"]
            .get("lines")
            .and_then(|n| n.as_u64())
            .unwrap_or(1),
        1
    );
    // cut: it goes on to the next entry, whose label is not part of it
    assert_eq!(
        d[5]["defender_log"]["command_line"],
        "C:\\Windows\\System32\\cmd.exe(cmd /c echo one\necho two"
    );
    assert_eq!(d[6]["defender_log"]["section"], "Engine");
    let l = events(&out, "MPLog-20240704-080000.log");
    assert_eq!(
        told(&l)[1..3],
        [
            "message 2024-07-01T06:00:01",
            "scan_time 2024-07-01T06:01:00"
        ]
    );
    assert_eq!(l[1]["time"]["local"]["utc_offset"], "+02:00");
}
