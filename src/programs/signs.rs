//! Finds the signs that a program ran in a timeline event. The table of
//! sources is in docs/programs.md.

use serde_json::Value;
use sha2::{Digest, Sha256};

use super::identity::{base, first_word, identify, plain_linux_path, prefetch_name, Kind, Plain};
use crate::timefmt::parse_utc;

/// A program that ran, from one record.
#[derive(Default)]
pub struct Sign {
    pub source: &'static str,
    /// The time is the start of the process.
    pub start: bool,
    pub ticks: Option<i64>,
    pub id: Option<(Kind, String)>,
    /// The name is cut to what Prefetch keeps.
    pub cut_name: bool,
    /// The program as the record has it.
    pub written: String,
    pub pid: Option<u32>,
    pub computer: Option<String>,
    pub user: Option<String>,
    pub command_line: Option<String>,
    pub parent: Option<String>,
    pub hashes: Vec<String>,
    /// The artifact's own run counter, and what it counts.
    pub run_count: Option<(String, u64)>,
    /// What makes two records at the same time copies of each other.
    pub same: Vec<String>,
    /// Such records are copies only when they are in different files.
    pub across_files: bool,
}

/// A file that Amcache or ShimCache lists: not a sign.
pub struct Listed {
    pub source: &'static str,
    pub key: String,
    pub value: Option<String>,
}

#[derive(Default)]
pub struct Found {
    pub signs: Vec<Sign>,
    pub listed: Option<Listed>,
    /// The path of a Prefetch file's program, as a key and as written. Only
    /// the event of its latest run has the list of loaded files.
    pub prefetch_path: Option<(String, String)>,
    /// Sources whose record names no program.
    pub not_used: Vec<&'static str>,
}

/// The hash that identifies a record among those with the same time.
pub fn identity_hash(s: &Sign) -> [u8; 16] {
    let mut h = Sha256::new();
    for part in std::iter::once(s.source).chain(s.same.iter().map(String::as_str)) {
        h.update((part.len() as u64).to_le_bytes());
        h.update(part);
    }
    let mut out = [0; 16];
    out.copy_from_slice(&h.finalize()[..16]);
    out
}

fn text(v: &Value) -> Option<String> {
    v.as_str()
        .filter(|s| !s.is_empty() && *s != "-")
        .map(Into::into)
}

/// A field as text for `Sign::same`.
fn raw(v: &Value) -> String {
    match v {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        v => v.to_string(),
    }
}

/// A process ID, as a number or as text, decimal or with `0x`.
fn pid(v: &Value) -> Option<u32> {
    if let Some(n) = v.as_u64() {
        return n.try_into().ok();
    }
    let s = v.as_str()?;
    match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        Some(h) => u32::from_str_radix(h, 16).ok(),
        None => s.parse().ok(),
    }
}

fn hex(s: &str) -> Option<u64> {
    let s = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    u64::from_str_radix(s, 16).ok()
}

fn account(domain: Option<String>, name: Option<String>) -> Option<String> {
    let name = name?;
    Some(match domain {
        Some(d) => format!(r"{d}\{name}"),
        None => name,
    })
}

impl Found {
    /// Adds a sign unless its text names no program.
    fn add(&mut self, written: &str, profile: Option<&str>, plain: Plain, s: Sign) {
        self.add_as(identify(written, profile, plain), written, s);
    }

    /// Adds a sign when its text is a path.
    fn add_path(&mut self, written: &str, s: Sign) {
        let id = identify(written, None, Plain::Name).filter(|(k, _)| *k == Kind::Path);
        self.add_as(id, written, s);
    }

    fn add_as(&mut self, id: Option<(Kind, String)>, written: &str, mut s: Sign) {
        // a shortcut is not the program it starts
        let id = id.filter(|(_, k)| !k.ends_with(".lnk"));
        if id.is_none() {
            self.not_used.push(s.source);
            return;
        }
        s.id = id;
        s.written = written
            .trim_matches(|c: char| c == '"' || c.is_whitespace())
            .into();
        // without a time there is no start to put it at
        s.start &= s.ticks.is_some();
        self.signs.push(s);
    }

    /// Adds the program of a command run on Linux.
    fn add_command(&mut self, command: &Value, mut s: Sign) {
        let Some(c) = text(command) else { return };
        let word = first_word(&c);
        let id = identify(word, None, Plain::Name).filter(|_| plain_linux_path(word));
        s.command_line = Some(c.clone());
        self.add_as(id, word, s);
    }
}

/// The signs in one event. `artifact` is the event's.
pub fn find(artifact: &[u8], v: &Value) -> Found {
    let mut f = Found::default();
    let t = v["time"]["filetime"]
        .as_i64()
        .filter(|_| v["time"]["status"] == "valid");
    match artifact {
        b"evtx" => event_log(&v["event"], t, &mut f),
        b"prefetch" => prefetch(&v["prefetch"], t, &mut f),
        b"registry_hive" => registry(&v["registry"], t, &mut f),
        b"pca" => {
            let b = &v["pca"];
            if let (true, Some(p)) = (b["kind"] == "app_launch", text(&b["path"])) {
                let s = Sign {
                    source: "pca_app_launch",
                    start: true,
                    ticks: t,
                    same: vec![p.clone()],
                    across_files: true,
                    ..Sign::default()
                };
                f.add(&p, None, Plain::Name, s);
            }
        }
        b"srum" => srum(&v["srum"], t, &mut f),
        b"scheduled_task" => {
            let b = &v["scheduled_task"];
            if let (true, Some(p), true) = (
                b["kind"] == "last_run",
                text(&b["application"]),
                t.is_some(),
            ) {
                let s = Sign {
                    source: "task_job_last_run",
                    start: true,
                    ticks: t,
                    command_line: text(&b["parameters"]).map(|a| format!("{p} {a}")),
                    same: vec![p.clone(), raw(&b["parameters"])],
                    ..Sign::default()
                };
                f.add(&p, None, Plain::Name, s);
            }
        }
        b"defender_log" => defender(&v["defender_log"], t, &mut f),
        b"powershell_transcript" => {
            let b = &v["powershell_transcript"];
            if let (true, Some(c)) = (
                b["kind"] == "transcript_start",
                text(&b["host_application"]),
            ) {
                let s = Sign {
                    source: "powershell_transcript",
                    ticks: t,
                    pid: pid(&b["process_id"]),
                    computer: text(&b["machine"])
                        .map(|m| m.split(" (").next().unwrap_or("").to_string()),
                    user: text(&b["username"]),
                    command_line: Some(c.clone()),
                    same: vec![c.clone(), raw(&b["process_id"]), raw(&b["machine"])],
                    across_files: true,
                    ..Sign::default()
                };
                f.add(first_word(&c), None, Plain::Name, s);
            }
        }
        b"windows_timeline" => {
            let b = &v["windows_timeline"];
            let shown = matches!(b["ActivityType"].as_i64(), Some(5 | 6));
            if let (true, Some(a)) = (
                shown && b["kind"] == "activity_started",
                text(&b["application"]),
            ) {
                let s = Sign {
                    source: "windows_timeline",
                    ticks: t,
                    same: vec![raw(&b["Id"])],
                    ..Sign::default()
                };
                f.add(&a, None, Plain::AppId, s);
            }
        }
        b"windows_app_permissions" => permission_history(&v["windows_app_permissions"], t, &mut f),
        b"windows_event_transcript" => interactivity(&v["windows_event_transcript"], t, &mut f),
        b"windows_error_report" => error_report(&v["windows_error_report"], t, &mut f),
        b"windows_recall" => recall(&v["windows_recall"], t, &mut f),
        b"etl" => kernel_trace(&v["etl"], t, &mut f),
        b"live_data" => live(&v["live_data"], t, &mut f),
        b"linux_audit" => audit(&v["linux_audit"], t, &mut f),
        b"linux_syslog" => {
            let b = &v["linux_syslog"];
            let s = Sign {
                computer: text(&b["host"]),
                same: vec![raw(&b["host"]), raw(&b["pid"]), raw(&b["message"])],
                across_files: true,
                ..Sign::default()
            };
            linux_command(&b["parsed"], t, ["syslog_sudo", "syslog_cron"], s, &mut f);
        }
        b"systemd_journal" => journal(&v["systemd_journal"], t, &mut f),
        _ => {}
    }
    f
}

fn event_log(e: &Value, t: Option<i64>, f: &mut Found) {
    let provider = e["provider"].as_str().unwrap_or("");
    let id = e["event_id"].as_str().unwrap_or("");
    let payload = e["payload"].as_array().map_or(&[][..], |p| p);
    let null = Value::Null;
    let get = |name: &str| {
        payload
            .iter()
            .find(|p| p["name"] == name)
            .map_or(&null, |p| &p["value"])
    };
    let sign = |source: &'static str, start: bool, process: &Value, program: &str| Sign {
        source,
        start,
        ticks: t,
        pid: pid(process),
        computer: text(&e["computer"]),
        same: vec![
            raw(&e["computer"]),
            raw(&e["channel"]),
            id.into(),
            raw(&e["event_record_id"]),
            raw(process),
            program.into(),
        ],
        ..Sign::default()
    };
    match (provider, id) {
        ("Microsoft-Windows-Security-Auditing", "4688") => {
            let parent = text(get("ParentProcessName"));
            if let Some(p) = text(get("NewProcessName")) {
                let who = |d: &str, n: &str| account(text(get(d)), text(get(n)));
                let s = Sign {
                    user: who("TargetDomainName", "TargetUserName")
                        .or_else(|| who("SubjectDomainName", "SubjectUserName")),
                    command_line: text(get("CommandLine")),
                    parent: parent.clone(),
                    ..sign("security_4688", true, get("NewProcessId"), &p)
                };
                f.add_path(&p, s);
            }
            if let Some(p) = parent {
                let s = sign("security_4688_parent", false, get("ProcessId"), &p);
                f.add_path(&p, s);
            }
        }
        ("Microsoft-Windows-Security-Auditing", _) => {
            let wfp = if get("ProcessId").is_null() {
                "ProcessID"
            } else {
                "ProcessId"
            };
            for (name, process) in [
                ("ProcessName", "ProcessId"),
                ("CallerProcessName", "CallerProcessId"),
                ("Application", wfp),
                ("TargetProcessName", "TargetProcessId"),
            ] {
                if let Some(p) = text(get(name)) {
                    f.add_path(&p, sign("security_event", false, get(process), &p));
                }
            }
        }
        ("Microsoft-Windows-Sysmon", "1") => {
            let parent = text(get("ParentImage"));
            if let Some(p) = text(get("Image")) {
                let s = Sign {
                    user: text(get("User")),
                    command_line: text(get("CommandLine")),
                    parent: parent.clone(),
                    hashes: get("Hashes")
                        .as_str()
                        .unwrap_or("")
                        .split(',')
                        .filter_map(|h| h.split_once('='))
                        .map(|(a, h)| format!("{}:{}", a.to_lowercase(), h.to_lowercase()))
                        .collect(),
                    ..sign("sysmon_1", true, get("ProcessId"), &p)
                };
                f.add_path(&p, s);
            }
            if let Some(p) = parent {
                f.add_path(
                    &p,
                    sign("sysmon_1_parent", false, get("ParentProcessId"), &p),
                );
            }
        }
        ("Microsoft-Windows-Sysmon", _) => {
            for (name, process) in [
                ("Image", "ProcessId"),
                ("SourceImage", "SourceProcessId"),
                ("TargetImage", "TargetProcessId"),
            ] {
                if let Some(p) = text(get(name)) {
                    f.add_path(&p, sign("sysmon_event", false, get(process), &p));
                }
            }
        }
        ("Application Error", "1000") => {
            let at = |i: usize| payload.get(i).map_or(&null, |p| &p["value"]);
            let Some(p) = text(at(10)).or_else(|| text(at(0))) else {
                return;
            };
            let began = at(9)
                .as_str()
                .and_then(hex)
                .and_then(|n| i64::try_from(n).ok())
                .filter(|n| *n > 0 && t.is_none_or(|t| *n <= t));
            let mut s = sign("application_error", began.is_some(), &null, &p);
            s.same[4] = raw(at(8));
            s.pid = at(8)
                .as_str()
                .and_then(hex)
                .and_then(|n| u32::try_from(n).ok());
            s.ticks = began.or(t);
            f.add(&p, None, Plain::Name, s);
        }
        ("Microsoft-Windows-TaskScheduler", "129") => {
            if let Some(p) = text(get("Path")) {
                f.add_action(&p, sign("task_scheduler_129", true, get("ProcessID"), &p));
            }
        }
        ("Microsoft-Windows-TaskScheduler", "200") => {
            if let Some(p) = text(get("ActionName")) {
                f.add_action(&p, sign("task_scheduler_200", true, &null, &p));
            }
        }
        _ => {}
    }
}

impl Found {
    /// Adds a task's action when it is a program and not a COM handler.
    fn add_action(&mut self, action: &str, s: Sign) {
        let id = identify(action, None, Plain::Name)
            .filter(|(k, n)| *k == Kind::Path || (*k == Kind::Name && n.ends_with(".exe")));
        self.add_as(id, action, s);
    }
}

fn prefetch(b: &Value, t: Option<i64>, f: &mut Found) {
    let (true, Some(name)) = (b["kind"] == "run", text(&b["executable"])) else {
        return;
    };
    let upper = name.to_uppercase();
    let mut paths: Vec<(String, &str)> = Vec::new();
    for p in b["loaded_files"].as_array().into_iter().flatten() {
        let Some(p) = p["path"].as_str() else {
            continue;
        };
        if prefetch_name(base(p)) != upper {
            continue;
        }
        if let Some((Kind::Path, k)) = identify(p, None, Plain::Name) {
            if !paths.iter().any(|x| x.0 == k) {
                paths.push((k, p));
            }
        }
    }
    if let [(k, p)] = &paths[..] {
        f.prefetch_path = Some((k.clone(), (*p).into()));
    }
    let s = Sign {
        source: "prefetch",
        start: true,
        // the path is put in when all events of the file are read
        cut_name: true,
        ticks: t,
        same: vec![name.clone(), raw(&b["prefetch_hash"])],
        run_count: b["run_count"]
            .as_u64()
            .map(|n| (format!("{name}-{}", raw(&b["prefetch_hash"])), n)),
        ..Sign::default()
    };
    f.add_as(Some((Kind::Name, name.to_lowercase())), &name, s);
}

/// The user of a hive: its folder's name.
fn hive_user(hive: &str) -> Option<&str> {
    hive.strip_suffix(r"\ntuser.dat")
        .map(base)
        .filter(|u| !u.is_empty())
}

fn registry(r: &Value, t: Option<i64>, f: &mut Found) {
    let p = &r["parsed"];
    match r["event_type"].as_str() {
        Some("userassist_entry") => {
            let count = p["run_count"].as_u64().unwrap_or(0);
            let Some(name) = text(&p["name"]) else { return };
            if count == 0 {
                return;
            }
            // Windows XP writes what was started how: UEME_RUNPATH:<path>
            let written = match name.strip_prefix("UEME_RUNPATH:") {
                Some(path) => path.to_string(),
                None if name.starts_with("UEME_") => return,
                // a known folder without a default path leaves only `\x.exe`
                None => text(&p["name_with_known_folder_path"])
                    .filter(|p| !p.starts_with('\\'))
                    .unwrap_or_else(|| name.clone()),
            };
            let hive = raw(&r["hive_file_name"]).to_lowercase();
            let user = hive_user(&hive);
            let profile = hive
                .strip_suffix(r"\ntuser.dat")
                .and_then(|h| h.rsplit_once(r"\users\"))
                .filter(|(_, u)| !u.is_empty() && !u.contains('\\'))
                .map(|(_, u)| format!(r"\users\{u}"));
            let s = Sign {
                source: "userassist",
                start: true,
                ticks: t,
                user: user.map(Into::into),
                run_count: Some((
                    match user {
                        Some(u) => format!("{u}: {written}"),
                        None => written.clone(),
                    },
                    count,
                )),
                same: vec![hive.clone(), raw(&p["guid"]), name, count.to_string()],
                ..Sign::default()
            };
            f.add(&written, profile.as_deref(), Plain::AppId, s);
        }
        Some("bam_entry") => {
            let Some(path) = text(&p["path"]) else { return };
            let s = Sign {
                source: "bam",
                ticks: t,
                user: text(&p["sid"]),
                same: vec![raw(&p["sid"]), path.clone()],
                ..Sign::default()
            };
            f.add(&path, None, Plain::AppId, s);
        }
        Some("app_permission_use") => {
            let hive = raw(&r["hive_file_name"]).to_lowercase();
            // without a time the permission was not used, or is still in use
            let Some(app) = t.and_then(|_| permission_program(p)) else {
                return;
            };
            let s = Sign {
                source: "app_permission_registry",
                ticks: t,
                user: hive_user(&hive).map(Into::into),
                same: vec![hive.clone(), raw(&r["key_path"]), raw(&r["value_name"])],
                ..Sign::default()
            };
            f.add(&app, None, Plain::Name, s);
        }
        Some(kind @ ("amcache_file" | "appcompatcache_entry")) => {
            let Some(path) = p["path"].as_str() else {
                return;
            };
            if let Some((Kind::Path, key)) = identify(path, None, Plain::Name) {
                f.listed = Some(if kind == "amcache_file" {
                    Listed {
                        source: "amcache",
                        key,
                        value: text(&p["sha1"]).map(|s| s.to_lowercase()),
                    }
                } else {
                    Listed {
                        source: "shimcache",
                        key,
                        value: text(&p["file_modification_time"]["value"]),
                    }
                });
            }
        }
        _ => {}
    }
}

/// The program that used a permission: a path, or a package.
fn permission_program(b: &Value) -> Option<String> {
    text(&b["path"]).or_else(|| text(&b["package_family_name"]))
}

fn permission_history(b: &Value, t: Option<i64>, f: &mut Found) {
    if b["kind"] != "permission_use_started" && b["kind"] != "permission_use_stopped" {
        return;
    }
    let Some(app) = t.and_then(|_| permission_program(b)) else {
        return;
    };
    let s = Sign {
        source: "app_permission_database",
        ticks: t,
        user: text(&b["user_sid"]),
        hashes: sha1(&b["sha1"]),
        same: vec![
            raw(&b["kind"]),
            raw(&b["user_sid"]),
            raw(&b["capability"]),
            app.clone(),
        ],
        ..Sign::default()
    };
    // `ID 9` stands for a text that is gone
    let id =
        identify(&app, None, Plain::Name).filter(|(k, _)| matches!(k, Kind::Path | Kind::Package));
    f.add_as(id, &app, s);
}

/// The SHA-1 of a program's file ID, unless it is the placeholder Windows
/// gives files it did not hash.
fn sha1(v: &Value) -> Vec<String> {
    text(v)
        .filter(|h| *h != format!("11{}", "0".repeat(38)))
        .map(|h| format!("sha1:{}", h.to_lowercase()))
        .into_iter()
        .collect()
}

/// The process ID and start time in an application session ID,
/// `<process ID>-<session>-<boot>-<start, a FILETIME's bytes in order>`.
fn session(v: &Value) -> Option<(u32, i64)> {
    let parts: Vec<&str> = v.as_str()?.split('-').collect();
    let [process, session, boot, high, low] = parts[..] else {
        return None;
    };
    let lengths = [8, 4, 4, 4, 12];
    if ![process, session, boot, high, low]
        .iter()
        .zip(lengths)
        .all(|(p, n)| p.len() == n && p.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return None;
    }
    let start = u64::from_str_radix(&format!("{high}{low}"), 16).ok()?;
    Some((
        u32::from_str_radix(process, 16).ok()?,
        i64::try_from(start.swap_bytes()).ok()?,
    ))
}

/// A sign at the start time of its session ID when the record is not older.
fn from_session(source: &'static str, id: &Value, t: Option<i64>) -> Sign {
    let session = session(id);
    let began = session
        .map(|s| s.1)
        .filter(|n| *n > 0 && t.is_none_or(|t| *n <= t));
    Sign {
        source,
        start: began.is_some(),
        ticks: began.or(t),
        pid: session.map(|s| s.0),
        ..Sign::default()
    }
}

fn interactivity(b: &Value, t: Option<i64>, f: &mut Found) {
    if b["event_name"] != "Win32kTraceLogging.AppInteractivitySummary" {
        return;
    }
    let app = &b["application"];
    let Some(name) = text(&app["file_name"]).or_else(|| text(&app["package"])) else {
        return;
    };
    let id = &b["payload"]["data"]["AppSessionId"];
    let s = Sign {
        user: text(&b["user_sid"]),
        hashes: sha1(&app["sha1"]),
        same: vec![raw(&b["user_sid"]), raw(id), name.clone()],
        ..from_session("app_interactivity", id, t)
    };
    f.add(&name, None, Plain::Name, s);
}

fn error_report(b: &Value, t: Option<i64>, f: &mut Found) {
    if b["kind"] != "error_report" {
        return;
    }
    let target = &b["target"];
    let named = text(&target["file_name"]).or_else(|| text(&target["package"]));
    let path = text(&b["app_path"])
        .and_then(|p| identify(&p, None, Plain::Name).map(|id| (id, p)))
        .filter(|(id, _)| id.0 == Kind::Path);
    if named.is_none() && text(&b["app_path"]).is_none() {
        return;
    }
    let mut s = Sign {
        user: text(&b["user"]),
        same: vec![raw(&b["report_id"]), raw(&b["app_path"])],
        ..from_session("error_report", &b["app_session_guid"], t)
    };
    match path {
        Some((id, p)) => {
            // the hash is of the target, which is the program at the path when the names agree
            if named.is_some_and(|n| n.to_lowercase() == base(&id.1)) {
                s.hashes = sha1(&target["sha1"]);
            }
            f.add_as(Some(id), &p, s);
        }
        None => {
            s.hashes = sha1(&target["sha1"]);
            let n = named.unwrap_or_default();
            f.add(&n, None, Plain::Name, s);
        }
    }
}

fn recall(b: &Value, t: Option<i64>, f: &mut Found) {
    let user = text(&b["profile"]["user"]);
    if b["kind"] == "window_event" {
        let Some(p) = text(&b["app_path"]) else {
            return;
        };
        let s = Sign {
            source: "recall_window",
            ticks: t,
            same: vec![raw(&b["id"]), raw(&b["event"]), p.clone()],
            user,
            ..Sign::default()
        };
        f.add(&p, None, Plain::AppId, s);
    } else if b["kind"] == "app_dwell_time" {
        let Some(app) = text(&b["app_id"]) else {
            return;
        };
        let s = Sign {
            source: "recall_dwell_time",
            ticks: t,
            same: vec![app.clone()],
            user,
            ..Sign::default()
        };
        f.add(&app, None, Plain::AppId, s);
    }
}

fn srum(b: &Value, t: Option<i64>, f: &mut Found) {
    let source = match b["kind"].as_str() {
        Some("app_resource_usage") => "srum_app_resource_usage",
        Some("network_usage") => "srum_network_usage",
        Some("app_timeline") => "srum_app_timeline",
        _ => return,
    };
    if b["event"] != "recorded" || !matches!(b["app_id_type"].as_i64(), Some(0 | 2)) {
        return;
    }
    let Some(app) = text(&b["app"]) else { return };
    let s = Sign {
        source,
        ticks: t,
        user: text(&b["user_sid"]),
        same: vec![raw(&b["auto_inc_id"]), app.clone(), raw(&b["user_sid"])],
        ..Sign::default()
    };
    if let Some(rest) = app.strip_prefix("!!") {
        let name = rest.split('!').next().unwrap_or("").to_lowercase();
        let id = (!name.is_empty()).then_some((Kind::Name, name));
        return f.add_as(id, &app, s);
    }
    let cut = app
        .ends_with(']')
        .then(|| app.find(" ["))
        .flatten()
        .filter(|_| app.contains('\\'));
    f.add(&app[..cut.unwrap_or(app.len())], None, Plain::Name, s);
}

fn defender(b: &Value, t: Option<i64>, f: &mut Found) {
    if b["kind"] == "scan_time" {
        if let Some(p) = text(&b["process"]) {
            let s = Sign {
                source: "defender_scan_time",
                ticks: t,
                pid: pid(&b["pid"]),
                same: vec![p.clone(), raw(&b["pid"]), raw(&b["text"])],
                across_files: true,
                ..Sign::default()
            };
            f.add(&p, None, Plain::Name, s);
        }
    } else if b["kind"] == "behavior_telemetry" {
        if let Some(p) = text(&b["image_path"]) {
            let began = b["process_creation_time"]
                .as_str()
                .and_then(|s| parse_utc(s).ok());
            let s = Sign {
                source: "defender_behavior",
                start: began.is_some(),
                ticks: began.or(t),
                pid: pid(&b["pid"]),
                same: [
                    "image_path",
                    "pid",
                    "guid",
                    "signature_id",
                    "process_creation_time",
                ]
                .iter()
                .map(|k| raw(&b[*k]))
                .collect(),
                across_files: true,
                ..Sign::default()
            };
            f.add(&p, None, Plain::Name, s);
        }
    }
}

fn kernel_trace(b: &Value, t: Option<i64>, f: &mut Found) {
    let start = b["event_name"] == "Process/Start";
    let seen = matches!(
        b["event_name"].as_str(),
        Some("Process/DCStart" | "Process/DCEnd" | "Process/End")
    );
    if b["kind"] != "kernel_event" || !(start || seen) {
        return;
    }
    let null = Value::Null;
    let get = |name: &str| {
        b["fields"]
            .as_array()
            .and_then(|a| a.iter().find(|x| x["name"] == name))
            .map_or(&null, |x| &x["value"])
    };
    let id = pid(get("ProcessId"));
    let (Some(name), true) = (text(get("ImageFileName")), id != Some(0)) else {
        return;
    };
    let command = text(get("CommandLine"));
    let path = command
        .as_deref()
        .map(first_word)
        .filter(|w| base(w).to_lowercase() == name.to_lowercase())
        .filter(|w| matches!(identify(w, None, Plain::Name), Some((Kind::Path, _))))
        .map(String::from);
    let s = Sign {
        source: if start {
            "etl_process_start"
        } else {
            "etl_process_seen"
        },
        start,
        ticks: t,
        pid: id,
        user: text(get("UserSID")),
        command_line: command,
        same: vec![
            raw(get("UniqueProcessKey")),
            raw(get("ProcessId")),
            name.clone(),
        ],
        ..Sign::default()
    };
    f.add(&path.unwrap_or(name), None, Plain::Name, s);
}

fn live(b: &Value, t: Option<i64>, f: &mut Found) {
    let start = b["kind"] == "process_started";
    if b["list"] != "process" || !(start || b["kind"] == "seen") {
        return;
    }
    let r = &b["record"];
    let Some(p) = text(&r["image_path"]).or_else(|| text(&r["name"])) else {
        return;
    };
    if r["kernel_thread"] == true {
        return;
    }
    let s = Sign {
        source: if start {
            "live_process"
        } else {
            "live_process_seen"
        },
        start,
        ticks: t,
        pid: pid(&r["pid"]),
        computer: text(&b["host"]),
        user: text(&r["user"]["name"]).or_else(|| text(&r["user"]["sid"])),
        command_line: text(&r["command_line"]),
        parent: text(&r["parent"]["name"]),
        hashes: text(&r["image_sha256"])
            .map(|h| format!("sha256:{}", h.to_lowercase()))
            .into_iter()
            .collect(),
        same: vec![raw(&b["host"]), raw(&r["pid"]), raw(&r["name"])],
        ..Sign::default()
    };
    f.add(&p, None, Plain::Name, s);
}

fn audit(b: &Value, t: Option<i64>, f: &mut Found) {
    let sign = |source: &'static str, start: bool, program: &str| Sign {
        source,
        start,
        ticks: t,
        pid: pid(&b["pid"]),
        user: text(&b["user"]),
        same: vec![raw(&b["serial"]), raw(&b["pid"]), program.into()],
        ..Sign::default()
    };
    let exe = text(&b["exe"]);
    if b["kind"] == "program_executed" {
        if let (Some(p), true) = (&exe, b["success"] != "no") {
            let s = Sign {
                command_line: text(&b["command"]),
                ..sign("audit_exec", true, p)
            };
            f.add_path(p, s);
        }
        return;
    }
    if b["kind"] == "sudo_command" && b["result"] != "failed" {
        let s = Sign {
            // the record has the process ID of sudo itself
            pid: None,
            user: None,
            ..sign("audit_sudo", true, &raw(&b["command"]))
        };
        f.add_command(&b["command"], s);
    }
    if let (Some(p), true) = (&exe, !b["pid"].is_null()) {
        f.add_path(p, sign("audit_event", false, p));
    }
}

/// A command that sudo, pkexec or cron logged.
fn linux_command(
    parsed: &Value,
    t: Option<i64>,
    [sudo, cron]: [&'static str; 2],
    s: Sign,
    f: &mut Found,
) {
    let (source, user) = match parsed["action"].as_str() {
        Some("sudo_command" | "pkexec_command") => (sudo, &parsed["target_user"]),
        Some("cron_command") => (cron, &parsed["user"]),
        _ => return,
    };
    let s = Sign {
        source,
        start: true,
        ticks: t,
        user: text(user),
        ..s
    };
    f.add_command(&parsed["command"], s);
}

fn journal(b: &Value, t: Option<i64>, f: &mut Found) {
    let fields = &b["fields"];
    let sign = || Sign {
        computer: text(&fields["_HOSTNAME"]),
        same: vec![
            raw(&b["boot_id"]),
            raw(&b["monotonic_us"]),
            raw(&b["xor_hash"]),
        ],
        ..Sign::default()
    };
    linux_command(&b["parsed"], t, ["journal_sudo", "journal_cron"], sign(), f);
    if let Some(p) = text(&fields["_EXE"]) {
        let s = Sign {
            source: "journal_exe",
            ticks: t,
            pid: pid(&fields["_PID"]),
            ..sign()
        };
        f.add_path(&p, s);
    }
}
