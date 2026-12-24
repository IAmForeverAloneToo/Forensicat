//! Live data: what a running system reported about itself when it was
//! collected (processes, sockets, services and so on), in the format of
//! docs/live-data-format.md. The records' types and the line reader are
//! `forensicat_core::live`; this module puts them on the timeline and
//! [`join`] ties each running process to the records that other artifacts
//! keep of it. See docs/live-data.md.
//!
//! A record that has a time of its own (a process's start, a socket's
//! opening, a key's last write) is an event at that time. Every other record
//! is an event at the time the list was read, of kind `seen`. A list this
//! code does not know by name is handled as the second kind, so nothing in a
//! newer list is left out.

pub mod join;

use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io::{self, BufReader, Read};
use std::path::Path;

use forensicat_core::live::{is_live_data, Header, Item, List, Reader};
use serde_json::{json, Map, Value};

use crate::artifacts::{Emitter, Stats};
use crate::evtx_source::Sink;
use crate::model::{Severity, SourceRef};
use crate::timefmt::{ticks_from_timestamp, TimeField, TimeStatus, FILETIME_UNIX_DIFF_TICKS};

pub const ARTIFACT: &str = "live_data";
pub const DECODER: &str = "Forensicat live data reader (crates/forensicat-core/src/live.rs)";
pub const DECODER_SOURCE: &str = "this repository";

/// Errors of one kind that get a line of their own; the rest are counted.
const MAX_PER_CODE: u64 = 100;
/// Text kept in memory per file for the joins. A real process list needs
/// well under 1 MiB.
const KEEP_BYTES: usize = 64 << 20;

/// Whether the file starts with a live-data header.
pub fn has_header(path: &Path) -> bool {
    let mut head = [0u8; 64];
    let mut n = 0;
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    while n < head.len() {
        match f.read(&mut head[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(_) => return false,
        }
    }
    is_live_data(&head[..n])
}

/// `09_LiveData/live/<list>.jsonl`, where the collectors put these files. A
/// file there without a readable header is reported, not passed over.
pub fn has_list_name(rel: &str) -> bool {
    let low = rel.to_ascii_lowercase();
    let Some((dir, name)) = low.rsplit_once('/') else {
        return false;
    };
    (dir == "09_livedata/live" || dir.ends_with("/09_livedata/live")) && name.ends_with(".jsonl")
}

/// A process of a process list, kept for the joins.
#[derive(Debug, Clone)]
pub struct Process {
    /// The event's index in its file.
    pub item: u64,
    pub pid: u32,
    /// 100 ns ticks since 1601, when the start time was readable.
    pub start: Option<i64>,
    pub name: String,
    pub image_path: Option<String>,
    pub user_sid: Option<String>,
    /// Lower case, `0x3e7`.
    pub logon_id: Option<String>,
    /// The fields copied to the process's line in `live/processes.jsonl`.
    pub shown: Map<String, Value>,
}

/// What the joins need of one live-data file.
#[derive(Debug, Clone)]
pub struct Kept {
    pub list: List,
    pub platform: String,
    pub host: String,
    pub taken: Option<i64>,
    pub boot: Option<i64>,
    pub processes: Vec<Process>,
    /// Running services by process ID.
    pub services: BTreeMap<u32, Vec<String>>,
    /// SHA-1 and size of program files, by lower-case path.
    pub sha1: HashMap<String, (String, Option<u64>)>,
    /// Records not kept because the file holds more than [`KEEP_BYTES`].
    pub not_kept: u64,
    bytes: usize,
}

impl Kept {
    fn room(&mut self, bytes: usize) -> bool {
        self.bytes += bytes;
        let ok = self.bytes <= KEEP_BYTES;
        if !ok {
            self.not_kept += 1;
        }
        ok
    }

    fn record(&mut self, item: u64, r: &Map<String, Value>) {
        let text = |k: &str| r.get(k).and_then(Value::as_str);
        let pid = r.get("pid").and_then(Value::as_u64).map(|p| p as u32);
        match self.list {
            List::Process => {
                let Some(pid) = pid else { return };
                let mut shown = Map::new();
                for k in [
                    "pid",
                    "name",
                    "start_utc",
                    "parent",
                    "image_path",
                    "image_sha256",
                    "command_line",
                    "user",
                    "session_id",
                    "logon_id",
                ] {
                    if let Some(v) = r.get(k) {
                        shown.insert(k.into(), v.clone());
                    }
                }
                let size = 256 + shown.values().map(size_of).sum::<usize>();
                if self.room(size) {
                    self.processes.push(Process {
                        item,
                        pid,
                        start: text("start_utc").and_then(ticks_of),
                        name: text("name").unwrap_or("").into(),
                        image_path: text("image_path").map(Into::into),
                        user_sid: r
                            .get("user")
                            .and_then(|u| u["sid"].as_str())
                            .map(Into::into),
                        logon_id: text("logon_id").map(str::to_ascii_lowercase),
                        shown,
                    });
                }
            }
            List::Service => {
                if let (Some(pid), Some(name)) = (pid, text("name")) {
                    if self.room(64 + name.len()) {
                        self.services.entry(pid).or_default().push(name.into());
                    }
                }
            }
            List::File => {
                if let (Some(path), Some(sha1)) = (text("path"), text("sha1")) {
                    if self.room(128 + path.len() + sha1.len()) {
                        let size = r.get("size_bytes").and_then(Value::as_u64);
                        self.sha1
                            .insert(path.to_lowercase(), (sha1.to_ascii_lowercase(), size));
                    }
                }
            }
            _ => {}
        }
    }
}

fn size_of(v: &Value) -> usize {
    16 + match v {
        Value::String(s) => s.len(),
        Value::Array(a) => a.iter().map(size_of).sum(),
        Value::Object(o) => o.iter().map(|(k, v)| k.len() + size_of(v)).sum(),
        _ => 0,
    }
}

/// 100 ns ticks of a UTC time as the format writes them. A finer time (Linux
/// gives nanoseconds) is cut to 100 ns.
fn ticks_of(s: &str) -> Option<i64> {
    if !s.ends_with('Z') {
        return None;
    }
    s.parse::<jiff::Timestamp>().ok().map(ticks_from_timestamp)
}

fn utc_time(s: Option<&str>, field: &'static str) -> TimeField {
    let t = TimeField::from_rendered(s, field);
    match (&t.status, s.and_then(ticks_of)) {
        (TimeStatus::Invalid, Some(ticks)) => {
            let mut cut = TimeField::from_ticks(ticks, field);
            cut.raw = s.map(Into::into);
            cut
        }
        _ => t,
    }
}

/// A WMI (CIM) date and time, `20261223175500.123456+060`: local time and
/// its offset from UTC in minutes. A part the source did not know is written
/// with asterisks; such a value is no instant.
fn cim_time(s: &str, field: &'static str) -> TimeField {
    let ticks = (|| {
        let b = s.as_bytes();
        if b.len() != 25 || b[14] != b'.' || !s.is_ascii() {
            return None;
        }
        let num = |a: usize, z: usize| {
            s[a..z]
                .bytes()
                .all(|c| c.is_ascii_digit())
                .then(|| s[a..z].parse::<i64>().ok())
                .flatten()
        };
        let sign = match b[21] {
            b'+' => 1,
            b'-' => -1,
            _ => return None,
        };
        let date = jiff::civil::DateTime::new(
            num(0, 4)? as i16,
            num(4, 6)? as i8,
            num(6, 8)? as i8,
            num(8, 10)? as i8,
            num(10, 12)? as i8,
            num(12, 14)? as i8,
            0,
        )
        .ok()?;
        let wall = date.to_zoned(jiff::tz::TimeZone::UTC).ok()?.timestamp();
        let secs = wall.as_second() - sign * num(22, 25)? * 60;
        Some(secs * 10_000_000 + num(15, 21)? * 10 + FILETIME_UNIX_DIFF_TICKS)
    })();
    let mut t = match ticks {
        Some(t) => TimeField::from_ticks(t, field),
        None => TimeField {
            status: TimeStatus::Invalid,
            value: None,
            filetime: None,
            raw: None,
            reason: Some("not a complete WMI date and time".into()),
            field,
            local: None,
        },
    };
    t.raw = Some(s.into());
    t
}

/// The events of one record: kind and time. Empty when the record has no
/// time of its own.
fn own_times(list: List, r: &Map<String, Value>) -> Vec<(&'static str, TimeField)> {
    let one = |key: &'static str, kind: &'static str| {
        let t = utc_time(Some(r.get(key)?.as_str()?), key);
        Some((kind, t))
    };
    let v = match list {
        List::Process => vec![one("start_utc", "process_started")],
        List::Socket => vec![one("created_utc", "socket_opened")],
        List::Service => vec![one("key_modified_utc", "service_key_modified")],
        List::Software => vec![one("key_modified_utc", "software_key_modified")],
        List::ShadowCopy => vec![one("created_utc", "shadow_copy_created")],
        List::File => vec![
            one("created_utc", "file_created"),
            one("modified_utc", "file_modified"),
        ],
        List::Defender
            if r.get("class")
                .is_some_and(|c| c == "MSFT_MpThreatDetection") =>
        {
            let p = |key: &'static str, kind: &'static str| {
                let t = r.get("properties")?.get(key)?.as_str()?;
                Some((kind, cim_time(t, key)))
            };
            vec![
                p("InitialDetectionTime", "threat_detected"),
                p("LastThreatStatusChangeTime", "threat_status_changed"),
                p("RemediationTime", "threat_remediated"),
            ]
        }
        _ => Vec::new(),
    };
    v.into_iter().flatten().collect()
}

#[derive(Debug)]
pub enum Outcome {
    Read,
    /// The file cannot be read or its header cannot; nothing was decoded.
    Unreadable(String),
}

struct Problems(BTreeMap<&'static str, (Severity, u64)>);

impl Problems {
    fn add<S: Sink>(
        &mut self,
        em: &mut Emitter<S>,
        severity: Severity,
        code: &'static str,
        message: String,
    ) -> io::Result<()> {
        let n = &mut self.0.entry(code).or_insert((severity, 0)).1;
        *n += 1;
        if *n > MAX_PER_CODE {
            return Ok(());
        }
        em.error(severity, "decode", code, message, None)
    }

    fn finish<S: Sink>(self, em: &mut Emitter<S>) -> io::Result<()> {
        for (code, (severity, n)) in self.0 {
            if n > MAX_PER_CODE {
                em.error(
                    severity,
                    "decode",
                    code,
                    format!(
                        "{} more like the {MAX_PER_CODE} listed; {n} in all",
                        n - MAX_PER_CODE
                    ),
                    None,
                )?;
            }
        }
        Ok(())
    }
}

/// Reads one live-data file, a line at a time.
pub fn process<S: Sink>(
    path: &Path,
    src: &SourceRef,
    sink: &mut S,
) -> io::Result<(Stats, Outcome)> {
    let input = match File::open(path) {
        Ok(f) => BufReader::with_capacity(1 << 20, f),
        Err(e) => return Ok((Stats::default(), Outcome::Unreadable(e.to_string()))),
    };
    let mut reader = match Reader::new(input) {
        Ok(r) => r,
        Err(e) => return Ok((Stats::default(), Outcome::Unreadable(e.to_string()))),
    };
    let h: Header = reader.header().clone();
    let mut em = Emitter::new(src, sink);
    em.stats.format = h.format.clone();
    let mut problems = Problems(BTreeMap::new());
    let mut kept = Kept {
        list: h.list,
        platform: h.platform.clone(),
        host: h.host.clone(),
        taken: ticks_of(&h.taken_utc),
        boot: h.boot_utc.as_deref().and_then(ticks_of),
        processes: Vec::new(),
        services: BTreeMap::new(),
        sha1: HashMap::new(),
        not_kept: 0,
        bytes: 0,
    };
    let body = |kind: &'static str, record: Value| {
        json!({
            "kind": kind,
            "list": h.list.name(),
            "platform": h.platform,
            "host": h.host,
            "taken_utc": h.taken_utc,
            "record": record,
        })
    };
    let at = |line: u64| Map::from_iter([("line".to_string(), Value::from(line))]);

    // the process list is the first list read and every collection has one,
    // so the start of the system is told once
    if h.list == List::Process {
        if let Some(boot) = &h.boot_utc {
            em.event(
                utc_time(Some(boot), "boot_utc"),
                at(1),
                "system_started",
                body("system_started", Value::Null),
                Vec::new(),
            )?;
        }
    }
    let mut item = em.stats.events_by_kind.values().sum::<u64>();
    let (mut not_read, mut fields_unread, mut bad_lines, mut cut) = (0u64, 0u64, 0u64, false);
    while let Some(next) = reader.next_item() {
        match next {
            Ok(Item::Record(r)) => {
                em.stats.records += 1;
                if let Some(u) = r.get("unread").and_then(Value::as_object) {
                    fields_unread += u.len() as u64;
                }
                kept.record(item, &r);
                let mut times = own_times(h.list, &r);
                if times.is_empty() {
                    times.push(("seen", utc_time(Some(&h.taken_utc), "taken_utc")));
                }
                let record = Value::Object(r);
                for (kind, time) in times {
                    em.event(
                        time,
                        at(reader.line()),
                        kind,
                        body(kind, record.clone()),
                        Vec::new(),
                    )?;
                    item += 1;
                }
            }
            Ok(Item::Problem(p)) => {
                not_read += 1;
                let about = if p.about.is_empty() {
                    "the whole list".into()
                } else {
                    Value::Object(p.about).to_string()
                };
                problems.add(
                    &mut em,
                    Severity::Warning,
                    "live.not_read",
                    format!(
                        "line {}: the collector could not read part of the {} list, {about}: {}",
                        reader.line(),
                        h.list.name(),
                        p.message
                    ),
                )?;
            }
            Err(e) if e.recoverable => {
                bad_lines += 1;
                problems.add(&mut em, Severity::Error, "live.bad_line", e.to_string())?;
            }
            Err(e) => {
                cut = true;
                problems.add(&mut em, Severity::Error, "live.incomplete", e.to_string())?;
            }
        }
    }
    problems.finish(&mut em)?;
    em.stats.live = Some(Box::new(json!({
        "list": h.list.name(),
        "platform": h.platform,
        "host": h.host,
        "taken_utc": h.taken_utc,
        "boot_utc": h.boot_utc,
        "finished_utc": reader.end().map(|e| &e.finished_utc),
        "collector": h.collector,
        "collected_as": h.collected_as,
        "method": h.method,
        "complete": !cut,
        "not_read": not_read,
        "fields_not_read": fields_unread,
        "bad_lines": bad_lines,
    })));
    em.stats.live_kept = Some(Box::new(kept));
    Ok((em.stats, Outcome::Read))
}

fn md(s: &str) -> String {
    s.replace('|', "\\|").replace(['\n', '\r', '`'], " ")
}

/// The report's section on live data and the joins.
pub fn report_section(files: &[crate::run::FileEntry], joined: Option<&join::Joined>) -> String {
    use std::fmt::Write;
    let mut s = String::new();
    for f in files {
        let Some(l) = f.details.as_ref().and_then(|d| d.live.as_ref()) else {
            continue;
        };
        if s.is_empty() {
            s.push_str(
                "\n## Live data\n\nWhat the running system reported when it was collected. A record without a time of its own is on the timeline at the time its list was read. `Not read` counts what the collector asked for and did not get; errors.jsonl says what and why.\n\n| File | List | Host | Read at (UTC) | Records | Not read | Complete |\n|---|---|---|---|---|---|---|\n",
            );
        }
        let _ = writeln!(
            s,
            "| `{}` | {} | {} | {} | {} | {} | {} |",
            md(&f.relative_path),
            l["list"].as_str().unwrap_or(""),
            md(l["host"].as_str().unwrap_or("")),
            md(l["taken_utc"].as_str().unwrap_or("")),
            f.details.as_ref().map_or(0, |d| d.records),
            l["not_read"],
            if l["complete"] == true { "yes" } else { "no" },
        );
    }
    if let Some(j) = joined {
        s.push_str(&j.report_section());
    }
    if !s.is_empty() {
        s.push('\n');
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times() {
        let t = utc_time(Some("2026-12-23T17:55:00.1234567Z"), "start_utc");
        assert_eq!(t.value.as_deref(), Some("2026-12-23T17:55:00.1234567Z"));
        assert_eq!(t.raw, None);
        let t = utc_time(Some("2026-12-23T17:55:00.123456789Z"), "start_utc");
        assert_eq!(t.value.as_deref(), Some("2026-12-23T17:55:00.1234567Z"));
        assert_eq!(t.raw.as_deref(), Some("2026-12-23T17:55:00.123456789Z"));
        for bad in ["yesterday", "2026-12-23T17:55:00+01:00"] {
            let t = utc_time(Some(bad), "start_utc");
            assert_eq!(t.status, TimeStatus::Invalid, "{bad}");
        }
    }

    #[test]
    fn cim_times() {
        let t = |s| cim_time(s, "x").value;
        assert_eq!(
            t("20261223175500.123456+060").as_deref(),
            Some("2026-12-23T16:55:00.1234560Z")
        );
        assert_eq!(
            t("20261223235959.000000-480").as_deref(),
            Some("2026-12-24T07:59:59.0000000Z")
        );
        for bad in [
            "",
            "20261223175500.123456",
            "20261323175500.123456+060",
            "20261223175500.******+060",
            "2026122317550é.12345+060",
            "+0261223175500.123456+060",
        ] {
            assert_eq!(t(bad), None, "{bad}");
        }
    }

    #[test]
    fn names() {
        assert!(has_list_name("09_LiveData/live/process.jsonl"));
        assert!(has_list_name("HOST/09_LiveData/live/new_list.jsonl"));
        assert!(!has_list_name("x09_LiveData/live/process.jsonl"));
        assert!(!has_list_name("live/process.jsonl"));
        assert!(!has_list_name("09_LiveData/live/readme.txt"));
    }
}
