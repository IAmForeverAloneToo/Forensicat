//! Microsoft Defender's support logs, `MPLog-*.log` and `MPDetection-*.log`
//! under `ProgramData\Microsoft\Windows Defender\Support`.
//!
//! The format is not documented by Microsoft; docs/app-logs.md gives the
//! public samples and write-ups each rule here was taken from. A log holds:
//!
//! - lines with a time, `2020-08-01T21:48:49.825Z message`, in UTC. Newer
//!   versions leave out the `Z`;
//! - lines without one, which follow the timed line they were written after;
//! - blocks of lines: the header each start of the service writes, resource
//!   scans, threat actions, behaviour monitoring telemetry, and real-time
//!   protection's counters. The times in them are local.
//!
//! The header gives the same moment twice, `Started On` in local time and
//! `Current time` in UTC, so the log itself states its UTC offset for each
//! run of the service.
//!
//! Every timed line, every line without a time that says something, and
//! every block is one event. A line without a time gets the time of the last
//! timed line above it, and the event says so.

use std::io;

use serde_json::{json, Map, Value};

use super::{body, local_time, locator, without_marks, Facts, KnownOffset, LineErrors};
use crate::artifacts::text::{civil_ticks, digits, invalid_text, utc_text, Line, Text};
use crate::artifacts::Emitter;
use crate::evtx_source::Sink;
use crate::localtime::Zone;
use crate::timefmt::{TimeField, TimeStatus};

const LINE: &str = "mplog.line_time";
const ABOVE: &str = "mplog.time_above";

/// A line's time: `2020-08-01T21:48:49.825` and `Z`, an offset or nothing.
struct Stamp<'a> {
    raw: &'a str,
    ticks: Result<i64, String>,
    /// Minutes east of UTC; `None`: the line does not say.
    offset: Option<i32>,
    rest: &'a str,
}

fn stamp(s: &str) -> Option<Stamp<'_>> {
    let b = s.as_bytes();
    let shape = b.len() >= 23
        && b[4] == b'-'
        && b[7] == b'-'
        && b[10] == b'T'
        && b[13] == b':'
        && b[16] == b':'
        && b[19] == b'.';
    if !shape {
        return None;
    }
    let ticks = civil_ticks(
        digits(s, 0, 4)?,
        digits(s, 5, 2)?,
        digits(s, 8, 2)?,
        digits(s, 11, 2)?,
        digits(s, 14, 2)?,
        digits(s, 17, 2)?,
        digits(s, 20, 3)? * 10_000,
    );
    let (end, offset) = match b.get(23) {
        Some(b'Z') => (24, Some(0)),
        Some(c @ (b'+' | b'-')) if b.get(26) == Some(&b':') => {
            let m = digits(s, 24, 2)? * 60 + digits(s, 27, 2)?;
            (29, Some(if *c == b'-' { -m } else { m } as i32))
        }
        _ => (23, None),
    };
    let rest = &s[end..];
    if !rest.is_empty() && !rest.starts_with(' ') {
        return None;
    }
    Some(Stamp {
        raw: &s[..end],
        ticks,
        offset,
        rest: rest.strip_prefix(' ').unwrap_or(rest),
    })
}

/// `08-01-2020 14:48:49`.
fn block_time(s: &str) -> Result<i64, String> {
    let t = without_marks(s);
    let t = t.trim();
    let b = t.as_bytes();
    let n = |at, n| digits(t, at, n);
    match (
        b.len() == 19 && b[2] == b'-' && b[5] == b'-' && b[10] == b' ',
        n(6, 4),
        n(0, 2),
        n(3, 2),
        n(11, 2),
        n(14, 2),
        n(17, 2),
    ) {
        (true, Some(y), Some(mo), Some(d), Some(h), Some(mi), Some(s)) => {
            civil_ticks(y, mo, d, h, mi, s, 0)
        }
        _ => Err("not in the form MM-DD-YYYY HH:MM:SS".into()),
    }
}

/// `08/01/2020 21:48:49.717895900 UTC`. The part after the point is the
/// number of nanoseconds without its leading zeros: `.61348100` is 61 ms, as
/// the timed lines right after such a header show.
fn header_utc(s: &str) -> Result<i64, String> {
    let bad = || Err("not in the form MM/DD/YYYY HH:MM:SS.n UTC".to_string());
    let Some((t, _)) = s.trim().split_once(" UTC") else {
        return bad();
    };
    let Some((t, frac)) = t.split_once('.') else {
        return bad();
    };
    let b = t.as_bytes();
    let n = |at, n| digits(t, at, n);
    match (
        b.len() == 19 && b[2] == b'/' && b[5] == b'/' && b[10] == b' ',
        n(6, 4),
        n(0, 2),
        n(3, 2),
        n(11, 2),
        n(14, 2),
        n(17, 2),
        frac.parse::<u32>(),
    ) {
        (true, Some(y), Some(mo), Some(d), Some(h), Some(mi), Some(s), Ok(f))
            if frac.len() <= 9 =>
        {
            civil_ticks(y, mo, d, h, mi, s, i64::from(f / 100))
        }
        _ => bad(),
    }
}

fn is_header(s: &str) -> bool {
    s.ends_with(" Service Log") && s.contains(" (")
}

fn is_footer(s: &str) -> bool {
    s.ends_with(") Log") && s.contains(" (")
}

/// The dashes, stars and empty lines between entries.
fn is_rule(s: &str) -> bool {
    s.trim().bytes().all(|b| b == b'-' || b == b'*')
}

/// A support log: a service header, or a run of timed lines of which one is
/// of a kind only Defender writes. Timed lines alone are not enough: other
/// programs write that form too.
pub fn head_fits(lines: &[&str]) -> bool {
    let mut timed = 0;
    let mut known = false;
    for (i, l) in lines.iter().enumerate() {
        if is_header(l)
            && lines
                .get(i + 1)
                .is_some_and(|n| n.starts_with("Started On "))
        {
            return true;
        }
        if BLOCKS.iter().any(|b| b.begins(l)) {
            known = true;
        }
        if let Some(s) = stamp(l) {
            timed += 1;
            known |= classify(section(s.rest).1).0 != "message"
                || DEFENDER.iter().any(|p| s.rest.starts_with(p));
        }
        if known && timed > 0 && i >= 1 {
            return true;
        }
        // a log's first lines decide
        if i > 200 {
            return false;
        }
    }
    known && (timed > 0 || lines.len() > 3)
}

/// Starts of messages with no fields of their own that are still Defender's.
const DEFENDER: [&str; 7] = [
    "[Mini-filter]",
    "[RTP]",
    "[RtpConfig]",
    "[Cloud]",
    "[PlatUpd]",
    "[Engine]",
    "[AutoExclusion]",
];

/// Labels the engine puts before a message, on the same line or on a line of
/// its own above it.
const SECTIONS: [&str; 7] = [
    "Engine",
    "Database",
    "Exclusions",
    "SDN",
    "FP supression checks",
    "Bm signature throttled",
    "OriginalFileName Maintenance:",
];

fn section(s: &str) -> (Option<&'static str>, &str) {
    for n in SECTIONS {
        if let Some(r) = s.strip_prefix(n).and_then(|r| r.strip_prefix(':')) {
            return (Some(n.trim_end_matches(':')), r.trim_start());
        }
    }
    (None, s)
}

struct Block {
    kind: &'static str,
    begin: &'static str,
    end: &'static str,
}

const BLOCKS: [Block; 4] = [
    Block {
        kind: "resource_scan",
        begin: "Begin Resource Scan",
        end: "End Scan",
    },
    Block {
        kind: "threat_actions",
        begin: "Beginning threat actions",
        end: "Finished threat actions",
    },
    Block {
        kind: "behavior_telemetry",
        begin: "BEGIN BM telemetry",
        end: "END BM telemetry",
    },
    Block {
        kind: "protection_counters",
        begin: "****RTP Perf Log****",
        end: "****END RTP Perf Log****",
    },
];

impl Block {
    fn begins(&self, s: &str) -> bool {
        if self.begin.starts_with('*') {
            s.starts_with('*') && s.contains(self.begin)
        } else {
            s == self.begin
        }
    }
    fn ends(&self, s: &str) -> bool {
        if self.end.starts_with('*') {
            s.starts_with('*') && s.contains(self.end)
        } else {
            s == self.end
        }
    }
}

/// No block in a sample is near this long.
const MAX_BLOCK: usize = 20_000;

/// `label: value` into a snake_case field.
fn put(m: &mut Map<String, Value>, k: &str, v: &str) {
    let v = v.trim();
    if !v.is_empty() {
        m.insert(k.into(), v.into());
    }
}

/// A number, or the text when it is not one.
fn number(v: &str) -> Value {
    match v.trim().parse::<u64>() {
        Ok(n) => n.into(),
        Err(_) => v.trim().into(),
    }
}

/// `Label: value, Label: value` with the labels given. A value may hold a
/// comma, so a part without a known label belongs to the one before it.
fn labelled(s: &str, labels: &[(&str, &'static str, bool)], m: &mut Map<String, Value>) {
    let mut got: Vec<(&'static str, bool, String)> = Vec::new();
    for part in s.split(", ") {
        let hit = labels.iter().find_map(|(l, k, num)| {
            let v = part.strip_prefix(l)?;
            Some((*k, *num, v.trim_start_matches([':', '=', ' ', '#'])))
        });
        match (hit, got.last_mut()) {
            (Some((k, num, v)), _) => got.push((k, num, v.to_string())),
            (None, Some(last)) => {
                last.2.push_str(", ");
                last.2.push_str(part);
            }
            (None, None) => {}
        }
    }
    for (k, num, v) in got {
        if num {
            m.insert(k.into(), number(&v));
        } else {
            put(m, k, &v);
        }
    }
}

const FILTER: [(&str, &str, bool); 12] = [
    ("Process", "process", false),
    ("Status", "status", false),
    ("State", "state", true),
    ("ScanRequest", "scan_request", true),
    ("FileId", "file_id", false),
    ("Reason", "reason", false),
    ("IoStatusBlockForNewFile", "io_status_block", false),
    ("DesiredAccess", "desired_access", false),
    ("FileAttributes", "file_attributes", false),
    ("ScanAttributes", "scan_attributes", false),
    ("AccessStateFlags", "access_state_flags", false),
    ("BackingFileInfo", "backing_file_info", false),
];

/// What a detection is about: `file:C:\a.exe;containerfile:C:\b.zip`.
fn resources(s: &str) -> Vec<Value> {
    let is_schema = |p: &str| {
        p.split_once(':')
            .is_some_and(|(k, _)| k.len() > 2 && k.bytes().all(|b| b.is_ascii_lowercase()))
    };
    let mut parts: Vec<String> = Vec::new();
    for p in s.trim().split(';') {
        match parts.last_mut() {
            // a `;` in a path
            Some(l) if !is_schema(p) => {
                if !p.is_empty() {
                    l.push(';');
                    l.push_str(p);
                }
            }
            _ if p.is_empty() => {}
            _ => parts.push(p.to_string()),
        }
    }
    parts
        .iter()
        .map(|p| match p.split_once(':') {
            Some((k, v)) if is_schema(p) => json!({"type": k, "path": v}),
            _ => json!({"path": p}),
        })
        .collect()
}

fn detection(s: &str, m: &mut Map<String, Value>) {
    let (threat, what) = s.split_once(' ').unwrap_or((s, ""));
    put(m, "threat", threat);
    let what = match what.split_once(" PropBag ") {
        Some((w, p)) => {
            put(m, "properties", p);
            w
        }
        None => what,
    };
    let r = resources(what);
    if !r.is_empty() {
        m.insert("resources".into(), r.into());
    }
}

/// What kind of message this is, and its fields. `message` when it is none
/// of the known ones.
fn classify(s: &str) -> (&'static str, Map<String, Value>) {
    let mut m = Map::new();
    let kind = classify_into(s, &mut m).unwrap_or("message");
    (kind, if kind == "message" { Map::new() } else { m })
}

fn classify_into(s: &str, m: &mut Map<String, Value>) -> Option<&'static str> {
    if let Some(r) = s.strip_prefix("ProcessImageName: ") {
        let (p, r) = r.split_once(", Pid: ")?;
        put(m, "process", p);
        // the file's name may hold anything, so the impact is looked for
        // from the end
        let (r, impact) = r.rsplit_once(", EstimatedImpact: ")?;
        let (r, file) = r.split_once(", MaxTimeFile: ")?;
        labelled(
            &format!("Pid: {r}"),
            &[
                ("Pid", "pid", true),
                ("TotalTime", "total_time_ms", true),
                ("Count", "count", true),
                ("MaxTime", "max_time_ms", true),
            ],
            m,
        );
        put(m, "max_time_file", file);
        m.insert(
            "estimated_impact_percent".into(),
            number(impact.trim_end().trim_end_matches('%')),
        );
        return Some("scan_time");
    }
    if let Some(r) = s.strip_prefix("[Mini-filter] ") {
        let kind = if r.starts_with("Unsuccessful scan status") {
            "scan_unsuccessful"
        } else if r.starts_with("Blocked file") {
            "file_blocked"
        } else {
            put(m, "path", r.strip_prefix("First scan on a volume: ")?);
            return Some("first_scan_on_volume");
        };
        let (_, r) = r.split_once(": ")?;
        let (path, r) = r.rsplit_once(" Process: ")?;
        put(m, "path", path.strip_suffix('.').unwrap_or(path));
        labelled(&format!("Process: {r}"), &FILTER, m);
        return Some(kind);
    }
    for (p, k) in [
        ("[Exclusion] ", "exclusion"),
        ("[ProcessExclusion] ", "process_exclusion"),
    ] {
        if let Some(r) = s.strip_prefix(p) {
            let (a, b) = r.split_once(" -> ")?;
            put(m, "path", a);
            put(m, "device_path", b);
            return Some(k);
        }
    }
    for (p, k) in [
        ("command line reported as lowfi: ", "command_line_lowfi"),
        ("command line reported as threat: ", "command_line_threat"),
    ] {
        if let Some(r) = s.strip_prefix(p) {
            put(m, "command_line", r);
            return Some(k);
        }
    }
    if let Some(r) = s.strip_prefix("DETECTION_ADD") {
        let (n, r) = r.split_once(' ')?;
        if let Some(n) = n.strip_prefix('#') {
            m.insert("number".into(), number(n));
        }
        detection(r, m);
        return Some("detection_added");
    }
    if let Some(r) = s.strip_prefix("DETECTIONEVENT ") {
        let (source, r) = r.split_once(' ')?;
        put(m, "source", source);
        detection(r, m);
        return Some("detection");
    }
    if let Some(r) = s.strip_prefix("DETECTION_CLEANEVENT ") {
        let mut p = r.splitn(4, ' ');
        put(m, "source", p.next()?);
        put(m, "action", p.next()?);
        put(m, "result", p.next()?);
        detection(p.next()?, m);
        return Some("detection_cleaned");
    }
    if let Some(r) = s.strip_prefix("Internal signature match:") {
        let (r, res) = r.split_once(", resource=")?;
        labelled(
            r,
            &[
                ("subtype", "match_type", false),
                ("sigseq", "sigseq", false),
                ("sigsha", "sigsha", false),
                ("cached", "cached", false),
                ("source", "source", false),
            ],
            m,
        );
        put(m, "resource", res.trim().trim_matches('"'));
        return Some("signature_match");
    }
    if let Some(r) = s.strip_prefix("EMS scan for process: ") {
        let (p, r) = r.split_once(" pid: ")?;
        put(m, "process", p);
        labelled(
            &format!("pid: {r}"),
            &[
                ("pid", "pid", true),
                ("sigseq", "sigseq", false),
                ("sendMemoryScanReport", "send_memory_scan_report", true),
                ("source", "source", false),
            ],
            m,
        );
        return Some("memory_scan");
    }
    if let Some(r) = s.strip_prefix("EMS detection: ") {
        let (t, r) = r.split_once(", ").unwrap_or((r, ""));
        put(m, "threat", t);
        labelled(
            r,
            &[
                ("pid", "pid", true),
                ("sigseq", "sigseq", false),
                ("sigsha", "sigsha", false),
            ],
            m,
        );
        return Some("memory_detection");
    }
    if let Some(r) = s.strip_prefix("Setting original file name \"") {
        let (n, r) = r.split_once("\" for \"")?;
        let (p, hr) = r.rsplit_once("\", hr=")?;
        put(m, "original_name", n);
        put(m, "path", p);
        put(m, "result", hr);
        return Some("original_file_name");
    }
    if let Some(r) = s.strip_prefix("Issuing SDN query for ") {
        let (r, hashes) = match r.rsplit_once(" (sha1=") {
            Some((a, h)) => (a, h.trim_end().strip_suffix(')')),
            None => (r, None),
        };
        // the path is there twice, the second time in brackets
        let r = r.trim_end().strip_suffix(')').unwrap_or(r);
        let (p, d) = r
            .match_indices(" (")
            .map(|(i, _)| (&r[..i], &r[i + 2..]))
            .find(|(a, b)| {
                let tail = |x: &str| x.rsplit('\\').next().unwrap_or("").to_lowercase();
                (b.starts_with('\\') || b.get(1..3) == Some(":\\")) && tail(a) == tail(b)
            })
            .unwrap_or((r, ""));
        put(m, "path", p);
        put(m, "device_path", d);
        if let Some((a, b)) = hashes.and_then(|h| h.split_once(", sha2=")) {
            put(m, "sha1", a);
            put(m, "sha256", b);
        }
        return Some("reputation_query");
    }
    if let Some(r) = s.strip_prefix("[MpRtp] Engine VFZ ") {
        let (what, r) = r.split_once(": ")?;
        let (p, r) = r.rsplit_once(" status=")?;
        put(m, "result", what);
        put(m, "path", p.strip_suffix('.').unwrap_or(p));
        labelled(
            &format!("status={r}"),
            &[
                ("statusex", "status_ex", false),
                ("status", "status", false),
                ("threatid", "threat_id", false),
                ("sigseq", "sigseq", false),
            ],
            m,
        );
        return Some("engine_result");
    }
    if let Some(r) = s.strip_prefix("Service started - ") {
        put(m, "product", r.split(" (").next().unwrap_or(r));
        return Some("service_started");
    }
    if let Some(r) = s.strip_prefix("Service stopped with exit code ") {
        put(m, "exit_code", r);
        return Some("service_stopped");
    }
    if let Some(r) = s.strip_prefix("Version: Product ") {
        let w: Vec<&str> = r.split_whitespace().collect();
        let after = |k: &str| {
            w.iter()
                .position(|x| *x == k)
                .and_then(|i| w.get(i + 1))
                .copied()
        };
        put(m, "product_version", w.first()?);
        for (l, k) in VERSIONS {
            if let Some(v) = after(l) {
                put(m, k, v);
            }
        }
        return Some("versions");
    }
    if s.starts_with("[TP] ") {
        return Some("tamper_protection");
    }
    None
}

const VERSIONS: [(&str, &str); 4] = [
    ("Service", "service_version"),
    ("Engine", "engine_version"),
    ("AS", "antispyware_version"),
    ("AV", "antivirus_version"),
];

/// The last time a line gave, for the lines without one below it.
#[derive(Clone)]
struct Above {
    ticks: i64,
    line: u64,
}

struct State<'a> {
    zone: &'a Result<Zone, String>,
    offset: Option<KnownOffset>,
    /// The last header's `Current time` and `Started On`.
    started: Option<(i64, i64)>,
    /// What lines without a zone are in this run of the service.
    bare: Option<Bare>,
    /// How many lines without a zone were taken as UTC on that alone.
    assumed: u64,
    above: Option<Above>,
    section: Option<&'static str>,
}

#[derive(Clone, Copy)]
enum Bare {
    Utc,
    Local,
    /// Nothing in the log says it. Every time line with a zone is in UTC, and
    /// so are the ones without that others could check (docs/app-logs.md).
    AssumedUtc,
}

const ASSUMED: &str = "the line does not say which zone it is in and no service header above it settles it: read as UTC, as Defender writes these lines";

impl State<'_> {
    fn local(&self, raw: &str, field: &'static str) -> TimeField {
        local_time(block_time(raw), raw, field, self.zone, self.offset.as_ref())
    }

    /// A line time without a zone. It is UTC or local depending on which of
    /// the header's two times it goes on from, and UTC when neither tells.
    fn bare_time(&mut self, t: i64, raw: &str) -> (TimeField, Vec<String>) {
        let started = self.started;
        let how = *self.bare.get_or_insert_with(|| {
            // a service writes its first lines at once
            const NEAR: i64 = 120 * 10_000_000;
            match started {
                Some((utc, _)) if (t - utc).abs() <= NEAR => Bare::Utc,
                Some((_, local)) if (t - local).abs() <= NEAR => Bare::Local,
                _ => Bare::AssumedUtc,
            }
        });
        match how {
            Bare::Utc => (utc_text(Ok(t), raw, LINE), vec![]),
            Bare::Local => (
                local_time(Ok(t), raw, LINE, self.zone, self.offset.as_ref()),
                vec![],
            ),
            Bare::AssumedUtc => {
                self.assumed += 1;
                (utc_text(Ok(t), raw, LINE), vec![ASSUMED.into()])
            }
        }
    }

    /// The time of an entry without one of its own.
    fn time_above(&self) -> (TimeField, Vec<String>) {
        match &self.above {
            Some(a) => (
                TimeField::from_ticks(a.ticks, ABOVE),
                vec![format!(
                    "this entry has no time of its own: this is the time of line {}, the last one above it that has a time, so it was written then or later",
                    a.line
                )],
            ),
            None => (
                TimeField::missing(
                    "the entry has no time of its own and no line above it has one",
                    ABOVE,
                ),
                vec![],
            ),
        }
    }

    fn saw(&mut self, t: &TimeField, line: u64) {
        if let (TimeStatus::Valid, Some(ticks)) = (&t.status, t.filetime) {
            self.above = Some(Above { ticks, line });
        }
    }
}

/// A time inside a body: the UTC text, or what stands there.
fn time_value(t: TimeField) -> Value {
    match (t.value, t.local) {
        (Some(v), _) => v.into(),
        (None, Some(l)) => json!({"local": l.wall_clock}),
        (None, None) => t.raw.map_or(Value::Null, Value::from),
    }
}

pub fn decode<S: Sink>(
    t: &Text,
    zone: &Result<Zone, String>,
    facts: &mut Facts,
    em: &mut Emitter<'_, S>,
) -> io::Result<()> {
    em.stats.format = "Defender support log".into();
    let lines = &t.lines;
    let mut st = State {
        zone,
        offset: None,
        started: None,
        bare: None,
        assumed: 0,
        above: None,
        section: None,
    };
    let mut bad_times = LineErrors::new("mplog.invalid_time");
    let (mut starts, mut without_time) = (0u64, 0u64);
    let mut offsets: Vec<String> = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let line = &lines[i];
        let s = line.text.trim_end();
        let next = |k: usize| lines.get(i + k).map_or("", |l| l.text.trim_end());
        if is_rule(s) && !BLOCKS[3].begins(s) {
            i += 1;
            continue;
        }
        if is_header(s) && next(1).starts_with("Started On ") {
            let n = header(&lines[i..], &mut st, em)?;
            starts += 1;
            if let Some(o) = &st.offset {
                let o = crate::localtime::offset_text(o.minutes);
                if !offsets.contains(&o) {
                    offsets.push(o);
                }
            }
            i += n;
            continue;
        }
        if is_footer(s) && next(1).starts_with("Stopped On ") {
            footer(&lines[i..], &mut st, em)?;
            i += 2;
            continue;
        }
        if let Some(b) = BLOCKS.iter().find(|b| b.begins(s)) {
            i += block(b, &lines[i..], &mut st, em)?;
            continue;
        }
        if s.starts_with("Signature updated on ") || s.starts_with("Product Version: ") {
            i += versions(&lines[i..], &st, em)?;
            continue;
        }
        let Some(ts) = stamp(s) else {
            // a label on a line of its own is for the timed line below it
            let (label, rest) = section(s);
            if label.is_some() && rest.is_empty() && stamp(next(1)).is_some() {
                st.section = label;
                i += 1;
                continue;
            }
            without_time += 1;
            let (time, notes) = st.time_above();
            let (kind, m) = classify(rest);
            message(line, kind, label, rest, m, time, notes, 1, em)?;
            i += 1;
            continue;
        };
        let (time, notes) = match (&ts.ticks, ts.offset) {
            (Err(why), _) => {
                bad_times.add(
                    em,
                    format!("line {}: {}: {why}", line.number, ts.raw),
                    line.offset,
                )?;
                (invalid_text(ts.raw, why.clone(), LINE), vec![])
            }
            (Ok(t), Some(o)) => (
                utc_text(Ok(t - i64::from(o) * 600_000_000), ts.raw, LINE),
                vec![],
            ),
            (Ok(t), None) => st.bare_time(*t, ts.raw),
        };
        st.saw(&time, line.number);
        let above = st.section.take();
        // the counters come right after a line that has only a time
        if ts.rest.trim().is_empty() {
            i += 1;
            continue;
        }
        let (label, rest) = section(ts.rest);
        let (rest, stats) = match rest.split_once("**********Cache stats") {
            Some((a, _)) => (a, cache_stats(&lines[i + 1..])),
            None => (rest, vec![]),
        };
        let command = command_lines(rest, &lines[i + 1..]);
        let n = 1 + stats.len() + command.len();
        let whole;
        let rest = if command.is_empty() {
            rest
        } else {
            whole = [&[rest], &command[..]].concat().join("\n");
            &whole
        };
        let (kind, mut m) = classify(rest);
        if !stats.is_empty() {
            m.insert("cache_statistics".into(), stats.into());
        }
        message(
            line,
            kind,
            label.or(above),
            rest,
            m,
            time,
            notes,
            n as u64,
            em,
        )?;
        i += n;
    }
    bad_times.finish(em)?;
    facts.count("service_starts", starts);
    facts.count("entries_without_a_time", without_time);
    facts.count("lines_without_a_zone_read_as_utc", st.assumed);
    if !offsets.is_empty() {
        facts.set("utc_offsets_stated", offsets);
    }
    Ok(())
}

/// The lines below that a reported command line goes on for. It is written as
/// `image(command line)` with the line ends the command has, so it ends with
/// the last `)` that ends a line before the next entry. Without one the
/// command was cut, and goes on to the next entry.
fn command_lines<'a>(first: &str, lines: &'a [Line]) -> Vec<&'a str> {
    let command = first
        .strip_prefix("command line reported as ")
        .is_some_and(|r| r.contains('('));
    if !command {
        return vec![];
    }
    let text = |i: usize| lines[i].text.trim_end();
    let mut n = (0..lines.len().min(MAX_BLOCK))
        .find(|&i| {
            let s = text(i);
            stamp(s).is_some()
                || is_header(s)
                || is_footer(s)
                || BLOCKS.iter().any(|b| b.begins(s))
                || s.starts_with("Signature updated on ")
        })
        .unwrap_or(lines.len().min(MAX_BLOCK));
    // the label of the entry below
    if n > 0 && matches!(section(text(n - 1)), (Some(_), "")) {
        n -= 1;
    }
    match (0..n).rev().find(|&i| text(i).ends_with(')')) {
        Some(last) => n = last + 1,
        None if first.trim_end().ends_with(')') => n = 0,
        None => {
            while n > 0 && is_rule(text(n - 1)) {
                n -= 1;
            }
        }
    }
    (0..n).map(text).collect()
}

/// The lines a trusted image cache's statistics take: `No. Of buckets -> 1`
/// to `Setup boot count = 0`.
fn cache_stats(lines: &[Line]) -> Vec<String> {
    lines
        .iter()
        .take(40)
        .map(|l| l.text.trim_end())
        .take_while(|l| !l.is_empty() && stamp(l).is_none() && !is_rule(l))
        .map(String::from)
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn message<S: Sink>(
    line: &Line,
    kind: &'static str,
    section: Option<&str>,
    text: &str,
    fields: Map<String, Value>,
    time: TimeField,
    notes: Vec<String>,
    lines: u64,
    em: &mut Emitter<'_, S>,
) -> io::Result<()> {
    let mut m = Map::new();
    m.insert("kind".into(), kind.into());
    if let Some(s) = section {
        m.insert("section".into(), s.into());
    }
    m.extend(fields);
    m.insert("text".into(), text.trim_end().into());
    em.stats.records += 1;
    em.event(time, locator(line, lines), kind, Value::Object(m), notes)
}

/// The header a start of the service writes; how many lines it takes.
fn header<S: Sink>(
    lines: &[Line],
    st: &mut State<'_>,
    em: &mut Emitter<'_, S>,
) -> io::Result<usize> {
    let mut m = Map::new();
    m.insert("kind".into(), "log_started".into());
    let name = lines[0].text.trim_end();
    put(&mut m, "product", name.split(" (").next().unwrap_or(name));
    let started = lines[1]
        .text
        .trim_end()
        .strip_prefix("Started On ")
        .unwrap_or("");
    let mut now = None;
    let mut n = 2;
    for l in lines.iter().skip(2).take(4) {
        let s = l.text.trim_end();
        if let Some(t) = s.strip_prefix("OS install time: ") {
            m.insert(
                "os_install_time".into(),
                time_value(utc_text(header_utc(t), t, "")),
            );
        } else if let Some(t) = s.strip_prefix("Current time: ") {
            if let Some((ms, _)) = t
                .split_once(" UTC (")
                .and_then(|(_, r)| r.split_once(" ms since boot"))
            {
                m.insert("ms_since_boot".into(), number(ms));
            }
            let raw = t.split(" (").next().unwrap_or(t);
            now = Some((header_utc(t), raw.to_string(), l.number));
        } else if s.starts_with("OS install time") {
            put(&mut m, "os_install_time_error", s);
        } else if !is_rule(s) || s.is_empty() {
            break;
        }
        n += 1;
    }
    let local = block_time(started);
    st.offset = None;
    st.started = None;
    st.bare = None;
    st.above = None;
    st.section = None;
    if let (Ok(l), Some((Ok(u), _, _))) = (&local, &now) {
        st.started = Some((*u, *l));
        // both are of the same start, seconds apart; offsets are quarters
        // of an hour
        let secs = (l - u).div_euclid(10_000_000);
        let quarters = (secs + 450).div_euclid(900);
        if (secs - quarters * 900).abs() <= 120 && quarters.abs() <= 14 * 4 {
            st.offset = Some(KnownOffset {
                minutes: (quarters * 15) as i32,
                local: *l,
                line: lines[1].number,
                from: "Started On, beside the UTC time of the same start",
            });
        }
    }
    let time = match now {
        Some((u, raw, _)) => {
            m.insert("started_on".into(), without_marks(started).into());
            utc_text(u, &raw, "mplog.current_time")
        }
        None => local_time(local, started, "mplog.started_on", st.zone, None),
    };
    st.saw(&time, lines[1].number);
    em.stats.records += 1;
    em.event(
        time,
        locator(&lines[0], n as u64),
        "log_started",
        Value::Object(m),
        vec![],
    )?;
    Ok(n)
}

fn footer<S: Sink>(lines: &[Line], st: &mut State<'_>, em: &mut Emitter<'_, S>) -> io::Result<()> {
    let name = lines[0].text.trim_end();
    let s = lines[1].text.trim_end();
    let s = s.strip_prefix("Stopped On ").unwrap_or(s);
    let (at, code) = s.split_once(" (").unwrap_or((s, ""));
    let mut m = Map::new();
    m.insert("kind".into(), "log_stopped".into());
    put(&mut m, "product", name.split(" (").next().unwrap_or(name));
    if let Some(c) = code
        .strip_prefix("Exit Code = ")
        .map(|c| c.trim_end_matches(')'))
    {
        put(&mut m, "exit_code", c);
    }
    let time = st.local(at, "mplog.stopped_on");
    em.stats.records += 1;
    em.event(
        time,
        locator(&lines[0], 2),
        "log_stopped",
        Value::Object(m),
        vec![],
    )
}

/// `Signature updated on ...` and the versions after it; how many lines.
fn versions<S: Sink>(lines: &[Line], st: &State<'_>, em: &mut Emitter<'_, S>) -> io::Result<usize> {
    const LABELS: [(&str, &str); 5] = [
        ("Product Version: ", "product_version"),
        ("Service Version: ", "service_version"),
        ("Engine Version: ", "engine_version"),
        ("AS Signature Version: ", "antispyware_version"),
        ("AV Signature Version: ", "antivirus_version"),
    ];
    let mut m = Map::new();
    m.insert("kind".into(), "versions".into());
    let mut n = 0;
    let updated = lines[0]
        .text
        .trim_end()
        .strip_prefix("Signature updated on ");
    if updated.is_some() {
        n += 1;
        m.insert("signatures_updated".into(), true.into());
    }
    for l in lines.iter().skip(n) {
        let s = l.text.trim_end();
        match LABELS
            .iter()
            .find_map(|(l, k)| Some((k, s.strip_prefix(l)?)))
        {
            Some((k, v)) if !m.contains_key(*k) => put(&mut m, k, v),
            _ => break,
        }
        n += 1;
    }
    let (time, notes) = match updated {
        Some(u) => (st.local(u, "mplog.signatures_updated_on"), vec![]),
        None => st.time_above(),
    };
    em.stats.records += 1;
    em.event(
        time,
        locator(&lines[0], n as u64),
        "versions",
        Value::Object(m),
        notes,
    )?;
    Ok(n)
}

/// One block; how many lines it takes. A block whose end is missing (the log
/// was copied while it was written, or the program stopped) goes on to the
/// next timed line.
fn block<S: Sink>(
    b: &Block,
    lines: &[Line],
    st: &mut State<'_>,
    em: &mut Emitter<'_, S>,
) -> io::Result<usize> {
    let text = |i: usize| lines[i].text.trim_end();
    let limit = lines.len().min(MAX_BLOCK);
    let mut end = None;
    for i in 1..limit {
        let s = text(i);
        if b.ends(s) {
            end = Some(i + 1);
            break;
        }
        if is_header(s) || BLOCKS.iter().any(|x| x.begins(s)) {
            break;
        }
    }
    let complete = end.is_some();
    let mut n = end.unwrap_or_else(|| {
        (1..limit)
            .find(|&i| {
                let s = text(i);
                stamp(s).is_some() || is_header(s) || BLOCKS.iter().any(|x| x.begins(s))
            })
            .unwrap_or(limit)
    });
    // lines with a time inside a block are entries of their own
    let (mut inside, mut own) = (Vec::new(), Vec::new());
    for l in &lines[1..n] {
        if stamp(&l.text).is_some() {
            own.push(l);
        } else if !b.ends(l.text.trim_end()) {
            inside.push(l.text.trim_end());
        }
    }
    if b.kind == "threat_actions" && complete {
        // two more lines after the end line
        for l in lines.iter().skip(n).take(2) {
            let s = l.text.trim_end();
            if !(s.starts_with("End time:") || s.starts_with("Result:")) {
                break;
            }
            inside.push(s);
            n += 1;
        }
    }
    let mut m = Map::new();
    m.insert("kind".into(), b.kind.into());
    if !complete {
        m.insert("complete".into(), false.into());
    }
    let mut notes = Vec::new();
    let time = match b.kind {
        "resource_scan" => scan(&inside, st, &mut m),
        "threat_actions" => actions(&inside, st, &mut m),
        "behavior_telemetry" => telemetry(&inside, st, &mut m),
        _ => {
            counters(&inside, st, &mut m);
            None
        }
    };
    let time = time.unwrap_or_else(|| {
        let (t, n) = st.time_above();
        notes = n;
        t
    });
    if !complete {
        notes.push(format!("the block has no \"{}\" line", b.end));
    }
    em.stats.records += 1;
    em.event(
        time,
        locator(&lines[0], n as u64),
        b.kind,
        Value::Object(m),
        notes,
    )?;
    for l in own {
        let s = l.text.trim_end();
        let Some(ts) = stamp(s) else { continue };
        let (time, notes) = match (ts.ticks, ts.offset) {
            (Ok(t), Some(o)) => (
                utc_text(Ok(t - i64::from(o) * 600_000_000), ts.raw, LINE),
                vec![],
            ),
            (Ok(t), None) => st.bare_time(t, ts.raw),
            (Err(why), _) => (invalid_text(ts.raw, why, LINE), vec![]),
        };
        st.saw(&time, l.number);
        let (label, rest) = section(ts.rest);
        let (kind, f) = classify(rest);
        message(l, kind, label, rest, f, time, notes, 1, em)?;
    }
    Ok(n)
}

fn other(m: &mut Map<String, Value>, rest: Vec<&str>) {
    if !rest.is_empty() {
        m.insert("other".into(), json!(rest));
    }
}

/// A resource scan: what was scanned, then each threat with the resources it
/// was found in.
fn scan(inside: &[&str], st: &State<'_>, m: &mut Map<String, Value>) -> Option<TimeField> {
    let mut time = None;
    let (mut scanned, mut found): (Vec<Value>, Vec<Value>) = (vec![], vec![]);
    let mut rest = Vec::new();
    for s in inside {
        let (k, v) = s.split_once(':').unwrap_or((s, ""));
        // the last resource of the last threat, or of what was scanned
        let resource = |found: &mut Vec<Value>, scanned: &mut Vec<Value>, new: bool| {
            let list = match found.last_mut() {
                Some(f) => {
                    if !f["resources"].is_array() {
                        f["resources"] = json!([]);
                    }
                    f["resources"].as_array_mut()
                }
                None => None,
            };
            let list = match list {
                Some(l) => l,
                None => scanned,
            };
            if new || list.is_empty() {
                list.push(json!({}));
            }
            list.len()
        };
        let set = |found: &mut Vec<Value>, scanned: &mut Vec<Value>, k: &str, v: Value| {
            let r = match found.last_mut() {
                Some(f) => f["resources"].as_array_mut().and_then(|l| l.last_mut()),
                None => scanned.last_mut(),
            };
            if let Some(r) = r {
                r[k] = v;
            }
        };
        match k {
            "Scan ID" => put(m, "scan_id", v),
            "Scan Source" => {
                m.insert("scan_source".into(), number(v));
            }
            "Start Time" => time = Some(st.local(v, "mplog.scan_start_time")),
            "End Time" => {
                m.insert("end_time".into(), time_value(st.local(v, "")));
            }
            "Explicit resource to scan" => {}
            "Result Count" => {
                m.insert("result_count".into(), number(v));
            }
            "Threat Name" => found.push(json!({"threat": v})),
            "Unknown File" => found.push(json!({"threat": null, "unknown_file": true})),
            "ID" | "Severity" | "Identifier" if !found.is_empty() => {
                let k = match k {
                    "ID" => "threat_id",
                    "Severity" => "severity",
                    _ => "identifier",
                };
                // identifiers do not fit in a signed 64-bit number
                found.last_mut().unwrap()[k] = if k == "identifier" {
                    v.into()
                } else {
                    number(v)
                };
            }
            // counted by the list itself
            "Number of Resources" if !found.is_empty() => {}
            "Resource Schema" => {
                resource(&mut found, &mut scanned, true);
                set(&mut found, &mut scanned, "type", v.into());
            }
            "Resource Path" => {
                resource(&mut found, &mut scanned, false);
                set(&mut found, &mut scanned, "path", v.into());
            }
            "Extended Info - SigSeq" => set(&mut found, &mut scanned, "sigseq", v.into()),
            "Extended Info - SigSha" => set(&mut found, &mut scanned, "sigsha", v.into()),
            "Extended Info" => set(&mut found, &mut scanned, "extended_info", v.into()),
            "" => {}
            _ => rest.push(*s),
        }
    }
    for f in &mut found {
        *f = body(f.take());
    }
    if !scanned.is_empty() {
        m.insert("scanned".into(), scanned.into());
    }
    if !found.is_empty() {
        m.insert("found".into(), found.into());
    }
    other(m, rest);
    time
}

/// Threat actions: per threat what was asked for, then what was done to each
/// resource.
fn actions(inside: &[&str], st: &State<'_>, m: &mut Map<String, Value>) -> Option<TimeField> {
    let mut time = None;
    let mut threats: Vec<Value> = Vec::new();
    let mut rest = Vec::new();
    // the action or the file the next lines are about
    let mut open: Option<Value> = None;
    let close = |open: &mut Option<Value>, threats: &mut Vec<Value>| {
        if let Some(o) = open.take() {
            if threats.is_empty() {
                threats.push(json!({}));
            }
            let t = threats.last_mut().unwrap();
            if !t["actions"].is_array() {
                t["actions"] = json!([]);
            }
            t["actions"].as_array_mut().unwrap().push(o);
        }
    };
    for s in inside {
        let (k, v) = s.split_once(':').unwrap_or((s, ""));
        match k {
            "Start time" => time = Some(st.local(v, "mplog.action_start_time")),
            "End time" => {
                m.insert("end_time".into(), time_value(st.local(v, "")));
            }
            "Threat Name" => {
                close(&mut open, &mut threats);
                threats.push(json!({"threat": v}));
            }
            "Threat ID" => match (&mut open, threats.last_mut()) {
                (Some(_), _) => {}
                (None, Some(t)) => t["threat_id"] = number(v),
                (None, None) => rest.push(*s),
            },
            "Action" if !threats.is_empty() => {
                threats.last_mut().unwrap()["action"] = v.into();
            }
            "Resource action complete" => {
                // the lines above may hold the file's hash and owner
                match &mut open {
                    Some(o) if o["action"].is_null() => o["action"] = v.into(),
                    _ => {
                        close(&mut open, &mut threats);
                        open = Some(json!({"action": v}));
                    }
                }
            }
            "File to act on SHA1" => {
                close(&mut open, &mut threats);
                open = Some(json!({"sha1": v}));
            }
            "File owner" | "File Name" | "Schema" | "Path" | "Result" if open.is_some() => {
                let k = match k {
                    "File owner" => "owner",
                    "File Name" => "file_name",
                    "Schema" => "type",
                    "Path" => "path",
                    _ => "result",
                };
                open.as_mut().unwrap()[k] = if k == "result" { number(v) } else { v.into() };
                if k == "result" {
                    close(&mut open, &mut threats);
                }
            }
            "Finished threat ID" => close(&mut open, &mut threats),
            "Threat result" | "Threat status flags" | "Threat Effective RemovalPolicy"
                if !threats.is_empty() =>
            {
                let k = match k {
                    "Threat result" => "result",
                    "Threat status flags" => "status_flags",
                    _ => "effective_removal_policy",
                };
                threats.last_mut().unwrap()[k] = number(v);
            }
            "Result" => {
                m.insert("result".into(), number(v));
            }
            "Resource refcount" | "" => {}
            _ => rest.push(*s),
        }
    }
    close(&mut open, &mut threats);
    if !threats.is_empty() {
        m.insert("threats".into(), threats.into());
    }
    other(m, rest);
    time
}

fn telemetry(inside: &[&str], st: &State<'_>, m: &mut Map<String, Value>) -> Option<TimeField> {
    let mut time = None;
    let mut rest = Vec::new();
    for s in inside {
        let (k, v) = s.split_once(':').unwrap_or((s, ""));
        match k {
            "CreationTime" => time = Some(st.local(v, "mplog.telemetry_creation_time")),
            "ProcessCreationTime" => {
                let t = match v.parse::<u64>() {
                    Ok(f) => time_value(TimeField::from_filetime(f, "")),
                    Err(_) => v.into(),
                };
                m.insert("process_creation_time".into(), t);
            }
            "ProcessID" => {
                m.insert("pid".into(), number(v));
            }
            "SessionID" => {
                m.insert("session_id".into(), number(v));
            }
            "ThreatLevel" => {
                m.insert("threat_level".into(), number(v));
            }
            "GUID" => put(m, "guid", v),
            "SignatureID" => put(m, "signature_id", v),
            "SigSha" => put(m, "sigsha", v),
            "ImagePath" => put(m, "image_path", v),
            "ImagePathHash" => put(m, "image_path_hash", v),
            "TargetFileName" => put(m, "target_file_name", v),
            "TelemetryName" => put(m, "telemetry_name", v),
            "Operations" => put(m, "operations", v),
            "Taint Info" => put(m, "taint_info", v),
            "" => {}
            _ => rest.push(*s),
        }
    }
    other(m, rest);
    time
}

/// Real-time protection's counters: the times and exclusions as fields, the
/// counters as the lines they are.
fn counters(inside: &[&str], st: &State<'_>, m: &mut Map<String, Value>) {
    let mut list: Option<&'static str> = None;
    let mut rest = Vec::new();
    for s in inside {
        let (k, v) = s.split_once(':').unwrap_or((s, ""));
        let when = match k {
            "RTP Start" => "protection_start",
            "Last Perf" => "last_counters",
            "First RTP Scan" => "first_scan",
            _ => "",
        };
        if !when.is_empty() {
            list = None;
            let v = without_marks(v);
            let t = if v == "N/A" || v == "(null)" {
                Value::Null
            } else {
                time_value(st.local(&v, ""))
            };
            m.insert(when.into(), t);
            continue;
        }
        let begins = match k {
            "Process Exclusions" => Some("process_exclusions"),
            "Path Exclusions" => Some("path_exclusions"),
            "Ext Exclusions" => Some("extension_exclusions"),
            _ => None,
        };
        if let (Some(name), false) = (begins, s.starts_with(' ')) {
            list = begins;
            m.insert(name.into(), json!([]));
            continue;
        }
        match list {
            Some(l) if s.starts_with([' ', '\t']) => {
                if let Some(a) = m[l].as_array_mut() {
                    a.push(s.trim().into());
                }
            }
            _ if s.trim().is_empty() => {}
            _ => {
                list = None;
                rest.push(*s);
            }
        }
    }
    m.insert("counters".into(), json!(rest));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stamps() {
        let s = stamp("2020-08-01T21:48:49.825Z a b").unwrap();
        assert_eq!(
            (s.raw, s.offset, s.rest),
            ("2020-08-01T21:48:49.825Z", Some(0), "a b")
        );
        let s = stamp("2020-08-01T21:48:49.825-07:30 x").unwrap();
        assert_eq!((s.offset, s.rest), (Some(-450), "x"));
        let s = stamp("2020-08-01T21:48:49.825 x").unwrap();
        assert_eq!((s.offset, s.rest), (None, "x"));
        assert!(stamp("2020-02-30T21:48:49.825Z x").unwrap().ticks.is_err());
        for no in [
            "2020-08-01 21:48:49.825Z x",
            "2020-08-01T21:48:49.825Zx",
            "",
        ] {
            assert!(stamp(no).is_none(), "{no}");
        }
        // characters of several bytes where a digit or the zone would be
        assert!(stamp("2020-08-01T21:48:49.8\u{e9}\u{e9}").is_none());
        let s = stamp("2020-08-01T21:48:49.825 \u{e9}").unwrap();
        assert_eq!(s.rest, "\u{e9}");
    }

    #[test]
    fn header_times() {
        let f = |s| crate::timefmt::format_ticks(header_utc(s).unwrap()).unwrap();
        assert_eq!(
            f("08/01/2020 21:48:49.717895900 UTC (12656 ms since boot)"),
            "2020-08-01T21:48:49.7178959Z"
        );
        // 61 ms, not 613
        assert_eq!(
            f("02/10/2021 20:01:49.61348100 UTC (1 ms since boot)"),
            "2021-02-10T20:01:49.0613481Z"
        );
        assert_eq!(
            f("08/01/2020 21:48:28.0 UTC"),
            "2020-08-01T21:48:28.0000000Z"
        );
        assert!(header_utc("08/01/2020 21:48:28 UTC").is_err());
        assert!(block_time("\u{200e}08\u{200e}-\u{200e}01\u{200e}-\u{200e}2020 11:48:58").is_ok());
        assert!(block_time("N/A").is_err());
    }

    #[test]
    fn messages() {
        let f = |s: &str| {
            let (k, m) = classify(s);
            (k, Value::Object(m))
        };
        assert_eq!(
            f(
                r"ProcessImageName: a, b.exe, Pid: 58, TotalTime: 13, Count: 2, MaxTime: 9, MaxTimeFile: \Device\x, y.tmp, EstimatedImpact: 4%"
            ),
            (
                "scan_time",
                json!({"process": "a, b.exe", "pid": 58, "total_time_ms": 13, "count": 2, "max_time_ms": 9, "max_time_file": r"\Device\x, y.tmp", "estimated_impact_percent": 4})
            )
        );
        let (k, m) = f(
            r"[Mini-filter] Blocked file(#2): \Device\a b.txt. Process: \Device\p, q.exe, Status: 0x0, State: 16, ScanRequest #28, FileId: 0x1, Reason: OnClose, IoStatusBlockForNewFile: 0x2, DesiredAccess:0x0, FileAttributes:0x20, ScanAttributes:0x10, AccessStateFlags:0x801, BackingFileInfo: 0x0, 0x0, 0x0:0\0x0:0",
        );
        assert_eq!(k, "file_blocked");
        assert_eq!(m["path"], r"\Device\a b.txt");
        assert_eq!(m["process"], r"\Device\p, q.exe");
        assert_eq!(m["scan_request"], 28);
        assert_eq!(m["backing_file_info"], r"0x0, 0x0, 0x0:0\0x0:0");
        assert_eq!(
            f(
                r"DETECTION_CLEANEVENT MPSOURCE_REALTIME MP_THREAT_ACTION_QUARANTINE 0 Trojan:JS/A.B file:C:\a;b.js;containerfile:C:\c.zip;"
            ),
            (
                "detection_cleaned",
                json!({"source": "MPSOURCE_REALTIME", "action": "MP_THREAT_ACTION_QUARANTINE", "result": "0", "threat": "Trojan:JS/A.B",
                    "resources": [{"type": "file", "path": r"C:\a;b.js"}, {"type": "containerfile", "path": r"C:\c.zip"}]})
            )
        );
        assert_eq!(
            f(r"Issuing SDN query for C:\P (x86)\a.exe (\Device\P (x86)\a.exe) (sha1=11, sha2=22)")
                .1,
            json!({"path": r"C:\P (x86)\a.exe", "device_path": r"\Device\P (x86)\a.exe", "sha1": "11", "sha256": "22"})
        );
        // a known start with the rest missing stays a message, with no fields
        assert_eq!(f("ProcessImageName: a.exe, Pid"), ("message", json!({})));
        assert_eq!(section("Engine: EMS x"), (Some("Engine"), "EMS x"));
    }
}
