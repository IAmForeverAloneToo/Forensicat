//! Text logs Windows programs keep: Defender's support logs (`MPLog-*`,
//! `MPDetection-*`, `MpCmdRun.log`), AnyDesk, TeamViewer and ScreenConnect,
//! PowerShell's command history (PSReadLine), and logs in Configuration
//! Manager's format, which the Intune Management Extension writes.
//! docs/app-logs.md describes each.
//!
//! The readers are this crate's own. A file is recognised by its content;
//! the name decides only where the content cannot (PSReadLine's history is
//! plain commands). A file that has the name and other content is reported,
//! not decoded.
//!
//! What a log writes in local time is converted with the offset the log
//! itself states where it states one ([`KnownOffset`]), else with the time
//! zone of the input, else kept local. ScreenConnect's session database is
//! read by the SQLite reader (`crate::browser`).

pub mod anydesk;
pub mod cmtrace;
pub mod mpcmdrun;
pub mod mplog;
pub mod psreadline;
pub mod rows;
pub mod screenconnect;
pub mod teamviewer;

use std::io::{self, Read};
use std::path::Path;

use serde_json::{Map, Value};

use crate::artifacts::text::{self, local_text, Text};
use crate::artifacts::{read_limited, Emitter, Stats};
use crate::evtx_source::Sink;
use crate::localtime::{offset_text, Zone};
use crate::model::{Severity, SourceRef};
use crate::timefmt::TimeField;

pub const DEFENDER_LOG: &str = "defender_log";
pub const ANYDESK: &str = "anydesk_log";
pub const TEAMVIEWER: &str = "teamviewer_log";
pub const SCREENCONNECT: &str = "screenconnect_config";
/// ScreenConnect's `Session.db`: read by the SQLite reader.
pub const SCREENCONNECT_DATABASE: &str = "screenconnect_database";
pub const POWERSHELL_HISTORY: &str = "powershell_history";
pub const CMTRACE: &str = "cmtrace_log";

/// The artifacts this module's readers write events for.
pub const ARTIFACTS: [&str; 6] = [
    DEFENDER_LOG,
    ANYDESK,
    TEAMVIEWER,
    SCREENCONNECT,
    POWERSHELL_HISTORY,
    CMTRACE,
];

pub const DECODER: &str = "Forensicat Windows application log readers (src/applogs)";
pub const DECODER_SOURCE: &str = "this repository";

/// Errors about single lines are written one by one up to this many of a
/// kind in a file; one more gives the count of the rest.
pub const MAX_LINE_ERRORS: u64 = 50;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// `MPLog-*.log` and `MPDetection-*.log`.
    MpLog,
    MpCmdRun,
    AnyDeskTrace,
    AnyDeskConnections,
    AnyDeskTransfers,
    TeamViewerLog,
    TeamViewerConnections(teamviewer::Direction),
    PsReadLine,
    CmTrace,
    ScreenConnectUsers,
    ScreenConnectSettings,
    /// Named like one of these logs and holding nothing.
    Empty(&'static str),
}

impl Kind {
    pub fn artifact(self) -> &'static str {
        match self {
            Kind::MpLog | Kind::MpCmdRun => DEFENDER_LOG,
            Kind::AnyDeskTrace | Kind::AnyDeskConnections | Kind::AnyDeskTransfers => ANYDESK,
            Kind::TeamViewerLog | Kind::TeamViewerConnections(_) => TEAMVIEWER,
            Kind::PsReadLine => POWERSHELL_HISTORY,
            Kind::CmTrace => CMTRACE,
            Kind::ScreenConnectUsers | Kind::ScreenConnectSettings => SCREENCONNECT,
            Kind::Empty(a) => a,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Detection {
    Found(Kind),
    /// Named like one of these files, but its content says it is not.
    Unsupported(String),
    No,
}

/// What a file's name says it is.
fn by_name(name: &str) -> Option<Kind> {
    let ends = |s: &str| name.ends_with(s);
    // rotated copies: `ad.trace.1`, `TeamViewer15_Logfile_OLD.log`
    if ends(".trace") && name.starts_with("ad") {
        return Some(Kind::AnyDeskTrace);
    }
    match name {
        "connection_trace.txt" => return Some(Kind::AnyDeskConnections),
        "file_transfer_trace.txt" => return Some(Kind::AnyDeskTransfers),
        "connections_incoming.txt" => {
            return Some(Kind::TeamViewerConnections(teamviewer::Direction::Incoming))
        }
        "mpcmdrun.log" => return Some(Kind::MpCmdRun),
        _ => {}
    }
    if (name.starts_with("mplog-") || name.starts_with("mpdetection-")) && ends(".log") {
        Some(Kind::MpLog)
    } else if name.starts_with("teamviewer") && name.contains("_logfile") {
        Some(Kind::TeamViewerLog)
    } else if psreadline::is_name(name) {
        Some(Kind::PsReadLine)
    } else {
        None
    }
}

/// How much of a file detection looks at.
const HEAD: u64 = 64 << 10;

/// Which of these logs a file is.
pub fn detect(rel: &str, path: &Path) -> io::Result<Detection> {
    let mut head = Vec::new();
    std::fs::File::open(path)?
        .take(HEAD)
        .read_to_end(&mut head)?;
    Ok(detect_head(rel, &head))
}

pub fn detect_head(rel: &str, head: &[u8]) -> Detection {
    let name = rel.rsplit('/').next().unwrap_or(rel).to_ascii_lowercase();
    let named = by_name(&name);
    if head.is_empty() {
        return match named {
            Some(k) => Detection::Found(Kind::Empty(k.artifact())),
            None => Detection::No,
        };
    }
    // binary content is none of these; UTF-16 text is seen by its mark or
    // by its zero bytes
    if text::sniff(head).0 == text::Encoding::Utf8 && head[..head.len().min(1024)].contains(&0) {
        return match named {
            Some(_) => not_text(&name),
            None => Detection::No,
        };
    }
    let t = text::decode(head);
    let lines: Vec<&str> = t.lines.iter().map(|l| l.text.as_str()).collect();
    if mpcmdrun::head_fits(&lines) {
        return Detection::Found(Kind::MpCmdRun);
    }
    if mplog::head_fits(&lines) {
        return Detection::Found(Kind::MpLog);
    }
    if cmtrace::head_fits(&lines) {
        return Detection::Found(Kind::CmTrace);
    }
    if anydesk::trace_head_fits(&lines) {
        return Detection::Found(Kind::AnyDeskTrace);
    }
    if anydesk::connections_head_fits(&lines) {
        return Detection::Found(Kind::AnyDeskConnections);
    }
    if anydesk::transfers_head_fits(&lines) {
        return Detection::Found(Kind::AnyDeskTransfers);
    }
    if let Some(d) = teamviewer::connections_head_fits(&lines) {
        return Detection::Found(Kind::TeamViewerConnections(d));
    }
    if teamviewer::log_head_fits(&lines, named == Some(Kind::TeamViewerLog)) {
        return Detection::Found(Kind::TeamViewerLog);
    }
    if let Some(k) = screenconnect::detect(rel, &name, &lines) {
        return Detection::Found(k);
    }
    match named {
        // plain commands: nothing in the content can be checked
        Some(Kind::PsReadLine) => Detection::Found(Kind::PsReadLine),
        Some(k) => Detection::Unsupported(format!(
            "named like {} but none of its first lines has that log's form; not decoded",
            match k {
                Kind::MpLog => "a Defender support log (MPLog-*.log, MPDetection-*.log)",
                Kind::MpCmdRun => "the Defender command line tool's log (MpCmdRun.log)",
                Kind::AnyDeskTrace => "an AnyDesk trace (ad.trace, ad_svc.trace)",
                Kind::AnyDeskConnections =>
                    "AnyDesk's list of incoming sessions (connection_trace.txt)",
                Kind::AnyDeskTransfers =>
                    "AnyDesk's list of file transfers (file_transfer_trace.txt)",
                Kind::TeamViewerConnections(_) => "TeamViewer's list of connections",
                _ => "a TeamViewer log (TeamViewer*_Logfile.log)",
            }
        )),
        None => Detection::No,
    }
}

fn not_text(name: &str) -> Detection {
    Detection::Unsupported(format!(
        "named like a text log ({name}) but its content is not text; not decoded"
    ))
}

/// A UTC offset a log states for its own local times.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownOffset {
    /// East of UTC.
    pub minutes: i32,
    /// The local time it was stated for, in ticks.
    pub local: i64,
    pub line: u64,
    /// What on that line says so.
    pub from: &'static str,
}

/// A local time of a log that may state its own offset. The input's time
/// zone is used when it has the stated offset at the stated time, since it
/// also knows about daylight saving; where the two differ the log is right
/// about its own clock (the zone can have been changed since).
pub fn local_time(
    parsed: Result<i64, String>,
    raw: &str,
    field: &'static str,
    zone: &Result<Zone, String>,
    known: Option<&KnownOffset>,
) -> TimeField {
    let Some(k) = known else {
        return local_text(parsed, raw, field, zone);
    };
    if let Ok(z) = zone {
        if z.to_utc(k.local)
            .is_ok_and(|c| c.offset_minutes == k.minutes)
        {
            return local_text(parsed, raw, field, zone);
        }
    }
    let name = format!(
        "UTC{}, which line {} of this log states ({})",
        offset_text(k.minutes),
        k.line,
        k.from
    );
    let fixed = Ok(Zone::new(-k.minutes, 0, 0, None, &name));
    let mut f = local_text(parsed, raw, field, &fixed);
    if let Some(l) = &mut f.local {
        // an offset alone does not say
        l.daylight_saving = None;
    }
    f
}

/// Counts of times by how they were converted, and the zone, for the
/// manifest.
fn time_facts(em: &mut Facts, zone: &Result<Zone, String>, converted: u64, kept: u64) {
    if converted + kept == 0 {
        return;
    }
    em.set(
        "input_time_zone",
        match zone {
            Ok(z) => serde_json::json!({"name": z.name, "sources": z.sources}),
            Err(why) => serde_json::json!({"unknown": why}),
        },
    );
}

/// What a reader says about a file in the manifest.
#[derive(Debug, Default)]
pub struct Facts(Map<String, Value>);

impl Facts {
    pub fn set(&mut self, k: &str, v: impl Into<Value>) {
        let v = v.into();
        if !v.is_null() {
            self.0.insert(k.into(), v);
        }
    }
    /// A count, when there is something to count.
    pub fn count(&mut self, k: &str, n: u64) {
        if n > 0 {
            self.set(k, n);
        }
    }
}

/// Errors about single lines, the first [`MAX_LINE_ERRORS`] one by one.
pub struct LineErrors {
    code: &'static str,
    n: u64,
}

impl LineErrors {
    pub fn new(code: &'static str) -> LineErrors {
        LineErrors { code, n: 0 }
    }

    pub fn add<S: Sink>(
        &mut self,
        em: &mut Emitter<'_, S>,
        message: String,
        offset: u64,
    ) -> io::Result<()> {
        self.n += 1;
        if self.n <= MAX_LINE_ERRORS {
            em.error(Severity::Error, "decode", self.code, message, Some(offset))?;
        }
        Ok(())
    }

    pub fn finish<S: Sink>(self, em: &mut Emitter<'_, S>) -> io::Result<u64> {
        if self.n > MAX_LINE_ERRORS {
            em.error(
                Severity::Error,
                "decode",
                self.code,
                format!(
                    "{} more lines like the {MAX_LINE_ERRORS} reported one by one",
                    self.n - MAX_LINE_ERRORS
                ),
                None,
            )?;
        }
        Ok(self.n)
    }
}

/// `line` and `file_offset`, and `lines` when the entry has several.
pub fn locator(line: &text::Line, lines: u64) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("line".into(), line.number.into());
    if lines > 1 {
        m.insert("lines".into(), lines.into());
    }
    m.insert("file_offset".into(), line.offset.into());
    m
}

/// An event body without the fields that have no value.
pub fn body(v: Value) -> Value {
    match v {
        Value::Object(mut m) => {
            m.retain(|_, v| !v.is_null());
            Value::Object(m)
        }
        v => v,
    }
}

/// Left-to-right marks, which Windows puts around the parts of a date it
/// formats for the user's locale.
pub fn without_marks(s: &str) -> String {
    s.chars()
        .filter(|c| !matches!(c, '\u{200e}' | '\u{200f}'))
        .collect()
}

/// The account a file is from: the folder under `Users`, or the folder a
/// collection keeps the program's files in per user (`above` is the folder
/// name that comes right before or after it).
pub fn user_of(rel: &str) -> Option<String> {
    let parts: Vec<&str> = rel.split('/').collect();
    let folders = &parts[..parts.len().saturating_sub(1)];
    let at = |n: &str| folders.iter().rposition(|p| p.eq_ignore_ascii_case(n));
    if at("systemprofile").is_some()
        || folders
            .iter()
            .any(|p| p.to_ascii_lowercase().starts_with("systemprofile_"))
    {
        return Some("SYSTEM".into());
    }
    if let Some(i) = at("Users") {
        return folders.get(i + 1).map(|s| s.to_string());
    }
    // pounce: 05_UserData/<user>/PSReadLine, 04_Execution/RemoteAccess/<program>/<user>
    if let Some(i) = at("05_UserData") {
        return folders.get(i + 1).map(|s| s.to_string());
    }
    if let Some(i) = at("RemoteAccess") {
        return folders
            .get(i + 2)
            .filter(|p| {
                let p = p.to_ascii_lowercase();
                p != "programdata"
                    && !p.starts_with("program files")
                    && !p.starts_with("screenconnect")
            })
            .map(|s| s.to_string());
    }
    None
}

/// Decode one file [`detect`] found.
pub fn process<S: Sink>(
    kind: Kind,
    path: &Path,
    src: &SourceRef,
    zone: &Result<Zone, String>,
    sink: &mut S,
) -> io::Result<Stats> {
    let mut em = Emitter::new(src, sink);
    let mut facts = Facts::default();
    if let Kind::Empty(_) = kind {
        em.stats.format = "empty file".into();
        return Ok(em.stats);
    }
    let data = match read_limited(path)? {
        Ok(d) => d,
        Err(why) => {
            em.stats.unreadable = true;
            em.error(Severity::Error, "read", "read.too_large", why, None)?;
            return Ok(em.stats);
        }
    };
    let t = text::decode(&data);
    drop(data);
    replaced(&t, &mut em)?;
    facts.set("encoding", t.encoding.name());
    let rel = src.relative_path.as_str();
    match kind {
        Kind::MpLog => mplog::decode(&t, zone, &mut facts, &mut em)?,
        Kind::MpCmdRun => mpcmdrun::decode(&t, zone, &mut em)?,
        Kind::AnyDeskTrace => anydesk::decode_trace(&t, rel, &mut em)?,
        Kind::AnyDeskConnections => anydesk::decode_connections(&t, rel, &mut em)?,
        Kind::AnyDeskTransfers => anydesk::decode_transfers(&t, rel, &mut em)?,
        Kind::TeamViewerLog => teamviewer::decode_log(&t, rel, zone, &mut facts, &mut em)?,
        Kind::TeamViewerConnections(d) => teamviewer::decode_connections(d, &t, &mut em)?,
        Kind::PsReadLine => psreadline::decode(&t, rel, &mut em)?,
        Kind::CmTrace => cmtrace::decode(&t, zone, &mut facts, &mut em)?,
        Kind::ScreenConnectUsers => screenconnect::decode_users(&t, &mut em)?,
        Kind::ScreenConnectSettings => screenconnect::decode_settings(&t, rel, &mut em)?,
        Kind::Empty(_) => {}
    }
    let (c, k) = (
        em.stats.local_times_converted,
        em.stats.local_times_not_converted,
    );
    time_facts(&mut facts, zone, c, k);
    if !facts.0.is_empty() {
        em.stats.app_log = Some(Box::new(Value::Object(facts.0)));
    }
    Ok(em.stats)
}

fn replaced<S: Sink>(t: &Text, em: &mut Emitter<'_, S>) -> io::Result<()> {
    if t.replaced == 0 {
        return Ok(());
    }
    em.error(
        Severity::Warning,
        "decode",
        "text.invalid_encoding",
        format!(
            "{} characters are not valid {} and were replaced with U+FFFD",
            t.replaced,
            t.encoding.name()
        ),
        None,
    )
}

/// Why a file read without a problem has no events.
pub fn no_events_reason(kind: Kind) -> String {
    match kind {
        Kind::Empty(_) => "the file is empty".into(),
        _ => "decoded; it holds no entries".into(),
    }
}
