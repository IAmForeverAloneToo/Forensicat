//! Syslog files: `syslog`, `messages`, `auth.log`, `secure`, `kern.log`,
//! `cron`, `maillog` and any other text file whose lines have the same form.
//! Four line formats are read, mixed in one file if need be:
//!
//! - traditional (RFC 3164): `Nov  5 10:11:12 host program[pid]: message`, in
//!   the system's local time and without a year ([`super::year`]);
//! - RFC 3339: `2023-11-05T10:11:12.123456+01:00 host program[pid]: message`;
//! - the same with a severity word in the host's place, as ChromeOS writes;
//! - RFC 5424: `<PRI>1 time host program pid msgid [data] message`.
//!
//! A line with none of these belongs to the message before it.

use std::io;

use serde_json::{Map, Value};

use super::message::{self, Parsed};
use super::source::{head_lines, Lines, Source};
use super::year::{LastWritten, MonthDay, Years};
use crate::artifacts::text::{civil_ticks, digits, local_text, utc_text};
use crate::artifacts::Emitter;
use crate::evtx_source::Sink;
use crate::localtime::{LocalTime, Zone};
use crate::model::Severity;
use crate::timefmt::{TimeField, TimeStatus};

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];
const SEVERITIES: [&str; 8] = [
    "emergency",
    "alert",
    "critical",
    "error",
    "warning",
    "notice",
    "informational",
    "debug",
];
const FACILITIES: [&str; 24] = [
    "kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news", "uucp", "cron", "authpriv",
    "ftp", "ntp", "audit", "alert", "clock", "local0", "local1", "local2", "local3", "local4",
    "local5", "local6", "local7",
];
/// rsyslog's `syslogseverity-text` in upper case, as ChromeOS puts it.
const SEVERITY_WORDS: [&str; 12] = [
    "EMERG", "ALERT", "CRIT", "ERR", "WARNING", "NOTICE", "INFO", "DEBUG", "PANIC", "ERROR",
    "WARN", "VERBOSE",
];
/// Text joined to one message from the lines after it.
const MAX_CONTINUED: usize = 1 << 20;

/// A line's time as written.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Stamp {
    /// Month, day and time; the year where the line has one.
    Local(MonthDay, Option<i64>),
    /// UTC ticks (or why it is no time), and the line's own date and year.
    Absolute(Result<i64, &'static str>, MonthDay, i64),
}

/// A line's header.
#[derive(Debug, Clone, PartialEq)]
pub struct Header<'a> {
    pub stamp: Stamp,
    /// The time exactly as written.
    pub raw: &'a str,
    pub format: &'static str,
    pub priority: Option<u16>,
    pub severity_word: Option<&'a str>,
    pub host: Option<&'a str>,
    pub program: Option<&'a str>,
    pub pid: Option<&'a str>,
    pub msgid: Option<&'a str>,
    pub data: Option<&'a str>,
    pub message: &'a str,
}

fn month(s: &str) -> Option<i64> {
    MONTHS.iter().position(|m| *m == s).map(|i| i as i64 + 1)
}

/// `HH:MM:SS` and an optional fraction at `s`'s start: the values and the
/// length used.
fn clock(s: &str) -> Option<([i64; 4], usize)> {
    let b = s.as_bytes();
    if b.len() < 8 || b[2] != b':' || b[5] != b':' {
        return None;
    }
    let (h, m, sec) = (digits(s, 0, 2)?, digits(s, 3, 2)?, digits(s, 6, 2)?);
    let mut at = 8;
    let mut sub = 0;
    if b.len() > 9 && matches!(b[8], b'.' | b',') && b[9].is_ascii_digit() {
        let mut scale = 1_000_000;
        at = 9;
        while at < b.len() && b[at].is_ascii_digit() {
            sub += i64::from(b[at] - b'0') * scale;
            scale /= 10;
            at += 1;
        }
    }
    Some(([h, m, sec, sub], at))
}

/// `Nov  5 10:11:12`, `Nov 05 2023 10:11:12` or `Nov  5 10:11:12.123` at the
/// start of a line: the time and its length.
pub fn traditional_time(s: &str) -> Option<(MonthDay, Option<i64>, usize)> {
    let mon = month(s.get(..3)?)?;
    let b = s.as_bytes();
    if b.get(3) != Some(&b' ') {
        return None;
    }
    // the day is two characters, padded with a space; some write one
    let (day, mut at) = match (b.get(4)?, b.get(5)?) {
        (b' ', d) if d.is_ascii_digit() => (i64::from(d - b'0'), 6),
        (a, d) if a.is_ascii_digit() && d.is_ascii_digit() => (digits(s, 4, 2)?, 6),
        (a, b' ') if a.is_ascii_digit() => (i64::from(a - b'0'), 5),
        _ => return None,
    };
    if b.get(at) != Some(&b' ') {
        return None;
    }
    at += 1;
    let mut year = None;
    if b.get(at + 4) == Some(&b' ') {
        if let Some(y) = digits(s, at, 4) {
            year = Some(y);
            at += 5;
        }
    }
    let ([hour, minute, second, sub], n) = clock(s.get(at..)?)?;
    Some((
        MonthDay {
            month: mon,
            day,
            hour,
            minute,
            second,
            sub,
        },
        year,
        at + n,
    ))
}

/// `2023-11-05T10:11:12.123456+01:00` (or `Z`, or `+0100`) at the start of a
/// line: UTC ticks, the date as written, the year and the length.
#[allow(clippy::type_complexity)]
pub fn iso_time(s: &str) -> Option<(Result<i64, &'static str>, MonthDay, i64, usize)> {
    let b = s.as_bytes();
    if b.len() < 20 || b[4] != b'-' || b[7] != b'-' || b[10] != b'T' {
        return None;
    }
    let (y, mo, d) = (digits(s, 0, 4)?, digits(s, 5, 2)?, digits(s, 8, 2)?);
    let ([hour, minute, second, sub], n) = clock(s.get(11..)?)?;
    let mut at = 11 + n;
    let offset = match b.get(at)? {
        b'Z' => {
            at += 1;
            0
        }
        sign @ (b'+' | b'-') => {
            let h = digits(s, at + 1, 2)?;
            let colon = usize::from(b.get(at + 3) == Some(&b':'));
            let m = digits(s, at + 3 + colon, 2)?;
            at += 5 + colon;
            let o = h * 3600 + m * 60;
            if *sign == b'-' {
                -o
            } else {
                o
            }
        }
        _ => return None,
    };
    let md = MonthDay {
        month: mo,
        day: d,
        hour,
        minute,
        second,
        sub,
    };
    let utc = md
        .in_year(y)
        .map(|t| t - offset * 10_000_000)
        .map_err(|_| "not a date and time of the calendar");
    Some((utc, md, y, at))
}

/// `program[pid]: ` or `program: ` at the start: program, pid, length.
fn tag(s: &str) -> Option<(&str, Option<&str>, usize)> {
    let b = s.as_bytes();
    let end = b
        .iter()
        .take(128)
        .position(|&c| c == b':' || c == b'[' || c == b' ')?;
    if end == 0 {
        return None;
    }
    let mut at = end;
    let mut pid = None;
    if b[at] == b'[' {
        let close = s[at..].bytes().take(64).position(|c| c == b']')? + at;
        pid = Some(&s[at + 1..close]);
        at = close + 1;
    }
    // macOS: `name[pid] <Info>: message`
    if s[at..].starts_with(" <") {
        if let Some(p) = s[at..].bytes().take(16).position(|c| c == b'>') {
            at += p + 1;
        }
    }
    // the space tells a tag from an IPv6 address in the host's place
    if b.get(at) != Some(&b':') || !matches!(b.get(at + 1), None | Some(b' ')) {
        return None;
    }
    Some((&s[..end], pid, at + 1))
}

fn word(s: &str) -> (&str, &str) {
    s.split_once(' ').unwrap_or((s, ""))
}

fn nil(s: &str) -> Option<&str> {
    (!s.is_empty() && s != "-").then_some(s)
}

/// RFC 5424 after `<PRI>1 `.
fn rfc5424(rest: &str) -> Option<Header<'_>> {
    let (raw, after) = word(rest);
    let (utc, md, y, n) = iso_time(raw)?;
    if n != raw.len() {
        return None;
    }
    let (host, after) = word(after);
    let (program, after) = word(after);
    let (pid, after) = word(after);
    let (msgid, after) = word(after);
    // structured data: `-` or one or more `[...]`, in which `]` is escaped
    let (data, message) = if let Some(m) = after.strip_prefix('-') {
        (None, m)
    } else if after.starts_with('[') {
        let (mut quoted, mut escaped, mut end) = (false, false, after.len());
        for (i, c) in after.char_indices() {
            match c {
                _ if escaped => escaped = false,
                '\\' => escaped = true,
                '"' => quoted = !quoted,
                ']' if !quoted && !after[i + 1..].starts_with('[') => {
                    end = i + 1;
                    break;
                }
                _ => {}
            }
        }
        (Some(&after[..end]), &after[end..])
    } else {
        (None, after)
    };
    Some(Header {
        stamp: Stamp::Absolute(utc, md, y),
        raw,
        format: "rfc5424",
        priority: None,
        severity_word: None,
        host: nil(host),
        program: nil(program),
        pid: nil(pid),
        msgid: nil(msgid),
        data,
        // one space ends the structured data; rsyslog keeps the one after a
        // tag's colon as the message's first character
        message: {
            let m = message.strip_prefix(' ').unwrap_or(message);
            m.strip_prefix(' ').unwrap_or(m)
        },
    })
}

/// Read one line's header, or `None` when the line has none.
pub fn header(line: &str) -> Option<Header<'_>> {
    let mut s = line;
    let mut priority = None;
    if let Some(r) = s.strip_prefix('<') {
        let (p, r) = r.split_once('>')?;
        if p.is_empty() || p.len() > 3 {
            return None;
        }
        priority = Some(p.parse::<u16>().ok().filter(|p| *p <= 191)?);
        if let Some(r) = r.strip_prefix("1 ") {
            let mut h = rfc5424(r)?;
            h.priority = priority;
            return Some(h);
        }
        s = r;
    }
    let (stamp, n, format) = if let Some((md, y, n)) = traditional_time(s) {
        (Stamp::Local(md, y), n, "traditional")
    } else {
        let (utc, md, y, n) = iso_time(s)?;
        (Stamp::Absolute(utc, md, y), n, "rfc3339")
    };
    let raw = &s[..n];
    let mut rest = &s[n..];
    let mut h = Header {
        stamp,
        raw,
        format,
        priority,
        severity_word: None,
        host: None,
        program: None,
        pid: None,
        msgid: None,
        data: None,
        message: "",
    };
    if let Some(m) = rest.strip_prefix(':') {
        // `Mar 11 09:39:39: --- last message repeated 5 times ---`
        h.message = m.trim_start();
        return Some(h);
    }
    rest = match rest.strip_prefix(' ') {
        Some(r) => r,
        None if rest.is_empty() => return Some(h),
        None => return None,
    };
    let (first, after) = word(rest);
    if format == "rfc3339" && SEVERITY_WORDS.contains(&first) {
        h.severity_word = Some(first);
        rest = after;
    } else if tag(rest).is_none() || after.is_empty() {
        h.host = nil(first);
        rest = after;
    }
    match tag(rest) {
        Some((p, pid, n)) => {
            h.program = Some(p);
            h.pid = pid.filter(|p| !p.is_empty());
            h.message = rest[n..].strip_prefix(' ').unwrap_or(&rest[n..]);
        }
        None => h.message = rest,
    }
    Some(h)
}

/// Whether the first lines of a file are syslog lines: at least one with a
/// program name and a colon, and headers on no fewer than a third of them.
pub fn head_fits(head: &[u8]) -> bool {
    let (mut lines, mut headers, mut tagged) = (0usize, 0usize, 0usize);
    for l in head_lines(head, 60) {
        let l = strip_nuls(l);
        if l.is_empty() {
            continue;
        }
        let t = String::from_utf8_lossy(l);
        if t.contains('\0') {
            return false;
        }
        lines += 1;
        if let Some(h) = header(&t) {
            headers += 1;
            tagged += usize::from(h.program.is_some());
        }
    }
    tagged > 0 && headers * 3 >= lines
}

/// After a power loss a log can hold a run of zero bytes before the first
/// line written since.
fn strip_nuls(b: &[u8]) -> &[u8] {
    let n = b.iter().take_while(|&&c| c == 0).count();
    &b[n..]
}

/// `message repeated 3 times: [ text]`: the count and the text.
fn repeated(m: &str) -> Option<(u64, &str)> {
    let r = m.trim_start().strip_prefix("message repeated ")?;
    let (n, r) = r.split_once(" times: [")?;
    Some((n.parse().ok()?, r.strip_suffix(']')?.trim_start()))
}

/// A time whose line has no year and nothing in the input supplies one.
fn without_year(md: &MonthDay, raw: &str, field: &'static str) -> TimeField {
    TimeField {
        status: TimeStatus::Local,
        value: None,
        filetime: None,
        raw: Some(raw.to_string()),
        reason: Some("the log line has no year, and nothing in the input says which it is".into()),
        field,
        local: Some(LocalTime {
            wall_clock: md.text(),
            utc_offset: None,
            daylight_saving: None,
            zone: None,
            note: None,
        }),
    }
}

/// The time of a line in local time, with the year from the line or from
/// `years`; and the note that says where the year came from.
pub fn local_time(
    md: &MonthDay,
    year: Option<i64>,
    years: &Years,
    index: u64,
    raw: &str,
    field: &'static str,
    zone: &Result<Zone, String>,
) -> (TimeField, Vec<String>) {
    if let Some(y) = year {
        return (local_text(md.in_year(y), raw, field, zone), vec![]);
    }
    // a date no year has is not a time, whatever the year
    if md.in_year(2000).is_err() {
        return (
            crate::artifacts::text::invalid_text(
                raw,
                md.in_year(2000).unwrap_err().replace("2000-", ""),
                field,
            ),
            vec![],
        );
    }
    match years.year(index) {
        None => (without_year(md, raw, field), vec![]),
        Some((y, from)) => (
            local_text(md.in_year(y), raw, field, zone),
            vec![format!("the line has no year; {y} comes from {from}")],
        ),
    }
}

struct Pending {
    time: TimeField,
    notes: Vec<String>,
    loc: Map<String, Value>,
    body: Map<String, Value>,
    program: String,
    message: String,
    more: u64,
    cut: bool,
}

pub struct Facts {
    pub years: Years,
    /// Lines read without a year.
    pub yearless: u64,
}

/// First pass: what the lines say about their years.
pub fn survey(
    src: &Source,
    written: Option<&LastWritten>,
    read: &dyn Fn(&str) -> Option<(Stamp, String)>,
) -> Facts {
    let mut f = Facts {
        years: Years::default(),
        yearless: 0,
    };
    if let Ok(r) = src.open() {
        let mut lines = Lines::new(r);
        while let Ok(Some(l)) = lines.next_line() {
            let t = String::from_utf8_lossy(strip_nuls(l.bytes));
            match read(&t) {
                Some((Stamp::Local(md, None), m)) => {
                    f.yearless += 1;
                    f.years.line(&md, &m);
                }
                Some((Stamp::Local(md, Some(y)) | Stamp::Absolute(Ok(_), md, y), _)) => {
                    f.years.dated_line(&md, y)
                }
                Some((Stamp::Absolute(Err(_), ..), _)) | None => {}
            }
        }
    }
    f.years.finish(written);
    f
}

fn stamp_of(line: &str) -> Option<(Stamp, String)> {
    header(line).map(|h| {
        let m = if h.message.contains("audit(") || h.message.contains("system clock") {
            h.message.to_string()
        } else {
            String::new()
        };
        (h.stamp, m)
    })
}

/// A line `journalctl` writes between the messages of its syslog-like output,
/// about its own listing: no message, and not part of one. The installer of
/// Red Hat systems leaves such a file in `/var/log/anaconda/journal.log`.
fn journalctl_mark(line: &str) -> bool {
    if line.starts_with("-- cursor: ") {
        return true;
    }
    let Some(x) = line
        .trim_end()
        .strip_prefix("-- ")
        .and_then(|x| x.strip_suffix(" --"))
    else {
        return false;
    };
    ["Reboot", "No entries"].contains(&x)
        || x.starts_with("Logs begin at ")
        || x.starts_with("Journal begins at ")
        || x.strip_prefix("Boot ")
            .is_some_and(|id| id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()))
}

pub fn decode<S: Sink>(
    src: &Source,
    zone: &Result<Zone, String>,
    written: Option<&LastWritten>,
    em: &mut Emitter<'_, S>,
) -> io::Result<Value> {
    let facts = survey(src, written, &stamp_of);
    let mut formats: std::collections::BTreeMap<&'static str, u64> = Default::default();
    let mut lines = Lines::new(src.open()?);
    let mut pending: Option<Pending> = None;
    let mut dated = 0u64;
    let (mut orphans, mut orphan_at, mut zero_bytes, mut zero_at) = (0u64, 0u64, 0u64, 0u64);
    let mut replaced = 0u64;
    loop {
        let l = match lines.next_line() {
            Ok(Some(l)) => l,
            Ok(None) => break,
            Err(e) => {
                super::read_error(em, &e, 0)?;
                break;
            }
        };
        let bytes = strip_nuls(l.bytes);
        let nuls = (l.bytes.len() - bytes.len()) as u64;
        if nuls > 0 {
            if zero_bytes == 0 {
                zero_at = l.offset;
            }
            zero_bytes += nuls;
        }
        let text = String::from_utf8_lossy(bytes);
        if matches!(text, std::borrow::Cow::Owned(_)) {
            replaced += 1;
        }
        let Some(h) = header(&text) else {
            if text.trim().is_empty() || journalctl_mark(&text) {
                continue;
            }
            match &mut pending {
                Some(p) => {
                    p.more += 1;
                    if p.message.len() + text.len() < MAX_CONTINUED {
                        p.message.push('\n');
                        p.message.push_str(&text);
                    } else {
                        p.cut = true;
                    }
                }
                None => {
                    if orphans == 0 {
                        orphan_at = l.offset;
                    }
                    orphans += 1;
                }
            }
            continue;
        };
        if let Some(p) = pending.take() {
            emit(p, em)?;
        }
        em.stats.records += 1;
        *formats.entry(h.format).or_default() += 1;
        const FIELD: &str = "syslog.timestamp";
        let (time, mut notes) = match h.stamp {
            Stamp::Local(md, y) => local_time(&md, y, &facts.years, dated, h.raw, FIELD, zone),
            Stamp::Absolute(utc, ..) => {
                (utc_text(utc.map_err(str::to_string), h.raw, FIELD), vec![])
            }
        };
        if !matches!(h.stamp, Stamp::Absolute(Err(_), ..)) {
            dated += 1;
        }
        if l.cut > 0 {
            notes.push(format!(
                "the line is {} bytes longer than is read; its end is left out",
                l.cut
            ));
        }
        let mut loc = Map::new();
        loc.insert("line".into(), l.number.into());
        loc.insert(src.offset_key().into(), (l.offset + nuls).into());
        let mut body = Map::new();
        let mut put = |k: &str, v: Option<&str>| {
            if let Some(v) = v {
                body.insert(k.into(), v.into());
            }
        };
        put("host", h.host);
        put("program", h.program);
        put("pid", h.pid);
        put("msgid", h.msgid);
        put("structured_data", h.data);
        put("severity", h.severity_word);
        if let Some(p) = h.priority {
            put("severity", SEVERITIES.get(usize::from(p % 8)).copied());
            put("facility", FACILITIES.get(usize::from(p / 8)).copied());
        }
        body.insert("format".into(), h.format.into());
        let program = h.program.unwrap_or("").to_string();
        let message = h.message.to_string();
        pending = Some(Pending {
            time,
            notes,
            loc,
            body,
            program,
            message,
            more: 0,
            cut: false,
        });
    }
    if let Some(p) = pending.take() {
        emit(p, em)?;
    }
    if orphans > 0 {
        em.error(
            Severity::Warning,
            "decode",
            "syslog.lines_without_a_time",
            format!("{orphans} line(s) at the start of the file have no time and follow no message; no event for them"),
            Some(orphan_at),
        )?;
    }
    if zero_bytes > 0 {
        em.error(
            Severity::Warning,
            "decode",
            "syslog.zero_bytes",
            format!("{zero_bytes} zero bytes stand where log text should be: what a crash or power loss leaves, or an overwritten log; the lines after them are read"),
            Some(zero_at),
        )?;
    }
    if replaced > 0 {
        em.error(
            Severity::Warning,
            "decode",
            "text.invalid_encoding",
            format!(
                "{replaced} line(s) hold bytes that are not UTF-8; those were replaced with U+FFFD"
            ),
            None,
        )?;
    }
    em.stats.format = "syslog".into();
    Ok(serde_json::json!({
        "line_formats": formats,
        "year": year_facts(&facts),
    }))
}

/// For the manifest: whether the year was missing and what supplied it.
pub fn year_facts(f: &Facts) -> Value {
    if f.yearless == 0 {
        return Value::Null;
    }
    serde_json::json!({
        "lines_without_a_year": f.yearless,
        "year_of_first_line": f.years.year(0).map(|y| y.0),
        "from": f.years.year(0).map(|y| y.1),
        "new_years_counted": f.years.turns(),
    })
}

fn emit<S: Sink>(p: Pending, em: &mut Emitter<'_, S>) -> io::Result<()> {
    let mut body = Map::new();
    let rep = repeated(&p.message);
    let what: Option<Parsed> =
        message::parse(&p.program, rep.map_or(p.message.as_str(), |(_, t)| t));
    let kind = what.as_ref().map_or("message", |x| x.action);
    body.insert("kind".into(), kind.into());
    body.extend(p.body);
    if let Some((n, _)) = rep {
        body.insert("repeated".into(), n.into());
    }
    if p.more > 0 {
        body.insert("continuation_lines".into(), p.more.into());
    }
    if let Some(x) = &what {
        body.insert("parsed".into(), x.to_json());
    }
    let mut notes = p.notes;
    if p.cut {
        notes.push(format!(
            "the lines that belong to this message are more than {MAX_CONTINUED} bytes; the rest is left out"
        ));
    }
    body.insert("message".into(), p.message.into());
    em.event(p.time, p.loc, kind, Value::Object(body), notes)
}

/// `YYYY-MM-DD HH:MM:SS` at the start of a line (package logs).
pub fn plain_time(s: &str) -> Option<(Result<i64, String>, usize)> {
    let b = s.as_bytes();
    if b.len() < 16 || b[4] != b'-' || b[7] != b'-' || b[10] != b' ' {
        return None;
    }
    let (y, mo, d) = (digits(s, 0, 4)?, digits(s, 5, 2)?, digits(s, 8, 2)?);
    // apt writes two spaces between the date and the time
    let at = 10 + s[10..].bytes().take_while(|&c| c == b' ').count();
    let (h, m) = (digits(s, at, 2)?, digits(s, at + 3, 2)?);
    if b.get(at + 2) != Some(&b':') {
        return None;
    }
    let (sec, n) = if b.get(at + 5) == Some(&b':') {
        (digits(s, at + 6, 2)?, at + 8)
    } else {
        (0, at + 5)
    };
    Some((civil_ticks(y, mo, d, h, m, sec, 0), n))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn headers() {
        let h = header("Jan 22 07:53:01 my.host CRON[31051]: (root) CMD (x)").unwrap();
        assert_eq!(
            (h.host, h.program, h.pid, h.message),
            (
                Some("my.host"),
                Some("CRON"),
                Some("31051"),
                "(root) CMD (x)"
            )
        );
        let h = header("Mar  6 04:07:28 hostname log_tag this is debug").unwrap();
        assert_eq!((h.host, h.program), (Some("hostname"), None));
        assert_eq!(h.message, "log_tag this is debug");
        let h = header("Mar 11 09:39:39: --- last message repeated 5 times ---").unwrap();
        assert_eq!(
            (h.host, h.message),
            (None, "--- last message repeated 5 times ---")
        );
        let h =
            header("2016-10-25T12:37:24.987014-07:00 DEBUG kernel: [  316.5] wlan0: x").unwrap();
        assert_eq!(
            (h.severity_word, h.host, h.program),
            (Some("DEBUG"), None, Some("kernel"))
        );
        let h = header("2020-05-31T00:00:45.698463+00:00 localhost rsyslogd:  message repeated 76 times: [-- MARK --]").unwrap();
        assert_eq!(repeated(h.message), Some((76, "-- MARK --")));
        let h = header("<30>1 2021-03-06T04:07:38.263426+00:00 hostname systemd 1 - -  Stopping")
            .unwrap();
        assert_eq!(
            (h.priority, h.pid, h.msgid, h.message),
            (Some(30), Some("1"), None, "Stopping")
        );
        let h = header(r#"<165>1 2003-10-11T22:14:15.003Z m evntslog - ID47 [a@1 x="]\"" y="1"][b@2 z="3"] BOM"#).unwrap();
        assert_eq!(h.data, Some(r#"[a@1 x="]\"" y="1"][b@2 z="3"]"#));
        assert_eq!((h.msgid, h.message), (Some("ID47"), "BOM"));
        let h =
            header("Mar 11 19:26:45 osx-machine sockerfilterfw[1985] <Info>: launchd x").unwrap();
        assert_eq!(
            (h.program, h.pid, h.message),
            (Some("sockerfilterfw"), Some("1985"), "launchd x")
        );
        let h = header("Mar  6 04:07:28 fe80::1 sshd[7]: x").unwrap();
        assert_eq!((h.host, h.program), (Some("fe80::1"), Some("sshd")));
        for bad in [
            "MMM 22 07:54:32 h a[1]: x",
            "with another line",
            "2023-11-05 10:11:12 h p: x",
            "<999>1 2021-03-06T04:07:38Z h p - - - x",
            "Jan 22 07:5x:01 h p: x",
            "",
        ] {
            assert!(header(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn times() {
        let (t, _, _, n) = iso_time("2016-10-25T12:37:23.297265-07:00 x").unwrap();
        assert_eq!(n, 32);
        assert_eq!(
            crate::timefmt::format_ticks(t.unwrap()).unwrap(),
            "2016-10-25T19:37:23.2972650Z"
        );
        assert!(iso_time("2016-13-25T12:37:23Z x").unwrap().0.is_err());
        assert!(iso_time("2016-10-25T12:37:23 no zone").is_none());
        let (md, y, _) = traditional_time("Nov 05 2023 10:11:12.5 x").unwrap();
        assert_eq!((md.day, y, md.sub), (5, Some(2023), 5_000_000));
        let (t, n) = plain_time("2019-07-10  16:38:08").unwrap();
        assert_eq!((t.is_ok(), n), (true, 20));
        assert_eq!(plain_time("2019-01-05 10:11]").unwrap().1, 16);
    }

    #[test]
    fn journalctl_marks() {
        for l in [
            "-- Logs begin at Tue 2024-05-28 14:06:20 UTC, end at Tue 2024-05-28 14:14:07 UTC. --",
            "-- Journal begins at Tue 2024-05-28 14:06:20 UTC, ends at Tue 2024-05-28 14:14:07 UTC. --",
            "-- Reboot --",
            "-- Boot 59ff0abcb2374334aeadb1baca68c684 --",
            "-- No entries --",
            "-- cursor: s=0a1b;i=2f",
        ] {
            assert!(journalctl_mark(l), "{l}");
        }
        for l in [
            "-- hidden --",
            "-- Boot --",
            "-- Reboot",
            "Reboot --",
            "-- Boot of the server --",
        ] {
            assert!(!journalctl_mark(l), "{l}");
        }
    }

    #[test]
    fn detection() {
        assert!(head_fits(
            b"\0\0\0Mar  6 04:07:28 h p[1]: x\nwith another\n"
        ));
        assert!(!head_fits(b"hello\nworld\n"));
        assert!(!head_fits(b"2009-02-25 11:45:23 status installed x\n"));
        assert!(!head_fits(b"Mar  6 04:07:28 no program here\n"));
    }
}
