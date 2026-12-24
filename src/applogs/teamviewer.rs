//! TeamViewer's logs: the application log (`TeamViewer15_Logfile.log` and
//! its rotated copies) and the lists of connections
//! (`connections_incoming.txt`, `Connections.txt`).
//!
//! An application log line is
//!
//! ```text
//! 2024/02/16 06:05:19.349  2136       3688 S0   message
//! ```
//!
//! time, process, thread, a mark for the kind of process and the level, and
//! the message. The time is local; each start of the program writes a block
//! with its start time and UTC offset, `Start: 2024/02/16 06:05:19.548
//! (UTC-8:00)`, which converts the lines after it. Older versions write the
//! month and day only; the year is then the one of the start above.
//!
//! The lists of connections are in UTC and have one line per session.

use std::io;

use serde_json::{json, Map, Value};

use super::{body, local_time, locator, user_of, Facts, KnownOffset, LineErrors};
use crate::artifacts::text::{civil_ticks, digits, utc_text, Text};
use crate::artifacts::Emitter;
use crate::evtx_source::Sink;
use crate::localtime::{offset_text, Zone};
use crate::timefmt::TimeField;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Incoming,
    Outgoing,
}

/// A line's time as written: the year is missing in older logs.
struct Stamp<'a> {
    raw: &'a str,
    year: Option<i64>,
    month: i64,
    day: i64,
    clock: [i64; 3],
    millis: i64,
    rest: &'a str,
}

impl Stamp<'_> {
    fn ticks(&self, year: i64) -> Result<i64, String> {
        let [h, m, s] = self.clock;
        civil_ticks(year, self.month, self.day, h, m, s, self.millis * 10_000)
    }
}

/// `YYYY/MM/DD`, `YY/MM/DD` or `MM/DD`, then `HH:MM:SS` and milliseconds
/// after a point or a colon.
fn stamp(s: &str) -> Option<Stamp<'_>> {
    let date_end = s.find(' ')?;
    let parts: Vec<&str> = s[..date_end].split('/').collect();
    let two = |p: &str| (p.len() == 2).then(|| digits(p, 0, 2)).flatten();
    let (year, month, day) = match parts[..] {
        [y, m, d] if y.len() == 4 => (Some(digits(y, 0, 4)?), two(m)?, two(d)?),
        [y, m, d] => (Some(2000 + two(y)?), two(m)?, two(d)?),
        [m, d] => (None, two(m)?, two(d)?),
        _ => return None,
    };
    let c = &s[date_end + 1..];
    let b = c.as_bytes();
    if b.len() < 8 || b[2] != b':' || b[5] != b':' {
        return None;
    }
    let clock = [digits(c, 0, 2)?, digits(c, 3, 2)?, digits(c, 6, 2)?];
    let (end, millis) = match b.get(8) {
        Some(b'.' | b':') => (12, digits(c, 9, 3)?),
        _ => (8, 0),
    };
    let rest = &c[end..];
    if !rest.is_empty() && !rest.starts_with(' ') {
        return None;
    }
    Some(Stamp {
        raw: &s[..date_end + 1 + end],
        year,
        month,
        day,
        clock,
        millis,
        rest,
    })
}

/// Process, thread, mark and message after a time.
fn columns(rest: &str) -> (Option<u64>, Option<u64>, Option<&str>, &str) {
    fn word(s: &str) -> (&str, &str) {
        let s = s.trim_start();
        s.split_at(s.find(' ').unwrap_or(s.len()))
    }
    let (pid, r) = word(rest);
    let (tid, r) = word(r);
    let (mark, r) = word(r);
    let good = !mark.is_empty()
        && mark.len() <= 6
        && mark
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'!');
    match (pid.parse(), tid.parse()) {
        (Ok(p), Ok(t)) if good => (Some(p), Some(t), Some(mark), r.trim()),
        _ => (None, None, None, rest.trim()),
    }
}

/// Without the file's name saying so, a line needs all its columns.
pub fn log_head_fits(lines: &[&str], named: bool) -> bool {
    lines
        .iter()
        .take(60)
        .filter_map(|l| stamp(l))
        .any(|s| named || columns(s.rest).2.is_some())
        && (named
            || lines.iter().take(400).any(|l| {
                l.contains("TeamViewer") || l.contains("Logger started") || l.starts_with("Start: ")
            }))
}

/// `2024/02/16 06:05:19.548 (UTC-8:00)`: the time and minutes east of UTC.
fn start(s: &str) -> Option<(Result<i64, String>, i64, Option<i32>)> {
    let s = s.strip_prefix("Start:")?.trim();
    let st = stamp(s)?;
    let year = st.year?;
    let z = st.rest.trim();
    let offset = z
        .strip_prefix("(UTC")
        .and_then(|z| z.strip_suffix(')'))
        .and_then(|z| {
            if z.is_empty() {
                return Some(0);
            }
            let (sign, z) = match z.split_at_checked(1)? {
                ("-", z) => (-1, z),
                ("+", z) => (1, z),
                _ => return None,
            };
            let (h, m) = z.split_once(':').unwrap_or((z, "0"));
            let (h, m) = (h.parse::<i32>().ok()?, m.parse::<i32>().ok()?);
            (h <= 14 && m < 60).then_some(sign * (h * 60 + m))
        });
    Some((st.ticks(year), year, offset))
}

/// `name: value` of the block a start writes, with the names used here.
const BLOCK: [(&str, &str); 14] = [
    ("Version", "version"),
    ("Version short hash", "version_hash"),
    ("ID", "own_id"),
    ("Loglevel", "log_level"),
    ("License", "license"),
    ("IC", "ic"),
    ("CPU", "cpu"),
    ("CPU extensions", "cpu_extensions"),
    ("OS", "os"),
    ("IP", "own_address"),
    ("MID", "machine_id"),
    ("Proxy-Settings", "proxy"),
    ("AppPath", "program_path"),
    ("UserAccount", "user"),
];

/// `NAME ([id,session])` or `NAME (ID [id,session])`.
fn participant(s: &str) -> Option<(&str, &str, &str)> {
    let open = s.rfind('[')?;
    let (inside, _) = s[open + 1..].split_once(']')?;
    let (id, session) = inside.split_once(',')?;
    let name = s[..open]
        .trim_end()
        .trim_end_matches("(ID")
        .trim_end_matches('(');
    Some((name.trim_end(), id, session))
}

fn after<'a>(m: &'a str, mark: &str) -> Option<&'a str> {
    m.split_once(mark).map(|x| x.1)
}

/// The run of characters up to the next space or comma.
fn token(s: &str) -> &str {
    let s = s.trim_start();
    &s[..s.find([' ', ',']).unwrap_or(s.len())]
}

fn classify(m: &str) -> (&'static str, Map<String, Value>) {
    let fields = |v: Value| match body(v) {
        Value::Object(m) => m,
        _ => Map::new(),
    };
    if m == "Logger started." {
        return ("log_started", Map::new());
    }
    if let Some(r) = after(m, "New Participant added in CParticipantManager ") {
        if let Some((name, id, session)) = participant(r) {
            return (
                "participant_added",
                fields(json!({"participant": name, "participant_id": id, "session_id": session})),
            );
        }
    }
    if m.contains("CParticipantManagerBase participant ") && m.contains(" was added with the role ")
    {
        let r = after(m, "CParticipantManagerBase participant ").unwrap_or("");
        let role = after(r, " was added with the role ").map(token);
        if let Some((name, id, session)) = r
            .split_once(" was added with the role ")
            .and_then(|(p, _)| participant(p))
        {
            return (
                "participant_added",
                fields(
                    json!({"participant": name, "participant_id": id, "session_id": session, "role": role}),
                ),
            );
        }
    }
    if m.contains("ParticipantRemoved") {
        return ("participant_removed", Map::new());
    }
    if let Some(r) = after(m, "incoming session via ") {
        let protocol = after(r, "protocol ").map(token);
        return (
            "incoming_session",
            fields(json!({"router": token(r), "protocol": protocol})),
        );
    }
    if let Some(r) = after(m, "::RunAuthenticationMethod: authentication using ") {
        let (method, result) = r.split_once(" was ").unwrap_or((r, ""));
        return (
            "authentication",
            fields(
                json!({"method": method, "result": (!result.is_empty()).then_some(result.trim_end_matches('.'))}),
            ),
        );
    }
    if let Some(r) = after(m, "::ReceivedInfo: connected to ") {
        return (
            "partner_connected",
            fields(json!({
                "partner_id": token(r),
                "partner_version": after(r, "client version is ").map(token),
            })),
        );
    }
    if m.contains("::SessionTerminate: removing session") {
        return (
            "session_ended",
            fields(json!({"session_id": m.rsplit_once("= ").map(|x| token(x.1))})),
        );
    }
    for (mark, what) in [
        ("Write file ", "written"),
        ("Send file ", "sent"),
        ("Download from ", "downloaded"),
    ] {
        // after the class and function some versions put in front
        let at = m.find(mark).filter(|&i| i == 0 || m[..i].ends_with(' '));
        if let Some(i) = at {
            return (
                "file_transfer",
                fields(json!({"transfer": what, "file": m[i + mark.len()..].trim()})),
            );
        }
    }
    ("message", Map::new())
}

pub fn decode_log<S: Sink>(
    t: &Text,
    rel: &str,
    zone: &Result<Zone, String>,
    facts: &mut Facts,
    em: &mut Emitter<'_, S>,
) -> io::Result<()> {
    const FIELD: &str = "teamviewer.log_time";
    em.stats.format = "TeamViewer application log".into();
    let folder_user = user_of(rel);
    let lines = &t.lines;
    let mut errors = LineErrors::new("teamviewer.line");
    let mut stated: Option<KnownOffset> = None;
    let mut year: Option<i64> = None;
    let mut before_first_start = 0u64;
    let mut no_year = 0u64;
    let mut last = 0i64;
    let mut offsets: Vec<String> = Vec::new();
    // the first start in the file also says what the lines above it are in,
    // since the block comes a few lines after the log is opened
    let first_start = lines.iter().find_map(|l| {
        let (local, y, offset) = start(&l.text)?;
        Some((l.number, local.ok()?, y, offset))
    });
    if let Some((line, local, y, offset)) = first_start {
        // a log that starts in the middle of a run is not from this start
        let near = lines
            .iter()
            .take_while(|l| l.number < line)
            .filter_map(|l| stamp(&l.text))
            .filter_map(|s| s.ticks(s.year.unwrap_or(y)).ok())
            .all(|t| (t - local).abs() < 120 * 10_000_000);
        if near {
            year = Some(y);
            stated = offset.map(|minutes| KnownOffset {
                minutes,
                local,
                line,
                from: "the start block",
            });
        }
    }
    let mut i = 0;
    while i < lines.len() {
        let l = &lines[i];
        if l.text.trim().is_empty() {
            i += 1;
            continue;
        }
        let st = stamp(&l.text);
        // the lines that belong to this one
        let mut n = 1;
        while lines
            .get(i + n)
            .is_some_and(|x| stamp(&x.text).is_none() && (st.is_some() || start(&x.text).is_none()))
        {
            n += 1;
        }
        let from = if st.is_some() { i + 1 } else { i };
        let more = &lines[from..i + n];
        let block = more.iter().position(|x| start(&x.text).is_some());
        let mut b = Map::new();
        let mut kind = "message";
        if let Some(p) = block {
            if let Some((local, y, offset)) = start(&more[p].text) {
                year = Some(y);
                last = 0;
                stated = match (&local, offset) {
                    (Ok(t), Some(minutes)) => {
                        let o = offset_text(minutes);
                        if !offsets.contains(&o) {
                            offsets.push(o);
                        }
                        Some(KnownOffset {
                            minutes,
                            local: *t,
                            line: more[p].number,
                            from: "the start block",
                        })
                    }
                    _ => None,
                };
            }
            kind = "program_started";
            for x in &more[p + 1..] {
                let (k, v) = match x.text.split_once(':') {
                    Some((k, v)) => (k.trim(), v.trim()),
                    None => continue,
                };
                if let Some((_, name)) = BLOCK.iter().find(|(b, _)| *b == k) {
                    if !v.is_empty() {
                        b.insert((*name).into(), json!(v));
                    }
                }
            }
        }
        let text = more
            .iter()
            .map(|x| x.text.trim_end())
            .collect::<Vec<_>>()
            .join("\n");
        let text = text.trim_end();
        let Some(s) = st else {
            // a start block without a line of its own, or lines before any
            // that has a time
            if block.is_some() {
                let raw = lines[i].text.trim_start_matches("Start:").trim();
                let raw = raw.split(" (").next().unwrap_or(raw);
                let parsed = start(&l.text).map_or(Err("no time".into()), |x| x.0);
                b.insert("kind".into(), json!(kind));
                b.insert("message".into(), json!(text));
                em.stats.records += 1;
                em.event(
                    local_time(parsed, raw, FIELD, zone, stated.as_ref()),
                    locator(l, n as u64),
                    kind,
                    Value::Object(b),
                    vec![],
                )?;
            } else {
                for x in more
                    .iter()
                    .filter(|x| !x.text.trim_start().starts_with('#'))
                {
                    if !x.text.trim().is_empty() {
                        errors.add(
                            em,
                            format!("line {} has no time and follows no line that has", x.number),
                            x.offset,
                        )?;
                    }
                }
            }
            i += n;
            continue;
        };
        let (pid, tid, mark, first) = columns(s.rest);
        let mut message = first.to_string();
        if !text.is_empty() {
            if !message.is_empty() {
                message.push('\n');
            }
            message.push_str(text);
        }
        if kind == "message" {
            let (k, f) = classify(&message);
            kind = k;
            b.extend(f);
        }
        let mut notes = Vec::new();
        let time = match s.year.or(year) {
            Some(mut y) => {
                // a log without years that runs past New Year
                if s.year.is_none() {
                    if let Ok(t) = s.ticks(y) {
                        if last != 0 && last - t > 180 * 86_400 * 10_000_000 {
                            y += 1;
                            year = Some(y);
                        }
                    }
                    notes.push(format!(
                        "the line has no year; {y} is from the start block above it"
                    ));
                }
                let parsed = s.ticks(y);
                if let Ok(t) = parsed {
                    last = t;
                }
                if stated.is_none() {
                    before_first_start += 1;
                }
                local_time(parsed, s.raw, FIELD, zone, stated.as_ref())
            }
            None => {
                no_year += 1;
                let mut f = TimeField::missing(
                    "the line has no year, and no start block above it gives one",
                    FIELD,
                );
                f.raw = Some(s.raw.to_string());
                f
            }
        };
        let mut o = Map::new();
        o.insert("kind".into(), json!(kind));
        o.insert("pid".into(), json!(pid));
        o.insert("tid".into(), json!(tid));
        o.insert("mark".into(), json!(mark));
        if !b.contains_key("user") {
            o.insert("user".into(), json!(folder_user));
        }
        o.extend(b);
        o.insert("message".into(), json!(message));
        em.stats.records += 1;
        em.event(
            time,
            locator(l, n as u64),
            kind,
            body(Value::Object(o)),
            notes,
        )?;
        i += n;
    }
    if !offsets.is_empty() {
        facts.set("offsets_stated", json!(offsets));
    }
    facts.count("lines_without_a_stated_offset", before_first_start);
    facts.count("lines_without_a_year", no_year);
    errors.finish(em)?;
    Ok(())
}

/// `20-02-2024 13:10:33`.
fn list_time(s: &str) -> Result<i64, String> {
    let bad = || Err("not in the form DD-MM-YYYY HH:MM:SS".to_string());
    let s = s.trim();
    let b = s.as_bytes();
    let n = |at, n| digits(s, at, n);
    let shape = b.len() == 19
        && b[2] == b'-'
        && b[5] == b'-'
        && b[10] == b' '
        && b[13] == b':'
        && b[16] == b':';
    if !shape {
        return bad();
    }
    match (n(6, 4), n(3, 2), n(0, 2), n(11, 2), n(14, 2), n(17, 2)) {
        (Some(y), Some(mo), Some(d), Some(h), Some(mi), Some(s)) => {
            civil_ticks(y, mo, d, h, mi, s, 0)
        }
        _ => bad(),
    }
}

/// The columns of a list line: set apart by tabs, or by runs of spaces.
fn columns_of(line: &str) -> Vec<&str> {
    if line.contains('\t') {
        line.split('\t').map(str::trim).collect()
    } else {
        line.split("  ")
            .map(str::trim)
            .filter(|c| !c.is_empty())
            .collect()
    }
}

/// Which list a line is from: the incoming one has the partner's name
/// between the ID and the times.
fn list_line(line: &str) -> Option<(Direction, Vec<&str>)> {
    let c = columns_of(line);
    let id = c.first()?;
    if id.is_empty() || !id.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    // the form alone: a date that does not exist is still a connection
    let is_time = |i: usize| {
        c.get(i).is_some_and(|s| {
            s.len() == 19
                && s.bytes().zip(b"00-00-0000 00:00:00").all(|(b, f)| {
                    if *f == b'0' {
                        b.is_ascii_digit()
                    } else {
                        b == *f
                    }
                })
        })
    };
    if is_time(1) && c.len() >= 5 {
        Some((Direction::Outgoing, c))
    } else if is_time(2) && c.len() >= 6 {
        Some((Direction::Incoming, c))
    } else {
        None
    }
}

pub fn connections_head_fits(lines: &[&str]) -> Option<Direction> {
    lines
        .iter()
        .find(|l| !l.trim().is_empty())
        .and_then(|l| list_line(l))
        .map(|x| x.0)
}

pub fn decode_connections<S: Sink>(
    direction: Direction,
    t: &Text,
    em: &mut Emitter<'_, S>,
) -> io::Result<()> {
    em.stats.format = match direction {
        Direction::Incoming => "TeamViewer incoming connections (connections_incoming.txt)",
        Direction::Outgoing => "TeamViewer outgoing connections (Connections.txt)",
    }
    .into();
    let mut errors = LineErrors::new("teamviewer.line");
    for l in &t.lines {
        if l.text.trim_matches(['\0', ' ', '\t']).is_empty() {
            continue;
        }
        let Some((d, c)) = list_line(&l.text) else {
            errors.add(
                em,
                format!("line {} is not a TeamViewer connection", l.number),
                l.offset,
            )?;
            continue;
        };
        // the incoming list has one column more
        let k = usize::from(d == Direction::Incoming);
        let name = (d == Direction::Incoming)
            .then(|| c[1])
            .filter(|n| !n.is_empty());
        let common = json!({
            "direction": if k == 1 { "incoming" } else { "outgoing" },
            "partner_id": c[0],
            "partner_name": name,
            "started": c[k + 1],
            "ended": c[k + 2],
            "user": c.get(k + 3),
            "connection_type": c.get(k + 4),
            "connection_id": c.get(k + 5),
        });
        em.stats.records += 1;
        for (kind, raw, field) in [
            ("session_started", c[k + 1], "teamviewer.connection_start"),
            ("session_ended", c[k + 2], "teamviewer.connection_end"),
        ] {
            let mut b = common.clone();
            b["kind"] = json!(kind);
            em.event(
                utc_text(list_time(raw), raw, field),
                locator(l, 1),
                kind,
                body(b),
                vec![],
            )?;
        }
    }
    errors.finish(em)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::timefmt::format_ticks;

    #[test]
    fn stamps() {
        let f = |s| {
            stamp(s).map(|x| {
                (
                    x.year,
                    x.ticks(x.year.unwrap_or(2021))
                        .ok()
                        .and_then(format_ticks)
                        .unwrap_or_default(),
                    x.rest.to_string(),
                )
            })
        };
        assert_eq!(
            f("2024/02/16 06:05:19.349  2136 x"),
            Some((
                Some(2024),
                "2024-02-16T06:05:19.3490000Z".into(),
                "  2136 x".into()
            ))
        );
        assert_eq!(
            f("11/11 12:35:55.465 y"),
            Some((None, "2021-11-11T12:35:55.4650000Z".into(), " y".into()))
        );
        assert_eq!(
            f("2021/11/11 12:36:11:111 z").unwrap().1,
            "2021-11-11T12:36:11.1110000Z"
        );
        assert_eq!(f("21/11/11 12:37:00.000 z").unwrap().0, Some(2021));
        assert_eq!(f("2021/11/11 12:34:56 z").unwrap().2, " z");
        for bad in [
            "",
            "Version: 1",
            "2021-11-11 12:00:00",
            "2021/11/11 1:2:3",
            "a/b c",
        ] {
            assert!(stamp(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn starts() {
        let f = |s| start(s).map(|(t, y, o)| (t.ok().and_then(format_ticks), y, o));
        assert_eq!(
            f("Start:              2024/02/16 06:05:19.548 (UTC-8:00)").unwrap(),
            (
                Some("2024-02-16T06:05:19.5480000Z".into()),
                2024,
                Some(-480)
            )
        );
        assert_eq!(
            f("Start: 2021/11/11 12:34:56 (UTC+5:30)").unwrap().2,
            Some(330)
        );
        assert_eq!(f("Start: 2021/11/11 12:34:56").unwrap().2, None);
        assert_eq!(f("Start: 2021/11/11 12:34:56 (UTC+99:30)").unwrap().2, None);
    }

    #[test]
    fn messages() {
        let (k, f) =
            classify("New Participant added in CParticipantManager A (B) ([1660360496,115469523])");
        assert_eq!(
            (k, &f["participant"], &f["participant_id"], &f["session_id"]),
            (
                "participant_added",
                &json!("A (B)"),
                &json!("1660360496"),
                &json!("115469523")
            )
        );
        let (k, f) = classify(
            "CParticipantManagerBase participant HOST (ID [1,2]) was added with the role 3",
        );
        assert_eq!(
            (k, &f["participant"], &f["role"]),
            ("participant_added", &json!("HOST"), &json!("3"))
        );
        let (k, f) = classify("AuthenticationPasswordLogin_Passive::RunAuthenticationMethod: authentication using dynamic password was successful");
        assert_eq!(
            (k, &f["method"], &f["result"]),
            (
                "authentication",
                &json!("dynamic password"),
                &json!("successful")
            )
        );
        let (k, f) = classify("CommandHandlerRouting[2]::CreatePassiveSession(): incoming session via r1.router.teamviewer.com, protocol Tcp");
        assert_eq!(
            (k, &f["router"], &f["protocol"]),
            (
                "incoming_session",
                &json!("r1.router.teamviewer.com"),
                &json!("Tcp")
            )
        );
        assert_eq!(classify(r"Write file C:\a b.exe").1["file"], r"C:\a b.exe");
        assert_eq!(classify("anything").0, "message");
    }

    #[test]
    fn lists() {
        let (d, c) = list_line("1660360496\tTest\t16-02-2024 14:16:32\t16-02-2024 14:18:36\tIEUser\tRemoteControl\t{b3}").unwrap();
        assert_eq!((d, c.len()), (Direction::Incoming, 7));
        let (d, c) = list_line("1660360496                      20-02-2024 13:10:33             20-02-2024 13:11:52             IEUser                          RemoteControl                   {b3} ").unwrap();
        assert_eq!((d, c.len(), c[5]), (Direction::Outgoing, 6, "{b3}"));
        assert!(list_line("abc\t16-02-2024 14:16:32").is_none());
        // an empty name keeps its column
        assert_eq!(
            list_line("1\t\t16-02-2024 14:16:32\t16-02-2024 14:18:36\tu\tRemoteControl\t{b}")
                .unwrap()
                .0,
            Direction::Incoming
        );
    }
}
