//! Logs in the format Configuration Manager's CMTrace reads, which the
//! Intune Management Extension writes too:
//!
//! ```text
//! <![LOG[text]LOG]!><time="13:29:43.373-330" date="12-28-2014" component="CcmEval" context="" type="1" thread="3452" file="ccmeval.cpp:200">
//! ```
//!
//! The text can have several lines. The time is local. A number after it is
//! the machine's distance from UTC in minutes, but its sign depends on the
//! writer: Configuration Manager writes Windows' bias (UTC is the local time
//! plus the number), and scripts that copy the format write the `Bias` of
//! `Win32_TimeZone`, which has the opposite sign and leaves out daylight
//! saving. docs/app-logs.md gives the sources. So the input's time zone is
//! used where it has the number's distance either way round, and the number
//! alone only where it does not. Without a number, as in Intune's own logs,
//! the input's time zone is used.

use std::io;

use serde_json::{json, Map, Value};

use super::{body, locator, Facts, LineErrors};
use crate::artifacts::text::{civil_ticks, local_text, Text};
use crate::artifacts::Emitter;
use crate::evtx_source::Sink;
use crate::localtime::{offset_text, Zone};

const OPEN: &str = "<![LOG[";
const CLOSE: &str = "]LOG]!><";
const FIELD: &str = "cmtrace.time";

pub fn head_fits(lines: &[&str]) -> bool {
    // a long first message may end after what detection reads
    let Some(first) = lines.iter().find(|l| !l.trim().is_empty()) else {
        return false;
    };
    first.starts_with(OPEN)
        || (lines.iter().any(|l| l.starts_with(OPEN))
            && lines
                .iter()
                .any(|l| l.contains(CLOSE) && l.contains("time=\"")))
}

/// `name="value"` pairs up to `>`.
fn attributes(s: &str) -> Option<Map<String, Value>> {
    let mut m = Map::new();
    let mut r = s;
    loop {
        r = r.trim_start();
        if r.starts_with('>') {
            return Some(m);
        }
        let (k, v) = r.split_once("=\"")?;
        let (v, rest) = v.split_once('"')?;
        if k.is_empty() || !k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return None;
        }
        m.insert(k.into(), json!(v));
        r = rest;
    }
}

/// The number after a time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Distance {
    minutes: i32,
    /// `+-240`: a script put `+` before a negative number.
    script: bool,
}

/// The local time in ticks and the number after it, if it has one.
fn time(time: &str, date: &str) -> Result<(i64, Option<Distance>), String> {
    let bad = || "not in the form HH:MM:SS.fff[bias] and M-D-YYYY".to_string();
    let int = |s: &str| {
        (!s.is_empty() && s.len() <= 4 && s.bytes().all(|b| b.is_ascii_digit()))
            .then(|| s.parse::<i64>().ok())
            .flatten()
    };
    let d: Vec<Option<i64>> = date.trim().split('-').map(int).collect();
    let [Some(mo), Some(day), Some(y)] = d[..] else {
        return Err(bad());
    };
    let (clock, bias) = match time.find(['+', '-']) {
        Some(i) => {
            let (script, n) = match time[i..].strip_prefix("+-") {
                Some(r) => (true, r.parse::<i32>().map(|n| -n)),
                None => (false, time[i..].parse::<i32>()),
            };
            let minutes = n.map_err(|_| bad())?;
            if minutes.abs() > 24 * 60 {
                return Err(format!("{minutes} is not a distance from UTC in minutes"));
            }
            (&time[..i], Some(Distance { minutes, script }))
        }
        None => (time, None),
    };
    let (hms, frac) = clock.split_once('.').unwrap_or((clock, ""));
    let c: Vec<Option<i64>> = hms.split(':').map(int).collect();
    let [Some(h), Some(mi), Some(s)] = c[..] else {
        return Err(bad());
    };
    if !frac.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad());
    }
    // digits past 100 ns are cut
    let f = format!("{frac:0<7}");
    let sub = f[..7].parse::<i64>().map_err(|_| bad())?;
    Ok((civil_ticks(y, mo, day, h, mi, s, sub)?, bias))
}

/// Whether the input's time zone has this distance from UTC at this local
/// time, with either sign; a script's number is that of standard time.
fn zone_agrees(zone: &Result<Zone, String>, local: i64, d: Distance) -> bool {
    let Ok(z) = zone else {
        return false;
    };
    z.standard_offset() == d.minutes
        || z.to_utc(local)
            .is_ok_and(|c| c.offset_minutes.abs() == d.minutes.abs())
}

/// CMTrace's names for `type`.
fn severity(t: &str) -> Option<&'static str> {
    match t {
        "1" => Some("information"),
        "2" => Some("warning"),
        "3" => Some("error"),
        _ => None,
    }
}

pub fn decode<S: Sink>(
    t: &Text,
    zone: &Result<Zone, String>,
    facts: &mut Facts,
    em: &mut Emitter<'_, S>,
) -> io::Result<()> {
    let mut by_number = 0;
    em.stats.format = "CMTrace log (Configuration Manager, Intune Management Extension)".into();
    let mut errors = LineErrors::new("cmtrace.line");
    let lines = &t.lines;
    let mut i = 0;
    while i < lines.len() {
        let l = &lines[i];
        let Some(start) = l.text.strip_prefix(OPEN) else {
            if !l.text.trim().is_empty() {
                errors.add(
                    em,
                    format!("line {} is outside an entry (<![LOG[...]LOG]!>)", l.number),
                    l.offset,
                )?;
            }
            i += 1;
            continue;
        };
        // up to the line with the end mark; another start mark before it
        // means this entry was cut
        let mut n = 1;
        let mut text = String::new();
        let mut part = start;
        let tail = loop {
            if let Some((a, b)) = part.split_once(CLOSE) {
                text.push_str(a);
                break Some(b);
            }
            text.push_str(part);
            match lines.get(i + n) {
                Some(next) if !next.text.starts_with(OPEN) => {
                    text.push('\n');
                    part = &next.text;
                    n += 1;
                }
                _ => break None,
            }
        };
        let attrs = tail.and_then(attributes);
        let Some(a) = attrs else {
            errors.add(
                em,
                format!(
                    "the entry at line {} {}",
                    l.number,
                    if tail.is_none() {
                        "has no end (]LOG]!>)"
                    } else {
                        "has no readable time, date and component after its text"
                    }
                ),
                l.offset,
            )?;
            i += n;
            continue;
        };
        let get = |k: &str| a.get(k).and_then(Value::as_str).filter(|s| !s.is_empty());
        let raw = format!(
            "{} {}",
            get("date").unwrap_or(""),
            get("time").unwrap_or("")
        );
        let parsed = time(get("time").unwrap_or(""), get("date").unwrap_or(""));
        let field = match parsed {
            Ok((ticks, Some(d))) => {
                if zone_agrees(zone, ticks, d) {
                    local_text(Ok(ticks), &raw, FIELD, zone)
                } else {
                    let (east, how) = if d.script {
                        (
                            d.minutes,
                            "as a script writes it, UTC = local time - number",
                        )
                    } else {
                        (-d.minutes, "as Windows' bias, UTC = local time + number")
                    };
                    let name = format!(
                        "UTC{}, from the number {} after the entry's time, read {how}",
                        offset_text(east),
                        d.minutes
                    );
                    by_number += 1;
                    let fixed = Ok(Zone::new(-east, 0, 0, None, &name));
                    let mut f = local_text(Ok(ticks), &raw, FIELD, &fixed);
                    if let Some(l) = &mut f.local {
                        l.daylight_saving = None;
                    }
                    f
                }
            }
            Ok((ticks, None)) => local_text(Ok(ticks), &raw, FIELD, zone),
            Err(why) => local_text(Err(why), &raw, FIELD, zone),
        };
        let kind = match get("type").and_then(severity) {
            Some("error") => "error",
            Some("warning") => "warning",
            _ => "message",
        };
        let known = [
            "time",
            "date",
            "component",
            "context",
            "type",
            "thread",
            "file",
        ];
        let more: Map<String, Value> = a
            .iter()
            .filter(|(k, _)| !known.contains(&k.as_str()))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        em.stats.records += 1;
        em.event(
            field,
            locator(l, n as u64),
            kind,
            body(json!({
                "kind": kind,
                "component": get("component"),
                "message": text,
                "type": get("type"),
                "severity": get("type").and_then(severity),
                "thread": get("thread"),
                "context": get("context"),
                "source_file": get("file"),
                "more": (!more.is_empty()).then_some(more),
            })),
            vec![],
        )?;
        i += n;
    }
    facts.count("times_converted_with_their_own_number", by_number);
    errors.finish(em)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::timefmt::format_ticks;

    #[test]
    fn times() {
        let f = |t, d| {
            time(t, d).ok().map(|(t, b)| {
                (
                    format_ticks(t).unwrap_or_default(),
                    b.map(|b| b.minutes),
                    b.is_some_and(|b| b.script),
                )
            })
        };
        assert_eq!(
            f("19:33:19.766-330", "11-28-2014"),
            Some(("2014-11-28T19:33:19.7660000Z".into(), Some(-330), false))
        );
        assert_eq!(
            f("10:22:50.8422964", "1-2-2015"),
            Some(("2015-01-02T10:22:50.8422964Z".into(), None, false))
        );
        assert_eq!(f("01:52:13.827+480", "11-24-2014").unwrap().1, Some(480));
        assert_eq!(
            f("01:52:13.827+-240", "11-24-2014").map(|x| (x.1, x.2)),
            Some((Some(-240), true))
        );
        assert_eq!(f("25:00:00.0", "1-1-2020"), None);
        assert_eq!(f("01:00:00.0", "13-1-2020"), None);
        assert_eq!(f("01:00:00.0+9999", "1-1-2020"), None);
        assert_eq!(f("", ""), None);
    }

    #[test]
    fn attribute_lists() {
        let a = attributes(r#"time="1" date="2" file="a b">"#).unwrap();
        assert_eq!(a["file"], "a b");
        assert!(attributes(r#"time="1" date"#).is_none());
    }
}
