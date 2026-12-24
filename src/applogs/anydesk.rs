//! AnyDesk's logs: the trace files (`ad.trace`, `ad_svc.trace`), the list of
//! incoming sessions (`connection_trace.txt`) and the list of files copied
//! (`file_transfer_trace.txt`).
//!
//! AnyDesk writes no time zone; the times are UTC (docs/app-logs.md gives
//! the sources). A trace line is
//!
//! ```text
//! info 2022-09-28 12:39:26.845  lsvc  9952  9944  21  anynet.any_socket - Client-ID: 111222333 (FPR: 0123456789ab).
//! ```
//!
//! level, time, part of the program, process, thread, sometimes a fiber, the
//! module, and the message. Every line is an event; the messages that
//! describe a remote session have their own kind and fields.

use std::io;

use serde_json::{json, Map, Value};

use super::{body, locator, user_of, LineErrors};
use crate::artifacts::text::{civil_ticks, digits, invalid_text, utc_text, Text};
use crate::artifacts::Emitter;
use crate::evtx_source::Sink;

struct Trace<'a> {
    level: &'a str,
    raw: &'a str,
    ticks: Result<i64, String>,
    program: Option<&'a str>,
    pid: Option<u64>,
    tid: Option<u64>,
    fiber: Option<u64>,
    module: Option<&'a str>,
    message: &'a str,
}

/// The next word of `s` and what follows it.
fn word(s: &str) -> (&str, &str) {
    let s = s.trim_start_matches([' ', '\t']);
    let end = s.find([' ', '\t']).unwrap_or(s.len());
    (&s[..end], &s[end..])
}

fn trace(line: &str) -> Option<Trace<'_>> {
    let (level, rest) = word(line);
    if level.is_empty() || !level.bytes().all(|b| b.is_ascii_alphabetic()) {
        return None;
    }
    let rest = rest.trim_start_matches([' ', '\t']);
    let b = rest.as_bytes();
    let shape = b.len() >= 23
        && b[4] == b'-'
        && b[7] == b'-'
        && b[10] == b' '
        && b[13] == b':'
        && b[16] == b':'
        && b[19] == b'.';
    if !shape {
        return None;
    }
    let n = |at, n| digits(rest, at, n);
    let frac = b[20..].iter().take_while(|c| c.is_ascii_digit()).count();
    if !(1..=7).contains(&frac) {
        return None;
    }
    let sub = n(20, frac)? * 10i64.pow(7 - frac as u32);
    let ticks = civil_ticks(
        n(0, 4)?,
        n(5, 2)?,
        n(8, 2)?,
        n(11, 2)?,
        n(14, 2)?,
        n(17, 2)?,
        sub,
    );
    let raw = &rest[..20 + frac];
    let after = &rest[20 + frac..];
    if !after.is_empty() && !after.starts_with([' ', '\t']) {
        return None;
    }
    let mut t = Trace {
        level,
        raw,
        ticks,
        program: None,
        pid: None,
        tid: None,
        fiber: None,
        module: None,
        message: after.trim(),
    };
    // program pid tid [fiber] module - message
    let (program, r) = word(after);
    let (pid, r) = word(r);
    let (tid, r) = word(r);
    let (Ok(pid), Ok(tid)) = (pid.parse(), tid.parse()) else {
        return Some(t);
    };
    let (w, r2) = word(r);
    let (fiber, module, r) = match w.parse::<u64>() {
        Ok(f) => {
            let (m, r) = word(r2);
            (Some(f), m, r)
        }
        Err(_) => (None, w, r2),
    };
    let r = r.trim_start_matches([' ', '\t']);
    let Some(message) = r.strip_prefix('-') else {
        return Some(t);
    };
    t.program = Some(program);
    t.pid = Some(pid);
    t.tid = Some(tid);
    t.fiber = fiber;
    t.module = Some(module);
    t.message = message.trim();
    Some(t)
}

/// A row of stars, or nothing.
fn filler(s: &str) -> bool {
    s.bytes().all(|b| matches!(b, b' ' | b'*' | b'\t'))
}

/// A trace names the module of every line, so one such line is enough; two
/// lines of the bare form (level, time, text) are not told from other logs.
pub fn trace_head_fits(lines: &[&str]) -> bool {
    lines
        .iter()
        .filter(|l| !filler(l))
        .take(20)
        .filter_map(|l| trace(l))
        .any(|t| t.module.is_some_and(|m| !m.is_empty()))
}

/// `203.0.113.9:59562` as address and port.
fn address(s: &str) -> (Option<&str>, Option<u64>) {
    let s = s.trim_end_matches('.');
    match s.rsplit_once(':') {
        Some((a, p)) if p.parse::<u16>().is_ok() => (Some(a), p.parse().ok()),
        _ => ((!s.is_empty()).then_some(s), None),
    }
}

fn id(s: &str) -> Option<&str> {
    let s = s.trim_start();
    let n = s.bytes().take_while(u8::is_ascii_digit).count();
    (n > 0).then(|| &s[..n])
}

/// The kind of a message and the fields taken from it.
fn classify(module: &str, m: &str) -> (&'static str, Map<String, Value>) {
    let fields = |v: Value| match body(v) {
        Value::Object(m) => m,
        _ => Map::new(),
    };
    let plain = |k| (k, Map::new());
    if let Some(r) = m.strip_prefix("Incoming session request: ") {
        // `name (123456789)`
        let (name, who) = match r.trim_end_matches('.').rsplit_once(" (") {
            Some((n, i)) => (Some(n), id(i)),
            None => (None, None),
        };
        return (
            "session_request",
            fields(json!({"remote_name": name, "remote_id": who})),
        );
    }
    if let Some(r) = m.strip_prefix("Accept request from ") {
        return ("session_accepted", fields(json!({"remote_id": id(r)})));
    }
    if m.starts_with("Accepting the connect request") {
        return plain("session_accepted");
    }
    if let Some(r) = m.strip_prefix("Logged in from ") {
        let (at, relay) = match r.split_once(" on relay ") {
            Some((a, b)) => (a, Some(b.trim_end_matches('.'))),
            None => (r, None),
        };
        let (a, p) = address(at.trim());
        return (
            "remote_address",
            fields(json!({"remote_address": a, "remote_port": p, "relay": relay})),
        );
    }
    if let Some(r) = m.strip_prefix("Client-ID: ") {
        let print = r
            .split_once("(FPR: ")
            .and_then(|(_, f)| f.split_once(')'))
            .map(|x| x.0);
        return (
            "remote_client",
            fields(json!({"remote_id": id(r), "certificate_fingerprint": print})),
        );
    }
    if let Some((_, r)) = m.split_once("New user data. Client-ID: ") {
        return ("own_id", fields(json!({"own_id": id(r)})));
    }
    if let Some(r) = m.strip_prefix("External address: ") {
        let (a, p) = address(r.trim());
        return (
            "own_address",
            fields(json!({"own_address": a, "own_port": p})),
        );
    }
    if let Some(r) = m.strip_prefix("Making a new connection to client ") {
        return ("outgoing_connection", fields(json!({"remote_id": id(r)})));
    }
    if m.starts_with("Session stopped") {
        return plain("session_stopped");
    }
    if let Some(r) = m.strip_prefix("Session features: ") {
        return (
            "session_features",
            fields(json!({"features": r.trim_end_matches('.')})),
        );
    }
    if let Some(r) = m.strip_prefix("Preparing files in ") {
        let f = r.trim_end_matches('.').trim_matches('\'');
        return ("files_prepared", fields(json!({"folder": f})));
    }
    if module == "app.local_file_transfer" {
        if let Some(r) = m.strip_prefix("Preparation of ") {
            return (
                "files_prepared",
                fields(json!({"files": id(r).and_then(|n| n.parse::<u64>().ok())})),
            );
        }
        if m.starts_with("Download started") {
            return plain("download_started");
        }
        if m.starts_with("Download finished") {
            return plain("download_finished");
        }
    }
    if let Some(r) = m.strip_prefix("Command Line params: ") {
        return ("program_started", fields(json!({"command_line": r.trim()})));
    }
    if let Some(r) = m.strip_prefix("* Version ") {
        return (
            "version",
            fields(json!({"version": r.split_whitespace().next()})),
        );
    }
    plain("message")
}

pub fn decode_trace<S: Sink>(t: &Text, rel: &str, em: &mut Emitter<'_, S>) -> io::Result<()> {
    em.stats.format = "AnyDesk trace".into();
    let user = user_of(rel);
    let mut errors = LineErrors::new("anydesk.line");
    let lines = &t.lines;
    let mut i = 0;
    while i < lines.len() {
        let l = &lines[i];
        let Some(x) = trace(&l.text) else {
            if !filler(&l.text) {
                errors.add(
                    em,
                    format!("line {} is not an AnyDesk trace line", l.number),
                    l.offset,
                )?;
            }
            i += 1;
            continue;
        };
        // text over several lines
        let mut message = x.message.to_string();
        let mut n = 1;
        while let Some(next) = lines.get(i + n) {
            if filler(&next.text) || trace(&next.text).is_some() {
                break;
            }
            message.push('\n');
            message.push_str(&next.text);
            n += 1;
        }
        let (kind, extra) = classify(x.module.unwrap_or(""), &message);
        let mut b = Map::new();
        b.insert("kind".into(), json!(kind));
        b.insert("level".into(), json!(x.level));
        b.insert("program".into(), json!(x.program));
        b.insert("pid".into(), json!(x.pid));
        b.insert("tid".into(), json!(x.tid));
        b.insert("fiber".into(), json!(x.fiber));
        b.insert("module".into(), json!(x.module));
        b.insert("user".into(), json!(user));
        b.extend(extra);
        b.insert("message".into(), json!(message));
        em.stats.records += 1;
        em.event(
            utc_text(x.ticks.clone(), x.raw, "anydesk.trace_time"),
            locator(l, n as u64),
            kind,
            body(Value::Object(b)),
            vec![],
        )?;
        i += n;
    }
    errors.finish(em)?;
    Ok(())
}

/// `2022-08-23, 10:23`: the minute, in UTC.
fn minute(s: &str) -> Result<i64, String> {
    let bad = || Err("not in the form YYYY-MM-DD, HH:MM".to_string());
    let s = s.trim();
    let b = s.as_bytes();
    let shape =
        b.len() == 17 && b[4] == b'-' && b[7] == b'-' && &b[10..12] == b", " && b[14] == b':';
    if !shape {
        return bad();
    }
    let n = |at, n| digits(s, at, n);
    match (n(0, 4), n(5, 2), n(8, 2), n(12, 2), n(15, 2)) {
        (Some(y), Some(mo), Some(d), Some(h), Some(mi)) => civil_ticks(y, mo, d, h, mi, 0, 0),
        _ => bad(),
    }
}

/// Direction, time, and the fields after it, of a `connection_trace.txt`
/// line. The columns are set apart by tabs, or by spaces.
fn connection(line: &str) -> Option<(&str, &str, Vec<&str>)> {
    let (direction, rest) = word(line);
    let rest = rest.trim_start_matches([' ', '\t']);
    let raw = rest.get(..17)?;
    if !matches!(direction, "Incoming" | "Outgoing") || raw.as_bytes()[10] != b',' {
        return None;
    }
    let after = &rest[17..];
    let fields: Vec<&str> = if after.contains('\t') {
        after
            .split('\t')
            .map(str::trim)
            .filter(|f| !f.is_empty())
            .collect()
    } else {
        after.split_whitespace().collect()
    };
    Some((direction, raw, fields))
}

pub fn connections_head_fits(lines: &[&str]) -> bool {
    lines
        .iter()
        .find(|l| !l.trim().is_empty())
        .and_then(|l| connection(l))
        .is_some_and(|(_, raw, _)| minute(raw).is_ok())
}

pub fn decode_connections<S: Sink>(t: &Text, rel: &str, em: &mut Emitter<'_, S>) -> io::Result<()> {
    em.stats.format = "AnyDesk incoming sessions (connection_trace.txt)".into();
    let user = user_of(rel);
    let mut errors = LineErrors::new("anydesk.line");
    for l in &t.lines {
        if l.text.trim_matches(['\0', ' ', '\t']).is_empty() {
            continue;
        }
        let Some((direction, raw, f)) = connection(&l.text) else {
            errors.add(
                em,
                format!("line {} is not an AnyDesk session line", l.number),
                l.offset,
            )?;
            continue;
        };
        let how = f.first().copied();
        let kind = match (direction, how) {
            (_, Some("REJECTED")) => "session_rejected",
            ("Outgoing", _) => "outgoing_session",
            _ => "incoming_session",
        };
        em.stats.records += 1;
        em.event(
            utc_text(minute(raw), raw, "anydesk.connection_time"),
            locator(l, 1),
            kind,
            body(json!({
                "kind": kind,
                "direction": direction.to_lowercase(),
                // User: accepted by the person at the machine; Passwd: with
                // the password; Token: with a saved login
                "accepted_by": how,
                "remote_alias": f.get(1),
                "remote_id": f.get(2),
                "more": (f.len() > 3).then(|| f[3..].to_vec()),
                "user": user,
                "text": l.text,
            })),
            vec![],
        )?;
    }
    errors.finish(em)?;
    Ok(())
}

fn transfer(line: &str) -> Option<Vec<&str>> {
    let f: Vec<&str> = line.split('\t').collect();
    (f.len() >= 5 && f[2].len() == 17 && f[2].as_bytes()[10] == b',').then_some(f)
}

pub fn transfers_head_fits(lines: &[&str]) -> bool {
    lines
        .iter()
        .find(|l| !l.trim().is_empty())
        .and_then(|l| transfer(l))
        .is_some_and(|f| minute(f[2]).is_ok())
}

pub fn decode_transfers<S: Sink>(t: &Text, rel: &str, em: &mut Emitter<'_, S>) -> io::Result<()> {
    em.stats.format = "AnyDesk file transfers (file_transfer_trace.txt)".into();
    let user = user_of(rel);
    let mut errors = LineErrors::new("anydesk.line");
    for l in &t.lines {
        if l.text.trim_matches(['\0', ' ', '\t']).is_empty() {
            continue;
        }
        let Some(f) = transfer(&l.text) else {
            errors.add(
                em,
                format!("line {} is not an AnyDesk file transfer line", l.number),
                l.offset,
            )?;
            continue;
        };
        let state = f[3].trim();
        let kind = match state {
            "start" => "transfer_started",
            "finish" => "transfer_finished",
            _ => "transfer",
        };
        // `'malware.exe' (~0 B out of 4.20 MiB)`
        let what = f.get(5).map_or("", |s| s.trim());
        let (file, progress) = match what.rfind("' (") {
            Some(i) if what.starts_with('\'') && i > 0 => (
                Some(&what[1..i]),
                what[i + 3..].split_once(')').map(|x| x.0),
            ),
            _ => ((!what.is_empty()).then_some(what), None),
        };
        em.stats.records += 1;
        let time = match minute(f[2]) {
            Ok(v) => utc_text(Ok(v), f[2], "anydesk.transfer_time"),
            Err(why) => invalid_text(f[2], why, "anydesk.transfer_time"),
        };
        em.event(
            time,
            locator(l, 1),
            kind,
            body(json!({
                "kind": kind,
                "method": f[0].trim(),
                "state": state,
                "direction": f[4].trim(),
                "file": file,
                "progress": progress,
                "user": user,
                "text": l.text,
            })),
            vec![],
        )?;
    }
    errors.finish(em)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines() {
        let t = trace("   info 2022-09-28 12:39:26.845       lsvc   9952   9944   21                anynet.any_socket - Client-ID: 111222333 (FPR: 0123456789ab).").unwrap();
        assert_eq!(
            (t.level, t.program, t.pid, t.tid, t.fiber, t.module),
            (
                "info",
                Some("lsvc"),
                Some(9952),
                Some(9944),
                Some(21),
                Some("anynet.any_socket")
            )
        );
        let (k, f) = classify("anynet.any_socket", t.message);
        assert_eq!(k, "remote_client");
        assert_eq!(f["remote_id"], "111222333");
        assert_eq!(f["certificate_fingerprint"], "0123456789ab");
        let t = trace("warning 2022-09-28 12:41:20.001 front 6252 496 app.x - a - b").unwrap();
        assert_eq!(
            (t.fiber, t.module, t.message),
            (None, Some("app.x"), "a - b")
        );
        // an empty message ends in the dash
        let t =
            trace("   info 2024-12-31 13:37:29.425      front   1234   1337     main - ").unwrap();
        assert_eq!((t.module, t.message), (Some("main"), ""));
        assert!(trace("info 2022-09-28 12:39").is_none());
        assert!(trace("2022-09-28 12:39:26.845 x").is_none());
        // the date alone is wrong: still a line of the log
        assert!(trace("info 2022-13-28 12:39:26.845 a 1 2 b - c")
            .unwrap()
            .ticks
            .is_err());
    }

    #[test]
    fn messages() {
        let f = |m| classify("app.backend_session", m);
        let (k, v) = f("Incoming session request: Some (Name) (123456789)");
        assert_eq!(
            (k, &v["remote_name"], &v["remote_id"]),
            (
                "session_request",
                &json!("Some (Name)"),
                &json!("123456789")
            )
        );
        let (k, v) = f("Logged in from 203.0.113.9:59562 on relay 80e496c0.");
        assert_eq!(k, "remote_address");
        assert_eq!(
            (&v["remote_address"], &v["remote_port"], &v["relay"]),
            (&json!("203.0.113.9"), &json!(59562), &json!("80e496c0"))
        );
        assert_eq!(
            f("External address: 203.0.113.7:1.").1["own_address"],
            "203.0.113.7"
        );
        assert_eq!(
            f(r"Preparing files in 'C:\Users\lab'.").1["folder"],
            r"C:\Users\lab"
        );
        assert_eq!(f("Session stopped.").0, "session_stopped");
        assert_eq!(f("anything").0, "message");
    }

    #[test]
    fn sessions() {
        let (d, t, f) =
            connection("Incoming\t2022-08-23, 10:23\tPasswd\tsome name\t547911884").unwrap();
        assert_eq!(
            (d, t, f),
            (
                "Incoming",
                "2022-08-23, 10:23",
                vec!["Passwd", "some name", "547911884"]
            )
        );
        let (_, _, f) = connection("Incoming 2022-08-23, 10:23 User 1 2").unwrap();
        assert_eq!(f, ["User", "1", "2"]);
        assert!(connection("Incoming 2022-08-23").is_none());
        assert!(minute("2022-08-23, 24:23").is_err());
    }
}
