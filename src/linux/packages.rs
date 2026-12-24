//! Package manager logs: dpkg (`dpkg.log`), apt (`apt/history.log`), yum
//! (`yum.log`), DNF (`dnf.log`, `dnf.rpm.log`, `dnf5.log`, `hawkey.log`),
//! pacman (`pacman.log`) and zypper (`zypp/history`).
//!
//! dpkg, apt, yum, zypper and older pacman write local time with no zone;
//! yum's also has no year ([`super::year`]). DNF and newer pacman write the
//! zone with every time.

use std::io;

use serde_json::{json, Map, Value};

use super::source::{head_lines, Lines, Source};
use super::syslog::{
    iso_time, local_time, plain_time, survey, traditional_time, year_facts, Stamp,
};
use super::year::LastWritten;
use crate::artifacts::text::{local_text, utc_text};
use crate::artifacts::Emitter;
use crate::evtx_source::Sink;
use crate::localtime::Zone;
use crate::model::Severity;
use crate::timefmt::TimeField;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Manager {
    Dpkg,
    Apt,
    Yum,
    Dnf,
    Pacman,
    Zypper,
}

impl Manager {
    pub fn name(self) -> &'static str {
        match self {
            Manager::Dpkg => "dpkg",
            Manager::Apt => "apt",
            Manager::Yum => "yum",
            Manager::Dnf => "dnf",
            Manager::Pacman => "pacman",
            Manager::Zypper => "zypper",
        }
    }
}

/// Every event kind these logs give.
pub const KINDS: [&str; 12] = [
    "package_installed",
    "package_upgraded",
    "package_downgraded",
    "package_reinstalled",
    "package_removed",
    "package_configured",
    "package_status",
    "package_command",
    "package_transaction_started",
    "package_transaction_ended",
    "package_repository_changed",
    "package_log",
];

const DPKG_ACTIONS: [&str; 10] = [
    "startup",
    "status",
    "install",
    "upgrade",
    "remove",
    "purge",
    "configure",
    "trigproc",
    "conffile",
    "disappear",
];
const ZYPP_ACTIONS: [&str; 9] = [
    "install", "remove", "radd", "rremove", "ralias", "rurl", "command", "patch", "rrefresh",
];
/// Log levels DNF (dnf/logging.py) and libdnf write.
const DNF_LEVELS: [&str; 12] = [
    "SUPERCRITICAL",
    "CRITICAL",
    "ERROR",
    "WARNING",
    "INFO",
    "DEBUG",
    "DDEBUG",
    "SUBDEBUG",
    "TRACE",
    "ALL",
    "NOTICE",
    "WARN",
];

/// `Installed: name`: the event kind and the package.
fn verb(m: &str) -> Option<(&'static str, &str)> {
    let (v, p) = m.split_once(": ")?;
    let kind = match v.trim_start_matches("Dep-") {
        "Installed" | "Install" => "package_installed",
        "Updated" | "Update" | "Upgraded" | "Upgrade" => "package_upgraded",
        "Downgraded" | "Downgrade" => "package_downgraded",
        "Reinstalled" | "Reinstall" => "package_reinstalled",
        "Erased" | "Erase" | "Removed" | "Obsoleted" | "Obsoleting" | "Cleanup" => {
            "package_removed"
        }
        _ => return None,
    };
    let p = p.trim();
    (!p.is_empty() && !p.contains(' ')).then_some((kind, p))
}

/// `[time] ` at the start of a pacman line: the inside and the rest.
fn bracketed(l: &str) -> Option<(&str, &str)> {
    let (t, r) = l.strip_prefix('[')?.split_once(']')?;
    (t.len() >= 16 && (plain_time(t).is_some() || iso_time(t).is_some()))
        .then(|| (t, r.trim_start()))
}

/// `[pid] LEVEL message` or `LEVEL message` after a DNF time.
fn dnf_rest(r: &str) -> Option<(Option<&str>, &str, &str)> {
    let mut r = r.trim_start();
    let mut pid = None;
    if let Some((p, x)) = r.strip_prefix('[').and_then(|x| x.split_once("] ")) {
        if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) {
            pid = Some(p);
            r = x;
        }
    }
    let (level, m) = r.split_once(' ').unwrap_or((r, ""));
    DNF_LEVELS
        .contains(&level)
        .then(|| (pid, level, m.trim_start()))
}

/// Which log a file is, by its first lines (and, for DNF, its name: other
/// programs write lines of the same form).
pub fn detect(name: &str, head: &[u8]) -> Option<Manager> {
    let lines: Vec<String> = head_lines(head, 30)
        .into_iter()
        .filter(|l| !l.is_empty() && l[0] != b'#')
        .map(|l| String::from_utf8_lossy(l).into_owned())
        .collect();
    let first = lines.first()?;
    if first.starts_with("Start-Date: ") {
        return Some(Manager::Apt);
    }
    if let Some((_, n)) = plain_time(first) {
        let rest = &first[n..];
        if let Some(r) = rest.strip_prefix('|') {
            let a = r.split('|').next().unwrap_or("").trim();
            return ZYPP_ACTIONS.contains(&a).then_some(Manager::Zypper);
        }
        let a = rest.trim_start().split(' ').next().unwrap_or("");
        return DPKG_ACTIONS.contains(&a).then_some(Manager::Dpkg);
    }
    if bracketed(first).is_some_and(|(_, r)| {
        r.starts_with("[ALPM") || r.starts_with("[PACMAN]") || {
            let w = r.split(' ').next().unwrap_or("");
            [
                "installed",
                "upgraded",
                "removed",
                "starting",
                "synchronizing",
                "Running",
            ]
            .contains(&w)
        }
    }) {
        return Some(Manager::Pacman);
    }
    if let Some((_, _, n)) = traditional_time(first) {
        return verb(first[n..].trim_start()).map(|_| Manager::Yum);
    }
    let named = ["dnf", "hawkey"].iter().any(|p| name.starts_with(p));
    lines
        .iter()
        .take(10)
        .any(|l| named && iso_time(l).is_some_and(|(_, _, _, n)| dnf_rest(&l[n..]).is_some()))
        .then_some(Manager::Dnf)
}

/// A time, the line it is on (number and offset), kind, body and notes.
type Held = (TimeField, (u64, u64), &'static str, Value, Vec<String>);

/// `name:arch` as dpkg and apt write a package.
fn name_arch(p: &str) -> (&str, Option<&str>) {
    p.rsplit_once(':').map_or((p, None), |(n, a)| (n, Some(a)))
}

fn version(v: Option<&&str>) -> Value {
    match v {
        Some(&v) if v != "<none>" => Value::String(v.to_string()),
        _ => Value::Null,
    }
}

/// The packages of an apt line: `a:amd64 (1.0, automatic), b:amd64 (1, 2)`.
fn apt_packages(s: &str, upgrade: bool) -> Vec<Value> {
    let mut out = Vec::new();
    let mut rest = s.trim();
    while !rest.is_empty() {
        let (p, after) = match rest.find(" (") {
            Some(i) => {
                let end = rest[i..].find(')').map_or(rest.len(), |e| i + e);
                let inside = &rest[(i + 2).min(end)..end];
                ((&rest[..i], inside), &rest[(end + 1).min(rest.len())..])
            }
            None => ((rest, ""), ""),
        };
        let (name, arch) = name_arch(p.0.trim());
        let v: Vec<&str> = p.1.split(", ").collect();
        let mut o = json!({"package": name, "architecture": arch});
        if upgrade && v.len() > 1 {
            o["old_version"] = v[0].into();
            o["version"] = v[1].into();
        } else if !v[0].is_empty() {
            o["version"] = v[0].into();
        }
        if v.contains(&"automatic") {
            o["automatic"] = true.into();
        }
        out.push(o);
        rest = after.trim_start_matches([',', ' ']);
    }
    out
}

struct Out<'a, 'b, S: Sink> {
    em: &'a mut Emitter<'b, S>,
    manager: Manager,
    key: &'static str,
}

impl<S: Sink> Out<'_, '_, S> {
    fn put(
        &mut self,
        time: TimeField,
        at: (u64, u64),
        kind: &'static str,
        fields: Value,
        notes: Vec<String>,
    ) -> io::Result<()> {
        let mut b = Map::new();
        b.insert("kind".into(), kind.into());
        b.insert("manager".into(), self.manager.name().into());
        if let Value::Object(m) = fields {
            b.extend(m);
        }
        let mut loc = Map::new();
        loc.insert("line".into(), at.0.into());
        loc.insert(self.key.into(), at.1.into());
        self.em.stats.records += 1;
        self.em.event(time, loc, kind, Value::Object(b), notes)
    }
}

const FIELD: &str = "package_log.time";

fn dpkg(rest: &str) -> (&'static str, Value) {
    let w: Vec<&str> = rest.split(' ').filter(|x| !x.is_empty()).collect();
    let action = w.first().copied().unwrap_or("");
    let mut o = json!({"action": action});
    let kind = match action {
        "install" | "upgrade" | "remove" | "purge" | "configure" | "trigproc" | "disappear" => {
            let (n, a) = name_arch(w.get(1).copied().unwrap_or(""));
            o["package"] = n.into();
            o["architecture"] = json!(a);
            // `install p <none> 1.0`, `upgrade p 1.0 1.1`, `remove p 1.1 <none>`
            let (old, new) = (version(w.get(2)), version(w.get(3)));
            match action {
                "install" | "upgrade" => {
                    o["old_version"] = old;
                    o["version"] = new;
                }
                _ => o["version"] = old,
            }
            match action {
                "install" => "package_installed",
                "upgrade" => "package_upgraded",
                "configure" | "trigproc" => "package_configured",
                _ => "package_removed",
            }
        }
        "status" => {
            o["status"] = json!(w.get(1));
            let (n, a) = name_arch(w.get(2).copied().unwrap_or(""));
            o["package"] = n.into();
            o["architecture"] = json!(a);
            o["version"] = version(w.get(3));
            "package_status"
        }
        _ => "package_log",
    };
    o["message"] = rest.into();
    (kind, o)
}

fn pacman(rest: &str) -> (&'static str, Value) {
    let (part, m) = rest
        .strip_prefix('[')
        .and_then(|r| r.split_once("] "))
        .map_or((None, rest), |(p, m)| (Some(p), m));
    let mut o = json!({"component": part, "message": m});
    let kind = match m.split_once(' ').unwrap_or((m, "")) {
        ("installed", _) => "package_installed",
        ("upgraded", _) => "package_upgraded",
        ("downgraded", _) => "package_downgraded",
        ("reinstalled", _) => "package_reinstalled",
        ("removed", _) => "package_removed",
        ("Running", c) => {
            o["command"] = c.trim_matches('\'').into();
            return ("package_command", o);
        }
        _ => {
            return (
                match m {
                    "transaction started" => "package_transaction_started",
                    "transaction completed" => "package_transaction_ended",
                    _ => "package_log",
                },
                o,
            )
        }
    };
    // `upgraded glibc (2.33-4 -> 2.33-5)`
    if let Some((n, v)) = m.split_once(' ').and_then(|x| x.1.split_once(" (")) {
        o["package"] = n.into();
        let v = v.trim_end_matches(')');
        match v.split_once(" -> ") {
            Some((a, b)) => {
                o["old_version"] = a.into();
                o["version"] = b.into();
            }
            None => o["version"] = v.into(),
        }
    }
    (kind, o)
}

fn zypper(rest: &str) -> (&'static str, Value) {
    let f: Vec<&str> = rest.trim_start_matches('|').split('|').collect();
    let at = |i: usize| f.get(i).map(|x| x.trim()).filter(|x| !x.is_empty());
    let action = at(0).unwrap_or("");
    let by = |i: usize| at(i).map(|u| u.split_once('@').map_or((u, None), |(a, b)| (a, Some(b))));
    match action {
        "install" | "remove" => {
            let who = by(4);
            (
                if action == "install" {
                    "package_installed"
                } else {
                    "package_removed"
                },
                json!({
                    "action": action, "package": at(1), "version": at(2), "architecture": at(3),
                    "requested_by": who.map(|w| w.0), "host": who.and_then(|w| w.1),
                    "repository": if action == "install" { at(5) } else { None },
                    "checksum": if action == "install" { at(6) } else { None },
                }),
            )
        }
        "command" => {
            let who = by(1);
            (
                "package_command",
                json!({
                    "action": action, "requested_by": who.map(|w| w.0), "host": who.and_then(|w| w.1),
                    // each word in quotes: 'zypper' 'in' 'vim'
                    "command": at(2).map(|c| c.replace('\'', "")),
                }),
            )
        }
        "radd" | "rremove" | "ralias" | "rurl" => (
            "package_repository_changed",
            json!({"action": action, "repository": at(1), "detail": at(2)}),
        ),
        _ => (
            "package_log",
            json!({"action": action, "message": rest.trim_start_matches('|')}),
        ),
    }
}

pub fn decode<S: Sink>(
    manager: Manager,
    src: &Source,
    zone: &Result<Zone, String>,
    written: Option<&LastWritten>,
    em: &mut Emitter<'_, S>,
) -> io::Result<Value> {
    em.stats.format = format!("{} log", manager.name());
    if manager == Manager::Apt {
        return apt(src, zone, em).map(|_| Value::Null);
    }
    let facts = (manager == Manager::Yum).then(|| {
        survey(src, written, &|l| {
            traditional_time(l).map(|(md, y, _)| (Stamp::Local(md, y), String::new()))
        })
    });
    let mut dated = 0u64;
    let mut lines = Lines::new(src.open()?);
    let mut unread = 0u64;
    let mut unread_at = 0u64;
    // a DNF entry and the lines that belong to it
    let mut held: Option<Held> = None;
    let mut out = Out {
        em,
        manager,
        key: src.offset_key(),
    };
    loop {
        let l = match lines.next_line() {
            Ok(Some(l)) => l,
            Ok(None) => break,
            Err(e) => {
                super::read_error(out.em, &e, 0)?;
                break;
            }
        };
        let text = String::from_utf8_lossy(l.bytes);
        let at = (l.number, l.offset);
        if text.trim().is_empty() || (manager == Manager::Zypper && text.starts_with('#')) {
            continue;
        }
        let plain = |n: usize, t| local_text(t, &text[..n], FIELD, zone);
        let got: Option<(TimeField, &'static str, Value, Vec<String>)> = match manager {
            Manager::Dpkg => plain_time(&text).map(|(t, n)| {
                let (k, o) = dpkg(text[n..].trim());
                (plain(n, t), k, o, vec![])
            }),
            Manager::Zypper => plain_time(&text).map(|(t, n)| {
                let (k, o) = zypper(&text[n..]);
                (plain(n, t), k, o, vec![])
            }),
            Manager::Pacman => bracketed(&text).map(|(t, r)| {
                let time = match iso_time(t) {
                    Some((u, ..)) => utc_text(u.map_err(str::to_string), t, FIELD),
                    None => local_text(
                        plain_time(t).map_or(Err("not a time".into()), |x| x.0),
                        t,
                        FIELD,
                        zone,
                    ),
                };
                let (k, o) = pacman(r);
                (time, k, o, vec![])
            }),
            Manager::Yum => traditional_time(&text).map(|(md, y, n)| {
                let i = dated;
                dated += 1;
                let (time, notes) = match &facts {
                    Some(f) => local_time(&md, y, &f.years, i, &text[..n], FIELD, zone),
                    None => unreachable!("yum logs are surveyed"),
                };
                let m = text[n..].trim_start();
                let (k, o) = match verb(m) {
                    Some((k, p)) => (k, json!({"package": p, "message": m})),
                    None => ("package_log", json!({"message": m})),
                };
                (time, k, o, notes)
            }),
            _ => iso_time(&text).map(|(u, _, _, n)| {
                let time = utc_text(u.map_err(str::to_string), &text[..n], FIELD);
                let (pid, level, m) = dnf_rest(&text[n..]).unwrap_or((None, "", text[n..].trim()));
                let mut o = json!({"level": level, "message": m});
                if let Some(p) = pid {
                    o["pid"] = p.into();
                }
                let k = if let Some((k, p)) = verb(m) {
                    o["package"] = p.into();
                    k
                } else if let Some(c) = m
                    .strip_prefix("Command: ")
                    .or_else(|| m.strip_prefix("Command line: "))
                {
                    o["command"] = c.into();
                    "package_command"
                } else {
                    "package_log"
                };
                (time, k, o, vec![])
            }),
        };
        match (got, &mut held) {
            (Some((t, k, o, notes)), h) => {
                if let Some((t, at, k, o, n)) = h.take() {
                    out.put(t, at, k, o, n)?;
                }
                *h = Some((t, at, k, o, notes));
            }
            (None, Some((.., o, _))) => {
                let m = format!("{}\n{text}", o["message"].as_str().unwrap_or(""));
                if m.len() < 1 << 20 {
                    o["message"] = m.into();
                }
            }
            (None, None) => {
                if unread == 0 {
                    unread_at = l.offset;
                }
                unread += 1;
            }
        }
    }
    if let Some((t, at, k, o, n)) = held {
        out.put(t, at, k, o, n)?;
    }
    if unread > 0 {
        out.em.error(
            Severity::Warning,
            "decode",
            "package_log.lines_without_a_time",
            format!("{unread} line(s) at the start of the file have no time and follow no entry; no event for them"),
            Some(unread_at),
        )?;
    }
    Ok(json!({"year": facts.as_ref().map_or(Value::Null, year_facts)}))
}

/// apt's history: blocks of `Key: value` lines from `Start-Date` to
/// `End-Date`.
fn apt<S: Sink>(
    src: &Source,
    zone: &Result<Zone, String>,
    em: &mut Emitter<'_, S>,
) -> io::Result<()> {
    let mut out = Out {
        em,
        manager: Manager::Apt,
        key: src.offset_key(),
    };
    let time = |v: &str| {
        let v = v.trim();
        local_text(
            plain_time(v).map_or(Err("not a date and time".into()), |x| x.0),
            v,
            FIELD,
            zone,
        )
    };
    type Block = (TimeField, (u64, u64), Map<String, Value>);
    let mut block: Option<Block> = None;
    let mut unread = (0u64, 0u64);
    let mut lines = Lines::new(src.open()?);
    let none = || TimeField::missing("the entry has no Start-Date", FIELD);
    loop {
        let l = match lines.next_line() {
            Ok(Some(l)) => l,
            Ok(None) => break,
            Err(e) => {
                super::read_error(out.em, &e, 0)?;
                break;
            }
        };
        let text = String::from_utf8_lossy(l.bytes);
        if text.trim().is_empty() {
            continue;
        }
        let at = (l.number, l.offset);
        let Some((k, v)) = text.split_once(": ") else {
            if unread.0 == 0 {
                unread.1 = l.offset;
            }
            unread.0 += 1;
            continue;
        };
        if k == "Start-Date" {
            if let Some((t, at, m)) = block.take() {
                out.put(
                    t,
                    at,
                    "package_transaction_started",
                    Value::Object(m),
                    vec!["the entry has no End-Date: apt did not finish, or the log is cut".into()],
                )?;
            }
            block = Some((time(v), at, Map::new()));
            continue;
        }
        let b = block.get_or_insert_with(|| (none(), at, Map::new()));
        let v = v.trim();
        match k {
            "Commandline" => {
                b.2.insert("command".into(), v.into());
            }
            // `Requested-By: al (1000)`
            "Requested-By" => {
                let (n, id) = v.rsplit_once(" (").unwrap_or((v, ""));
                b.2.insert("requested_by".into(), n.into());
                if let Ok(id) = id.trim_end_matches(')').parse::<u32>() {
                    b.2.insert("requested_by_uid".into(), id.into());
                }
            }
            "Install" | "Reinstall" | "Remove" | "Purge" | "Upgrade" | "Downgrade" => {
                b.2.insert(
                    k.to_ascii_lowercase(),
                    apt_packages(v, matches!(k, "Upgrade" | "Downgrade")).into(),
                );
            }
            "End-Date" => {
                let (t, at0, m) = block.take().unwrap_or((none(), at, Map::new()));
                let command = m.get("command").cloned();
                out.put(
                    t,
                    at0,
                    "package_transaction_started",
                    Value::Object(m),
                    vec![],
                )?;
                out.put(
                    time(v),
                    at,
                    "package_transaction_ended",
                    json!({"command": command, "started_on_line": at0.0}),
                    vec![],
                )?;
            }
            _ => {
                b.2.insert(k.to_ascii_lowercase().replace('-', "_"), v.into());
            }
        }
    }
    if let Some((t, at, m)) = block {
        out.put(
            t,
            at,
            "package_transaction_started",
            Value::Object(m),
            vec!["the entry has no End-Date: apt did not finish, or the log is cut".into()],
        )?;
    }
    if unread.0 > 0 {
        out.em.error(
            Severity::Warning,
            "decode",
            "package_log.unread_lines",
            format!("{} line(s) are not `Key: value`; not read", unread.0),
            Some(unread.1),
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn which_log() {
        for (name, head, want) in [
            (
                "dpkg.log",
                "2009-02-25 11:45:23 conffile /etc/X11/Xsession keep\n",
                Some(Manager::Dpkg),
            ),
            (
                "history.log",
                "\nStart-Date: 2019-07-10  16:38:08\n",
                Some(Manager::Apt),
            ),
            (
                "yum.log",
                "Jan 05 10:11:12 Installed: 1:perl-5.8.8.x86_64\n",
                Some(Manager::Yum),
            ),
            (
                "dnf.rpm.log",
                "2019-05-30T05:49:59Z SUBDEBUG Installed: a-1.noarch\n",
                Some(Manager::Dnf),
            ),
            (
                "dnf5.log",
                "2024-05-01T10:11:12+0000 [1234] INFO DNF5 start\n",
                Some(Manager::Dnf),
            ),
            ("app.log", "2024-05-01T10:11:12Z INFO start\n", None),
            (
                "pacman.log",
                "[2019-10-20T18:19:28+0200] [ALPM] installed a (1.0-1)\n",
                Some(Manager::Pacman),
            ),
            (
                "pacman.log",
                "[2012-01-05 10:11] installed a (1.0-1)\n",
                Some(Manager::Pacman),
            ),
            (
                "history",
                "# 2019\n2019-01-05 10:11:12|install|a|1-1|x86_64|root@h|repo|ab|\n",
                Some(Manager::Zypper),
            ),
            ("x", "2019-01-05 10:11:12 something else\n", None),
        ] {
            assert_eq!(detect(name, head.as_bytes()), want, "{head}");
        }
    }

    #[test]
    fn entries() {
        let (k, o) = dpkg("upgrade base-passwd:amd64 3.5.32 3.5.33");
        assert_eq!(
            (k, &o["package"], &o["old_version"], &o["version"]),
            (
                "package_upgraded",
                &json!("base-passwd"),
                &json!("3.5.32"),
                &json!("3.5.33")
            )
        );
        let (k, o) = dpkg("install a:amd64 <none> 1");
        assert_eq!((k, &o["old_version"]), ("package_installed", &Value::Null));
        let (k, o) = pacman("[ALPM] upgraded glibc (2.33-4 -> 2.33-5)");
        assert_eq!(
            (k, &o["package"], &o["version"]),
            ("package_upgraded", &json!("glibc"), &json!("2.33-5"))
        );
        let (k, o) = pacman("[PACMAN] Running 'pacman -S nmap'");
        assert_eq!(
            (k, &o["command"]),
            ("package_command", &json!("pacman -S nmap"))
        );
        let (k, o) = zypper("|command|root@h|'zypper' 'in' 'nmap'|");
        assert_eq!(
            (k, &o["command"], &o["requested_by"]),
            ("package_command", &json!("zypper in nmap"), &json!("root"))
        );
        assert_eq!(
            verb("Dep-Installed: x-1"),
            Some(("package_installed", "x-1"))
        );
        assert_eq!(verb("note: two words"), None);
        let p = apt_packages("a:amd64 (1.0, automatic), b:i386 (2, 3)", false);
        assert_eq!(
            p[0],
            json!({"package": "a", "architecture": "amd64", "version": "1.0", "automatic": true})
        );
        assert_eq!(apt_packages("b:i386 (2, 3)", true)[0]["old_version"], "2");
        assert_eq!(apt_packages("odd", false).len(), 1);
    }
}
