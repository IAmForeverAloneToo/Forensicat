//! Shell history files: bash, zsh, fish, and the plain files other shells
//! (sh, ash, ksh, csh, tcsh) leave. One event per command, in file order.
//!
//! - bash writes a `#1700000000` line before a command only when
//!   `HISTTIMEFORMAT` is set; what follows, up to the next such line, is one
//!   entry (that is how bash reads it back). Without it there is no time.
//! - zsh writes `: 1700000000:12;command` when `EXTENDED_HISTORY` is set, with
//!   the seconds the command took; a line ending in `\` goes on.
//! - fish writes `- cmd: ...` and `  when: 1700000000`.
//! - csh and tcsh write `#+1700000000` before a command.
//!
//! A command without a recorded time is on the timeline without one: the
//! order in the file is kept, and no time is made up.

use std::io;

use serde_json::{json, Map, Value};

use super::source::{head_lines, Lines, Source};
use super::zone::System;
use crate::artifacts::{ticks_from_unix_seconds, Emitter};
use crate::evtx_source::Sink;
use crate::model::Severity;
use crate::timefmt::TimeField;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shell {
    Bash,
    Zsh,
    Fish,
    /// ksh's own file has a two-byte mark and zero bytes between entries.
    Ksh,
    Csh,
    Sh,
}

impl Shell {
    pub fn name(self) -> &'static str {
        match self {
            Shell::Bash => "bash",
            Shell::Zsh => "zsh",
            Shell::Fish => "fish",
            Shell::Ksh => "ksh",
            Shell::Csh => "csh",
            Shell::Sh => "sh",
        }
    }
}

/// `#1700000000`: bash's and csh's time lines.
fn stamp(l: &[u8], mark: &[u8]) -> Option<i64> {
    let d = l.strip_prefix(mark)?;
    (d.len() >= 9 && d.len() <= 11 && d.iter().all(u8::is_ascii_digit))
        .then(|| std::str::from_utf8(d).ok()?.parse().ok())
        .flatten()
}

/// `: 1700000000:12;command`: the time, the seconds taken and where the
/// command starts.
fn zsh_entry(l: &[u8]) -> Option<(i64, i64, usize)> {
    let r = l.strip_prefix(b": ")?;
    let semi = r.iter().take(40).position(|&b| b == b';')?;
    let t = std::str::from_utf8(&r[..semi]).ok()?.trim();
    let (a, b) = t.split_once(':')?;
    if a.len() < 9 {
        return None;
    }
    Some((a.parse().ok()?, b.parse().ok()?, semi + 3))
}

/// Which shell's history a file is, from its name, or from its content when
/// the content says so by itself.
pub fn detect(name: &str, head: &[u8]) -> Option<Shell> {
    let lines = head_lines(head, 12);
    let by_name = match name {
        ".bash_history" | "bash_history" => Some(Shell::Bash),
        ".zsh_history" | ".zhistory" | ".histfile" | "zsh_history" => Some(Shell::Zsh),
        "fish_history" => Some(Shell::Fish),
        ".sh_history" | ".ksh_history" | ".mksh_history" => Some(Shell::Ksh),
        ".tcsh_history" | ".csh_history" => Some(Shell::Csh),
        ".ash_history" | ".history" => Some(Shell::Sh),
        _ => None,
    };
    let first = lines.first().copied().unwrap_or_default();
    if zsh_entry(first).is_some() {
        return Some(Shell::Zsh);
    }
    if first.starts_with(b"- cmd: ") && lines.get(1).is_some_and(|l| l.starts_with(b"  when: ")) {
        return Some(Shell::Fish);
    }
    if stamp(first, b"#+").is_some() {
        return Some(Shell::Csh);
    }
    if by_name == Some(Shell::Sh) && lines.iter().any(|l| stamp(l, b"#+").is_some()) {
        return Some(Shell::Csh);
    }
    if by_name.is_some() {
        return by_name;
    }
    // two time lines, each with a command after it
    let timed = lines
        .windows(2)
        .filter(|w| stamp(w[0], b"#").is_some() && !w[1].is_empty())
        .count();
    let copy = name.contains("history") && timed > 0;
    (stamp(first, b"#").is_some() && (timed > 1 || copy) || copy).then_some(Shell::Bash)
}

/// Whose history it is: the home directory in the account file that holds
/// the file, else the folder's name under `home/`, else root.
pub fn user_of(rel: &str, system: Option<&System>) -> Option<String> {
    let inside = match system {
        Some(s) if !s.root.is_empty() => rel.strip_prefix(s.root.as_str())?.trim_start_matches('/'),
        _ => rel,
    };
    if let Some(s) = system {
        let best = s
            .homes
            .iter()
            .filter(|(h, _)| {
                inside
                    .strip_prefix(h.as_str())
                    .is_some_and(|r| r.starts_with('/'))
            })
            .max_by_key(|(h, _)| h.len());
        if let Some((_, u)) = best {
            return Some(u.clone());
        }
    }
    let parts: Vec<&str> = inside.split('/').collect();
    let folders = &parts[..parts.len().saturating_sub(1)];
    if let Some(i) = folders.iter().position(|p| *p == "home") {
        return folders.get(i + 1).map(|u| u.to_string());
    }
    folders.contains(&"root").then(|| "root".to_string())
}

/// zsh writes a space after a command that ends in a backslash, with or
/// without spaces after it, and takes one away when it reads the file.
fn zsh_end(l: &[u8]) -> &[u8] {
    let spaces = l.iter().rev().take_while(|&&b| b == b' ').count();
    if spaces > 0 && l[..l.len() - spaces].ends_with(b"\\") {
        &l[..l.len() - 1]
    } else {
        l
    }
}

/// zsh keeps bytes 0x83 to 0xA2 and NUL as 0x83 and the byte XOR 32.
fn unmetafy(l: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(l.len());
    let mut it = l.iter();
    while let Some(&b) = it.next() {
        match (b, it.clone().next()) {
            (0x83, Some(&n)) => {
                it.next();
                out.push(n ^ 32);
            }
            _ => out.push(b),
        }
    }
    out
}

/// fish writes a newline as `\n` and a backslash as `\\`.
fn fish_text(t: &str) -> String {
    let mut out = String::with_capacity(t.len());
    let mut it = t.chars();
    while let Some(c) = it.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match it.next() {
            Some('n') => out.push('\n'),
            Some('\\') => out.push('\\'),
            Some(o) => {
                out.push('\\');
                out.push(o);
            }
            None => out.push('\\'),
        }
    }
    out
}

struct Entry {
    time: Option<i64>,
    duration: Option<i64>,
    line: u64,
    offset: u64,
    text: Vec<u8>,
    lines: u64,
    paths: Vec<String>,
}

pub fn decode<S: Sink>(
    shell: Shell,
    src: &Source,
    rel: &str,
    system: Option<&System>,
    em: &mut Emitter<'_, S>,
) -> io::Result<Value> {
    em.stats.format = format!("{} history", shell.name());
    let user = user_of(rel, system);
    let mut lines = Lines::new(src.open()?);
    let mut cur: Option<Entry> = None;
    // a time line waiting for its command
    let mut time: Option<(i64, u64, u64)> = None;
    let mut n = 0u64;
    let mut timed = 0u64;
    let mut replaced = 0u64;
    let key = src.offset_key();
    let mut put = |e: Entry, em: &mut Emitter<'_, S>| -> io::Result<()> {
        let raw = match shell {
            Shell::Zsh => unmetafy(zsh_end(&e.text)),
            _ => e.text,
        };
        let mut text = String::from_utf8_lossy(&raw);
        if text.contains('\u{fffd}') {
            replaced += 1;
        }
        if shell == Shell::Fish {
            text = fish_text(&text).into();
        }
        n += 1;
        let mut b = Map::new();
        b.insert("kind".into(), "command".into());
        b.insert("shell".into(), shell.name().into());
        b.insert("user".into(), json!(user));
        b.insert("number".into(), n.into());
        b.insert("command".into(), text.into_owned().into());
        if let Some(d) = e.duration {
            b.insert("duration_seconds".into(), d.into());
        }
        if !e.paths.is_empty() {
            b.insert("paths".into(), json!(e.paths));
        }
        if e.lines > 1 {
            b.insert("lines".into(), e.lines.into());
        }
        let mut loc = Map::new();
        loc.insert("line".into(), e.line.into());
        loc.insert(key.into(), e.offset.into());
        const FIELD: &str = "history.time";
        let t = match e.time {
            None => TimeField::missing("the shell recorded no time for this command", FIELD),
            Some(0) => TimeField::missing("the time is 0 (not set)", FIELD),
            Some(s) => {
                timed += 1;
                match ticks_from_unix_seconds(s) {
                    Some(t) => TimeField::from_ticks(t, FIELD),
                    None => TimeField::missing("the time is out of range", FIELD),
                }
            }
        };
        em.stats.records += 1;
        em.event(t, loc, "command", Value::Object(b), vec![])
    };
    loop {
        let l = match lines.next_line() {
            Ok(Some(l)) => l,
            Ok(None) => break,
            Err(e) => {
                super::read_error(em, &e, 0)?;
                break;
            }
        };
        let entry = |text: &[u8], time, duration| Entry {
            time,
            duration,
            line: l.number,
            offset: l.offset,
            text: text.to_vec(),
            lines: 1,
            paths: Vec::new(),
        };
        let join = |e: &mut Entry| {
            e.text.push(b'\n');
            e.text.extend_from_slice(l.bytes);
            e.lines += 1;
        };
        match shell {
            Shell::Bash | Shell::Csh => {
                let mark: &[u8] = if shell == Shell::Bash { b"#" } else { b"#+" };
                if let Some(t) = stamp(l.bytes, mark) {
                    if let Some(e) = cur.take() {
                        put(e, em)?;
                    }
                    time = Some((t, l.number, l.offset));
                    continue;
                }
                if let Some((t, line, offset)) = time.take() {
                    let mut e = entry(l.bytes, Some(t), None);
                    (e.line, e.offset) = (line, offset);
                    cur = Some(e);
                    continue;
                }
                match &mut cur {
                    Some(e) => join(e),
                    None if l.bytes.is_empty() => {}
                    None => put(entry(l.bytes, None, None), em)?,
                }
            }
            Shell::Zsh => {
                // the line before ends in a backslash: this one goes on with it
                if let Some(e) = cur.as_mut().filter(|e| e.text.ends_with(b"\\")) {
                    e.text.pop();
                    join(e);
                    continue;
                }
                if let Some(e) = cur.take() {
                    put(e, em)?;
                }
                if let Some((t, d, at)) = zsh_entry(l.bytes) {
                    cur = Some(entry(&l.bytes[at..], Some(t), Some(d)));
                } else if !l.bytes.is_empty() {
                    cur = Some(entry(l.bytes, None, None));
                }
            }
            Shell::Fish => {
                if let Some(c) = l.bytes.strip_prefix(b"- cmd: ") {
                    if let Some(e) = cur.take() {
                        put(e, em)?;
                    }
                    cur = Some(entry(c, None, None));
                } else if let Some(e) = &mut cur {
                    if let Some(w) = l.bytes.strip_prefix(b"  when: ") {
                        e.time = std::str::from_utf8(w)
                            .ok()
                            .and_then(|w| w.trim().parse().ok());
                    } else if let Some(p) = l.bytes.strip_prefix(b"    - ") {
                        e.paths.push(fish_text(&String::from_utf8_lossy(p)));
                    }
                }
            }
            Shell::Ksh | Shell::Sh => {
                let mut t = l.bytes;
                if l.number == 1 && shell == Shell::Ksh {
                    t = t.strip_prefix(&[0x81, 0x01]).unwrap_or(t);
                }
                let skip = t.iter().take_while(|&&b| b == 0).count();
                if t.len() > skip {
                    put(entry(&t[skip..], None, None), em)?;
                }
            }
        }
    }
    if let Some((t, line, offset)) = time {
        // a time line with no command after it: the history was cut there
        let mut e = Entry {
            time: Some(t),
            duration: None,
            line,
            offset,
            text: Vec::new(),
            lines: 1,
            paths: Vec::new(),
        };
        e.lines = 0;
        put(e, em)?;
    } else if let Some(e) = cur {
        put(e, em)?;
    }
    if replaced > 0 {
        em.error(
            Severity::Warning,
            "decode",
            "text.invalid_encoding",
            format!("{replaced} command(s) hold bytes that are not UTF-8; those were replaced with U+FFFD"),
            None,
        )?;
    }
    Ok(json!({"shell": shell.name(), "user": user, "commands": n, "with_a_time": timed}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn which_shell() {
        assert_eq!(detect(".bash_history", b"ls\n"), Some(Shell::Bash));
        assert_eq!(detect(".histfile", b"ls\n"), Some(Shell::Zsh));
        assert_eq!(
            detect("x.txt", b": 1457771210:0;cd plaso\n"),
            Some(Shell::Zsh)
        );
        assert_eq!(
            detect("x", b"- cmd: ls\n  when: 1619736780\n"),
            Some(Shell::Fish)
        );
        assert_eq!(
            detect("x", b"#1380630977\nls\n#1380630978\nid\n"),
            Some(Shell::Bash)
        );
        assert_eq!(
            detect("bash_history_desync", b"/sbin/reboot\n#1380630977\nls\n"),
            Some(Shell::Bash)
        );
        assert_eq!(detect(".history", b"#+1380630977\nls\n"), Some(Shell::Csh));
        assert_eq!(detect("script.sh", b"#!/bin/sh\n#123456789\n"), None);
        assert_eq!(detect("x", b"ls\ncd\n"), None);
    }

    #[test]
    fn whose_history() {
        assert_eq!(
            user_of("home/al/.bash_history", None).as_deref(),
            Some("al")
        );
        assert_eq!(
            user_of("x/root/.zsh_history", None).as_deref(),
            Some("root")
        );
        assert_eq!(user_of("bash_history", None), None);
        let s = System {
            root: "rootfs".into(),
            zone: Err(String::new()),
            zone_notes: vec![],
            users: Default::default(),
            homes: [("srv/www".to_string(), "web".to_string())].into(),
        };
        assert_eq!(
            user_of("rootfs/srv/www/.bash_history", Some(&s)).as_deref(),
            Some("web")
        );
    }

    #[test]
    fn encodings() {
        // zsh stores 0xC3 0xA9 as it is, and 0x9F as 0x83 0xBF
        assert_eq!(
            unmetafy(&[b'a', 0x83, 0xBF, b'b', 0x83]),
            [b'a', 0x9F, b'b', 0x83]
        );
        for (l, want) in [
            (r"echo \ ", r"echo \"),
            (r"echo \  ", r"echo \ "),
            ("ls ", "ls "),
            ("  ", "  "),
        ] {
            assert_eq!(zsh_end(l.as_bytes()), want.as_bytes());
        }
        assert_eq!(fish_text(r"a\nb\\nc\t"), "a\nb\\nc\\t");
        assert_eq!(zsh_entry(b": 1457771210:3;ls"), Some((1457771210, 3, 15)));
    }
}
