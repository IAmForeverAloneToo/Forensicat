//! PowerShell's command history, which the PSReadLine module keeps in
//! `<host>_history.txt` (`ConsoleHost_history.txt` for the console) under
//! `AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine`.
//!
//! One command per line, the oldest first; a line that ends in a backtick
//! goes on in the next one (PSReadLine's `History.cs` writes a line break in
//! a command that way). There are no times, and the file's own time says
//! only when the last command was added, so the events have none.

use std::io;

use serde_json::json;

use super::{body, locator, user_of};
use crate::artifacts::text::Text;
use crate::artifacts::Emitter;
use crate::evtx_source::Sink;
use crate::timefmt::TimeField;

/// `ConsoleHost_history.txt`, `Visual Studio Code Host_history.txt`, and
/// `PSReadLine_history.txt` as some collectors rename it, with a lower-case
/// name.
pub fn is_name(name: &str) -> bool {
    name.strip_suffix("host_history.txt")
        .or_else(|| {
            name.strip_suffix("_history.txt")
                .filter(|h| h.contains("powershell") || *h == "psreadline")
        })
        .is_some()
}

pub fn decode<S: Sink>(t: &Text, rel: &str, em: &mut Emitter<'_, S>) -> io::Result<()> {
    em.stats.format = "PowerShell command history (PSReadLine)".into();
    let user = user_of(rel);
    let host = rel
        .rsplit('/')
        .next()
        .and_then(|n| n.get(..n.len().checked_sub("_history.txt".len())?))
        // a collector's name for the file, not a host program's
        .filter(|h| !h.eq_ignore_ascii_case("psreadline"))
        .map(str::to_string);
    let lines = &t.lines;
    let mut i = 0;
    let mut number = 0u64;
    while i < lines.len() {
        let first = &lines[i];
        let mut n = 1;
        let mut command = String::new();
        let mut s = first.text.as_str();
        let mut cut = false;
        while let Some(part) = s.strip_suffix('`') {
            command.push_str(part);
            command.push('\n');
            match lines.get(i + n) {
                Some(l) => s = &l.text,
                None => {
                    cut = true;
                    s = "";
                    break;
                }
            }
            n += 1;
        }
        command.push_str(s);
        i += n;
        if command.is_empty() {
            continue;
        }
        number += 1;
        em.stats.records += 1;
        em.event(
            TimeField::missing(
                "PSReadLine's history holds no times; the commands are in the order they were run",
                "psreadline.none",
            ),
            locator(first, n as u64),
            "command",
            body(json!({
                "kind": "command",
                "command": command,
                "number": number,
                "host": host,
                "user": user,
            })),
            if cut {
                vec!["the file ends inside this command: its last line says it goes on".into()]
            } else {
                vec![]
            },
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::is_name;

    #[test]
    fn names() {
        for n in [
            "consolehost_history.txt",
            "visual studio code host_history.txt",
            "windows powershell ise host_history.txt",
            "psreadline_history.txt",
        ] {
            assert!(is_name(n), "{n}");
        }
        for n in [
            "history.txt",
            "mysql_history.txt",
            "consolehost_history.txt.bak",
        ] {
            assert!(!is_name(n), "{n}");
        }
    }
}
