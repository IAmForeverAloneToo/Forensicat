//! Notepad's open tabs (Windows 11), kept so that Notepad can bring them back:
//! `%LocalAppData%\Packages\Microsoft.WindowsNotepad_8wekyb3d8bbwe\LocalState\`
//!
//! - `TabState\<GUID>.bin`: one tab. A tab opened from or saved to a file has
//!   the file's path, size, time, SHA-256, encoding and line endings; any tab
//!   has its text as last written out and the changes typed since;
//! - `TabState\<GUID>.0.bin` and `.1.bin`: the selection and settings of the
//!   tab, written in turn (the higher sequence number is the current one);
//! - `WindowState\<GUID>.0.bin` and `.1.bin`: a window's tabs in order, the
//!   active one, its place on the screen, and what is left of older, longer
//!   versions after the end.
//!
//! The format is undocumented. The layout is the one ogmini published
//! (<https://github.com/ogmini/Notepad-State-Library>, README, "Information"),
//! checked against its samples and dissect.target's (docs/windows-app-activity.md),
//! with one difference: what it calls the type (10 or 11) of a tab state file is
//! the length up to the CRC-32, as in a window's file; the samples have 8 to 16.
//! Every CRC-32 is checked. Text positions count UTF-16 code units.

use std::io;

use serde_json::{json, Map, Value};

use super::Emitter;
use crate::evtx_source::Sink;
use crate::model::Severity;
use crate::timefmt::TimeField;

pub const ARTIFACT: &str = "windows_notepad";
pub const KINDS: [&str; 4] = [
    "notepad_file_tab",
    "notepad_unsaved_tab",
    "notepad_tab_state",
    "notepad_window",
];

const MAGIC: &[u8] = b"NP";
/// Code units moved while replaying typed changes before giving up: far above
/// any real tab, low enough that a made-up file cannot hold the run.
const MAX_WORK: u64 = 1 << 34;

/// CRC-32 as zlib computes it (reflected 0xEDB88320), which Notepad stores big
/// endian.
fn crc32(b: &[u8]) -> u32 {
    const TABLE: [u32; 256] = {
        let mut t = [0u32; 256];
        let mut i = 0;
        while i < 256 {
            let mut c = i as u32;
            let mut k = 0;
            while k < 8 {
                c = if c & 1 != 0 {
                    0xEDB8_8320 ^ (c >> 1)
                } else {
                    c >> 1
                };
                k += 1;
            }
            t[i] = c;
            i += 1;
        }
        t
    };
    !b.iter().fold(!0u32, |c, x| {
        TABLE[((c ^ u32::from(*x)) & 0xff) as usize] ^ (c >> 8)
    })
}

struct Cur<'a> {
    b: &'a [u8],
    at: usize,
}

impl<'a> Cur<'a> {
    fn take(&mut self, n: u64) -> Option<&'a [u8]> {
        let end = self.at.checked_add(usize::try_from(n).ok()?)?;
        let s = self.b.get(self.at..end)?;
        self.at = end;
        Some(s)
    }
    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|s| s[0])
    }
    fn u32(&mut self) -> Option<u32> {
        self.take(4)
            .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }
    /// Unsigned LEB128, at most 64 bits.
    fn uleb(&mut self) -> Option<u64> {
        let mut v = 0u64;
        for shift in (0..64).step_by(7) {
            let b = self.u8()?;
            let part = u64::from(b & 0x7f);
            if shift == 63 && part > 1 {
                return None;
            }
            v |= part << shift;
            if b & 0x80 == 0 {
                return Some(v);
            }
        }
        None
    }
    fn units(&mut self, n: u64) -> Option<Vec<u16>> {
        Some(
            self.take(n.checked_mul(2)?)?
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect(),
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotepadFile {
    /// A tab (`<GUID>.bin`): with a file, or not.
    Tab { file: bool },
    /// `<GUID>.0.bin` or `.1.bin` in `TabState`.
    TabState,
    /// `<GUID>.0.bin` or `.1.bin` in `WindowState`.
    Window,
}

/// Which of the files `head` starts, for a `.bin` name.
pub fn by_head(head: &[u8], size: u64) -> Option<NotepadFile> {
    let mut c = Cur { b: head, at: 0 };
    if c.take(2)? != MAGIC {
        return None;
    }
    c.uleb()?; // the sequence number
    match c.uleb()? {
        0 => (c.u8()? <= 1).then_some(NotepadFile::Tab { file: false }),
        1 => Some(NotepadFile::Tab { file: true }),
        // in the others the second number is the length from there to the
        // CRC-32; at least the eight fixed bytes of a tab's state
        n if n >= 8 => {
            let start = c.at;
            if *head.get(start)? != 0 || size < start as u64 + 4 || size - start as u64 - 4 < n {
                return None;
            }
            let end = start.checked_add(usize::try_from(n).ok()?)?;
            let state = head.get(..end).is_some_and(|b| {
                let mut c = Cur { b, at: start + 1 };
                c.uleb().is_some() && settings(&mut c, &mut Map::new()).is_some() && c.at == end
            });
            Some(if state {
                NotepadFile::TabState
            } else {
                NotepadFile::Window
            })
        }
        _ => None,
    }
}

/// Whether `rel` is in a folder Notepad keeps these files in, or where pounce
/// puts them.
pub fn in_folder(rel: &str) -> bool {
    let p = rel.to_ascii_lowercase();
    let mut it = p.rsplit('/');
    it.next().is_some_and(|n| n.ends_with(".bin"))
        && it
            .next()
            .is_some_and(|d| matches!(d, "tabstate" | "windowstate" | "notepad"))
}

fn text(u: &[u16]) -> String {
    String::from_utf16_lossy(u)
}

/// A GUID as Windows writes it: the first three groups little endian.
fn guid(b: &[u8]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[3], b[2], b[1], b[0], b[5], b[4], b[7], b[6], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn encoding(n: u8) -> Value {
    match n {
        1 => json!("ANSI"),
        2 => json!("UTF-16 LE"),
        3 => json!("UTF-16 BE"),
        4 => json!("UTF-8 with BOM"),
        5 => json!("UTF-8"),
        n => json!(n),
    }
}

fn line_endings(n: u8) -> Value {
    match n {
        1 => json!("CRLF"),
        2 => json!("CR"),
        3 => json!("LF"),
        n => json!(n),
    }
}

/// What every tab and tab state file has: the selection and the settings.
fn settings(c: &mut Cur<'_>, body: &mut Map<String, Value>) -> Option<()> {
    let (start, end) = (c.uleb()?, c.uleb()?);
    body.insert("selection_start".into(), json!(start));
    body.insert("selection_end".into(), json!(end));
    for k in ["word_wrap", "right_to_left", "show_unicode"] {
        let v = c.u8()?;
        body.insert(k.into(), if v <= 1 { json!(v == 1) } else { json!(v) });
    }
    let n = c.uleb()?;
    let more = c.take(n)?;
    body.insert("more_options".into(), json!(hex(more)));
    Some(())
}

/// Check the CRC-32 at the cursor against `from..cursor`.
fn check(c: &mut Cur<'_>, from: usize) -> Option<bool> {
    let want = crc32(&c.b[from..c.at]);
    c.take(4)
        .map(|s| u32::from_be_bytes([s[0], s[1], s[2], s[3]]) == want)
}

/// Text removed at one go: consecutive removals that touch are one.
struct Removed {
    at: u64,
    text: Vec<u16>,
}

/// The changes typed since the text was last written out.
#[derive(Default)]
struct Changes {
    count: u64,
    added: u64,
    removed: Vec<Removed>,
    bad_crc: u64,
}

enum Stop {
    /// The bytes from here do not form a change.
    Malformed(usize, &'static str),
    TooMuch(usize),
}

fn replay(c: &mut Cur<'_>, content: &mut Vec<u16>, ch: &mut Changes) -> Result<(), Stop> {
    let mut work = 0u64;
    // where text removed right after would continue the last removal
    let mut touching = false;
    while c.at < c.b.len() {
        let start = c.at;
        let bad = |why| Stop::Malformed(start, why);
        let one = (|| {
            let (at, gone, new) = (c.uleb()?, c.uleb()?, c.uleb()?);
            let units = c.units(new)?;
            Some((at, gone, units, check(c, start)?))
        })();
        let Some((at, gone, units, crc)) = one else {
            return Err(bad("the file ends inside a change"));
        };
        if !crc {
            ch.bad_crc += 1;
        }
        let end = at.checked_add(gone);
        if end.is_none_or(|e| e > content.len() as u64) {
            return Err(bad("a change is outside the text it changes"));
        }
        let (a, e) = (at as usize, (at + gone) as usize);
        work += (content.len() - a) as u64 + units.len() as u64;
        if work > MAX_WORK {
            return Err(Stop::TooMuch(start));
        }
        if gone > 0 {
            let cut = content[a..e].to_vec();
            match ch.removed.last_mut() {
                // Backspace: what is removed ends where the last removal was
                Some(r) if touching && at + gone == r.at => {
                    let mut t = cut;
                    t.extend_from_slice(&r.text);
                    r.text = t;
                    r.at = at;
                }
                // Delete: at the same place
                Some(r) if touching && at == r.at => r.text.extend_from_slice(&cut),
                _ => ch.removed.push(Removed { at, text: cut }),
            }
            work += ch.removed.last().map_or(0, |r| r.text.len() as u64);
        }
        touching = gone > 0 && units.is_empty();
        ch.count += 1;
        ch.added += units.len() as u64;
        content.splice(a..e, units);
    }
    Ok(())
}

fn tab(
    c: &mut Cur<'_>,
    file: bool,
    body: &mut Map<String, Value>,
) -> Option<(u64, Vec<u16>, bool)> {
    // the CRC-32 leaves out the magic and the sequence number
    let from = c.at;
    c.uleb()?;
    let mut time = 0;
    if file {
        let n = c.uleb()?;
        body.insert("path".into(), json!(text(&c.units(n)?)));
        body.insert("file_size".into(), json!(c.uleb()?));
        body.insert("encoding".into(), encoding(c.u8()?));
        body.insert("line_endings".into(), line_endings(c.u8()?));
        time = c.uleb()?;
        body.insert("file_time_raw".into(), json!(time));
        let h = c.take(32)?;
        body.insert(
            "file_sha256".into(),
            if h.iter().all(|b| *b == 0) {
                Value::Null
            } else {
                json!(hex(h))
            },
        );
        c.take(2)?;
    } else {
        c.take(1)?;
    }
    settings(c, body)?;
    let n = c.uleb()?;
    let content = c.units(n)?;
    body.insert("unsaved_flag".into(), json!(c.u8()?));
    let ok = check(c, from)?;
    Some((time, content, ok))
}

fn window(c: &mut Cur<'_>, from: usize, body: &mut Map<String, Value>) -> Option<bool> {
    let to_crc = c.uleb()?;
    let start = c.at;
    c.take(1)?;
    let n = c.uleb()?;
    let mut tabs = Vec::new();
    for _ in 0..n {
        tabs.push(json!(guid(c.take(16)?)));
    }
    let active = c.uleb()?;
    let mut p = [0i64; 6];
    for v in &mut p {
        *v = i64::from(c.u32()? as i32);
    }
    c.take(1)?;
    body.insert(
        "active_tab".into(),
        usize::try_from(active)
            .ok()
            .and_then(|i| tabs.get(i).cloned())
            .unwrap_or(Value::Null),
    );
    body.insert("active_tab_index".into(), json!(active));
    body.insert("tabs".into(), json!(tabs));
    body.insert(
        "position".into(),
        json!({"left": p[0], "top": p[1], "right": p[2], "bottom": p[3], "width": p[4], "height": p[5]}),
    );
    if (c.at - start) as u64 != to_crc {
        body.insert("length_to_crc".into(), json!(to_crc));
    }
    let ok = check(c, from)?;
    let rest = &c.b[c.at..];
    if rest.iter().any(|b| *b != 0) {
        body.insert("bytes_after_the_end".into(), json!(hex(rest)));
    }
    Some(ok)
}

pub fn decode<S: Sink>(which: NotepadFile, data: &[u8], em: &mut Emitter<'_, S>) -> io::Result<()> {
    em.stats.format = match which {
        NotepadFile::Tab { file: true } => "Notepad tab with a file",
        NotepadFile::Tab { file: false } => "Notepad tab without a file",
        NotepadFile::TabState => "Notepad tab state",
        NotepadFile::Window => "Notepad window state",
    }
    .into();
    let kind = match which {
        NotepadFile::Tab { file: true } => KINDS[0],
        NotepadFile::Tab { file: false } => KINDS[1],
        NotepadFile::TabState => KINDS[2],
        NotepadFile::Window => KINDS[3],
    };
    let rel = &em.src.relative_path;
    let name = rel.rsplit('/').next().unwrap_or(rel);
    let mut body = Map::new();
    body.insert("kind".into(), json!(kind));
    body.insert(
        "id".into(),
        json!(name.split('.').next().unwrap_or(name).to_ascii_lowercase()),
    );
    body.insert(
        "user".into(),
        crate::browser::windows::user_hint(rel)["user"].clone(),
    );
    let mut c = Cur { b: data, at: 2 };
    let sequence = c.uleb();
    let mut notes = Vec::new();
    let mut problem: Option<(usize, String)> = None;
    let mut time = 0u64;
    let crc_ok = match which {
        NotepadFile::Tab { file } => tab(&mut c, file, &mut body).map(|(t, written, ok)| {
            time = t;
            let mut content = written.clone();
            let mut ch = Changes::default();
            let res = if ok {
                replay(&mut c, &mut content, &mut ch)
            } else {
                Ok(())
            };
            match res {
                Ok(()) => {}
                Err(Stop::Malformed(at, why)) => problem = Some((at, format!("{why}; the text is as it was before that change"))),
                Err(Stop::TooMuch(at)) => problem = Some((at, "replaying the changes takes too long for a real tab; the text is as it was before this change".into())),
            }
            if ch.bad_crc > 0 && problem.is_none() {
                notes.push(format!("the CRC-32 of {} of the {} changes does not match", ch.bad_crc, ch.count));
            }
            // a tab whose file holds all of it keeps no text of its own
            let kept = !(file && written.is_empty() && ch.count == 0);
            body.insert("content".into(), if kept { json!(text(&content)) } else { Value::Null });
            body.insert("changes".into(), json!(ch.count));
            if ch.count > 0 {
                body.insert("content_before_changes".into(), json!(text(&written)));
                body.insert("characters_added".into(), json!(ch.added));
                body.insert(
                    "removed_text".into(),
                    Value::Array(ch.removed.iter().map(|r| json!({"at": r.at, "text": text(&r.text)})).collect()),
                );
            }
            ok
        }),
        NotepadFile::TabState => (|| {
            c.uleb()?;
            c.take(1)?;
            body.insert("tab_file_size".into(), json!(c.uleb()?));
            settings(&mut c, &mut body)?;
            check(&mut c, 2)
        })(),
        NotepadFile::Window => window(&mut c, 2, &mut body),
    };
    body.insert("sequence".into(), json!(sequence));
    match crc_ok {
        None => {
            em.stats.unreadable = true;
            return em.error(
                Severity::Error,
                "decode",
                "notepad.truncated",
                format!("the file ends inside its header or text ({} bytes); no event", data.len()),
                Some(c.at as u64),
            );
        }
        Some(false) => em.error(
            Severity::Error,
            "decode",
            "notepad.checksum",
            "the CRC-32 does not match: the file is damaged or was changed by something else; its values are given as read, and changes typed after are not applied".into(),
            Some(c.at.saturating_sub(4) as u64),
        )?,
        Some(true) => {}
    }
    if crc_ok == Some(false) {
        body.insert("checksum_ok".into(), json!(false));
    }
    if let Some((at, why)) = problem {
        em.error(
            Severity::Error,
            "decode",
            "notepad.changes",
            why,
            Some(at as u64),
        )?;
    }
    em.stats.records += 1;
    let tf = match (which, time) {
        (NotepadFile::Tab { file: true }, 0) => TimeField::missing(
            "Notepad keeps no file time for a tab without unsaved changes",
            "notepad.file_time",
        ),
        (NotepadFile::Tab { file: true }, t) => TimeField::from_filetime(t, "notepad.file_time"),
        _ => TimeField::missing(
            "this file holds no time; its own times are in the $MFT",
            "notepad.none",
        ),
    };
    let mut loc = Map::new();
    loc.insert("file_offset".into(), json!(0));
    em.event(tf, loc, kind, Value::Object(body), notes)
}

/// As an export row; Forensicat's own (Plaso has no reader for these files).
pub fn row(b: &Value, row: &mut crate::export::row::Row) {
    use crate::export::row::{flatten, text_of, DESC_MODIFICATION, DESC_NOT_A_TIME};
    row.source_short = "LOG";
    row.source_long = "Windows Notepad".into();
    row.descriptions = vec![if row.time.is_valid() {
        DESC_MODIFICATION.into()
    } else {
        DESC_NOT_A_TIME.into()
    }];
    row.user = text_of(&b["user"]);
    let what = match b["kind"].as_str().unwrap_or("") {
        "notepad_file_tab" => "Tab",
        "notepad_unsaved_tab" => "Tab without a file",
        "notepad_tab_state" => "Tab state",
        _ => "Window",
    };
    row.short = match text_of(&b["path"]) {
        Some(p) => format!("{what}: {p}"),
        None => format!("{what}: {}", b["id"].as_str().unwrap_or("")),
    };
    row.desc = match text_of(&b["content"]) {
        Some(t) => format!("{} Text: {t}", row.short),
        None => row.short.clone(),
    };
    row.label = row.short.clone();
    if let Some(o) = b.as_object() {
        flatten("", o, &["content"], &mut row.extra);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksum() {
        // the check value of CRC-32/ISO-HDLC
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn numbers() {
        let n = |b: &[u8]| Cur { b, at: 0 }.uleb();
        assert_eq!(n(&[0xe5, 0x8e, 0x26]), Some(624_485));
        assert_eq!(n(&[0x80]), None);
        assert_eq!(n(&[0xff; 11]), None);
    }

    fn change(at: u8, gone: u8, new: &str) -> Vec<u8> {
        let u: Vec<u8> = new.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let mut b = vec![at, gone, (u.len() / 2) as u8];
        b.extend(u);
        let c = crc32(&b);
        b.extend(c.to_be_bytes());
        b
    }

    fn run(start: &str, changes: &[Vec<u8>]) -> (String, Vec<(u64, String)>, bool) {
        let b = changes.concat();
        let mut content: Vec<u16> = start.encode_utf16().collect();
        let mut ch = Changes::default();
        let ok = replay(&mut Cur { b: &b, at: 0 }, &mut content, &mut ch).is_ok();
        let r = ch.removed.iter().map(|r| (r.at, text(&r.text))).collect();
        (text(&content), r, ok)
    }

    #[test]
    fn typed_changes() {
        // Backspace three times, then a replacement, then a Delete twice
        let (t, removed, ok) = run(
            "hello world",
            &[
                change(10, 1, ""),
                change(9, 1, ""),
                change(8, 1, ""),
                change(0, 1, "J"),
                change(5, 1, ""),
                change(5, 1, ""),
            ],
        );
        assert!(ok);
        assert_eq!(t, "Jelloo");
        assert_eq!(
            removed,
            [(8, "rld".into()), (0, "h".into()), (5, " w".into())]
        );
        // outside the text
        assert!(!run("ab", &[change(3, 0, "x")]).2);
        assert!(!run("ab", &[change(1, 2, "")]).2);
        // cut short
        assert!(!run("ab", &[change(1, 0, "x")[..6].to_vec()]).2);
    }

    #[test]
    fn heads() {
        assert_eq!(
            by_head(b"NP\x00\x01\x05", 99),
            Some(NotepadFile::Tab { file: true })
        );
        let state = b"NP\x05\x09\x00\xeb\x01\x12\x12\x01\x00\x00\x00\x03\xdd\xa8\xb2";
        assert_eq!(by_head(state, 17), Some(NotepadFile::TabState));
        assert_eq!(by_head(state, 16), None);
        assert_eq!(by_head(b"NP\x05\x3d\x00", 99), Some(NotepadFile::Window));
        assert_eq!(by_head(b"NP\x05\x3d\x00", 50), None);
        assert_eq!(by_head(b"NPROTECT", 99), None);
        assert!(in_folder("05_UserData/ann/Notepad/x.0.bin"));
        assert!(!in_folder("Notepad/settings.dat"));
    }
}
