//! The tabs and windows a browser had open, and those closed not long ago:
//! Chromium's session files (`Sessions/Session_<time>` and `Tabs_<time>`,
//! before version 86 `Current Session`, `Last Session`, `Current Tabs` and
//! `Last Tabs`) and Firefox's `sessionstore.jsonlz4` and its backups.
//!
//! A Chromium session file is a list of commands, written as things happen
//! (`components/sessions/core`). A page is on the timeline once for each time
//! it has: the browser writes the same page again when its title or state
//! changes, and then the last one is kept. Firefox writes its whole state as
//! JSON, compressed with LZ4 behind the word `mozLz40`.

use std::collections::{BTreeMap, HashMap};
use std::io;

use serde_json::{json, Map, Value};

use super::files::{emit_times, profile_body, time, BrowserFile};
use super::pickle::Pickle;
use super::{Enc, CHROMIUM_QUALIFIERS, CHROMIUM_TRANSITIONS};
use crate::artifacts::Emitter;
use crate::evtx_source::Sink;
use crate::model::Severity;
use crate::timefmt::TimeField;

pub const CHROMIUM_SESSIONS: &str = "chromium_sessions";
pub const FIREFOX_SESSION: &str = "firefox_session";

pub fn is_snss(head: &[u8]) -> bool {
    head.starts_with(b"SNSS") && head.len() >= 8
}

/// Versions 2, 4 and 5 (`command_storage_backend.cc`), of which only 5 was
/// ever released: the commands are encrypted.
pub fn is_encrypted_snss(head: &[u8]) -> bool {
    is_snss(head) && matches!(i32_at(head, 4), Some(2 | 4 | 5))
}

/// `Tabs_…`, `Current Tabs` and `Last Tabs` hold what was closed, the others
/// what was open.
pub fn snss_kind(rel: &str) -> BrowserFile {
    let name = rel.rsplit('/').next().unwrap_or(rel).to_lowercase();
    if name.starts_with("tabs_") || name.ends_with(" tabs") {
        BrowserFile::ClosedTabs
    } else {
        BrowserFile::Session
    }
}

pub const MOZLZ4: &[u8; 8] = b"mozLz40\0";

fn has_session_name(name: &str) -> bool {
    ["sessionstore.", "previous.", "recovery.", "upgrade."]
        .iter()
        .any(|p| name.starts_with(p))
}

/// Firefox can encrypt its session files (`IOUtils::Encryption`,
/// `browser.sessionstore.encryption.enabled`, off in Firefox 162).
pub fn is_encrypted_firefox(rel: &str, head: &[u8]) -> bool {
    let name = rel.rsplit('/').next().unwrap_or(rel).to_lowercase();
    has_session_name(&name) && head.starts_with(b"mozEnc")
}

/// Firefox's session files: the names, and the compressed or plain form.
pub fn is_firefox_session(rel: &str, head: &[u8]) -> bool {
    let name = rel.rsplit('/').next().unwrap_or(rel).to_lowercase();
    let named = has_session_name(&name);
    if name.contains(".jsonlz4") || name.contains(".baklz4") {
        named && head.starts_with(MOZLZ4)
    } else {
        named && (name.contains(".js") || name.contains(".bak")) && head.starts_with(b"{")
    }
}

/// One page of a tab's history.
struct Page {
    offset: usize,
    tab: i32,
    index: i32,
    url: String,
    title: String,
    time: i64,
    body: Map<String, Value>,
}

/// `SerializedNavigationEntry::ReadFromPickle`, after the tab's number.
fn page(b: &[u8], offset: usize) -> Option<Page> {
    let mut p = Pickle::new(b)?;
    let tab = p.i32()?;
    let index = p.i32()?;
    let url = p.string()?;
    let title = p.string16()?;
    // the page's state: form data and scroll position
    p.string()?;
    let transition = p.u32()?;
    let mut body = Map::new();
    let mut time = 0;
    let mut rest = || {
        let post = p.i32()? & 1 != 0;
        body.insert("has_post_data".into(), json!(post));
        let referrer = p.string()?;
        if !referrer.is_empty() {
            body.insert("referrer".into(), json!(referrer));
        }
        p.i32()?;
        let original = p.string()?;
        if !original.is_empty() && original != url {
            body.insert("original_request_url".into(), json!(original));
        }
        p.i32()?;
        time = p.i64()?;
        let terms = p.string16()?;
        if !terms.is_empty() {
            body.insert("search_terms".into(), json!(terms));
        }
        let status = p.i32()?;
        body.insert("status".into(), json!(status));
        Some(())
    };
    // older versions end sooner
    let _ = rest();
    body.insert("transition".into(), json!(transition));
    body.insert(
        "transition_core_name".into(),
        json!(CHROMIUM_TRANSITIONS.get((transition & 0xff) as usize)),
    );
    let q: Vec<&str> = CHROMIUM_QUALIFIERS
        .iter()
        .filter(|(bit, _)| transition & bit != 0)
        .map(|(_, n)| *n)
        .collect();
    body.insert("transition_qualifiers".into(), json!(q));
    Some(Page {
        offset,
        tab,
        index,
        url,
        title,
        time,
        body,
    })
}

fn i32_at(b: &[u8], at: usize) -> Option<i32> {
    Some(i32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn i64_at(b: &[u8], at: usize) -> Option<i64> {
    Some(i64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

/// Below this a tab's last active time is `base::TimeTicks`, microseconds
/// from an unstated start such as the computer's: a duration, not a date.
/// 1e15 microseconds are 31 years.
const TICKS_BELOW: i64 = 1_000_000_000_000_000;

/// Something that happened to a tab or a window.
struct Change {
    offset: usize,
    record: &'static str,
    kind: &'static str,
    field: &'static str,
    time: i64,
    /// The tab, for its page.
    tab: Option<i32>,
    /// The page of the tab, when the command names it.
    index: Option<i32>,
    body: Map<String, Value>,
}

pub fn decode_snss<S: Sink>(
    which: BrowserFile,
    data: &[u8],
    em: &mut Emitter<'_, S>,
) -> io::Result<()> {
    let version = i32_at(data, 4).unwrap_or(0);
    let closed = which == BrowserFile::ClosedTabs;
    em.stats.format = format!(
        "Chromium session file (SNSS) version {version}, {}",
        if closed { "closed tabs" } else { "open tabs" }
    );
    if version != 1 && version != 3 {
        em.stats.unreadable = true;
        return em.error(
            Severity::Error,
            "read",
            "browser.session_version",
            format!("session file version {version} is not known"),
            Some(4),
        );
    }
    let mut pages: Vec<Page> = Vec::new();
    let mut by_key: HashMap<(i32, i32, String, i64), usize> = HashMap::new();
    let mut changes: Vec<Change> = Vec::new();
    let mut selected: BTreeMap<i32, i32> = BTreeMap::new();
    let mut window_of: BTreeMap<i32, i32> = BTreeMap::new();
    let mut pinned: BTreeMap<i32, bool> = BTreeMap::new();
    let (mut at, mut bad, mut first_bad) = (8usize, 0u64, 0usize);
    let mut commands = 0u64;
    while at < data.len() {
        let whole = data
            .get(at..at + 2)
            .map(|s| usize::from(u16::from_le_bytes([s[0], s[1]])))
            .and_then(|n| Some((n, data.get(at + 2..at + 2 + n)?)));
        let Some((n, c)) = whole else {
            em.error(
                Severity::Warning,
                "decode",
                "browser.session_truncated",
                format!(
                    "the file ends inside a command, {} bytes before its end; the browser may have been writing it",
                    data.len() - at
                ),
                Some(at as u64),
            )?;
            break;
        };
        let offset = at;
        at += 2 + n;
        let Some((&id, c)) = c.split_first() else {
            continue;
        };
        commands += 1;
        let mut change = |record, kind, field, tab, index, time: Option<i64>, body| {
            time.map(|time| {
                changes.push(Change {
                    offset,
                    record,
                    kind,
                    field,
                    time,
                    tab,
                    index,
                    body,
                })
            })
        };
        let ok = match (closed, id) {
            (false, 6) | (true, 1) => page(c, offset).map(|p| {
                let key = (p.tab, p.index, p.url.clone(), p.time);
                match by_key.get(&key) {
                    Some(&k) => pages[k] = p,
                    None => {
                        by_key.insert(key, pages.len());
                        pages.push(p);
                    }
                }
            }),
            (false, 0) => i32_at(c, 0).zip(i32_at(c, 4)).map(|(w, t)| {
                window_of.insert(t, w);
            }),
            (false, 7) => i32_at(c, 0).zip(i32_at(c, 4)).map(|(t, i)| {
                selected.insert(t, i);
            }),
            (false, 12) => i32_at(c, 0).zip(c.get(4)).map(|(t, p)| {
                pinned.insert(t, *p != 0);
            }),
            (false, 16) => change(
                "tab_closed",
                "tab_closed",
                "SNSS TabClosed close_time",
                i32_at(c, 0),
                None,
                i64_at(c, 8),
                Map::new(),
            ),
            (false, 17) => {
                let mut b = Map::new();
                b.insert("window_id".into(), json!(i32_at(c, 0)));
                change(
                    "window_closed",
                    "window_closed",
                    "SNSS WindowClosed close_time",
                    None,
                    None,
                    i64_at(c, 8),
                    b,
                )
            }
            (false, 21) => change(
                "tab_active",
                "tab_active",
                "SNSS LastActiveTime",
                i32_at(c, 0),
                None,
                i64_at(c, 8),
                Map::new(),
            ),
            // before a time was added the command was 8 bytes long
            (true, 4) if c.len() >= 16 => change(
                "tab_closed",
                "tab_closed",
                "SNSS SelectedNavigationInTab timestamp",
                i32_at(c, 0),
                i32_at(c, 4),
                i64_at(c, 8),
                Map::new(),
            ),
            (true, 9) => {
                let mut p = Pickle::new(c);
                let mut read = || {
                    let p = p.as_mut()?;
                    let mut b = Map::new();
                    b.insert("window_id".into(), json!(p.i32()?));
                    p.i32()?;
                    b.insert("tabs".into(), json!(p.i32()?));
                    Some((p.i64()?, b))
                };
                read().and_then(|(t, b)| {
                    change(
                        "window_closed",
                        "window_closed",
                        "SNSS Window timestamp",
                        None,
                        None,
                        Some(t),
                        b,
                    )
                })
            }
            _ => Some(()),
        };
        if ok.is_none() {
            bad += 1;
            if bad == 1 {
                first_bad = offset;
            }
        }
    }
    if bad > 0 {
        em.error(
            Severity::Warning,
            "decode",
            "browser.session_command",
            format!("{bad} of {commands} commands are shorter than their kind needs and are not read (the first at offset {first_bad})"),
            Some(first_bad as u64),
        )?;
    }
    let profile = profile_body(em.src);
    // each tab's pages, the last one written for each place in its history
    let mut tabs: BTreeMap<i32, BTreeMap<i32, (String, String)>> = BTreeMap::new();
    for p in &pages {
        tabs.entry(p.tab)
            .or_default()
            .insert(p.index, (p.url.clone(), p.title.clone()));
    }
    let mut repeated: BTreeMap<(i32, i64), usize> = BTreeMap::new();
    for (k, c) in changes.iter().enumerate() {
        if let ("tab_active", Some(t)) = (c.kind, c.tab) {
            repeated.insert((t, c.time), k);
        }
    }
    for p in pages {
        let mut b = p.body;
        b.insert("record".into(), json!("page"));
        b.insert("tab_id".into(), json!(p.tab));
        b.insert("history_index".into(), json!(p.index));
        b.insert("url".into(), json!(p.url));
        b.insert("title".into(), json!(p.title));
        if !closed {
            b.insert("window_id".into(), json!(window_of.get(&p.tab)));
            b.insert(
                "current_page".into(),
                json!(selected.get(&p.tab).map(|s| *s == p.index)),
            );
            if pinned.get(&p.tab) == Some(&true) {
                b.insert("pinned".into(), json!(true));
            }
        }
        b.insert("profile".into(), profile.clone());
        em.stats.records += 1;
        let t = time(p.time, Enc::WebKit, "SNSS navigation timestamp");
        emit_times(em, at_offset(p.offset), b, vec![(t, "page_opened")])?;
    }
    for (k, c) in changes.into_iter().enumerate() {
        if let ("tab_active", Some(t)) = (c.kind, c.tab) {
            // written again unchanged: one event
            if repeated.get(&(t, c.time)) != Some(&k) {
                continue;
            }
        }
        let mut b = c.body;
        b.insert("record".into(), json!(c.record));
        if let Some(t) = c.tab {
            b.insert("tab_id".into(), json!(t));
            let history = tabs.get(&t);
            let i = c.index.or_else(|| selected.get(&t).copied());
            let shown = history.and_then(|h| match i.and_then(|i| h.get(&i)) {
                Some(p) => Some(p),
                None => h.values().next_back(),
            });
            if let Some((url, title)) = shown {
                b.insert("url".into(), json!(url));
                b.insert("title".into(), json!(title));
            }
            if !closed {
                b.insert("window_id".into(), json!(window_of.get(&t)));
            }
        }
        b.insert("profile".into(), profile.clone());
        em.stats.records += 1;
        let t = if c.kind == "tab_active" && c.time != 0 && c.time.abs() < TICKS_BELOW {
            b.insert("active_ticks_us".into(), json!(c.time));
            TimeField::missing(
                "microseconds from an unstated start (base::TimeTicks), not a date",
                c.field,
            )
        } else {
            time(c.time, Enc::WebKit, c.field)
        };
        emit_times(em, at_offset(c.offset), b, vec![(t, c.kind)])?;
    }
    Ok(())
}

fn at_offset(offset: usize) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("file_offset".into(), json!(offset));
    m
}

/// One LZ4 block (`lz4_Block_format.md`), which must give `size` bytes.
pub fn lz4_block(b: &[u8], size: usize) -> Result<Vec<u8>, String> {
    let mut out: Vec<u8> = Vec::with_capacity(size.min(b.len().saturating_mul(255)));
    let mut at = 0usize;
    let short = || "the compressed data ends too soon".to_string();
    fn length(b: &[u8], at: &mut usize, nibble: u8) -> Option<usize> {
        let mut n = usize::from(nibble);
        if nibble == 15 {
            loop {
                let x = *b.get(*at)?;
                *at += 1;
                n += usize::from(x);
                if x != 255 {
                    break;
                }
            }
        }
        Some(n)
    }
    while at < b.len() {
        let token = b[at];
        at += 1;
        let n = length(b, &mut at, token >> 4).ok_or_else(short)?;
        out.extend(b.get(at..at + n).ok_or_else(short)?);
        at += n;
        if at == b.len() {
            break;
        }
        let d = b.get(at..at + 2).ok_or_else(short)?;
        let back = usize::from(u16::from_le_bytes([d[0], d[1]]));
        at += 2;
        let n = length(b, &mut at, token & 15).ok_or_else(short)? + 4;
        if back == 0 || back > out.len() {
            return Err("a copy starts before the data".into());
        }
        if out.len() + n > size {
            return Err(format!("it gives more than the {size} bytes it states"));
        }
        for _ in 0..n {
            out.push(out[out.len() - back]);
        }
    }
    if out.len() != size {
        return Err(format!(
            "it gives {} bytes, not the {size} it states",
            out.len()
        ));
    }
    Ok(out)
}

pub fn decode_firefox<S: Sink>(data: &[u8], em: &mut Emitter<'_, S>) -> io::Result<()> {
    let packed = data.starts_with(MOZLZ4);
    em.stats.format = format!(
        "Firefox session (JSON{})",
        if packed { ", LZ4" } else { "" }
    );
    let fail = |em: &mut Emitter<'_, S>, why: String| {
        em.stats.unreadable = true;
        em.error(Severity::Error, "decode", "browser.json", why, None)
    };
    let plain;
    let text = if packed {
        let size = i32_at(data, 8).unwrap_or(0) as u32 as usize;
        if size as u64 > crate::artifacts::MAX_BYTES {
            return fail(
                em,
                format!("the session is {size} bytes long, more than Forensicat reads"),
            );
        }
        match lz4_block(data.get(12..).unwrap_or(&[]), size) {
            Ok(b) => {
                plain = b;
                &plain[..]
            }
            Err(why) => return fail(em, format!("the session cannot be decompressed: {why}")),
        }
    } else {
        data
    };
    let v: Value = match serde_json::from_slice(text) {
        Ok(v) => v,
        Err(e) => return fail(em, format!("the session is not complete JSON: {e}")),
    };
    let profile = profile_body(em.src);
    let mut w = Walk { em, profile };
    for (name, kind, field) in [
        ("startTime", "browser_started", "session startTime"),
        ("lastUpdate", "session_saved", "session lastUpdate"),
    ] {
        if v["session"][name].is_number() {
            let mut b = Map::new();
            b.insert(
                "recent_crashes".into(),
                v["session"]["recentCrashes"].clone(),
            );
            w.put(
                "session",
                format!("session.{name}"),
                b,
                &v["session"][name],
                kind,
                field,
            )?;
        }
    }
    let list = |v: &Value| v.as_array().cloned().unwrap_or_default();
    for (i, win) in list(&v["windows"]).iter().enumerate() {
        w.window(win, format!("windows[{i}]"))?;
    }
    for (i, win) in list(&v["_closedWindows"]).iter().enumerate() {
        let path = format!("_closedWindows[{i}]");
        let mut b = Map::new();
        b.insert("title".into(), win["title"].clone());
        b.insert("tabs".into(), json!(list(&win["tabs"]).len()));
        w.put(
            "window_closed",
            path.clone(),
            b,
            &win["closedAt"],
            "window_closed",
            "window closedAt",
        )?;
        w.window(win, path)?;
    }
    for (i, g) in list(&v["savedGroups"]).iter().enumerate() {
        w.group(g, format!("savedGroups[{i}]"))?;
    }
    Ok(())
}

struct Walk<'e, 'a, S: Sink> {
    em: &'e mut Emitter<'a, S>,
    profile: Value,
}

impl<S: Sink> Walk<'_, '_, S> {
    fn put(
        &mut self,
        record: &'static str,
        path: String,
        mut b: Map<String, Value>,
        at: &Value,
        kind: &'static str,
        field: &'static str,
    ) -> io::Result<()> {
        b.insert("record".into(), json!(record));
        b.insert("profile".into(), self.profile.clone());
        self.em.stats.records += 1;
        let mut loc = Map::new();
        loc.insert("json_path".into(), json!(path));
        let ms = at.as_i64().or_else(|| at.as_f64().map(|f| f as i64));
        let t = match ms {
            Some(ms) => time(ms, Enc::UnixMillis, field),
            None => TimeField::missing("not in the file", field),
        };
        emit_times(self.em, loc, b, vec![(t, kind)])
    }

    fn window(&mut self, w: &Value, path: String) -> io::Result<()> {
        for (i, t) in w["tabs"].as_array().into_iter().flatten().enumerate() {
            self.tab(t, format!("{path}.tabs[{i}]"))?;
        }
        for (i, c) in w["_closedTabs"]
            .as_array()
            .into_iter()
            .flatten()
            .enumerate()
        {
            self.closed_tab(c, format!("{path}._closedTabs[{i}]"))?;
        }
        for (i, g) in w["closedGroups"]
            .as_array()
            .into_iter()
            .flatten()
            .enumerate()
        {
            self.group(g, format!("{path}.closedGroups[{i}]"))?;
        }
        Ok(())
    }

    fn tab(&mut self, t: &Value, path: String) -> io::Result<()> {
        let b = tab_body(t);
        self.put(
            "tab",
            path,
            b,
            &t["lastAccessed"],
            "tab_active",
            "tab lastAccessed",
        )
    }

    fn closed_tab(&mut self, c: &Value, path: String) -> io::Result<()> {
        let mut b = tab_body(&c["state"]);
        b.insert("last_active_ms".into(), c["state"]["lastAccessed"].clone());
        self.put(
            "closed_tab",
            path,
            b,
            &c["closedAt"],
            "tab_closed",
            "tab closedAt",
        )
    }

    /// A closed or saved group: its tabs are kept like closed tabs.
    fn group(&mut self, g: &Value, path: String) -> io::Result<()> {
        for (i, c) in g["tabs"].as_array().into_iter().flatten().enumerate() {
            let path = format!("{path}.tabs[{i}]");
            if c["state"].is_object() {
                self.closed_tab(c, path)?;
            } else {
                self.tab(c, path)?;
            }
        }
        Ok(())
    }
}

/// A tab: the page it shows (`index` counts from 1) and its history.
fn tab_body(t: &Value) -> Map<String, Value> {
    let mut b = Map::new();
    let entries = t["entries"].as_array().map_or(&[][..], Vec::as_slice);
    let shown = t["index"]
        .as_u64()
        .and_then(|i| entries.get((i as usize).checked_sub(1)?))
        .or(entries.last());
    if let Some(e) = shown {
        b.insert("url".into(), e["url"].clone());
        b.insert("title".into(), e["title"].clone());
    }
    let history: Vec<Value> = entries
        .iter()
        .map(|e| json!({"url": e["url"], "title": e["title"]}))
        .collect();
    b.insert("history".into(), json!(history));
    for (name, key) in [
        ("pinned", "pinned"),
        ("hidden", "hidden"),
        ("userContextId", "container"),
        ("userTypedValue", "typed_in_address_bar"),
    ] {
        if !t[name].is_null() {
            b.insert(key.into(), t[name].clone());
        }
    }
    b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lz4() {
        // "abcabcabcabcX": 3 literals, a copy of 9 from 3 back, 1 literal
        let b = [0x35, b'a', b'b', b'c', 3, 0, 0x10, b'X'];
        assert_eq!(lz4_block(&b, 13).unwrap(), b"abcabcabcabcX");
        assert!(lz4_block(&b, 12).is_err());
        assert!(lz4_block(&b, 14).is_err());
        assert!(lz4_block(&b[..5], 13).is_err());
        assert!(lz4_block(&[0x15, b'a', 2, 0], 10).is_err());
        assert_eq!(lz4_block(&[], 0).unwrap(), b"");
        // a length over 15 goes on in the next bytes
        let mut long = vec![0xf0, 5];
        long.extend([b'x'; 20]);
        assert_eq!(lz4_block(&long, 20).unwrap(), [b'x'; 20]);
    }

    #[test]
    fn names() {
        assert_eq!(
            snss_kind("Sessions/Tabs_13442623520312294"),
            BrowserFile::ClosedTabs
        );
        assert_eq!(snss_kind("Default/Last Tabs"), BrowserFile::ClosedTabs);
        assert_eq!(snss_kind("Default/Last Session"), BrowserFile::Session);
        assert!(is_firefox_session(
            "x/upgrade.jsonlz4-20261218144139",
            b"mozLz40\0...."
        ));
        assert!(is_firefox_session("x/sessionstore.js", b"{\"windows\""));
        assert!(!is_firefox_session("x/search.json.mozlz4", b"mozLz40\0"));
        assert!(!is_firefox_session("x/recovery.txt", b"{"));
        assert!(is_encrypted_firefox("x/recovery.jsonlz4", b"mozEnc0\0"));
        assert!(!is_encrypted_firefox("x/recovery.jsonlz4", MOZLZ4));
    }
}
