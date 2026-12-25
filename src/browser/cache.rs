//! The browsers' page caches: what was fetched, from where, when, and the
//! response's headers. Bodies are not read.
//!
//! - Chromium's three forms: the block files (`index`, `data_0` to `data_3`
//!   and more, `f_xxxxxx`), the default on Windows;
//!   the simple cache (`<hash>_0`), the default on Linux, macOS and
//!   Android; and the SQL form (`sqldb<N>`), read by [`super::profile`]. All
//!   three keep the same `HttpResponseInfo` pickle for a response.
//! - Firefox's cache2 entries (`cache2/entries/<SHA-1>`), whose metadata
//!   follows the body.
//!
//! Layouts: `net/disk_cache`, `net/http/http_response_info.cc` and
//! `netwerk/cache2/CacheFileMetadata.cpp` (docs/browser-profile.md).

use std::collections::{BTreeMap, HashSet};
use std::io;
use std::net::IpAddr;
use std::path::Path;

use serde_json::{json, Map, Value};

use super::files::{emit_times, profile_body, time};
use super::pickle::Pickle;
use super::Enc;
use crate::artifacts::{read_limited, Emitter};
use crate::evtx_source::Sink;
use crate::model::Severity;
use crate::timefmt::TimeField;

pub const CHROMIUM_CACHE: &str = "chromium_cache";
pub const FIREFOX_CACHE: &str = "firefox_cache";

const INDEX_MAGIC: u32 = 0xc103_cac3;
const BLOCK_MAGIC: u32 = 0xc104_cac3;
const SIMPLE_MAGIC: u64 = 0xfcfb_6d1b_a772_5c30;
const SIMPLE_EOF_MAGIC: u64 = 0xf4fa_6f45_970d_41d8;
/// `kIndexTablesize`, for a table length of 0.
const TABLE_LEN: usize = 0x10000;
const INDEX_HEADER: usize = 368;
const BLOCK_HEADER: usize = 8192;
const ENTRY_BYTES: usize = 256;
const KEY_AT: usize = 96;

fn u32le(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        b.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn u64le(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        b.get(at..at.checked_add(8)?)?.try_into().ok()?,
    ))
}

fn u32be(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(
        b.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}

/// The URL in a cache key (`HttpCache::GetResourceURLFromHttpCacheKey`):
/// after the last space of a `_dk_` key, else after the `1/0/` numbers.
pub fn url_of_key(key: &str) -> Option<&str> {
    let u = match key.find("_dk_") {
        Some(_) => key.rsplit(' ').next()?,
        None => {
            let mut k = key;
            while let Some((n, rest)) = k.split_once('/') {
                if n.is_empty() || !n.bytes().all(|b| b.is_ascii_digit()) {
                    break;
                }
                k = rest;
            }
            k
        }
    };
    let scheme = u.split_once(':')?.0;
    (scheme.len() > 1
        && scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b)))
    .then_some(u)
}

/// The status line and headers of a response, under their names in the event.
fn put_headers<'a>(lines: impl Iterator<Item = &'a str>, body: &mut Map<String, Value>) {
    let lines: Vec<&str> = lines.filter(|l| !l.is_empty()).collect();
    let Some(first) = lines.first() else { return };
    body.insert("status_line".into(), json!(first));
    let code = first.split(' ').nth(1).and_then(|c| c.parse::<u16>().ok());
    body.insert("status".into(), json!(code));
    for (name, key) in [
        ("content-type", "content_type"),
        ("location", "redirect_to"),
        ("content-disposition", "content_disposition"),
    ] {
        let v = lines[1..].iter().find_map(|l| {
            let (n, v) = l.split_once(':')?;
            n.eq_ignore_ascii_case(name).then(|| v.trim())
        });
        if let Some(v) = v {
            body.insert(key.into(), json!(v));
        }
    }
    body.insert("headers".into(), json!(lines[1..]));
}

/// The server's address and port, after the certificate and the `Vary` data.
fn server(mut p: Pickle<'_>, flags: u32) -> Option<String> {
    if flags & (1 << 8) != 0 {
        // X509Certificate: the number of certificates, then each one
        for _ in 0..p.u32()? {
            p.string()?;
        }
    }
    if flags & (1 << 10) != 0 {
        p.u32()?;
    }
    if flags & (1 << 9) != 0 {
        p.u32()?;
    }
    if flags & (1 << 16) != 0 {
        p.u32()?;
    }
    // signed certificate timestamps, which are no longer written
    if flags & (1 << 20) != 0 {
        return None;
    }
    let address = |mut p: Pickle<'_>| {
        let ip: IpAddr = p
            .string()?
            .trim_matches(|c| c == '[' || c == ']')
            .parse()
            .ok()?;
        Some(std::net::SocketAddr::new(ip, p.u16()?).to_string())
    };
    if flags & (1 << 11) == 0 {
        return address(p);
    }
    // the digest of the Vary headers: MD5 alone, or a type and MD5 or SHA-256
    [16, 20, 36].into_iter().find_map(|n| {
        let mut q = p.clone();
        q.bytes(n)?;
        address(q)
    })
}

/// A response's `HttpResponseInfo`. False when it is not one.
fn response(b: &[u8], body: &mut Map<String, Value>) -> bool {
    let mut read = || {
        let mut p = Pickle::new(b)?;
        let flags = p.u32()?;
        if flags & 0xff != 3 {
            return None;
        }
        let extra = if flags & (1 << 31) != 0 { p.u32()? } else { 0 };
        body.insert("request_time".into(), json!(p.i64()?));
        body.insert("response_time".into(), json!(p.i64()?));
        if extra & 4 != 0 {
            body.insert("original_response_time".into(), json!(p.i64()?));
        }
        let headers = p.string()?;
        put_headers(headers.split('\0'), body);
        if flags & (1 << 12) != 0 {
            body.insert("truncated".into(), json!(true));
        }
        if let Some(s) = server(p, flags) {
            body.insert("server".into(), json!(s));
        }
        Some(())
    };
    read().is_some()
}

fn webkit(v: i64, field: &'static str) -> TimeField {
    time(v, Enc::WebKit, field)
}

pub fn response_times(body: &Map<String, Value>) -> Vec<(TimeField, &'static str)> {
    body.get("response_time")
        .and_then(Value::as_i64)
        .map(|v| {
            (
                webkit(v, "HttpResponseInfo response_time"),
                "cache_response",
            )
        })
        .into_iter()
        .collect()
}

/// A row of the SQL form's `resources`: the URL, and the response from its
/// `head`.
pub fn sql_entry(body: &mut Map<String, Value>) {
    let head: Option<Vec<u8>> = match body.remove("head") {
        Some(Value::String(h)) => (0..h.len() / 2)
            .map(|i| u8::from_str_radix(&h[i * 2..i * 2 + 2], 16).ok())
            .collect(),
        _ => None,
    };
    let url = body
        .get("cache_key")
        .and_then(Value::as_str)
        .and_then(url_of_key)
        .map(str::to_string);
    body.insert("url".into(), json!(url));
    if let Some(h) = head {
        if !response(&h, body) {
            body.insert("head_bytes".into(), json!(h.len()));
        }
    }
}

/// `index` and the `data_<N>` files beside it.
pub fn pair(found: &[crate::discover::Discovered]) -> BTreeMap<usize, Vec<usize>> {
    let mut dirs: BTreeMap<&str, (Option<usize>, Vec<usize>)> = BTreeMap::new();
    for (i, d) in found.iter().enumerate() {
        if d.kind != crate::discover::Kind::File {
            continue;
        }
        let (dir, name) = d.rel.rsplit_once('/').unwrap_or(("", &d.rel));
        if name == "index" {
            dirs.entry(dir).or_default().0 = Some(i);
        } else if data_file(&d.rel).is_some() {
            dirs.entry(dir).or_default().1.push(i);
        }
    }
    dirs.into_values()
        .filter_map(|(i, v)| Some((i?, v)))
        .filter(|(_, v)| !v.is_empty())
        .collect()
}

/// The number of a `data_<N>` file.
pub fn data_file(rel: &str) -> Option<u8> {
    let name = rel.rsplit('/').next()?;
    let n = name.strip_prefix("data_")?;
    let v: u8 = n.parse().ok()?;
    (v.to_string() == n).then_some(v)
}

pub fn is_index(head: &[u8]) -> bool {
    u32le(head, 0) == Some(INDEX_MAGIC)
}

pub fn is_block_file(head: &[u8]) -> bool {
    u32le(head, 0) == Some(BLOCK_MAGIC)
}

pub fn is_simple_entry(head: &[u8]) -> bool {
    u64le(head, 0) == Some(SIMPLE_MAGIC)
}

/// Whether a file under this name can be a Firefox cache2 entry: 40
/// characters, the SHA-1 of its key in upper case.
pub fn is_cache2_name(rel: &str) -> bool {
    let name = rel.rsplit('/').next().unwrap_or(rel);
    name.len() == 40
        && name
            .bytes()
            .all(|b| b.is_ascii_digit() || b.is_ascii_uppercase())
}

/// Why a file that belongs to a cache is not read, by its name.
pub fn unread_reason(rel: &str) -> Option<&'static str> {
    let name = rel.rsplit('/').next().unwrap_or(rel);
    let hex = |s: &str, n: usize| {
        s.len() == n
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    };
    if name.strip_prefix("f_").is_some_and(|x| hex(x, 6)) {
        return Some("named like a body file of a Chromium cache (f_xxxxxx): the content of one cached response; its address, headers and times are in the cache's index and data files, and bodies are not read");
    }
    if matches!(
        name.to_ascii_lowercase().as_str(),
        "_cache_map_" | "_cache_001_" | "_cache_002_" | "_cache_003_"
    ) {
        return Some("part of Firefox's page cache before version 32 (2014), a format Forensicat does not read; Firefox's cache since then (cache2) is read");
    }
    if name == "the-real-index" {
        return Some("the index of a Chromium simple cache: sizes and last-use times by the hash of each entry's key, with no address; the entries themselves (<hash>_0) are read, the index is not");
    }
    None
}

/// The block files of one cache, by number.
struct Blocks {
    files: BTreeMap<u8, (String, Vec<u8>)>,
}

/// Where an address points.
enum Place<'a> {
    /// A `f_xxxxxx` file's name.
    File(String),
    Block {
        file: &'a str,
        offset: usize,
        bytes: &'a [u8],
    },
}

impl Blocks {
    /// `net/disk_cache/blockfile/addr.h`. `None` for an address that is not
    /// set or leads nowhere.
    fn at(&self, addr: u32) -> Option<Place<'_>> {
        if addr & 0x8000_0000 == 0 {
            return None;
        }
        let kind = addr >> 28 & 7;
        if kind == 0 {
            return Some(Place::File(format!("f_{:06x}", addr & 0x0fff_ffff)));
        }
        let size = match kind {
            1 => 36,
            2 => 256,
            3 => 1024,
            4 => 4096,
            _ => return None,
        };
        let count = (addr >> 24 & 3) as usize + 1;
        let (name, data) = self.files.get(&((addr >> 16 & 0xff) as u8))?;
        let offset = BLOCK_HEADER + (addr & 0xffff) as usize * size;
        Some(Place::Block {
            file: name,
            offset,
            bytes: data.get(offset..offset + size * count)?,
        })
    }

    fn bytes(&self, addr: u32) -> Option<&[u8]> {
        match self.at(addr)? {
            Place::Block { bytes, .. } => Some(bytes),
            Place::File(_) => None,
        }
    }
}

/// The block files: every entry the index's table leads to.
pub fn decode_blocks<S: Sink>(
    index: &[u8],
    data: &[(&str, &Path)],
    em: &mut Emitter<'_, S>,
) -> io::Result<()> {
    let version = u32le(index, 4).unwrap_or(0);
    em.stats.format = format!(
        "Chromium cache, block files, version {}.{}",
        version >> 16,
        version & 0xffff
    );
    if !(0x20000..=0x3ffff).contains(&version) {
        em.stats.unreadable = true;
        return em.error(
            Severity::Error,
            "read",
            "cache.unknown_version",
            format!("the cache index is version {version:#x}, which is not one of 2.0 to 3.x"),
            Some(4),
        );
    }
    let mut blocks = Blocks {
        files: BTreeMap::new(),
    };
    for (rel, path) in data {
        let name = rel.rsplit('/').next().unwrap_or(rel).to_string();
        let problem = match read_limited(path) {
            Ok(Ok(b)) if is_block_file(&b) => {
                if let Some(n) = data_file(rel) {
                    blocks.files.insert(n, (name, b));
                }
                continue;
            }
            Ok(Ok(_)) => "it does not start with the block file signature".to_string(),
            Ok(Err(why)) => why,
            Err(e) => e.to_string(),
        };
        em.error(
            Severity::Error,
            "read",
            "cache.data_file",
            format!("{name} cannot be read, so entries in it are missing: {problem}"),
            None,
        )?;
    }
    let len = match u32le(index, 28) {
        Some(0) | None => TABLE_LEN,
        Some(n) => n as usize,
    };
    let table = index.get(INDEX_HEADER..).unwrap_or(&[]);
    if table.len() / 4 < len {
        em.error(
            Severity::Error,
            "decode",
            "cache.index_truncated",
            format!(
                "the index's table has {} of its {len} addresses; entries under the others are missing",
                table.len() / 4
            ),
            None,
        )?;
    }
    let profile = profile_body(em.src);
    let mut seen: HashSet<u32> = HashSet::new();
    let (mut broken, mut first_broken) = (0u64, None);
    for cell in table.chunks_exact(4).take(len) {
        let mut addr = u32::from_le_bytes([cell[0], cell[1], cell[2], cell[3]]);
        while addr & 0x8000_0000 != 0 && seen.insert(addr) {
            let Some(next) = block_entry(&blocks, addr, &profile, em)? else {
                broken += 1;
                first_broken.get_or_insert(addr);
                break;
            };
            addr = next;
        }
    }
    if let Some(a) = first_broken {
        em.error(
            Severity::Warning,
            "decode",
            "cache.entry_unreadable",
            format!("{broken} address(es) in the index lead to no readable entry (the first is {a:#010x}); those entries and any after them in the same chain are missing"),
            None,
        )?;
    }
    let stored = u32le(index, 8).unwrap_or(0) as u64;
    if stored != em.stats.records {
        em.error(
            Severity::Warning,
            "decode",
            "cache.entry_count",
            format!(
                "the index says it holds {stored} entries and {} were read; the browser may have been running when the files were copied",
                em.stats.records
            ),
            Some(8),
        )?;
    }
    Ok(())
}

/// One `EntryStore`; gives the next address in its chain.
fn block_entry<S: Sink>(
    blocks: &Blocks,
    addr: u32,
    profile: &Value,
    em: &mut Emitter<'_, S>,
) -> io::Result<Option<u32>> {
    let Some(Place::Block {
        file,
        offset,
        bytes: e,
    }) = blocks.at(addr)
    else {
        return Ok(None);
    };
    if addr >> 28 & 7 != 2 || e.len() < ENTRY_BYTES {
        return Ok(None);
    }
    let int = |at| u32le(e, at).unwrap_or(0);
    let key_len = int(32) as usize;
    let key = match int(36) {
        0 => e.get(KEY_AT..KEY_AT.saturating_add(key_len)),
        long => match blocks.at(long) {
            Some(Place::Block { bytes, .. }) => bytes.get(..key_len),
            Some(Place::File(_)) => Some(&b""[..]),
            None => None,
        },
    };
    let Some(key) = key else { return Ok(None) };
    em.stats.records += 1;
    let mut b = Map::new();
    b.insert("record".into(), json!("cache_entry"));
    let key = String::from_utf8_lossy(key);
    b.insert("url".into(), json!(url_of_key(&key)));
    b.insert("cache_key".into(), json!(key));
    let created = u64le(e, 24).unwrap_or(0) as i64;
    b.insert("created".into(), json!(created));
    b.insert("times_reused".into(), json!(int(12)));
    b.insert("times_refetched".into(), json!(int(16)));
    let state = int(20);
    b.insert(
        "state".into(),
        match ["normal", "evicted", "doomed"].get(state as usize) {
            Some(n) => json!(n),
            None => json!(state),
        },
    );
    // a RankingsNode starts with the last use
    let used = blocks
        .bytes(int(8))
        .and_then(|r| u64le(r, 0))
        .map(|v| v as i64);
    b.insert("last_used".into(), json!(used));
    // stream 0 is the response, stream 1 its body
    let head_len = int(40) as usize;
    match blocks.at(int(56)) {
        Some(Place::File(f)) => {
            b.insert("headers_file".into(), json!(f));
        }
        Some(Place::Block { bytes, .. }) => {
            let ok = bytes.get(..head_len).is_some_and(|h| response(h, &mut b));
            if !ok {
                b.insert("head_bytes".into(), json!(head_len));
            }
        }
        None => {}
    }
    b.insert("body_bytes".into(), json!(int(44)));
    if let Some(Place::File(f)) = blocks.at(int(60)) {
        b.insert("body_file".into(), json!(f));
    }
    b.insert("profile".into(), profile.clone());
    let mut loc = Map::new();
    loc.insert("data_file".into(), json!(file));
    loc.insert("file_offset".into(), json!(offset));
    let mut times = vec![(
        webkit(created, "EntryStore creation_time"),
        "cache_entry_created",
    )];
    if let Some(u) = used {
        times.push((webkit(u, "RankingsNode last_used"), "cache_entry_used"));
    }
    times.extend(response_times(&b));
    emit_times(em, loc, b, times)?;
    Ok(Some(int(4)))
}

/// `<hash>_0` of a simple cache: a header and the key, the body, an end
/// record, the response, and a second end record.
pub fn decode_simple<S: Sink>(data: &[u8], em: &mut Emitter<'_, S>) -> io::Result<()> {
    let version = u32le(data, 8).unwrap_or(0);
    em.stats.format = format!("Chromium simple cache entry, version {version}");
    let mut b = Map::new();
    b.insert("record".into(), json!("cache_entry"));
    let read = || {
        let key_len = u32le(data, 12)? as usize;
        let key = data.get(24..24usize.checked_add(key_len)?)?;
        Some((key, 24 + key_len))
    };
    let Some((key, body_at)) = read() else {
        em.stats.unreadable = true;
        return em.error(
            Severity::Error,
            "decode",
            "cache.entry_unreadable",
            "the entry's key goes past the end of the file".into(),
            Some(12),
        );
    };
    let key = String::from_utf8_lossy(key);
    b.insert("url".into(), json!(url_of_key(&key)));
    b.insert("cache_key".into(), json!(key));
    let mut parts = || {
        let end = data.len().checked_sub(24)?;
        if u64le(data, end)? != SIMPLE_EOF_MAGIC {
            return None;
        }
        let head_len = u32le(data, end + 16)? as usize;
        // flag 2: the SHA-256 of the key comes before the end record
        let head_end = end.checked_sub(if u32le(data, end + 8)? & 2 != 0 {
            32
        } else {
            0
        })?;
        let head_at = head_end.checked_sub(head_len)?;
        let first_end = head_at.checked_sub(24)?;
        if first_end < body_at || u64le(data, first_end)? != SIMPLE_EOF_MAGIC {
            return None;
        }
        b.insert("body_bytes".into(), json!(first_end - body_at));
        if !response(&data[head_at..head_end], &mut b) {
            b.insert("head_bytes".into(), json!(head_len));
        }
        Some(())
    };
    if parts().is_none() {
        em.error(
            Severity::Warning,
            "decode",
            "cache.entry_incomplete",
            "the entry's end records are not where they belong, so its headers and times are not read: the browser may have been writing it".into(),
            None,
        )?;
    }
    em.stats.records += 1;
    b.insert("profile".into(), profile_body(em.src));
    let mut times = response_times(&b);
    if times.is_empty() {
        times.push((
            TimeField::missing("no response in the entry", "HttpResponseInfo response_time"),
            "cache_response",
        ));
    }
    let mut loc = Map::new();
    loc.insert("file_offset".into(), json!(0));
    emit_times(em, loc, b, times)
}

/// Where a cache2 entry's metadata is, and whether it is encrypted, from the
/// file's last two words (`DecodeMetadataTrailer`).
struct Cache2End {
    /// The size of the body, before any encryption.
    body: u32,
    encrypted: bool,
    /// Bytes of the end itself.
    len: usize,
}

fn cache2_end(last8: &[u8]) -> Option<Cache2End> {
    let word = u32be(last8, 4)?;
    let new = u32be(last8, 0)? == 4;
    Some(Cache2End {
        body: if new { word & 0x7fff_ffff } else { word },
        encrypted: new && word >> 31 == 1,
        len: if new { 8 } else { 4 },
    })
}

/// The start of the metadata's header, after the hashes: one 32-bit, and 16
/// bits for each 256 KiB of the body.
fn cache2_header(body: u32) -> u64 {
    u64::from(body) + 4 + 2 * u64::from(body.div_ceil(256 * 1024))
}

/// Whether a file with a cache2 name is one, and if so whether it is
/// encrypted: `read` gives bytes of the file.
pub fn is_cache2(size: u64, mut read: impl FnMut(u64, usize) -> Option<Vec<u8>>) -> Option<bool> {
    let end = cache2_end(&read(size.checked_sub(8)?, 8)?)?;
    if end.encrypted {
        return Some(true);
    }
    let v = read(cache2_header(end.body), 4)?;
    (1..=4).contains(&u32be(&v, 0)?).then_some(false)
}

/// The URL in a cache2 key: after the tag `:`, the last one
/// (`CacheFileUtils::KeyParser`; a comma in a value is doubled).
fn cache2_url(key: &str) -> Option<&str> {
    let mut rest = key;
    while !rest.is_empty() {
        if let Some(u) = rest.strip_prefix(':') {
            return Some(u);
        }
        let mut from = 0;
        loop {
            let c = from + rest.get(from..)?.find(',')?;
            if rest[c + 1..].starts_with(',') {
                from = c + 2;
                continue;
            }
            rest = &rest[c + 1..];
            break;
        }
    }
    None
}

/// A Firefox cache2 entry.
pub fn decode_cache2<S: Sink>(data: &[u8], em: &mut Emitter<'_, S>) -> io::Result<()> {
    em.stats.format = "Firefox cache2 entry".into();
    let fail = |em: &mut Emitter<'_, S>, why: &str| {
        em.stats.unreadable = true;
        em.error(
            Severity::Error,
            "decode",
            "cache.entry_unreadable",
            why.into(),
            None,
        )
    };
    let Some(end) = data
        .len()
        .checked_sub(8)
        .and_then(|a| cache2_end(&data[a..]))
    else {
        return fail(em, "the file is too short for a cache2 entry");
    };
    let at = cache2_header(end.body) as usize;
    let int = |k: usize| u32be(data, at + 4 * k);
    let read = || {
        let version = int(0)?;
        let key_at = at + if version >= 2 { 32 } else { 28 };
        let key_end = key_at.checked_add(int(6)? as usize)?;
        let key = data.get(key_at..key_end)?;
        let elements = data.get(key_end + 1..data.len() - end.len)?;
        (data[key_end] == 0).then_some((version, key, elements))
    };
    let Some((version, key, elements)) = read() else {
        return fail(em, "the entry's metadata does not fit in the file");
    };
    em.stats.format = format!("Firefox cache2 entry, version {version}");
    em.stats.records = 1;
    let key = String::from_utf8_lossy(key);
    let mut b = Map::new();
    b.insert("record".into(), json!("cache_entry"));
    b.insert("url".into(), json!(cache2_url(&key)));
    b.insert("cache_key".into(), json!(key));
    let get = |k| int(k).unwrap_or(0);
    b.insert("times_fetched".into(), json!(get(1)));
    b.insert("last_fetched".into(), json!(get(2)));
    b.insert("last_modified".into(), json!(get(3)));
    b.insert("frecency".into(), json!(get(4)));
    b.insert("expires".into(), json!(get(5)));
    b.insert("body_bytes".into(), json!(end.body));
    let mut names = Vec::new();
    let mut words = elements.split(|&x| x == 0);
    while let (Some(n), Some(v)) = (words.next(), words.next()) {
        let v = String::from_utf8_lossy(v);
        match n {
            b"response-head" => put_headers(v.lines(), &mut b),
            b"request-method" => {
                b.insert("method".into(), json!(v));
            }
            _ => names.push(String::from_utf8_lossy(n).into_owned()),
        }
    }
    b.insert("other_elements".into(), json!(names));
    b.insert("profile".into(), profile_body(em.src));
    let mut times = Vec::new();
    for (k, kind, field) in [
        (2, "cache_entry_fetched", "cache2 lastFetched"),
        (3, "cache_entry_modified", "cache2 lastModified"),
        (5, "cache_entry_expires", "cache2 expirationTime"),
    ] {
        let v = get(k);
        // nsICacheEntry::NO_EXPIRATION_TIME
        if !(k == 5 && v == u32::MAX) {
            times.push((time(v.into(), Enc::UnixSeconds, field), kind));
        }
    }
    let mut loc = Map::new();
    loc.insert("file_offset".into(), json!(at));
    emit_times(em, loc, b, times)
}

#[cfg(test)]
mod tests {
    use super::super::pickle::Writer;
    use super::*;

    #[test]
    fn urls() {
        assert_eq!(
            url_of_key("1/0/_dk_https://a.com https://a.com https://b.com/x y"),
            None
        );
        assert_eq!(
            url_of_key("1/0/_dk_https://a.com https://a.com https://b.com/x"),
            Some("https://b.com/x")
        );
        assert_eq!(
            url_of_key("1/0/https://b.com/2/3"),
            Some("https://b.com/2/3")
        );
        assert_eq!(url_of_key("http://b.com/"), Some("http://b.com/"));
        assert_eq!(url_of_key("abcdef"), None);
        assert_eq!(cache2_url(":http://a/,b"), Some("http://a/,b"));
        assert_eq!(cache2_url("a,~1,,2,:http://a/"), Some("http://a/"));
        assert_eq!(cache2_url("O^partitionKey=x,:u:v"), Some("u:v"));
        assert_eq!(cache2_url("a"), None);
    }

    #[test]
    fn responses() {
        let head = |flags: u32| {
            Writer::default()
                .i32(flags as i32)
                .i64(100)
                .i64(200)
                .string("HTTP/1.1 302 Found\0Content-Type: text/html\0Location: /next\0\0")
        };
        // a certificate chain, its status and a SHA-256 Vary digest first
        let h = head(3 | 1 << 8 | 1 << 10 | 1 << 11)
            .i32(2)
            .string("abc")
            .string("defgh")
            .i32(0)
            .i32(1)
            .raw(&[9; 32])
            .string("192.0.2.7")
            .raw(&443u16.to_le_bytes())
            .done();
        let mut b = Map::new();
        assert!(response(&h, &mut b));
        assert_eq!(b["status"], 302);
        assert_eq!(b["redirect_to"], "/next");
        assert_eq!(b["response_time"], 200);
        assert_eq!(b["server"], "192.0.2.7:443");
        // the older Vary digest, MD5 with no type before it, and IPv6
        let h = head(3 | 1 << 11)
            .raw(&[9; 16])
            .string("[2001:db8::1]")
            .raw(&80u16.to_le_bytes())
            .done();
        let mut b = Map::new();
        assert!(response(&h, &mut b));
        assert_eq!(b["server"], "[2001:db8::1]:80");
        assert!(!response(&head(2).done(), &mut Map::new()));
        assert!(!response(b"", &mut Map::new()));
    }

    #[test]
    fn names() {
        assert_eq!(data_file("a/data_3"), Some(3));
        assert_eq!(data_file("a/data_03"), None);
        assert_eq!(data_file("a/data_x"), None);
        assert!(unread_reason("c/f_00001a").is_some());
        assert!(unread_reason("c/f_00001g").is_none());
        assert!(is_cache2_name(
            "entries/403E9422259F5E4E8A5F0013101FB9249C84F755"
        ));
        assert!(!is_cache2_name(
            "entries/403e9422259f5e4e8a5f0013101fb9249c84f755"
        ));
    }
}
