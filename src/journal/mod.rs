//! systemd journal files (`*.journal`, and the `*.journal~` journald leaves
//! when it finds one it did not close). See docs/journal.md for the format,
//! the choice of an own reader, what is reported and how it was checked
//! against journalctl, Plaso and `sootmark-journal`.
//!
//! One event per entry, at the wall-clock time journald gave it
//! (`__REALTIME_TIMESTAMP`, UTC microseconds). Entries are read as journalctl
//! reads them, along the entry array chain, and then the whole file is
//! walked object by object, so an entry the chain does not lead to (a chain
//! broken by damage, a file copied or abandoned between writing an entry and
//! linking it) is still found; it is marked `linked: false`. Every field of
//! an entry is kept, and its stored hash is checked, so bytes that changed
//! after journald wrote them are reported.

mod format;
pub mod hash;
pub(crate) mod payload;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{self, Read};
use std::path::Path;
use std::rc::Rc;

use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::artifacts::{Emitter, Stats};
use crate::discover::hex;
use crate::evtx_source::Sink;
use crate::model::{Severity, SourceRef};
use crate::timefmt::{TimeField, TimeStatus, FILETIME_UNIX_DIFF_TICKS};
use format::{after, Damage, File, Header, Kind, Object};
use payload::Codec;

pub const ARTIFACT: &str = "systemd_journal";
pub const DECODER: &str = "Forensicat journal reader (src/journal, from systemd's JOURNAL_FILE_FORMAT and journal-def.h), with zstd 0.14.5 and liblzma 0.4.9";
pub const DECODER_SOURCE: &str = "this repository";

/// The whole file is read into memory (under the registry decoder's shared
/// memory budget). systemd stops a compact file at 4 GiB and, unless told
/// otherwise, rotates every file at 128 MiB (journald.conf, SystemMaxFileSize).
pub const MAX_BYTES: u64 = 4 << 30;
/// A longer value is cut in the event, with its size and SHA-256 beside it.
/// The same length at which sd-journal cuts one by default
/// (`DEFAULT_DATA_THRESHOLD`).
pub const INLINE_MAX: usize = 64 << 10;
/// Bytes of values written in one event; further ones are given by size and
/// SHA-256 only.
const ENTRY_INLINE_MAX: usize = 16 << 20;
/// Decompressed bytes allowed for a whole file, or 32 times its size if that
/// is more. Text compresses less than that; the largest real fields are core
/// dumps, which systemd kept in the journal until 2015.
const DECODE_MAX: u64 = 2 << 30;
/// Decoded fields kept for the next entry that shares them.
const CACHE_BYTES: usize = 64 << 20;
/// Error lines per code; the rest are counted in one line.
const MAX_PER_CODE: u64 = 100;
/// Fields read of one entry. journald accepts 1,024 from a client
/// (`ENTRY_FIELD_COUNT_MAX`) and adds a few dozen.
const ENTRY_FIELDS_MAX: usize = 16 << 10;
/// Boots listed in the manifest.
const MAX_BOOTS: usize = 1000;

const FIELD_TIME: &str = "journal entry realtime";

/// The file starts with a journal's signature.
pub fn has_signature(p: &Path) -> bool {
    crate::registry::format::read_head(p, 8).is_ok_and(|h| h.starts_with(format::SIGNATURE))
}

/// Named as journald names its files: `system`, `user-<uid>` or `remote-...`
/// (with `@...` once rotated), or any `*.journal` in a folder named after a
/// machine ID. Other programs use `.journal` for other things.
pub fn has_journald_name(rel: &str) -> bool {
    let mut parts = rel.rsplit('/');
    let name = parts.next().unwrap_or(rel);
    let Some(stem) = name
        .strip_suffix(".journal")
        .or_else(|| name.strip_suffix(".journal~"))
    else {
        return false;
    };
    let base = stem.split('@').next().unwrap_or(stem);
    let user = base
        .strip_prefix("user-")
        .is_some_and(|u| !u.is_empty() && u.bytes().all(|b| b.is_ascii_digit()));
    // <machine id>, or <machine id>.<namespace>
    let folder = parts.next().is_some_and(|d| {
        let id = d.split('.').next().unwrap_or(d);
        id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit())
    });
    base == "system" || user || base.starts_with("remote-") || folder
}

pub enum Outcome {
    Journal,
    /// The bytes are not a journal, or its header is unusable.
    NotJournal(String),
    Unreadable(String),
    TooLarge(String),
}

/// One bit per 8 bytes of the file, for sets of object offsets.
struct Offsets(Vec<u64>);

impl Offsets {
    fn new(len: usize) -> Offsets {
        Offsets(vec![0; len / 512 + 1])
    }
    /// Adds an offset (a multiple of 8 inside the file); false if it was there.
    fn insert(&mut self, offset: u64) -> bool {
        let i = (offset / 8) as usize;
        let was = self.0[i / 64] & (1 << (i % 64)) != 0;
        self.0[i / 64] |= 1 << (i % 64);
        !was
    }
    fn contains(&self, offset: u64) -> bool {
        let i = (offset / 8) as usize;
        self.0.get(i / 64).is_some_and(|w| w & (1 << (i % 64)) != 0)
    }
    fn iter(&self) -> impl Iterator<Item = u64> + '_ {
        self.0.iter().enumerate().flat_map(|(w, bits)| {
            (0..64)
                .filter(move |b| bits & (1u64 << b) != 0)
                .map(move |b| (w as u64 * 64 + b) * 8)
        })
    }
}

/// A DATA object's field, decoded.
struct Field {
    name: String,
    /// What the event shows: text, or an object for bytes that are not
    /// UTF-8 and for a value that was cut.
    value: Value,
    /// Bytes of `value`.
    inline: usize,
    size: u64,
    /// Lookup3 hash of the payload, for the entry's `xor_hash`; `None` for a
    /// payload too large to hold.
    jenkins: Option<u64>,
    /// The payload's hash is the one stored with it (`None`: not checked).
    intact: Option<bool>,
    /// What is wrong with the object's links to others. journalctl leaves
    /// out such a field without a word.
    bad_links: Option<&'static str>,
}

#[derive(Default)]
struct Counts {
    linked: u64,
    recovered: u64,
    objects: BTreeMap<&'static str, u64>,
    codecs: BTreeMap<&'static str, u64>,
    values_cut: u64,
    hash_checked: u64,
    hash_mismatch: u64,
    hash_unchecked: u64,
    entries_checked: u64,
    entries_mismatch: u64,
}

struct Boot {
    order: usize,
    entries: u64,
    first: u64,
    last: u64,
}

struct Reader<'a, 'e, 's, S: Sink> {
    file: File<'a>,
    header: Header,
    em: &'e mut Emitter<'s, S>,
    n: Counts,
    cache: HashMap<u64, Result<Rc<Field>, String>>,
    cached: usize,
    /// DATA objects an entry points to, and those already reported.
    referenced: Offsets,
    reported: HashSet<u64>,
    reported_links: HashSet<u64>,
    boots: HashMap<[u8; 16], Boot>,
    boots_omitted: u64,
    /// Of the last entry in the chain.
    last_seqnum: Option<u64>,
    by_code: BTreeMap<&'static str, u64>,
    /// Entry items still allowed: objects do not overlap in a real journal,
    /// so their items cannot add up to more than the file.
    items_left: u64,
    /// Decompressed bytes still allowed.
    decode_left: u64,
}

pub fn process<S: Sink>(
    path: &Path,
    src: &SourceRef,
    sink: &mut S,
) -> io::Result<(Stats, Outcome)> {
    let none = |o| Ok((Stats::default(), o));
    let size = match std::fs::metadata(path) {
        Ok(m) => m.len(),
        Err(e) => return none(Outcome::Unreadable(e.to_string())),
    };
    if size > MAX_BYTES {
        return none(Outcome::TooLarge(format!(
            "{size} bytes: larger than the {MAX_BYTES}-byte limit for a journal file; not read"
        )));
    }
    let _permit = crate::registry::acquire_load(size);
    let mut data = Vec::with_capacity(size as usize);
    if let Err(e) =
        std::fs::File::open(path).and_then(|f| f.take(MAX_BYTES + 1).read_to_end(&mut data))
    {
        return none(Outcome::Unreadable(e.to_string()));
    }
    if !data.starts_with(format::SIGNATURE) {
        return none(Outcome::NotJournal(match data.iter().all(|b| *b == 0) {
            _ if data.is_empty() => "the file is empty".into(),
            true => "it holds only zeros".into(),
            false => "it does not start with the journal signature LPKSHHRH".into(),
        }));
    }
    let header = match Header::parse(&data) {
        Ok(h) => h,
        Err(why) => return none(Outcome::NotJournal(why)),
    };
    let mut em = Emitter::new(src, sink);
    let limit = DECODE_MAX.max(size * 32);
    decode(&data, header, limit, &mut em)?;
    Ok((em.stats, Outcome::Journal))
}

fn decode<S: Sink>(
    data: &[u8],
    header: Header,
    decode_limit: u64,
    em: &mut Emitter<S>,
) -> io::Result<()> {
    let file = File {
        data,
        first: header.header_size,
        compact: header.compact(),
        boottime: header.boottime(),
    };
    let mut r = Reader {
        file,
        em,
        n: Counts::default(),
        cache: HashMap::new(),
        cached: 0,
        referenced: Offsets::new(data.len()),
        reported: HashSet::new(),
        reported_links: HashSet::new(),
        boots: HashMap::new(),
        boots_omitted: 0,
        last_seqnum: None,
        by_code: BTreeMap::new(),
        items_left: (data.len() / file.entry_item()) as u64,
        decode_left: decode_limit,
        header,
    };
    r.check_header()?;
    let (mut entries, fields) = r.scan()?;
    let mut seen = Offsets::new(data.len());
    r.chain(&mut seen)?;
    if !r.by_code.is_empty() {
        r.sweep(&mut entries);
    }
    r.recover(&entries, &seen)?;
    r.unreferenced(&fields)?;
    r.finish()
}

impl<S: Sink> Reader<'_, '_, '_, S> {
    fn problem(
        &mut self,
        severity: Severity,
        code: &'static str,
        offset: Option<u64>,
        message: String,
    ) -> io::Result<()> {
        let n = self.by_code.entry(code).or_default();
        *n += 1;
        if *n > MAX_PER_CODE {
            return Ok(());
        }
        self.em.error(severity, "decode", code, message, offset)
    }

    fn check_header(&mut self) -> io::Result<()> {
        let unknown = self.header.unknown_incompatible();
        if unknown != 0 {
            self.problem(
                Severity::Error,
                "journal.unknown_flags",
                Some(12),
                format!("the header has incompatible flags this release does not know (0x{unknown:x}): a newer format, read as far as the known one goes; entries may be missing or wrong"),
            )?;
        }
        if self.header.state > 2 {
            self.problem(
                Severity::Warning,
                "journal.unknown_state",
                Some(16),
                format!(
                    "the header's state {} does not exist (0 offline, 1 online, 2 archived)",
                    self.header.state
                ),
            )?;
        }
        let claimed = self
            .header
            .header_size
            .saturating_add(self.header.arena_size);
        let have = self.file.data.len() as u64;
        if have < claimed {
            self.problem(
                Severity::Error,
                "journal.truncated",
                Some(have),
                format!(
                    "the file is {have} bytes and its header says {claimed}: its end is missing"
                ),
            )?;
        }
        Ok(())
    }

    /// Walks every object from the header to the end of the file; damage is
    /// skipped to the next plausible object. Returns the ENTRY and DATA
    /// objects.
    fn scan(&mut self) -> io::Result<(Offsets, Offsets)> {
        let end = self.file.data.len() as u64;
        let mut entries = Offsets::new(self.file.data.len());
        let mut data = Offsets::new(self.file.data.len());
        let mut at = self.file.first.next_multiple_of(8);
        while at < end {
            match self.file.object(at) {
                Ok(o) => {
                    *self.n.objects.entry(o.kind.name()).or_default() += 1;
                    match o.kind {
                        Kind::Entry => {
                            entries.insert(at);
                        }
                        Kind::Data => {
                            data.insert(at);
                        }
                        _ => {}
                    }
                    at = after(at, &o);
                }
                Err(why) => {
                    let next = (at + 8..end).step_by(8).find(|o| self.file.plausible(*o));
                    let Some(next) = next else {
                        // zeros to the end are space journald allocated and
                        // has not used
                        if self.file.data[at as usize..].iter().any(|b| *b != 0) {
                            self.problem(
                                Severity::Error,
                                "journal.object_damaged",
                                Some(at),
                                format!("no object can be read here ({why}) or in the {} bytes to the end of the file", end - at),
                            )?;
                        }
                        break;
                    };
                    self.problem(
                        Severity::Error,
                        "journal.object_damaged",
                        Some(at),
                        format!(
                            "no object can be read here ({why}); {} bytes skipped to the next one",
                            next - at
                        ),
                    )?;
                    at = next;
                }
            }
        }
        Ok((entries, data))
    }

    /// Emits the entries the entry array chain lists, in its order.
    fn chain(&mut self, seen: &mut Offsets) -> io::Result<()> {
        let mut arrays = Offsets::new(self.file.data.len());
        let mut at = self.header.entry_array_offset;
        let (mut listed, mut repeated) = (0u64, 0u64);
        while at != 0 {
            let array = match self.file.expect(at, Kind::EntryArray) {
                Ok(a) => a,
                Err(why) => {
                    self.problem(
                        Severity::Error,
                        "journal.entry_array_broken",
                        Some(at),
                        format!("the entry array chain breaks off here: {why}; later entries are looked for by reading the whole file"),
                    )?;
                    break;
                }
            };
            if !arrays.insert(at) {
                self.problem(
                    Severity::Error,
                    "journal.entry_array_broken",
                    Some(at),
                    "the entry array chain comes back to an array it already passed".into(),
                )?;
                break;
            }
            let items = array.bytes[File::ARRAY_ITEMS..].chunks_exact(self.file.array_item());
            for item in items {
                let offset = self.file.item_offset(item);
                if offset == 0 {
                    break; // the rest of the array is not used yet
                }
                match self.file.expect(offset, Kind::Entry) {
                    Ok(o) => {
                        if !seen.insert(offset) {
                            repeated += 1;
                            continue;
                        }
                        listed += 1;
                        self.entry(offset, &o, true)?;
                    }
                    Err(why) => {
                        listed += 1;
                        self.problem(
                            Severity::Error,
                            "journal.entry_unreadable",
                            Some(offset),
                            format!("the entry array chain lists an entry here, but {why}"),
                        )?;
                    }
                }
            }
            at = format::u64_at(array.bytes, 16).unwrap_or_default();
        }
        if repeated > 0 {
            self.problem(
                Severity::Error,
                "journal.entry_array_broken",
                None,
                format!("the entry array chain lists {repeated} entries a second time; each was read once"),
            )?;
        }
        if listed != self.header.n_entries {
            let missing = listed < self.header.n_entries;
            self.problem(
                if missing { Severity::Error } else { Severity::Warning },
                "journal.entry_count",
                Some(152),
                format!(
                    "the header counts {} entries, the entry array chain lists {listed}{}",
                    self.header.n_entries,
                    if missing { "" } else { ": written while the file was being copied, or before its writer stopped; journalctl does not show the extra ones" }
                ),
            )?;
        }
        Ok(())
    }

    /// Looks for entries at every offset of a damaged file: an object whose
    /// size was changed hides the ones it now seems to cover from the walk.
    /// Only an entry whose every item leads to a DATA object counts.
    fn sweep(&self, entries: &mut Offsets) {
        let mut tries = self.file.data.len();
        let start = self.file.first.next_multiple_of(8);
        for at in (start..self.file.data.len() as u64).step_by(8) {
            if self.file.data[at as usize] != format::ENTRY_TYPE || entries.contains(at) {
                continue;
            }
            let Ok(o) = self.file.expect(at, Kind::Entry) else {
                continue;
            };
            let items = o.bytes[File::ENTRY_ITEMS..].chunks_exact(self.file.entry_item());
            if !self.file.plausible(at) || items.len() > ENTRY_FIELDS_MAX {
                continue;
            }
            // in a hostile file entries can overlap
            tries = tries.saturating_sub(items.len());
            if tries == 0 {
                break;
            }
            if items
                .map(|i| self.file.item_offset(i))
                .all(|d| self.file.expect(d, Kind::Data).is_ok())
            {
                entries.insert(at);
            }
        }
    }

    /// Emits the entries only the walk or the sweep found.
    fn recover(&mut self, entries: &Offsets, seen: &Offsets) -> io::Result<()> {
        let mut first = None;
        for at in entries.iter().filter(|o| !seen.contains(*o)) {
            let Ok(o) = self.file.expect(at, Kind::Entry) else {
                continue;
            };
            // bytes that only look like an entry point to no field
            let points = o.bytes[File::ENTRY_ITEMS..]
                .chunks_exact(self.file.entry_item())
                .any(|i| {
                    self.file
                        .expect(self.file.item_offset(i), Kind::Data)
                        .is_ok()
                });
            if !points {
                self.problem(
                    Severity::Error,
                    "journal.entry_unreadable",
                    Some(at),
                    "an entry outside the entry array chain points to no readable field; not placed on the timeline".into(),
                )?;
                continue;
            }
            first.get_or_insert(at);
            self.entry(at, &o, false)?;
        }
        if self.n.recovered > 0 {
            let n = self.n.recovered;
            self.problem(
                Severity::Warning,
                "journal.entries_recovered",
                first,
                format!("{n} entries are in the file but not in its entry array chain, so journalctl does not show them; they are on the timeline with linked: false"),
            )?;
        }
        Ok(())
    }

    /// Reports fields no readable entry points to: what is left of entries
    /// that are gone.
    fn unreferenced(&mut self, data: &Offsets) -> io::Result<()> {
        let (mut n, mut messages, mut first) = (0u64, 0u64, None);
        for at in data.iter().filter(|o| !self.referenced.contains(*o)) {
            let Ok(o) = self.file.expect(at, Kind::Data) else {
                continue;
            };
            n += 1;
            first.get_or_insert(at);
            let mut start = [0u8; 8];
            let read = Codec::from_flags(o.flags)
                .and_then(|c| payload::reader(c, &o.bytes[self.file.payload()..]).ok())
                .is_some_and(|mut r| r.read_exact(&mut start).is_ok());
            messages += u64::from(read && &start == b"MESSAGE=");
        }
        if n > 0 {
            self.problem(
                Severity::Warning,
                "journal.unreferenced_fields",
                first,
                format!("{n} fields ({messages} of them MESSAGE) belong to no entry that can be read, so they have no time and are not on the timeline"),
            )?;
        }
        Ok(())
    }

    fn entry(&mut self, at: u64, o: &Object, linked: bool) -> io::Result<()> {
        let q = |x| format::u64_at(o.bytes, x).unwrap_or_default();
        let (seqnum, realtime, monotonic, xor_hash) = (q(16), q(24), q(32), q(56));
        let boot = format::id_at(o.bytes, 40).unwrap_or_default();
        let items = o.bytes[File::ENTRY_ITEMS..].chunks_exact(self.file.entry_item());
        let Some(left) = self.items_left.checked_sub(items.len() as u64) else {
            return self.problem(
                Severity::Error,
                "journal.entry_unreadable",
                Some(at),
                "the entries overlap: together they list more fields than the file has room for; this one was not read".into(),
            );
        };
        self.items_left = left;
        let listed = items.len();

        let mut fields = Map::new();
        let mut undecoded = Vec::new();
        let mut notes = Vec::new();
        let mut inline = 0usize;
        let mut source_time = None;
        // the lookup3 hash of every field, while all of them are intact
        let mut hashes = (listed <= ENTRY_FIELDS_MAX).then(|| Vec::with_capacity(listed));
        if hashes.is_none() {
            let why = format!("the entry lists {listed} fields, more than journald accepts; the first {ENTRY_FIELDS_MAX} were read");
            notes.push(why.clone());
            self.problem(
                Severity::Error,
                "journal.entry_too_many_fields",
                Some(at),
                why,
            )?;
        }
        for item in items.take(ENTRY_FIELDS_MAX) {
            let offset = self.file.item_offset(item);
            let f = match self.field(offset, at)? {
                Ok(f) => f,
                Err(why) => {
                    undecoded.push(json!({"data_offset": offset, "reason": why}));
                    hashes = None;
                    continue;
                }
            };
            if f.intact == Some(false) {
                notes.push(format!("{} does not match the hash stored with it: its bytes changed after journald wrote them", f.name));
            }
            if f.bad_links.is_some() {
                notes.push(format!(
                    "journalctl does not show {}, because the links of its object are damaged",
                    f.name
                ));
            }
            match (&mut hashes, f.jenkins, f.intact) {
                (Some(h), Some(j), Some(true)) => h.push(j),
                _ => hashes = None,
            }
            let mut value = f.value.clone();
            inline += f.inline;
            if inline > ENTRY_INLINE_MAX && f.inline > 256 {
                inline -= f.inline;
                value = json!({"omitted": "the entry's other fields already fill the event", "size": f.size, "data_offset": offset});
            }
            if f.name == "_SOURCE_REALTIME_TIMESTAMP" && source_time.is_none() {
                source_time = value
                    .as_str()
                    .and_then(|t| t.parse().ok())
                    .and_then(|us| time_from_micros(us).value);
            }
            match fields.get_mut(&f.name) {
                None => {
                    fields.insert(f.name.clone(), value);
                }
                Some(Value::Array(a)) => a.push(value),
                Some(first) => {
                    let one = first.take();
                    *first = Value::Array(vec![one, value]);
                }
            }
        }
        if let Some(h) = hashes {
            self.n.entries_checked += 1;
            if !xor_matches(&h, xor_hash) {
                self.n.entries_mismatch += 1;
                let why = "the entry's own hash does not match its fields: a field was added, removed or replaced after journald wrote it";
                notes.push(why.into());
                self.problem(
                    Severity::Error,
                    "journal.entry_hash_mismatch",
                    Some(at),
                    format!("entry {seqnum}: {why}"),
                )?;
            }
        }

        // The hashes do not cover the entry's own numbers. Two of them can be
        // held against something else: journald writes the boot ID as a field
        // too, and numbers entries upwards.
        let boot_hex = hex(&boot);
        let boot_field = fields.get("_BOOT_ID").and_then(Value::as_str);
        let mut odd = Vec::new();
        if boot_field.is_some_and(|b| b != boot_hex) {
            odd.push(format!("the entry's boot ID {boot_hex} is not the one in its _BOOT_ID field, so one of them changed after journald wrote it"));
        }
        if linked {
            if self.last_seqnum.is_some_and(|n| seqnum <= n) {
                odd.push(format!(
                    "sequence number {seqnum} comes after {} in the file; journald only counts up",
                    self.last_seqnum.unwrap_or_default()
                ));
            }
            self.last_seqnum = Some(seqnum);
        }
        for why in odd {
            self.problem(
                Severity::Error,
                "journal.entry_inconsistent",
                Some(at),
                format!("entry {seqnum}: {why}"),
            )?;
            notes.push(why);
        }

        if linked {
            self.n.linked += 1;
        } else {
            self.n.recovered += 1;
        }
        let order = self.boots.len();
        if order < MAX_BOOTS || self.boots.contains_key(&boot) {
            let b = self.boots.entry(boot).or_insert(Boot {
                order,
                entries: 0,
                first: realtime,
                last: realtime,
            });
            b.entries += 1;
            b.first = b.first.min(realtime);
            b.last = b.last.max(realtime);
        } else {
            self.boots_omitted += 1;
        }

        let mut body = Map::new();
        body.insert("kind".into(), "entry".into());
        body.insert("seqnum".into(), seqnum.into());
        body.insert("realtime_us".into(), realtime.into());
        body.insert("monotonic_us".into(), monotonic.into());
        if self.file.boottime {
            // CLOCK_BOOTTIME, which counts time spent suspended
            let v = format::boottime_offset(o).and_then(|d| monotonic.checked_add_signed(d));
            body.insert("boottime_us".into(), v.into());
        }
        body.insert("boot_id".into(), boot_hex.into());
        body.insert("xor_hash".into(), format!("{xor_hash:016x}").into());
        body.insert("linked".into(), linked.into());
        if let Some(t) = source_time {
            body.insert("source_time".into(), t.into());
        }
        // what the message says, read as in the syslog files
        // (docs/linux-logs.md); a field given twice counts by its first value
        let text = |n: &str| match fields.get(n) {
            Some(Value::Array(a)) => a.first().and_then(Value::as_str),
            v => v.and_then(Value::as_str),
        };
        let program = text("SYSLOG_IDENTIFIER").or_else(|| text("_COMM"));
        let parsed = program
            .zip(text("MESSAGE"))
            .and_then(|(p, m)| crate::linux::message::parse(p, m));
        if let Some(p) = parsed {
            body.insert("parsed".into(), p.to_json());
        }
        body.insert("fields".into(), Value::Object(fields));
        if !undecoded.is_empty() {
            body.insert("undecoded".into(), Value::Array(undecoded));
        }
        let mut locator = Map::new();
        locator.insert("file_offset".into(), at.into());
        locator.insert("seqnum".into(), seqnum.into());
        self.em.event(
            time_from_micros(realtime),
            locator,
            "entry",
            Value::Object(body),
            notes,
        )
    }

    /// The field in the DATA object at `offset`, or why it cannot be read
    /// (reported once, at the object).
    fn field(&mut self, offset: u64, entry: u64) -> io::Result<Result<Rc<Field>, String>> {
        if let Some(f) = self.cache.get(&offset) {
            return Ok(f.clone());
        }
        let r = match self.file.expect(offset, Kind::Data) {
            Ok(o) => {
                // counted once, though it is decoded again when the cache
                // was emptied in between
                let first_time = self.referenced.insert(offset);
                self.decode_field(offset, &o, first_time)
            }
            Err(why) => Err(match why {
                Damage::Other(_) => format!("no field: {why}"),
                _ => format!("no field: {why} (offset {offset})"),
            }),
        };
        let first = (r.is_err() || matches!(&r, Ok(f) if f.intact == Some(false)))
            && self.reported.insert(offset);
        match &r {
            Err(why) if first => self.problem(
                Severity::Error,
                "journal.field_unreadable",
                Some(offset),
                format!("a field of the entry at offset {entry} cannot be read: {why}"),
            )?,
            Ok(f) if first => self.problem(
                Severity::Error,
                "journal.field_hash_mismatch",
                Some(offset),
                format!("the {} field first seen in the entry at offset {entry} does not match the hash stored with it: its bytes changed after journald wrote them", f.name),
            )?,
            _ => {}
        }
        if let Ok(Field {
            name,
            intact,
            bad_links: Some(why),
            ..
        }) = &r
        {
            if self.reported_links.insert(offset) {
                let value = match intact {
                    Some(true) => "; the value matches its hash and is kept",
                    _ => "; the value is kept",
                };
                self.problem(
                    Severity::Warning,
                    "journal.field_links_damaged",
                    Some(offset),
                    format!("journalctl does not show the {name} field first seen in the entry at offset {entry}, because the links of its object are damaged: {why}{value}"),
                )?;
            }
        }
        let cost = 128 + r.as_ref().map_or(0, |f| f.inline + f.name.len());
        if self.cached + cost > CACHE_BYTES {
            self.cache.clear();
            self.cached = 0;
        }
        self.cached += cost;
        let r = r.map(Rc::new);
        self.cache.insert(offset, r.clone());
        Ok(r)
    }

    fn decode_field(&mut self, offset: u64, o: &Object, first_time: bool) -> Result<Field, String> {
        let codec = Codec::from_flags(o.flags)
            .ok_or_else(|| format!("its compression flags 0x{:02x} do not exist", o.flags))?;
        let stored = &o.bytes[self.file.payload()..];
        if first_time {
            *self.n.codecs.entry(codec.name()).or_default() += 1;
        }
        let fail = |e: io::Error| format!("its {} data is damaged: {e}", codec.name());
        // the payload as far as it is held, and what is left to stream
        let mut held = Vec::new();
        let mut rest: Box<dyn Read> = Box::new(io::empty());
        let whole: &[u8] = if codec == Codec::Plain {
            stored
        } else {
            let mut r = payload::reader(codec, stored).map_err(fail)?;
            let limit = self.decode_left.min(payload::HOLD_MAX as u64);
            (&mut r).take(limit).read_to_end(&mut held).map_err(fail)?;
            self.decode_left -= held.len() as u64;
            if self.decode_left == 0 {
                return Err("the file's compressed fields decompress to far more than any journal holds; decompression was stopped".into());
            }
            rest = r;
            &held
        };
        let eq = whole
            .iter()
            .position(|b| *b == b'=')
            .ok_or("it has no '=' between a name and a value")?;
        let name = String::from_utf8_lossy(&whole[..eq]).into_owned();
        let value = &whole[eq + 1..];
        let mut size = value.len() as u64;
        let mut sha = None;
        let mut partial = false;
        if codec != Codec::Plain && held.len() == payload::HOLD_MAX {
            // too large to hold: hashed on the way through
            let mut h = Sha256::new();
            h.update(value);
            let mut buf = vec![0u8; 1 << 16];
            loop {
                let n = rest.read(&mut buf).map_err(fail)?;
                if n == 0 {
                    break;
                }
                partial = true;
                h.update(&buf[..n]);
                size += n as u64;
                self.decode_left = self.decode_left.saturating_sub(n as u64);
                if size > payload::DATA_SIZE_MAX || self.decode_left == 0 {
                    return Err(format!(
                        "it decompresses to more than {} bytes, the largest field a journal can hold",
                        payload::DATA_SIZE_MAX
                    ));
                }
            }
            sha = Some(hex(&h.finalize()));
        }
        let (jenkins, intact) = if partial {
            (None, None)
        } else {
            let j = hash::jenkins64(whole);
            let own = if self.header.keyed() {
                hash::siphash24(whole, &self.header.file_id)
            } else {
                j
            };
            (Some(j), Some(format::u64_at(o.bytes, 16) == Some(own)))
        };
        if first_time {
            match intact {
                Some(true) => self.n.hash_checked += 1,
                Some(false) => self.n.hash_mismatch += 1,
                None => self.n.hash_unchecked += 1,
            }
        }
        let cut = value.len() > INLINE_MAX || partial;
        let (shown, inline) = if cut {
            if first_time {
                self.n.values_cut += 1;
            }
            let sha = sha.unwrap_or_else(|| hex(&Sha256::digest(value)));
            let start = &value[..value.len().min(INLINE_MAX)];
            let mut v = match std::str::from_utf8(start) {
                Ok(t) => json!({"text": t}),
                // only the cut itself may split a character
                Err(e) if e.error_len().is_none() => {
                    json!({"text": String::from_utf8_lossy(&start[..e.valid_up_to()])})
                }
                Err(_) => bytes_value(start),
            };
            v["truncated"] = true.into();
            v["size"] = size.into();
            v["sha256"] = sha.into();
            (v, start.len())
        } else {
            match std::str::from_utf8(value) {
                Ok(t) => (Value::String(t.into()), value.len()),
                Err(_) => {
                    let mut v = bytes_value(value);
                    v["size"] = size.into();
                    (v, value.len())
                }
            }
        };
        Ok(Field {
            bad_links: format::bad_links(offset, o),
            name,
            value: shown,
            inline,
            size,
            jenkins,
            intact,
        })
    }

    fn finish(mut self) -> io::Result<()> {
        for (code, n) in std::mem::take(&mut self.by_code) {
            if n > MAX_PER_CODE {
                self.em.error(
                    Severity::Warning,
                    "decode",
                    "journal.more_problems",
                    format!("{code}: {} more in this file, not listed", n - MAX_PER_CODE),
                    None,
                )?;
            }
        }
        let mut boots: Vec<_> = self.boots.iter().collect();
        boots.sort_by_key(|(_, b)| b.order);
        let text = |us| time_from_micros(us).value;
        let h = &self.header;
        let mut j = json!({
            "machine_id": hex(&h.machine_id),
            "file_id": hex(&h.file_id),
            "seqnum_id": hex(&h.seqnum_id),
            "state": h.state_name(),
            "flags": h.flag_names(),
            "header_entries": h.n_entries,
            "entries": self.n.linked,
            "entries_recovered": self.n.recovered,
            "objects": self.n.objects,
            "fields_by_compression": self.n.codecs,
            "values_cut": self.n.values_cut,
            "field_hashes": {
                "match": self.n.hash_checked,
                "mismatch": self.n.hash_mismatch,
                "not_checked": self.n.hash_unchecked,
            },
            "entry_hashes": {
                "checked": self.n.entries_checked,
                "mismatch": self.n.entries_mismatch,
            },
            "boots": boots.iter().map(|(id, b)| json!({
                "boot_id": hex(&id[..]),
                "entries": b.entries,
                "first": text(b.first),
                "last": text(b.last),
            })).collect::<Vec<_>>(),
        });
        if self.boots_omitted > 0 {
            j["entries_of_boots_not_listed"] = self.boots_omitted.into();
        }
        self.em.stats.format = format!(
            "systemd journal, {}{}, {}",
            if h.compact() { "compact" } else { "regular" },
            if h.keyed() { ", keyed hash" } else { "" },
            h.state_name()
        );
        self.em.stats.records = self.n.linked + self.n.recovered;
        self.em.stats.journal = Some(Box::new(j));
        Ok(())
    }
}

/// A value that is not UTF-8: its bytes in hex and, unless a NUL byte says it
/// is no text, the text with every byte that is not UTF-8 as `\xNN` (a
/// message in another encoding stays readable and searchable).
fn bytes_value(b: &[u8]) -> Value {
    let mut v = json!({});
    if !b.contains(&0) {
        let mut t = String::with_capacity(b.len() + 16);
        for c in b.utf8_chunks() {
            t.push_str(c.valid());
            for x in c.invalid() {
                t.push_str(&format!("\\x{x:02x}"));
            }
        }
        v["escaped"] = t.into();
    }
    v["hex"] = hex(b).into();
    v
}

/// Whether an entry's `xor_hash` fits its fields. journald XORs the hash of
/// every field it was given and then stores a field given twice once
/// (`journal_file_append_entry`), so the two may differ by the hashes of up
/// to two fields the entry has.
fn xor_matches(hashes: &[u64], xor_hash: u64) -> bool {
    let d = hashes.iter().fold(xor_hash, |a, h| a ^ h);
    d == 0
        || hashes.contains(&d)
        || (hashes.len() <= 1024 && hashes.iter().any(|h| hashes.contains(&(d ^ h))))
}

/// Microseconds since 1970 (UTC). systemd writes 0 for "not set".
fn time_from_micros(us: u64) -> TimeField {
    let ticks = i64::try_from(us)
        .ok()
        .filter(|v| *v != 0)
        .and_then(|v| v.checked_mul(10))
        .and_then(|v| v.checked_add(FILETIME_UNIX_DIFF_TICKS));
    let mut t = match ticks {
        Some(t) => TimeField::from_ticks(t, FIELD_TIME),
        None => TimeField::from_ticks(i64::MAX, FIELD_TIME),
    };
    if t.status == TimeStatus::Invalid {
        t.raw = Some(us.to_string());
        t.reason = Some(if us == 0 {
            "realtime is zero (unset)".into()
        } else {
            "microseconds since 1970 out of supported range".into()
        });
    }
    t
}

fn md(s: &str) -> String {
    s.replace('|', "\\|").replace(['\n', '\r'], " ")
}

/// The report's section on the journals read: one line per file.
pub fn report_section(files: &[crate::run::FileEntry]) -> String {
    use std::fmt::Write;
    let mut s = String::new();
    for f in files {
        let Some(j) = f.details.as_ref().and_then(|d| d.journal.as_ref()) else {
            continue;
        };
        if s.is_empty() {
            s.push_str(
                "\n## systemd journals\n\nAn `online` file was open when it was copied or its writer stopped without closing it. `Recovered` entries are not in the file's entry array chain, so journalctl does not show them. A changed field or entry does not match the hash journald stored for it.\n\n| File | Machine ID | State | Entries | Recovered | Boots | Changed fields | Changed entries |\n|---|---|---|---|---|---|---|---|\n",
            );
        }
        let _ = writeln!(
            s,
            "| `{}` | {} | {} | {} | {} | {} | {} | {} |",
            md(&f.relative_path),
            j["machine_id"].as_str().unwrap_or(""),
            j["state"].as_str().unwrap_or(""),
            j["entries"],
            j["entries_recovered"],
            j["boots"].as_array().map_or(0, Vec::len),
            j["field_hashes"]["mismatch"],
            j["entry_hashes"]["mismatch"],
        );
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        for n in [
            "var/log/journal/0123456789abcdef0123456789abcdef/system.journal",
            "system.journal",
            "user-1000.journal",
            "user-1000@0005ebbfd660bcbe-dbef2eee11f4b575.journal~",
            "system@39a8842ec948769a0123456789abcdef-0000000000000001-0005ebbfd42fc981.journal",
            "remote-10.0.0.5.journal",
            "0123456789abcdef0123456789abcdef.audit/x.journal",
        ] {
            assert!(has_journald_name(n), "{n}");
        }
        for n in [
            "app.journal",
            "user-x.journal",
            "system.journal.txt",
            "0123456789abcdef0123456789abcdef/system.log",
            "journal/notes.journal",
        ] {
            assert!(!has_journald_name(n), "{n}");
        }
    }

    #[test]
    fn times() {
        let t = time_from_micros(1_662_000_000_123_456);
        assert_eq!(t.value.as_deref(), Some("2022-09-01T02:40:00.1234560Z"));
        for us in [0, u64::MAX, i64::MAX as u64] {
            let t = time_from_micros(us);
            assert_eq!(t.status, TimeStatus::Invalid);
            assert_eq!(t.raw, Some(us.to_string()));
        }
    }

    #[test]
    fn xor() {
        let h = [0x10, 0x23, 0x45];
        let x = 0x10 ^ 0x23 ^ 0x45;
        assert!(xor_matches(&h, x));
        assert!(xor_matches(&h, x ^ 0x23)); // 0x23 was given twice
        assert!(xor_matches(&h, x ^ 0x23 ^ 0x45)); // two were
        assert!(!xor_matches(&h, x ^ 0x99));
        assert!(!xor_matches(&h[..2], x)); // one was removed
    }

    #[test]
    fn not_utf8() {
        let v = bytes_value(b"caf\xe9 \xc3\xa9");
        assert_eq!(v["escaped"], "caf\\xe9 \u{e9}");
        assert_eq!(v["hex"], "636166e920c3a9");
        assert!(bytes_value(b"\x00\xff").get("escaped").is_none());
    }

    struct Lines(Vec<Value>, Vec<Value>);
    impl Sink for Lines {
        fn event(&mut self, _: Vec<u8>, line: Vec<u8>) -> io::Result<()> {
            self.0.push(serde_json::from_slice(&line)?);
            Ok(())
        }
        fn error(&mut self, _: Severity, _: Vec<u8>, line: Vec<u8>) -> io::Result<()> {
            self.1.push(serde_json::from_slice(&line)?);
            Ok(())
        }
    }

    /// A regular journal: one entry with `payloads`, compressed.
    fn compressed_journal(payloads: &[Vec<u8>]) -> Vec<u8> {
        let mut b = vec![0u8; 240];
        b[..8].copy_from_slice(format::SIGNATURE);
        b[12] = 8; // zstd
        let object = |b: &mut Vec<u8>, kind: u8, flags: u8, body: &[u8]| {
            b.resize(b.len().next_multiple_of(8), 0);
            let at = b.len() as u64;
            b.extend([kind, flags, 0, 0, 0, 0, 0, 0]);
            b.extend((body.len() as u64 + 16).to_le_bytes());
            b.extend(body);
            at
        };
        let mut entry = vec![0u8; 48];
        entry[..8].copy_from_slice(&1u64.to_le_bytes());
        entry[8..16].copy_from_slice(&1_662_000_000_000_000u64.to_le_bytes());
        let xor = payloads.iter().fold(0, |x, p| x ^ hash::jenkins64(p));
        entry[40..48].copy_from_slice(&xor.to_le_bytes());
        for p in payloads {
            let mut body = vec![0u8; 48];
            body[..8].copy_from_slice(&hash::jenkins64(p).to_le_bytes());
            body.extend(zstd::encode_all(&p[..], 1).unwrap());
            let at = object(&mut b, 1, 4, &body);
            entry.extend(at.to_le_bytes());
            entry.extend([0; 8]);
        }
        let e = object(&mut b, 3, 0, &entry);
        let mut array = vec![0u8; 8];
        array.extend(e.to_le_bytes());
        let a = object(&mut b, 6, 0, &array);
        b[88..96].copy_from_slice(&240u64.to_le_bytes());
        b[152..160].copy_from_slice(&1u64.to_le_bytes());
        b[176..184].copy_from_slice(&a.to_le_bytes());
        b
    }

    #[test]
    fn decompression_is_bounded() {
        let payloads: Vec<Vec<u8>> = (0..4)
            .map(|i| [format!("F{i}=").as_bytes(), &[b'a'; 1 << 20]].concat())
            .collect();
        let b = compressed_journal(&payloads);
        assert!(b.len() < 10_000);
        let src = SourceRef {
            source_id: "s".into(),
            relative_path: "x.journal".into(),
            evidence_instance: "e".into(),
            artifact: ARTIFACT,
        };
        for (limit, read) in [(64 << 20, 4), (3 << 20, 2)] {
            let mut sink = Lines(Vec::new(), Vec::new());
            let mut em = Emitter::new(&src, &mut sink);
            decode(&b, Header::parse(&b).unwrap(), limit, &mut em).unwrap();
            let e = &sink.0[0][ARTIFACT];
            assert_eq!(e["fields"].as_object().unwrap().len(), read);
            assert_eq!(e["undecoded"].as_array().map_or(0, Vec::len), 4 - read);
            assert_eq!(sink.1.len(), 4 - read, "{:?}", sink.1);
            for x in &sink.1 {
                assert_eq!(x["code"], "journal.field_unreadable");
                assert!(x["message"]
                    .as_str()
                    .unwrap()
                    .contains("decompression was stopped"));
            }
        }
    }

    #[test]
    fn offsets() {
        let mut o = Offsets::new(4096);
        assert!(o.insert(208) && o.insert(4088) && !o.insert(208));
        assert!(o.contains(208) && !o.contains(216));
        assert_eq!(o.iter().collect::<Vec<_>>(), [208, 4088]);
    }
}
