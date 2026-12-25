//! A folder's index (`$I30`): the names NTFS lists in it, and the names left
//! in the unused end of its blocks after files were deleted, renamed or
//! moved to another block.
//!
//! The index of a folder that outgrew its `$MFT` record is an
//! `$INDEX_ALLOCATION` attribute, a row of 4096-byte `INDX` blocks. Each
//! block has an update sequence array (the last two bytes of every 512-byte
//! sector are kept there), a node header (where the entries start, how many
//! bytes they use and how many are allocated) and the entries: the file's
//! reference, the entry's length, the key's length, flags, and the key, a
//! `$FILE_NAME` value with the folder's reference, four times, sizes,
//! attributes and the name. When an entry is removed the ones after it move
//! up, so the last ones stay a second time behind the used part, and a block
//! that became empty keeps its bytes. Those are the names recovered here.
//!
//! Three inputs are read: an exported `$INDEX_ALLOCATION` (`$I30` as FTK
//! Imager, `icat` and other tools write it), an exported `$INDEX_ROOT`
//! value, and, from a disk image, one file per volume that Forensicat puts
//! together from every folder's index ([`frame_head`]).

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{self, BufReader, Read};
use std::path::Path;

use serde_json::{json, Map, Value};

use super::{decoded_name, path_note, put_path, FileRef, NameState, Volume};
use crate::artifacts::{Emitter, Stats};
use crate::evtx_source::Sink;
use crate::export::row::Row;
use crate::mft_source::{decode_utf16le, macb_groups, namespace_str, time_from_filetime};
use crate::model::{Severity, SourceRef};
use crate::usn_source::MftChoice;

/// The usual size of an index block.
const BLOCK: usize = 4096;
/// A block's header up to its node header.
const NODE_AT: usize = 0x18;
/// An entry's fixed part before its key.
const ENTRY_HEAD: usize = 0x10;
/// A `$FILE_NAME` value's fixed part before the name.
const NAME_HEAD: usize = 0x42;
/// Entry flag: the node's last entry, which has no key.
const LAST: u16 = 0x02;
/// How much of one folder's index is held in memory at a time. NTFS folders
/// with a million files stay under 200 MB; a larger index is read in parts,
/// and only repeats within a part are recognised.
const PART: u64 = 64 << 20;
/// Times an entry without other proof must fall between: 1980 to 2100.
const PLAUSIBLE: std::ops::Range<u64> = 119_600_064_000_000_000..157_469_184_000_000_000;

// ---------------------------------------------------------------------------
// Names

/// An exported folder index by name: `$I30`, or anything ending in `:$I30`,
/// `_$I30`, `.$I30` or `-$I30` (the folder's name in front), with or without
/// `:$INDEX_ALLOCATION` or `:$INDEX_ROOT` behind.
pub fn has_index_name(rel: &str) -> bool {
    let n = decoded_name(rel);
    let n = n
        .strip_suffix(":$index_allocation")
        .or_else(|| n.strip_suffix(":$index_root"))
        .unwrap_or(&n);
    n == "$i30"
        || n.strip_suffix("$i30")
            .is_some_and(|f| f.ends_with([':', '_', '.', '-']))
}

/// The file starts like an `INDX` block of a folder index: a plausible
/// update sequence array and node header, and a first entry, or the first
/// name behind the used part, that holds a file name. Other NTFS indexes
/// (`$SDH`, `$O`, `$R`) have the same block header and no file names.
pub fn has_index_head(p: &Path) -> bool {
    let mut b = Vec::with_capacity(BLOCK);
    let read = File::open(p).and_then(|f| f.take(BLOCK as u64).read_to_end(&mut b));
    read.is_ok() && b.starts_with(b"INDX") && {
        let k = read_block(&mut b, 0, None);
        !k.unreadable && (!k.listed.is_empty() || !k.slack.is_empty())
    }
}

/// An exported `$INDEX_ROOT` value: the indexed attribute type (`0x30`), the
/// file name collation rule, then the index block size.
fn is_index_root(b: &[u8]) -> bool {
    u32_at(b, 0) == Some(0x30)
        && u32_at(b, 4) == Some(1)
        && u32_at(b, 8).is_some_and(|s| s.is_power_of_two() && (512..=65536).contains(&s))
}

// ---------------------------------------------------------------------------
// One file for all the folder indexes of a volume

const MAGIC: &[u8; 16] = b"forensicat i30\x1a\x01";
/// Bytes [`frame_head`] and [`frame_tail`] add around each folder's index.
pub const FRAME_LEN: u64 = 32 + 8;

/// What goes before each folder's index in the file made from a disk image:
/// the folder's record number and the index's length. The `$MFT` record
/// number is all the image reader gives; the sequence number is in the
/// entries themselves.
pub fn frame_head(folder_entry: u64, len: u64) -> [u8; 32] {
    let mut h = [0u8; 32];
    h[..16].copy_from_slice(MAGIC);
    h[16..24].copy_from_slice(&folder_entry.to_le_bytes());
    h[24..].copy_from_slice(&len.to_le_bytes());
    h
}

/// What goes after it: how many of its bytes could be read (the rest are
/// zeros).
pub fn frame_tail(read: u64) -> [u8; 8] {
    read.to_le_bytes()
}

// ---------------------------------------------------------------------------
// Blocks and entries

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

/// A name found in an index, or in the unused end of a block or `$MFT`
/// record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Entry {
    /// Its offset in the bytes read.
    pub offset: usize,
    /// The file it names; `None` when only the key is left.
    pub file: Option<FileRef>,
    /// The folder; `None` when that part of the key was overwritten too.
    pub parent: Option<FileRef>,
    /// Created, modified, entry modified, accessed.
    pub times: [u64; 4],
    pub allocated: u64,
    pub size: u64,
    pub attributes: u32,
    pub namespace: u8,
    /// The name as stored (UTF-16LE).
    pub raw_name: Vec<u8>,
}

impl Entry {
    pub fn name(&self) -> (String, bool) {
        decode_utf16le(&self.raw_name)
    }

    pub fn is_folder(&self) -> bool {
        self.attributes & 0x1000_0000 != 0
    }

    /// Bytes from the key's start to the end of the name.
    pub fn key_len(&self) -> usize {
        NAME_HEAD + self.raw_name.len()
    }

    /// Two copies of one entry have the same bytes from the times on. The
    /// folder and file references are left out, since either may have been
    /// overwritten in one of them.
    pub fn identity(&self) -> u128 {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        for t in self.times {
            h.update(t.to_le_bytes());
        }
        h.update(self.allocated.to_le_bytes());
        h.update(self.size.to_le_bytes());
        h.update(self.attributes.to_le_bytes());
        h.update([self.namespace]);
        h.update(&self.raw_name);
        u128::from_le_bytes(h.finalize()[..16].try_into().expect("16 bytes"))
    }

    fn times_plausible(&self) -> bool {
        self.times.iter().all(|t| PLAUSIBLE.contains(t))
    }
}

/// A `$FILE_NAME` value at the start of `key`. With `cut`, its first eight
/// bytes (the folder's reference) are missing.
fn key_at(key: &[u8], cut: bool) -> Option<Entry> {
    let at = if cut { 8 } else { 0 };
    let q = |i: usize| u64_at(key, i - at);
    let len = usize::from(*key.get(0x40 - at)?);
    let namespace = *key.get(0x41 - at)?;
    let raw = key.get(NAME_HEAD - at..NAME_HEAD - at + 2 * len)?;
    Some(Entry {
        offset: 0,
        file: None,
        parent: if cut {
            None
        } else {
            Some(FileRef::from_raw(q(0)?))
        },
        times: [q(8)?, q(16)?, q(24)?, q(32)?],
        allocated: q(40)?,
        size: q(48)?,
        attributes: u32_at(key, 56 - at)?,
        namespace,
        raw_name: raw.to_vec(),
    })
}

/// A whole `$FILE_NAME` value.
pub(crate) fn key(value: &[u8]) -> Option<Entry> {
    key_at(value, false)
}

/// The entries an `$INDEX_ROOT` value of a folder lists.
pub(crate) fn root_entries(value: &[u8]) -> Vec<Entry> {
    match is_index_root(value) {
        true => read_node(value, 0x10, None).map_or_else(Vec::new, |n| n.listed),
        false => Vec::new(),
    }
}

/// A name NTFS could have written: not empty, a known namespace, no NUL and
/// no slash.
fn name_ok(e: &Entry) -> bool {
    e.namespace <= 3
        && !e.raw_name.is_empty()
        && e.raw_name
            .chunks_exact(2)
            .all(|c| !matches!(u16::from_le_bytes([c[0], c[1]]), 0 | 0x2F))
}

/// The entry at the start of `b`: header and key.
fn entry_at(b: &[u8]) -> Option<(Entry, usize)> {
    let len = usize::from(u16_at(b, 8)?);
    let key_len = usize::from(u16_at(b, 10)?);
    if key_len < NAME_HEAD || len < ENTRY_HEAD + key_len || !len.is_multiple_of(8) {
        return None;
    }
    let mut e = key_at(b.get(ENTRY_HEAD..ENTRY_HEAD + key_len)?, false)?;
    e.file = Some(FileRef::from_raw(u64_at(b, 0)?));
    Some((e, len))
}

/// The names in bytes no structure points at any more: at every 8-byte
/// boundary a whole entry, a key whose entry header was overwritten, or, at
/// the very start, a key that lost its folder reference as well. Four bytes
/// of that reference can be left: the record number without its low half.
///
/// Bytes count as an entry when the name could be one and either the folder
/// is `folder` (48 bits that match do not happen by chance) or all four
/// times are between 1980 and 2100.
pub(crate) fn carve(b: &[u8], base: usize, folder: Option<u64>) -> Vec<Entry> {
    let mut out = Vec::new();
    let mut at = 0;
    let ok = |e: &Entry| {
        name_ok(e)
            && (e.times_plausible()
                || e.parent
                    .is_some_and(|p| p.sequence != 0 && Some(p.entry) == folder))
    };
    while at + NAME_HEAD - 8 < b.len() {
        let rest = &b[at..];
        let whole = entry_at(rest).map(|(e, _)| e).filter(&ok);
        let found = match whole {
            Some(e) => {
                let n = ENTRY_HEAD + e.key_len();
                Some((e, n))
            }
            None => match key_at(rest, false).filter(&ok) {
                Some(e) => {
                    let n = e.key_len();
                    Some((e, n))
                }
                None if at == 0 => [0, 4].into_iter().find_map(|cut| {
                    let mut e = key_at(&rest[cut..], true).filter(&ok)?;
                    let n = cut + e.key_len() - 8;
                    e.offset = cut;
                    Some((e, n))
                }),
                None => None,
            },
        };
        match found {
            Some((mut e, n)) => {
                e.offset += base + at;
                // no file has the sequence number 0, and no volume has more
                // than 2^32 - 1 files: something else was written over the
                // reference
                let whole = |r: &FileRef| r.sequence != 0 && r.entry < u64::from(u32::MAX);
                e.file = e.file.filter(whole);
                e.parent = e.parent.filter(whole);
                out.push(e);
                at += n.next_multiple_of(8);
            }
            None => at += 8,
        }
    }
    out
}

/// A node's entries and the names behind them. `at` is the node header's
/// place in `b`.
struct Node {
    listed: Vec<Entry>,
    slack: Vec<Entry>,
    /// Where the entry chain broke, if it did.
    broken: Option<usize>,
}

fn read_node(b: &[u8], at: usize, folder: Option<u64>) -> Option<Node> {
    let first = u32_at(b, at)? as usize;
    let used = u32_at(b, at + 4)? as usize;
    let allocated = u32_at(b, at + 8)? as usize;
    let start = at.checked_add(first)?;
    let end = at.checked_add(used)?.min(b.len());
    if first < 0x10 || !first.is_multiple_of(8) || start > end || used > allocated {
        return None;
    }
    let mut node = Node {
        listed: Vec::new(),
        slack: Vec::new(),
        broken: None,
    };
    let mut cur = start;
    let mut slack_from = end.next_multiple_of(8);
    loop {
        let (len, flags) = match (u16_at(b, cur + 8), u16_at(b, cur + 12)) {
            (Some(l), Some(f)) if cur + ENTRY_HEAD <= end => (usize::from(l), f),
            _ => {
                node.broken = Some(cur);
                break;
            }
        };
        if flags & LAST != 0 {
            break;
        }
        match entry_at(&b[cur..end]).filter(|(e, _)| name_ok(e)) {
            Some((mut e, _)) => {
                e.offset = cur;
                node.listed.push(e);
                cur += len;
            }
            None => {
                node.broken = Some(cur);
                break;
            }
        }
    }
    if let Some(at) = node.broken {
        // the chain cannot be followed, so the rest of the used part is
        // searched like the unused part
        slack_from = at.next_multiple_of(8);
    }
    node.slack = carve(b.get(slack_from..).unwrap_or(&[]), slack_from, folder);
    Some(node)
}

struct Block {
    listed: Vec<Entry>,
    slack: Vec<Entry>,
    /// Sectors whose last two bytes are not the block's sequence number.
    torn: Vec<usize>,
    broken: Option<usize>,
    /// Neither zeros nor a block whose headers can be read; what was found
    /// in it is in `slack`.
    unreadable: bool,
    empty: bool,
}

/// Read one block in place (its sectors' ends are put back first).
fn read_block(b: &mut [u8], base: usize, folder: Option<u64>) -> Block {
    let mut k = Block {
        listed: Vec::new(),
        slack: Vec::new(),
        torn: Vec::new(),
        broken: None,
        unreadable: false,
        empty: false,
    };
    if b.iter().all(|&x| x == 0) {
        k.empty = true;
        return k;
    }
    let node = if b.starts_with(b"INDX") && put_back_sector_ends(b, &mut k.torn) {
        read_node(b, NODE_AT, folder)
    } else {
        None
    };
    match node {
        Some(n) => {
            k.listed = n.listed;
            k.slack = n.slack;
            k.broken = n.broken;
        }
        None => {
            k.unreadable = true;
            k.slack = carve(b, 0, folder);
        }
    }
    for e in k.listed.iter_mut().chain(k.slack.iter_mut()) {
        e.offset += base;
    }
    k.broken = k.broken.map(|o| o + base);
    k
}

/// Undo the update sequence array. False when it does not fit the block. A
/// sector that ends with neither the sequence number nor the saved bytes (which
/// some tools put back when they export an index) keeps its bytes and is listed
/// in `torn`.
fn put_back_sector_ends(b: &mut [u8], torn: &mut Vec<usize>) -> bool {
    let (Some(at), Some(count)) = (u16_at(b, 4), u16_at(b, 6)) else {
        return false;
    };
    let (at, count) = (usize::from(at), usize::from(count));
    if at < 0x28 || count < 2 || at + 2 * count > b.len().min(512) || (count - 1) * 512 > 65536 {
        return false;
    }
    let number = [b[at], b[at + 1]];
    for sector in 1..count {
        let end = sector * 512;
        if end > b.len() {
            break; // the file ends inside the block
        }
        let saved = [b[at + 2 * sector], b[at + 2 * sector + 1]];
        if b[end - 2..end] == number {
            b[end - 2..end].copy_from_slice(&saved);
        } else if b[end - 2..end] != saved {
            torn.push(sector - 1);
        }
    }
    true
}

/// The block size the first readable block states: its node header plus the
/// bytes allocated behind it.
fn block_size(b: &[u8]) -> usize {
    (0..b.len().min(1 << 20))
        .step_by(512)
        .filter(|&o| b[o..].starts_with(b"INDX"))
        .find_map(|o| {
            let n = u32_at(b, o + NODE_AT + 8)? as usize + NODE_AT;
            (n.is_power_of_two() && (512..=65536).contains(&n) && o % n == 0).then_some(n)
        })
        .unwrap_or(BLOCK)
}

// ---------------------------------------------------------------------------
// Events

/// Where a name was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Place {
    /// An entry of the folder's index.
    Index,
    /// The unused end of a block.
    Slack,
    /// An entry of a block the folder's `$BITMAP` marks as not in use.
    UnusedBlock,
    /// A block whose headers cannot be read.
    DamagedBlock,
}

impl Place {
    fn as_str(self) -> &'static str {
        match self {
            Place::Index => "index",
            Place::Slack => "slack",
            Place::UnusedBlock => "unused_block",
            Place::DamagedBlock => "damaged_block",
        }
    }
}

struct Found {
    entry: Entry,
    place: Place,
    torn: Vec<usize>,
    copies: u64,
    /// For a left-over name: whether the folder still lists a file of that
    /// name. `None` when only part of the index was looked at, which is so
    /// for a missing name when there is no `$MFT` to read the top of the
    /// index from.
    still_listed: Option<bool>,
}

#[derive(Default)]
struct Counts {
    folders: u64,
    blocks: u64,
    blocks_empty: u64,
    blocks_unused: u64,
    blocks_unreadable: u64,
    blocks_torn: u64,
    listed: u64,
    recovered: u64,
    repeats: u64,
    states: std::collections::BTreeMap<&'static str, u64>,
    unresolved: u64,
}

/// Decode `path`, an exported `$I30` or the file made from a volume.
pub fn process<S: Sink>(
    path: &Path,
    src: &SourceRef,
    mft: &MftChoice,
    identity: Option<(String, String)>,
    sink: &mut S,
) -> io::Result<Stats> {
    let mut em = Emitter::new(src, sink);
    let f = match File::open(path) {
        Ok(f) => f,
        Err(e) => {
            em.stats.unreadable = true;
            em.error(
                Severity::Error,
                "read",
                "i30.open_failed",
                e.to_string(),
                None,
            )?;
            return Ok(em.stats);
        }
    };
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    let mut r = BufReader::with_capacity(1 << 16, f);
    let (mut vol, pairing) = Volume::pair(
        mft,
        &identity,
        ["i30.mft_ambiguous", "i30.mft_unreadable"],
        &mut em,
    )?;
    let mut n = Counts::default();
    let mut head = [0u8; 32];
    let got = read_up_to(&mut r, &mut head)?;
    let format = if got == head.len() && head.starts_with(MAGIC) {
        read_volume(&mut r, head, &mut vol, &mut em, &mut n)?;
        "folder indexes of a volume"
    } else {
        let mut whole = Vec::new();
        whole.extend_from_slice(&head[..got]);
        if is_index_root(&whole) {
            (&mut r).take(1 << 20).read_to_end(&mut whole)?;
            read_root(&whole, &mut vol, &mut em, &mut n)?;
            "$INDEX_ROOT of a folder"
        } else {
            let mut all = io::Cursor::new(whole).chain(r);
            let any = read_folder(&mut all, len, None, false, &mut vol, &mut em, &mut n)?;
            if !any {
                em.stats.unreadable = true;
                em.error(
                    Severity::Error,
                    "decode",
                    "i30.not_an_index",
                    if len == 0 {
                        "the file is empty".into()
                    } else {
                        "named like a folder index ($I30) but no INDX block and no index entry was found in it".into()
                    },
                    None,
                )?;
            }
            "$INDEX_ALLOCATION of a folder"
        }
    };
    em.stats.format = format.into();
    em.stats.records = n.listed + n.recovered;
    em.stats.ntfs = Some(Box::new(json!({
        "mft": pairing,
        "folders": n.folders,
        "blocks": n.blocks,
        "blocks_never_used": n.blocks_empty,
        "blocks_marked_unused": n.blocks_unused,
        "blocks_unreadable": n.blocks_unreadable,
        "blocks_torn": n.blocks_torn,
        "names_listed": n.listed,
        "names_recovered": n.recovered,
        "repeats_left_out": n.repeats,
        "listed_names_written": !(format == "folder indexes of a volume"),
        "recovered_by_mft_state": n.states,
        "paths_unresolved": n.unresolved,
    })));
    Ok(em.stats)
}

fn read_up_to(r: &mut impl Read, b: &mut [u8]) -> io::Result<usize> {
    let mut n = 0;
    while n < b.len() {
        match r.read(&mut b[n..])? {
            0 => break,
            k => n += k,
        }
    }
    Ok(n)
}

/// The file made from a disk image: every folder's index in turn.
fn read_volume<S: Sink>(
    r: &mut impl Read,
    mut head: [u8; 32],
    vol: &mut Volume,
    em: &mut Emitter<'_, S>,
    n: &mut Counts,
) -> io::Result<()> {
    loop {
        let folder = u64::from_le_bytes(head[16..24].try_into().expect("8 bytes"));
        let len = u64::from_le_bytes(head[24..].try_into().expect("8 bytes"));
        read_folder(
            &mut (&mut *r).take(len),
            len,
            Some(folder),
            true,
            vol,
            em,
            n,
        )?;
        let mut tail = [0u8; 8];
        let cut = read_up_to(r, &mut tail)? < tail.len();
        let read = u64::from_le_bytes(tail);
        if !cut && read < len {
            em.error(
                Severity::Error,
                "read",
                "i30.folder_unreadable",
                format!("the index of folder {folder} could be read only up to byte {read} of {len}; names in the rest of it are missing"),
                None,
            )?;
        }
        let got = read_up_to(r, &mut head)?;
        if got == 0 && !cut {
            return Ok(());
        }
        if got < head.len() || !head.starts_with(MAGIC) {
            return em.error(
                Severity::Error,
                "decode",
                "i30.volume_file_damaged",
                "the file made from the volume's folder indexes ends early or is not in order"
                    .into(),
                None,
            );
        }
    }
}

/// One folder's `$INDEX_ALLOCATION`, `len` bytes. Returns whether anything
/// in it was an index.
fn read_folder<S: Sink>(
    r: &mut impl Read,
    len: u64,
    folder: Option<u64>,
    volume_file: bool,
    vol: &mut Volume,
    em: &mut Emitter<'_, S>,
    n: &mut Counts,
) -> io::Result<bool> {
    let mut base = 0u64;
    let mut size = 0;
    let mut folder_ref: Option<FileRef> = folder.map(|entry| FileRef { entry, sequence: 0 });
    let mut any = false;
    n.folders += 1;
    while base < len {
        let mut part = Vec::new();
        (&mut *r).take(PART).read_to_end(&mut part)?;
        if part.is_empty() {
            break;
        }
        if size == 0 {
            size = block_size(&part);
        }
        if folder_ref.is_none() {
            folder_ref = guess_folder(&part, size);
        }
        any |= read_part(
            &mut part,
            base,
            size,
            &mut folder_ref,
            volume_file,
            vol,
            em,
            n,
        )?;
        base += part.len() as u64;
    }
    Ok(any)
}

/// The folder an exported index belongs to: the one most of its listed
/// names are in, or most of the left-over ones when nothing is listed.
fn guess_folder(part: &[u8], size: usize) -> Option<FileRef> {
    let mut listed: HashMap<FileRef, u64> = HashMap::new();
    let mut slack: HashMap<FileRef, u64> = HashMap::new();
    for b in part.chunks(size).take(256) {
        let k = read_block(&mut b.to_vec(), 0, None);
        for p in k.listed.iter().filter_map(|e| e.parent) {
            *listed.entry(p).or_default() += 1;
        }
        for p in k.slack.iter().filter_map(|e| e.parent) {
            *slack.entry(p).or_default() += 1;
        }
    }
    let most = |m: HashMap<FileRef, u64>| {
        m.into_iter()
            .max_by_key(|&(r, c)| (c, std::cmp::Reverse(r)))
            .map(|(r, _)| r)
    };
    most(listed).or_else(|| most(slack))
}

#[allow(clippy::too_many_arguments)] // called once
fn read_part<S: Sink>(
    part: &mut [u8],
    base: u64,
    size: usize,
    folder: &mut Option<FileRef>,
    volume_file: bool,
    vol: &mut Volume,
    em: &mut Emitter<'_, S>,
    n: &mut Counts,
) -> io::Result<bool> {
    let bitmap = folder.and_then(|f| vol.index_bitmap(f));
    let mut any = false;
    let mut listed: Vec<Found> = Vec::new();
    let mut other: Vec<Found> = Vec::new();
    let (mut torn, mut broken, mut bad) = (Vec::new(), Vec::new(), Vec::new());
    let part_len = part.len();
    for (i, b) in part.chunks_mut(size).enumerate() {
        let at = i * size;
        let short = b.len() < size;
        let k = read_block(b, at, folder.map(|f| f.entry));
        n.blocks += 1;
        if k.empty {
            n.blocks_empty += 1;
            continue;
        }
        any |= !k.unreadable || !k.slack.is_empty();
        if k.unreadable {
            n.blocks_unreadable += 1;
            bad.push(at);
        }
        if !k.torn.is_empty() {
            n.blocks_torn += 1;
            torn.push(at);
        }
        if let Some(o) = k.broken.filter(|_| !short) {
            broken.push(o);
        }
        let number = (base as usize + at) / size;
        let unused = !k.unreadable
            && bitmap.as_ref().is_some_and(|m| {
                m.get(number / 8)
                    .is_none_or(|x| x & (1 << (number % 8)) == 0)
            });
        if unused {
            n.blocks_unused += 1;
        }
        let found = |entry, place| Found {
            entry,
            place,
            torn: k.torn.clone(),
            copies: 1,
            still_listed: None,
        };
        for e in k.listed {
            if folder.is_some_and(|f| f.sequence == 0) {
                // the image reader gives the folder's record number only
                if let Some(p) = e
                    .parent
                    .filter(|p| Some(p.entry) == folder.map(|f| f.entry))
                {
                    *folder = Some(p);
                }
            }
            if unused {
                other.push(found(e, Place::UnusedBlock));
            } else {
                listed.push(found(e, Place::Index));
            }
        }
        for e in k.slack {
            let place = if k.unreadable {
                Place::DamagedBlock
            } else {
                Place::Slack
            };
            other.push(found(e, place));
        }
    }
    let which = match folder {
        Some(f) if volume_file => format!(" of folder {}", f.entry),
        _ => String::new(),
    };
    // Offsets in the file made from a volume say nothing about the evidence,
    // so the message names the folder and the place in its index.
    let first = |v: &[usize]| base + v[0] as u64;
    let place = |o: u64| (!volume_file).then_some(o);
    if !torn.is_empty() {
        em.error(
            Severity::Warning,
            "decode",
            "i30.block_torn",
            format!("{} block(s) of the index{which}, the first at byte {}, hold a sector that was not written with the rest (update sequence numbers differ); their names are still read and carry a note", torn.len(), first(&torn)),
            place(first(&torn)),
        )?;
    }
    if !broken.is_empty() {
        em.error(
            Severity::Error,
            "decode",
            "i30.entries_unreadable",
            format!("in {} block(s) of the index{which} the entries cannot be followed to their end, first at byte {}; the rest of each block is searched for names instead", broken.len(), first(&broken)),
            place(first(&broken)),
        )?;
    }
    if !bad.is_empty() && any {
        em.error(
            Severity::Error,
            "decode",
            "i30.block_unreadable",
            format!("{} block(s) of the index{which}, the first at byte {}, have no readable INDX header; they are searched for names", bad.len(), first(&bad)),
            place(first(&bad)),
        )?;
    }
    if !part_len.is_multiple_of(size) && any {
        em.error(
            Severity::Error,
            "decode",
            "i30.partial_block",
            format!("the index{which} ends inside a {size}-byte block ({} bytes of it are there); names in the missing part are lost", part_len % size),
            place(base + (part_len - part_len % size) as u64),
        )?;
    }
    // Left-over copies of what the index still lists say nothing new. The
    // names at the top of the index are in the folder's $MFT record.
    let top = folder.and_then(|f| vol.index_root(f));
    let in_top = || top.iter().flatten();
    let now: HashSet<u128> = listed
        .iter()
        .map(|f| &f.entry)
        .chain(in_top())
        .map(Entry::identity)
        .collect();
    let mut kept: Vec<Found> = Vec::new();
    let mut at: HashMap<u128, usize> = HashMap::new();
    for f in other {
        let id = f.entry.identity();
        if now.contains(&id) {
            n.repeats += 1;
            continue;
        }
        match at.get(&id) {
            Some(&i) => {
                n.repeats += 1;
                let copies = kept[i].copies + 1;
                // the copy that still has its references is the better one
                if (kept[i].entry.file.is_none() && f.entry.file.is_some())
                    || (kept[i].entry.parent.is_none() && f.entry.parent.is_some())
                {
                    kept[i] = f;
                }
                kept[i].copies = copies;
            }
            None => {
                at.insert(id, kept.len());
                kept.push(f);
            }
        }
    }
    n.listed += listed.len() as u64;
    n.recovered += kept.len() as u64;
    if base == 0 && (part_len as u64) < PART {
        let names: HashSet<&[u8]> = listed
            .iter()
            .map(|f| &f.entry)
            .chain(in_top())
            .map(|e| &e.raw_name[..])
            .collect();
        for f in &mut kept {
            // without the record, a name in no block may still be at the top
            f.still_listed = Some(names.contains(&f.entry.raw_name[..]))
                .filter(|&listed| listed || top.is_some());
        }
    }
    // In a volume's file the listed names are the files the $MFT already
    // gives; they are counted, not written again.
    if volume_file {
        listed.clear();
    }
    let mut all = listed;
    all.append(&mut kept);
    all.sort_by_key(|f| f.entry.offset);
    for f in all {
        write(&f, base, *folder, volume_file, vol, em, n)?;
    }
    Ok(any)
}

/// An exported `$INDEX_ROOT` value: a small folder's only node.
fn read_root<S: Sink>(
    b: &[u8],
    vol: &mut Volume,
    em: &mut Emitter<'_, S>,
    n: &mut Counts,
) -> io::Result<()> {
    n.folders = 1;
    n.blocks = 1;
    let folder = read_node(b, 0x10, None)
        .and_then(|k| k.listed.iter().chain(&k.slack).find_map(|e| e.parent));
    let Some(node) = read_node(b, 0x10, folder.map(|f| f.entry)) else {
        em.stats.unreadable = true;
        return em.error(
            Severity::Error,
            "decode",
            "i30.not_an_index",
            "an $INDEX_ROOT value whose node header cannot be read".into(),
            Some(0x10),
        );
    };
    if let Some(o) = node.broken {
        em.error(
            Severity::Error,
            "decode",
            "i30.entries_unreadable",
            format!("the entries cannot be followed to their end, at byte {o}; the rest is searched for names instead"),
            Some(o as u64),
        )?;
    }
    n.listed = node.listed.len() as u64;
    let now: HashSet<u128> = node.listed.iter().map(Entry::identity).collect();
    let names: HashSet<Vec<u8>> = node.listed.iter().map(|e| e.raw_name.clone()).collect();
    let listed = node.listed.into_iter().map(|e| (e, Place::Index));
    let slack = node.slack.into_iter().map(|e| (e, Place::Slack));
    for (entry, place) in listed.chain(slack) {
        if place == Place::Slack {
            if now.contains(&entry.identity()) {
                n.repeats += 1;
                continue;
            }
            n.recovered += 1;
        }
        let still_listed = (place == Place::Slack).then(|| names.contains(&entry.raw_name));
        let f = Found {
            entry,
            place,
            torn: Vec::new(),
            copies: 1,
            still_listed,
        };
        write(&f, 0, folder, false, vol, em, n)?;
    }
    Ok(())
}

fn write<S: Sink>(
    f: &Found,
    base: u64,
    folder: Option<FileRef>,
    volume_file: bool,
    vol: &mut Volume,
    em: &mut Emitter<'_, S>,
    n: &mut Counts,
) -> io::Result<()> {
    let e = &f.entry;
    let (name, lossy) = e.name();
    let parent = e.parent.or(folder);
    let state = match parent {
        Some(p) => vol.state(e.file, p, &name),
        None => NameState::Unknown,
    };
    if f.place != Place::Index {
        *n.states.entry(state.as_str()).or_default() += 1;
    }
    let mut notes = Vec::new();
    let mut body = Map::new();
    body.insert("found_in".into(), f.place.as_str().into());
    body.insert("mft_state".into(), state.as_str().into());
    if let Some(l) = f.still_listed {
        body.insert("name_still_listed".into(), l.into());
    }
    match parent {
        Some(p) => {
            let r = vol.path(p, &name);
            if r.1 != "resolved" {
                n.unresolved += 1;
            }
            put_path(&mut body, "", p, &name, &r);
            notes.extend(path_note(&r));
        }
        None => {
            n.unresolved += 1;
            body.insert("path".into(), format!("<unresolved>\\{name}").into());
            body.insert("path_status".into(), "no_parent_reference".into());
        }
    }
    body.insert("name".into(), name.into());
    if lossy {
        body.insert(
            "name_utf16le_hex".into(),
            crate::discover::hex(&e.raw_name).into(),
        );
        notes.push("the name holds invalid UTF-16; unpaired surrogates are shown as U+FFFD".into());
    }
    body.insert("namespace".into(), namespace_str(e.namespace).into());
    if let Some(r) = e.file {
        body.insert("file".into(), r.json());
    } else {
        notes.push(
            "the start of this entry was overwritten, so the file's reference is lost".into(),
        );
    }
    if let Some(p) = parent {
        body.insert("parent".into(), p.json());
    }
    if e.parent.is_none() {
        notes.push("the folder's reference was overwritten too; the folder is the one this index belongs to".into());
    }
    body.insert("is_directory".into(), e.is_folder().into());
    body.insert("file_attributes".into(), e.attributes.into());
    body.insert("logical_size".into(), e.size.into());
    body.insert("allocated_size".into(), e.allocated.into());
    if f.copies > 1 {
        body.insert("copies".into(), f.copies.into());
    }
    if !f.torn.is_empty() {
        notes.push("a sector of this index block was not written with the rest; bytes of this entry may be from an earlier write".into());
    }
    let mut loc = Map::new();
    let offset = base + e.offset as u64;
    if volume_file {
        if let Some(p) = folder {
            loc.insert("folder_entry".into(), p.entry.into());
        }
        loc.insert("index_offset".into(), offset.into());
    } else {
        loc.insert("file_offset".into(), offset.into());
    }
    for (raw, macb, names) in macb_groups(e.times) {
        let mut b = body.clone();
        b.insert("macb".into(), macb.into());
        b.insert("timestamps".into(), json!(names));
        em.event(
            time_from_filetime(raw, "$FILE_NAME in a folder index"),
            loc.clone(),
            f.place.as_str(),
            Value::Object(b),
            notes.clone(),
        )?;
    }
    Ok(())
}

/// The export row: worded like the `$MFT`'s.
pub fn row(v: &Value, row: &mut Row) {
    row.source_short = "FILE";
    row.descriptions = crate::export::row::macb_descriptions(v);
    row.inode = v["file"]["entry"].as_u64();
    row.size = v["logical_size"].as_u64();
    row.source_long = "NTFS folder index".into();
    let found = match v["found_in"].as_str().unwrap_or("") {
        "index" => "listed",
        "slack" => "recovered from unused space",
        "unused_block" => "recovered from an unused block",
        _ => "recovered from a damaged block",
    };
    let path = v["path"].as_str().unwrap_or("");
    let file = crate::export::row::reference(&v["file"]).unwrap_or_else(|| "unknown".into());
    let state = v["mft_state"].as_str().unwrap_or("");
    row.short = format!("{path} {file} $I30 {found}");
    row.desc = format!(
        "{path} File reference: {file} Folder index entry {found} State in the $MFT: {state}"
    );
    if let Some(p) = crate::export::row::reference(&v["parent"]) {
        row.desc.push_str(&format!(" Parent file reference: {p}"));
    }
    row.label = format!("{path} ($I30, {found})");
    if let Some(o) = v.as_object() {
        crate::export::row::flatten("", o, &[], &mut row.extra);
    }
}
