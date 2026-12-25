//! The NTFS transaction log (`$LogFile`): what was done to files in the last
//! minutes to days before the copy was made, whatever has become of the
//! files since.
//!
//! NTFS writes every change of its own structures to this log before it
//! makes it, with the bytes to redo and to undo it. The `sootmark-ntfslog`
//! crate reads the records; this module groups them into the transactions
//! they belong to and says what each transaction did to a file: created,
//! deleted, renamed or moved it, gave it another name, or changed its times.
//!
//! A log record has no time of its own. The change journal's record that
//! NTFS wrote in the same transaction does, so that is the event's time
//! where there is one; otherwise a time the transaction itself wrote into
//! the file's record; otherwise none, with the nearest times before and
//! after it in the log. `time.field` says which.
//!
//! The change journal records in the log are compared with the collected
//! `$J` of the same volume, and those it does not hold are written as events.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;

use ntfslog::{Body, FileName, Namespace, Operation, Options, ProblemKind, StandardTimes};
use serde_json::{json, Map, Value};
use sootmark_common::time::Ts;

use super::{decoded_name, path_note, put_path, FileRef, Volume};
use crate::artifacts::{Emitter, Stats};
use crate::evtx_source::Sink;
use crate::export::row::Row;
use crate::mft_source::{PathStatus, Resolved};
use crate::model::{Severity, SourceRef};
use crate::timefmt::{format_ticks, TimeField, FILETIME_UNIX_DIFF_TICKS};
use crate::usn_source::MftChoice;

/// The largest log read. Windows makes a log of 64 MB on most volumes, and
/// the decoder holds all of it in memory.
pub const MAX_BYTES: u64 = 512 << 20;

const BY_USN: &str = "TimeStamp of the USN record in the same transaction";
const BY_CREATION: &str = "$STANDARD_INFORMATION entry modified time in the new file record";
const BY_CHANGE: &str = "$STANDARD_INFORMATION entry modified time written by the transaction";
const BY_ACCESS: &str = "$STANDARD_INFORMATION accessed time written by the transaction";
const BY_ITSELF: &str = "USN record TimeStamp";

/// `$LogFile`, with `%24` for `$` or not.
pub fn has_log_name(rel: &str) -> bool {
    decoded_name(rel) == "$logfile"
}

/// A restart page at the start: `RSTR` (or `CHKD`, once chkdsk has been
/// there) with page sizes NTFS uses.
pub fn has_log_head(p: &Path) -> bool {
    let mut b = [0u8; 0x20];
    let read = File::open(p).and_then(|mut f| f.read_exact(&mut b));
    let size = |at: usize| u32::from_le_bytes(b[at..at + 4].try_into().expect("4 bytes"));
    let ok = |n: u32| n.is_power_of_two() && (512..=65536).contains(&n);
    read.is_ok()
        && (b.starts_with(b"RSTR") || b.starts_with(b"CHKD"))
        && ok(size(16))
        && ok(size(20))
}

fn ticks(t: Ts) -> Option<i64> {
    t.ticks()?.checked_add(FILETIME_UNIX_DIFF_TICKS)
}

fn text(t: Option<i64>) -> Value {
    t.and_then(format_ticks).map_or(Value::Null, Value::String)
}

fn file_ref(r: ntfslog::Reference) -> FileRef {
    FileRef::from_raw(r.raw())
}

/// One name of a file, as an index entry or `$FILE_NAME` attribute gives it.
#[derive(Clone)]
struct Name {
    parent: FileRef,
    text: String,
    escaped: bool,
    namespace: Namespace,
    attributes: u32,
    size: u64,
    times: [Option<i64>; 4],
}

impl Name {
    fn of(n: &FileName) -> Name {
        Name {
            parent: file_ref(n.parent),
            text: n.name.clone(),
            escaped: n.name_escaped,
            namespace: n.namespace,
            attributes: n.attributes,
            size: n.size,
            times: [n.created, n.modified, n.changed, n.accessed].map(ticks),
        }
    }

    fn same(&self, o: &Name) -> bool {
        self.parent == o.parent && self.text == o.text && self.namespace == o.namespace
    }

    /// The Win32 name first, the 8.3 one last.
    fn rank(&self) -> u8 {
        match self.namespace {
            Namespace::Win32 | Namespace::Win32AndDos => 0,
            Namespace::Posix => 1,
            Namespace::Dos => 2,
            Namespace::Other(_) => 3,
        }
    }
}

fn namespace(n: Namespace) -> &'static str {
    match n {
        Namespace::Posix => "POSIX",
        Namespace::Win32 => "Win32",
        Namespace::Dos => "DOS",
        Namespace::Win32AndDos => "Win32AndDos",
        Namespace::Other(_) => "unknown",
    }
}

fn primary(names: &[Name]) -> Option<&Name> {
    names.iter().min_by_key(|n| n.rank())
}

/// Flag of an index entry that has a block of entries below it.
const HAS_SUBNODE: u8 = 0x01;

/// Where the first attribute of a record is, which is the file's
/// `$STANDARD_INFORMATION`: in records of 1024 and 4096 bytes, and in the
/// format of Windows 2000.
const FIRST_ATTRIBUTE: [u16; 4] = [0x30, 0x38, 0x40, 0x48];

/// NTFS logs only the bytes of a value that change, so the first time can
/// lack its lowest bytes. With this many missing at most (6.6 ms) it is still
/// given, as the start of that span.
const MISSING_BYTES: usize = 2;

/// The times in `data`, written at `at` of a `$STANDARD_INFORMATION`
/// attribute, when all of them are plausible.
fn standard_times(data: &[u8], at: u16) -> Option<StandardTimes> {
    const HEADER: usize = 0x18;
    let at = usize::from(at).checked_sub(HEADER)?;
    let (first, missing) = (at / 8, at % 8);
    let mut times = [None; 4];
    let mut from = 0;
    for (i, t) in times.iter_mut().enumerate().skip(first) {
        let missing = if i == first { missing } else { 0 };
        let Some(bytes) = data.get(from..from + 8 - missing) else {
            break;
        };
        from += 8 - missing;
        if missing > MISSING_BYTES {
            continue;
        }
        let mut raw = [0; 8];
        raw[missing..].copy_from_slice(bytes);
        let time = Ts::from_filetime(u64::from_le_bytes(raw));
        if !time.year_within(1980, 2200) {
            return None;
        }
        *t = Some(time);
    }
    let [created, modified, changed, accessed] = times;
    times.iter().any(Option::is_some).then(|| {
        let mut t = StandardTimes::default();
        (t.created, t.modified, t.changed, t.accessed) = (created, modified, changed, accessed);
        t
    })
}

/// What one transaction did to one file.
#[derive(Default)]
struct FileChange {
    sequence: Option<u16>,
    created: bool,
    deleted: bool,
    /// A record was taken for a new file, but nothing written into it yet.
    allocated: bool,
    /// `$FILE_NAME` attributes added and removed.
    added: Vec<Name>,
    removed: Vec<Name>,
    /// Folder index entries added and removed.
    index_added: Vec<Name>,
    index_removed: Vec<Name>,
    /// Index entries added above others. A new name always goes into a block
    /// at the bottom of the index; one is put higher only when NTFS splits
    /// a full block or fills the place of a deleted entry.
    index_moved: Vec<Name>,
    /// Times the new file record was written with.
    record_times: Option<StandardTimes>,
    /// `$STANDARD_INFORMATION` time updates: record index, old, new.
    times: Vec<(usize, Option<StandardTimes>, StandardTimes)>,
    /// The records that say so.
    records: Vec<usize>,
}

/// A transaction: the records of one entry of the transaction table, from
/// its first to the one that forgets it.
#[derive(Default)]
struct Transaction {
    records: Vec<usize>,
    /// The first record says it has none before it.
    start_seen: bool,
    end_seen: bool,
}

struct Usn {
    record: usize,
    usn: u64,
    time: Option<i64>,
    file: FileRef,
    parent: FileRef,
    name: String,
    escaped: bool,
    reasons: Vec<&'static str>,
    attributes: u32,
}

struct Log<'a> {
    records: &'a [ntfslog::LogRecord],
    /// Which unbroken run of records each belongs to.
    run: Vec<u32>,
}

impl Log<'_> {
    /// Records are in the order of their numbers, but only within an unbroken
    /// run of them is that the order they were written in for certain: the
    /// buffer pages keep records of earlier passes, and Windows starts the
    /// numbers again when it makes the log new, over old pages.
    fn new(records: &[ntfslog::LogRecord], log_size: u64) -> Log<'_> {
        /// A record's header and fixed fields, and up to a page's header
        /// and unused end before the next one.
        const BETWEEN: u64 = 0x30 + 0x40 + 0x40 + 0x30 + 512;
        /// Where the circular area begins at the latest, and a page more.
        const START: u64 = 35 * 4096;
        // A number holds the record's place in the log, so numbers jump
        // when writing goes on at the start of the circular area.
        let pass = log_size.next_power_of_two() / 8;
        let mut run = Vec::with_capacity(records.len());
        let (mut n, mut end) = (0u32, u64::MAX);
        let mut before: Option<&ntfslog::LogRecord> = None;
        for r in records {
            let around = before.is_some_and(|b| {
                r.offset < START && b.offset + 8 * (end - b.lsn) > log_size && r.lsn - b.lsn <= pass
            });
            if r.lsn > end && !around {
                n += 1;
            }
            before = Some(r);
            run.push(n);
            let data = match &r.body {
                Body::Update(u) => {
                    (u.redo_data.len() + u.undo_data.len() + 8 * u.lcns.len()) as u64
                }
                Body::Checkpoint(_) => 0,
                Body::Other { .. } => 4096,
            };
            // every page the data runs over has a header of its own
            end = r.lsn + (data + data / 4096 * 0x80 + BETWEEN) / 8;
        }
        Log { records, run }
    }

    fn update(&self, i: usize) -> Option<&ntfslog::Update> {
        self.records[i].update()
    }

    /// The change journal records an update writes into `$J`: data that is
    /// whole USN records to the last byte. The target attribute is not
    /// asked, because the log may start after `$J` was opened, and after a
    /// gap the table that names it is another one.
    fn usn_records(&self, i: usize) -> Vec<Usn> {
        let Some(u) = self.update(i) else {
            return Vec::new();
        };
        if u.redo != Operation::UpdateNonresidentValue || u.redo_data.len() < 60 {
            return Vec::new();
        }
        let mut out = Vec::new();
        for e in usn::read(io::Cursor::new(&u.redo_data)) {
            match e {
                Ok(usn::Entry::Record(r)) if r.file.is_ntfs() && r.parent.is_ntfs() => {
                    out.push(Usn {
                        record: i,
                        usn: r.usn,
                        time: ticks(r.time),
                        file: FileRef {
                            entry: r.file.entry(),
                            sequence: r.file.sequence(),
                        },
                        parent: FileRef {
                            entry: r.parent.entry(),
                            sequence: r.parent.sequence(),
                        },
                        name: r.name,
                        escaped: r.name_escaped,
                        reasons: r.reasons.names().collect(),
                        attributes: r.attributes.bits(),
                    });
                }
                Ok(usn::Entry::Ranges(_)) => {}
                _ => return Vec::new(),
            }
        }
        out
    }

    /// The records in transactions, in the order the transactions end.
    fn transactions(&self) -> Vec<Transaction> {
        let mut open: BTreeMap<u32, Transaction> = BTreeMap::new();
        let mut out = Vec::new();
        for (i, r) in self.records.iter().enumerate() {
            let Some(u) = r.update() else { continue };
            // checkpoint records are not part of a transaction
            if matches!(
                u.redo,
                Operation::OpenAttributeTableDump
                    | Operation::AttributeNamesDump
                    | Operation::DirtyPageTableDump
                    | Operation::TransactionTableDump
            ) {
                continue;
            }
            // The number of a transaction is used again after its end, and
            // the log has gaps (its buffer pages keep records of earlier
            // passes): a record belongs to the open transaction of its
            // number only if it names that one's last record as its
            // predecessor.
            let id = r.transaction_id;
            let follows = |t: &Transaction| {
                let last = *t.records.last().expect("never empty");
                r.previous_lsn == self.records[last].lsn
            };
            if open.get(&id).is_some_and(|t| !follows(t)) {
                out.extend(open.remove(&id));
            }
            let t = open.entry(id).or_insert_with(|| Transaction {
                start_seen: r.previous_lsn == 0,
                ..Default::default()
            });
            t.records.push(i);
            if u.redo == Operation::ForgetTransaction {
                let mut t = open.remove(&id).expect("just added");
                t.end_seen = true;
                out.push(t);
            }
        }
        out.extend(open.into_values());
        out.sort_by_key(|t| t.records[0]);
        out
    }

    /// What a transaction did, by file record number.
    fn changes(&self, t: &Transaction) -> BTreeMap<u64, FileChange> {
        let mut by_file: BTreeMap<u64, FileChange> = BTreeMap::new();
        // which file a name belongs to, from the folder index entries: an
        // attribute may be in an extension record, whose number says nothing
        let mut owners: Vec<(Name, FileRef)> = Vec::new();
        for &i in &t.records {
            let Some(u) = self.update(i) else { continue };
            for n in u.redo_names.iter().chain(&u.undo_names) {
                if let Some(f) = n.file {
                    owners.push((Name::of(n), file_ref(f)));
                }
            }
        }
        fn touch(
            by_file: &mut BTreeMap<u64, FileChange>,
            i: usize,
            entry: u64,
            sequence: Option<u16>,
        ) -> &mut FileChange {
            let c = by_file.entry(entry).or_default();
            if let Some(s) = sequence {
                c.sequence = Some(s);
            }
            if c.records.last() != Some(&i) {
                c.records.push(i);
            }
            c
        }
        let owner = |n: &Name, record: Option<u64>| {
            owners
                .iter()
                .find(|(o, f)| o.same(n) && record == Some(f.entry))
                .or_else(|| owners.iter().find(|(o, _)| o.same(n)))
                .map(|(_, f)| (f.entry, Some(f.sequence)))
                .or(record.map(|r| (r, None)))
        };
        for &i in &t.records {
            let Some(u) = self.update(i) else { continue };
            match u.redo {
                Operation::InitializeFileRecordSegment => {
                    // $MFT growth writes blank records, and a file with many
                    // attributes gets extension records; neither has a name
                    let Some(entry) = u.mft_record.filter(|_| !u.redo_names.is_empty()) else {
                        continue;
                    };
                    let sequence = u.redo_names[0].file.map(|f| f.sequence());
                    let c = touch(&mut by_file, i, entry, sequence);
                    c.created = true;
                    c.record_times = u.redo_times;
                    c.added.extend(u.redo_names.iter().map(Name::of));
                }
                Operation::DeallocateFileRecordSegment => {
                    if let Some(entry) = u.mft_record {
                        let c = touch(&mut by_file, i, entry, None);
                        c.deleted = true;
                        c.removed.extend(u.undo_names.iter().map(Name::of));
                    }
                }
                Operation::CreateAttribute => {
                    for n in u.redo_names.iter().map(Name::of) {
                        if let Some((entry, seq)) = owner(&n, u.mft_record) {
                            touch(&mut by_file, i, entry, seq).added.push(n);
                        }
                    }
                }
                Operation::DeleteAttribute => {
                    for n in u.undo_names.iter().map(Name::of) {
                        if let Some((entry, seq)) = owner(&n, u.mft_record) {
                            touch(&mut by_file, i, entry, seq).removed.push(n);
                        }
                    }
                }
                Operation::AddIndexEntryRoot | Operation::AddIndexEntryAllocation => {
                    let above = u.redo_data.get(12).is_some_and(|f| f & HAS_SUBNODE != 0);
                    for n in &u.redo_names {
                        if let Some(f) = n.file {
                            let c = touch(&mut by_file, i, f.entry(), Some(f.sequence()));
                            match above {
                                true => c.index_moved.push(Name::of(n)),
                                false => c.index_added.push(Name::of(n)),
                            }
                        }
                    }
                }
                Operation::DeleteIndexEntryRoot | Operation::DeleteIndexEntryAllocation => {
                    for n in &u.undo_names {
                        if let Some(f) = n.file {
                            touch(&mut by_file, i, f.entry(), Some(f.sequence()))
                                .index_removed
                                .push(Name::of(n));
                        }
                    }
                }
                Operation::UpdateResidentValue => {
                    if !FIRST_ATTRIBUTE.contains(&u.record_offset) {
                        continue;
                    }
                    let times = |data| standard_times(data, u.attribute_offset);
                    if let (Some(new), Some(entry)) = (times(&u.redo_data), u.mft_record) {
                        touch(&mut by_file, i, entry, None).times.push((
                            i,
                            times(&u.undo_data),
                            new,
                        ));
                    }
                }
                Operation::Noop if u.undo == Operation::DeallocateFileRecordSegment => {
                    if let Some(entry) = u.mft_record {
                        by_file.entry(entry).or_default().allocated = true;
                    }
                }
                _ => {}
            }
        }
        by_file.retain(|_, c| !c.records.is_empty());
        by_file
    }

    /// The transaction was undone, at least in part: compensation records
    /// that do more than end it.
    fn rolled_back(&self, t: &Transaction) -> bool {
        t.records.iter().any(|&i| {
            self.update(i).is_some_and(|u| {
                u.undo == Operation::CompensationLogRecord
                    && !matches!(
                        u.redo,
                        Operation::ForgetTransaction
                            | Operation::CommitTransaction
                            | Operation::PrepareTransaction
                            | Operation::EndTopLevelAction
                            | Operation::Noop
                    )
            })
        })
    }
}

/// Names on both sides cancel out: an index entry that only moved, or a
/// change that was undone.
fn cancel(added: &mut Vec<Name>, removed: &mut Vec<Name>) {
    added.retain(|a| match removed.iter().position(|r| r.same(a)) {
        Some(i) => {
            removed.remove(i);
            false
        }
        None => true,
    });
}

/// What is known, over the whole log, about which file a record number held
/// and what it was called.
#[derive(Default)]
struct History {
    run: Vec<u32>,
    /// Record number: where in the log a new file was written into it.
    created: HashMap<u64, Vec<(usize, u16)>>,
    /// Record number: every reference to it with a sequence number.
    seen: HashMap<u64, Vec<(usize, u16)>>,
    /// Names given and taken away, in log order.
    named: HashMap<FileRef, Vec<(usize, bool, FileRef, String)>>,
}

impl History {
    /// The sequence number record `entry` had at log record `i`, from the
    /// same unbroken run of records: that of the last file written into it
    /// before, or the one before the next file written into it, or that of
    /// any reference to it.
    fn sequence(&self, entry: u64, i: usize) -> Option<u16> {
        let here = |v: Option<&Vec<(usize, u16)>>| -> Vec<(usize, u16)> {
            v.into_iter()
                .flatten()
                .filter(|(at, _)| self.run[*at] == self.run[i])
                .copied()
                .collect()
        };
        let created = here(self.created.get(&entry));
        if let Some(&(_, s)) = created.iter().rev().find(|(at, _)| *at <= i) {
            return Some(s);
        }
        if let Some(&(_, s)) = created.first() {
            return Some(match s {
                0 | 1 => u16::MAX,
                s => s - 1,
            });
        }
        here(self.seen.get(&entry)).first().map(|x| x.1)
    }

    /// What `file` was called at log record `i`, as far as the log says: the
    /// next name taken from it, else the last one given to it.
    fn name(&self, file: FileRef, i: usize) -> Option<(FileRef, String)> {
        let v = self.named.get(&file)?;
        v.iter()
            .find(|(at, given, ..)| *at > i && !given)
            .or_else(|| v.iter().rev().find(|(at, given, ..)| *at <= i && *given))
            .or_else(|| v.first())
            .map(|(_, _, p, n)| (*p, n.clone()))
    }

    /// `name` in the folder `parent`: from the `$MFT`, or, for a folder the
    /// `$MFT` no longer has, from the names in the log.
    fn path(
        &self,
        vol: &mut Volume,
        parent: FileRef,
        name: &str,
        i: usize,
    ) -> (Option<Resolved>, &'static str) {
        let first = vol.path(parent, name);
        if matches!(first.1, "resolved" | "loop" | "too_deep") {
            return first;
        }
        let (mut folder, mut tail) = (parent, name.to_string());
        let mut seen = HashSet::new();
        while seen.insert(folder) && seen.len() < 256 {
            let Some((up, n)) = self.name(folder, i) else {
                break;
            };
            tail = format!("{n}\\{tail}");
            let r = vol.path(up, &tail);
            if r.1 == "resolved" {
                return (r.0, "resolved_with_log");
            }
            if up.entry == 5 {
                // the root folder's own number never changes
                return (
                    Some(Resolved {
                        path: format!("\\{tail}"),
                        status: PathStatus::Resolved,
                        lossy: false,
                    }),
                    "resolved_with_log",
                );
            }
            folder = up;
        }
        first
    }
}

/// The collected `$J`, to look records up in by their number.
struct Journal {
    f: File,
    len: u64,
    /// What a record's number and its place in the file differ by: nothing
    /// in a whole `$J`, a constant when the collector left out its start.
    shift: Option<u64>,
}

impl Journal {
    fn open(p: &Path) -> io::Result<Journal> {
        let f = File::open(p)?;
        let len = f.metadata()?.len();
        Ok(Journal {
            f,
            len,
            shift: None,
        })
    }

    fn number_at(&mut self, at: u64) -> Option<u64> {
        if at.checked_add(60)? > self.len {
            return None;
        }
        let mut b = [0u8; 48];
        self.f.seek(SeekFrom::Start(at)).ok()?;
        self.f.read_exact(&mut b).ok()?;
        let q = |i: usize| u64::from_le_bytes(b[i..i + 8].try_into().expect("8 bytes"));
        match (u16::from_le_bytes([b[4], b[5]]), &b[..4]) {
            (_, [0, 0, 0, 0]) => None,
            (2, _) => Some(q(24)),
            (3, _) => Some(q(40)),
            _ => None,
        }
    }

    fn has(&mut self, usn: u64) -> bool {
        if self.number_at(usn) == Some(usn) {
            return true;
        }
        if self.shift.is_none() {
            let _ = self.f.seek(SeekFrom::Start(0));
            let first = usn::read(io::BufReader::with_capacity(1 << 16, &self.f))
                .filter_map(Result::ok)
                .find_map(|e| match e {
                    usn::Entry::Record(r) => Some(r.usn.wrapping_sub(r.offset)),
                    usn::Entry::Ranges(r) => Some(r.usn.wrapping_sub(r.offset)),
                    usn::Entry::Problem(_) => None,
                });
            self.shift = Some(first.unwrap_or(0));
        }
        let at = usn.wrapping_sub(self.shift.unwrap_or(0));
        self.number_at(at) == Some(usn)
    }
}

/// Decode `path`. `mft` and `identity` as for a USN journal; `journal` is
/// the collected `$J` of the same volume (its relative path and file).
pub fn process<S: Sink>(
    path: &Path,
    src: &SourceRef,
    mft: &MftChoice,
    identity: Option<(String, String)>,
    journal: Option<(&str, &Path)>,
    sink: &mut S,
) -> io::Result<Stats> {
    let mut em = Emitter::new(src, sink);
    let mut data = Vec::new();
    let read = File::open(path).and_then(|f| {
        let len = f.metadata()?.len();
        if len > MAX_BYTES {
            return Ok(Some(len));
        }
        f.take(MAX_BYTES).read_to_end(&mut data).map(|_| None)
    });
    let bad = match read {
        Ok(None) => None,
        Ok(Some(len)) => Some((
            "read.too_large",
            format!("{len} bytes: larger than the {MAX_BYTES}-byte limit for a $LogFile; not read"),
        )),
        Err(e) => Some(("logfile.open_failed", e.to_string())),
    };
    if let Some((code, why)) = bad {
        em.stats.unreadable = true;
        em.error(Severity::Error, "read", code, why, None)?;
        return Ok(em.stats);
    }
    let (mut vol, pairing) = Volume::pair(
        mft,
        &identity,
        ["logfile.mft_ambiguous", "logfile.mft_unreadable"],
        &mut em,
    )?;
    let parsed = ntfslog::parse_with(
        &data,
        &Options {
            cluster_size: None,
            record_size: vol.record_size(),
        },
    );
    let log_size = data.len() as u64;
    drop(data);
    if parsed.records.is_empty() && (log_size == 0 || !parsed.is_unused()) {
        em.stats.unreadable = parsed.restart_pages.is_empty();
        em.error(
            Severity::Error,
            "decode",
            if em.stats.unreadable {
                "logfile.not_a_log"
            } else {
                "logfile.no_records"
            },
            match log_size {
                0 => "the file is empty".into(),
                _ => "no log record could be read".into(),
            },
            None,
        )?;
    }
    report_problems(&parsed.problems, &mut em)?;
    let log = Log::new(&parsed.records, log_size);

    // ---- the change journal records in the log ----
    let mut usns: Vec<Usn> = (0..log.records.len())
        .flat_map(|i| log.usn_records(i))
        .collect();
    // a page can be in the log twice
    let mut once = HashSet::new();
    usns.retain(|u| once.insert((u.record, u.usn)));
    let mut usn_of: HashMap<usize, Vec<usize>> = HashMap::new();
    for (k, u) in usns.iter().enumerate() {
        usn_of.entry(u.record).or_default().push(k);
    }

    // ---- transactions, and what they say about record numbers and names ----
    let transactions = log.transactions();
    let changes: Vec<BTreeMap<u64, FileChange>> =
        transactions.iter().map(|t| log.changes(t)).collect();
    let mut history = History {
        run: log.run.clone(),
        ..History::default()
    };
    for (i, r) in log.records.iter().enumerate() {
        let Some(u) = r.update() else { continue };
        for (names, given) in [(&u.undo_names, false), (&u.redo_names, true)] {
            for n in names {
                let Some(f) = n.file.map(file_ref) else {
                    continue;
                };
                history
                    .seen
                    .entry(f.entry)
                    .or_default()
                    .push((i, f.sequence));
                if u.redo == Operation::InitializeFileRecordSegment && given {
                    let v = history.created.entry(f.entry).or_default();
                    if v.last() != Some(&(i, f.sequence)) {
                        v.push((i, f.sequence));
                    }
                }
                if n.namespace != Namespace::Dos {
                    history.named.entry(f).or_default().push((
                        i,
                        given,
                        file_ref(n.parent),
                        n.name.clone(),
                    ));
                }
            }
        }
    }
    for u in &usns {
        for (f, i) in [(u.file, u.record), (u.parent, u.record)] {
            history
                .seen
                .entry(f.entry)
                .or_default()
                .push((i, f.sequence));
        }
    }

    // ---- events ----
    let mut ops: Vec<Op> = Vec::new();
    let mut n = Counts::default();
    for (t, by_file) in transactions.iter().zip(changes) {
        let whole = t.start_seen && t.end_seen;
        n.transactions += 1;
        n.transactions_incomplete += u64::from(!whole);
        let rolled_back = log.rolled_back(t);
        n.transactions_rolled_back += u64::from(rolled_back);
        let in_transaction: Vec<&Usn> = t
            .records
            .iter()
            .filter_map(|i| usn_of.get(i))
            .flatten()
            .map(|&k| &usns[k])
            .collect();
        for (entry, c) in by_file {
            describe(
                entry,
                c,
                &in_transaction,
                Tx {
                    whole,
                    rolled_back,
                    id: log.records[t.records[0]].transaction_id,
                },
                &mut ops,
                &mut n,
            );
        }
    }
    // ---- which journal records the collected $J does not have ----
    let mut in_journal = 0u64;
    let journal_meta = match journal {
        None => json!({"status": "none"}),
        Some((rel, p)) => match Journal::open(p) {
            Ok(mut j) => {
                usns.retain(|u| {
                    let has = j.has(u.usn);
                    in_journal += u64::from(has);
                    !has
                });
                json!({"status": "compared", "relative_path": rel})
            }
            Err(e) => {
                em.error(
                    Severity::Warning,
                    "decode",
                    "logfile.journal_unreadable",
                    format!("the collected change journal {rel} cannot be read, so every journal record in the log is written: {e}"),
                    None,
                )?;
                json!({"status": "unreadable", "relative_path": rel})
            }
        },
    };
    let usn_total = in_journal + usns.len() as u64;
    ops.extend(usns.into_iter().map(Op::from_usn));
    ops.sort_by_key(|o| (o.record, o.entry));
    write(&ops, &log, &history, &mut vol, &mut em, &mut n)?;

    let restart = parsed.restart();
    em.stats.format = match restart {
        Some(r) => format!("$LogFile version {}", r.version),
        None if parsed.is_unused() => "$LogFile, never written".into(),
        None => "$LogFile, no readable restart page".into(),
    };
    em.stats.records = parsed.records.len() as u64;
    let mut by_op: BTreeMap<String, u64> = BTreeMap::new();
    for r in &parsed.records {
        let k = match &r.body {
            Body::Update(u) => u.redo.to_string(),
            Body::Checkpoint(_) => "checkpoint".into(),
            Body::Other { .. } => "other".into(),
        };
        *by_op.entry(k).or_default() += 1;
    }
    em.stats.ntfs = Some(Box::new(json!({
        "mft": pairing,
        "journal": journal_meta,
        "cleanly_dismounted": restart.map(|r| r.area.is_clean()),
        "cluster_size": parsed.cluster_size,
        "cluster_size_from": format!("{:?}", parsed.cluster_size_source).to_lowercase(),
        "first_lsn": parsed.records.first().map(|r| r.lsn),
        "last_lsn": parsed.records.last().map(|r| r.lsn),
        "records_by_operation": by_op,
        "unbroken_runs_of_records": log.run.last().map_or(0, |n| n + 1),
        "transactions": n.transactions,
        "transactions_incomplete": n.transactions_incomplete,
        "transactions_rolled_back": n.transactions_rolled_back,
        "index_entries_moved": n.moved,
        "time_updates_without_change": n.times_same,
        "usn_records": usn_total,
        "usn_records_also_in_journal": in_journal,
        "times_from": n.times_from,
        "paths_unresolved": n.unresolved,
    })));
    Ok(em.stats)
}

fn report_problems<S: Sink>(
    problems: &[ntfslog::Problem],
    em: &mut Emitter<'_, S>,
) -> io::Result<()> {
    // damage can hit thousands of pages: one line per kind
    let mut by_kind: BTreeMap<(&'static str, &'static str), (u64, u64)> = BTreeMap::new();
    for p in problems {
        let k = match p.kind {
            ProblemKind::BadRestartPage => ("logfile.restart_page_unreadable", "restart page(s) cannot be read; the other copy is used where it can be"),
            ProblemKind::NoRestartPage => ("logfile.no_restart_page", "no restart page can be read; records are looked for with the usual layout (4096-byte pages)"),
            ProblemKind::UnknownPage => ("logfile.page_unreadable", "page(s) are neither log pages nor unused"),
            ProblemKind::DamagedPage => ("logfile.page_damaged", "page(s) have an update sequence array that does not fit"),
            ProblemKind::TornPage { .. } => ("logfile.page_torn", "page(s) were only partly written (update sequence numbers differ); their records are lost"),
            ProblemKind::PartialPage => ("logfile.partial_page", "the log ends inside a page (cut off?)"),
            ProblemKind::RecordCutShort { .. } => ("logfile.record_cut_short", "record(s) continue on a page that was overwritten or cannot be read; what is there is used"),
        };
        let e = by_kind.entry(k).or_insert((0, p.offset));
        e.0 += 1;
    }
    for ((code, what), (count, first)) in by_kind {
        // the oldest record's page is normally half overwritten
        let severity = match code {
            "logfile.record_cut_short" | "logfile.restart_page_unreadable" => Severity::Warning,
            _ => Severity::Error,
        };
        em.error(
            severity,
            "decode",
            code,
            format!("{count} in the log, the first at byte {first}: {what}"),
            Some(first),
        )?;
    }
    Ok(())
}

#[derive(Default)]
struct Counts {
    transactions: u64,
    transactions_incomplete: u64,
    transactions_rolled_back: u64,
    moved: u64,
    times_same: u64,
    unresolved: u64,
    times_from: BTreeMap<&'static str, u64>,
}

#[derive(Clone, Copy)]
struct Tx {
    whole: bool,
    rolled_back: bool,
    id: u32,
}

/// One event to be written.
struct Op {
    kind: &'static str,
    /// The first record that says so (its index), and all of them.
    record: usize,
    records: Vec<usize>,
    entry: u64,
    sequence: Option<u16>,
    names: Vec<Name>,
    old_names: Vec<Name>,
    time: Option<(i64, &'static str)>,
    /// `$STANDARD_INFORMATION` times before and after.
    times: Option<(Option<StandardTimes>, StandardTimes)>,
    tx: Option<Tx>,
    usn: Option<Usn>,
}

impl Op {
    fn from_usn(u: Usn) -> Op {
        Op {
            kind: "usn_record",
            record: u.record,
            records: vec![u.record],
            entry: u.file.entry,
            sequence: Some(u.file.sequence),
            names: Vec::new(),
            old_names: Vec::new(),
            time: u.time.map(|t| (t, BY_ITSELF)),
            times: None,
            tx: None,
            usn: Some(u),
        }
    }
}

/// The time of the journal record for this file in the same transaction,
/// one with the `wanted` reason first.
fn journal_time(usns: &[&Usn], entry: u64, wanted: &[&str]) -> Option<(i64, &'static str)> {
    let of_file = || usns.iter().filter(|u| u.file.entry == entry);
    of_file()
        .find(|u| u.reasons.iter().any(|r| wanted.contains(r)))
        .or_else(|| of_file().next())
        .and_then(|u| u.time)
        .map(|t| (t, BY_USN))
}

fn describe(
    entry: u64,
    mut c: FileChange,
    usns: &[&Usn],
    tx: Tx,
    ops: &mut Vec<Op>,
    n: &mut Counts,
) {
    let sequence = c.sequence;
    let records = std::mem::take(&mut c.records);
    let written = c
        .times
        .iter()
        .rev()
        .find_map(|(_, _, new)| new.changed.and_then(ticks))
        .map(|t| (t, BY_CHANGE));
    let op = |kind, names: Vec<Name>, old_names: Vec<Name>, time| Op {
        kind,
        record: records[0],
        records: records.clone(),
        entry,
        sequence,
        names,
        old_names,
        time,
        times: None,
        tx: Some(tx),
        usn: None,
    };
    let moved = c.index_added.len();
    cancel(&mut c.index_added, &mut c.index_removed);
    let above = c.index_moved.len();
    cancel(&mut c.index_moved, &mut c.index_removed);
    if c.added.is_empty() && c.removed.is_empty() && !c.created && !c.deleted {
        n.moved += (moved - c.index_added.len() + above - c.index_moved.len()) as u64;
    }
    if c.created {
        let own = c.record_times.and_then(|t| t.changed.and_then(ticks));
        let mut o = op(
            "file_created",
            c.added.clone(),
            Vec::new(),
            journal_time(usns, entry, &["FILE_CREATE"]).or(own.map(|t| (t, BY_CREATION))),
        );
        o.times = c.record_times.map(|t| (None, t));
        ops.push(o);
    }
    if c.deleted {
        let mut names = std::mem::take(&mut c.index_removed);
        for r in c.removed.drain(..) {
            if !names.iter().any(|x| x.same(&r)) {
                names.push(r);
            }
        }
        // undoing the creation of a file deletes none
        if !(c.created || c.allocated) || !tx.rolled_back {
            ops.push(op(
                "file_deleted",
                names,
                Vec::new(),
                journal_time(usns, entry, &["FILE_DELETE"]),
            ));
        }
    } else if !c.created {
        cancel(&mut c.added, &mut c.removed);
        let changed = !c.added.is_empty() || !c.removed.is_empty();
        let (kind, wanted): (_, &[&str]) = match (c.added.is_empty(), c.removed.is_empty()) {
            (false, false) => ("file_renamed", &["RENAME_NEW_NAME"]),
            (false, true) => ("name_added", &["HARD_LINK_CHANGE"]),
            (true, false) => ("name_removed", &["HARD_LINK_CHANGE"]),
            // the index entry without the file's own attribute: the rest of
            // the transaction is lost
            (true, true) => match (c.index_added.is_empty(), c.index_removed.is_empty()) {
                (false, true) => ("index_entry_added", &[]),
                (true, false) => ("index_entry_removed", &[]),
                (false, false) => ("file_renamed", &["RENAME_NEW_NAME"]),
                (true, true) if !c.index_moved.is_empty() => ("index_entry_moved", &[]),
                (true, true) => ("", &[]),
            },
        };
        if !kind.is_empty() {
            let (new, old) = if changed {
                (c.added, c.removed)
            } else if kind == "index_entry_moved" {
                (c.index_moved, Vec::new())
            } else {
                (c.index_added, c.index_removed)
            };
            ops.push(op(
                kind,
                new,
                old,
                journal_time(usns, entry, wanted).or(written),
            ));
        }
    }
    for (i, old, new) in c.times {
        if old == Some(new) {
            n.times_same += 1;
            continue;
        }
        let differs = |f: fn(&StandardTimes) -> Option<Ts>| {
            let v = f(&new)?;
            (old.as_ref().and_then(f) != Some(v))
                .then(|| ticks(v))
                .flatten()
        };
        let time = journal_time(usns, entry, &["BASIC_INFO_CHANGE"])
            .or(differs(|t| t.changed).map(|t| (t, BY_CHANGE)))
            .or(differs(|t| t.accessed).map(|t| (t, BY_ACCESS)));
        ops.push(Op {
            kind: "times_changed",
            record: i,
            records: vec![i],
            entry,
            sequence,
            names: Vec::new(),
            old_names: Vec::new(),
            time,
            times: Some((old, new)),
            tx: Some(tx),
            usn: None,
        });
    }
}

fn times_json(t: &StandardTimes) -> Value {
    let mut m = Map::new();
    for (k, v) in [
        ("created", t.created),
        ("modified", t.modified),
        ("entry_modified", t.changed),
        ("accessed", t.accessed),
    ] {
        if let Some(v) = v {
            m.insert(k.into(), text(ticks(v)));
        }
    }
    Value::Object(m)
}

fn write<S: Sink>(
    ops: &[Op],
    log: &Log,
    history: &History,
    vol: &mut Volume,
    em: &mut Emitter<'_, S>,
    n: &mut Counts,
) -> io::Result<()> {
    // For an event without a time: the nearest ones before and after it in
    // the same unbroken run of records.
    let run = |o: &Op| log.run[o.record];
    let mut after: Vec<Option<i64>> = vec![None; ops.len()];
    let mut next = None;
    for (i, o) in ops.iter().enumerate().rev() {
        after[i] = next.filter(|(_, r)| *r == run(o)).map(|x| x.0);
        if let Some((t, _)) = o.time {
            next = Some((t, run(o)));
        }
    }
    let mut before = None;
    for (k, o) in ops.iter().enumerate() {
        let r = &log.records[o.record];
        let mut notes = Vec::new();
        let mut body = Map::new();
        body.insert("operation".into(), o.kind.into());
        // which file the record held: from the change itself, from the rest
        // of the log, or else the file the $MFT has in it now
        let (sequence, from) = match (o.sequence, history.sequence(o.entry, o.record)) {
            (Some(s), _) => (Some(s), "change"),
            (None, Some(s)) => (Some(s), "log"),
            (None, None) => (vol.sequence(o.entry), "mft"),
        };
        if sequence.is_some() {
            body.insert("file_from".into(), from.into());
        }
        let file = sequence.map(|sequence| FileRef {
            entry: o.entry,
            sequence,
        });
        // the name the event is about, and its folder
        let shown = primary(&o.names)
            .or(primary(&o.old_names))
            .map(|x| (x.parent, x.text.clone()))
            .or_else(|| o.usn.as_ref().map(|u| (u.parent, u.name.clone())))
            .or_else(|| file.and_then(|f| vol.name(f)))
            .or_else(|| file.and_then(|f| history.name(f, o.record)));
        match &shown {
            Some((parent, name)) => {
                let p = history.path(vol, *parent, name, o.record);
                n.unresolved += u64::from(!p.1.starts_with("resolved"));
                notes.extend(path_note(&p));
                put_path(&mut body, "", *parent, name, &p);
                body.insert("name".into(), name.as_str().into());
            }
            None => {
                n.unresolved += 1;
                body.insert("path".into(), format!("<record:{}>", o.entry).into());
                body.insert("path_status".into(), "name_not_known".into());
            }
        }
        if o.kind == "file_renamed" {
            if let Some(old) = primary(&o.old_names) {
                let p = history.path(vol, old.parent, &old.text, o.record);
                put_path(&mut body, "old_", old.parent, &old.text, &p);
                body.insert("old_name".into(), old.text.as_str().into());
                body.insert("old_parent".into(), old.parent.json());
            }
        }
        let mut f = Map::new();
        f.insert("entry".into(), o.entry.into());
        if let Some(s) = sequence {
            f.insert("sequence".into(), s.into());
        }
        body.insert("file".into(), Value::Object(f));
        if let Some((parent, _)) = &shown {
            body.insert("parent".into(), parent.json());
        }
        for (key, names) in [("names", &o.names), ("old_names", &o.old_names)] {
            if !names.is_empty() {
                let list = names
                    .iter()
                    .map(|x| json!({"name": x.text, "namespace": namespace(x.namespace)}))
                    .collect();
                body.insert(key.into(), Value::Array(list));
            }
        }
        if o.names.iter().chain(&o.old_names).any(|x| x.escaped)
            || o.usn.as_ref().is_some_and(|u| u.escaped)
        {
            notes.push("a name holds invalid UTF-16; escaped as \\u{....}".into());
        }
        if let Some(x) = primary(&o.names).or(primary(&o.old_names)) {
            body.insert(
                "is_directory".into(),
                (x.attributes & 0x1000_0000 != 0).into(),
            );
            body.insert("file_attributes".into(), x.attributes.into());
            body.insert("logical_size".into(), x.size.into());
            if o.times.is_none() {
                // what the folder's entry gave as the file's times
                let [created, modified, changed, accessed] = x.times.map(text);
                body.insert(
                    "name_times".into(),
                    json!({"created": created, "modified": modified, "entry_modified": changed, "accessed": accessed}),
                );
            }
        }
        if let Some((old, new)) = &o.times {
            let missing = match log.update(o.record) {
                Some(u) if o.kind == "times_changed" => u32::from(u.attribute_offset % 8),
                _ => 0,
            };
            if missing > 0 && missing <= MISSING_BYTES as u32 {
                notes.push(format!(
                    "the log leaves out the lowest {missing} byte(s) of the first time, which did not change: it is up to {} microseconds later than shown",
                    (1u32 << (8 * missing)).div_ceil(10)
                ));
            }
            body.insert("times".into(), times_json(new));
            if let Some(old) = old {
                body.insert("old_times".into(), times_json(old));
            }
        }
        if let Some(u) = &o.usn {
            body.insert("usn".into(), u.usn.into());
            body.insert("reasons".into(), json!(u.reasons));
            body.insert("file_attributes".into(), u.attributes.into());
            body.insert("is_directory".into(), (u.attributes & 0x10 != 0).into());
        }
        if let Some(t) = o.tx {
            body.insert("transaction_id".into(), t.id.into());
            if !t.whole {
                notes.push("part of this transaction is no longer in the log, so what it did may be incomplete".into());
            }
            if t.rolled_back {
                body.insert("rolled_back".into(), true.into());
                notes.push("NTFS undid this transaction, at least in part".into());
            }
        }
        body.insert(
            "lsns".into(),
            Value::Array(
                o.records
                    .iter()
                    .map(|&i| log.records[i].lsn.into())
                    .collect(),
            ),
        );
        let time = match o.time {
            Some((t, field)) => {
                before = Some((t, run(o)));
                *n.times_from.entry(field).or_default() += 1;
                TimeField::from_ticks(t, field)
            }
            None => {
                *n.times_from.entry("none").or_default() += 1;
                let b = before.filter(|(_, r)| *r == run(o)).map(|x| x.0);
                let (b, a) = (text(b), text(after[k]));
                body.insert("between".into(), json!([b, a]));
                TimeField::missing(
                    "the log gives no time for this change; `between` holds the nearest times before and after it in the log",
                    BY_USN,
                )
            }
        };
        let mut loc = Map::new();
        loc.insert("file_offset".into(), r.offset.into());
        loc.insert("lsn".into(), r.lsn.into());
        em.event(time, loc, o.kind, Value::Object(body), notes)?;
    }
    Ok(())
}

/// The export row. Plaso has no `$LogFile` parser, so the wording is
/// Forensicat's.
pub fn row(v: &Value, row: &mut Row) {
    row.source_short = "FILE";
    row.source_long = "NTFS transaction log".into();
    let op = v["operation"].as_str().unwrap_or("");
    row.descriptions = vec![match op {
        "file_created" => crate::export::row::DESC_CREATION,
        "file_deleted" => crate::export::row::DESC_DELETED,
        _ => crate::export::row::DESC_METADATA,
    }
    .into()];
    let path = v["path"].as_str().unwrap_or("");
    let file = match (v["file"]["entry"].as_u64(), v["file"]["sequence"].as_u64()) {
        (Some(e), Some(s)) => format!("{e}-{s}"),
        (Some(e), None) => format!("{e}-?"),
        _ => String::new(),
    };
    row.inode = v["file"]["entry"].as_u64();
    row.size = v["logical_size"].as_u64();
    let what = match op {
        "file_created" => "File created",
        "file_deleted" => "File deleted",
        "file_renamed" => "File renamed or moved",
        "name_added" => "Name added",
        "name_removed" => "Name removed",
        "index_entry_added" => "Folder index entry added",
        "index_entry_removed" => "Folder index entry removed",
        "index_entry_moved" => "Folder index entry moved (the file did not change)",
        "times_changed" => "Times changed",
        "usn_record" => "Change journal record",
        o => o,
    };
    row.short = match v["old_path"].as_str() {
        Some(old) => format!("{what}: {old} -> {path}"),
        None => format!("{what}: {path}"),
    };
    row.desc = format!("{} File reference: {file}", row.short);
    let reasons: Vec<&str> = v["reasons"]
        .as_array()
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    if !reasons.is_empty() {
        row.desc
            .push_str(&format!(" Update reason: {}", reasons.join(", ")));
    }
    if v["rolled_back"] == true {
        row.desc.push_str(" (undone by NTFS)");
    }
    row.label = format!("{path} ($LogFile: {})", what.to_lowercase());
    if let Some(o) = v.as_object() {
        crate::export::row::flatten("", o, &[], &mut row.extra);
    }
}
