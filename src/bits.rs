//! BITS transfer jobs (Background Intelligent Transfer Service):
//! `ProgramData\Microsoft\Network\Downloader\qmgr.db`, an ESE database since
//! Windows 10, and `qmgr0.dat` / `qmgr1.dat` before it. See
//! docs/tasks-bits.md for the layout, the sources it was worked out from and
//! how it was checked.
//!
//! Microsoft does not document either file. The layout below was read by
//! ANSSI (bits_parser) for the older files and by FireEye (BitsParser) and
//! Fox-IT (dissect.target) for the database; every field Forensicat reports
//! was checked against public sample files and against what Windows itself
//! prints for jobs made on a test machine.
//!
//! A job is a run of fields that starts with a version GUID; the files it
//! transfers follow (older files) or are named by GUID and kept in a table
//! of their own (the database). The database is read with `sootmark-ese`,
//! without replaying its logs, like SRUM (`crate::srum`).
//!
//! Finished and cancelled jobs are removed from both files, but their bytes
//! stay until something overwrites them. Those are recovered too: Forensicat
//! looks for the GUIDs that start a job or a file record and keeps only what
//! passes every check in [`Job::plausible`] and [`FileRec::plausible`].
//! Recovered records are marked `"recovered": true` and located by file
//! offset.

use std::collections::{BTreeMap, BTreeSet};
use std::io;

use serde_json::{json, Map, Value};

use crate::artifacts::Emitter;
use crate::evtx_source::Sink;
use crate::model::Severity;
use crate::srum::guid_text;
use crate::timefmt::TimeField;

pub const ARTIFACT: &str = "bits";
pub const DECODER: &str = "Forensicat BITS reader (src/bits.rs)";
pub const DATABASE_NAME: &str = "qmgr.db";
const JOBS: &str = "Jobs";
const FILES: &str = "Files";
const MAX_PROBLEMS_PER_TABLE: usize = 100;

const fn guid(s: &str) -> [u8; 16] {
    let b = s.as_bytes();
    let mut out = [0u8; 16];
    let mut i = 0;
    while i < 16 {
        out[i] = nibble(b[2 * i]) << 4 | nibble(b[2 * i + 1]);
        i += 1;
    }
    out
}

const fn nibble(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        _ => c - b'a' + 10,
    }
}

/// Starts an older file's queue, after 16 or 24 bytes.
const QUEUE_FILE: [u8; 16] = guid("13f72bc84099124a9f1a3aaebd894eea");
const QUEUE: [u8; 16] = guid("47445f00a9bdba449851c47bb6c07ace");
/// Stands before and after a job's file list.
const XFER: [u8; 16] = guid("36da56776f515a43acac44a248fff34d");
/// Starts and ends a file record of the database.
const FILE: [u8; 16] = guid("e4cf9e5146d99743b73e268513051ab2");
/// Starts and ends a job: one per BITS version (docs/tasks-bits.md). Used
/// only to find deleted jobs; a job of the live tables is read whatever its
/// GUID.
const JOB_VERSIONS: [[u8; 16]; 13] = [
    guid("a15609e143afc94292e66f9856eba7f6"),
    guid("9f95d44c6470f24b84d7476a7e62699f"),
    guid("f11926a93203bf4c9427898818958831"),
    guid("5067419457031d46a4cc5dd9990706e4"),
    guid("385c71031f28ca4098139de91a5a84d1"),
    guid("93362035a00c104a84f3b17e7b499cd7"),
    guid("101370c83653b34183e581557f361b87"),
    guid("8c93ea64030f6840b46ff97fe51d4dcd"),
    guid("b346ed3d3b10f944bc2fe8378bd31986"),
    guid("74e70c81d2bbcc489e47862e8d58f3c6"),
    // around an upload job
    guid("c133bcddfb5aaf4db8a12268b39d01ad"),
    guid("d057568f2c013e4ead2cf4a5d7656faf"),
    guid("d81ed368d534e14f892394abcbf4c1cf"),
];
/// Stands between the program that made the job and the HTTP method.
const AFTER_PROGRAM: [u8; 16] = guid("03000000120000000300000013000000");

/// A string in a job or a file record: at most this many UTF-16 units
/// (BITS limits a URL to 2200 characters and a description to 1024).
const MAX_STRING: usize = 32_768;
const MAX_FILES: usize = 100_000;
/// How far past a job's times its last fields are looked for.
const MAX_TAIL: usize = 64 << 10;
/// How far past a job's strings its file list is looked for (its security
/// descriptor lies between).
const MAX_DESCRIPTOR: usize = 64 << 10;

const F_CREATED: &str = "BITS job creation time";
const F_MODIFIED: &str = "BITS job modification time";
const F_ACCESSED: &str = "BITS job last access time";
const F_COMPLETED: &str = "BITS job transfer completion time";
const F_SOURCE: &str = "BITS file source last modified";

/// Every event kind this module writes.
pub const EVENT_KINDS: [&str; 7] = [
    "job_created",
    "job_modified",
    "job_accessed",
    "job_completed",
    "job",
    "file_source_modified",
    "file",
];

// ---------------------------------------------------------------- names --

fn base_name(rel: &str) -> &str {
    rel.rsplit('/').next().unwrap_or(rel)
}

/// Named like the BITS database.
pub fn is_database_name(rel: &str) -> bool {
    base_name(rel).eq_ignore_ascii_case(DATABASE_NAME)
}

/// Named like an older BITS queue file.
pub fn is_legacy_name(rel: &str) -> bool {
    let n = base_name(rel);
    n.eq_ignore_ascii_case("qmgr0.dat") || n.eq_ignore_ascii_case("qmgr1.dat")
}

/// What an ESE file of the BITS instance (base name `edb`) is, from its
/// name: as for SRUM (`crate::srum::sidecar_kind`). `edb` is ESE's default
/// base name, so this counts only beside a `qmgr.db`.
pub fn sidecar_kind(rel: &str) -> Option<&'static str> {
    let name = base_name(rel).to_ascii_lowercase();
    if name == "qmgr.jfm" {
        return Some("ESE flush map");
    }
    let (stem, ext) = name.rsplit_once('.')?;
    let rest = stem.strip_prefix("edb")?;
    let hex = |s: &str| !s.is_empty() && s.bytes().all(|c| c.is_ascii_hexdigit());
    match ext {
        "chk" | "jcp" if rest.is_empty() => Some("ESE checkpoint file"),
        "log" | "jtx" if rest.is_empty() => Some("ESE transaction log"),
        "log" | "jtx" if rest == "tmp" => Some("ESE temporary transaction log"),
        "log" | "jtx" if (rest.len() == 5 || rest.len() == 8) && hex(rest) => {
            Some("ESE transaction log")
        }
        "jrs"
            if rest
                .strip_prefix("res")
                .is_some_and(|n| n.len() == 5 && hex(n)) =>
        {
            Some("ESE reserved transaction log")
        }
        _ => None,
    }
}

/// The BITS databases and queue files of the input and the ESE files beside
/// them, as one group (as [`crate::srum::pair`] does), so a byte-identical
/// copy is read once: pounce keeps these files in two folders.
pub fn pair(found: &[crate::discover::Discovered]) -> BTreeMap<usize, Vec<usize>> {
    crate::srum::pair_named(
        found,
        |rel| is_database_name(rel) || is_legacy_name(rel),
        |rel| sidecar_kind(rel).is_some(),
    )
}

/// A BITS database: a `Jobs` and a `Files` table, each with `Id` and
/// `Blob`.
pub fn is_bits(db: &ese::Database) -> bool {
    [JOBS, FILES].iter().all(|n| {
        db.table(n)
            .is_some_and(|t| ["Id", "Blob"].iter().all(|c| t.column_index(c).is_some()))
    })
}

/// Where an older queue file's first queue starts: its GUID stands after 16
/// or 24 bytes.
fn legacy_start(head: &[u8]) -> Option<usize> {
    [0, 16, 24]
        .into_iter()
        .find(|&i| head.get(i..i + 16) == Some(&QUEUE_FILE[..]))
}

pub fn legacy_head_fits(head: &[u8]) -> bool {
    legacy_start(head).is_some()
}

// --------------------------------------------------------------- fields --

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

fn find(b: &[u8], needle: &[u8; 16], from: usize, within: usize) -> Option<usize> {
    let end = from.saturating_add(within).min(b.len());
    let area = b.get(from..end)?;
    memchr::memmem::find(area, needle).map(|i| from + i)
}

struct Cur<'a> {
    b: &'a [u8],
    at: usize,
}

impl Cur<'_> {
    fn u8(&mut self) -> Option<u8> {
        let v = *self.b.get(self.at)?;
        self.at += 1;
        Some(v)
    }
    fn u32(&mut self) -> Option<u32> {
        let v = u32_at(self.b, self.at)?;
        self.at += 4;
        Some(v)
    }
    fn u64(&mut self) -> Option<u64> {
        let v = u64_at(self.b, self.at)?;
        self.at += 8;
        Some(v)
    }
    fn guid(&mut self) -> Option<[u8; 16]> {
        let v = self.b.get(self.at..self.at + 16)?.try_into().ok()?;
        self.at += 16;
        Some(v)
    }
    /// A count of UTF-16 units, then the text with its NUL.
    fn text(&mut self) -> Option<String> {
        let n = self.u32()? as usize;
        if n == 0 {
            return Some(String::new());
        }
        if n > MAX_STRING {
            return None;
        }
        let raw = self.b.get(self.at..self.at + 2 * n)?;
        let units: Vec<u16> = raw
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        let (last, body) = units.split_last()?;
        if *last != 0 || body.contains(&0) {
            return None;
        }
        self.at += 2 * n;
        Some(String::from_utf16_lossy(body))
    }
}

/// Between 1980 and 2200: a recovered record with any other time is taken
/// for something else.
fn plausible_time(t: u64) -> bool {
    (119_600_064_000_000_000..189_024_576_000_000_000).contains(&t)
}

fn plausible_text(s: &str) -> bool {
    !s.chars()
        .any(|c| (c < ' ' && !matches!(c, '\t' | '\r' | '\n')) || c == '\u{FFFD}')
}

// ---------------------------------------------------------- file record --

#[derive(Debug, Clone, PartialEq)]
struct FileRec {
    /// Its row's Id, or for an older file none.
    id: Option<[u8; 16]>,
    local: String,
    remote: String,
    temp: String,
    done: u64,
    /// -1 when the size is not known.
    total: i64,
    drive: String,
    volume: String,
    volume_serial: Option<u32>,
    /// The source file's own last write time: the local file's for an
    /// upload, what the server gave for a download.
    source_modified: Option<u64>,
    offset: usize,
}

impl FileRec {
    /// The fields from the local path on. `end` is set past what was read.
    fn fields(b: &[u8], at: usize, upload: bool) -> Option<(FileRec, usize)> {
        let mut c = Cur { b, at };
        let lead = if upload { c.u64()? } else { 0 };
        let local = c.text()?;
        let remote = c.text()?;
        let temp = c.text()?;
        let done = c.u64()?;
        let total = c.u64()? as i64;
        c.u8()?;
        let drive = c.text()?;
        let volume = c.text()?;
        let mut end = c.at;
        let mut serial = None;
        let mut modified = (upload && plausible_time(lead)).then_some(lead);
        // The rest is read when it is there and fits.
        let rest = |c: &mut Cur| -> Option<(u32, Option<u64>)> {
            c.u32()?; // drive type
            let serial = c.u32()?;
            c.u64()?; // the size again
            c.u32()?; // attributes
            let n = c.u32()? as usize;
            c.b.get(c.at..c.at.checked_add(n)?)?;
            c.at += n;
            c.u8()?;
            let ranges = c.u32()? as usize;
            c.b.get(c.at..c.at.checked_add(ranges.checked_mul(16)?)?)?;
            c.at += 16 * ranges;
            let m = c.u64()?;
            Some((serial, plausible_time(m).then_some(m)))
        };
        if let Some((s, m)) = rest(&mut c) {
            serial = Some(s);
            if !upload {
                modified = m;
                end = c.at;
            }
        }
        Some((
            FileRec {
                id: None,
                local,
                remote,
                temp,
                done,
                total,
                drive,
                volume,
                volume_serial: serial,
                source_modified: modified,
                offset: at,
            },
            end,
        ))
    }

    /// A record of the database's `Files` table: the fields after its GUID.
    /// An upload's fields start with a time, so both forms are tried.
    fn at_guid(b: &[u8], at: usize) -> Option<(FileRec, usize)> {
        let from = at + 16;
        let ok = |r: Option<(FileRec, usize)>| r.filter(|(r, _)| r.plausible());
        ok(FileRec::fields(b, from, false))
            .or_else(|| ok(FileRec::fields(b, from, true)))
            .map(|(mut r, end)| {
                r.offset = at;
                (r, end)
            })
    }

    fn plausible(&self) -> bool {
        let path = |s: &str| s.get(1..3) == Some(":\\") || s.starts_with("\\\\");
        path(&self.local)
            && !self.remote.is_empty()
            && (self.remote.contains(':') || self.remote.starts_with("\\\\"))
            && (self.temp.is_empty() || path(&self.temp))
            && [
                &self.local,
                &self.remote,
                &self.temp,
                &self.drive,
                &self.volume,
            ]
            .iter()
            .all(|s| plausible_text(s))
            && self.total >= -1
            && self.done <= i64::MAX as u64
    }

    fn json(&self) -> Value {
        let some = |s: &str| (!s.is_empty()).then(|| s.to_string());
        json!({
            "file_id": self.id.map(|g| guid_text(&g)),
            "local_file": self.local,
            "remote_url": self.remote,
            "temp_file": some(&self.temp),
            "bytes_transferred": self.done,
            "bytes_total": (self.total >= 0).then_some(self.total),
            "volume_path": some(&self.drive),
            "volume_guid_path": some(&self.volume),
            "volume_serial": self.volume_serial.map(|s| format!("{s:08X}")),
            "source_modified": self.source_modified.and_then(utc),
        })
    }
}

fn utc(t: u64) -> Option<String> {
    TimeField::from_filetime(t, "").value
}

// ------------------------------------------------------------------ job --

#[derive(Debug, Clone, PartialEq)]
struct JobError {
    file: u32,
    code: u32,
    context: u32,
    text: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
struct Times {
    error: Option<JobError>,
    transient_errors: u32,
    retry_delay: u32,
    no_progress_timeout: u32,
    created: u64,
    /// Moves on when a program reads the job; Windows does not report it.
    accessed: u64,
    /// BG_JOB_TIMES.ModificationTime (docs/tasks-bits.md, "Two modification times").
    modified: u64,
    completed: u64,
    expires: Option<u64>,
}

impl Times {
    /// The fields after a job's file list.
    fn read(b: &[u8], at: usize) -> Option<(Times, usize)> {
        let mut c = Cur { b, at };
        let error = if c.u32()? == 0 {
            None
        } else {
            let (file, code) = (c.u32()?, c.u32()?);
            c.u32()?;
            let context = c.u32()?;
            c.u32()?;
            let text = if c.u8()? != 0 { Some(c.text()?) } else { None };
            Some(JobError {
                file,
                code,
                context,
                text,
            })
        };
        let (transient_errors, retry_delay, no_progress_timeout) = (c.u32()?, c.u32()?, c.u32()?);
        let (created, accessed, modified, completed) = (c.u64()?, c.u64()?, c.u64()?, c.u64()?);
        let end = c.at;
        // A byte, the outcome, then a timer: whether it is set, its start
        // and its end. The first one is when the job expires.
        let expires = (|| {
            c.u8()?;
            c.u32()?;
            if c.u8()? != 1 {
                return None;
            }
            c.u64()?;
            c.u64().filter(|&t| plausible_time(t))
        })();
        let t = Times {
            error,
            transient_errors,
            retry_delay,
            no_progress_timeout,
            created,
            accessed,
            modified,
            completed,
            expires,
        };
        let ok = plausible_time(t.created)
            && [t.accessed, t.modified, t.completed]
                .iter()
                .all(|&x| x == 0 || plausible_time(x));
        ok.then_some((t, end))
    }
}

#[derive(Debug, Clone, PartialEq)]
struct Control {
    id: [u8; 16],
    priority: u32,
    state: u32,
    kind: u32,
    name: String,
    description: String,
    command: String,
    arguments: String,
    owner: String,
    flags: u32,
}

#[derive(Debug, Clone, Default, PartialEq)]
struct Job {
    /// Where the job's first GUID stands, or its file list when its start
    /// is gone.
    offset: usize,
    /// Past the last byte read.
    end: usize,
    /// `None` when the start of the job was overwritten.
    control: Option<Control>,
    /// The Ids of its files (database).
    file_ids: Vec<[u8; 16]>,
    /// Its files (older files).
    files: Vec<FileRec>,
    /// `None` when they could not be read.
    times: Option<Times>,
    program: Option<String>,
    method: Option<String>,
    /// What could not be read.
    problems: Vec<String>,
}

const PRIORITIES: [&str; 4] = ["foreground", "high", "normal", "low"];
const TYPES: [&str; 3] = ["download", "upload", "upload_reply"];
const STATES: [&str; 9] = [
    "queued",
    "connecting",
    "transferring",
    "suspended",
    "error",
    "transient_error",
    "transferred",
    "acknowledged",
    "cancelled",
];
const NOTIFY: [(u32, &str); 6] = [
    (0x1, "job_transferred"),
    (0x2, "job_error"),
    (0x4, "disabled"),
    (0x8, "job_modification"),
    (0x10, "file_transferred"),
    (0x20, "file_ranges_transferred"),
];
/// `BG_ERROR_CONTEXT`.
const CONTEXTS: [&str; 8] = [
    "none",
    "unknown",
    "general_queue_manager",
    "queue_manager_notification",
    "local_file",
    "remote_file",
    "general_transport",
    "remote_application",
];

fn named(names: &[&str], v: u32) -> Value {
    match names.get(v as usize) {
        Some(n) => json!(n),
        None => json!(format!("unknown ({v})")),
    }
}

impl Control {
    fn read(b: &[u8], at: usize) -> Option<(Control, usize)> {
        let mut from = at + 16;
        // An upload job stands inside a second pair of GUIDs.
        if u32_at(b, from + 12)? > 2 {
            from += 16;
        }
        let mut c = Cur { b, at: from };
        c.u32()?;
        let (priority, state, kind) = (c.u32()?, c.u32()?, c.u32()?);
        let id = c.guid()?;
        let k = Control {
            id,
            priority,
            state,
            kind,
            name: c.text()?,
            description: c.text()?,
            command: c.text()?,
            arguments: c.text()?,
            owner: c.text()?,
            flags: c.u32()?,
        };
        Some((k, c.at))
    }

    fn plausible(&self) -> bool {
        self.kind <= 2
            && self.priority <= 3
            && self.state <= 8
            && self.id != [0; 16]
            && self.flags < 0x100
            && self.owner.starts_with("S-1-")
            && [
                &self.name,
                &self.description,
                &self.command,
                &self.arguments,
            ]
            .iter()
            .all(|s| plausible_text(s))
    }
}

impl Job {
    /// A job whose first GUID stands at `at`.
    fn read(b: &[u8], at: usize) -> Option<Job> {
        let (control, past) = Control::read(b, at)?;
        let mut j = Job {
            offset: at,
            end: past,
            control: Some(control),
            ..Default::default()
        };
        match find(b, &XFER, past, MAX_DESCRIPTOR) {
            None => j.problems.push("its file list was not found".into()),
            Some(x) => j.read_from_files(b, x),
        }
        Some(j)
    }

    /// From the GUID before the file list on.
    fn read_from_files(&mut self, b: &[u8], x: usize) {
        let upload = self.control.as_ref().is_some_and(|c| c.kind != 0);
        let Some(count) = u32_at(b, x + 16).map(|n| n as usize) else {
            self.problems.push("it ends at its file list".into());
            return;
        };
        let list = x + 20;
        let ids_end = count.checked_mul(16).and_then(|n| n.checked_add(list));
        let after = if let Some(e) =
            ids_end.filter(|&e| count <= MAX_FILES && b.get(e..e + 16) == Some(&XFER[..]))
        {
            self.file_ids = b[list..e]
                .chunks_exact(16)
                .map(|c| c.try_into().unwrap())
                .collect();
            Some(e)
        } else {
            self.inline_files(b, list, count, upload)
        };
        let Some(e) = after else {
            return;
        };
        self.end = e + 16;
        let Some((times, end)) = Times::read(b, e + 16) else {
            self.problems.push("its times could not be read".into());
            return;
        };
        self.times = Some(times);
        self.end = end;
        self.tail(b, end);
    }

    /// The file records of an older job, up to the GUID after them. The
    /// bytes between two records are not described anywhere, so the next
    /// record is the first place where one reads as a file record.
    fn inline_files(&mut self, b: &[u8], list: usize, count: usize, upload: bool) -> Option<usize> {
        let mut at = list;
        for i in 0..count {
            let stop = at.saturating_add(4096).min(b.len());
            let next = (at..stop).find_map(|p| {
                // cheap test first: the length of a path, then its drive or
                // share
                let q = if upload { p + 8 } else { p };
                let n = u32_at(b, q)? as usize;
                let head = b.get(q + 4..q + 10)?;
                let fits = (4..=MAX_STRING).contains(&n)
                    && (head[2..] == *b":\0\\\0" || head[..4] == *b"\\\0\\\0");
                fits.then(|| FileRec::fields(b, p, upload))
                    .flatten()
                    .filter(|(r, _)| r.plausible())
            });
            let Some((r, end)) = next else {
                self.problems
                    .push(format!("only {i} of its {count} files could be read"));
                break;
            };
            self.files.push(r);
            at = end;
            self.end = end;
        }
        let e = find(b, &XFER, at, 4096);
        if e.is_none() && self.problems.is_empty() {
            self.problems
                .push("the end of its file list was not found".into());
        }
        e
    }

    /// The program that made the job and the HTTP method, and the GUID that
    /// ends the job.
    fn tail(&mut self, b: &[u8], from: usize) {
        let first = b.get(self.offset..self.offset + 16);
        let close = first
            .filter(|_| self.control.is_some())
            .and_then(|g| find(b, g.try_into().unwrap(), from, MAX_TAIL));
        let limit = close.unwrap_or(from + 2048).min(b.len());
        if let Some(e) = close {
            self.end = e + 16;
        }
        let Some(m) = find(b, &AFTER_PROGRAM, from, limit.saturating_sub(from)) else {
            return;
        };
        // the text before the mark: its length stands where counting back
        // from the mark says it should
        let mut n = 1usize;
        while let Some(p) = m.checked_sub(2 * n + 4).filter(|&p| p >= from) {
            if n > MAX_STRING {
                break;
            }
            if u32_at(b, p) == Some(n as u32) {
                let s = Cur { b, at: p }.text().filter(|s| plausible_text(s));
                if s.is_some() {
                    self.program = s;
                    break;
                }
            }
            n += 1;
        }
        self.method = Cur { b, at: m + 16 }
            .text()
            .filter(|s| !s.is_empty() && s.len() < 64 && plausible_text(s));
    }

    fn plausible(&self) -> bool {
        self.control.as_ref().is_none_or(Control::plausible)
    }
}

// --------------------------------------------------------------- events --

/// Where a job or a file record stands.
#[derive(Clone)]
enum Place {
    Row {
        table: &'static str,
        row: u64,
        page: u32,
    },
    Offset(usize),
}

impl Place {
    fn locator(&self) -> Map<String, Value> {
        let mut m = Map::new();
        match self {
            Place::Row { table, row, page } => {
                m.insert("table".into(), json!(table));
                m.insert("row".into(), json!(row));
                m.insert("page".into(), json!(page));
            }
            Place::Offset(o) => {
                m.insert("file_offset".into(), json!(o));
            }
        }
        m
    }
}

struct Found {
    place: Place,
    job: Job,
    recovered: bool,
    notes: Vec<String>,
}

struct FoundFile {
    place: Place,
    rec: FileRec,
    recovered: bool,
    notes: Vec<String>,
}

/// Jobs and files of one input file, in the order they are written.
#[derive(Default)]
struct Queue {
    jobs: Vec<Found>,
    files: Vec<FoundFile>,
}

fn job_body(f: &Found, files: &[Value]) -> Map<String, Value> {
    let mut b = Map::new();
    let j = &f.job;
    let some = |s: &str| (!s.is_empty()).then(|| s.to_string());
    b.insert("record".into(), json!("job"));
    b.insert("event".into(), Value::Null);
    b.insert("recovered".into(), json!(f.recovered));
    let c = j.control.as_ref();
    b.insert("job_id".into(), json!(c.map(|c| guid_text(&c.id))));
    b.insert("name".into(), json!(c.and_then(|c| some(&c.name))));
    b.insert(
        "description".into(),
        json!(c.and_then(|c| some(&c.description))),
    );
    b.insert(
        "type".into(),
        c.map_or(Value::Null, |c| named(&TYPES, c.kind)),
    );
    b.insert(
        "priority".into(),
        c.map_or(Value::Null, |c| named(&PRIORITIES, c.priority)),
    );
    b.insert(
        "state".into(),
        c.map_or(Value::Null, |c| named(&STATES, c.state)),
    );
    b.insert("owner_sid".into(), json!(c.and_then(|c| some(&c.owner))));
    b.insert("created_by".into(), json!(j.program));
    b.insert("http_method".into(), json!(j.method));
    let command = c.and_then(|c| some(&c.command));
    b.insert("has_notify_command".into(), json!(command.is_some()));
    b.insert("notify_command".into(), json!(command));
    b.insert(
        "notify_arguments".into(),
        json!(c.and_then(|c| some(&c.arguments))),
    );
    b.insert(
        "notify_flags".into(),
        c.map_or(Value::Null, |c| {
            let mut v: Vec<String> = NOTIFY
                .iter()
                .filter(|(bit, _)| c.flags & bit != 0)
                .map(|(_, n)| n.to_string())
                .collect();
            let rest = c.flags & !0x3F;
            if rest != 0 {
                v.push(format!("0x{rest:X}"));
            }
            json!(v)
        }),
    );
    let t = j.times.as_ref();
    let time = |v: Option<u64>| json!(v.filter(|&x| x != 0).and_then(utc));
    b.insert("created".into(), time(t.map(|t| t.created)));
    b.insert("modified".into(), time(t.map(|t| t.modified)));
    b.insert("accessed".into(), time(t.map(|t| t.accessed)));
    b.insert("completed".into(), time(t.map(|t| t.completed)));
    b.insert("expires".into(), time(t.and_then(|t| t.expires)));
    b.insert(
        "error".into(),
        t.and_then(|t| t.error.as_ref()).map_or(Value::Null, |e| {
            json!({
                "code": format!("0x{:08X}", e.code),
                "context": named(&CONTEXTS, e.context),
                "file_index": e.file,
                "text": e.text,
            })
        }),
    );
    b.insert(
        "transient_error_count".into(),
        json!(t.map(|t| t.transient_errors)),
    );
    b.insert(
        "retry_delay_seconds".into(),
        json!(t.map(|t| t.retry_delay)),
    );
    b.insert(
        "no_progress_timeout_seconds".into(),
        json!(t.map(|t| t.no_progress_timeout)),
    );
    let list = |key: &str| -> Vec<Value> { files.iter().map(|v| v[key].clone()).collect() };
    b.insert("urls".into(), Value::Array(list("remote_url")));
    b.insert("local_files".into(), Value::Array(list("local_file")));
    b.insert(
        "file_count".into(),
        json!(j.file_ids.len().max(j.files.len())),
    );
    b.insert("files".into(), json!(files));
    b
}

/// Write every job and file of `q`.
fn write<S: Sink>(q: &Queue, em: &mut Emitter<'_, S>) -> io::Result<Value> {
    // the first record of each file Id: the live row, then what was
    // recovered
    let mut by_id: BTreeMap<[u8; 16], Vec<usize>> = BTreeMap::new();
    for (i, f) in q.files.iter().enumerate() {
        if let Some(id) = f.rec.id {
            by_id.entry(id).or_default().push(i);
        }
    }
    // a job shows the furthest version of each file: the live row, or the
    // recovered version with the most bytes transferred
    for v in by_id.values_mut() {
        v.sort_by_key(|&i| {
            let f = &q.files[i];
            (
                f.recovered,
                std::cmp::Reverse(f.rec.done),
                f.rec.total < 0,
                i,
            )
        });
    }
    let mut used: BTreeSet<usize> = BTreeSet::new();
    let mut shown: BTreeSet<usize> = BTreeSet::new();
    // times already written, by job: a job recovered in several versions
    // was created once
    let mut written: BTreeSet<([u8; 16], &'static str, u64)> = BTreeSet::new();
    let mut repeated = 0u64;
    let mut missing_files = 0u64;
    for f in &q.jobs {
        let j = &f.job;
        let mut notes = f.notes.clone();
        let mut files: Vec<Value> = Vec::new();
        let mut absent = 0usize;
        for id in &j.file_ids {
            match by_id.get(id) {
                Some(v) => {
                    used.extend(v);
                    shown.insert(v[0]);
                    files.push(q.files[v[0]].rec.json());
                }
                None => absent += 1,
            }
        }
        files.extend(j.files.iter().map(FileRec::json));
        if absent > 0 {
            missing_files += absent as u64;
            notes.push(format!(
                "{absent} of the job's {} files have no record left",
                j.file_ids.len()
            ));
        }
        notes.extend(j.problems.iter().map(|p| format!("job read in part: {p}")));
        let body = job_body(f, &files);
        let mut events: Vec<(&'static str, &'static str, u64)> = Vec::new();
        if let Some(t) = &j.times {
            events.push(("job_created", F_CREATED, t.created));
            events.push(("job_modified", F_MODIFIED, t.modified));
            if ![t.modified, t.completed, t.created].contains(&t.accessed) {
                events.push(("job_accessed", F_ACCESSED, t.accessed));
            }
            events.push(("job_completed", F_COMPLETED, t.completed));
            events.retain(|e| e.2 != 0);
        }
        if events.is_empty() {
            let mut b = body;
            b["event"] = json!("job");
            em.event(
                TimeField::missing("the job's times could not be read", F_CREATED),
                f.place.locator(),
                "job",
                Value::Object(b),
                notes,
            )?;
            continue;
        }
        let key = j.control.as_ref().map(|c| c.id);
        let fresh: Vec<bool> = events
            .iter()
            .map(|e| key.is_none_or(|id| written.insert((id, e.0, e.2))))
            .collect();
        // every version of a job is written at least once
        let any = fresh.iter().any(|&x| x);
        let keep = events
            .iter()
            .position(|e| e.0 == "job_modified")
            .unwrap_or(0);
        for (i, (kind, field, t)) in events.iter().enumerate() {
            if !(fresh[i] || !f.recovered || (!any && i == keep)) {
                repeated += 1;
                continue;
            }
            let mut b = body.clone();
            b["event"] = json!(kind);
            em.event(
                TimeField::from_filetime(*t, field),
                f.place.locator(),
                kind,
                Value::Object(b),
                notes.clone(),
            )?;
        }
    }
    // ---- files ----
    // copies of a deleted file record with the same content are written once
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut one = |place: &Place,
                   rec: &FileRec,
                   job: Option<&Job>,
                   recovered: bool,
                   mut notes: Vec<String>|
     -> io::Result<()> {
        let new = seen.insert(rec.json().to_string());
        if recovered && !new && (rec.source_modified.is_some() || job.is_none()) {
            repeated += 1;
            return Ok(());
        }
        let mut b = Map::new();
        b.insert("record".into(), json!("file"));
        b.insert("event".into(), Value::Null);
        b.insert("recovered".into(), json!(recovered));
        let c = job.and_then(|j| j.control.as_ref());
        b.insert("job_id".into(), json!(c.map(|c| guid_text(&c.id))));
        b.insert(
            "name".into(),
            json!(c.map(|c| c.name.clone()).filter(|n| !n.is_empty())),
        );
        if let Value::Object(m) = rec.json() {
            b.extend(m);
        }
        let (kind, time) = match rec.source_modified {
            Some(t) => (
                "file_source_modified",
                TimeField::from_filetime(t, F_SOURCE),
            ),
            // the job's own events carry this file
            None if job.is_some() => return Ok(()),
            None => {
                notes.push("no job that lists this file was found".into());
                (
                    "file",
                    TimeField::missing(
                        "the record holds no time and no job that lists it was found",
                        F_SOURCE,
                    ),
                )
            }
        };
        b["event"] = json!(kind);
        em.event(time, place.locator(), kind, Value::Object(b), notes)
    };
    // the first job that lists each file
    let mut owners: BTreeMap<[u8; 16], usize> = BTreeMap::new();
    for (i, f) in q.jobs.iter().enumerate() {
        for id in &f.job.file_ids {
            owners.entry(*id).or_insert(i);
        }
    }
    let mut earlier = 0u64;
    for (i, f) in q.files.iter().enumerate() {
        let job = used
            .contains(&i)
            .then(|| owners.get(&f.rec.id?))
            .flatten()
            .map(|&j| &q.jobs[j].job);
        // an undated version that no job event shows
        if job.is_some() && f.rec.source_modified.is_none() && !shown.contains(&i) {
            earlier += 1;
        }
        one(&f.place, &f.rec, job, f.recovered, f.notes.clone())?;
    }
    for f in &q.jobs {
        for r in &f.job.files {
            one(
                &Place::Offset(r.offset),
                r,
                Some(&f.job),
                f.recovered,
                f.notes.clone(),
            )?;
        }
    }
    Ok(json!({
        "jobs": q.jobs.iter().filter(|f| !f.recovered).count(),
        "jobs_recovered": q.jobs.iter().filter(|f| f.recovered).count(),
        "files": q.files.iter().filter(|f| !f.recovered).count()
            + q.jobs.iter().filter(|f| !f.recovered).map(|f| f.job.files.len()).sum::<usize>(),
        "files_recovered": q.files.iter().filter(|f| f.recovered).count()
            + q.jobs.iter().filter(|f| f.recovered).map(|f| f.job.files.len()).sum::<usize>(),
        "files_listed_without_record": missing_files,
        "recovered_events_already_written": repeated,
        "undated_earlier_file_versions": earlier,
    }))
}

// ------------------------------------------------------------- recovery --

/// Every place in `data` where one of `guids` starts, in order.
fn places(data: &[u8], guids: &BTreeSet<[u8; 16]>) -> Vec<usize> {
    let mut v: Vec<usize> = guids
        .iter()
        .flat_map(|g| memchr::memmem::find_iter(data, g).collect::<Vec<_>>())
        .collect();
    v.sort_unstable();
    v
}

/// Whether `at` lies in one of `ranges`, which are sorted and do not overlap.
fn inside(ranges: &[(usize, usize)], at: usize) -> bool {
    let i = ranges.partition_point(|&(a, _)| a <= at);
    i > 0 && at < ranges[i - 1].1
}

/// The deleted jobs in `data`: every job start outside `skip` that passes
/// [`Job::plausible`], one of each with the same bytes.
fn recover_jobs(
    data: &[u8],
    guids: &BTreeSet<[u8; 16]>,
    live: impl Fn(&Job, &[u8]) -> bool,
    skip: &[(usize, usize)],
) -> Vec<Job> {
    let mut seen: BTreeSet<Vec<u8>> = BTreeSet::new();
    let mut out: Vec<Job> = Vec::new();
    let mut past = 0usize;
    for at in places(data, guids) {
        if at < past || inside(skip, at) {
            continue;
        }
        let Some(j) = Job::read(data, at).filter(Job::plausible) else {
            continue;
        };
        past = j.end;
        let bytes = &data[at..j.end.min(data.len())];
        if live(&j, bytes) || !seen.insert(bytes.to_vec()) {
            continue;
        }
        out.push(j);
    }
    out
}

// --------------------------------------------------------- the database --

fn damage<S: Sink>(em: &mut Emitter<'_, S>, what: &str, problems: &[String]) -> io::Result<u64> {
    let n = problems.len();
    let more = n.saturating_sub(MAX_PROBLEMS_PER_TABLE);
    let last = (more > 0).then(|| format!("{more} more problem(s) of the same kind not listed"));
    for p in problems.iter().take(MAX_PROBLEMS_PER_TABLE).chain(&last) {
        em.error(
            Severity::Error,
            "decode",
            "bits.damaged",
            format!("{what}: {p}"),
            None,
        )?;
    }
    Ok(n as u64)
}

/// A row's `Id` as the 16 bytes of a GUID.
fn row_id(v: Option<&ese::Value>) -> Option<[u8; 16]> {
    match v {
        Some(ese::Value::Guid(g)) => Some(*g),
        Some(ese::Value::Binary(b)) => b.as_slice().try_into().ok(),
        _ => None,
    }
}

/// Read one BITS database (checked with [`is_bits`]); `data` is the whole
/// file.
pub fn decode<S: Sink>(
    db: &ese::Database,
    data: &[u8],
    sidecars: &[String],
    em: &mut Emitter<'_, S>,
) -> io::Result<()> {
    let h = &db.header;
    em.stats.format = format!(
        "ESE database, format 0x{:x} revision 0x{:x}, {} KiB pages",
        h.format_version,
        h.format_revision,
        h.page_size / 1024
    );
    let state = |p: &&String| p.starts_with("dirty shutdown: ") || p.starts_with("database state ");
    if h.state != ese::DatabaseState::CleanShutdown {
        let logs = if sidecars.is_empty() {
            "no ESE log file was collected beside it".to_string()
        } else {
            format!(
                "{} ESE file(s) collected beside it, not read: {}",
                sidecars.len(),
                sidecars.join(", ")
            )
        };
        em.error(
            Severity::Warning,
            "read",
            "bits.dirty_database",
            format!(
                "database state {:?}: changes still only in its transaction logs are missing, because Forensicat reads the database as collected and does not replay ESE logs; {logs}",
                h.state
            ),
            None,
        )?;
    }
    let header: Vec<String> = db.problems.iter().filter(|p| !state(p)).cloned().collect();
    let mut damaged = damage(em, "database", &header)?;

    let mut q = Queue::default();
    let mut live: Vec<Vec<u8>> = Vec::new();
    let mut unread: Vec<String> = Vec::new();
    let mut tables = Vec::new();
    for t in &db.tables {
        if t.name.starts_with("MSys") {
            continue;
        }
        let mut rows = db
            .rows(&t.name)
            .map_err(|e| io::Error::other(e.to_string()))?;
        let table = [JOBS, FILES].into_iter().find(|n| *n == t.name);
        let mut n = 0u64;
        for row in &mut rows {
            let ordinal = n;
            n += 1;
            let Some(table) = table else { continue };
            let place = Place::Row {
                table,
                row: ordinal,
                page: row.page,
            };
            let id = row_id(row.get(t, "Id"));
            let what = format!("table {table}, row {ordinal} on page {}", row.page);
            let Some(ese::Value::Binary(blob)) = row.get(t, "Blob") else {
                unread.push(format!("{what}: its Blob is empty"));
                continue;
            };
            let mut notes = Vec::new();
            if table == JOBS {
                let Some(job) = Job::read(blob, 0) else {
                    unread.push(format!(
                        "{what}: its Blob ({} bytes) is not a job Forensicat can read",
                        blob.len()
                    ));
                    continue;
                };
                let own = job.control.as_ref().map(|c| c.id);
                if id != own {
                    notes.push("the row's Id differs from the job's own".into());
                }
                for p in &job.problems {
                    unread.push(format!("{what}: {p}"));
                }
                q.jobs.push(Found {
                    place,
                    job,
                    recovered: false,
                    notes,
                });
            } else {
                let Some((mut rec, _)) = FileRec::at_guid(blob, 0) else {
                    unread.push(format!(
                        "{what}: its Blob ({} bytes) is not a file record Forensicat can read",
                        blob.len()
                    ));
                    continue;
                };
                rec.id = id;
                q.files.push(FoundFile {
                    place,
                    rec,
                    recovered: false,
                    notes,
                });
            }
            live.push(blob.clone());
        }
        damaged += damage(em, &format!("table {}", t.name), rows.problems())?;
        em.stats.records += n;
        tables.push(json!({"name": t.name, "rows": n, "timelined": table.is_some()}));
    }
    damaged += damage(em, "record", &unread)?;

    // ---- records deleted from the tables ----
    let mut starts: BTreeSet<[u8; 16]> = JOB_VERSIONS.into_iter().collect();
    starts.extend(
        live.iter()
            .filter_map(|b| <[u8; 16]>::try_from(b.get(..16)?).ok())
            .filter(|g| *g != FILE),
    );
    // A live record too long for its page is stored in pieces, so what
    // stands at its start in the file is the start of the live one.
    // Sorted, the first one not before `b` is the one that starts with it.
    live.sort_unstable();
    let is_live = |b: &[u8]| {
        let i = live.partition_point(|l| l.as_slice() < b);
        live.get(i).is_some_and(|l| l.starts_with(b))
    };
    let jobs = recover_jobs(
        data,
        &starts,
        |j, bytes| {
            is_live(bytes) || {
                let k = j
                    .control
                    .as_ref()
                    .and_then(|_| Control::read(data, j.offset));
                j.times.is_none() && k.is_some_and(|(_, e)| is_live(&data[j.offset..e]))
            }
        },
        &[],
    );
    let note = || vec!["recovered from space the database no longer uses".to_string()];
    let current: BTreeSet<[u8; 16]> = q
        .jobs
        .iter()
        .filter_map(|f| f.job.control.as_ref().map(|c| c.id))
        .collect();
    let listed: BTreeSet<[u8; 16]> = q
        .jobs
        .iter()
        .map(|f| &f.job)
        .chain(&jobs)
        .flat_map(|j| j.file_ids.iter().copied())
        .collect();
    let mut seen: BTreeSet<Vec<u8>> = BTreeSet::new();
    let mut past = 0usize;
    for at in memchr::memmem::find_iter(data, &FILE) {
        if at < past {
            continue;
        }
        let Some((mut rec, end)) = FileRec::at_guid(data, at) else {
            continue;
        };
        past = end;
        let bytes = &data[at..end];
        if is_live(bytes) || !seen.insert(bytes.to_vec()) {
            continue;
        }
        // In a page the record's Id stands 22 bytes before its Blob. It
        // counts only when a job lists it.
        rec.id = at
            .checked_sub(22)
            .and_then(|i| data.get(i..i + 16)?.try_into().ok())
            .filter(|id| listed.contains(id));
        q.files.push(FoundFile {
            place: Place::Offset(at),
            rec,
            recovered: true,
            notes: note(),
        });
    }
    q.jobs.extend(jobs.into_iter().map(|job| Found {
        place: Place::Offset(job.offset),
        recovered: true,
        notes: match &job.control {
            Some(c) if current.contains(&c.id) => vec![
                "an earlier version of a job the database still holds, recovered from space it no longer uses".into(),
            ],
            _ => note(),
        },
        job,
    }));
    let mut info = write(&q, em)?;
    info["decoder"] = json!(crate::srum::DECODER);
    info["ese"] = json!({
        "format_version": format!("0x{:x}", h.format_version),
        "format_revision": format!("0x{:x}", h.format_revision),
        "page_size": h.page_size,
        "pages": db.page_count(),
        "state": format!("{:?}", h.state),
        "header_from_shadow_copy": h.from_shadow,
        "repair_count": h.repair_count,
        "windows_version": format!("{}.{}.{}", h.windows_version.0, h.windows_version.1, h.windows_version.2),
    });
    info["ese_files_beside_it"] = json!(sidecars);
    info["log_replay"] = json!("not done: the database is read as collected");
    info["tables"] = json!(tables);
    info["damage_reports"] = json!(damaged);
    em.stats.bits = Some(info);
    Ok(())
}

// ----------------------------------------------------- the older files --

/// Read one `qmgr0.dat` or `qmgr1.dat`.
pub fn decode_legacy<S: Sink>(data: &[u8], em: &mut Emitter<'_, S>) -> io::Result<()> {
    em.stats.format = "BITS queue file (before Windows 10)".into();
    let mut q = Queue::default();
    let mut problems: Vec<(String, usize)> = Vec::new();
    let mut read: Vec<(usize, usize)> = Vec::new();
    let mut count = None;
    match legacy_start(data) {
        None => problems.push(("the queue's GUID was not found at its start".into(), 0)),
        Some(s) if data.get(s + 16..s + 32) != Some(&QUEUE[..]) => {
            problems.push(("the queue's job list was not found".into(), s + 16));
        }
        Some(s) => match u32_at(data, s + 32) {
            None => problems.push(("the file ends before its number of jobs".into(), data.len())),
            Some(n) => {
                count = Some(n);
                let mut at = s + 36;
                for i in 0..n {
                    let job = Job::read(data, at).filter(Job::plausible);
                    let Some(job) = job else {
                        problems.push((
                            format!(
                                "job {} of {n} could not be read; the jobs from there on are looked for as deleted ones are",
                                i + 1
                            ),
                            at,
                        ));
                        break;
                    };
                    let whole = job.problems.is_empty();
                    for p in &job.problems {
                        problems.push((format!("job {} of {n}: {p}", i + 1), at));
                    }
                    read.push((at, job.end));
                    // the job ends with the GUID it starts with
                    let closed = job.end >= at + 16
                        && data.get(job.end - 16..job.end) == data.get(at..at + 16);
                    at = job.end;
                    q.jobs.push(Found {
                        place: Place::Offset(job.offset),
                        job,
                        recovered: false,
                        notes: vec![],
                    });
                    if i + 1 < n && !(whole && closed) {
                        problems.push((
                            format!(
                                "the end of job {} of {n} was not found; the jobs after it are looked for as deleted ones are",
                                i + 1
                            ),
                            at,
                        ));
                        break;
                    }
                }
            }
        },
    }
    let mut damaged = 0u64;
    for (p, at) in &problems {
        damaged += 1;
        em.error(
            Severity::Error,
            "decode",
            "bits.damaged",
            p.clone(),
            Some(*at as u64),
        )?;
    }
    // ---- what earlier, longer queues left behind ----
    let starts: BTreeSet<[u8; 16]> = JOB_VERSIONS.into_iter().collect();
    let mut old = recover_jobs(data, &starts, |_, _| false, &read);
    // a job whose start was overwritten: its file list and what follows
    let mut taken: Vec<(usize, usize)> = read;
    taken.extend(old.iter().map(|j| (j.offset, j.end)));
    taken.sort_unstable();
    let mut seen: BTreeSet<Vec<u8>> = BTreeSet::new();
    let mut past = 0usize;
    for at in memchr::memmem::find_iter(data, &XFER) {
        if at < past || inside(&taken, at) {
            continue;
        }
        if !u32_at(data, at + 16).is_some_and(|n| (1..=MAX_FILES as u32).contains(&n)) {
            continue;
        }
        let mut j = Job {
            offset: at,
            end: at + 20,
            ..Default::default()
        };
        j.read_from_files(data, at);
        if j.files.is_empty() {
            continue;
        }
        past = j.end;
        if seen.insert(data[at..j.end].to_vec()) {
            j.problems
                .insert(0, "its name, owner and settings were overwritten".into());
            old.push(j);
        }
    }
    old.sort_by_key(|j| j.offset);
    q.jobs.extend(old.into_iter().map(|job| Found {
        place: Place::Offset(job.offset),
        job,
        recovered: true,
        notes: vec!["recovered from space the queue file no longer uses".into()],
    }));
    em.stats.records = q.jobs.len() as u64;
    let mut info = write(&q, em)?;
    info["decoder"] = json!(DECODER);
    info["jobs_in_header"] = json!(count);
    info["damage_reports"] = json!(damaged);
    em.stats.bits = Some(info);
    Ok(())
}
