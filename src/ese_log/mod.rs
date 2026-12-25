//! The transaction logs of an ESE database (`docs/ese-logs.md`).
//!
//! ESE writes a change to its log before it writes it to the database. A
//! database that was in use when it was collected, or after a crash, is
//! "dirty": some of its changes are in the logs only. This module makes those
//! changes to a copy of the database in memory, as Windows does when it opens
//! such a database, so that it can be read as it was. The collected files are
//! never written.
//!
//! Nothing is guessed: if a log the database needs is missing or damaged, or a
//! change does not fit the page it is for, no change is made and the database
//! is read as collected, with the reason.

mod format;
mod page;
mod redo;

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::artifacts::Emitter;
use crate::evtx_source::Sink;
use crate::model::Severity;
use format::{End, Header, Joiner, SIGNATURE};
use page::{header_checksum, u32_at, Shape};
pub use redo::Done;
use serde_json::{json, Value};

/// The artifact name of a log that was applied.
pub const ARTIFACT: &str = "ese_log";
/// The largest log file read. ESE's own limit is 32 MiB.
const MAX_LOG_BYTES: u64 = 64 << 20;

// fields of the database header
const SIGNATURE_AT: usize = 24;
const STATE: usize = 52;
const REVISION: usize = 232;
const PAGE_SIZE: usize = 236;
const FIRST_NEEDED: usize = 296;
const LAST_NEEDED: usize = 300;
const LAST_WRITTEN: usize = 416;
const LOG_SIGNATURE_AT: usize = 108;
const CLEAN: u32 = 3;

/// A file collected beside a database.
#[derive(Debug, Clone)]
pub struct Sidecar {
    pub rel: String,
    pub abs: PathBuf,
}

/// The files collected beside a database, and whether its logs were applied.
#[derive(Debug, Clone)]
pub struct Beside {
    /// The state of the database as collected.
    pub state: ese::DatabaseState,
    pub files: Vec<String>,
    pub replay: Replay,
}

/// What became of a log file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Use {
    /// Its changes were made. The number it has in its series.
    Applied(i32),
    NotApplied(String),
}

/// What became of the files beside the databases of a folder. Databases can
/// share a series of logs, as those of User Access Logging do.
#[derive(Debug, Default)]
pub struct Uses {
    applied: BTreeMap<String, (i32, Vec<String>)>,
    not_applied: BTreeMap<String, String>,
}

impl Uses {
    pub fn add(&mut self, database: &str, uses: BTreeMap<String, Use>) {
        for (file, u) in uses {
            match u {
                Use::Applied(number) => {
                    let known = self.applied.entry(file).or_insert((number, Vec::new()));
                    known.1.push(database.to_string());
                }
                Use::NotApplied(why) => {
                    self.not_applied.entry(file).or_insert(why);
                }
            }
        }
    }

    /// Whether `file` was applied, and the reason of its manifest entry.
    /// `what` it is, of which database.
    pub fn reason(&self, file: &str, what: &str, database: &str) -> (bool, String) {
        if let Some((number, to)) = self.applied.get(file) {
            let to = to.join(", ");
            return (true, format!(
                "{what}, number {number} of its series: applied to {to} on a copy in memory. What that changed is in its log_replay, and on its events (ese_view)"
            ));
        }
        let why = match self.not_applied.get(file) {
            Some(why) => format!("not applied: {why}"),
            None if is_log_name(file) => "not read".into(),
            None => "it holds no changes, so it is not read".into(),
        };
        (false, format!("{what} of {database}; {why}"))
    }
}

#[derive(Debug, Clone)]
pub enum Replay {
    /// The database was shut down cleanly: it holds every change.
    NotNeeded,
    NotApplied(String),
    Applied(Applied),
}

#[derive(Debug, Clone)]
pub struct Applied {
    /// The logs applied, in order, and the numbers of the first and the last.
    pub logs: Vec<String>,
    pub first: i32,
    pub last: i32,
    pub done: Done,
    /// Why later changes are missing all the same.
    pub incomplete: Option<String>,
}

impl Beside {
    /// The errors.jsonl line for changes that are missing.
    pub fn report<S: Sink>(
        &self,
        em: &mut Emitter<'_, S>,
        dirty: &'static str,
        incomplete: &'static str,
    ) -> std::io::Result<()> {
        let (code, message) = match &self.replay {
            Replay::NotNeeded => return Ok(()),
            Replay::Applied(a) => match &a.incomplete {
                None => return Ok(()),
                Some(why) => (
                    incomplete,
                    format!("the transaction logs were applied up to number {}, and later changes are missing: {why}", a.last),
                ),
            },
            Replay::NotApplied(why) => {
                let files = match self.files.len() {
                    0 => String::new(),
                    n => format!(
                        "; {n} ESE file(s) collected beside it: {}",
                        self.files.join(", ")
                    ),
                };
                (
                    dirty,
                    format!("database state {:?}: changes that are only in its transaction logs are missing, because the logs were not applied ({why}){files}", self.state),
                )
            }
        };
        em.error(Severity::Warning, "read", code, message, None)
    }

    /// `log_replay` in the manifest.
    pub fn json(&self) -> Value {
        match &self.replay {
            Replay::NotNeeded => {
                json!({"state": "not_needed", "reason": "the database was shut down cleanly"})
            }
            Replay::NotApplied(why) => json!({"state": "not_applied", "reason": why}),
            Replay::Applied(a) => json!({
                "state": "applied",
                "logs": a.logs,
                "first_generation": a.first,
                "last_generation": a.last,
                "changes_made": a.done.changes,
                "pages_changed": a.done.pages,
                "unfinished_transactions": a.done.open_transactions,
                "changes_undone": a.done.undone,
                "later_changes_missing": a.incomplete,
            }),
        }
    }
}

/// What is known of a dirty database from its header.
struct Needs {
    signature: [u8; SIGNATURE],
    log_signature: [u8; SIGNATURE],
    shape: Shape,
    first: i32,
    last: i32,
    written: i32,
}

/// The copy of the header that is whole: the first page, else the second.
fn header(db: &[u8]) -> Option<&[u8]> {
    let size = [0, 2048, 4096, 8192, 16384, 32768]
        .into_iter()
        .find_map(|at| {
            let b = db.get(at..)?;
            let size = u32_at(b, PAGE_SIZE)? as usize;
            let known = matches!(size, 2048 | 4096 | 8192 | 16384 | 32768);
            (known && (at == 0 || at == size) && whole(b.get(..size)?)).then_some((at, size))
        });
    size.map(|(at, size)| &db[at..at + size])
}

fn whole(header: &[u8]) -> bool {
    u32_at(header, 0) == Some(header_checksum(header))
}

impl Needs {
    fn of(db: &[u8]) -> Result<Needs, String> {
        let h = header(db).ok_or("both copies of the database header are damaged")?;
        let state = u32_at(h, STATE).unwrap_or_default();
        const DIRTY: u32 = 2;
        if state != DIRTY {
            return Err(
                "only a database in the state DirtyShutdown can be brought up to date".into(),
            );
        }
        let number = |at| u32_at(h, at).unwrap_or_default() as i32;
        let sign = |at: usize| h[at..at + SIGNATURE].try_into().expect("28 bytes");
        let needs = Needs {
            signature: sign(SIGNATURE_AT),
            log_signature: sign(LOG_SIGNATURE_AT),
            shape: Shape {
                size: h.len(),
                revision: u32_at(h, REVISION).unwrap_or_default(),
            },
            first: number(FIRST_NEEDED),
            last: number(LAST_NEEDED),
            written: number(LAST_WRITTEN),
        };
        if needs.first <= 0 || needs.last < needs.first {
            return Err("its header does not say which logs it needs".into());
        }
        Ok(needs)
    }
}

/// Whether a file named like this is a transaction log. The other files of a
/// series, checkpoints, reserves and flush maps, hold no changes.
pub fn is_log_name(rel: &str) -> bool {
    let end = rel.len().checked_sub(4).and_then(|at| rel.get(at..));
    end.is_some_and(|e| e.eq_ignore_ascii_case(".log") || e.eq_ignore_ascii_case(".jtx"))
}

fn read_log(path: &Path, limit: u64) -> Result<Vec<u8>, String> {
    let mut b = Vec::new();
    let read = std::fs::File::open(path).and_then(|f| f.take(limit).read_to_end(&mut b));
    read.map(|_| b).map_err(|e| format!("cannot read it: {e}"))
}

/// The logs to apply, and why later changes are missing.
type Chosen<'a> = (Vec<(&'a Sidecar, Header)>, Option<String>);

/// Choose the logs the database needs and every one that follows them. What
/// became of each other file goes to `uses`.
fn choose<'a>(
    needs: &Needs,
    files: &'a [Sidecar],
    uses: &mut BTreeMap<String, Use>,
) -> Result<Chosen<'a>, String> {
    let mut found: BTreeMap<i32, (&Sidecar, Header)> = BTreeMap::new();
    let mut refused = Vec::new();
    let mut logs = 0;
    for f in files {
        if !is_log_name(&f.rel) {
            continue;
        }
        logs += 1;
        let header = read_log(&f.abs, format::BLOCK as u64).and_then(|b| Header::parse(&b));
        let why = match header {
            Err(why) => {
                refused.push(format!("{} is {why}", f.rel));
                why
            }
            Ok(h) if h.signature != needs.log_signature => {
                refused.push(format!("{} belongs to another series of logs", f.rel));
                "of another series of logs than the database names".into()
            }
            Ok(h) if h.generation < needs.first => format!(
                "number {} of the series, and the database holds all changes before number {}",
                h.generation, needs.first
            ),
            Ok(h) => {
                let number = h.generation;
                if let std::collections::btree_map::Entry::Vacant(e) = found.entry(number) {
                    e.insert((f, h));
                    continue;
                }
                format!("a second copy of number {number} of the series")
            }
        };
        uses.insert(f.rel.clone(), Use::NotApplied(why));
    }
    if logs == 0 {
        return Err("no ESE transaction log was collected beside it".into());
    }
    let mut chosen: Vec<(&Sidecar, Header)> = Vec::new();
    let mut incomplete = None;
    for number in needs.first.. {
        let next = found.remove(&number);
        let follows = next.as_ref().is_none_or(|(_, h)| {
            chosen
                .last()
                .is_none_or(|(_, before)| before.created == h.previous_created)
        });
        match next {
            Some(log) if follows => chosen.push(log),
            _ if number <= needs.last => {
                let range = if needs.first == needs.last {
                    format!("log number {number}, which")
                } else {
                    let (first, last) = (needs.first, needs.last);
                    format!("logs number {first} to {last}, and number {number}")
                };
                let what = if next.is_none() {
                    "is not among the files"
                } else {
                    "does not follow on the one before it"
                };
                let more = if refused.is_empty() {
                    String::new()
                } else {
                    format!(": {}", refused.join("; "))
                };
                return Err(format!("the database needs {range} {what}{more}"));
            }
            _ => {
                if number <= needs.written || next.is_some() || !found.is_empty() {
                    incomplete = Some(format!("log number {number} is not among the files"));
                }
                if let Some((f, _)) = next {
                    let why = format!(
                        "number {number} of the series, but not made after the log before it"
                    );
                    uses.insert(f.rel.clone(), Use::NotApplied(why));
                }
                break;
            }
        }
    }
    for (number, (f, _)) in found {
        let why = format!("number {number} of the series, and one before it is missing");
        uses.insert(f.rel.clone(), Use::NotApplied(why));
    }
    Ok((chosen, incomplete))
}

/// What it takes to bring the database `db` up to date with its logs. `uses`
/// gets what was done with each log file.
pub struct Plan<'a> {
    needs: Needs,
    logs: Vec<(&'a Sidecar, Header)>,
    incomplete: Option<String>,
}

pub fn plan<'a>(
    db: &[u8],
    files: &'a [Sidecar],
    uses: &mut BTreeMap<String, Use>,
) -> Result<Plan<'a>, String> {
    let needs = Needs::of(db)?;
    let (logs, incomplete) = choose(&needs, files, uses)?;
    for (f, h) in &logs {
        let number = h.generation;
        uses.insert(f.rel.clone(), Use::Applied(number));
    }
    Ok(Plan {
        needs,
        logs,
        incomplete,
    })
}

impl Plan<'_> {
    /// Make the changes. The database is lost when that fails.
    pub fn apply(
        self,
        db: Vec<u8>,
        max_bytes: u64,
        uses: &mut BTreeMap<String, Use>,
    ) -> Result<(Vec<u8>, Applied), String> {
        let done = self.make(db, max_bytes, uses);
        if let Err(why) = &done {
            for u in uses.values_mut() {
                if let Use::Applied(number) = u {
                    *u = Use::NotApplied(format!("number {number} of the series; {why}"));
                }
            }
        }
        done
    }

    fn make(
        self,
        db: Vec<u8>,
        max_bytes: u64,
        uses: &mut BTreeMap<String, Use>,
    ) -> Result<(Vec<u8>, Applied), String> {
        let first = self.logs.first().ok_or("no log to apply")?;
        let attached = first.1.databases.iter();
        let number = attached
            .filter(|(_, s)| *s == self.needs.signature)
            .map(|(n, _)| *n)
            .next();
        let limit = usize::try_from(max_bytes).unwrap_or(usize::MAX);
        let size = self.needs.shape.size;
        let mut redo = redo::Replay::new(db, self.needs.shape, self.needs.signature, number, limit);
        let mut joiner = Joiner::default();
        let mut incomplete = self.incomplete;
        let mut applied: Vec<&(&Sidecar, Header)> = Vec::new();
        for (n, log) in self.logs.iter().enumerate() {
            let (f, h) = log;
            let next = self.logs.get(n + 1).map(|(_, h)| h);
            let in_file = |why: String| format!("{}: {why}", f.rel);
            let bytes = read_log(&f.abs, MAX_LOG_BYTES + 1).map_err(in_file)?;
            if bytes.len() as u64 > MAX_LOG_BYTES {
                return Err(in_file(format!("larger than {MAX_LOG_BYTES} bytes")));
            }
            let end = format::records(&bytes, h, next, &mut joiner, &mut |r| redo.apply(r));
            let end = end.map_err(in_file)?;
            applied.push(log);
            if let End::Damaged(why) = end {
                if h.generation <= self.needs.last {
                    return Err(in_file(why));
                }
                incomplete = Some(in_file(why));
                break;
            }
        }
        for (f, h) in &self.logs[applied.len()..] {
            let why = format!(
                "number {} of the series, and one before it is damaged",
                h.generation
            );
            uses.insert(f.rel.clone(), Use::NotApplied(why));
        }
        let (mut db, done) = redo.finish()?;
        mark_clean(&mut db, size);
        if done.newer_pages > 0 && incomplete.is_none() {
            let n = done.newer_pages;
            incomplete = Some(format!(
                "{n} page(s) of the database have changes made after the end of the logs"
            ));
        }
        let number = |log: Option<&&(&Sidecar, Header)>| log.map_or(0, |(_, h)| h.generation);
        let applied = Applied {
            first: number(applied.first()),
            last: number(applied.last()),
            logs: applied.iter().map(|(f, _)| f.rel.clone()).collect(),
            done,
            incomplete,
        };
        Ok((db, applied))
    }
}

/// Note in the header that every change is in the file.
fn mark_clean(db: &mut [u8], size: usize) {
    for at in [0, size] {
        let Some(h) = db.get_mut(at..at + size).filter(|h| whole(h)) else {
            continue;
        };
        h[STATE..STATE + 4].copy_from_slice(&CLEAN.to_le_bytes());
        let sum = header_checksum(h);
        h[..4].copy_from_slice(&sum.to_le_bytes());
    }
}
