//! Making the logged changes to a copy of the database, in the way ESE's
//! recovery does it.
//!
//! Every page carries the number of its last change (its "dbtime"), and every
//! logged change names the number it makes and the number the page had before.
//! So a change that already reached the page is left out, and one that does not
//! follow on what the page holds is found out. At the end the transactions
//! that were never finished are undone. The rules are those of `logredo.cxx`,
//! `bt.cxx` and `ver.cxx` in Microsoft's published source of ESE.
//!
//! The trees that keep account of the free space of the database are not kept
//! up to date: nothing in Forensicat reads them.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Read;

use super::format as rec;
use super::format::SIGNATURE;
use super::page::{
    checksums_match, u16_at, u32_at, u64_at, Node, Page, Shape, FLAG_FDP_DELETE, FLAG_LEAF,
    FLAG_PARENT_OF_LEAF, FLAG_ROOT, FLAG_SPACE_TREE, LINE_DELETED,
};
use crate::etl::xpress;
use crate::journal::payload::Lz4Block;

/// Pages held taken apart at a time.
const CACHED_PAGES: usize = 1024;
/// Levels of a tree; ESE's own limit is 8.
const MAX_DEPTH: usize = 16;

// flags of a page change
const VERSIONED: u8 = 0x1;
const UNIQUE: u8 = 0x4;
const SPACE: u8 = 0x8;

// kinds of change to an entry, as undo records name them
const OPER_REPLACE: u16 = 2;
const OPER_FLAG_DELETE: u16 = 3;

fn w(r: &[u8], at: usize) -> usize {
    u16_at(r, at).unwrap_or_default().into()
}

fn d(r: &[u8], at: usize) -> u32 {
    u32_at(r, at).unwrap_or_default()
}

fn q(r: &[u8], at: usize) -> u64 {
    u64_at(r, at).unwrap_or_default()
}

/// `len` bytes at `*at`, which moves behind them.
fn take<'a>(r: &'a [u8], at: &mut usize, len: usize) -> &'a [u8] {
    let bytes = r.get(*at..*at + len).unwrap_or_default();
    *at += len;
    bytes
}

/// A change that must be undone if its transaction does not finish.
#[derive(Debug, Clone)]
struct Undo {
    id: u32,
    level: u8,
    tree: u32,
    unique: bool,
    key: Vec<u8>,
    /// The entry's data, for trees whose keys are not unique.
    data: Vec<u8>,
    what: What,
}

#[derive(Debug, Clone)]
enum What {
    Insert,
    Replace(Vec<u8>),
    FlagDelete,
    Delta(usize, i64, usize),
}

#[derive(Debug, Default)]
struct Session {
    /// Whether the start of a transaction of its own was seen. What was open
    /// before that is on the pages already.
    begun: bool,
    level: u8,
    undo: Vec<Undo>,
    /// Changes that were on their page already, so that what they replaced
    /// must come from a record of its own.
    awaited: HashMap<u32, u8>,
    /// Splits, merges and the like, until their last record.
    macros: HashMap<u64, Vec<Vec<u8>>>,
}

impl Session {
    fn commit(&mut self, to: u8) {
        self.level = self.level.min(to);
        if to == 0 {
            self.undo.clear();
            self.awaited.clear();
        } else {
            for u in &mut self.undo {
                u.level = u.level.min(to);
            }
            for l in self.awaited.values_mut() {
                *l = (*l).min(to);
            }
        }
    }

    fn roll_back(&mut self, levels: u8) {
        self.level = self.level.saturating_sub(levels);
        let left = self.level;
        self.undo.retain(|u| u.level <= left);
        self.awaited.retain(|_, l| *l <= left);
    }
}

pub struct Replay {
    shape: Shape,
    signature: [u8; SIGNATURE],
    /// The database, changed pages written back into it.
    db: Vec<u8>,
    max_bytes: usize,
    /// The number the database has in the logs, while it is attached.
    number: Option<u8>,
    pages: HashMap<u32, Page>,
    sessions: BTreeMap<u16, Session>,
    /// Pages a change did not fit, and why.
    bad: BTreeMap<u32, String>,
    /// Pages of the free space trees, which are not kept up to date.
    stale: HashSet<u32>,
    pub changed: HashSet<u32>,
    /// The last change in the logs.
    last: u64,
    /// Changes made to pages, and changes of unfinished transactions taken
    /// back.
    pub made: u64,
    pub undone: u64,
}

impl Replay {
    pub fn new(
        db: Vec<u8>,
        shape: Shape,
        signature: [u8; SIGNATURE],
        number: Option<u8>,
        max_bytes: usize,
    ) -> Replay {
        Replay {
            shape,
            signature,
            db,
            max_bytes,
            number,
            pages: HashMap::new(),
            sessions: BTreeMap::new(),
            bad: BTreeMap::new(),
            stale: HashSet::new(),
            changed: HashSet::new(),
            last: 0,
            made: 0,
            undone: 0,
        }
    }

    // ------------------------------------------------------------ pages --

    /// Page `number`, or `None` when it was never written or is damaged.
    fn page(&mut self, number: u32) -> Option<&mut Page> {
        if !self.pages.contains_key(&number) {
            let start = (number as usize)
                .checked_add(1)?
                .checked_mul(self.shape.size)?;
            let bytes = self.db.get(start..start.checked_add(self.shape.size)?)?;
            if number == 0 || !checksums_match(bytes, number) || bytes.iter().all(|b| *b == 0) {
                return None;
            }
            let page = Page::parse(self.shape, number, bytes).ok()?;
            self.pages.insert(number, page);
        }
        self.pages.get_mut(&number)
    }

    fn put(&mut self, page: Page) {
        // a page image can stand in for a page that went on since
        let known = self.page(page.number).map(|p| p.dbtime());
        let newer = known.is_some_and(|at| at > page.dbtime());
        if newer && !self.bad.contains_key(&page.number) {
            return;
        }
        self.made += 1;
        self.bad.remove(&page.number);
        self.stale.remove(&page.number);
        self.changed.insert(page.number);
        self.pages.insert(page.number, page);
    }

    /// Write the changed pages back once many are held.
    fn trim(&mut self) -> Result<(), String> {
        if self.pages.len() > CACHED_PAGES {
            self.write_back()?;
        }
        Ok(())
    }

    fn write_back(&mut self) -> Result<(), String> {
        for (number, mut page) in std::mem::take(&mut self.pages) {
            if !self.changed.contains(&number) || self.bad.contains_key(&number) {
                continue;
            }
            let start = (number as usize + 1) * self.shape.size;
            let end = start + self.shape.size;
            if end > self.max_bytes {
                return Err(format!(
                    "the logs write page {number}, past {} bytes",
                    self.max_bytes
                ));
            }
            let bytes = page.bytes()?;
            if self.db.len() < end {
                self.db.resize(end, 0);
            }
            self.db[start..end].copy_from_slice(&bytes);
        }
        Ok(())
    }

    fn spoil(&mut self, number: u32, why: impl FnOnce() -> String) {
        if !self.stale.contains(&number) {
            self.bad.entry(number).or_insert_with(why);
        }
    }

    /// Whether the change `dbtime`, made to page `number` when its last change
    /// was `before`, is still missing from it.
    fn wants(&mut self, number: u32, dbtime: u64, before: u64) -> bool {
        self.last = self.last.max(dbtime);
        if self.bad.contains_key(&number) || self.stale.contains(&number) {
            return false;
        }
        let Some(page) = self.page(number) else {
            self.spoil(number, || {
                format!("page {number} was changed and is missing or damaged")
            });
            return false;
        };
        let (at, space) = (page.dbtime(), page.has(FLAG_SPACE_TREE));
        if dbtime <= at {
            return false;
        }
        if at != before && !space {
            self.spoil(number, || {
                format!("page {number} is at change {at}, and a logged change follows on {before}")
            });
        }
        at == before
    }

    /// The change `dbtime` to page `number` of a free space tree is not made.
    /// A page that went on since may belong to a table now, and is as it is.
    fn leave(&mut self, number: u32, dbtime: u64) {
        if number != 0 && self.wants_new(number, dbtime) {
            self.stale.insert(number);
        }
    }

    /// The change `dbtime` is one to a page of a table, which must not be one
    /// that was left behind.
    fn not_left(&mut self, number: u32, dbtime: u64) {
        if self.wants_new(number, dbtime) && self.stale.remove(&number) {
            self.spoil(number, || {
                format!("page {number} went from the free space to a table, and how is not known")
            });
        }
    }

    /// Whether page `number` still has to be made new by the change `dbtime`.
    fn wants_new(&mut self, number: u32, dbtime: u64) -> bool {
        self.last = self.last.max(dbtime);
        self.page(number).is_none_or(|p| dbtime > p.dbtime())
    }

    /// A page `wants` said yes to.
    fn get(&mut self, number: u32) -> Result<Page, String> {
        self.page(number)
            .cloned()
            .ok_or_else(|| format!("page {number} is missing"))
    }

    fn make_new(&mut self, number: u32, object: u32, dbtime: u64, flags: u32) -> Option<Page> {
        self.wants_new(number, dbtime)
            .then(|| Page::new(self.shape, number, object, dbtime, flags))
    }

    /// The page image a split or a merge carries, for when the page went on
    /// and its neighbour did not.
    fn image(&self, number: u32, bytes: &[u8], flags: u8) -> Result<Page, String> {
        const COMPRESSED: u8 = 0x2;
        if flags & COMPRESSED == 0 {
            return Page::parse(self.shape, number, bytes);
        }
        // the kind of compression in the upper five bits, then the size
        let (kind, size) = match bytes {
            [kind, low, high, ..] => (kind >> 3, u16::from_le_bytes([*low, *high])),
            _ => return Err(format!("the logged image of page {number} is cut off")),
        };
        let packed = &bytes[3..];
        let plain = match kind {
            3 => xpress::decompress(packed, usize::from(size)).map_err(|e| e.to_string()),
            7 => {
                let mut plain = Vec::new();
                Lz4Block::new(packed, u64::from(size))
                    .and_then(|mut b| b.read_to_end(&mut plain))
                    .map_err(|e| e.to_string())
                    .map(|_| plain)
            }
            _ => Err(format!("its compression (kind {kind}) is not read")),
        };
        let plain = plain.map_err(|e| format!("the logged image of page {number}: {e}"))?;
        Page::parse(self.shape, number, &plain)
    }

    // ---------------------------------------------------------- records --

    fn session(&mut self, r: &[u8]) -> &mut Session {
        self.sessions.entry(w(r, 1) as u16).or_default()
    }

    /// Make the change of one log record.
    pub fn apply(&mut self, r: &[u8]) -> Result<(), String> {
        self.trim()?;
        match r[0] {
            rec::INIT
            | rec::INIT2
            | rec::TERM
            | rec::TERM2
            | rec::RECOVERY_QUIT
            | rec::RECOVERY_QUIT2 => {
                self.sessions.clear();
                if !matches!(r[0], rec::INIT | rec::INIT2) {
                    self.number = None;
                }
            }
            rec::RECOVERY_QUIT_KEEP => self.sessions.clear(),
            rec::CREATE_DB => self.attach(r[3], &r[12..40]),
            rec::ATTACH_DB => self.attach(r[3], &r[16..44]),
            rec::DETACH_DB => {
                if self.number == Some(r[3]) {
                    self.number = None;
                }
            }
            rec::BEGIN | rec::BEGIN0 | rec::BEGIN_DT => {
                let (from, levels) = (r[3] & 0xf, r[3] >> 4);
                let s = self.session(r);
                if s.begun || from == 0 {
                    s.begun = true;
                    s.level = s.level.max(from + levels);
                }
            }
            rec::REFRESH => {
                let s = self.session(r);
                if s.begun {
                    s.level = 1;
                }
            }
            rec::COMMIT | rec::COMMIT0 => self.session(r).commit(r[3]),
            rec::ROLLBACK => self.session(r).roll_back(r[3]),
            rec::MACRO_BEGIN => {
                self.session(r).macros.insert(q(r, 3), Vec::new());
            }
            rec::MACRO_ABORT => {
                self.session(r).macros.remove(&q(r, 3));
            }
            rec::MACRO_COMMIT => {
                if let Some(records) = self.session(r).macros.remove(&q(r, 3)) {
                    self.together(&records)?;
                }
            }
            rec::SPLIT2 | rec::MERGE2 => {
                if self.number == Some(r[3]) {
                    let s = self.session(r);
                    if s.begun {
                        s.macros.entry(q(r, 8)).or_default().push(r.to_vec());
                    }
                }
            }
            rec::SPLIT | rec::MERGE | rec::CONVERT_FDP => {
                return Err(format!("a record of the outdated type {}", r[0]));
            }
            rec::INSERT
            | rec::FLAG_INSERT
            | rec::FLAG_INSERT_AND_REPLACE
            | rec::FLAG_DELETE
            | rec::REPLACE
            | rec::REPLACE_DIFF
            | rec::DELETE
            | rec::DELTA
            | rec::DELTA64
            | rec::SET_EXTERNAL_HEADER
            | rec::UNDO
            | rec::UNDO_INFO
            | rec::EMPTY_TREE
            | rec::SCRUB
            | rec::PAGE_MOVE
            | rec::CONVERT_FDP2
            | rec::CREATE_SINGLE_EXTENT_FDP
            | rec::CREATE_MULTIPLE_EXTENT_FDP => {
                if self.number != Some(r[3]) {
                    return Ok(());
                }
                let dbtime = q(r, 8);
                let s = self.session(r);
                if !s.begun {
                    return Ok(());
                }
                let open = s.macros.get_mut(&dbtime);
                if let Some(records) = open.filter(|_| r[0] != rec::UNDO_INFO) {
                    records.push(r.to_vec());
                    return Ok(());
                }
                self.change(r)?;
            }
            rec::NEW_PAGE => {
                if self.number == Some(r[3]) && self.session(r).begun {
                    let (number, dbtime) = (d(r, 4), q(r, 12));
                    if let Some(p) = self.make_new(number, d(r, 8), dbtime, 0) {
                        self.put(p);
                    }
                }
            }
            rec::ROOT_PAGE_MOVE => {
                if self.number == Some(r[9]) {
                    return Err("the first page of a table was moved, which is not replayed".into());
                }
            }
            rec::SHRINK_DB | rec::SHRINK_DB2 | rec::SHRINK_DB3 => {
                if self.number == Some(r[1]) {
                    let first = d(r, 2).saturating_add(1);
                    let end = first.saturating_add(d(r, 6));
                    let dbtime = if r[0] == rec::SHRINK_DB3 { q(r, 10) } else { 0 };
                    self.cut_off(first, end, dbtime)?;
                }
            }
            rec::TRIM_DB | rec::EXTENT_FREED | rec::EXTENT_FREED2 if self.number == Some(r[1]) => {
                let first = d(r, 2);
                let end = first.saturating_add(d(r, 6));
                self.bad.retain(|n, _| !(first..end).contains(n));
            }
            _ => {}
        }
        Ok(())
    }

    fn attach(&mut self, number: u8, signature: &[u8]) {
        if signature == self.signature {
            self.number = Some(number);
        } else if self.number == Some(number) {
            self.number = None;
        }
    }

    /// The database was made shorter: what was on the pages cut off is gone.
    fn cut_off(&mut self, first: u32, end: u32, dbtime: u64) -> Result<(), String> {
        self.bad.retain(|n, _| !(first..end).contains(n));
        self.write_back()?;
        let last = (self.db.len() / self.shape.size) as u32;
        for number in first..end.min(last) {
            if self.page(number).is_some_and(|p| p.dbtime() < dbtime) {
                let start = (number as usize + 1) * self.shape.size;
                self.db[start..start + self.shape.size].fill(0);
                self.changed.insert(number);
            }
            self.pages.remove(&number);
        }
        Ok(())
    }

    /// Whether this is a change to a free space tree. The first page of a
    /// table is not part of one, though it says where they are.
    fn in_space_tree(r: &[u8], tree: u32) -> bool {
        r[31] & SPACE != 0 && d(r, 4) != tree
    }

    /// A change to one page.
    fn change(&mut self, r: &[u8]) -> Result<(), String> {
        let (number, dbtime, before) = (d(r, 4), q(r, 8), q(r, 16));
        match r[0] {
            rec::CREATE_SINGLE_EXTENT_FDP | rec::CREATE_MULTIPLE_EXTENT_FDP => {
                return self.create_tree(r);
            }
            rec::CONVERT_FDP2 => return self.convert_tree(r),
            rec::PAGE_MOVE => return self.move_page(r),
            rec::SCRUB => {
                if self.wants(number, dbtime, before) {
                    let mut page = self.get(number)?;
                    scrub(&mut page, r)?;
                    page.set_dbtime(dbtime);
                    self.put(page);
                }
                return Ok(());
            }
            rec::UNDO_INFO => {
                self.undo_info(r);
                return Ok(());
            }
            _ => {}
        }
        if Self::in_space_tree(r, d(r, 36)) {
            self.leave(number, dbtime);
            return Ok(());
        }
        self.not_left(number, dbtime);
        let wanted = self.wants(number, dbtime, before);
        let mut page = if wanted {
            Some(self.get(number)?)
        } else {
            None
        };
        self.node(r, page.as_mut())?;
        if let Some(mut page) = page {
            page.set_dbtime(dbtime);
            self.put(page);
        }
        Ok(())
    }

    /// A change to an entry of `page`, which is `None` when the change is on
    /// it already. Then only what undoing it takes is noted.
    fn node(&mut self, r: &[u8], page: Option<&mut Page>) -> Result<(), String> {
        let line = w(r, 29);
        let versioned = r[31] & VERSIONED != 0;
        let mut at;
        match r[0] {
            rec::INSERT => {
                at = 50;
                let shared = w(r, 46);
                let key = take(r, &mut at, shared + w(r, 44));
                let data = take(r, &mut at, w(r, 48));
                if versioned {
                    self.remember(r, d(r, 32), key, data, What::Insert);
                }
                if let Some(page) = page {
                    page.insert_shared(line, shared, key, data)?;
                }
            }
            rec::FLAG_INSERT => {
                at = 48;
                let key = take(r, &mut at, w(r, 44));
                let data = take(r, &mut at, w(r, 46));
                if versioned {
                    self.remember(r, d(r, 32), key, data, What::Insert);
                }
                if let Some(page) = page {
                    page.line_mut(line)?.flags &= !LINE_DELETED;
                }
            }
            rec::FLAG_INSERT_AND_REPLACE => {
                at = 52;
                let key = take(r, &mut at, w(r, 44));
                let data = take(r, &mut at, w(r, 46));
                let replaced = d(r, 48);
                if versioned {
                    self.remember(r, d(r, 32), key, data, What::Insert);
                }
                if let Some(page) = page {
                    let old = page.node(line)?;
                    if versioned {
                        self.remember(r, replaced, &old.key, &[], What::Replace(old.data));
                    }
                    let line = page.line_mut(line)?;
                    line.flags &= !LINE_DELETED;
                    line.data = data.to_vec();
                } else if versioned {
                    self.await_undo_info(r, replaced);
                }
            }
            rec::REPLACE | rec::REPLACE_DIFF => {
                let Some(page) = page else {
                    if versioned {
                        self.await_undo_info(r, d(r, 32));
                    }
                    return Ok(());
                };
                let old = page.node(line)?;
                let new = if r[0] == rec::REPLACE {
                    r[50..].to_vec()
                } else {
                    apply_difference(&old.data, &r[50..], w(r, 44) & 0x8000 != 0)?
                };
                if new.len() != w(r, 48) {
                    return Err(format!(
                        "page {}: a change to line {line} gives {} bytes, not {}",
                        page.number,
                        new.len(),
                        w(r, 48)
                    ));
                }
                if versioned {
                    self.remember(r, d(r, 32), &old.key, &[], What::Replace(old.data));
                }
                page.line_mut(line)?.data = new;
            }
            rec::FLAG_DELETE => {
                let Some(page) = page else {
                    if versioned {
                        self.await_undo_info(r, d(r, 32));
                    }
                    return Ok(());
                };
                let old = page.node(line)?;
                if versioned {
                    self.remember(r, d(r, 32), &old.key, &old.data, What::FlagDelete);
                }
                page.line_mut(line)?.flags |= LINE_DELETED;
            }
            rec::DELETE => {
                if let Some(page) = page {
                    page.delete(line)?;
                }
            }
            rec::DELTA | rec::DELTA64 => {
                let wide = r[0] == rec::DELTA64;
                let (delta, offset, size) = if wide {
                    (q(r, 48) as i64, w(r, 56), 8)
                } else {
                    (i64::from(d(r, 48) as i32), w(r, 52), 4)
                };
                at = if wide { 58 } else { 54 };
                let key = take(r, &mut at, w(r, 44));
                let data = take(r, &mut at, w(r, 46));
                if versioned {
                    self.remember(r, d(r, 32), key, data, What::Delta(offset, delta, size));
                }
                if let Some(page) = page {
                    add(&mut page.line_mut(line)?.data, offset, delta, size)?;
                }
            }
            rec::SET_EXTERNAL_HEADER => {
                if let Some(page) = page {
                    page.set_own_value(&r[46..]);
                }
            }
            rec::EMPTY_TREE => {
                self.free_pages(r)?;
                if let Some(page) = page {
                    page.lines.clear();
                    page.set_flags(page.flags() & !FLAG_PARENT_OF_LEAF | FLAG_LEAF);
                }
            }
            rec::UNDO => {
                let id = d(r, 32);
                let s = self.session(r);
                let known = s.undo.iter().position(|u| u.id == id);
                let undo = known.map(|n| s.undo.remove(n));
                s.awaited.remove(&id);
                if let Some(page) = page {
                    let Some(undo) = undo else {
                        return Err(format!(
                            "page {}: a change was undone, and what it replaced is not in the logs",
                            page.number
                        ));
                    };
                    take_back(page, line, &undo.what)?;
                }
            }
            other => return Err(format!("a change of the unknown type {other}")),
        }
        Ok(())
    }

    // ------------------------------------------------- unfinished changes --

    fn remember(&mut self, r: &[u8], id: u32, key: &[u8], data: &[u8], what: What) {
        let unique = r[31] & UNIQUE != 0;
        let undo = Undo {
            id,
            level: r[28],
            tree: d(r, 36),
            unique,
            key: key.to_vec(),
            data: if unique { Vec::new() } else { data.to_vec() },
            what,
        };
        self.session(r).undo.push(undo);
    }

    fn await_undo_info(&mut self, r: &[u8], id: u32) {
        let level = r[28];
        self.session(r).awaited.insert(id, level);
    }

    fn undo_info(&mut self, r: &[u8]) {
        let mut at = 56;
        let key = take(r, &mut at, w(r, 44));
        let bookmark = take(r, &mut at, w(r, 46));
        let old = take(r, &mut at, w(r, 54));
        let what = match w(r, 48) as u16 {
            OPER_REPLACE => What::Replace(old.to_vec()),
            OPER_FLAG_DELETE => What::FlagDelete,
            _ => return,
        };
        let id = d(r, 32);
        let s = self.session(r);
        // a change that was made again here gave its former value itself
        if s.level > 0 && s.awaited.remove(&id).is_some() {
            self.remember(r, id, key, bookmark, what);
        }
    }

    /// Undo what the transactions that never finished had changed, and give
    /// the database.
    pub fn finish(mut self) -> Result<(Vec<u8>, Done), String> {
        let sessions = std::mem::take(&mut self.sessions);
        let open = sessions
            .values()
            .filter(|s| !s.undo.is_empty() || !s.awaited.is_empty())
            .count();
        if sessions.values().any(|s| !s.awaited.is_empty()) {
            return Err(
                "an unfinished transaction changed an entry, and its former value is not in the logs"
                    .into(),
            );
        }
        if let Some(why) = self.bad.values().next() {
            return Err(format!("{why} ({} such pages)", self.bad.len()));
        }
        let made = self.made;
        let mut undo: Vec<Undo> = sessions.into_values().flat_map(|s| s.undo).collect();
        undo.sort_by_key(|u| std::cmp::Reverse(u.id));
        for u in &undo {
            self.trim()?;
            let (number, line) = self.find(u)?;
            let mut page = self.get(number)?;
            take_back(&mut page, line, &u.what)?;
            self.put(page);
            self.undone += 1;
        }
        self.write_back()?;
        let done = Done {
            pages: self.changed.len(),
            changes: made,
            undone: self.undone,
            open_transactions: open,
            newer_pages: self.newer_pages(),
        };
        Ok((self.db, done))
    }

    /// Pages with a change made after the last one in the logs. The database
    /// was then copied after its logs, or the end of the logs is lost.
    fn newer_pages(&self) -> usize {
        // the highest numbers mark pages cut off, or put back by a snapshot
        const MARKS: u64 = u64::MAX - 15;
        let pages = self.db.chunks_exact(self.shape.size).skip(2);
        pages
            .filter(|p| self.last > 0 && (self.last + 1..MARKS).contains(&q(p, 8)))
            .count()
    }

    /// The page and the line of an entry, from the first page of its tree.
    fn find(&mut self, u: &Undo) -> Result<(u32, usize), String> {
        let mut number = u.tree;
        for _ in 0..MAX_DEPTH {
            let page = self.get(number)?;
            let nodes = page.nodes()?;
            if page.has(FLAG_LEAF) {
                let line = nodes
                    .iter()
                    .position(|n| n.key == u.key && (u.unique || n.data.starts_with(&u.data)));
                return line
                    .map(|l| (number, l))
                    .ok_or_else(|| format!("page {number}: an entry to undo is not there"));
            }
            number = child(&nodes, &u.key, if u.unique { &[] } else { &u.data })
                .map(|l| d(&nodes[l].data, 0))
                .ok_or_else(|| format!("page {number}: a branch with no entries"))?;
        }
        Err(format!("the tree at page {} is too deep", u.tree))
    }

    // -------------------------------------------------------- whole pages --

    fn free_pages(&mut self, r: &[u8]) -> Result<(), String> {
        let dbtime = q(r, 8);
        for entry in r[46..].chunks_exact(16) {
            let number = d(entry, 8);
            if self.wants(number, dbtime, q(entry, 0)) {
                let mut page = self.get(number)?;
                page.empty();
                page.set_dbtime(dbtime);
                self.put(page);
            }
            // out of the tree now, whatever was on it
            self.bad.remove(&number);
        }
        Ok(())
    }

    fn create_tree(&mut self, r: &[u8]) -> Result<(), String> {
        let (number, dbtime, object) = (d(r, 4), q(r, 8), d(r, 32));
        let multiple = r[0] == rec::CREATE_MULTIPLE_EXTENT_FDP;
        let (parent, pages, flags, space) = if multiple {
            (d(r, 44), d(r, 48), d(r, 52), d(r, 36))
        } else {
            let free = d(r, 40).clamp(1, 32) - 1;
            (d(r, 36), d(r, 40), d(r, 44), (1u32 << free) - 1)
        };
        let flags = flags | FLAG_ROOT | FLAG_LEAF;
        if let Some(mut p) = self.make_new(number, object, dbtime, flags) {
            let unique = r[31] & UNIQUE != 0;
            p.set_own_value(&space_header(pages, parent, multiple, unique, space));
            self.put(p);
        }
        if multiple {
            for number in [d(r, 36), d(r, 40)] {
                self.space_root(number, object, dbtime, flags);
            }
        }
        Ok(())
    }

    fn space_root(&mut self, number: u32, object: u32, dbtime: u64, flags: u32) {
        if let Some(p) = self.make_new(number, object, dbtime, flags | FLAG_SPACE_TREE) {
            self.put(p);
            self.stale.insert(number);
        }
    }

    fn convert_tree(&mut self, r: &[u8]) -> Result<(), String> {
        let (number, dbtime) = (d(r, 4), q(r, 8));
        if self.wants(number, dbtime, q(r, 16)) {
            let mut page = self.get(number)?;
            let unique = r[31] & UNIQUE != 0;
            let header = space_header(d(r, 52), d(r, 44), true, unique, d(r, 48));
            page.set_space_header(&header);
            page.set_dbtime(dbtime);
            self.put(page);
        }
        let flags = d(r, 64) | FLAG_ROOT | FLAG_LEAF;
        for space in [d(r, 36), d(r, 40)] {
            self.space_root(space, d(r, 32), dbtime, flags);
        }
        Ok(())
    }

    fn move_page(&mut self, r: &[u8]) -> Result<(), String> {
        let (from, dbtime) = (d(r, 4), q(r, 8));
        let (to, left, right, parent) = (d(r, 32), d(r, 36), d(r, 40), d(r, 44));
        let need_from = self.wants(from, dbtime, q(r, 16));
        let mut source = if need_from {
            Some(self.get(from)?)
        } else {
            None
        };
        if self.wants_new(to, dbtime) {
            if source.is_none() {
                let mut at = 96;
                let head = take(r, &mut at, d(r, 88) as usize);
                let tail = take(r, &mut at, d(r, 92) as usize);
                let middle = self
                    .shape
                    .size
                    .checked_sub(head.len() + tail.len())
                    .ok_or("a moved page of more than a page")?;
                let whole = [head, &vec![0; middle], tail].concat();
                source = Some(Page::parse(self.shape, from, &whole)?);
            }
            if let Some(page) = &source {
                let mut page = page.clone().renumbered(to);
                page.set_dbtime(dbtime);
                self.put(page);
            }
        }
        if let Some(mut page) = source.filter(|_| need_from) {
            page.empty();
            page.set_dbtime(dbtime);
            self.put(page);
        }
        for (number, before, next) in [(left, q(r, 48), true), (right, q(r, 56), false)] {
            if number != 0 && self.wants(number, dbtime, before) {
                let mut page = self.get(number)?;
                if next {
                    page.set_next(to);
                } else {
                    page.set_previous(to);
                }
                page.set_dbtime(dbtime);
                self.put(page);
            }
        }
        if self.wants(parent, dbtime, q(r, 64)) {
            let mut page = self.get(parent)?;
            point(&mut page, d(r, 80) as usize, from, to)?;
            page.set_dbtime(dbtime);
            self.put(page);
        }
        Ok(())
    }

    /// Changes to several pages that belong together.
    fn together(&mut self, records: &[Vec<u8>]) -> Result<(), String> {
        let of = |kind: u8| -> Vec<&[u8]> {
            let same = records.iter().filter(|r| r[0] == kind);
            same.map(Vec::as_slice).collect()
        };
        let (splits, merges) = (of(rec::SPLIT2), of(rec::MERGE2));
        if let Some(leaf) = splits.last() {
            if Self::in_space_tree(leaf, d(leaf, 60)) {
                for r in &splits {
                    for number in [d(r, 4), d(r, 32), d(r, 36)] {
                        self.leave(number, q(r, 8));
                    }
                }
                return Ok(());
            }
            let node = records.iter().find(|r| r[0] != rec::SPLIT2);
            return self.split(&splits, node.map(Vec::as_slice));
        }
        if let Some(leaf) = merges.last() {
            if Self::in_space_tree(leaf, d(leaf, 68)) {
                for r in &merges {
                    for number in [d(r, 4), d(r, 32), d(r, 44)] {
                        self.leave(number, q(r, 8));
                    }
                }
                return Ok(());
            }
            return self.merge(&merges);
        }
        records.iter().try_for_each(|r| self.change(r))
    }

    // ------------------------------------------------------------- splits --

    /// Entries of a page moved to a new one. The records go from the first
    /// page of the tree to the leaf; `node` is the change to the leaf that
    /// needed the room.
    fn split(&mut self, path: &[&[u8]], node: Option<&[u8]>) -> Result<(), String> {
        for (n, r) in path.iter().enumerate() {
            let below = path.get(n + 1).copied();
            // the new entry of a branch: the start of the page split below it
            let entry = match (below, node) {
                (Some(b), _) => Some(Node {
                    flags: 0,
                    key: b.get(110..110 + w(b, 100)).unwrap_or_default().to_vec(),
                    data: d(b, 4).to_le_bytes().to_vec(),
                }),
                (None, Some(r)) => Some(split_node(r)?),
                (None, None) => None,
            };
            if d(r, 32) == 0 {
                self.split_below(r, below, entry)?;
            } else {
                let node = node.filter(|_| below.is_none());
                self.split_page(r, below, entry, node)?;
            }
        }
        Ok(())
    }

    /// A branch with room for the entry of the page split below it.
    fn split_below(
        &mut self,
        r: &[u8],
        below: Option<&[u8]>,
        entry: Option<Node>,
    ) -> Result<(), String> {
        let (number, dbtime) = (d(r, 4), q(r, 8));
        let (Some(below), Some(entry)) = (below, entry) else {
            return Err(format!("page {number}: a split with no page to split"));
        };
        self.not_left(number, dbtime);
        if !self.wants(number, dbtime, q(r, 16)) {
            return Ok(());
        }
        let mut page = self.get(number)?;
        let line = child(&page.nodes()?, &entry.key, &[])
            .ok_or_else(|| format!("page {number}: a branch with no entries"))?;
        let (old, new) = (d(below, 4), d(below, 32));
        point(&mut page, line, old, new)?;
        page.insert(line, &entry)?;
        page.set_dbtime(dbtime);
        self.put(page);
        Ok(())
    }

    fn split_page(
        &mut self,
        r: &[u8],
        below: Option<&[u8]>,
        entry: Option<Node>,
        node: Option<&[u8]>,
    ) -> Result<(), String> {
        const VERTICAL: u8 = 0;
        const APPEND: u8 = 2;
        const NONE: u8 = 0;
        const INSERT: u8 = 1;
        const FLAG_INSERT_AND_REPLACE: u8 = 3;

        let (number, dbtime) = (d(r, 4), q(r, 8));
        let (new_number, right) = (d(r, 32), d(r, 36));
        let (kind, change) = (r[68], r[69]);
        let (at_line, first_moved, count) = (w(r, 70), w(r, 72), w(r, 74));
        let mut at = 110;
        let _key_parent = take(r, &mut at, w(r, 100));
        let _old_start = take(r, &mut at, w(r, 96));
        let new_start = take(r, &mut at, w(r, 98));
        let image = take(r, &mut at, d(r, 106) as usize);

        self.not_left(number, dbtime);
        let need_new = self.wants_new(new_number, dbtime);
        let mut source = if self.wants(number, dbtime, q(r, 16)) {
            Some(self.get(number)?)
        } else {
            None
        };
        // whether the change alone goes to the new page
        let alone =
            kind == APPEND || change == INSERT && first_moved == at_line && at_line + 1 == count;
        if need_new && source.is_none() && !alone {
            if image.is_empty() {
                self.spoil(new_number, || {
                    format!("page {new_number}: made by a split, and what was split is not known")
                });
                return Ok(());
            }
            source = Some(self.image(number, image, r[102])?);
        }

        let wrong = || format!("page {number}: a logged split does not fit it");
        if change != NONE && entry.is_none() {
            return Err(wrong());
        }
        // every entry of both pages, the change made
        let mut nodes = Vec::new();
        let mut replaced = None;
        if let Some(page) = &source {
            nodes = page.nodes()?;
            match (change, entry.clone()) {
                (NONE, _) | (_, None) => {}
                (INSERT, Some(entry)) => {
                    if at_line > nodes.len() {
                        return Err(wrong());
                    }
                    nodes.insert(at_line, entry);
                }
                (_, Some(entry)) => {
                    let node = nodes.get_mut(at_line).ok_or_else(wrong)?;
                    if change == FLAG_INSERT_AND_REPLACE {
                        node.flags &= !LINE_DELETED;
                    }
                    let old = std::mem::replace(&mut node.data, entry.data);
                    replaced = Some((node.key.clone(), old));
                }
            }
            if nodes.len() != count || first_moved > count {
                return Err(wrong());
            }
        }
        if let Some(node) = node {
            self.split_undo(node, replaced);
        }

        let leaf = d(r, 76) & FLAG_LEAF != 0;
        let mut new = self.make_new(new_number, d(r, 64), dbtime, d(r, 76));
        if let Some(page) = &mut new {
            let moved = match (&source, &entry) {
                (Some(_), _) => nodes[first_moved..].to_vec(),
                (None, Some(entry)) => vec![entry.clone()],
                (None, None) => return Err(wrong()),
            };
            let start = match d(r, 92) as i32 {
                ..0 => &[],
                line => moved.get(line as usize).ok_or_else(wrong)?.key.as_slice(),
            };
            page.refill(start, &moved);
        }
        if let Some(page) = &mut source {
            page.set_dbtime(dbtime);
            if kind == VERTICAL {
                page.lines.clear();
                let kept = page.flags() & FLAG_FDP_DELETE;
                page.set_flags(d(r, 80) | kept);
                page.insert(
                    0,
                    &Node {
                        flags: 0,
                        key: Vec::new(),
                        data: new_number.to_le_bytes().to_vec(),
                    },
                )?;
            } else if kind != APPEND {
                page.refill(new_start, &nodes[..first_moved]);
            }
        }
        if let Some(below) = below.filter(|b| d(b, 32) != 0) {
            // the entry behind the new one now is that of the new page below
            let line = at_line + 1;
            let (page, line) = match line.checked_sub(first_moved) {
                Some(line) => (&mut new, line),
                None => (&mut source, line),
            };
            if let Some(page) = page {
                point(page, line, d(below, 4), d(below, 32))?;
            }
        }
        if leaf && kind != VERTICAL {
            if let Some(page) = &mut new {
                page.set_previous(number);
                page.set_next(right);
            }
            if let Some(page) = &mut source {
                page.set_next(new_number);
            }
            if right != 0 && self.wants(right, dbtime, q(r, 40)) {
                let mut page = self.get(right)?;
                page.set_previous(new_number);
                page.set_dbtime(dbtime);
                self.put(page);
            }
        }
        for page in [new, source].into_iter().flatten() {
            self.put(page);
        }
        Ok(())
    }

    /// Note what undoes the change a split was made for.
    fn split_undo(&mut self, r: &[u8], replaced: Option<(Vec<u8>, Vec<u8>)>) {
        if r[31] & VERSIONED == 0 {
            return;
        }
        let id = d(r, 32);
        if r[0] != rec::REPLACE {
            if let Ok(node) = split_node(r) {
                self.remember(r, id, &node.key, &node.data, What::Insert);
            }
        }
        let id = match r[0] {
            rec::REPLACE => id,
            rec::FLAG_INSERT_AND_REPLACE => d(r, 48),
            _ => return,
        };
        match replaced {
            Some((key, old)) => self.remember(r, id, &key, &[], What::Replace(old)),
            None => self.await_undo_info(r, id),
        }
    }

    // ------------------------------------------------------------- merges --

    /// Entries of a leaf moved to the one beside it, or an empty leaf taken
    /// out. The records go from the first page of the tree to the leaf.
    fn merge(&mut self, path: &[&[u8]]) -> Result<(), String> {
        let Some((leaf, above)) = path.split_last() else {
            return Ok(());
        };
        let kind = leaf[85];
        let left = d(leaf, 44);
        self.merge_leaf(leaf)?;
        for (n, r) in above.iter().enumerate() {
            let (number, dbtime, line) = (d(r, 4), q(r, 8), w(r, 29));
            if !self.wants(number, dbtime, q(r, 16)) {
                continue;
            }
            let mut page = self.get(number)?;
            let below = d(path[n + 1], 4);
            let (key_change, delete) = (r[84] & KEY_CHANGE != 0, r[84] & DELETE_NODE != 0);
            let key = leaf.get(96..96 + w(leaf, 86)).unwrap_or_default();
            if kind == FULL_LEFT && delete && key_change {
                point(&mut page, line, below, left)?;
                let before = line.checked_sub(1).ok_or("a merge with no page before")?;
                page.delete(before)?;
            } else if delete {
                let last = page.node(line)?.key.is_empty() && line + 1 == page.lines.len();
                page.delete(line)?;
                if last && line > 0 {
                    set_key(&mut page, line - 1, &[])?;
                }
            } else if key_change {
                let line = if kind == PARTIAL_LEFT {
                    line.wrapping_sub(1)
                } else {
                    line
                };
                set_key(&mut page, line, key)?;
            }
            if r[84] & EMPTY_PAGE != 0 {
                page.empty();
            }
            page.set_dbtime(dbtime);
            self.put(page);
        }
        Ok(())
    }

    fn merge_leaf(&mut self, r: &[u8]) -> Result<(), String> {
        let (number, dbtime, kind) = (d(r, 4), q(r, 8), r[85]);
        let (left, right, from_line) = (d(r, 44), d(r, 32), w(r, 82));
        let image = r.get(96 + w(r, 86)..).unwrap_or_default();
        self.not_left(number, dbtime);
        let mut source = if self.wants(number, dbtime, q(r, 16)) {
            Some(self.get(number)?)
        } else {
            None
        };
        let mut beside = [None, None];
        for (page, (n, before)) in beside.iter_mut().zip([(left, q(r, 48)), (right, q(r, 36))]) {
            if n != 0 && self.wants(n, dbtime, before) {
                *page = Some(self.get(n)?);
            }
        }
        let [mut before, mut after] = beside;
        let to_right = matches!(kind, FULL_RIGHT | PARTIAL_RIGHT);
        let to_left = matches!(kind, FULL_LEFT | PARTIAL_LEFT);
        let into = if to_right { &mut after } else { &mut before };
        if let Some(into) = into.as_mut().filter(|_| to_right || to_left) {
            if source.is_none() {
                if image.is_empty() {
                    let into = into.number;
                    self.spoil(into, || {
                        format!("page {into}: got entries by a merge, and they are not known")
                    });
                    return Ok(());
                }
                source = Some(self.image(number, image, r[88])?);
            }
            let nodes = match &source {
                Some(page) => page.nodes()?,
                None => Vec::new(),
            };
            let moved = if to_right {
                nodes.get(from_line..)
            } else {
                nodes.get(..=from_line)
            };
            let moved = moved.ok_or_else(|| format!("page {number}: a merge does not fit it"))?;
            let start = if to_right { 0 } else { into.lines.len() };
            let live = moved.iter().filter(|n| n.flags & LINE_DELETED == 0);
            for (n, node) in live.enumerate() {
                into.insert(start + n, node)?;
            }
        }
        if let Some(page) = &mut source {
            match kind {
                PARTIAL_RIGHT => page.lines.truncate(from_line),
                PARTIAL_LEFT => {
                    page.lines.drain(..(from_line + 1).min(page.lines.len()));
                }
                _ => {}
            }
            if r[84] & EMPTY_PAGE != 0 {
                page.empty();
            }
        }
        if !matches!(kind, PARTIAL_LEFT | PARTIAL_RIGHT) {
            if let Some(page) = &mut before {
                page.set_next(right);
            }
            if let Some(page) = &mut after {
                page.set_previous(left);
            }
        }
        for mut page in [source, before, after].into_iter().flatten() {
            page.set_dbtime(dbtime);
            self.put(page);
        }
        Ok(())
    }
}

// kinds of merge
const FULL_RIGHT: u8 = 2;
const PARTIAL_RIGHT: u8 = 3;
const FULL_LEFT: u8 = 5;
const PARTIAL_LEFT: u8 = 6;
// what a merge does to a page above the leaf
const KEY_CHANGE: u8 = 1;
const DELETE_NODE: u8 = 2;
const EMPTY_PAGE: u8 = 4;

/// What was done to a database.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Done {
    pub pages: usize,
    pub changes: u64,
    pub undone: u64,
    pub open_transactions: usize,
    pub newer_pages: usize,
}

/// The entry that a change next to a split puts on a leaf.
fn split_node(r: &[u8]) -> Result<Node, String> {
    let (mut at, key, data) = match r[0] {
        rec::INSERT => (50, w(r, 44) + w(r, 46), w(r, 48)),
        rec::FLAG_INSERT_AND_REPLACE => (52, w(r, 44), w(r, 46)),
        rec::REPLACE => (50, 0, w(r, 44) & 0x7fff),
        other => return Err(format!("a split for a change of type {other}")),
    };
    Ok(Node {
        flags: 0,
        key: take(r, &mut at, key).to_vec(),
        data: take(r, &mut at, data).to_vec(),
    })
}

/// The line of a branch that leads to `key` (and `data`, in a tree whose keys
/// are not unique): the first with a greater key, or the last.
fn child(nodes: &[Node], key: &[u8], data: &[u8]) -> Option<usize> {
    let last = nodes.len().checked_sub(1)?;
    let greater = nodes[..last]
        .iter()
        .position(|n| !n.key.is_empty() && n.key.iter().gt(key.iter().chain(data)));
    Some(greater.unwrap_or(last))
}

/// Let line `line` of a branch point to page `new`, not `old`.
fn point(page: &mut Page, line: usize, old: u32, new: u32) -> Result<(), String> {
    let number = page.number;
    let data = &mut page.line_mut(line)?.data;
    if data[..] != old.to_le_bytes() {
        return Err(format!(
            "page {number}: line {line} does not lead to page {old}, as a logged change says"
        ));
    }
    *data = new.to_le_bytes().to_vec();
    Ok(())
}

fn set_key(page: &mut Page, line: usize, key: &[u8]) -> Result<(), String> {
    let mut node = page.node(line)?;
    node.key = key.to_vec();
    node.flags = 0;
    page.delete(line)?;
    page.insert(line, &node)
}

fn take_back(page: &mut Page, line: usize, what: &What) -> Result<(), String> {
    let entry = page.line_mut(line)?;
    match what {
        What::Insert => entry.flags |= LINE_DELETED,
        What::FlagDelete => entry.flags &= !LINE_DELETED,
        What::Replace(old) => entry.data.clone_from(old),
        What::Delta(at, by, size) => add(&mut entry.data, *at, by.wrapping_neg(), *size)?,
    }
    Ok(())
}

fn add(data: &mut [u8], at: usize, by: i64, size: usize) -> Result<(), String> {
    let place = data
        .get_mut(at..at + size)
        .ok_or("a logged addition past the end of an entry")?;
    if size == 4 {
        let old = d(place, 0);
        place.copy_from_slice(&old.wrapping_add(by as u32).to_le_bytes());
    } else {
        let old = q(place, 0);
        place.copy_from_slice(&old.wrapping_add(by as u64).to_le_bytes());
    }
    Ok(())
}

/// What the maintenance of ESE overwrites on a page: entries that are deleted
/// already, or a page out of use.
fn scrub(page: &mut Page, r: &[u8]) -> Result<(), String> {
    const UNUSED_PAGE: u8 = 0x1;
    const DATA: u8 = 1;
    if r[44] & UNUSED_PAGE != 0 {
        page.lines.clear();
        return Ok(());
    }
    let changes = &r[54..];
    if changes.len() != page.lines.len() {
        return Err(format!(
            "page {}: a logged cleaning does not fit it",
            page.number
        ));
    }
    for (line, change) in page.lines.iter_mut().zip(changes) {
        if *change == DATA {
            line.data.fill(b'D');
        }
    }
    Ok(())
}

/// The space header of the first page of a tree.
fn space_header(pages: u32, parent: u32, multiple: bool, unique: bool, space: u32) -> [u8; 16] {
    let flags = u32::from(multiple) | u32::from(!unique) << 1;
    let mut out = [0; 16];
    for (place, v) in out.chunks_exact_mut(4).zip([pages, parent, flags, space]) {
        place.copy_from_slice(&v.to_le_bytes());
    }
    out
}

/// The data of an entry after a change that was logged as its difference
/// (`ErrLGGetAfterImage` in logdiff.cxx).
fn apply_difference(old: &[u8], mut diff: &[u8], wide: bool) -> Result<Vec<u8>, String> {
    let short = "a logged difference is cut short";
    let past = "a logged difference goes past the entry";
    let mut out = Vec::with_capacity(old.len());
    let mut done = 0;
    let mut next = |len: usize| -> Result<&[u8], String> {
        let (head, tail) = diff.split_at_checked(len).ok_or(short)?;
        diff = tail;
        Ok(head)
    };
    while let Ok(head) = next(2) {
        let head = w(head, 0);
        let (offset, same, insert, long) = if wide {
            let flags = next(1)?[0];
            (
                head,
                flags & 0x20 != 0,
                flags & 0x40 != 0,
                flags & 0x80 != 0,
            )
        } else {
            (
                head & 0x1fff,
                head & 0x2000 != 0,
                head & 0x4000 != 0,
                head & 0x8000 != 0,
            )
        };
        let mut length = || -> Result<usize, String> {
            Ok(if long {
                w(next(2)?, 0)
            } else {
                next(1)?[0].into()
            })
        };
        let new_len = length()?;
        let old_len = match (same, insert) {
            (true, _) => new_len,
            (_, true) => 0,
            _ => length()?,
        };
        out.extend_from_slice(old.get(done..offset).ok_or(past)?);
        out.extend_from_slice(next(new_len)?);
        done = offset + old_len;
    }
    out.extend_from_slice(old.get(done..).ok_or(past)?);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHAPE: Shape = Shape {
        size: 4096,
        revision: 0x14,
    };

    /// A replay of a database whose page 5 is a table's, at change 100, with
    /// the entries `a` and `b`.
    fn replay() -> Replay {
        let mut db = vec![0; 8 * SHAPE.size];
        let mut page = Page::new(SHAPE, 5, 9, 100, FLAG_LEAF);
        for (n, key) in [b"a", b"b"].into_iter().enumerate() {
            let node = Node {
                flags: 0,
                key: key.to_vec(),
                data: b"data".to_vec(),
            };
            page.insert(n, &node).unwrap();
        }
        db[6 * SHAPE.size..7 * SHAPE.size].copy_from_slice(&page.bytes().unwrap());
        let mut replay = Replay::new(db, SHAPE, [0; SIGNATURE], Some(1), 1 << 20);
        let s = replay.sessions.entry(2).or_default();
        (s.begun, s.level) = (true, 1);
        replay
    }

    /// The removal of the first entry of page 5.
    fn delete(dbtime: u64, before: u64, flags: u8) -> Vec<u8> {
        let mut r = vec![0; 48];
        r[0] = rec::DELETE;
        r[1] = 2;
        r[3] = 1;
        r[4] = 5;
        r[8..16].copy_from_slice(&dbtime.to_le_bytes());
        r[16..24].copy_from_slice(&before.to_le_bytes());
        r[31] = flags;
        r[36] = 3;
        r
    }

    #[test]
    fn a_page_that_was_free_space_before_it_was_a_tables_gets_its_changes() {
        // the page was written after change 100; the one to the free space is older
        let mut r = replay();
        r.apply(&delete(50, 40, SPACE)).unwrap();
        r.apply(&delete(101, 100, 0)).unwrap();
        assert_eq!(r.page(5).unwrap().nodes().unwrap().len(), 1);
        assert_eq!(r.finish().unwrap().1.changes, 1);
    }

    #[test]
    fn a_page_the_replay_left_behind_is_not_taken_for_a_tables() {
        let mut r = replay();
        r.apply(&delete(101, 100, SPACE)).unwrap();
        r.apply(&delete(102, 101, 0)).unwrap();
        let why = r.finish().unwrap_err();
        assert!(why.contains("page 5 went from the free space"), "{why}");
    }
}
