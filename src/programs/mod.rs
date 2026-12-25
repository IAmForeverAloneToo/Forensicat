//! One row per program: every sign that it ran, from every source, with
//! copies of a record and several records of one run counted once. The rules
//! are in docs/programs.md.
//!
//! The table is made from `timeline.jsonl` on disk in two steps. The first
//! reads it once, a line at a time, and writes the signs to a work file. When
//! all paths are known, the signs are sorted by program and time, outside
//! memory, and each program's row is made from its signs alone. What stays in
//! memory is one entry per program path, and one row.

pub mod identity;
pub mod signs;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::discover::hex;
use crate::output::{self, OutFile, Written};
use crate::sorter::{merge_runs, SpillSorter};
use crate::timefmt::format_ticks;
use identity::{base, package_of, prefetch_name, Kind};

pub const SCHEMA: &str = "forensicat.program/1";
pub const DIR: &str = "programs";
pub const FILE: &str = "programs/programs.jsonl";
pub const CSV: &str = "programs/programs.csv";

/// Signs of one run are at most this far from its first.
const RUN_WINDOW: i64 = 5 * 10_000_000;
/// Runs shown at each end of a row.
const RUNS_SHOWN: usize = 10;
/// Values shown in a row's lists.
const SHOWN: usize = 20;
/// The table's sort needs no more than this, however much the run may use.
const SORT_MEMORY: usize = 64 << 20;
/// Bytes of timeline lines that each worker reads at a time.
const BATCH: usize = 256 << 10;

const CSV_HEADER: &str = "kind,program,name,first_sign_utc,last_sign_utc,runs,first_run_utc,last_run_utc,prefetch_run_count,userassist_run_count,signs,copies,sources,computers,users,sha1,sha256";

/// A sign, or a file Amcache or ShimCache lists, between the two steps.
#[derive(Serialize, Deserialize)]
struct Item {
    kind: Kind,
    key: String,
    /// How the record was tied to the row: its own kind of name.
    by: Kind,
    cut_name: bool,
    source: String,
    listed: bool,
    start: bool,
    copy: bool,
    ticks: Option<i64>,
    written: String,
    pid: Option<u32>,
    computer: Option<String>,
    user: Option<String>,
    command_line: Option<String>,
    parent: Option<String>,
    hashes: Vec<String>,
    run_count: Option<(String, u64)>,
    value: Option<String>,
    line: u64,
    sub: u8,
    sha: String,
    source_id: String,
    rel: String,
    locator: Value,
}

impl Item {
    fn time(&self) -> Option<String> {
        self.ticks.and_then(format_ticks)
    }

    fn reference(&self) -> Map<String, Value> {
        let mut m = Map::new();
        m.insert("source".into(), self.source.clone().into());
        m.insert("time".into(), self.time().into());
        m.insert("timeline_line".into(), self.line.into());
        m.insert("timeline_line_sha256".into(), self.sha.clone().into());
        m.insert("source_id".into(), self.source_id.clone().into());
        m.insert("relative_path".into(), self.rel.clone().into());
        m.insert("locator".into(), self.locator.clone());
        m
    }

    fn reference_with(&self, extra: Value) -> Value {
        let mut m = self.reference();
        if let Value::Object(x) = extra {
            m.extend(x);
        }
        m.into()
    }

    /// Rows in order; a row's items by time, then as on the timeline.
    fn sort_key(&self) -> Vec<u8> {
        let mut k = vec![self.kind as u8];
        k.extend_from_slice(self.key.as_bytes());
        k.push(0);
        k.push(u8::from(self.ticks.is_none()));
        k.extend_from_slice(&((self.ticks.unwrap_or(0) as u64) ^ (1 << 63)).to_be_bytes());
        k.extend_from_slice(&self.line.to_be_bytes());
        k.push(self.sub);
        k
    }
}

/// Every path in the input that a name or a package can stand for.
#[derive(Default)]
struct Paths {
    all: BTreeSet<String>,
    by_name: HashMap<String, Vec<String>>,
    by_prefetch_name: HashMap<String, Vec<String>>,
    by_package: HashMap<String, Vec<String>>,
}

impl Paths {
    fn index(&mut self) {
        for p in &self.all {
            let name = base(p);
            self.by_name
                .entry(name.to_lowercase())
                .or_default()
                .push(p.clone());
            self.by_prefetch_name
                .entry(prefetch_name(name))
                .or_default()
                .push(p.clone());
            if let Some(f) = package_of(p).filter(|_| p.ends_with(".exe")) {
                self.by_package.entry(f.into()).or_default().push(p.clone());
            }
        }
    }

    /// The paths a record without one can belong to.
    fn candidates(&self, kind: Kind, key: &str, cut_name: bool) -> &[String] {
        match kind {
            Kind::Name if cut_name => self.by_prefetch_name.get(&prefetch_name(key)),
            Kind::Name => self.by_name.get(key),
            Kind::Package => self.by_package.get(key),
            Kind::Path | Kind::AppId => None,
        }
        .map_or(&[], |v| v)
    }
}

#[derive(Default, Clone, Serialize, PartialEq, Debug)]
struct SourceCount {
    signs: u64,
    copies: u64,
}

/// What the table holds, for the manifest and the read-back.
#[derive(Default, Clone, PartialEq, Debug)]
struct Totals {
    rows: BTreeMap<String, u64>,
    runs: u64,
    with_runs: u64,
    by_source: BTreeMap<String, SourceCount>,
}

pub struct Programs {
    written: Written,
    csv: Written,
    totals: Totals,
    not_used: BTreeMap<&'static str, u64>,
    listed_only: u64,
}

/// The artifacts that can hold a sign or list a file.
fn wanted(artifact: &[u8], line: &[u8]) -> bool {
    let has = |s: &[u8]| memchr::memmem::find(line, s).is_some();
    match artifact {
        b"evtx" => {
            has(b"\"provider\":\"Microsoft-Windows-Security-Auditing\"")
                || has(b"\"provider\":\"Microsoft-Windows-Sysmon\"")
                || has(b"\"provider\":\"Application Error\"")
                || has(b"\"provider\":\"Microsoft-Windows-TaskScheduler\"")
        }
        b"registry_hive" => [
            &b"\"event_type\":\"userassist_entry\""[..],
            b"\"event_type\":\"bam_entry\"",
            b"\"event_type\":\"app_permission_use\"",
            b"\"event_type\":\"amcache_file\"",
            b"\"event_type\":\"appcompatcache_entry\"",
        ]
        .iter()
        .any(|s| has(s)),
        b"etl" => has(b"\"event_name\":\"Process/"),
        b"srum" => has(b"\"event\":\"recorded\""),
        b"live_data" => has(b"\"list\":\"process\""),
        b"windows_event_transcript" => {
            has(b"\"event_name\":\"Win32kTraceLogging.AppInteractivitySummary\"")
        }
        b"prefetch"
        | b"pca"
        | b"scheduled_task"
        | b"defender_log"
        | b"powershell_transcript"
        | b"windows_timeline"
        | b"windows_app_permissions"
        | b"windows_error_report"
        | b"windows_recall"
        | b"linux_audit"
        | b"linux_syslog"
        | b"systemd_journal" => true,
        _ => false,
    }
}

/// The artifact type of a timeline line, read without parsing the line: a
/// quote inside a JSON string is escaped, so this text is the key itself.
fn artifact_of(line: &[u8]) -> &[u8] {
    const KEY: &[u8] = b"\"artifact\":\"";
    let Some(i) = memchr::memmem::find(line, KEY) else {
        return b"";
    };
    let rest = &line[i + KEY.len()..];
    let end = memchr::memchr(b'"', rest).unwrap_or(0);
    &rest[..end]
}

/// Tells a record from its copies. The timeline is in time order, so only
/// the records of one time are kept.
#[derive(Default)]
struct Copies {
    time: Option<i64>,
    /// The file of the first record with these values.
    seen: HashMap<[u8; 16], String>,
}

/// What a record has in common with its copies.
struct Same {
    values: [u8; 16],
    /// Only in another file is an equal record a copy.
    across_files: bool,
}

impl Copies {
    fn is_copy(&mut self, time: Option<i64>, s: &Same, source_id: &str) -> bool {
        if self.time != time {
            self.time = time;
            self.seen.clear();
        }
        match self.seen.get(&s.values) {
            Some(first) => !s.across_files || first != source_id,
            None => {
                self.seen.insert(s.values, source_id.to_string());
                false
            }
        }
    }
}

fn items(line_no: u64, line: &[u8]) -> Result<Signs, String> {
    let artifact = artifact_of(line);
    let v: Value = serde_json::from_slice(line)
        .map_err(|e| format!("timeline.jsonl line {line_no}: not JSON: {e}"))?;
    let found = signs::find(artifact, &v);
    let mut out = Signs {
        time: v["time"]["filetime"].as_i64(),
        items: Vec::new(),
        prefetch_path: None,
        not_used: found.not_used,
    };
    if found.signs.is_empty() && found.listed.is_none() {
        return Ok(out);
    }
    let sha = hex(&Sha256::digest(line));
    let source_id = v["source"]["source_id"].as_str().unwrap_or("");
    let item = |sub: usize, kind: Kind, key: String, source: &str| Item {
        kind,
        key,
        by: kind,
        cut_name: false,
        source: source.into(),
        listed: false,
        start: false,
        copy: false,
        ticks: None,
        written: String::new(),
        pid: None,
        computer: None,
        user: None,
        command_line: None,
        parent: None,
        hashes: Vec::new(),
        run_count: None,
        value: None,
        line: line_no,
        sub: sub as u8,
        sha: sha.clone(),
        source_id: source_id.into(),
        rel: v["source"]["relative_path"].as_str().unwrap_or("").into(),
        locator: v["locator"].clone(),
    };
    out.prefetch_path = found.prefetch_path.map(|p| (source_id.to_string(), p));
    for (i, mut s) in found.signs.into_iter().enumerate() {
        let same = Same {
            values: signs::identity_hash(&s),
            across_files: s.across_files,
        };
        let Some((kind, key)) = s.id.take() else {
            continue;
        };
        let i = Item {
            cut_name: s.cut_name,
            start: s.start,
            ticks: s.ticks,
            written: s.written,
            pid: s.pid,
            computer: s.computer,
            user: s.user,
            command_line: s.command_line,
            parent: s.parent,
            hashes: s.hashes,
            run_count: s.run_count,
            ..item(i, kind, key, s.source)
        };
        out.items.push((i, Some(same)));
    }
    if let Some(l) = found.listed {
        let i = Item {
            listed: true,
            value: l.value,
            ..item(0, Kind::Path, l.key, l.source)
        };
        out.items.push((i, None));
    }
    Ok(out)
}

/// What one line of the timeline gives.
struct Signs {
    /// The event's time, which its copies have too.
    time: Option<i64>,
    /// Signs, with what tells their copies, and listed files.
    items: Vec<(Item, Option<Same>)>,
    /// A Prefetch file's source ID, and its program's key and path.
    prefetch_path: Option<(String, (String, String))>,
    not_used: Vec<&'static str>,
}

/// Different values in the order they were met.
#[derive(Default)]
struct Distinct {
    shown: Vec<String>,
    seen: HashSet<[u8; 16]>,
}

impl Distinct {
    fn add(&mut self, s: Option<&str>) {
        let Some(s) = s else { return };
        let mut k = [0; 16];
        k.copy_from_slice(&Sha256::digest(s)[..16]);
        if self.seen.insert(k) && self.shown.len() < SHOWN {
            self.shown.push(s.into());
        }
    }
}

struct Run {
    first: i64,
    pid: Option<u32>,
    computer: Option<String>,
    user: Option<String>,
    command_line: Option<String>,
    parent: Option<String>,
    signs: Vec<(String, Value)>,
}

fn host(s: &str) -> String {
    s.split('.').next().unwrap_or("").to_lowercase()
}

impl Run {
    fn new(t: i64) -> Run {
        Run {
            first: t,
            pid: None,
            computer: None,
            user: None,
            command_line: None,
            parent: None,
            signs: Vec::new(),
        }
    }

    /// Whether a sign can belong to this run; 2 when its process ID does.
    fn fits(&self, i: &Item) -> u8 {
        if let (Some(a), Some(b)) = (&self.computer, &i.computer) {
            if host(a) != host(b) {
                return 0;
            }
        }
        match (self.pid, i.pid) {
            (Some(a), Some(b)) if a == b => 2,
            (Some(_), Some(_)) => 0,
            _ => u8::from(!self.signs.iter().any(|(s, _)| *s == i.source)),
        }
    }

    fn add(&mut self, i: &Item) {
        fn first<T: Clone>(a: &mut Option<T>, b: &Option<T>) {
            if a.is_none() {
                a.clone_from(b);
            }
        }
        self.pid = self.pid.or(i.pid);
        first(&mut self.computer, &i.computer);
        first(&mut self.user, &i.user);
        first(&mut self.command_line, &i.command_line);
        first(&mut self.parent, &i.parent);
        self.signs.push((i.source.clone(), i.reference().into()));
    }

    fn json(self) -> Value {
        json!({
            "time": format_ticks(self.first),
            "pid": self.pid,
            "computer": self.computer,
            "user": self.user,
            "command_line": self.command_line,
            "parent": self.parent,
            "signs": self.signs.into_iter().map(|s| s.1).collect::<Vec<_>>(),
        })
    }
}

struct Group {
    class: &'static str,
    by: Kind,
    source: String,
    count: u64,
    without_time: u64,
    copies: u64,
    first: Value,
    last: Value,
}

/// A program's row while its signs are read.
struct Row {
    kind: Kind,
    key: String,
    paths: Distinct,
    computers: Distinct,
    users: Distinct,
    command_lines: Distinct,
    parents: Distinct,
    hashes: Distinct,
    first: Value,
    last: Value,
    groups: BTreeMap<(String, bool, Kind), Group>,
    open: VecDeque<Run>,
    runs: u64,
    first_runs: Vec<Value>,
    last_runs: VecDeque<Value>,
    first_run: Option<i64>,
    last_run: Option<i64>,
    counters: BTreeMap<(String, String), (u64, Value)>,
    /// Amcache and ShimCache: the values met, and those shown.
    listed: BTreeMap<&'static str, (BTreeSet<Option<String>>, Vec<Value>)>,
    signs: u64,
    copies: u64,
}

impl Row {
    fn new(kind: Kind, key: String) -> Row {
        Row {
            kind,
            key,
            paths: Distinct::default(),
            computers: Distinct::default(),
            users: Distinct::default(),
            command_lines: Distinct::default(),
            parents: Distinct::default(),
            hashes: Distinct::default(),
            first: Value::Null,
            last: Value::Null,
            groups: BTreeMap::new(),
            open: VecDeque::new(),
            runs: 0,
            first_runs: Vec::new(),
            last_runs: VecDeque::new(),
            first_run: None,
            last_run: None,
            counters: BTreeMap::new(),
            listed: BTreeMap::new(),
            signs: 0,
            copies: 0,
        }
    }

    fn add(&mut self, i: &Item) {
        if i.listed {
            let name = if i.source == "amcache" {
                "amcache"
            } else {
                "shimcache"
            };
            let (values, shown) = self.listed.entry(name).or_default();
            if values.insert(i.value.clone()) && shown.len() < SHOWN {
                let field = if name == "amcache" {
                    "sha1"
                } else {
                    "file_modified"
                };
                let mut r = i.reference();
                // the time here is the file's or the key's, not a run's
                r.shift_remove("time");
                r.insert(field.into(), i.value.clone().into());
                shown.push(r.into());
            }
            return;
        }
        let g = self
            .groups
            .entry((i.source.clone(), i.start, i.by))
            .or_insert_with(|| Group {
                class: if i.start { "start" } else { "seen" },
                by: i.by,
                source: i.source.clone(),
                count: 0,
                without_time: 0,
                copies: 0,
                first: Value::Null,
                last: Value::Null,
            });
        if i.copy {
            g.copies += 1;
            self.copies += 1;
            return;
        }
        g.count += 1;
        self.signs += 1;
        if i.ticks.is_some() {
            let r = Value::from(i.reference());
            for (first, last) in [
                (&mut g.first, &mut g.last),
                (&mut self.first, &mut self.last),
            ] {
                if first.is_null() {
                    *first = r.clone();
                }
                *last = r.clone();
            }
        } else {
            g.without_time += 1;
        }
        self.paths.add(Some(&i.written));
        self.computers.add(i.computer.as_deref());
        self.users.add(i.user.as_deref());
        self.command_lines.add(i.command_line.as_deref());
        self.parents.add(i.parent.as_deref());
        for h in &i.hashes {
            self.hashes.add(Some(h));
        }
        if let Some((of, n)) = &i.run_count {
            let c = self
                .counters
                .entry((i.source.clone(), of.clone()))
                .or_default();
            if *n > c.0 {
                *c = (*n, i.reference_with(json!({"of": of, "run_count": n})));
            }
        }
        if let (true, Some(t)) = (i.start, i.ticks) {
            self.start(t, i);
        }
    }

    fn start(&mut self, t: i64, i: &Item) {
        while self.open.front().is_some_and(|r| r.first + RUN_WINDOW < t) {
            self.close();
        }
        // max_by_key gives the last of equals, which is the latest run
        let best = self
            .open
            .iter_mut()
            .map(|r| (r.fits(i), r))
            .filter(|(f, _)| *f > 0)
            .max_by_key(|(f, _)| *f);
        if let Some((_, r)) = best {
            return r.add(i);
        }
        let mut r = Run::new(t);
        r.add(i);
        self.open.push_back(r);
        self.runs += 1;
        self.first_run.get_or_insert(t);
        self.last_run = Some(t);
    }

    fn close(&mut self) {
        let Some(r) = self.open.pop_front() else {
            return;
        };
        let r = r.json();
        if self.first_runs.len() < RUNS_SHOWN {
            self.first_runs.push(r);
        } else {
            if self.last_runs.len() == RUNS_SHOWN {
                self.last_runs.pop_front();
            }
            self.last_runs.push_back(r);
        }
    }

    /// The row and its CSV line; `None` for a file nothing shows running.
    fn finish(mut self, paths: &Paths) -> Option<(Value, String)> {
        if self.groups.is_empty() {
            return None;
        }
        while !self.open.is_empty() {
            self.close();
        }
        let name = match self.kind {
            Kind::Path => base(&self.key).to_string(),
            _ => self.key.clone(),
        };
        let time = |t: Option<i64>| t.and_then(format_ticks);
        let counter = |source: &str| {
            self.counters
                .iter()
                .filter(|(k, _)| k.0 == source)
                .map(|(_, v)| v.0)
                .max()
                .map_or(String::new(), |n| n.to_string())
        };
        let hashes = |algorithm: &str| {
            let of: Vec<&str> = self
                .hashes
                .shown
                .iter()
                .filter_map(|h| h.strip_prefix(algorithm))
                .collect();
            of.join("; ")
        };
        let at = |v: &Value| v["time"].as_str().unwrap_or("").to_string();
        let sources: BTreeSet<&str> = self.groups.values().map(|g| g.source.as_str()).collect();
        let cells = [
            self.kind.as_str().to_string(),
            self.key.clone(),
            name.clone(),
            at(&self.first),
            at(&self.last),
            self.runs.to_string(),
            time(self.first_run).unwrap_or_default(),
            time(self.last_run).unwrap_or_default(),
            counter("prefetch"),
            counter("userassist"),
            self.signs.to_string(),
            self.copies.to_string(),
            sources.into_iter().collect::<Vec<_>>().join("; "),
            self.computers.shown.join("; "),
            self.users.shown.join("; "),
            hashes("sha1:"),
            hashes("sha256:"),
        ];
        let csv = cells
            .iter()
            .map(|c| csv_cell(c))
            .collect::<Vec<_>>()
            .join(",");

        let shown = self.first_runs.len() + self.last_runs.len();
        let mut run_list = self.first_runs;
        run_list.extend(self.last_runs);
        let counters_total = self.counters.len();
        // SHOWN highest counters, then in the order of their names
        let mut counters: Vec<_> = self.counters.into_iter().collect();
        counters.sort_by(|a, b| b.1 .0.cmp(&a.1 .0).then_with(|| a.0.cmp(&b.0)));
        counters.truncate(SHOWN);
        let signs: Vec<Value> = self
            .groups
            .into_values()
            .map(|g| {
                json!({
                    "source": g.source,
                    "class": g.class,
                    "matched_by": g.by.as_str(),
                    "count": g.count,
                    "without_time": g.without_time,
                    "copies": g.copies,
                    "first": g.first,
                    "last": g.last,
                })
            })
            .collect();
        let mut row = json!({
            "forensicat_schema": SCHEMA,
            "kind": self.kind.as_str(),
            "program": self.key,
            "name": name,
            "paths": self.paths.shown,
            "paths_total": self.paths.seen.len(),
            "first_sign": self.first,
            "last_sign": self.last,
            "runs": {
                "count": self.runs,
                "first": time(self.first_run),
                "last": time(self.last_run),
                "shown": run_list,
                "not_shown": self.runs - shown as u64,
            },
            "reported_run_counts": counters.into_iter().map(|c| c.1 .1).collect::<Vec<_>>(),
            "reported_run_counts_total": counters_total,
            "signs": signs,
        });
        for (k, d) in [
            ("computers", self.computers),
            ("users", self.users),
            ("command_lines", self.command_lines),
            ("parents", self.parents),
            ("hashes", self.hashes),
        ] {
            row[format!("{k}_total")] = d.seen.len().into();
            row[k] = d.shown.into();
        }
        let mut files = json!({});
        for name in ["amcache", "shimcache"] {
            let (values, shown) = self.listed.remove(name).unwrap_or_default();
            files[name] = shown.into();
            files[format!("{name}_total")] = values.len().into();
        }
        row["files"] = files;
        if self.kind != Kind::Path {
            // a name from Prefetch is cut, and then has its own candidates
            let mut same: Vec<&String> = paths
                .candidates(self.kind, &self.key, false)
                .iter()
                .chain(paths.candidates(self.kind, &self.key, true))
                .collect();
            same.sort();
            same.dedup();
            row["same_name_total"] = same.len().into();
            same.truncate(SHOWN);
            row["same_name"] = json!(same);
        }
        Some((row, csv))
    }
}

/// A CSV cell. A spreadsheet runs text that starts like a formula, and the
/// evidence chooses this text.
fn csv_cell(s: &str) -> String {
    let guard = if s.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        "'"
    } else {
        ""
    };
    if s.contains(['"', ',', '\n', '\r']) {
        format!("\"{guard}{}\"", s.replace('"', "\"\""))
    } else {
        format!("{guard}{s}")
    }
}

struct Writer {
    rows: OutFile,
    csv: OutFile,
    totals: Totals,
    listed_only: u64,
}

impl Writer {
    fn row(&mut self, row: Row, paths: &Paths) -> Result<(), String> {
        let Some((v, csv)) = row.finish(paths) else {
            self.listed_only += 1;
            return Ok(());
        };
        self.totals.add(&v);
        let b = serde_json::to_vec(&v).map_err(|e| e.to_string())?;
        self.rows.line(&b).map_err(|e| format!("{FILE}: {e}"))?;
        // a quoted cell can hold line ends
        self.csv
            .write_all(format!("{csv}\r\n").as_bytes())
            .map_err(|e| format!("{CSV}: {e}"))
    }
}

impl Totals {
    fn add(&mut self, row: &Value) {
        *self
            .rows
            .entry(row["kind"].as_str().unwrap_or("").into())
            .or_default() += 1;
        let runs = row["runs"]["count"].as_u64().unwrap_or(0);
        self.runs += runs;
        self.with_runs += u64::from(runs > 0);
        for g in row["signs"].as_array().into_iter().flatten() {
            let c = self
                .by_source
                .entry(g["source"].as_str().unwrap_or("").into())
                .or_default();
            c.signs += g["count"].as_u64().unwrap_or(0);
            c.copies += g["copies"].as_u64().unwrap_or(0);
        }
    }
}

/// Lines of the timeline that wait to be read by the workers.
#[derive(Default)]
struct Batch {
    data: Vec<u8>,
    /// Line number, and where the line ends in `data`.
    lines: Vec<(u64, usize)>,
}

impl Batch {
    fn push(&mut self, n: u64, line: &[u8]) {
        self.data.extend_from_slice(line);
        self.lines.push((n, self.data.len()));
    }

    /// The signs of every line, in the order of the lines.
    fn signs(&mut self, workers: usize) -> Result<Vec<Signs>, String> {
        let mut from = 0;
        let lines: Vec<(u64, &[u8])> = self
            .lines
            .iter()
            .map(|&(n, to)| (n, &self.data[std::mem::replace(&mut from, to)..to]))
            .collect();
        let read = |part: &[(u64, &[u8])]| -> Result<Vec<Signs>, String> {
            part.iter().map(|&(n, line)| items(n, line)).collect()
        };
        let mut all = Vec::with_capacity(lines.len());
        std::thread::scope(|s| {
            let running: Vec<_> = lines
                .chunks(lines.len().div_ceil(workers.max(1)).max(1))
                .map(|part| s.spawn(|| read(part)))
                .collect();
            for r in running {
                all.extend(r.join().map_err(|_| "a worker stopped".to_string())??);
            }
            Ok::<_, String>(())
        })?;
        self.data.clear();
        self.lines.clear();
        Ok(all)
    }
}

/// Makes the table from the timeline on disk.
pub fn build(
    out: &Path,
    timeline: &Written,
    sort_memory: usize,
    workers: usize,
) -> Result<Programs, String> {
    let dir = out.join(DIR);
    fs::create_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let io = |what: &'static str| move |e: std::io::Error| format!("{what}: {e}");

    // ---- the signs, and every path that a name can stand for ----
    let mut paths = Paths::default();
    let mut prefetch: HashMap<String, (String, String)> = HashMap::new();
    let mut copies = Copies::default();
    let mut emitted: BTreeMap<String, SourceCount> = BTreeMap::new();
    let mut not_used: BTreeMap<&'static str, u64> = BTreeMap::new();
    let mut work = OutFile::create(&dir, "signs.work").map_err(io("programs/signs.work"))?;
    let mut keep = |found: Signs| -> Result<(), String> {
        for s in found.not_used {
            *not_used.entry(s).or_default() += 1;
        }
        if let Some((file, path)) = found.prefetch_path {
            paths.all.insert(path.0.clone());
            prefetch.insert(file, path);
        }
        for (mut i, same) in found.items {
            i.copy = same.is_some_and(|s| copies.is_copy(found.time, &s, &i.source_id));
            if i.kind == Kind::Path && !paths.all.contains(&i.key) {
                paths.all.insert(i.key.clone());
            }
            if !i.listed {
                let c = emitted.entry(i.source.clone()).or_default();
                if i.copy {
                    c.copies += 1;
                } else {
                    c.signs += 1;
                }
            }
            let b = serde_json::to_vec(&i).map_err(|e| e.to_string())?;
            work.line(&b).map_err(io("programs/signs.work"))?;
        }
        Ok(())
    };
    let mut batch = Batch::default();
    let read = output::read_lines(&out.join("timeline.jsonl"), |n, line| {
        if wanted(artifact_of(line), line) {
            batch.push(n, line);
            if batch.data.len() >= BATCH * workers {
                return batch.signs(workers)?.into_iter().try_for_each(&mut keep);
            }
        }
        Ok(())
    })
    .and_then(|w| {
        batch.signs(workers)?.into_iter().try_for_each(&mut keep)?;
        Ok(w)
    })
    .map_err(|e| format!("reading timeline.jsonl: {e}"))?;
    if read.sha256 != timeline.sha256 || read.lines != timeline.lines {
        return Err("timeline.jsonl changed between writing and reading".into());
    }
    let work_written = work.finish().map_err(io("programs/signs.work"))?;
    paths.index();

    // ---- by program and time ----
    let mut sorter = SpillSorter::new(&dir, "sort", sort_memory.min(SORT_MEMORY));
    let work_path = dir.join("signs.work");
    let read = output::read_lines(&work_path, |_, line| {
        let mut i: Item = serde_json::from_slice(line).map_err(|e| e.to_string())?;
        if let (true, Some((key, path))) = (i.source == "prefetch", prefetch.get(&i.source_id)) {
            i.kind = Kind::Path;
            i.by = Kind::Path;
            i.key.clone_from(key);
            i.written.clone_from(path);
        } else if let [one] = paths.candidates(i.kind, &i.key, i.cut_name) {
            i.kind = Kind::Path;
            i.key.clone_from(one);
        }
        let b = serde_json::to_vec(&i).map_err(|e| e.to_string())?;
        sorter.push(i.sort_key(), b).map_err(io("programs/sort"))
    })
    .map_err(|e| format!("programs/signs.work: {e}"))?;
    if read.sha256 != work_written.sha256 {
        return Err("programs/signs.work changed between writing and reading".into());
    }
    fs::remove_file(&work_path).map_err(io("programs/signs.work"))?;
    let runs = sorter.finish().map_err(io("programs/sort"))?;

    // ---- one row from each program's signs ----
    let mut w = Writer {
        rows: OutFile::create(&dir, "programs.jsonl").map_err(io(FILE))?,
        csv: OutFile::create(&dir, "programs.csv").map_err(io(CSV))?,
        totals: Totals::default(),
        listed_only: 0,
    };
    w.csv
        .write_all(format!("{CSV_HEADER}\r\n").as_bytes())
        .map_err(io(CSV))?;
    let mut row: Option<Row> = None;
    merge_runs(&dir, "sort", runs, &mut |b| {
        let i: Item = serde_json::from_slice(b).map_err(std::io::Error::other)?;
        if !matches!(&row, Some(r) if r.kind == i.kind && r.key == i.key) {
            if let Some(done) = row.replace(Row::new(i.kind, i.key.clone())) {
                w.row(done, &paths).map_err(std::io::Error::other)?;
            }
        }
        if let Some(r) = &mut row {
            r.add(&i);
        }
        Ok(())
    })
    .map_err(io("programs"))?;
    if let Some(done) = row {
        w.row(done, &paths)?;
    }
    if w.totals.by_source != emitted {
        return Err(format!(
            "signs were lost between the timeline and the table: {emitted:?} found, {:?} in rows",
            w.totals.by_source
        ));
    }
    Ok(Programs {
        written: w.rows.finish().map_err(io(FILE))?,
        csv: w.csv.finish().map_err(io(CSV))?,
        totals: w.totals,
        not_used,
        listed_only: w.listed_only,
    })
}

/// Reads both files back and counts them again.
pub fn reconcile(out: &Path, p: &Programs) -> Vec<String> {
    let mut problems = Vec::new();
    let mut totals = Totals::default();
    let mut last: Option<(Kind, String)> = None;
    let read = output::read_lines(&out.join(FILE), |n, line| {
        let v: Value =
            serde_json::from_slice(line).map_err(|e| format!("line {n}: not JSON: {e}"))?;
        if v["forensicat_schema"] != SCHEMA {
            return Err(format!("line {n}: wrong schema"));
        }
        let kind: Kind =
            serde_json::from_value(v["kind"].clone()).map_err(|e| format!("line {n}: {e}"))?;
        let at = (kind, v["program"].as_str().unwrap_or("").to_string());
        if last.as_ref().is_some_and(|l| *l >= at) {
            return Err(format!("line {n}: not in order, or a program twice"));
        }
        last = Some(at);
        totals.add(&v);
        Ok(())
    });
    match read {
        Ok(w) if w.sha256 == p.written.sha256 && w.lines == p.written.lines => {
            if totals != p.totals {
                problems.push(format!("{FILE}: its counts differ from what was written"));
            }
        }
        Ok(_) => problems.push(format!("{FILE}: not the file that was written")),
        Err(e) => problems.push(format!("{FILE}: {e}")),
    }
    match output::sha256_of(&out.join(CSV)) {
        Ok(h) if h == p.csv.sha256 => {}
        Ok(_) => problems.push(format!("{CSV}: not the file that was written")),
        Err(e) => problems.push(format!("{CSV}: {e}")),
    }
    problems
}

impl Programs {
    pub fn outputs(&self) -> [(&'static str, &Written); 2] {
        [(FILE, &self.written), (CSV, &self.csv)]
    }

    /// The manifest's `programs` block.
    pub fn manifest(&self) -> Value {
        json!({
            "note": "One row per program with every sign that it ran. A run is a different start on record, not how often the program ran. copies are the same record held again, counted once. not_used are records of these sources that name no program. A program without a row was not shown to run by the sources in this input; that is not proof that it did not.",
            "schema": SCHEMA,
            "files": [FILE, CSV],
            "documentation": "docs/programs.md",
            "rows": self.written.lines,
            "rows_by_kind": self.totals.rows,
            "rows_with_runs": self.totals.with_runs,
            "runs": self.totals.runs,
            "signs": self.totals.by_source,
            "not_used": self.not_used,
            "files_listed_without_a_sign": self.listed_only,
        })
    }

    pub fn report_section(&self) -> String {
        let mut o = String::from("## Programs that ran\n\n");
        let _ = writeln!(
            o,
            "`{FILE}` has one row per program with every sign that it ran, and `{CSV}` the main columns for a spreadsheet: {} programs, {} of them with a known start, {} different starts in all. The rules are in `docs/programs.md`.\n",
            self.written.lines, self.totals.with_runs, self.totals.runs
        );
        let _ = writeln!(
            o,
            "Starts are those on record, not how often a program ran. A copy is the same record held again, in a snapshot for example, and is not counted as a sign. A program without a row is one that these sources do not show running, which is no proof that it did not. {} more files are listed by Amcache or ShimCache only, which does not prove a run.\n",
            self.listed_only
        );
        if self.totals.by_source.is_empty() {
            o.push_str("No record in the input shows a program running.\n\n");
            return o;
        }
        o.push_str("| Source | Signs | Copies |\n|---|---:|---:|\n");
        for (s, c) in &self.totals.by_source {
            let _ = writeln!(o, "| {s} | {} | {} |", c.signs, c.copies);
        }
        o.push('\n');
        o
    }
}
