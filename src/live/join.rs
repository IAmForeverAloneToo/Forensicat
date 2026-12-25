//! Ties each running process of a process list to what other artifacts
//! recorded about it, and writes one line per process to
//! `live/processes.jsonl`. The rules are in docs/live-data.md.
//!
//! The joins are made from `timeline.jsonl` on disk, read once, a line at a
//! time. A process is identified by its ID together with its start time: the
//! ID alone is reused, so a record that names the ID before the process
//! started belongs to an earlier one and is only counted. Every record a
//! line names is given by its timeline line number and that line's SHA-256,
//! and the file is read back against the timeline afterwards.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;
use std::fs;
use std::ops::Range;
use std::path::Path;
use std::rc::Rc;

use forensicat_core::live::List;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use super::Kept;
use crate::discover::hex;
use crate::lines::{self, Batch, Head};
use crate::output::{self, OutFile, Written};
use crate::run::FileEntry;

pub const SCHEMA: &str = "forensicat.live-process/1";
pub const DIR: &str = "live";
pub const FILE: &str = "live/processes.jsonl";

const SECOND: i64 = 10_000_000;
/// How long after a process's start time (or, for clock rounding, before)
/// the event that records its creation can be.
const CREATION_AFTER: i64 = 5 * SECOND;
const CREATION_BEFORE: i64 = SECOND;
/// Prefetch keeps a run's time when the process starts.
const PREFETCH_NEAR: i64 = SECOND;
/// Linux derives a start time from clock ticks since boot, so it can differ
/// from a log's clock by about this much.
const LINUX_SLACK: i64 = 2 * SECOND;
/// Records shown per process and kind; all of them are counted.
const SHOWN: usize = 20;
/// Records shown over all processes.
const SHOWN_TOTAL: usize = 200_000;
/// Process lists joined for one collection.
const LISTS_PER_ROOT: usize = 16;
/// Amcache hashes at most this much of a file.
const AMCACHE_HASHED: u64 = 31_457_280;
/// A Prefetch file's executable name: 30 UTF-16 units, the last one zero.
const PREFETCH_NAME: usize = 29;

const SRUM_SUMS: [&str; 6] = [
    "BytesSent",
    "BytesRecvd",
    "ForegroundBytesRead",
    "ForegroundBytesWritten",
    "BackgroundBytesRead",
    "BackgroundBytesWritten",
];

struct Source {
    id: String,
    rel: String,
}

/// A timeline line.
#[derive(Clone)]
struct Ref {
    line: u64,
    sha: [u8; 32],
    source: Rc<Source>,
    locator: Value,
    time: Value,
}

impl Ref {
    fn json(&self, extra: Value) -> Value {
        let mut m = Map::new();
        m.insert("timeline_line".into(), self.line.into());
        m.insert("timeline_line_sha256".into(), hex(&self.sha).into());
        m.insert("time".into(), self.time.clone());
        m.insert("source_id".into(), self.source.id.clone().into());
        m.insert("relative_path".into(), self.source.rel.clone().into());
        m.insert("locator".into(), self.locator.clone());
        if let Value::Object(x) = extra {
            m.extend(x);
        }
        Value::Object(m)
    }
}

/// A path without its drive or volume, in lower case, with backslashes:
/// `C:\Windows\x.exe`, `\Device\HarddiskVolume3\Windows\x.exe` and
/// `\VOLUME{01d9...}\WINDOWS\X.EXE` are all `\windows\x.exe`. Prefetch and
/// SRUM name a volume in a way that no other artifact ties to a drive letter.
fn path_key(p: &str) -> String {
    let low = p.to_lowercase();
    let low = low
        .strip_prefix(r"\\?\")
        .or_else(|| low.strip_prefix(r"\??\"))
        .unwrap_or(&low);
    let b = low.as_bytes();
    if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        return low[2..].into();
    }
    if low.starts_with(r"\volume{") {
        return low[1..].find('\\').map_or("", |i| &low[1 + i..]).into();
    }
    if let Some(rest) = low.strip_prefix(r"\device\") {
        if rest.starts_with("harddiskvolume") {
            return rest.find('\\').map_or("", |i| &rest[i..]).into();
        }
    }
    low.into()
}

fn base(p: &str) -> &str {
    p.rsplit(['\\', '/']).next().unwrap_or(p)
}

fn prefetch_name(file_name: &str) -> String {
    let u: Vec<u16> = file_name.to_uppercase().encode_utf16().collect();
    String::from_utf16_lossy(&u[..u.len().min(PREFETCH_NAME)])
}

/// The family name of a package from its full name, both in lower case:
/// `name_version_architecture_resource_publisher` gives `name_publisher`.
/// SRUM writes the full name, whose version changes with every update.
fn family_of(full: &str) -> Option<String> {
    let mut parts = full.split('_');
    let (name, publisher) = (parts.next()?, parts.next_back()?);
    (parts.count() >= 3 && !name.is_empty() && !publisher.is_empty())
        .then(|| format!("{name}_{publisher}"))
}

/// The family name of the package a program belongs to, from its path.
fn package_of(key: &str) -> Option<String> {
    let folder = |parent: &str| {
        let (_, rest) = key.split_once(parent)?;
        rest.split_once('\\').map(|x| x.0)
    };
    if let Some(full) = folder(r"\windowsapps\") {
        return family_of(full);
    }
    folder(r"\windows\systemapps\")
        .filter(|f| f.contains('_'))
        .map(Into::into)
}

/// What SRUM names an application by, and the account (empty for a service,
/// whose rows are its own): `("path", path, "", user)`,
/// `("package", family, program or "", user)`, `("service", name, "", "")` or
/// `("name", name, "", user)`.
type SrumKey = (&'static str, String, String, String);

/// Events that name a process: how many, and the first ones.
#[derive(Default)]
struct Named {
    count: u64,
    shown: Vec<Value>,
}

/// Rows of one SRUM table for one program and account, in time order, with
/// running totals.
#[derive(Default)]
struct SrumRows {
    rows: Vec<(i64, Ref, [i128; 6])>,
    has: [bool; 6],
}

struct Pf {
    executable: String,
    hash: Value,
    run_count: Value,
    /// Loaded files with the executable's name.
    paths: Vec<String>,
    runs: Vec<(i64, Ref, Value)>,
}

struct Am {
    path: Option<String>,
    sha1: Option<String>,
    r: Ref,
    key_time: bool,
}

/// What was found for one process while the timeline is read.
#[derive(Default)]
struct Found {
    /// The process's own event.
    own: Option<Ref>,
    own_source: Value,
    own_time: Value,
    /// Creation events: distance from the start, and the reference.
    creation: Vec<(i64, Value)>,
    named: Named,
    written: BTreeMap<String, u64>,
    earlier: u64,
    earlier_creation: Option<Value>,
    later: u64,
    audit: Named,
    audit_exec: Option<Value>,
    journal: Named,
    syslog: Named,
}

/// One process list and everything it is joined with.
struct Ctx<'a> {
    kept: &'a Kept,
    file: &'a FileEntry,
    root: String,
    pids: HashMap<u32, usize>,
    /// Process IDs the list has more than once: they identify nothing.
    repeated: HashSet<u32>,
    logon_ids: HashSet<String>,
    /// Path keys of the running programs.
    paths: HashSet<String>,
    exe_names: HashSet<String>,
    services: HashMap<String, Vec<u32>>,
    packages: HashSet<String>,
    /// Names of the processes that have no program file, such as System.
    names: HashSet<String>,
    sha1: HashMap<String, (String, Option<u64>)>,
    hashes: HashSet<String>,
    found: Vec<Found>,
    logons: HashMap<String, Vec<(i64, Value)>>,
    prefetch: HashMap<String, BTreeMap<String, Pf>>,
    srum: HashMap<SrumKey, BTreeMap<String, SrumRows>>,
    srum_name_only: HashMap<String, u64>,
    amcache: BTreeMap<(String, bool, u64), Am>,
    n: Counts,
}

#[derive(Default, serde::Serialize)]
struct Counts {
    /// Event log records of this host.
    event_log: u64,
    /// Of those, process creations (Security 4688, Sysmon 1).
    event_log_process_creations: u64,
    /// Event log records of another computer, not joined.
    event_log_other_host: u64,
    prefetch_runs: u64,
    srum_rows: u64,
    amcache_files: u64,
    linux_audit: u64,
    systemd_journal: u64,
    linux_syslog: u64,
}

/// The joins that were made, for the manifest and the report.
pub struct Joined {
    pub written: Written,
    lists: Vec<Value>,
    not_joined: Vec<String>,
}

/// The collection a process list belongs to: everything beside its
/// `09_LiveData` folder. A list found anywhere else goes with the whole input
/// when it is the only one, and with its own folder otherwise.
fn root_of(rel: &str, only: bool) -> String {
    let low = rel.to_ascii_lowercase();
    if low.starts_with("09_livedata/") {
        return String::new();
    }
    if let Some(i) = low.rfind("/09_livedata/") {
        return rel[..=i].into();
    }
    if only {
        return String::new();
    }
    rel.rfind('/').map_or(String::new(), |i| rel[..=i].into())
}

/// A previous Windows installation's files say nothing about what runs now.
fn is_old_windows(rel: &str) -> bool {
    rel.split('/').any(|p| {
        p.eq_ignore_ascii_case("10_WindowsOld") || p.to_ascii_lowercase().starts_with("windows.old")
    })
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// The artifact type of a timeline line, read without parsing the line. A
/// quote inside a JSON string is escaped, so this text is the key itself.
fn artifact_of(line: &[u8]) -> &[u8] {
    const KEY: &[u8] = b"\"artifact\":\"";
    let Some(i) = find(line, KEY) else {
        return b"";
    };
    let rest = &line[i + KEY.len()..];
    let end = rest.iter().position(|b| *b == b'"').unwrap_or(0);
    &rest[..end]
}

fn pid_of(s: &str) -> Option<u32> {
    match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        Some(h) => u32::from_str_radix(h, 16).ok(),
        None => s.parse().ok(),
    }
}

impl<'a> Ctx<'a> {
    fn new(
        file: &'a FileEntry,
        kept: &'a Kept,
        root: String,
        services: Option<&Kept>,
        files: Option<&Kept>,
    ) -> Ctx<'a> {
        let mut c = Ctx {
            kept,
            file,
            root,
            pids: HashMap::new(),
            repeated: HashSet::new(),
            logon_ids: HashSet::new(),
            paths: HashSet::new(),
            exe_names: HashSet::new(),
            services: HashMap::new(),
            packages: HashSet::new(),
            names: HashSet::new(),
            sha1: HashMap::new(),
            hashes: HashSet::new(),
            found: Vec::new(),
            logons: HashMap::new(),
            prefetch: HashMap::new(),
            srum: HashMap::new(),
            srum_name_only: HashMap::new(),
            amcache: BTreeMap::new(),
            n: Counts::default(),
        };
        for (i, p) in kept.processes.iter().enumerate() {
            c.found.push(Found::default());
            if c.pids.insert(p.pid, i).is_some() {
                c.repeated.insert(p.pid);
            }
            if let Some(l) = &p.logon_id {
                c.logon_ids.insert(l.clone());
            }
            if let Some(path) = &p.image_path {
                let key = path_key(path);
                c.packages.extend(package_of(&key));
                if let Some((sha1, size)) = files.and_then(|f| f.sha1.get(&path.to_lowercase())) {
                    c.hashes.insert(sha1.clone());
                    c.sha1.insert(key.clone(), (sha1.clone(), *size));
                }
                c.exe_names.insert(prefetch_name(base(path)));
                c.paths.insert(key);
            } else {
                c.names.insert(p.name.to_lowercase());
            }
        }
        for p in &c.repeated {
            c.pids.remove(p);
        }
        for (pid, names) in services.iter().flat_map(|s| &s.services) {
            for n in names {
                c.services.entry(n.to_lowercase()).or_default().push(*pid);
            }
        }
        c
    }

    fn windows(&self) -> bool {
        self.kept.platform == "windows"
    }

    /// Whether `t` is while the process at `i` was known to run.
    fn running(&self, i: usize, t: i64, slack: i64) -> Option<bool> {
        let start = self.kept.processes[i].start?;
        Some(t >= start - slack && t <= self.kept.taken.unwrap_or(i64::MAX))
    }
}

struct Joiner<'a> {
    lists: Vec<Ctx<'a>>,
    /// Lists by root.
    roots: HashMap<String, Vec<usize>>,
    /// Lists for each source, by source ID.
    by_source: HashMap<String, (Rc<Source>, Vec<usize>)>,
    shown: usize,
}

impl Joiner<'_> {
    fn lists_for(&mut self, v: &Value) -> (Rc<Source>, Vec<usize>) {
        let id = v["source"]["source_id"].as_str().unwrap_or("");
        if let Some((s, l)) = self.by_source.get(id) {
            return (s.clone(), l.clone());
        }
        let rel = v["source"]["relative_path"].as_str().unwrap_or("");
        let mut found = Vec::new();
        if !is_old_windows(rel) {
            // the nearest collection the file is in
            let mut end = rel.rfind('/').map_or(0, |i| i + 1);
            loop {
                if let Some(l) = self.roots.get(&rel[..end]) {
                    found = l.clone();
                    break;
                }
                if end == 0 {
                    break;
                }
                end = rel[..end - 1].rfind('/').map_or(0, |i| i + 1);
            }
        }
        let s = Rc::new(Source {
            id: id.into(),
            rel: rel.into(),
        });
        self.by_source.insert(id.into(), (s.clone(), found.clone()));
        (s, found)
    }

    fn show(&mut self, n: impl FnOnce(&mut Self) -> &mut Named, r: impl FnOnce() -> Value) {
        let room = self.shown < SHOWN_TOTAL;
        let named = n(self);
        named.count += 1;
        if named.shown.len() < SHOWN && room {
            named.shown.push(r());
            self.shown += 1;
        }
    }

    /// Take the lines of a batch that [`wanted`] kept, in order.
    fn batch(&mut self, b: Wanted) {
        for (n, line, v) in b.lines {
            self.line(n, &b.batch.bytes()[line], v);
        }
    }

    fn line(&mut self, n: u64, line: &[u8], v: Value) {
        let artifact = artifact_of(line);
        let (source, lists) = self.lists_for(&v);
        if lists.is_empty() {
            return;
        }
        let mut made: Option<Ref> = None;
        let mut reference = || {
            made.get_or_insert_with(|| Ref {
                line: n,
                sha: Sha256::digest(line).into(),
                source: source.clone(),
                locator: v["locator"].clone(),
                time: v["time"]["value"].clone(),
            })
            .clone()
        };
        let time = v["time"]["filetime"].as_i64();
        for l in lists {
            match artifact {
                b"live_data" => self.own(l, &v, &mut reference),
                b"evtx" => self.evtx(l, &v, time, &mut reference),
                b"prefetch" if self.lists[l].windows() => {
                    self.prefetch(l, &v, time, &mut reference)
                }
                b"srum" if self.lists[l].windows() => self.srum(l, &v, time, &mut reference),
                b"registry_hive" if self.lists[l].windows() => self.amcache(l, &v, &mut reference),
                b"linux_audit" | b"systemd_journal" | b"linux_syslog"
                    if !self.lists[l].windows() =>
                {
                    self.linux(l, artifact, &v, time, &mut reference)
                }
                _ => {}
            }
        }
    }

    /// The process's own event.
    fn own(&mut self, l: usize, v: &Value, r: &mut dyn FnMut() -> Ref) {
        let c = &mut self.lists[l];
        if v["source"]["source_id"] != c.file.source_id.as_str() {
            return;
        }
        let Some(item) = v["locator"]["item"].as_u64() else {
            return;
        };
        if let Ok(i) = c.kept.processes.binary_search_by_key(&item, |p| p.item) {
            c.found[i].own = Some(r());
            c.found[i].own_source = v["source"].clone();
            c.found[i].own_time = v["time"].clone();
        }
    }

    fn evtx(&mut self, l: usize, v: &Value, time: Option<i64>, r: &mut dyn FnMut() -> Ref) {
        let e = &v["event"];
        let c = &mut self.lists[l];
        if !c.windows() {
            return;
        }
        if let Some(computer) = e["computer"].as_str() {
            let short = |s: &str| s.split('.').next().unwrap_or("").to_lowercase();
            if short(computer) != short(&c.kept.host) {
                c.n.event_log_other_host += 1;
                return;
            }
        }
        c.n.event_log += 1;
        let provider = e["provider"].as_str().unwrap_or("");
        let id = e["event_id"].as_str().unwrap_or("");
        let security = provider == "Microsoft-Windows-Security-Auditing";
        let sysmon = provider == "Microsoft-Windows-Sysmon";
        let wmi = provider == "Microsoft-Windows-WMI-Activity";
        let field = |name: &str| {
            e["payload"]
                .as_array()?
                .iter()
                .find(|p| p["name"] == name)?["value"]
                .as_str()
        };
        // the process a creation event is about, and its program
        let created = match (security, sysmon, id) {
            (true, _, "4688") => Some((field("NewProcessId"), field("NewProcessName"))),
            (_, true, "1") => Some((field("ProcessId"), field("Image"))),
            _ => None,
        };
        c.n.event_log_process_creations += u64::from(created.is_some());
        let Some(t) = time else { return };
        let what = json!({"provider": provider, "event_id": id});

        if security && id == "4624" {
            if let Some(logon) = field("TargetLogonId").map(str::to_ascii_lowercase) {
                if c.logon_ids.contains(&logon) {
                    let x = r().json(json!({
                        "logon_type": field("LogonType"),
                        "user": field("TargetUserName"),
                        "domain": field("TargetDomainName"),
                        "address": field("IpAddress"),
                    }));
                    c.logons.entry(logon).or_default().push((t, x));
                }
            }
        }

        let mut pids: Vec<u32> = Vec::new();
        if security || sysmon || wmi {
            for p in e["payload"].as_array().into_iter().flatten() {
                let name = p["name"]
                    .as_str()
                    .or_else(|| p["path"].as_str().map(base))
                    .unwrap_or("");
                if name.len() >= 9 && name.to_ascii_lowercase().ends_with("processid") {
                    if let Some(pid) = p["value"].as_str().and_then(pid_of) {
                        if !pids.contains(&pid) {
                            pids.push(pid);
                        }
                    }
                }
            }
        }
        for pid in pids {
            let c = &mut self.lists[l];
            let Some(&i) = c.pids.get(&pid) else { continue };
            let Some(start) = c.kept.processes[i].start else {
                continue;
            };
            let creation = created
                .filter(|(p, _)| p.and_then(pid_of) == Some(pid))
                .map(|(_, image)| image.unwrap_or(""));
            let same_program = creation.is_some_and(|image| {
                let p = &c.kept.processes[i];
                match &p.image_path {
                    Some(own) => path_key(own) == path_key(image),
                    // a process without a program file, such as Registry
                    None => p.name.eq_ignore_ascii_case(base(image)),
                }
            });
            if same_program && (-CREATION_BEFORE..=CREATION_AFTER).contains(&(t - start)) {
                let mut x = what.clone();
                x["seconds_from_start"] = seconds(t - start);
                c.found[i].creation.push((t - start, r().json(x)));
                continue;
            }
            match c.running(i, t, 0) {
                Some(true) => self.show(
                    |s| &mut s.lists[l].found[i].named,
                    || r().json(what.clone()),
                ),
                _ if t < start => {
                    c.found[i].earlier += 1;
                    if let Some(image) = creation {
                        let mut x = what.clone();
                        x["image"] = image.into();
                        c.found[i].earlier_creation = Some(r().json(x));
                    }
                }
                _ => c.found[i].later += 1,
            }
        }

        let c = &mut self.lists[l];
        if let Some(&i) = e["process_id"]
            .as_str()
            .and_then(pid_of)
            .and_then(|p| c.pids.get(&p))
        {
            if c.running(i, t, 0) == Some(true) {
                let channel = e["channel"].as_str().unwrap_or("").to_string();
                *c.found[i].written.entry(channel).or_default() += 1;
            }
        }
    }

    fn prefetch(&mut self, l: usize, v: &Value, time: Option<i64>, r: &mut dyn FnMut() -> Ref) {
        let b = &v["prefetch"];
        if b["kind"] != "run" {
            return;
        }
        let c = &mut self.lists[l];
        c.n.prefetch_runs += 1;
        let exe = b["executable"].as_str().unwrap_or("").to_uppercase();
        if !c.exe_names.contains(&exe) {
            return;
        }
        let id = v["source"]["source_id"].as_str().unwrap_or("");
        let pf = c
            .prefetch
            .entry(exe.clone())
            .or_default()
            .entry(id.into())
            .or_insert_with(|| Pf {
                executable: b["executable"].as_str().unwrap_or("").into(),
                hash: b["prefetch_hash"].clone(),
                run_count: b["run_count"].clone(),
                paths: Vec::new(),
                runs: Vec::new(),
            });
        for f in b["loaded_files"].as_array().into_iter().flatten() {
            if let Some(p) = f["path"].as_str() {
                if prefetch_name(base(p)) == exe {
                    pf.paths.push(path_key(p));
                }
            }
        }
        if let Some(t) = time {
            pf.runs.push((t, r(), b["run_slot"].clone()));
        }
    }

    fn srum(&mut self, l: usize, v: &Value, time: Option<i64>, r: &mut dyn FnMut() -> Ref) {
        let b = &v["srum"];
        if b["event"] != "recorded" {
            return;
        }
        let c = &mut self.lists[l];
        c.n.srum_rows += 1;
        let (Some(app), Some(t)) = (b["app"].as_str(), time) else {
            return;
        };
        if let Some(rest) = app.strip_prefix("!!") {
            let name = rest.split('!').next().unwrap_or("").to_lowercase();
            *c.srum_name_only.entry(name).or_default() += 1;
            return;
        }
        let low = app.to_lowercase();
        let user = || b["user_sid"].as_str().unwrap_or("").to_string();
        let mut parts = low.split('!');
        let family = parts.next().and_then(family_of);
        let key: SrumKey = if low.starts_with('\\') || low.get(1..2) == Some(":") {
            ("path", path_key(&low), String::new(), user())
        } else if let Some(f) = family {
            let program = parts.nth(1).unwrap_or("").to_string();
            ("package", f, program, user())
        } else if c.services.contains_key(&low) {
            ("service", low, String::new(), String::new())
        } else {
            ("name", low, String::new(), user())
        };
        let known = match key.0 {
            "path" => &c.paths,
            "package" => &c.packages,
            "name" => &c.names,
            _ => &c.paths,
        };
        if key.0 != "service" && !known.contains(&key.1) {
            return;
        }
        let kind = b["kind"].as_str().unwrap_or("").to_string();
        let s = c.srum.entry(key).or_default().entry(kind).or_default();
        let mut total = s.rows.last().map_or([0; 6], |x| x.2);
        for (k, name) in SRUM_SUMS.iter().enumerate() {
            if let Some(x) = b["columns"][name].as_i64() {
                total[k] += i128::from(x);
                s.has[k] = true;
            }
        }
        s.rows.push((t, r(), total));
    }

    fn amcache(&mut self, l: usize, v: &Value, r: &mut dyn FnMut() -> Ref) {
        let b = &v["registry"];
        if b["event_type"] != "amcache_file" {
            return;
        }
        let c = &mut self.lists[l];
        let id = (
            v["source"]["source_id"].as_str().unwrap_or("").to_string(),
            v["locator"]["image"] != "primary",
            v["locator"]["key_file_offset"].as_u64().unwrap_or(0),
        );
        let key_time = v["time"]["field"] == crate::registry::artifacts::KEY_LW_FIELD;
        c.n.amcache_files += u64::from(key_time);
        // one entry gives an event for each of its times: the key's last
        // write stands for it, or else the first
        if c.amcache.get(&id).is_some_and(|a| a.key_time || !key_time) {
            return;
        }
        let b = &b["parsed"];
        let path = b["path"].as_str().map(path_key);
        let sha1 = b["sha1"].as_str().map(str::to_ascii_lowercase);
        if path.as_ref().is_some_and(|p| c.paths.contains(p))
            || sha1.as_ref().is_some_and(|s| c.hashes.contains(s))
        {
            c.amcache.insert(
                id,
                Am {
                    path,
                    sha1,
                    r: r(),
                    key_time,
                },
            );
        }
    }

    fn linux(
        &mut self,
        l: usize,
        artifact: &[u8],
        v: &Value,
        time: Option<i64>,
        r: &mut dyn FnMut() -> Ref,
    ) {
        let number = |v: &Value| {
            v.as_u64()
                .and_then(|n| u32::try_from(n).ok())
                .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
        };
        let c = &mut self.lists[l];
        let (count, pid) = match artifact {
            b"linux_audit" => (&mut c.n.linux_audit, number(&v["linux_audit"]["pid"])),
            b"linux_syslog" => (&mut c.n.linux_syslog, number(&v["linux_syslog"]["pid"])),
            _ => (
                &mut c.n.systemd_journal,
                number(&v["systemd_journal"]["fields"]["_PID"]),
            ),
        };
        *count += 1;
        let (Some(t), Some(&i)) = (time, pid.and_then(|p| c.pids.get(&p))) else {
            return;
        };
        match c.running(i, t, LINUX_SLACK) {
            Some(true) => {}
            None => return,
            Some(false) => {
                if c.kept.processes[i].start.is_some_and(|s| t < s) {
                    c.found[i].earlier += 1;
                } else {
                    c.found[i].later += 1;
                }
                return;
            }
        }
        match artifact {
            b"linux_audit" => {
                let b = &v["linux_audit"];
                let own = c.kept.processes[i].image_path.as_deref();
                if b["kind"] == "program_executed" && b["exe"].as_str() == own && own.is_some() {
                    // the last program a process became is the one it runs
                    c.found[i].audit_exec = Some(r().json(Value::Null));
                }
                self.show(|s| &mut s.lists[l].found[i].audit, || r().json(Value::Null));
            }
            b"linux_syslog" => self.show(
                |s| &mut s.lists[l].found[i].syslog,
                || r().json(Value::Null),
            ),
            _ => self.show(
                |s| &mut s.lists[l].found[i].journal,
                || r().json(Value::Null),
            ),
        }
    }
}

/// Ticks as seconds, exact to 100 ns.
fn seconds(ticks: i64) -> Value {
    json!(ticks as f64 / SECOND as f64)
}

fn status(found: bool, in_input: bool) -> &'static str {
    match (found, in_input) {
        (true, _) => "joined",
        (false, true) => "no_match",
        (false, false) => "not_in_input",
    }
}

impl Ctx<'_> {
    fn event_log(&mut self, i: usize) -> Value {
        let p = &self.kept.processes[i];
        if self.repeated.contains(&p.pid) {
            return json!({"status": "pid_not_unique"});
        }
        let Some(start) = p.start else {
            return json!({"status": "no_start_time"});
        };
        let f = &mut self.found[i];
        f.creation.sort_by_key(|(d, _)| d.abs());
        // Security and Sysmon each record it once
        let mut creation: Vec<Value> = Vec::new();
        for (_, x) in std::mem::take(&mut f.creation) {
            if creation.iter().all(|c| c["provider"] != x["provider"]) {
                creation.push(x);
            }
        }
        // logon IDs are given out anew after a restart, and the accounts
        // Windows runs under sign in again and again with the same one
        let logon = p.logon_id.as_ref().and_then(|id| {
            let all = self.logons.get(id)?;
            let boot = self.kept.boot.unwrap_or(i64::MIN);
            let n = all.partition_point(|(t, _)| *t <= start + CREATION_BEFORE);
            all[..n]
                .last()
                .filter(|(t, _)| *t >= boot.saturating_sub(SECOND))
                .map(|(_, x)| x.clone())
        });
        let any =
            !creation.is_empty() || logon.is_some() || f.named.count > 0 || !f.written.is_empty();
        json!({
            "status": status(any, self.n.event_log > 0),
            "creation": creation,
            "logon": logon,
            "naming_it": {"count": f.named.count, "shown": std::mem::take(&mut f.named.shown)},
            "written_by_it": std::mem::take(&mut f.written),
            "not_joined": {
                "before_its_start": f.earlier,
                "last_earlier_creation": f.earlier_creation.take(),
                "after_the_list": f.later,
            },
        })
    }

    fn prefetch_json(&self, i: usize) -> Value {
        let p = &self.kept.processes[i];
        let in_input = self.n.prefetch_runs > 0;
        let Some(path) = &p.image_path else {
            return json!({"status": "no_program_file"});
        };
        let key = path_key(path);
        let (mut files, mut other, mut more) = (Vec::new(), 0u64, 0u64);
        for pf in self
            .prefetch
            .get(&prefetch_name(base(path)))
            .into_iter()
            .flat_map(BTreeMap::values)
        {
            let confirmed = pf.paths.contains(&key);
            if !confirmed && !pf.paths.is_empty() {
                other += 1;
                continue;
            }
            let near = p.start.and_then(|s| {
                pf.runs
                    .iter()
                    .min_by_key(|(t, _, _)| (t - s).abs())
                    .filter(|(t, _, _)| (t - s).abs() <= PREFETCH_NEAR)
                    .map(|(t, r, slot)| {
                        r.json(json!({"run_slot": slot, "seconds_from_start": seconds(t - s)}))
                    })
            });
            let last = pf.runs.iter().max_by_key(|(t, r, _)| (*t, r.line));
            let first = pf.runs.iter().map(|(t, _, _)| *t).min();
            let newer = match (p.start, first) {
                (Some(s), Some(f)) => near.is_none() && f > s,
                _ => false,
            };
            files.push((
                near.is_some(),
                json!({
                    "executable": pf.executable,
                    "prefetch_hash": pf.hash,
                    "run_count": pf.run_count,
                    "path_confirmed": confirmed,
                    "this_start": near,
                    "last_run": last.map(|(_, r, slot)| r.json(json!({"run_slot": slot}))),
                    "all_kept_runs_are_later": newer,
                }),
            ));
        }
        files.sort_by_key(|(near, _)| !near);
        if files.len() > SHOWN {
            more = (files.len() - SHOWN) as u64;
            files.truncate(SHOWN);
        }
        json!({
            "status": status(!files.is_empty(), in_input),
            "files": files.into_iter().map(|f| f.1).collect::<Vec<_>>(),
            "files_not_shown": more,
            "same_name_other_path": other,
        })
    }

    fn srum_json(&self, i: usize, same: &HashMap<(String, String), u64>) -> Value {
        let p = &self.kept.processes[i];
        let in_input = self.n.srum_rows > 0;
        let user = p.user_sid.clone().unwrap_or_default();
        let none = String::new;
        let path = p.image_path.as_deref().map(path_key);
        let mut keys: Vec<SrumKey> = Vec::new();
        match &path {
            Some(path) => {
                keys.push(("path", path.clone(), none(), user.clone()));
                if let Some(f) = package_of(path) {
                    keys.push(("package", f.clone(), none(), user.clone()));
                    keys.push(("package", f, base(path).into(), user.clone()));
                }
            }
            None => keys.push(("name", p.name.to_lowercase(), none(), user.clone())),
        }
        for (name, pids) in &self.services {
            if pids.contains(&p.pid) {
                keys.push(("service", name.clone(), none(), none()));
            }
        }
        keys.sort();
        let taken = self.kept.taken.unwrap_or(i64::MAX);
        let mut since = Vec::new();
        let (mut before, mut after) = (0u64, 0u64);
        for key in &keys {
            for (kind, s) in self.srum.get(key).into_iter().flatten() {
                let start = p.start.or(self.kept.boot).unwrap_or(i64::MIN);
                let a = s.rows.partition_point(|r| r.0 < start);
                let z = s.rows.partition_point(|r| r.0 <= taken).max(a);
                before += a as u64;
                after += (s.rows.len() - z) as u64;
                if a == z {
                    continue;
                }
                let zero = [0i128; 6];
                let (lo, hi) = (
                    if a > 0 { &s.rows[a - 1].2 } else { &zero },
                    &s.rows[z - 1].2,
                );
                let mut sums = Map::new();
                for (k, name) in SRUM_SUMS.iter().enumerate() {
                    if s.has[k] {
                        let x = hi[k] - lo[k];
                        sums.insert(
                            (*name).into(),
                            i64::try_from(x).map_or_else(|_| x.to_string().into(), Value::from),
                        );
                    }
                }
                since.push(json!({
                    "table": kind,
                    "app": if key.2.is_empty() {
                        json!({key.0: key.1})
                    } else {
                        json!({key.0: key.1, "program": key.2})
                    },
                    "rows": z - a,
                    "totals": sums,
                    "first": s.rows[a].1.json(Value::Null),
                    "last": s.rows[z - 1].1.json(Value::Null),
                }));
            }
        }
        let name = path.as_deref().map(base).unwrap_or("");
        let others = path
            .as_ref()
            .and_then(|k| same.get(&(k.clone(), user)))
            .map_or(0, |n| n - 1);
        json!({
            "status": status(!since.is_empty(), in_input),
            "since_its_start": since,
            "rows_before_its_start": before,
            "rows_after_the_list": after,
            "rows_naming_only_the_file": self.srum_name_only.get(name).copied().unwrap_or(0),
            "other_processes_of_program_and_user": others,
        })
    }

    fn amcache_json(&self, i: usize, by_path: &AmIndex, by_sha1: &AmIndex) -> Value {
        let p = &self.kept.processes[i];
        let in_input = self.n.amcache_files > 0;
        let Some(path) = &p.image_path else {
            return json!({"status": "no_program_file"});
        };
        let key = path_key(path);
        let own = self.sha1.get(&key);
        let mut hits: Vec<&Am> = Vec::new();
        hits.extend(by_path.get(&key).into_iter().flatten());
        for a in own.and_then(|o| by_sha1.get(&o.0)).into_iter().flatten() {
            if !hits.iter().any(|h| std::ptr::eq(*h, *a)) {
                hits.push(a);
            }
        }
        let more = hits.len().saturating_sub(SHOWN);
        hits.truncate(SHOWN);
        let entries: Vec<Value> = hits
            .iter()
            .map(|a| {
                let too_big = own.and_then(|o| o.1).is_some_and(|n| n > AMCACHE_HASHED);
                let same = match (own, &a.sha1) {
                    (Some(o), Some(s)) if o.0 == *s => Some(true),
                    (Some(_), Some(_)) if !too_big => Some(false),
                    _ => None,
                };
                a.r.json(json!({
                    "path_matches": a.path.as_deref() == Some(&*key),
                    "sha1": a.sha1,
                    "sha1_matches": same,
                }))
            })
            .collect();
        json!({
            "status": status(!entries.is_empty(), in_input),
            "file_sha1": own.map(|o| &o.0),
            "entries": entries,
            "entries_not_shown": more,
        })
    }

    fn linux_json(&mut self, i: usize) -> Value {
        let p = &self.kept.processes[i];
        if self.repeated.contains(&p.pid) {
            return json!({"status": "pid_not_unique"});
        }
        if p.start.is_none() {
            return json!({"status": "no_start_time"});
        }
        let f = &mut self.found[i];
        let part = |n: &mut Named, total: u64| {
            json!({
                "status": status(n.count > 0, total > 0),
                "count": n.count,
                "shown": std::mem::take(&mut n.shown),
            })
        };
        let mut audit = part(&mut f.audit, self.n.linux_audit);
        audit["executed"] = f.audit_exec.take().unwrap_or(Value::Null);
        let journal = part(&mut f.journal, self.n.systemd_journal);
        let syslog = part(&mut f.syslog, self.n.linux_syslog);
        json!({
            "audit": audit,
            "journal": journal,
            "syslog": syslog,
            "not_joined": {"before_its_start": f.earlier, "after_the_list": f.later},
        })
    }

    /// The lines of this list, with the timeline line each belongs at.
    fn rows(&mut self) -> Result<Vec<(u64, Value)>, String> {
        let mut same: HashMap<(String, String), u64> = HashMap::new();
        for p in &self.kept.processes {
            if let Some(path) = &p.image_path {
                let user = p.user_sid.clone().unwrap_or_default();
                *same.entry((path_key(path), user)).or_default() += 1;
            }
        }
        let amcache = std::mem::take(&mut self.amcache);
        let (mut by_path, mut by_sha1) = (AmIndex::new(), AmIndex::new());
        for a in amcache.values() {
            if let Some(p) = &a.path {
                by_path.entry(p.clone()).or_default().push(a);
            }
            if let Some(s) = &a.sha1 {
                by_sha1.entry(s.clone()).or_default().push(a);
            }
        }
        let mut out = Vec::with_capacity(self.kept.processes.len());
        for i in 0..self.kept.processes.len() {
            let own = self.found[i].own.take().ok_or_else(|| {
                format!(
                    "{}: process {} is not on the timeline",
                    self.file.relative_path, self.kept.processes[i].pid
                )
            })?;
            let mut row = json!({
                "forensicat_schema": SCHEMA,
                "timeline_line": own.line,
                "timeline_line_sha256": hex(&own.sha),
                "time": self.found[i].own_time.take(),
                "source": self.found[i].own_source.take(),
                "locator": own.locator,
                "host": self.kept.host,
                "platform": self.kept.platform,
                "process": self.kept.processes[i].shown,
            });
            if self.windows() {
                row["event_log"] = self.event_log(i);
                row["prefetch"] = self.prefetch_json(i);
                row["srum"] = self.srum_json(i, &same);
                row["amcache"] = self.amcache_json(i, &by_path, &by_sha1);
            } else {
                row["linux_logs"] = self.linux_json(i);
            }
            out.push((own.line, row));
        }
        Ok(out)
    }
}

type AmIndex<'a> = HashMap<String, Vec<&'a Am>>;

fn kept_of(f: &FileEntry) -> Option<&Kept> {
    f.details.as_ref()?.live_kept.as_deref()
}

/// The list of another kind that was read with a process list: in the same
/// folder, from the same host.
fn beside<'a>(files: &'a [FileEntry], p: &FileEntry, k: &Kept, list: List) -> Option<&'a Kept> {
    let dir = |rel: &str| rel.rfind('/').map_or(0, |i| i + 1);
    let folder = &p.relative_path[..dir(&p.relative_path)];
    files
        .iter()
        .filter(|f| &f.relative_path[..dir(&f.relative_path)] == folder)
        .filter_map(kept_of)
        .find(|o| o.list == list && o.host == k.host)
}

/// The lines of a batch that a join may need, decoded.
struct Wanted {
    batch: Batch,
    lines: Vec<(u64, Range<usize>, Value)>,
}

fn wanted(batch: Batch) -> (Wanted, Option<String>) {
    let start = batch.bytes().as_ptr() as usize;
    let mut lines = Vec::new();
    let error = batch.each(|n, line| {
        let wanted = match artifact_of(line) {
            b"evtx" | b"prefetch" | b"srum" | b"live_data" | b"linux_audit"
            | b"systemd_journal" | b"linux_syslog" => true,
            b"registry_hive" => find(line, b"\"amcache_file\"").is_some(),
            _ => false,
        };
        if wanted {
            let v = serde_json::from_slice(line)
                .map_err(|e| format!("timeline.jsonl line {n}: not JSON: {e}"))?;
            let at = line.as_ptr() as usize - start;
            lines.push((n, at..at + line.len(), v));
        }
        Ok(())
    });
    (Wanted { batch, lines }, error)
}

/// Joins the processes of every process list in the input. `None` when there
/// is no process list, and then nothing is written.
pub fn build(
    out: &Path,
    files: &[FileEntry],
    timeline: &Written,
    workers: usize,
) -> Result<Option<Joined>, String> {
    let lists: Vec<(&FileEntry, &Kept)> = files
        .iter()
        .filter_map(|f| Some((f, kept_of(f)?)))
        .filter(|(_, k)| k.list == List::Process)
        .collect();
    if lists.is_empty() {
        return Ok(None);
    }
    let mut j = Joiner {
        lists: Vec::new(),
        roots: HashMap::new(),
        by_source: HashMap::new(),
        shown: 0,
    };
    let mut not_joined = Vec::new();
    for (f, k) in &lists {
        let root = root_of(&f.relative_path, lists.len() == 1);
        let same = j.roots.entry(root.clone()).or_default();
        if same.len() == LISTS_PER_ROOT {
            not_joined.push(f.relative_path.clone());
            continue;
        }
        same.push(j.lists.len());
        j.lists.push(Ctx::new(
            f,
            k,
            root,
            beside(files, f, k, List::Service),
            beside(files, f, k, List::File),
        ));
    }
    let read = lines::for_batches(&out.join("timeline.jsonl"), workers, wanted, |b| {
        j.batch(b);
        Ok(())
    })
    .map_err(|e| format!("reading timeline.jsonl for the live-data joins: {e}"))?;
    if read.sha256 != timeline.sha256 || read.lines != timeline.lines {
        return Err("timeline.jsonl changed between writing and joining".into());
    }

    let mut rows = Vec::new();
    let mut summaries = Vec::new();
    for c in &mut j.lists {
        let mine = c.rows()?;
        let mut joined: BTreeMap<&str, BTreeMap<String, u64>> = BTreeMap::new();
        for (_, r) in &mine {
            for part in ["event_log", "prefetch", "srum", "amcache"] {
                if let Some(s) = r[part]["status"].as_str() {
                    *joined.entry(part).or_default().entry(s.into()).or_default() += 1;
                }
            }
            for part in ["audit", "journal", "syslog"] {
                if let Some(s) = r["linux_logs"][part]["status"].as_str() {
                    *joined.entry(part).or_default().entry(s.into()).or_default() += 1;
                }
            }
        }
        let of = |part: &str, f: &dyn Fn(&Value) -> bool| {
            mine.iter().filter(|(_, r)| f(&r[part])).count()
        };
        summaries.push(json!({
            "relative_path": c.file.relative_path,
            "source_id": c.file.source_id,
            "host": c.kept.host,
            "platform": c.kept.platform,
            "joined_with": if c.root.is_empty() { "the whole input" } else { &c.root },
            "processes": mine.len(),
            "processes_not_kept": c.kept.not_kept,
            "with_creation_event": of("event_log", &|v| v["creation"][0].is_object()),
            "with_start_in_prefetch": of("prefetch", &|v| {
                v["files"].as_array().is_some_and(|a| a.iter().any(|f| f["this_start"].is_object()))
            }),
            "pid_used_before": of("event_log", &|v| {
                v["not_joined"]["last_earlier_creation"].is_object()
            }),
            "status": joined,
            "records_in_input": c.n,
        }));
        rows.extend(mine);
    }
    rows.sort_by_key(|r| r.0);
    let dir = out.join(DIR);
    fs::create_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let mut w = OutFile::create(&dir, "processes.jsonl").map_err(|e| format!("{FILE}: {e}"))?;
    for (_, r) in &rows {
        let b = serde_json::to_vec(r).map_err(|e| e.to_string())?;
        w.line(&b).map_err(|e| format!("{FILE}: {e}"))?;
    }
    Ok(Some(Joined {
        written: w.finish().map_err(|e| format!("{FILE}: {e}"))?,
        lists: summaries,
        not_joined,
    }))
}

impl Joined {
    /// The manifest's `live_processes` block.
    pub fn manifest(&self) -> Value {
        json!({
            "note": "One line per running process, with the records other artifacts keep of it. A process is its ID and start time; records that name the ID from before the start are counted and not joined. not_in_input means the input had no such records, so it says nothing about the process.",
            "schema": SCHEMA,
            "file": FILE,
            "documentation": "docs/live-data.md",
            "lists": self.lists,
            "lists_not_joined": self.not_joined,
        })
    }

    pub(super) fn report_section(&self) -> String {
        let mut s = String::from(
            "\n### Running processes and their records\n\n`live/processes.jsonl` has a line for each process with the records that belong to it. Records that name its ID from before it started belong to an earlier process and are not joined. A dash means the input has no such records.\n\n| Host | Processes | Creation event | Prefetch | Prefetch has this start | SRUM since start | Amcache | Audit, journal or syslog | ID used before |\n|---|---|---|---|---|---|---|---|---|\n",
        );
        for l in &self.lists {
            let st = &l["status"];
            let n = |part: &str| match &st[part] {
                Value::Object(m) if m.contains_key("not_in_input") => "-".to_string(),
                Value::Object(m) => m.get("joined").map_or("0".into(), Value::to_string),
                _ => "-".into(),
            };
            let creations = &l["records_in_input"]["event_log_process_creations"];
            let or_dash = |v: &Value, there: bool| if there { v.to_string() } else { "-".into() };
            let logs = ["audit", "journal", "syslog"].map(n).join(", ");
            let _ = writeln!(
                s,
                "| {} | {} | {} | {} | {} | {} | {} | {} | {} |",
                crate::report::text(l["host"].as_str().unwrap_or("")),
                l["processes"],
                or_dash(&l["with_creation_event"], creations != 0),
                n("prefetch"),
                or_dash(&l["with_start_in_prefetch"], n("prefetch") != "-"),
                n("srum"),
                n("amcache"),
                logs,
                l["pid_used_before"],
            );
        }
        for p in &self.not_joined {
            let _ = writeln!(
                s,
                "\n{} was not joined: the same collection has {LISTS_PER_ROOT} other process lists.",
                crate::report::code(p)
            );
        }
        s
    }
}

/// Reads `live/processes.jsonl` back and checks it against the timeline: the
/// lines are in timeline order, each line and every record it names is the
/// timeline line it says (by number and SHA-256) with the same time, source
/// and locator, and the file is what was written.
pub fn reconcile(out: &Path, j: &Joined, workers: usize) -> Vec<String> {
    struct Want {
        sha: String,
        refs: Vec<(Value, Value, Value)>,
    }
    fn collect(v: &Value, want: &mut BTreeMap<u64, Want>) -> Result<(), String> {
        match v {
            Value::Array(a) => a.iter().try_for_each(|x| collect(x, want)),
            Value::Object(o) => {
                if let Some(n) = o.get("timeline_line") {
                    let n = n.as_u64().ok_or("timeline_line is not a number")?;
                    let sha = o
                        .get("timeline_line_sha256")
                        .and_then(Value::as_str)
                        .ok_or("no timeline_line_sha256")?;
                    let w = want.entry(n).or_insert_with(|| Want {
                        sha: sha.into(),
                        refs: Vec::new(),
                    });
                    if w.sha != sha {
                        return Err(format!("two hashes for timeline line {n}"));
                    }
                    let get = |k: &str| o.get(k).cloned().unwrap_or(Value::Null);
                    let (time, id) = match o.get("source") {
                        Some(s) => (get("time")["value"].take(), s["source_id"].clone()),
                        None => (get("time"), get("source_id")),
                    };
                    let r = (time, id, get("locator"));
                    if !w.refs.contains(&r) {
                        w.refs.push(r);
                    }
                }
                o.values().try_for_each(|x| collect(x, want))
            }
            _ => Ok(()),
        }
    }
    let mut want = BTreeMap::new();
    let mut last = 0;
    let read = output::read_lines(&out.join(FILE), |n, line| {
        let v: Value =
            serde_json::from_slice(line).map_err(|e| format!("{FILE} line {n}: not JSON: {e}"))?;
        if v["forensicat_schema"] != SCHEMA {
            return Err(format!("{FILE} line {n}: wrong schema"));
        }
        let at = v["timeline_line"].as_u64().unwrap_or(0);
        if at <= last {
            return Err(format!("{FILE} line {n}: not in timeline order"));
        }
        last = at;
        collect(&v, &mut want).map_err(|e| format!("{FILE} line {n}: {e}"))
    });
    match read {
        Ok(w) if w.sha256 == j.written.sha256 && w.lines == j.written.lines => {}
        Ok(_) => return vec![format!("{FILE}: not the file that was written")],
        Err(e) => return vec![e],
    }
    let mut problems = Vec::new();
    let mut last = 0;
    let read = lines::for_batches(
        &out.join("timeline.jsonl"),
        workers,
        |b| {
            let (mut last, mut problems) = (0, Vec::new());
            let error = b.each(|n, line| {
                last = n;
                let Some(w) = want.get(&n) else {
                    return Ok(());
                };
                if hex(&Sha256::digest(line)) != w.sha {
                    problems.push(format!("{FILE}: timeline line {n} has another SHA-256"));
                    return Ok(());
                }
                let v = Head::of(line)?;
                for (time, id, locator) in &w.refs {
                    if v.time["value"] != *time
                        || v.source["source_id"] != *id
                        || v.locator != *locator
                    {
                        problems.push(format!(
                            "{FILE}: timeline line {n} has another time, source or locator"
                        ));
                    }
                }
                Ok(())
            });
            ((last, problems), error)
        },
        |(n, found)| {
            last = n;
            problems.extend(found);
            Ok(())
        },
    );
    if let Err(e) = read {
        problems.push(format!("reading timeline.jsonl back: {e}"));
    }
    // line 0 does not exist either
    let missing = want.keys().find(|&&n| n == 0 || n > last);
    if let Some(n) = missing {
        problems.push(format!(
            "{FILE}: names timeline line {n}, which is not there"
        ));
    }
    problems.truncate(20);
    problems
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::SourceRef;
    use forensicat_core::live as fmt;
    use std::path::PathBuf;

    const HOUR: i64 = 3600 * SECOND;
    /// 2026-12-23T12:00:00Z
    const NOON: i64 = 134_110_800_000_000_000;

    fn utc(t: i64) -> String {
        crate::timefmt::format_ticks(t).unwrap()
    }

    /// A process list, and the timeline of a made-up collection around it.
    struct Case {
        dir: PathBuf,
        files: Vec<FileEntry>,
        events: Vec<(i64, Value)>,
        item: u64,
    }

    struct NoSink(Vec<Value>);
    impl crate::evtx_source::Sink for NoSink {
        fn event(&mut self, _: Vec<u8>, line: Vec<u8>) -> std::io::Result<()> {
            self.0.push(serde_json::from_slice(&line).unwrap());
            Ok(())
        }
        fn error(
            &mut self,
            _: crate::model::Severity,
            _: Vec<u8>,
            line: Vec<u8>,
        ) -> std::io::Result<()> {
            panic!("{}", String::from_utf8_lossy(&line))
        }
    }

    impl Case {
        fn new(name: &str) -> Case {
            let dir = std::env::temp_dir().join(format!(
                "forensicat-live-join-{}-{name}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            Case {
                dir,
                files: Vec::new(),
                events: Vec::new(),
                item: 0,
            }
        }

        fn list(&mut self, folder: &str, platform: &str, list: List, records: &[Value]) {
            let header = fmt::Header {
                format: fmt::FORMAT.into(),
                list,
                platform: platform.into(),
                host: "HOST1".into(),
                taken_utc: utc(NOON),
                boot_utc: Some(utc(NOON - 48 * HOUR)),
                collector: fmt::CollectorRef {
                    name: "test".into(),
                    version: "1".into(),
                    pid: 1,
                },
                collected_as: fmt::CollectedAs {
                    user: None,
                    session_id: None,
                    elevated: true,
                },
                method: "test".into(),
            };
            let mut w = fmt::Writer::new(Vec::new(), &header).unwrap();
            for r in records {
                let r = r.clone();
                match list {
                    List::Process => w.add(&serde_json::from_value::<fmt::Process>(r).unwrap()),
                    List::Service => w.add(&serde_json::from_value::<fmt::Service>(r).unwrap()),
                    _ => w.add(&serde_json::from_value::<fmt::FileFacts>(r).unwrap()),
                }
                .unwrap();
            }
            let (bytes, _) = w.finish(&utc(NOON)).unwrap();
            let rel = format!("{folder}{}.jsonl", list.name());
            let path = self.dir.join("list.jsonl");
            fs::write(&path, bytes).unwrap();
            let src = SourceRef {
                source_id: format!("live-{rel}"),
                relative_path: rel.clone(),
                evidence_instance: "t".into(),
                artifact: super::super::ARTIFACT,
            };
            let mut sink = NoSink(Vec::new());
            let (stats, _) = super::super::process(&path, &src, &mut sink).unwrap();
            for e in sink.0 {
                self.events
                    .push((e["time"]["filetime"].as_i64().unwrap(), e));
            }
            self.files.push(FileEntry {
                source_id: src.source_id,
                relative_path: rel,
                evidence_instance: "t".into(),
                size: None,
                sha256: None,
                artifact: Some(super::super::ARTIFACT),
                disposition: crate::run::Disposition::ParsedWithEvents,
                reason: String::new(),
                events: 0,
                errors: 0,
                warnings: 0,
                first_event_time: None,
                last_event_time: None,
                evtx: None,
                mft: None,
                usn: None,
                registry: None,
                details: Some(stats),
                path_not_unicode: false,
            });
        }

        fn event(&mut self, rel: &str, artifact: &str, t: i64, field: &str, body: Value) {
            self.item += 1;
            let mut v = json!({
                "forensicat_schema": crate::model::EVENT_SCHEMA,
                "time": {"status": "valid", "value": utc(t), "filetime": t, "field": field},
                "source": {"source_id": rel, "relative_path": rel, "evidence_instance": "t", "artifact": artifact},
                "locator": {"item": self.item, "image": "primary", "key_file_offset": self.item},
            });
            v.as_object_mut()
                .unwrap()
                .extend(body.as_object().unwrap().clone());
            self.events.push((t, v));
        }

        fn log(&mut self, rel: &str, host: &str, t: i64, id: &str, fields: Value) {
            let payload: Vec<Value> = fields
                .as_object()
                .unwrap()
                .iter()
                .map(|(k, v)| json!({"path": "EventData/Data", "name": k, "value": v}))
                .collect();
            self.event(
                rel,
                "evtx",
                t,
                "x",
                json!({"event": {
                "provider": "Microsoft-Windows-Security-Auditing", "channel": "Security",
                "event_id": id, "computer": host, "process_id": "4", "payload": payload}}),
            );
        }

        fn started(&mut self, t: i64, pid: &str, image: &str) {
            self.log(
                "03_EventLogs/Security.evtx",
                "HOST1.example.test",
                t,
                "4688",
                json!({"NewProcessId": pid, "NewProcessName": image, "ProcessId": "0x4"}),
            );
        }

        fn build(&mut self) -> (Joined, Vec<Value>) {
            self.events.sort_by_key(|e| e.0);
            let mut w = OutFile::create(&self.dir, "timeline.jsonl").unwrap();
            for (_, e) in &self.events {
                w.line(&serde_json::to_vec(e).unwrap()).unwrap();
            }
            let w = w.finish().unwrap();
            let j = build(&self.dir, &self.files, &w, 2).unwrap().unwrap();
            assert_eq!(reconcile(&self.dir, &j, 2), Vec::<String>::new());
            let rows = fs::read_to_string(self.dir.join(FILE)).unwrap();
            let rows = rows
                .lines()
                .map(|l| serde_json::from_str(l).unwrap())
                .collect();
            (j, rows)
        }
    }

    impl Drop for Case {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    const LIVE: &str = "09_LiveData/live/";
    const TOOL: &str = r"C:\Tools\tool.exe";

    fn tool(pid: u32, start: i64) -> Value {
        json!({"pid": pid, "name": "tool.exe", "start_utc": utc(start), "image_path": TOOL,
               "logon_id": "0x3e9a1", "user": {"sid": "S-1-5-21-1-2-3-1001"}})
    }

    #[test]
    fn a_reused_process_id_is_not_joined() {
        let mut c = Case::new("reused");
        let start = NOON - HOUR;
        c.list(LIVE, "windows", List::Process, &[tool(4660, start)]);
        // the ID's earlier owners: another program, and the same one
        c.started(
            start - 2 * HOUR,
            "0x1234",
            r"C:\Windows\System32\whoami.exe",
        );
        c.started(start - HOUR, "0x1234", TOOL);
        // the process itself, 3 ms after its start time
        c.started(start + 30_000, "0x1234", TOOL);
        // another ID at the same time, and another host's log
        c.started(start + 30_000, "0x1238", TOOL);
        c.log(
            "03_EventLogs/Forwarded.evtx",
            "HOST2",
            start,
            "4688",
            json!({"NewProcessId": "0x1234", "NewProcessName": TOOL}),
        );
        // what it did afterwards, and an owner after the list was read
        c.log(
            "03_EventLogs/Security.evtx",
            "HOST1",
            start + HOUR / 2,
            "4663",
            json!({"ProcessId": "0x1234", "ObjectName": "x"}),
        );
        c.started(NOON + HOUR, "0x1234", TOOL);
        let (j, rows) = c.build();
        let e = &rows[0]["event_log"];
        assert_eq!(e["status"], "joined");
        assert_eq!(e["creation"].as_array().unwrap().len(), 1);
        assert_eq!(e["creation"][0]["time"], utc(start + 30_000));
        assert_eq!(e["creation"][0]["seconds_from_start"], 0.003);
        assert_eq!(e["naming_it"]["count"], 1);
        assert_eq!(e["naming_it"]["shown"][0]["event_id"], "4663");
        assert_eq!(e["not_joined"]["before_its_start"], 2);
        assert_eq!(
            e["not_joined"]["last_earlier_creation"]["time"],
            utc(start - HOUR)
        );
        assert_eq!(e["not_joined"]["after_the_list"], 1);
        let m = j.manifest();
        assert_eq!(m["lists"][0]["with_creation_event"], 1);
        assert_eq!(m["lists"][0]["pid_used_before"], 1);
        assert_eq!(m["lists"][0]["records_in_input"]["event_log_other_host"], 1);
        for part in ["prefetch", "srum", "amcache"] {
            assert_eq!(rows[0][part]["status"], "not_in_input", "{part}");
        }
    }

    #[test]
    fn a_creation_event_must_fit_time_and_program() {
        let mut c = Case::new("fit");
        let start = NOON - HOUR;
        let p: Vec<Value> = (1..=5).map(|i| tool(i * 4, start)).collect();
        c.list(LIVE, "windows", List::Process, &p);
        c.started(start + 5 * SECOND, "0x4", TOOL);
        c.started(start + 5 * SECOND + 1, "0x8", TOOL);
        c.started(start - SECOND, "0xc", TOOL);
        c.started(start - SECOND - 1, "0x10", TOOL);
        c.started(start, "0x14", r"C:\Tools\other.exe");
        let (_, rows) = c.build();
        for r in &rows {
            let n = r["event_log"]["creation"].as_array().unwrap().len();
            let want = matches!(r["process"]["pid"].as_u64(), Some(4 | 12));
            assert_eq!(n, usize::from(want), "{}", r["process"]["pid"]);
        }
    }

    #[test]
    fn an_id_that_is_listed_twice_identifies_nothing() {
        let mut c = Case::new("twice");
        let start = NOON - HOUR;
        let nameless = json!({"pid": 16, "name": "tool.exe", "image_path": TOOL});
        c.list(
            LIVE,
            "windows",
            List::Process,
            &[tool(8, start), tool(8, start + SECOND), nameless],
        );
        c.started(start, "0x8", TOOL);
        c.started(start, "0x10", TOOL);
        let (_, rows) = c.build();
        let st: Vec<_> = rows
            .iter()
            .map(|r| r["event_log"]["status"].clone())
            .collect();
        assert_eq!(st, ["pid_not_unique", "pid_not_unique", "no_start_time"]);
    }

    fn run(executable: &str, slot: u64, loaded: &str) -> Value {
        let mut b = json!({"prefetch": {"kind": "run", "executable": executable,
            "prefetch_hash": "0x1", "run_count": 9, "run_slot": slot}});
        if slot == 0 {
            b["prefetch"]["loaded_files"] =
                json!([{"path": r"\VOLUME{01-02}\WINDOWS\NTDLL.DLL"}, {"path": loaded}]);
        }
        b
    }

    #[test]
    fn prefetch_is_joined_by_path_and_start() {
        let mut c = Case::new("prefetch");
        let start = NOON - HOUR;
        c.list(
            LIVE,
            "windows",
            List::Process,
            &[tool(8, start), tool(12, start - 30 * HOUR)],
        );
        let own = r"\VOLUME{01-02}\TOOLS\TOOL.EXE";
        let pf = "04_Execution/Prefetch/TOOL.EXE-1.pf";
        c.event(
            pf,
            "prefetch",
            start + HOUR / 2,
            "x",
            run("TOOL.EXE", 0, own),
        );
        c.event(pf, "prefetch", start + 20_000, "x", run("TOOL.EXE", 1, own));
        c.event(
            "04_Execution/Prefetch/TOOL.EXE-2.pf",
            "prefetch",
            start,
            "x",
            run("TOOL.EXE", 0, r"\VOLUME{01-02}\TEMP\TOOL.EXE"),
        );
        c.event(
            "10_WindowsOld/Prefetch/TOOL.EXE-3.pf",
            "prefetch",
            start,
            "x",
            run("TOOL.EXE", 0, own),
        );
        let (_, rows) = c.build();
        let of = |pid| rows.iter().find(|r| r["process"]["pid"] == pid).unwrap();
        let p = &of(8)["prefetch"];
        assert_eq!(p["files"].as_array().unwrap().len(), 1);
        assert_eq!(p["files"][0]["relative_path"], Value::Null);
        assert_eq!(p["files"][0]["this_start"]["relative_path"], pf);
        assert_eq!(p["files"][0]["this_start"]["run_slot"], 1);
        assert_eq!(p["files"][0]["this_start"]["seconds_from_start"], 0.002);
        assert_eq!(p["files"][0]["last_run"]["run_slot"], 0);
        assert_eq!(p["files"][0]["path_confirmed"], true);
        assert_eq!(p["same_name_other_path"], 1);
        let p = &of(12)["prefetch"];
        assert_eq!(p["status"], "joined");
        assert_eq!(p["files"][0]["this_start"], Value::Null);
        assert_eq!(p["files"][0]["all_kept_runs_are_later"], true);
    }

    #[test]
    fn srum_rows_are_summed_from_the_start_to_the_list() {
        let mut c = Case::new("srum");
        let start = NOON - 3 * HOUR;
        let mut host = tool(8, start);
        host["image_path"] = r"C:\Windows\System32\svchost.exe".into();
        host["user"] = json!({"sid": "S-1-5-18"});
        c.list(
            LIVE,
            "windows",
            List::Process,
            &[tool(4, start), tool(12, NOON), host],
        );
        c.list(LIVE, "windows", List::Service,
               &[json!({"name": "BITS", "service_type": "share_process", "state": "running", "pid": 8})]);
        let mut row = |t: i64, app: &str, sid: &str, sent: i64| {
            c.event(
                "04_Execution/SRUDB.dat",
                "srum",
                t,
                "TimeStamp",
                json!({"srum": {
                "kind": "network_usage", "event": "recorded", "app": app, "user_sid": sid,
                "columns": {"BytesSent": sent, "BytesRecvd": 1, "InterfaceLuid": 5}}}),
            );
        };
        let app = r"\Device\HarddiskVolume3\tools\tool.exe";
        let me = "S-1-5-21-1-2-3-1001";
        row(start - 1, app, me, 1_000_000);
        row(start, app, me, 100);
        row(start + HOUR, app, me, 20);
        row(start + HOUR, app, "S-1-5-18", 7_000);
        row(NOON + 1, app, me, 50_000);
        row(start + HOUR, "BITS", "S-1-5-18", 9);
        row(start + HOUR, "!!tool.exe!2020/01/01:00:00:00!0!", me, 3);
        let (_, rows) = c.build();
        let of = |pid| &rows.iter().find(|r| r["process"]["pid"] == pid).unwrap()["srum"];
        let s = of(4);
        assert_eq!(s["since_its_start"].as_array().unwrap().len(), 1);
        assert_eq!(s["since_its_start"][0]["rows"], 2);
        assert_eq!(
            s["since_its_start"][0]["totals"],
            json!({"BytesSent": 120, "BytesRecvd": 2})
        );
        assert_eq!(s["rows_before_its_start"], 1);
        assert_eq!(s["rows_after_the_list"], 1);
        assert_eq!(s["rows_naming_only_the_file"], 1);
        assert_eq!(s["other_processes_of_program_and_user"], 1);
        assert_eq!(of(12)["status"], "no_match");
        let s = of(8);
        assert_eq!(s["since_its_start"][0]["app"], json!({"service": "bits"}));
        assert_eq!(s["since_its_start"][0]["totals"]["BytesSent"], 9);
    }

    #[test]
    fn amcache_is_joined_by_path_or_hash() {
        let mut c = Case::new("amcache");
        let start = NOON - HOUR;
        let at = |pid: u32, path: &str| json!({"pid": pid, "name": "x", "start_utc": utc(start), "image_path": path});
        c.list(
            LIVE,
            "windows",
            List::Process,
            &[
                at(4, r"C:\A\same.exe"),
                at(8, r"C:\A\changed.exe"),
                at(12, r"C:\A\big.exe"),
                at(16, r"C:\B\renamed.exe"),
                at(20, r"C:\A\none.exe"),
            ],
        );
        let file = |path: &str, sha1: &str, size: u64| json!({"path": path, "named_by": ["process"], "sha1": sha1.repeat(20), "size_bytes": size});
        c.list(
            LIVE,
            "windows",
            List::File,
            &[
                file(r"C:\A\same.exe", "aa", 5),
                file(r"C:\A\changed.exe", "bb", 5),
                file(r"C:\A\big.exe", "cc", AMCACHE_HASHED + 1),
                file(r"C:\B\renamed.exe", "AA", 5),
            ],
        );
        for (path, sha1) in [("same", "aa"), ("changed", "dd"), ("big", "dd")] {
            c.event(
                "02_Registry/Amcache.hve",
                "registry_hive",
                start,
                crate::registry::artifacts::KEY_LW_FIELD,
                json!({"registry": {
                "event_type": "amcache_file",
                "parsed": {"path": format!(r"c:\a\{path}.exe"), "sha1": sha1.repeat(20)}}}),
            );
        }
        let (_, rows) = c.build();
        let of = |pid| &rows.iter().find(|r| r["process"]["pid"] == pid).unwrap()["amcache"];
        for (pid, path, hash) in [
            (4, true, json!(true)),
            (8, true, json!(false)),
            (12, true, Value::Null),
            (16, false, json!(true)),
        ] {
            let e = &of(pid)["entries"];
            assert_eq!(e.as_array().unwrap().len(), 1, "{pid}");
            assert_eq!(e[0]["path_matches"], path, "{pid}");
            assert_eq!(e[0]["sha1_matches"], hash, "{pid}");
        }
        assert_eq!(of(20)["status"], "no_match");
    }

    #[test]
    fn linux_records_by_process_id_and_time() {
        let mut c = Case::new("linux");
        let start = NOON - HOUR;
        let p =
            json!({"pid": 77, "name": "nc", "start_utc": utc(start), "image_path": "/usr/bin/nc"});
        c.list(LIVE, "linux", List::Process, &[p]);
        let audit =
            |exe: &str| json!({"linux_audit": {"kind": "program_executed", "pid": 77, "exe": exe}});
        let rel = "rootfs/var/log/audit/audit.log";
        c.event(rel, "linux_audit", start - HOUR, "x", audit("/usr/bin/nc"));
        c.event(
            rel,
            "linux_audit",
            start - SECOND,
            "x",
            audit("/usr/bin/bash"),
        );
        c.event(
            rel,
            "linux_audit",
            start + SECOND,
            "x",
            audit("/usr/bin/nc"),
        );
        c.event(
            "rootfs/var/log/syslog",
            "linux_syslog",
            start + HOUR / 2,
            "x",
            json!({"linux_syslog": {"pid": 78}}),
        );
        c.event(
            "rootfs/var/log/journal/a.journal",
            "systemd_journal",
            start + HOUR / 2,
            "x",
            json!({"systemd_journal": {"fields": {"_PID": "77"}}}),
        );
        let (_, rows) = c.build();
        let l = &rows[0]["linux_logs"];
        assert_eq!(l["audit"]["count"], 2);
        assert_eq!(l["audit"]["executed"]["time"], utc(start + SECOND));
        assert_eq!(l["journal"]["count"], 1);
        assert_eq!(l["syslog"]["status"], "no_match");
        assert_eq!(l["not_joined"]["before_its_start"], 1);
        assert_eq!(rows[0]["prefetch"], Value::Null);
    }

    #[test]
    fn each_collection_is_joined_with_its_own_records() {
        let mut c = Case::new("roots");
        let start = NOON - HOUR;
        for h in ["one/", "two/"] {
            c.list(
                &format!("{h}{LIVE}"),
                "windows",
                List::Process,
                &[tool(8, start)],
            );
        }
        for (rel, t) in [
            ("one/Security.evtx", 1),
            ("two/Security.evtx", 2),
            ("Security.evtx", 3),
        ] {
            c.log(
                rel,
                "HOST1",
                start + t,
                "4688",
                json!({"NewProcessId": "0x8", "NewProcessName": TOOL}),
            );
        }
        let (_, rows) = c.build();
        for (r, t) in rows.iter().zip([1, 2]) {
            let e = r["event_log"]["creation"].as_array().unwrap();
            assert_eq!(e.len(), 1);
            assert_eq!(e[0]["time"], utc(start + t));
        }
    }

    #[test]
    fn the_read_back_finds_a_changed_file() {
        let mut c = Case::new("changed");
        c.list(LIVE, "windows", List::Process, &[tool(8, NOON - HOUR)]);
        c.started(NOON - HOUR, "0x8", TOOL);
        let (mut j, _) = c.build();
        let path = c.dir.join(FILE);
        let good = fs::read_to_string(&path).unwrap();
        let mut check = |text: String, why: &str| {
            fs::write(&path, &text).unwrap();
            // as if the changed text had been written
            j.written.sha256 = hex(&Sha256::digest(text.as_bytes()));
            j.written.lines = text.lines().count() as u64;
            let p = reconcile(&c.dir, &j, 2);
            assert!(p.iter().any(|p| p.contains(why)), "{why}: {p:?}");
        };
        let v: Value = serde_json::from_str(good.trim_end()).unwrap();
        let mut changed = |f: &dyn Fn(&mut Value), why: &str| {
            let mut v = v.clone();
            f(&mut v);
            check(format!("{v}\n"), why);
        };
        let created = |v: &mut Value, k: &str, to: Value| v["event_log"]["creation"][0][k] = to;
        changed(
            &|v| created(v, "timeline_line_sha256", "00".into()),
            "another SHA-256",
        );
        changed(&|v| created(v, "time", utc(NOON).into()), "another time");
        changed(
            &|v| created(v, "timeline_line", 999.into()),
            "which is not there",
        );
        changed(&|v| v["timeline_line"] = 0.into(), "not in timeline order");
        changed(&|v| v["forensicat_schema"] = "x".into(), "wrong schema");
        fs::write(&path, good + " ").unwrap();
        assert!(!reconcile(&c.dir, &j, 2).is_empty());
    }

    #[test]
    fn paths() {
        let k = r"\windows\system32\svchost.exe";
        for p in [
            r"C:\Windows\System32\svchost.exe",
            r"\\?\C:\Windows\System32\svchost.exe",
            r"\Device\HarddiskVolume3\Windows\System32\svchost.exe",
            r"\VOLUME{01d9aabbccddeeff-1234abcd}\WINDOWS\SYSTEM32\SVCHOST.EXE",
        ] {
            assert_eq!(path_key(p), k, "{p}");
        }
        assert_eq!(path_key(r"\\server\share\x.exe"), r"\\server\share\x.exe");
        assert_eq!(path_key(r"\Device\HarddiskVolume3"), "");
        assert_eq!(path_key(r"\VOLUME{1}"), "");
        assert_eq!(path_key("é:"), "é:");
        assert_eq!(path_key(""), "");
    }

    #[test]
    fn prefetch_names_are_cut() {
        assert_eq!(prefetch_name("notepad.exe"), "NOTEPAD.EXE");
        let long = "a-program-with-a-very-long-name.exe";
        assert_eq!(prefetch_name(long), "A-PROGRAM-WITH-A-VERY-LONG-NA");
    }

    #[test]
    fn packages() {
        let store = r"\program files\windowsapps\microsoft.windowsstore_22401.1.0.0_x64__8wekyb3d8bbwe\winstore.app.exe";
        assert_eq!(
            package_of(store).as_deref(),
            Some("microsoft.windowsstore_8wekyb3d8bbwe")
        );
        let system = r"\windows\systemapps\microsoft.aad.brokerplugin_cw5n1h2txyewy\x.exe";
        assert_eq!(
            package_of(system).as_deref(),
            Some("microsoft.aad.brokerplugin_cw5n1h2txyewy")
        );
        assert_eq!(
            family_of("inputapp_1000.17763.1.0_neutral_neutral_cw5n1h2txyewy").as_deref(),
            Some("inputapp_cw5n1h2txyewy")
        );
        for p in [
            r"\program files\x\y.exe",
            r"\program files\windowsapps\x.exe",
            r"\program files\windowsapps\a_b\x.exe",
            r"\windows\systemapps\x\y.exe",
        ] {
            assert_eq!(package_of(p), None, "{p}");
        }
        assert_eq!(family_of(""), None);
        assert_eq!(family_of("____"), None);
    }

    #[test]
    fn roots() {
        assert_eq!(root_of("09_LiveData/live/process.jsonl", false), "");
        assert_eq!(root_of("H1/09_LiveData/live/process.jsonl", true), "H1/");
        assert_eq!(root_of("a/b/process.jsonl", true), "");
        assert_eq!(root_of("a/b/process.jsonl", false), "a/b/");
        assert_eq!(root_of("process.jsonl", false), "");
        assert!(is_old_windows("H1/10_WindowsOld/EventLogs/Security.evtx"));
        assert!(is_old_windows("C/Windows.old/x"));
        assert!(!is_old_windows("C/Windows/x"));
    }

    #[test]
    fn artifact_from_the_line() {
        let line = br#"{"time":{"raw":"\"artifact\":\"x\""},"source":{"relative_path":"a","artifact":"evtx"}}"#;
        assert_eq!(artifact_of(line), b"evtx");
        assert_eq!(artifact_of(b"{}"), b"");
    }

    #[test]
    fn process_ids() {
        assert_eq!(pid_of("0x1a4"), Some(420));
        assert_eq!(pid_of("420"), Some(420));
        assert_eq!(pid_of("-"), None);
        assert_eq!(pid_of("0x"), None);
    }
}
