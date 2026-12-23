//! Runs the target list against a source and writes the collection.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use forensicat_core::live::List;
use forensicat_core::manifest::{
    FileRecord, FileStatus, Phase, SensitiveFile, TargetResult, TargetStatus,
};
use forensicat_core::status::Status;
use forensicat_core::targets::{
    self, expand, fill, glob_match, tree, Cached, Kind, Match, Meta, Scope, Sidecars, Target,
};
use forensicat_core::writer::CollectionWriter;

use sha2::{Digest as _, Sha256};

use crate::log::{now_utc, Log};
use crate::source::Source;
use crate::windows::attributes_text;
use crate::windows::ntfs::NtfsSource;

/// A user profile to collect.
#[derive(Debug, Clone)]
pub struct User {
    /// Name inside the collection (the folder name, or `<name>_<SID>` when
    /// two profiles share a folder name).
    pub name: String,
    /// The profile folder, relative to the source root.
    pub rel: String,
    pub sid: Option<String>,
}

/// What the run knows about the host.
pub struct HostCtx {
    /// Commands can run and `reg save` can stand in for a locked hive.
    pub live: bool,
    /// `C:`
    pub volume: String,
    pub users: Vec<User>,
    /// Set when the host runs Windows.
    pub windows: crate::windows::Host,
}

/// The live lists, read from the running system by the platform's own code.
pub trait LiveData {
    fn list(&mut self, list: List) -> Result<LiveOutcome, String>;
}

// Linux has no live data yet
#[cfg_attr(not(windows), allow(dead_code))]
pub enum LiveOutcome {
    File(LiveFile),
    /// The system does not have what the list describes, and why.
    Absent(String),
}

/// One list, written in the live-data format.
pub struct LiveFile {
    pub bytes: Vec<u8>,
    pub records: u64,
    /// Records with a field that could not be read.
    pub gaps: u64,
    /// The interface it came from.
    pub method: String,
    /// Things missing from it that should have been read.
    pub problems: u64,
    /// Things missing from it that the system lets nobody read, or that
    /// were over first.
    pub expected_problems: u64,
}

/// The live lists that will be asked for.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn live_lists(list: &[Target], sel: &Selection) -> BTreeSet<List> {
    list.iter()
        .filter(|t| !matches!(decide(t, sel), Decision::Skip(_)))
        .filter_map(|t| t.live)
        .collect()
}

/// Which targets run.
#[derive(Debug, Clone)]
pub struct Selection {
    pub profile: String,
    pub includes: BTreeSet<String>,
    pub skips: BTreeSet<String>,
    /// `--sensitive include` (true) or `exclude` (false, the default).
    pub sensitive: bool,
}

pub enum Decision {
    Run,
    /// A sensitive target: take what holds no secret, and record the rest
    /// without its contents.
    Record,
    Skip(String),
}

pub fn decide(t: &Target, sel: &Selection) -> Decision {
    let in_profile = t.profiles.contains(&sel.profile);
    let opted = t.opt_in.as_ref().is_some_and(|o| sel.includes.contains(o));
    if !in_profile && !opted {
        return Decision::Skip(match &t.opt_in {
            Some(o) => format!("not in the {} profile; --include {o} adds it", sel.profile),
            None => format!(
                "not in the {} profile (runs in {})",
                sel.profile,
                t.profiles.join(", ")
            ),
        });
    }
    if let Some(u) = &t.unless_included {
        if sel.includes.contains(u) || sel.profile == "full" {
            return Decision::Skip(format!("replaced by the {u} target, which is included"));
        }
    }
    if let Some(s) = &t.skip_option {
        if sel.skips.contains(s) {
            return Decision::Skip(format!("--skip {s}"));
        }
    }
    if t.sensitive && !sel.sensitive {
        return Decision::Record;
    }
    Decision::Run
}

/// Targets marked sensitive that the selection takes or records.
pub fn sensitive_selected<'t>(list: &'t [Target], sel: &Selection) -> Vec<&'t Target> {
    list.iter()
        .filter(|t| t.sensitive && !matches!(decide(t, sel), Decision::Skip(_)))
        .collect()
}

#[derive(Default)]
pub(crate) struct Acc {
    pub(crate) files: u64,
    pub(crate) bytes: u64,
    pub(crate) partial: u64,
    pub(crate) failed: u64,
    pub(crate) matched: u64,
    /// Secrets recorded without their contents.
    pub(crate) recorded: u64,
    pub(crate) notes: Vec<String>,
}

/// What reading a file through, without keeping it, says about it.
struct Digest {
    size: u64,
    sha256: String,
    private_key: bool,
    meta: Meta,
}

/// Finds a private key in a stream: an OpenSSH, PKCS#8 or PEM one, or
/// PuTTY's. NUL bytes are dropped first, so UTF-16 text matches too.
#[derive(Default)]
struct KeyScan {
    tail: Vec<u8>,
    found: bool,
}

impl KeyScan {
    const MARKS: [&'static [u8]; 2] = [b"PRIVATE KEY-----", b"PuTTY-User-Key-File-"];

    fn feed(&mut self, b: &[u8]) {
        if self.found {
            return;
        }
        self.tail.extend(b.iter().filter(|c| **c != 0));
        self.found = Self::MARKS
            .iter()
            .any(|m| self.tail.windows(m.len()).any(|w| w == *m));
        let keep = self.tail.len().min(32);
        self.tail.drain(..self.tail.len() - keep);
    }
}

pub struct Engine<'a> {
    pub src: &'a dyn Source,
    pub(crate) cache: Cached<'a>,
    pub raw: Option<&'a NtfsSource>,
    /// Why the metadata is not read (a directory source has none).
    pub raw_note: Option<String>,
    /// Why the volume could not be opened for raw reads (a failure).
    pub raw_error: Option<String>,
    pub host: &'a HostCtx,
    pub w: CollectionWriter,
    pub files: Vec<FileRecord>,
    pub sensitive_files: Vec<SensitiveFile>,
    /// The running target's secrets are recorded, not stored.
    withhold: bool,
    pub targets: Vec<TargetResult>,
    pub phases: Vec<Phase>,
    pub(crate) stored: HashSet<String>,
    pub(crate) work: PathBuf,
    spool_n: u64,
    pub log: &'a mut Log,
    pub status: Option<(Status, PathBuf)>,
    /// Set on a live run.
    pub live: Option<Box<dyn LiveData>>,
    pub(crate) last_status: Instant,
    pub bytes_read: u64,
}

/// A reader that keeps the status file moving while one large file (a
/// multi-gigabyte `$MFT` under xz, say) is read, so a long read does not
/// look like a stalled run.
pub(crate) struct Progress<'r, 's> {
    pub(crate) inner: &'r mut dyn Read,
    pub(crate) n: u64,
    pub(crate) base: u64,
    pub(crate) file: &'r str,
    pub(crate) status: &'s mut Option<(Status, PathBuf)>,
    pub(crate) last: &'s mut Instant,
}

impl Read for Progress<'_, '_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let k = self.inner.read(buf)?;
        self.n += k as u64;
        if self.last.elapsed() >= Duration::from_secs(2) {
            *self.last = Instant::now();
            if let Some((st, path)) = self.status.as_mut() {
                st.updated_utc = now_utc();
                st.bytes_read = self.base + self.n;
                st.file = Some(self.file.to_string());
                let _ = write_status(st, path);
            }
        }
        Ok(k)
    }
}

/// A writer error: the run cannot go on.
#[derive(Debug)]
pub struct Fatal(pub io::Error);

impl<'a> Engine<'a> {
    pub fn new(
        src: &'a dyn Source,
        host: &'a HostCtx,
        w: CollectionWriter,
        work: PathBuf,
        log: &'a mut Log,
    ) -> Self {
        Engine {
            src,
            cache: Cached::new(src_lister(src)),
            raw: None,
            raw_note: None,
            raw_error: None,
            host,
            w,
            files: Vec::new(),
            sensitive_files: Vec::new(),
            withhold: false,
            targets: Vec::new(),
            phases: Vec::new(),
            stored: HashSet::new(),
            work,
            spool_n: 0,
            log,
            status: None,
            live: None,
            last_status: Instant::now() - Duration::from_secs(60),
            bytes_read: 0,
        }
    }

    pub(crate) fn progress(&mut self, phase: Option<&str>, target: Option<&str>, force: bool) {
        if !force && self.last_status.elapsed() < Duration::from_secs(2) {
            return;
        }
        self.last_status = Instant::now();
        let (stored, partial, failed) = self.counts();
        let written = self.w.bytes_written();
        let segs = self.w.segments().to_vec();
        let warnings = self.log.warnings;
        let read = self.bytes_read;
        if let Some((st, path)) = &mut self.status {
            if let Some(p) = phase {
                st.phase = Some(p.to_string());
            }
            st.target = target.map(str::to_string);
            st.file = None;
            st.updated_utc = now_utc();
            st.files_stored = stored;
            st.files_partial = partial;
            st.files_failed = failed;
            st.bytes_read = read;
            st.bytes_written = written;
            st.warnings = warnings;
            st.segments = segs;
            let _ = write_status(st, path);
        }
    }

    pub fn counts(&self) -> (u64, u64, u64) {
        let mut c = (0, 0, 0);
        for f in &self.files {
            match f.status {
                FileStatus::Complete => c.0 += 1,
                FileStatus::Partial => {
                    c.0 += 1;
                    c.1 += 1
                }
                FileStatus::Failed => c.2 += 1,
            }
        }
        c
    }

    pub(crate) fn unique(&mut self, dest: &str, acc: &mut Acc) -> String {
        if self.stored.insert(dest.to_lowercase()) {
            return dest.to_string();
        }
        let mut n = 2;
        loop {
            let alt = format!("{dest}.dup{n}");
            if self.stored.insert(alt.to_lowercase()) {
                acc.notes.push(format!(
                    "two sources map to {dest}; the later one was stored as {alt}"
                ));
                return alt;
            }
            n += 1;
        }
    }

    pub(crate) fn record(&mut self, mut r: FileRecord, acc: &mut Acc) {
        match r.status {
            FileStatus::Complete => {
                acc.files += 1;
                acc.bytes += r.size.unwrap_or(0);
            }
            FileStatus::Partial => {
                acc.files += 1;
                acc.partial += 1;
                acc.bytes += r.size.unwrap_or(0);
            }
            FileStatus::Failed => acc.failed += 1,
        }
        if r.status != FileStatus::Complete {
            self.log.warn(&format!(
                "{} {}: {} ({})",
                match r.status {
                    FileStatus::Partial => "Partial",
                    _ => "Failed ",
                },
                r.path,
                r.source,
                r.error.clone().unwrap_or_default()
            ));
        }
        self.bytes_read += r.bytes_read.unwrap_or(0);
        r.error = r.error.filter(|e| !e.is_empty());
        self.files.push(r);
    }

    /// Store `path` from `src` at `dest`.
    pub(crate) fn store(
        &mut self,
        src: &dyn Source,
        path: &str,
        dest: &str,
        target: &str,
        method: &str,
        acc: &mut Acc,
    ) -> Result<FileStatus, Fatal> {
        let dest = self.unique(dest, acc);
        let host_path = src.host_path(path);
        let mut fatal = None;
        let mut out = None;
        let w = &mut self.w;
        let status = &mut self.status;
        let last_status = &mut self.last_status;
        let read_before = self.bytes_read;
        let res = src.read(
            path,
            &mut |r: &mut dyn Read, size: u64, meta: &Meta| match w.add(
                &dest,
                size,
                meta.mtime_unix.unwrap_or(0).max(0) as u64,
                &mut Progress {
                    inner: r,
                    n: 0,
                    base: read_before,
                    file: &dest,
                    status: &mut *status,
                    last: &mut *last_status,
                },
            ) {
                Ok((stored, _)) => {
                    out = Some((stored, meta.clone()));
                    Ok(())
                }
                Err(e) => {
                    let msg = e.to_string();
                    fatal = Some(e);
                    Err(io::Error::other(msg))
                }
            },
        );
        if let Some(e) = fatal {
            return Err(Fatal(e));
        }
        let rec = match (res, out) {
            (_, Some((s, meta))) => FileRecord {
                path: dest.clone(),
                source: host_path,
                method: method.into(),
                origin: src.origin().into(),
                target: target.into(),
                status: if s.source_error.is_some() {
                    FileStatus::Partial
                } else {
                    FileStatus::Complete
                },
                size: Some(s.size),
                bytes_read: Some(s.bytes_read),
                sha256: Some(s.sha256),
                segment: Some(s.segment),
                error: s.source_error,
                created_utc: meta.created_utc,
                modified_utc: meta.modified_utc,
                accessed_utc: meta.accessed_utc,
                mft_record: meta.mft_record,
            },
            (Err(e), None) => failed_record(
                &dest,
                &host_path,
                method,
                src.origin(),
                target,
                &e.to_string(),
            ),
            (Ok(()), None) => failed_record(
                &dest,
                &host_path,
                method,
                src.origin(),
                target,
                "nothing was read",
            ),
        };
        let st = rec.status;
        if st == FileStatus::Failed {
            // nothing went into the collection under that name
            self.stored.remove(&dest.to_lowercase());
        }
        self.record(rec, acc);
        self.progress(None, Some(target), false);
        Ok(st)
    }

    /// Store a file on the collector's own disk (a command's output).
    pub(crate) fn store_local(
        &mut self,
        local: &Path,
        dest: &str,
        source: &str,
        target: &str,
        method: &str,
        acc: &mut Acc,
    ) -> Result<FileStatus, Fatal> {
        let dest = self.unique(dest, acc);
        let mut f = match File::open(local) {
            Ok(f) => f,
            Err(e) => {
                self.stored.remove(&dest.to_lowercase());
                let r = failed_record(&dest, source, method, "live", target, &e.to_string());
                self.record(r, acc);
                return Ok(FileStatus::Failed);
            }
        };
        let size = f.metadata().map(|m| m.len()).unwrap_or(0);
        let now = jiff::Timestamp::now().as_second().max(0) as u64;
        let (s, _) = self.w.add(&dest, size, now, &mut f).map_err(Fatal)?;
        let rec = FileRecord {
            path: dest,
            source: source.into(),
            method: method.into(),
            origin: "live".into(),
            target: target.into(),
            status: if s.source_error.is_some() {
                FileStatus::Partial
            } else {
                FileStatus::Complete
            },
            size: Some(s.size),
            bytes_read: Some(s.bytes_read),
            sha256: Some(s.sha256),
            segment: Some(s.segment),
            error: s.source_error,
            created_utc: None,
            modified_utc: None,
            accessed_utc: None,
            mft_record: None,
        };
        let st = rec.status;
        self.record(rec, acc);
        Ok(st)
    }

    pub(crate) fn store_bytes(
        &mut self,
        bytes: &[u8],
        dest: &str,
        source: &str,
        target: &str,
        acc: &mut Acc,
    ) -> Result<(), Fatal> {
        let origin = self.src.origin();
        self.store_made(bytes, dest, source, origin, target, acc)
    }

    fn store_made(
        &mut self,
        bytes: &[u8],
        dest: &str,
        source: &str,
        origin: &str,
        target: &str,
        acc: &mut Acc,
    ) -> Result<(), Fatal> {
        let dest = self.unique(dest, acc);
        let now = jiff::Timestamp::now().as_second().max(0) as u64;
        let (s, _) = self
            .w
            .add(&dest, bytes.len() as u64, now, &mut &bytes[..])
            .map_err(Fatal)?;
        let rec = FileRecord {
            path: dest,
            source: source.into(),
            method: "generated".into(),
            origin: origin.into(),
            target: target.into(),
            status: FileStatus::Complete,
            size: Some(s.size),
            bytes_read: Some(s.bytes_read),
            sha256: Some(s.sha256),
            segment: Some(s.segment),
            error: None,
            created_utc: None,
            modified_utc: None,
            accessed_utc: None,
            mft_record: None,
        };
        self.record(rec, acc);
        Ok(())
    }

    fn t_live(&mut self, t: &Target, acc: &mut Acc) -> Result<Option<String>, Fatal> {
        let list = t.live.expect("a live target names its list");
        let Some(live) = self.live.as_mut() else {
            return Ok(Some(
                "live data comes from the running host only (this run reads --source)".into(),
            ));
        };
        match live.list(list) {
            Ok(LiveOutcome::File(f)) => {
                acc.notes.push(format!("{} record(s)", f.records));
                if f.gaps > 0 {
                    acc.notes.push(format!(
                        "{} of them with a value that could not be read, named in the record",
                        f.gaps
                    ));
                }
                if f.expected_problems > 0 {
                    acc.notes.push(format!(
                        "{} protected, isolated or already ended process(es) could not be read; the file names each",
                        f.expected_problems
                    ));
                }
                if f.problems > 0 {
                    acc.partial += 1;
                    acc.notes.push(format!(
                        "{} thing(s) could not be read; the file gives each and why",
                        f.problems
                    ));
                }
                self.store_made(&f.bytes, &t.dest, &f.method, "live", &t.id, acc)?;
            }
            Ok(LiveOutcome::Absent(why)) => acc.notes.push(why),
            Err(e) => {
                acc.failed += 1;
                acc.notes.push(e);
            }
        }
        Ok(None)
    }

    pub(crate) fn spool_path(&mut self) -> PathBuf {
        self.spool_n += 1;
        self.work.join(format!("spool{:05}", self.spool_n))
    }

    // ------------------------------------------------------------ targets

    /// Run every target of `list` that `sel` selects, in phase order.
    pub fn run_all(&mut self, list: &[Target], sel: &Selection) -> Result<(), Fatal> {
        let mut current: Option<(String, String)> = None;
        for t in list {
            if current.as_ref().map(|c| c.0.as_str()) != Some(t.phase.as_str()) {
                if let Some((name, started)) = current.take() {
                    self.phases.push(Phase {
                        name,
                        started_utc: started,
                        finished_utc: now_utc(),
                    });
                }
                self.log.info(&format!("Phase {}", t.phase));
                current = Some((t.phase.clone(), now_utc()));
                self.progress(Some(&t.phase), None, true);
            }
            match decide(t, sel) {
                Decision::Skip(why) => self.targets.push(TargetResult {
                    id: t.id.clone(),
                    description: t.description.clone(),
                    status: TargetStatus::Skipped,
                    files: 0,
                    bytes: 0,
                    notes: vec![why],
                }),
                Decision::Run => self.run_target(t)?,
                Decision::Record => {
                    self.withhold = true;
                    let r = self.run_target(t);
                    self.withhold = false;
                    r?
                }
            }
        }
        if let Some((name, started)) = current.take() {
            self.phases.push(Phase {
                name,
                started_utc: started,
                finished_utc: now_utc(),
            });
        }
        self.progress(None, None, true);
        Ok(())
    }

    pub fn run_target(&mut self, t: &Target) -> Result<(), Fatal> {
        self.progress(None, Some(&t.id), false);
        let mut acc = Acc::default();
        let skipped = match t.kind {
            Kind::Command => self.t_command(t, &mut acc)?,
            Kind::NtfsMetadata => self.t_ntfs(t, &mut acc)?,
            Kind::Live => self.t_live(t, &mut acc)?,
            _ => {
                self.t_paths(t, &mut acc)?;
                None
            }
        };
        if acc.recorded > 0 {
            acc.notes.insert(
                0,
                format!(
                    "{} secret file(s) recorded without their contents (--sensitive include takes them)",
                    acc.recorded
                ),
            );
        }
        let status = if let Some(why) = skipped {
            acc.notes.insert(0, why);
            TargetStatus::Skipped
        } else if acc.failed > 0 && acc.files == 0 && acc.recorded == 0 {
            TargetStatus::Failed
        } else if acc.failed > 0 || acc.partial > 0 {
            TargetStatus::Partial
        } else if acc.files == 0 && acc.matched == 0 {
            TargetStatus::Absent
        } else if acc.recorded > 0 {
            TargetStatus::Recorded
        } else {
            TargetStatus::Collected
        };
        let line = format!(
            "{:<9} {} ({} file(s), {} bytes){}",
            format!("{status:?}"),
            t.id,
            acc.files,
            acc.bytes,
            if acc.notes.is_empty() {
                String::new()
            } else {
                format!(": {}", acc.notes.join("; "))
            }
        );
        match status {
            TargetStatus::Failed | TargetStatus::Partial => self.log.warn(&line),
            _ => self.log.info(&line),
        }
        self.targets.push(TargetResult {
            id: t.id.clone(),
            description: t.description.clone(),
            status,
            files: acc.files,
            bytes: acc.bytes,
            notes: acc.notes,
        });
        Ok(())
    }

    pub(crate) fn base_vars(&self) -> BTreeMap<&'static str, String> {
        let mut v = BTreeMap::new();
        v.insert("windir", self.host.windows.windir.clone());
        v.insert("volume", self.host.volume.clone());
        v.insert(
            "volume_letter",
            self.host.volume.trim_end_matches(':').to_string(),
        );
        v
    }

    /// The scope's base folders, each with its user (if any).
    fn bases(&self, scope: Scope) -> Vec<(String, Option<User>)> {
        match scope {
            Scope::System | Scope::Host => vec![(String::new(), None)],
            Scope::User => self
                .host
                .users
                .iter()
                .map(|u| (u.rel.clone(), Some(u.clone())))
                .collect(),
            Scope::WindowsOld => {
                if self.dir_exists("Windows.old") {
                    vec![("Windows.old".into(), None)]
                } else {
                    Vec::new()
                }
            }
            Scope::WindowsOldUser => self
                .host
                .windows
                .old_users
                .iter()
                .map(|u| (u.rel.clone(), Some(u.clone())))
                .collect(),
        }
    }

    pub(crate) fn dir_exists(&self, rel: &str) -> bool {
        let (parent, leaf) = match rel.rfind('/') {
            Some(i) => (&rel[..i], &rel[i + 1..]),
            None => ("", rel),
        };
        self.cache
            .list(parent)
            .map(|l| {
                l.iter()
                    .any(|e| e.is_dir && e.name.eq_ignore_ascii_case(leaf))
            })
            .unwrap_or(false)
    }

    /// Every (pattern, vars) a file, dir, listing or recycle_bin target
    /// expands to for one base.
    fn patterns(
        &self,
        t: &Target,
        base: &str,
        user: Option<&User>,
    ) -> Vec<(String, BTreeMap<&'static str, String>)> {
        let mut out = Vec::new();
        let mut v = self.base_vars();
        if let Some(u) = user {
            v.insert("user", u.name.clone());
            if let Some(s) = &u.sid {
                v.insert("sid", s.clone());
            }
        }
        let roots: Vec<(String, String)> = if t.roots.is_empty() {
            vec![(String::new(), String::new())]
        } else {
            t.roots.clone()
        };
        let items: Vec<String> = if t.items.is_empty() {
            vec![String::new()]
        } else {
            t.items.clone()
        };
        let path = t.path.clone().unwrap_or_default();
        for (rname, rpath) in &roots {
            for item in &items {
                let mut v = v.clone();
                if !t.roots.is_empty() {
                    v.insert("root", rpath.clone());
                    v.insert("root_name", rname.clone());
                    v.insert(
                        "root_leaf",
                        rpath.rsplit('/').next().unwrap_or("").to_string(),
                    );
                }
                if !t.items.is_empty() {
                    v.insert("item", item.clone());
                }
                let p = fill(&path, &v);
                if let Some(a) = p.find("{userfolder:") {
                    let rest = &p[a + 12..];
                    let Some(b) = rest.find('}') else { continue };
                    let folder = &rest[..b];
                    for (rel, label) in self.userfolders(base, folder) {
                        let mut v = v.clone();
                        v.insert("userfolder_label", label);
                        out.push((format!("{}{}{}", &p[..a], rel, &rest[b + 1..]), v));
                    }
                } else {
                    v.insert("userfolder_label", String::new());
                    out.push((p, v));
                }
            }
        }
        out
    }

    fn dest_for(
        &self,
        t: &Target,
        v: &BTreeMap<&'static str, String>,
        m: &Match,
    ) -> Result<String, String> {
        let mut v = v.clone();
        let keys = ["1", "2", "3", "4", "5", "6", "7", "8", "9"];
        for (i, c) in m.captures.iter().enumerate().take(9) {
            v.insert(keys[i], c.clone());
        }
        v.insert(
            "name",
            m.path.rsplit('/').next().unwrap_or(&m.path).to_string(),
        );
        let d = fill(&t.dest, &v);
        if let Some(a) = d.find('{') {
            let end = d[a..].find('}').map(|b| &d[a..=a + b]).unwrap_or(&d[a..]);
            return Err(format!("dest {:?}: {end} has no value here", t.dest));
        }
        Ok(d)
    }

    fn t_paths(&mut self, t: &Target, acc: &mut Acc) -> Result<(), Fatal> {
        let want_dir = match t.kind {
            Kind::Dir | Kind::RecycleBin => true,
            Kind::Listing => !t.list_matches,
            _ => false,
        };
        let mut listings: BTreeMap<String, Vec<Vec<String>>> = BTreeMap::new();
        for (base, user) in self.bases(t.scope) {
            for (pattern, vars) in self.patterns(t, &base, user.as_ref()) {
                let (hits, fails) = expand(&self.cache, &base, &pattern, want_dir);
                for f in fails {
                    acc.failed += 1;
                    acc.notes.push(format!(
                        "could not list {}: {}",
                        self.src.host_path(&f.dir),
                        f.error
                    ));
                }
                for m in hits {
                    acc.matched += 1;
                    let dest = match self.dest_for(t, &vars, &m) {
                        Ok(d) => d,
                        Err(e) => {
                            acc.failed += 1;
                            acc.notes.push(e);
                            continue;
                        }
                    };
                    match t.kind {
                        Kind::File => self.one_file(t, &m, &dest, user.as_ref(), acc)?,
                        Kind::Dir => self.one_dir(t, &m, &dest, acc)?,
                        Kind::RecycleBin => self.recycle_bin(t, &m, &dest, acc)?,
                        Kind::Listing => {
                            let rows = listings.entry(dest).or_default();
                            if t.list_matches {
                                rows.push(row(
                                    &self.src.host_path(&m.path),
                                    m.is_dir,
                                    m.size,
                                    &m.meta,
                                ));
                            } else {
                                let (all, fails) = tree(&self.cache, &m.path, &[], t.depth, true);
                                for f in fails {
                                    acc.failed += 1;
                                    acc.notes.push(format!(
                                        "could not list {}: {}",
                                        self.src.host_path(&f.dir),
                                        f.error
                                    ));
                                }
                                for e in all {
                                    let full = format!("{}/{}", m.path, e.path);
                                    rows.push(row(
                                        &self.src.host_path(&full),
                                        e.is_dir,
                                        e.size,
                                        &e.meta,
                                    ));
                                }
                            }
                        }
                        Kind::Command | Kind::NtfsMetadata | Kind::Live => unreachable!(),
                    }
                }
            }
        }
        for (dest, rows) in listings {
            let n = rows.len();
            let csv = csv(&LISTING_HEADER, &rows);
            self.store_bytes(
                &csv,
                &dest,
                &format!("listing ({n} rows) generated by pounce"),
                &t.id,
                acc,
            )?;
        }
        Ok(())
    }

    /// Read `path` through for its hash, keeping nothing.
    fn digest(&mut self, path: &str) -> io::Result<Digest> {
        let mut out = None;
        self.src.read(path, &mut |r, _, meta| {
            let mut h = Sha256::new();
            let mut scan = KeyScan::default();
            let mut size = 0u64;
            let mut buf = vec![0u8; 64 << 10];
            loop {
                let n = match r.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => n,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e),
                };
                h.update(&buf[..n]);
                scan.feed(&buf[..n]);
                size += n as u64;
            }
            out = Some(Digest {
                size,
                sha256: h.finalize().iter().map(|b| format!("{b:02x}")).collect(),
                private_key: scan.found,
                meta: meta.clone(),
            });
            Ok(())
        })?;
        let d = out.ok_or_else(|| io::Error::other("nothing was read"))?;
        self.bytes_read += d.size;
        Ok(d)
    }

    fn owner(&self, path: &str) -> (Option<String>, Option<String>) {
        let Some(sid) = self.src.owner_sid(path) else {
            return (None, None);
        };
        let name = self
            .host
            .users
            .iter()
            .find(|u| u.sid.as_deref() == Some(sid.as_str()))
            .map(|u| u.name.clone())
            .or_else(|| crate::windows::api::builtin_account(&sid));
        (Some(sid), name)
    }

    /// A file of a sensitive target. One that holds no secret is stored
    /// like any other; a secret is stored only with `--sensitive include`,
    /// and is listed in `sensitive_files` either way.
    fn sensitive_file(
        &mut self,
        t: &Target,
        path: &str,
        listed: (u64, &Meta),
        dest: &str,
        acc: &mut Acc,
    ) -> Result<(), Fatal> {
        let leaf = path.rsplit('/').next().unwrap_or(path);
        let named_public = t.public.iter().any(|g| glob_match(g, leaf));
        let host_path = self.src.host_path(path);
        let digest = if self.withhold || named_public {
            Some(self.digest(path))
        } else {
            None
        };
        if named_public {
            match &digest {
                Some(Ok(d)) if d.private_key => acc.notes.push(format!(
                    "{host_path} contains a private key: treated as a secret"
                )),
                // unreadable: let the store record the failure
                _ => {
                    self.store(self.src, path, dest, &t.id, "api", acc)?;
                    return Ok(());
                }
            }
        }
        let (owner_sid, owner_name) = self.owner(path);
        let mut rec = SensitiveFile {
            source: host_path.clone(),
            target: t.id.clone(),
            origin: self.src.origin().into(),
            stored_as: None,
            owner_sid,
            owner_name,
            size: Some(listed.0),
            sha256: None,
            created_utc: listed.1.created_utc.clone(),
            modified_utc: listed.1.modified_utc.clone(),
            accessed_utc: listed.1.accessed_utc.clone(),
            error: None,
        };
        if !self.withhold {
            let st = self.store(self.src, path, dest, &t.id, "api", acc)?;
            if let Some(f) = self.files.last() {
                if st != FileStatus::Failed {
                    rec.stored_as = Some(f.path.clone());
                    rec.size = f.size;
                    // a partial file's hash is of what was stored, not of
                    // the file on the host
                    if st == FileStatus::Complete {
                        rec.sha256 = f.sha256.clone();
                    }
                    rec.created_utc = f.created_utc.clone();
                    rec.modified_utc = f.modified_utc.clone();
                    rec.accessed_utc = f.accessed_utc.clone();
                }
                rec.error = f.error.clone();
            }
        } else {
            acc.recorded += 1;
            match digest.expect("read above when withholding") {
                Ok(d) => {
                    rec.size = Some(d.size);
                    rec.sha256 = Some(d.sha256);
                    rec.created_utc = d.meta.created_utc;
                    rec.modified_utc = d.meta.modified_utc;
                    rec.accessed_utc = d.meta.accessed_utc;
                }
                Err(e) => {
                    acc.failed += 1;
                    acc.notes
                        .push(format!("{host_path} recorded without a hash: {e}"));
                    rec.error = Some(e.to_string());
                }
            }
        }
        self.sensitive_files.push(rec);
        self.progress(None, Some(&t.id), false);
        Ok(())
    }

    fn one_file(
        &mut self,
        t: &Target,
        m: &Match,
        dest: &str,
        user: Option<&User>,
        acc: &mut Acc,
    ) -> Result<(), Fatal> {
        if let Some(max) = t.max_file_bytes {
            if m.size > max {
                acc.notes.push(format!(
                    "{} not taken: {} bytes, over the {max}-byte limit",
                    self.src.host_path(&m.path),
                    m.size
                ));
                return Ok(());
            }
        }
        if t.sensitive {
            return self.sensitive_file(t, &m.path, (m.size, &m.meta), dest, acc);
        }
        let st = self.store(self.src, &m.path, dest, &t.id, "api", acc)?;
        if st == FileStatus::Failed && self.host.live {
            if let Some(key) = &t.fallback_reg_save {
                let mut v = self.base_vars();
                if let Some(s) = user.and_then(|u| u.sid.clone()) {
                    v.insert("sid", s);
                }
                let key = fill(key, &v);
                if !key.contains('{') {
                    self.reg_save(t, &key, dest, acc)?;
                }
            }
        }
        if st != FileStatus::Failed {
            self.sidecars(t, m, dest, acc)?;
        }
        Ok(())
    }

    fn sidecars(&mut self, t: &Target, m: &Match, dest: &str, acc: &mut Acc) -> Result<(), Fatal> {
        let (suffixes, cap): (&[&str], Option<u64>) = match t.sidecars {
            Sidecars::None => return Ok(()),
            Sidecars::HiveLogs => (&[".LOG", ".LOG1", ".LOG2"], None),
            Sidecars::Sqlite => (&["-wal", "-shm", "-journal"], Some(512 << 20)),
        };
        let (parent, leaf) = match m.path.rfind('/') {
            Some(i) => (m.path[..i].to_string(), m.path[i + 1..].to_string()),
            None => (String::new(), m.path.clone()),
        };
        let Ok(list) = self.cache.list(&parent) else {
            return Ok(());
        };
        for suf in suffixes {
            let want = format!("{leaf}{suf}");
            if let Some(e) = list
                .iter()
                .find(|e| !e.is_dir && e.name.eq_ignore_ascii_case(&want))
            {
                let p = if parent.is_empty() {
                    e.name.clone()
                } else {
                    format!("{parent}/{}", e.name)
                };
                if cap.is_some_and(|c| e.size > c) {
                    acc.notes.push(format!(
                        "{} not taken: {} bytes, over the 512 MiB sidecar limit",
                        self.src.host_path(&p),
                        e.size
                    ));
                    continue;
                }
                let d = format!("{dest}{}", &e.name[leaf.len()..]);
                self.store(self.src, &p, &d, &t.id, "api", acc)?;
            }
        }
        Ok(())
    }

    fn one_dir(&mut self, t: &Target, m: &Match, dest: &str, acc: &mut Acc) -> Result<(), Fatal> {
        let (all, fails) = tree(&self.cache, &m.path, &t.exclude, None, false);
        for f in fails {
            acc.failed += 1;
            acc.notes.push(format!(
                "could not list {}: {}",
                self.src.host_path(&f.dir),
                f.error
            ));
        }
        if all.is_empty() {
            acc.notes
                .push(format!("{} is empty", self.src.host_path(&m.path)));
        }
        for e in all {
            let p = format!("{}/{}", m.path, e.path);
            if let Some(max) = t.max_file_bytes {
                if e.size > max {
                    acc.notes.push(format!(
                        "{} not taken: {} bytes, over the {max}-byte limit",
                        self.src.host_path(&p),
                        e.size
                    ));
                    continue;
                }
            }
            if t.sensitive {
                let d = format!("{dest}/{}", e.path);
                self.sensitive_file(t, &p, (e.size, &e.meta), &d, acc)?;
                continue;
            }
            self.store(
                self.src,
                &p,
                &format!("{dest}/{}", e.path),
                &t.id,
                "api",
                acc,
            )?;
        }
        Ok(())
    }
}

fn src_lister(s: &dyn Source) -> &dyn targets::Lister {
    s
}

pub(crate) fn failed_record(
    dest: &str,
    source: &str,
    method: &str,
    origin: &str,
    target: &str,
    err: &str,
) -> FileRecord {
    FileRecord {
        path: dest.into(),
        source: source.into(),
        method: method.into(),
        origin: origin.into(),
        target: target.into(),
        status: FileStatus::Failed,
        size: None,
        bytes_read: None,
        sha256: None,
        segment: None,
        error: Some(err.into()),
        created_utc: None,
        modified_utc: None,
        accessed_utc: None,
        mft_record: None,
    }
}

pub fn write_status(st: &Status, path: &Path) -> io::Result<()> {
    // a reader holding the file open can make the rename fail on Windows
    let mut last = Ok(());
    for _ in 0..5 {
        last = st.write(path);
        if last.is_ok() {
            return last;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    last
}

// ------------------------------------------------------------- listings

pub const LISTING_HEADER: [&str; 6] = [
    "FullName",
    "Attributes",
    "Length",
    "CreationTimeUtc",
    "LastWriteTimeUtc",
    "LastAccessTimeUtc",
];

pub(crate) fn row(full: &str, is_dir: bool, size: u64, m: &Meta) -> Vec<String> {
    vec![
        full.to_string(),
        m.attributes.map(attributes_text).unwrap_or_default(),
        if is_dir {
            String::new()
        } else {
            size.to_string()
        },
        m.created_utc.clone().unwrap_or_default(),
        m.modified_utc.clone().unwrap_or_default(),
        m.accessed_utc.clone().unwrap_or_default(),
    ]
}

/// UTF-8 with a byte order mark, every field quoted, CRLF: what Windows
/// PowerShell 5.1's `Export-Csv -NoTypeInformation -Encoding UTF8` writes.
pub fn csv(header: &[&str], rows: &[Vec<String>]) -> Vec<u8> {
    let mut s = String::from("\u{feff}");
    let q = |f: &str| format!("\"{}\"", f.replace('"', "\"\""));
    s.push_str(&header.iter().map(|h| q(h)).collect::<Vec<_>>().join(","));
    s.push_str("\r\n");
    for r in rows {
        s.push_str(&r.iter().map(|f| q(f)).collect::<Vec<_>>().join(","));
        s.push_str("\r\n");
    }
    s.into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_moves_during_a_long_read() {
        let dir = std::env::temp_dir().join(format!("pounce-progress-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("x.status.json");
        let st: Status = serde_json::from_value(serde_json::json!({
            "format": "forensicat.status/1", "collection": "x", "state": "running", "pid": 1,
            "phase": "filesystem", "target": null, "started_utc": "t", "updated_utc": "t",
            "finished_utc": null, "files_stored": 0, "files_partial": 0, "files_failed": 0,
            "bytes_read": 7, "bytes_written": 0, "warnings": 0, "collection_file": "c",
            "manifest_file": "m", "log_file": "l", "manifest_sha256": null, "verify": null,
            "exit_code": null, "error": null, "segments": [], "notes": []
        }))
        .unwrap();
        let mut status = Some((st, path.clone()));
        let mut last = Instant::now() - Duration::from_secs(60);
        let data = vec![1u8; 100_000];
        let mut src = &data[..];
        let mut p = Progress {
            inner: &mut src,
            n: 0,
            base: 7,
            file: "01_FileSystem/$MFT",
            status: &mut status,
            last: &mut last,
        };
        let mut buf = [0u8; 4096];
        assert_eq!(p.read(&mut buf).unwrap(), 4096);
        let got = Status::read(&path).unwrap();
        assert_eq!(got.bytes_read, 7 + 4096);
        assert_eq!(got.file.as_deref(), Some("01_FileSystem/$MFT"));
        assert_ne!(got.updated_utc, "t");
        // within two seconds, no rewrite
        assert_eq!(p.read(&mut buf).unwrap(), 4096);
        assert_eq!(Status::read(&path).unwrap().bytes_read, 7 + 4096);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn private_keys_are_found_in_any_chunking() {
        let pem = b"x\n-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA".to_vec();
        let utf16: Vec<u8> = pem.iter().flat_map(|b| [*b, 0]).collect();
        let ppk = b"PuTTY-User-Key-File-3: ssh-ed25519".to_vec();
        for data in [&pem, &utf16, &ppk] {
            for n in [1, 7, 4096] {
                let mut s = KeyScan::default();
                data.chunks(n).for_each(|c| s.feed(c));
                assert!(s.found, "chunks of {n}");
            }
        }
        let mut s = KeyScan::default();
        s.feed(b"ssh-ed25519 AAAAC3Nz user@host\n-----BEGIN PUBLIC KEY-----");
        assert!(!s.found);
    }
}
