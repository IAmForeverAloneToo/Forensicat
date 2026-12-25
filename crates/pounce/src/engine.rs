//! Runs the target list against a source and writes the collection.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use forensicat_core::live::List;
use forensicat_core::manifest::{
    FileRecord, FileStatus, LinkRecord, Phase, SensitiveFile, TargetResult, TargetStatus, UnixMeta,
};
use forensicat_core::status::Status;
use forensicat_core::targets::{
    self, expand_with, fill, glob_match, tree, Cached, Kind, Match, Meta, Scope, Sidecars, Target,
};
use forensicat_core::writer::{CollectionWriter, Stored};

use sha2::{Digest as _, Sha256};

use crate::log::{now_utc, Log};
use crate::reserve::Reserve;
use crate::source::{Consume, Source};
use crate::upload::Uploader;
use crate::windows::attributes_text;
use crate::windows::ntfs::NtfsSource;
use crate::windows::others::Others;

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
    /// Tell it the snapshot this run made.
    fn own_shadow(&mut self, _: Option<&str>) {}
}

#[cfg_attr(not(any(windows, target_os = "linux")), allow(dead_code))]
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
#[cfg_attr(not(any(windows, target_os = "linux")), allow(dead_code))]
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
    pub memory: crate::memory::Plan,
    pub lsass: bool,
    /// Done sooner rather than unnoticed: `--priority`.
    pub priority: bool,
}

pub enum Decision {
    Run,
    /// A sensitive target: take what holds no secret, and record the rest
    /// without its contents.
    Record,
    Skip(String),
}

pub fn decide(t: &Target, sel: &Selection) -> Decision {
    if let Some(why) = crate::memory::left_out(t, sel.memory.level, sel.lsass) {
        return Decision::Skip(why);
    }
    let in_profile = t.profiles.contains(&sel.profile);
    let asked = |g: &Option<String>| g.as_ref().is_some_and(|g| sel.includes.contains(g));
    // naming the group of a slow target asks for it, whatever leaves it out
    let wanted = t.slow && t.group().is_some_and(|g| sel.includes.contains(g));
    let opted = asked(&t.opt_in) || wanted;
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
    if let Some(s) = t.skip_option.iter().find(|s| sel.skips.contains(*s)) {
        return Decision::Skip(format!("--skip {s}"));
    }
    if t.slow && sel.priority && !wanted {
        return Decision::Skip(match t.group() {
            Some(g) => format!("slow, and left out in priority mode; --include {g} adds it"),
            None => "slow, and left out in priority mode".into(),
        });
    }
    if t.sensitive && !sel.sensitive {
        return Decision::Record;
    }
    Decision::Run
}

/// Whether a target is taken before all others when the run takes memory: the
/// lists that change by the second, then the memory itself. On Windows that is
/// before the snapshot, which an image written later would grow by as much.
pub fn before_snapshot(t: &Target) -> bool {
    t.phase == "memory"
        // Linux: nothing is left of these but the running process
        || t.kind == Kind::DeletedExe
        || t.live.is_some_and(|l| {
            matches!(
                l,
                List::Process
                    | List::Module
                    | List::Socket
                    | List::NamedPipe
                    | List::OpenFile
                    | List::UnixSocket
                    | List::PacketSocket
                    | List::KernelModule
                    | List::BpfProgram
            )
        })
}

/// Targets marked sensitive that the selection takes or records.
pub fn sensitive_selected<'t>(list: &'t [Target], sel: &Selection) -> Vec<&'t Target> {
    list.iter()
        .filter(|t| t.sensitive && !matches!(decide(t, sel), Decision::Skip(_)))
        .collect()
}

#[derive(Default, Clone)]
pub(crate) struct Acc {
    pub(crate) files: u64,
    pub(crate) bytes: u64,
    pub(crate) partial: u64,
    pub(crate) failed: u64,
    pub(crate) matched: u64,
    /// Secrets recorded without their contents.
    pub(crate) recorded: u64,
    /// Links recorded.
    links: u64,
    /// Files another target had already taken, by that target.
    already: BTreeMap<String, u64>,
    /// Sockets, pipes and devices, which are never read.
    special: u64,
    /// Stored files that changed while they were read.
    changed: u64,
    pub(crate) notes: Vec<String>,
}

impl Acc {
    /// Nothing was found, and nothing went wrong.
    pub(crate) fn is_empty(&self) -> bool {
        self.files + self.failed + self.matched == 0
    }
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
    /// The drives besides the system one (Windows).
    pub others: Option<&'a Others>,
    /// One of those is being read.
    pub(crate) on_other: bool,
    /// What the user targets have so far, while profiles on other drives are
    /// still to come: and why it was skipped, if it was.
    pub(crate) waiting: HashMap<String, (Acc, Option<String>)>,
    pub w: CollectionWriter,
    pub files: Vec<FileRecord>,
    pub sensitive_files: Vec<SensitiveFile>,
    /// Secrets are recorded, not stored.
    withhold: bool,
    /// What the target list says is secret whichever target finds it, and
    /// the home folders its `~/` stands for (Linux).
    pub secrets: targets::List,
    homes: Vec<String>,
    pub links: Vec<LinkRecord>,
    seen_links: HashSet<String>,
    /// Linux: each host path stored or recorded, and by which target.
    taken: HashMap<String, String>,
    #[cfg(target_os = "linux")]
    pub linux: Option<(&'a crate::linux::LinuxSource, &'a crate::linux::Host)>,
    /// Linux: the hash of each program that was run.
    #[cfg(target_os = "linux")]
    pub(crate) programs: HashMap<PathBuf, String>,
    pub targets: Vec<TargetResult>,
    pub phases: Vec<Phase>,
    pub(crate) stored: HashSet<String>,
    pub(crate) work: PathBuf,
    spool_n: u64,
    pub log: &'a mut Log,
    pub status: Option<(Status, PathBuf)>,
    /// Set on a live run.
    pub live: Option<Box<dyn LiveData>>,
    /// Set on a live run that takes memory.
    #[cfg_attr(not(any(windows, target_os = "linux")), allow(dead_code))]
    pub memory: Option<crate::memory::Run>,
    /// The run has normal priority already.
    #[cfg_attr(not(any(windows, target_os = "linux")), allow(dead_code))]
    pub priority: bool,
    /// The free space to leave.
    pub reserve: Reserve,
    /// For the manifest.
    pub warnings: Vec<String>,
    /// With --upload.
    pub upload: Option<Uploader>,
    pub(crate) last_status: Instant,
    pub bytes_read: u64,
}

/// A reader that keeps the status file moving while one large file (a
/// multi-gigabyte `$MFT` under xz, say) is read, so a long read does not
/// look like a stalled run. It also ends the read when the disk the
/// collection goes to is about to fill, or the run was asked to stop.
pub(crate) struct Progress<'r, 's> {
    pub(crate) inner: &'r mut dyn Read,
    pub(crate) n: u64,
    pub(crate) base: u64,
    pub(crate) file: &'r str,
    pub(crate) status: &'s mut Option<(Status, PathBuf)>,
    pub(crate) last: &'s mut Instant,
    pub(crate) reserve: &'s mut Reserve,
    pub(crate) upload: Option<&'s Uploader>,
}

impl Read for Progress<'_, '_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        crate::stop::check()?;
        let k = self.inner.read(buf)?;
        self.n += k as u64;
        self.reserve.read(k as u64).map_err(io::Error::other)?;
        if self.last.elapsed() >= Duration::from_secs(2) {
            *self.last = Instant::now();
            if let Some((st, path)) = self.status.as_mut() {
                st.updated_utc = now_utc();
                st.bytes_read = self.base + self.n;
                st.file = Some(self.file.to_string());
                st.upload = self.upload.map(Uploader::now).or(st.upload.take());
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
        reserve: Reserve,
        log: &'a mut Log,
    ) -> Self {
        Engine {
            src,
            cache: Cached::new(src_lister(src)),
            raw: None,
            raw_note: None,
            raw_error: None,
            host,
            others: None,
            on_other: false,
            waiting: HashMap::new(),
            w,
            files: Vec::new(),
            sensitive_files: Vec::new(),
            withhold: false,
            secrets: targets::List::default(),
            homes: host.users.iter().map(|u| u.rel.clone()).collect(),
            links: Vec::new(),
            seen_links: HashSet::new(),
            taken: HashMap::new(),
            #[cfg(target_os = "linux")]
            linux: None,
            #[cfg(target_os = "linux")]
            programs: HashMap::new(),
            targets: Vec::new(),
            phases: Vec::new(),
            stored: HashSet::new(),
            work,
            spool_n: 0,
            log,
            status: None,
            live: None,
            memory: None,
            priority: false,
            reserve,
            warnings: Vec::new(),
            upload: None,
            last_status: Instant::now() - Duration::from_secs(60),
            bytes_read: 0,
        }
    }

    /// Go on with another view of the host: the snapshot, once there is one.
    pub fn look_at(&mut self, src: &'a dyn Source, host: &'a HostCtx) {
        self.src = src;
        self.cache = Cached::new(src_lister(src));
        self.host = host;
        self.homes = host.users.iter().map(|u| u.rel.clone()).collect();
    }

    pub(crate) fn progress(&mut self, phase: Option<&str>, target: Option<&str>, force: bool) {
        if !force && self.last_status.elapsed() < Duration::from_secs(2) {
            return;
        }
        self.last_status = Instant::now();
        let (stored, partial, failed) = self.counts();
        let written = self.w.bytes_written();
        let segs = self.w.segments().to_vec();
        let parts = self.w.parts();
        let warnings = self.log.warnings;
        let read = self.bytes_read;
        if let Some(u) = &self.upload {
            u.say(&mut |level, m| self.log.line(level, m));
        }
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
            st.parts = parts;
            st.upload = self.upload.as_ref().map(|u| u.now()).or(st.upload.take());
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
        #[cfg(target_os = "linux")]
        let safe = if self.src.unix() {
            crate::linux::names::stored(dest)
        } else {
            dest.to_string()
        };
        #[cfg(target_os = "linux")]
        let dest = safe.as_str();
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

    /// Store at `dest` what `read` reads. It is asked a second time for a
    /// large file that only starts like one that is stored already.
    #[allow(clippy::type_complexity)] // how reading went, and what was stored
    pub(crate) fn read_in(
        &mut self,
        dest: &str,
        read: &dyn Fn(&mut Consume<'_>) -> io::Result<()>,
    ) -> Result<(io::Result<()>, Option<(Stored, Meta)>), Fatal> {
        let mut second = false;
        loop {
            let (mut fatal, mut out, mut again) = (None, None, false);
            let w = &mut self.w;
            let status = &mut self.status;
            let last_status = &mut self.last_status;
            let reserve = &mut self.reserve;
            let upload = self.upload.as_ref();
            let base = self.bytes_read;
            let res = read(&mut |r: &mut dyn Read, size: u64, meta: &Meta| {
                let mtime = meta.mtime_unix.unwrap_or(0).max(0) as u64;
                let mut r = Progress {
                    inner: r,
                    n: 0,
                    base,
                    file: dest,
                    status: &mut *status,
                    last: &mut *last_status,
                    reserve: &mut *reserve,
                    upload,
                };
                let got = if second {
                    w.add(dest, size, mtime, &mut r).map(Some)
                } else {
                    w.add_or_again(dest, size, mtime, &mut r)
                };
                match got {
                    Ok(Some((s, _))) => out = Some((s, meta.clone())),
                    Ok(None) => again = true,
                    Err(e) => {
                        let msg = e.to_string();
                        fatal = Some(e);
                        return Err(io::Error::other(msg));
                    }
                }
                Ok(())
            });
            if let Some(e) = fatal {
                return Err(Fatal(e));
            }
            if !again {
                return Ok((res, out));
            }
            second = true;
        }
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
        let host_path = src.host_path(path);
        crate::stop::check().map_err(Fatal)?;
        if let Err(e) = self.reserve.go_on() {
            let r = failed_record(dest, &host_path, method, src.origin(), target, &e);
            self.record(r, acc);
            return Ok(FileStatus::Failed);
        }
        let dest = self.unique(dest, acc);
        let (res, out) = self.read_in(&dest, &|c| src.read(path, c))?;
        let changed = src.changed_while_read();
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
                same_as: s.same_as,
                error: s.source_error,
                link_target: shown_link(&meta),
                changed_while_read: changed.then_some(true),
                sparse: meta.unix.as_ref().and_then(|u| u.sparse.clone()),
                unix: unix_of(&meta),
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
        if rec.changed_while_read == Some(true) {
            acc.changed += 1;
        }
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
        let mut f = match File::open(local) {
            Ok(f) => f,
            Err(e) => {
                let r = failed_record(dest, source, method, "live", target, &e.to_string());
                self.record(r, acc);
                return Ok(FileStatus::Failed);
            }
        };
        let size = f.metadata().map(|m| m.len()).unwrap_or(0);
        self.store_reader(&mut f, size, dest, source, target, method, acc)
    }

    /// Store the `size` bytes that `r` gives.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn store_reader(
        &mut self,
        r: &mut dyn Read,
        size: u64,
        dest: &str,
        source: &str,
        target: &str,
        method: &str,
        acc: &mut Acc,
    ) -> Result<FileStatus, Fatal> {
        let dest = self.unique(dest, acc);
        let now = jiff::Timestamp::now().as_second().max(0) as u64;
        let mut r = Progress {
            inner: r,
            n: 0,
            base: self.bytes_read,
            file: &dest,
            status: &mut self.status,
            last: &mut self.last_status,
            reserve: &mut self.reserve,
            upload: self.upload.as_ref(),
        };
        let (s, _) = self.w.add(&dest, size, now, &mut r).map_err(Fatal)?;
        let rec = FileRecord {
            path: dest,
            source: source.into(),
            method: method.into(),
            origin: self.src_origin(method).into(),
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
            same_as: s.same_as,
            error: s.source_error,
            created_utc: None,
            modified_utc: None,
            accessed_utc: None,
            mft_record: None,
            ..FileRecord::default()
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

    pub(crate) fn store_made(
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
            same_as: s.same_as,
            error: None,
            created_utc: None,
            modified_utc: None,
            accessed_utc: None,
            mft_record: None,
            ..FileRecord::default()
        };
        self.record(rec, acc);
        Ok(())
    }

    /// A listing comes from what was read; a command's output from the host.
    fn src_origin(&self, method: &str) -> &'static str {
        if method == "generated" {
            self.src.origin()
        } else {
            "live"
        }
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

    /// Run every target of `list` that `sel` selects, in phase order, but
    /// for those already run.
    pub fn run_all(&mut self, list: &[Target], sel: &Selection) -> Result<(), Fatal> {
        let place = |p: &str| targets::PHASES.iter().position(|x| *x == p);
        let early = |t: &Target| place(&t.phase) < place("other_volumes");
        if sel.priority {
            // what the quick profile takes first; the credential hives stay
            // last, as ever: security software may end the run there
            self.run_some(list, sel, &|t| {
                early(t) && t.profiles.iter().any(|p| p == "quick")
            })?;
        }
        self.run_some(list, sel, &early)?;
        self.other_volumes(list, sel)?;
        self.run_some(list, sel, &|_| true)
    }

    pub(crate) fn phase_start(&mut self, name: &str) -> Option<(String, String)> {
        self.log.info(&format!("Phase {name}"));
        self.progress(Some(name), None, true);
        Some((name.to_string(), now_utc()))
    }

    /// End a phase: what it stored is whole and on the disk before the
    /// status file says so, and outlives a run that is killed later.
    pub(crate) fn phase_end(&mut self, p: Option<(String, String)>) -> Result<(), Fatal> {
        let Some((name, started_utc)) = p else {
            return Ok(());
        };
        self.w.sync().map_err(Fatal)?;
        self.phases.push(Phase {
            name,
            started_utc,
            finished_utc: now_utc(),
        });
        self.progress(None, None, true);
        Ok(())
    }

    /// Run those of them that `which` names.
    pub fn run_some(
        &mut self,
        list: &[Target],
        sel: &Selection,
        which: &dyn Fn(&Target) -> bool,
    ) -> Result<(), Fatal> {
        let mut current: Option<(String, String)> = None;
        self.withhold = !sel.sensitive;
        let done: HashSet<String> = self.targets.iter().map(|t| t.id.clone()).collect();
        // the other drives have a turn of their own
        let mine = |t: &&Target| t.scope != Scope::OtherVolume && which(t);
        for t in list.iter().filter(mine).filter(|t| !done.contains(&t.id)) {
            if current.as_ref().map(|c| c.0.as_str()) != Some(t.phase.as_str()) {
                self.phase_end(current.take())?;
                current = self.phase_start(&t.phase);
            }
            match decide(t, sel) {
                Decision::Skip(why) => {
                    let mut r = self.blank(t, TargetStatus::Skipped);
                    r.notes.push(why);
                    self.targets.push(r);
                }
                Decision::Run | Decision::Record => self.run_target(t)?,
            }
        }
        self.phase_end(current.take())
    }

    pub(crate) fn blank(&self, t: &Target, status: TargetStatus) -> TargetResult {
        TargetResult {
            id: t.id.clone(),
            description: t.description.clone(),
            status,
            files: 0,
            bytes: 0,
            notes: Vec::new(),
        }
    }

    pub fn run_target(&mut self, t: &Target) -> Result<(), Fatal> {
        self.progress(None, Some(&t.id), false);
        crate::stop::check().map_err(Fatal)?;
        let mut acc = Acc::default();
        if let Err(e) = self.reserve.check() {
            let note = format!("not taken: {e}");
            self.log.warn(&format!("Failed    {}: {note}", t.id));
            let mut r = self.blank(t, TargetStatus::Failed);
            r.notes.push(note);
            self.targets.push(r);
            return Ok(());
        }
        let skipped = self.visit(t, &mut acc)?;
        // profiles on another drive are added when that drive is read
        let paths = matches!(t.kind, Kind::File | Kind::Dir | Kind::Listing);
        if t.scope == Scope::User && paths && !self.host.windows.away.is_empty() {
            self.waiting
                .insert(t.id.clone(), (acc.clone(), skipped.clone()));
        }
        let r = self.result_of(t, acc, skipped);
        self.targets.push(r);
        Ok(())
    }

    /// Take what the target names from the source as it is now. Some(why)
    /// when that cannot be tried there.
    pub(crate) fn visit(&mut self, t: &Target, acc: &mut Acc) -> Result<Option<String>, Fatal> {
        let skipped = match t.kind {
            #[cfg(target_os = "linux")]
            Kind::Command if self.linux.is_some() => self.t_linux(t, acc)?,
            Kind::Command => self.t_command(t, acc)?,
            Kind::NtfsMetadata => self.t_ntfs(t, acc)?,
            Kind::FilesystemWalk | Kind::DeletedExe | Kind::ShadowSummary => {
                self.t_linux(t, acc)?
            }
            Kind::Live => self.t_live(t, acc)?,
            Kind::MemoryImage => self.t_memory_image(t, acc)?,
            Kind::ProcessDump => self.t_process_dump(t, acc)?,
            Kind::MemoryFile => self.t_memory_file(t, acc)?,
            _ => {
                self.t_paths(t, acc)?;
                None
            }
        };
        for f in self.cache.take_followed() {
            self.link(&f.path, &f.meta, &t.id, acc);
        }
        let mut by = self.cache.take_passed_by();
        by.dedup();
        let more = by.len().saturating_sub(3);
        for f in by.iter().take(3) {
            acc.notes.push(format!(
                "{} leads to {} and was not followed",
                self.src.host_path(&f.path),
                f.meta.link_target.as_deref().unwrap_or_default()
            ));
        }
        if more > 0 {
            acc.notes
                .push(format!("and {more} more junctions or links not followed"));
        }
        Ok(skipped)
    }

    /// What became of a target, for the manifest and the log.
    pub(crate) fn result_of(
        &mut self,
        t: &Target,
        mut acc: Acc,
        skipped: Option<String>,
    ) -> TargetResult {
        self.explain(&mut acc);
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
            if acc.notes.is_empty() {
                acc.notes.push(self.nothing_there(t));
            }
            TargetStatus::Absent
        } else if acc.recorded > 0 {
            TargetStatus::Recorded
        } else {
            TargetStatus::Collected
        };
        if acc.notes.is_empty() && acc.failed + acc.partial > 0 {
            // the reason is with the file; say which one
            let bad = self.files.iter().rev().filter(|f| f.target == t.id);
            if let Some((f, e)) = bad.filter_map(|f| Some((f, f.error.as_ref()?))).next_back() {
                acc.notes.push(format!("{}: {e}", f.source));
            }
        }
        // several patterns can meet the same closed folder
        let mut said = BTreeSet::new();
        acc.notes.retain(|n| said.insert(n.clone()));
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
        TargetResult {
            files: acc.files,
            bytes: acc.bytes,
            notes: acc.notes,
            ..self.blank(t, status)
        }
    }

    /// Notes for what a target met besides the files it stored.
    fn explain(&self, acc: &mut Acc) {
        let mut add = |s: String| acc.notes.push(s);
        for (by, n) in &acc.already {
            add(format!("{n} file(s) already taken by {by}"));
        }
        if acc.links > 0 {
            add(format!(
                "{} symbolic link(s) recorded (manifest `links`)",
                acc.links
            ));
        }
        if acc.special > 0 {
            add(format!(
                "{} socket(s), pipe(s) or device(s) not read",
                acc.special
            ));
        }
        if acc.changed > 0 {
            add(format!(
                "{} file(s) changed while being read (manifest `changed_while_read`)",
                acc.changed
            ));
        }
    }

    /// Why a target that matched nothing is absent.
    fn nothing_there(&self, t: &Target) -> String {
        let base = self.bases(t.scope).into_iter().next();
        let mut at: Vec<String> = base
            .map(|(b, u)| self.patterns(t, &b, u.as_ref()))
            .unwrap_or_default()
            .into_iter()
            .map(|(p, _)| p)
            .collect();
        let more = at.len().saturating_sub(4);
        at.truncate(4);
        let mut at = at.join(", ");
        if more > 0 {
            at.push_str(&format!(" and {more} more"));
        }
        match t.scope {
            Scope::User if self.host.users.is_empty() && self.host.windows.away.is_empty() => {
                "no user profiles".into()
            }
            Scope::User if at.is_empty() => "nothing there under any user's folder".into(),
            Scope::WebRoot => "no web root on this host".into(),
            Scope::DockerRoot => "no Docker data folder on this host".into(),
            Scope::User => format!("nothing at {at} under any user's folder"),
            _ => format!("nothing at {at}"),
        }
    }

    #[cfg(target_os = "linux")]
    fn t_linux(&mut self, t: &Target, acc: &mut Acc) -> Result<Option<String>, Fatal> {
        let Some((src, _)) = self.linux else {
            return Ok(Some("needs a Linux source".into()));
        };
        match t.kind {
            Kind::FilesystemWalk => self.filesystem_walk(t, src, acc).map(|()| None),
            Kind::DeletedExe => self.deleted_exe(t, src, acc),
            Kind::ShadowSummary => self.shadow_summary(t, src, acc).map(|()| None),
            Kind::Command => self.host_commands(t, acc),
            _ => unreachable!("run_target sends only these"),
        }
    }
    #[cfg(not(target_os = "linux"))]
    fn t_linux(&mut self, _: &Target, _: &mut Acc) -> Result<Option<String>, Fatal> {
        Ok(Some("runs on Linux only".into()))
    }

    fn link(&mut self, path: &str, meta: &Meta, target: &str, acc: &mut Acc) {
        let source = self.src.host_path(path);
        if !self.seen_links.insert(source.clone()) {
            return;
        }
        acc.links += 1;
        self.links.push(LinkRecord {
            source,
            link_target: shown_link(meta).unwrap_or_default(),
            target: target.to_string(),
            modified_utc: meta.modified_utc.clone(),
            unix: unix_of(meta),
        });
    }

    pub(crate) fn base_vars(&self) -> BTreeMap<&'static str, String> {
        let mut v = BTreeMap::new();
        v.insert("windir", self.host.windows.windir.clone());
        v.insert("volume", self.host.volume.clone());
        v.insert(
            "volume_letter",
            self.host.volume.trim_end_matches(':').to_string(),
        );
        v.insert("crash_dump", self.host.windows.crash_dump.clone());
        v.insert("minidump_dir", self.host.windows.minidump_dir.clone());
        v
    }

    /// The scope's base folders, each with its user (if any).
    fn bases(&self, scope: Scope) -> Vec<(String, Option<User>)> {
        match scope {
            Scope::System | Scope::OtherVolume | Scope::Host => vec![(String::new(), None)],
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
            #[cfg(target_os = "linux")]
            Scope::WebRoot | Scope::DockerRoot => {
                let roots = self.linux.map(|(_, h)| {
                    if scope == Scope::WebRoot {
                        &h.web_roots
                    } else {
                        &h.docker_roots
                    }
                });
                roots
                    .into_iter()
                    .flatten()
                    .map(|r| (r.clone(), None))
                    .collect()
            }
            #[cfg(not(target_os = "linux"))]
            Scope::WebRoot | Scope::DockerRoot => Vec::new(),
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
                    let item = fill(item, &v);
                    v.insert("item", item);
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
        base: &str,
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
        v.insert("path", m.path.clone());
        let below = m.path.strip_prefix(base).unwrap_or(&m.path);
        v.insert("rel", below.trim_start_matches('/').to_string());
        let d = fill(&t.dest, &v);
        // the name of a file may itself hold a brace, so look at the
        // template only
        let known: BTreeMap<&str, String> = v.keys().map(|k| (*k, String::new())).collect();
        match fill(&t.dest, &known).find('{') {
            Some(_) => Err(format!(
                "dest {:?}: a placeholder has no value here",
                t.dest
            )),
            None => Ok(d),
        }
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
                let (hits, fails) =
                    expand_with(&self.cache, &base, &pattern, want_dir, t.ignore_case);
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
                    let dest = match self.dest_for(t, &base, &vars, &m) {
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
                        Kind::RecycleBin => {
                            let listing = t.listing_dest.as_ref().map(|l| fill(l, &vars));
                            self.recycle_bin(t, &m, (&dest, listing), acc)?
                        }
                        Kind::Listing => {
                            let unix = self.src.unix();
                            let row = |full: &str, is_dir: bool, size: u64, m: &Meta| {
                                if unix {
                                    unix_row(full, is_dir, size, m)
                                } else {
                                    row(full, is_dir, size, m)
                                }
                            };
                            let rows = listings.entry(dest).or_default();
                            if t.list_matches || unix {
                                rows.push(row(
                                    &self.src.host_path(&m.path),
                                    m.is_dir,
                                    m.size,
                                    &m.meta,
                                ));
                            }
                            if !t.list_matches {
                                let (all, fails) =
                                    tree(&self.cache, &m.path, &t.exclude, t.depth, true);
                                for f in fails {
                                    acc.failed += 1;
                                    acc.notes.push(format!(
                                        "could not list {}: {}",
                                        self.src.host_path(&f.dir),
                                        f.error
                                    ));
                                }
                                for e in all {
                                    let full = if m.path.is_empty() {
                                        e.path.clone()
                                    } else {
                                        format!("{}/{}", m.path, e.path)
                                    };
                                    rows.push(row(
                                        &self.src.host_path(&full),
                                        e.is_dir,
                                        e.size,
                                        &e.meta,
                                    ));
                                }
                            }
                        }
                        Kind::Command
                        | Kind::NtfsMetadata
                        | Kind::FilesystemWalk
                        | Kind::DeletedExe
                        | Kind::ShadowSummary
                        | Kind::Live
                        | Kind::MemoryImage
                        | Kind::ProcessDump
                        | Kind::MemoryFile
                        | Kind::VolumeInfo => unreachable!("not matched by path"),
                    }
                }
            }
        }
        for (dest, rows) in listings {
            let n = rows.len();
            let csv = if self.src.unix() {
                csv(&UNIX_LISTING_HEADER, &rows)
            } else {
                csv(&LISTING_HEADER, &rows)
            };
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
                crate::stop::check()?;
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

    fn owner(&self, path: &str, meta: &Meta) -> (Option<String>, Option<String>) {
        if let Some(u) = &meta.unix {
            return (None, u.meta.user.clone());
        }
        let Some(sid) = self.src.owner_sid(path) else {
            return (None, None);
        };
        let name = self
            .host
            .users
            .iter()
            .chain(self.host.windows.away.iter().map(|(_, u)| u))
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
        public: &[String],
        path: &str,
        listed: (u64, &Meta),
        dest: &str,
        acc: &mut Acc,
    ) -> Result<(), Fatal> {
        let leaf = path.rsplit('/').next().unwrap_or(path);
        let named_public = public.iter().any(|g| glob_match(g, leaf));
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
        let (owner_sid, owner_name) = self.owner(path, listed.1);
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
            unix: unix_of(listed.1),
            link_target: shown_link(listed.1),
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
                    rec.unix = f.unix.clone();
                }
                rec.error = f.error.clone();
            }
        } else {
            acc.recorded += 1;
            match digest.expect("read above when withholding") {
                Ok(d) => {
                    rec.size = Some(d.size);
                    rec.sha256 = Some(d.sha256);
                    rec.unix = unix_of(&d.meta).or(rec.unix);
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

    /// One file of a Linux source: stored once whichever targets match it,
    /// under the rules for secrets, with its database's sidecars.
    fn unix_file(
        &mut self,
        t: &Target,
        path: &str,
        listed: (u64, &Meta),
        dest: &str,
        acc: &mut Acc,
    ) -> Result<(), Fatal> {
        let (mut size, meta) = listed;
        if meta.special().is_some() {
            acc.special += 1;
            return Ok(());
        }
        let mut real = path.to_string();
        if meta.link().is_some() {
            // a link a target names: what it leads to is stored under the
            // link's name, when that is an ordinary file
            self.link(path, meta, &t.id, acc);
            let shown = self.src.host_path(path);
            let to = shown_link(meta).unwrap_or_default();
            let why = match self.src.resolve(path) {
                Ok((r, e)) => {
                    let system = ["proc/", "sys/", "dev/"]
                        .iter()
                        .any(|d| r.starts_with(d) && !path.starts_with(d));
                    size = e.size;
                    real = r;
                    if e.is_dir {
                        Some("a folder".to_string())
                    } else if let Some(s) = e.meta.special() {
                        Some(format!("a {s}"))
                    } else if system {
                        Some("a system file".to_string())
                    } else {
                        None
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => Some("nothing".into()),
                Err(e) => {
                    acc.failed += 1;
                    acc.notes.push(format!("{shown} links to {to}: {e}"));
                    return Ok(());
                }
            };
            if let Some(w) = why {
                acc.notes
                    .push(format!("{shown} is a link to {to}, {w}: not read"));
                return Ok(());
            }
        }
        if let Some(by) = self.taken.get(path) {
            if *by != t.id {
                *acc.already.entry(by.clone()).or_default() += 1;
            }
            return Ok(());
        }
        if let Some(max) = t.max_file_bytes {
            if size > max {
                acc.notes.push(format!(
                    "{} not taken: {size} bytes, over the {max}-byte limit",
                    self.src.host_path(path)
                ));
                return Ok(());
            }
        }
        self.taken.insert(path.to_string(), t.id.clone());
        let rule = self
            .secrets
            .secret(path, &self.homes, false)
            .or_else(|| self.secrets.secret(&real, &self.homes, false))
            .map(|s| s.public.clone());
        if let Some(public) = rule {
            return self.sensitive_file(t, &public, path, (size, meta), dest, acc);
        }
        if t.sensitive {
            return self.sensitive_file(t, &t.public, path, (size, meta), dest, acc);
        }
        if self.holds_key(t, path, acc) {
            return self.sensitive_file(t, &[], path, (size, meta), dest, acc);
        }
        let st = self.store(self.src, path, dest, &t.id, "api", acc)?;
        if st != FileStatus::Failed && t.sidecars == Sidecars::Sqlite {
            for suf in ["-wal", "-shm", "-journal"] {
                let p = format!("{path}{suf}");
                if self.taken.contains_key(&p) {
                    continue;
                }
                let Ok(e) = self.cache.lookup(&p) else {
                    continue;
                };
                if e.is_dir || e.meta.link().is_some() || e.meta.special().is_some() {
                    continue;
                }
                self.taken.insert(p.clone(), t.id.clone());
                self.store(self.src, &p, &format!("{dest}{suf}"), &t.id, "api", acc)?;
            }
        }
        Ok(())
    }

    /// Whether a file of a `scan_keys` target has a private key in it.
    fn holds_key(&mut self, t: &Target, path: &str, acc: &mut Acc) -> bool {
        let found = t.scan_keys && self.digest(path).is_ok_and(|d| d.private_key);
        if found {
            acc.notes.push(format!(
                "{} contains a private key: treated as a secret",
                self.src.host_path(path)
            ));
        }
        found
    }

    /// Store a file of a Windows source under the rules for secrets. None
    /// when it was one, else how the storing went.
    fn windows_file(
        &mut self,
        t: &Target,
        path: &str,
        listed: (u64, &Meta),
        dest: &str,
        acc: &mut Acc,
    ) -> Result<Option<FileStatus>, Fatal> {
        let rule = self
            .secrets
            .secret(path, &self.homes, true)
            .map(|s| s.public.clone())
            .or_else(|| t.sensitive.then(|| t.public.clone()))
            .or_else(|| self.holds_key(t, path, acc).then(Vec::new));
        if let Some(public) = rule {
            self.sensitive_file(t, &public, path, listed, dest, acc)?;
            return Ok(None);
        }
        self.store(self.src, path, dest, &t.id, "api", acc)
            .map(Some)
    }

    fn one_file(
        &mut self,
        t: &Target,
        m: &Match,
        dest: &str,
        user: Option<&User>,
        acc: &mut Acc,
    ) -> Result<(), Fatal> {
        if self.src.unix() {
            return self.unix_file(t, &m.path, (m.size, &m.meta), dest, acc);
        }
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
        if t.phase == "memory_files" {
            if let Err(e) = self.reserve.room(m.size) {
                acc.failed += 1;
                acc.notes
                    .push(format!("{} not taken: {e}", self.src.host_path(&m.path)));
                return Ok(());
            }
        }
        let Some(st) = self.windows_file(t, &m.path, (m.size, &m.meta), dest, acc)? else {
            return Ok(());
        };
        if st == FileStatus::Failed && self.host.live && self.reserve.go_on().is_ok() {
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
        let (mut all, fails) = tree(&self.cache, &m.path, &t.exclude, None, false);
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
        if let Some(cap) = t.cap_bytes {
            if let Some(note) = newest(&mut all, cap) {
                acc.notes
                    .push(format!("{}: {note}", self.src.host_path(&m.path)));
            }
        }
        for e in all {
            let p = format!("{}/{}", m.path, e.path);
            if self.src.unix() {
                if e.meta.link().is_some() {
                    // as an archive of the folder would: the link, not what
                    // it leads to
                    self.link(&p, &e.meta, &t.id, acc);
                } else {
                    let d = format!("{dest}/{}", e.path);
                    self.unix_file(t, &p, (e.size, &e.meta), &d, acc)?;
                }
                continue;
            }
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
            let d = format!("{dest}/{}", e.path);
            self.windows_file(t, &p, (e.size, &e.meta), &d, acc)?;
        }
        Ok(())
    }
}

/// Leave the newest of `files` that fit in `cap` bytes, and say what that
/// left out. The order stays.
fn newest(files: &mut Vec<Match>, cap: u64) -> Option<String> {
    let total: u64 = files.iter().map(|f| f.size).sum();
    if total <= cap {
        return None;
    }
    let mut by_time: Vec<usize> = (0..files.len()).collect();
    by_time.sort_by_key(|&i| std::cmp::Reverse(files[i].meta.mtime_unix));
    let mut left = cap;
    let mut keep = HashSet::new();
    let mut out = None;
    for i in by_time {
        match left.checked_sub(files[i].size) {
            Some(l) => {
                left = l;
                keep.insert(files[i].path.clone());
            }
            None => {
                out.get_or_insert(i);
            }
        }
    }
    let when = out
        .and_then(|i| files[i].meta.modified_utc.clone())
        .unwrap_or_else(|| "an unknown time".into());
    let n = files.len();
    files.retain(|f| keep.contains(&f.path));
    Some(format!(
        "{total} bytes, over the {cap}-byte limit: {} of {n} files taken, newest first; the newest left out was last written {when}",
        files.len()
    ))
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
        ..FileRecord::default()
    }
}

/// The Unix side of a source's metadata, for a record.
fn unix_of(m: &Meta) -> Option<UnixMeta> {
    m.unix.as_ref().map(|u| u.meta.clone())
}

/// A link's target as people read it.
fn shown_link(m: &Meta) -> Option<String> {
    m.link().map(shown)
}

#[cfg(target_os = "linux")]
fn shown(s: &str) -> String {
    crate::linux::names::shown(s)
}
#[cfg(not(target_os = "linux"))]
fn shown(s: &str) -> String {
    s.to_string()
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

pub const LISTING_HEADER: [&str; 7] = [
    "FullName",
    "Attributes",
    "Length",
    "CreationTimeUtc",
    "LastWriteTimeUtc",
    "LastAccessTimeUtc",
    "LinkTarget",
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
        m.link_target.clone().unwrap_or_default(),
    ]
}

/// The columns of a listing of a Linux host. The first six are the Windows
/// ones; `Attributes` holds the mode as `ls -l` writes it.
pub const UNIX_LISTING_HEADER: [&str; 15] = [
    "FullName",
    "Attributes",
    "Length",
    "CreationTimeUtc",
    "LastWriteTimeUtc",
    "LastAccessTimeUtc",
    "ChangeTimeUtc",
    "Mode",
    "Uid",
    "User",
    "Gid",
    "Group",
    "Inode",
    "HardLinks",
    "LinkTarget",
];

pub(crate) fn unix_row(full: &str, is_dir: bool, size: u64, m: &Meta) -> Vec<String> {
    let mut r = row(full, is_dir, size, m);
    // where a link leads is the last column here
    r.truncate(6);
    let u = m.unix.as_deref().cloned().unwrap_or_default();
    #[cfg(target_os = "linux")]
    {
        r[1] = crate::linux::mode_string(u.st_mode);
    }
    r.extend([
        u.meta.changed_utc.unwrap_or_default(),
        u.meta.mode,
        u.meta.uid.to_string(),
        u.meta.user.unwrap_or_default(),
        u.meta.gid.to_string(),
        u.meta.group.unwrap_or_default(),
        u.meta.inode.to_string(),
        u.links.to_string(),
        shown_link(m).unwrap_or_default(),
    ]);
    r
}

/// UTF-8 with a byte order mark, every field quoted, CRLF: what Windows
/// PowerShell 5.1's `Export-Csv -NoTypeInformation -Encoding UTF8` writes.
pub fn csv(header: &[&str], rows: &[Vec<String>]) -> Vec<u8> {
    let mut s = String::from("\u{feff}");
    s.push_str(&csv_line(header));
    for r in rows {
        s.push_str(&csv_line(r));
    }
    s.into_bytes()
}

pub(crate) fn csv_line<S: AsRef<str>>(fields: &[S]) -> String {
    let q = |f: &S| format!("\"{}\"", f.as_ref().replace('"', "\"\""));
    let mut s = fields.iter().map(q).collect::<Vec<_>>().join(",");
    s.push_str("\r\n");
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_listing_row_fills_the_columns_of_its_header() {
        let m = Meta::default();
        assert_eq!(row("x", false, 1, &m).len(), LISTING_HEADER.len());
        let u = unix_row("x", false, 1, &m);
        assert_eq!(u.len(), UNIX_LISTING_HEADER.len());
        assert_eq!(UNIX_LISTING_HEADER[..6], LISTING_HEADER[..6]);
    }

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
            reserve: &mut Reserve::new(&dir, 0),
            upload: None,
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
