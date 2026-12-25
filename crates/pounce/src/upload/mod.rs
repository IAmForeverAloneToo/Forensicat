//! `--upload`: send the collection to a storage service, with a link that
//! allows writing and nothing else. See docs/upload.md.
//!
//! One thread sends one file after the other. With parts, it begins while
//! the host is still being collected; the manifest goes last, once the
//! collection was verified. What becomes of it changes nothing about the
//! local copy, which stays.

mod ear;
#[cfg(fuzzing)]
pub use ear::fuzz as fuzz_answer;
mod http;
pub mod link;
mod send;

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering::Relaxed};
use std::sync::mpsc::{channel, Receiver, Sender as Queue};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use forensicat_core::layout::Layout;
use forensicat_core::manifest::Part;
use forensicat_core::status::{Sent, State, Status, Upload, UploadState};
use forensicat_core::writer::OnFinished;

use crate::engine::write_status;
use crate::log::{now_utc, Log};
use crate::{cleanup, config, os, reserve, stop, usage_err, Opts};
use http::{Client, Fail};
use link::{hide_links, is_link, Links, Secrets};
use send::{Going, Sender, Sessions, Source};

pub use http::proxy;

/// Exit code: the collection is finished and good here, and not all of it
/// is at the storage service.
pub const NOT_SENT: i32 = 7;

/// What the addresses of started uploads are kept in, beside the status
/// file.
pub const SESSIONS: &str = ".upload";

/// How long it goes on trying when nothing gets through any more.
const PATIENCE: Duration = Duration::from_secs(15 * 60);

/// What the options say of it.
pub struct Settings {
    pub links: Links,
    pub bandwidth: Option<u64>,
    proxy: Option<String>,
    patience: Option<u64>,
}

impl Settings {
    /// Read the links that `--upload` names. None without `--upload`.
    pub fn of(o: &Opts) -> Result<Option<Settings>, String> {
        if o.upload.is_empty() {
            return match (&o.bandwidth, &o.proxy) {
                (Some(_), _) if o.given.contains("bandwidth") => {
                    Err("--bandwidth goes with --upload".into())
                }
                (_, Some(_)) if o.given.contains("proxy") => {
                    Err("--proxy goes with --upload".into())
                }
                _ => Ok(None),
            };
        }
        Ok(Some(Settings {
            links: Links::read(&o.upload).map_err(|e| format!("--upload: {e}"))?,
            bandwidth: o.bandwidth.filter(|b| *b > 0),
            proxy: o.proxy.clone(),
            patience: o.upload_patience,
        }))
    }

    /// One link for one object holds one file only.
    pub fn fits(&self, parts: bool) -> Result<(), String> {
        if parts && self.links.single() {
            return Err("--upload has one link for one object, and a collection in parts is many: give a link for a folder, one link for each file, or leave --part-size out".into());
        }
        Ok(())
    }
}

/// One file for the thread to send.
struct Job {
    path: PathBuf,
    name: String,
    size: u64,
    sha256: String,
    /// Its number in the collection, from 0; none for the manifest.
    number: Option<usize>,
}

impl Job {
    fn of(p: &Part, dir: &Path) -> Option<Job> {
        Some(Job {
            path: dir.join(&p.file_name),
            name: p.file_name.clone(),
            size: p.size?,
            sha256: p.sha256.clone()?,
            number: Some(p.index.checked_sub(1)? as usize),
        })
    }
}

/// What the thread tells of itself.
struct Told {
    up: Upload,
    log: VecDeque<(&'static str, String)>,
    clock: Option<String>,
}

type Shared = Arc<Mutex<Told>>;

fn lock(s: &Shared) -> MutexGuard<'_, Told> {
    // what it holds is whole after every single change
    s.lock().unwrap_or_else(|e| e.into_inner())
}

/// The upload of one collection, from the side of the run.
pub struct Uploader {
    shared: Shared,
    /// None ends it.
    queue: Queue<Option<Job>>,
    thread: Option<JoinHandle<()>>,
    /// Nothing more is to come: from now on it may give up.
    last: Arc<AtomicBool>,
    dir: PathBuf,
    /// How many of the collection's files it was given.
    given: Arc<AtomicU32>,
    manifest: bool,
}

impl Uploader {
    /// Begin. `before` is what an earlier upload of the same collection came
    /// to; `base` is the collection's status file without its ending.
    pub fn start(s: Settings, before: Option<Upload>, sessions: &Path) -> Result<Uploader, String> {
        let proxy = s.proxy.as_deref().map(proxy).transpose()?;
        let mut up = before.unwrap_or_default();
        up.state = UploadState::Waiting;
        up.service = s.links.service().name().into();
        up.to = s.links.safe();
        up.started_utc = Some(now_utc());
        up.finished_utc = None;
        up.trouble = None;
        up.error = None;
        let mut log: VecDeque<_> = VecDeque::new();
        log.push_back((
            "INFO",
            format!(
                "upload to {} at {}{}",
                up.service,
                up.to,
                s.bandwidth
                    .map(|b| format!(", at most {} a second", reserve::size(b)))
                    .unwrap_or_default()
            ),
        ));
        for r in s.links.remarks() {
            let warn = r.contains("has ended") || r.contains("allows more");
            log.push_back((if warn { "WARN" } else { "INFO" }, r));
        }
        if s.links.single() {
            log.push_back((
                "INFO",
                "the upload link is for one object: the collection goes there, and the manifest beside it, which it also holds, does not".into(),
            ));
        }
        let shared = Arc::new(Mutex::new(Told {
            up,
            log,
            clock: None,
        }));
        let last = Arc::new(AtomicBool::new(false));
        let (queue, jobs) = channel();
        let manifest = !s.links.single();
        let idle = s.patience.map(Duration::from_secs);
        let worker = Worker {
            client: None,
            idle,
            proxy,
            bandwidth: s.bandwidth,
            secrets: s.links.secrets(),
            patience: idle.unwrap_or(PATIENCE),
            sessions: Sessions::read(sessions),
            links: s.links,
            shared: shared.clone(),
            last: last.clone(),
        };
        let thread = std::thread::Builder::new()
            .name("upload".into())
            .spawn(move || worker.work(jobs))
            .map_err(|e| format!("cannot start the upload: {e}"))?;
        Ok(Uploader {
            shared,
            queue,
            thread: Some(thread),
            last,
            dir: sessions.parent().unwrap_or(Path::new(".")).into(),
            given: Arc::default(),
            manifest,
        })
    }

    fn give(&self, j: Job) {
        // should the thread be gone, `finish` says so
        let _ = self.queue.send(Some(j));
    }

    /// For the collection's writer to say of each file that it is finished.
    pub fn as_they_come(&self) -> OnFinished {
        let (queue, dir, given) = (self.queue.clone(), self.dir.clone(), self.given.clone());
        Box::new(move |p| {
            if let Some(j) = Job::of(p, &dir) {
                given.store(p.index, Relaxed);
                let _ = queue.send(Some(j));
            }
        })
    }

    /// Send the files of the collection that it was not given yet.
    pub fn offer(&self, parts: &[Part]) {
        let given = self.given.load(Relaxed);
        for p in parts.iter().filter(|p| p.index > given) {
            if let Some(j) = Job::of(p, &self.dir) {
                self.give(j);
            }
        }
    }

    /// The last file, sent when the collection is known to be good.
    pub fn offer_manifest(&mut self, path: &Path, sha256: &str) -> Result<(), String> {
        if !self.manifest {
            return Ok(());
        }
        let size = std::fs::metadata(path)
            .map_err(|e| format!("{}: {e}", path.display()))?
            .len();
        self.give(Job {
            path: path.into(),
            name: path
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned(),
            size,
            sha256: sha256.into(),
            number: None,
        });
        Ok(())
    }

    /// How it is doing, for the status file.
    pub fn now(&self) -> Upload {
        lock(&self.shared).up.clone()
    }

    /// What the service's clock said, beside this host's.
    pub fn clock(&self) -> Option<String> {
        lock(&self.shared).clock.clone()
    }

    /// Write what the thread has to say to the log.
    pub fn say(&self, line: &mut dyn FnMut(&str, &str)) {
        let new = std::mem::take(&mut lock(&self.shared).log);
        for (level, m) in new {
            line(level, &m);
        }
    }

    /// Wait until everything is sent, or cannot be. What came of it is in
    /// `st.upload`.
    pub fn finish(&mut self, st: &mut Status, path: &Path, log: &mut Log) {
        let _ = self.queue.send(None);
        self.last.store(true, Relaxed);
        let mut told: Option<Instant> = None;
        loop {
            let over = self.thread.as_ref().is_none_or(|t| t.is_finished());
            self.say(&mut |l, m| log.after_seal(l, m));
            if over || told.is_none_or(|t| t.elapsed() >= Duration::from_secs(2)) {
                told = Some(Instant::now());
                st.upload = Some(self.now());
                st.updated_utc = now_utc();
                if !over {
                    let _ = write_status(st, path);
                }
            }
            if over {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let fault = self.thread.take().is_some_and(|t| t.join().is_err());
        let up = st.upload.get_or_insert_default();
        if fault || up.state.pending() {
            end(
                up,
                UploadState::Failed,
                "a fault in pounce ended the upload",
            );
        }
        up.pid = None;
        up.pid_start = None;
        match (&up.state, &up.error) {
            (UploadState::Complete, _) => {
                let size: u64 = up.files.iter().map(|f| f.size).sum();
                log.after_seal(
                    "INFO",
                    &format!(
                        "upload complete: {} file(s), {}, at {}",
                        up.files.len(),
                        reserve::size(size),
                        up.to
                    ),
                );
            }
            (_, e) => log.after_seal(
                "ERROR",
                &format!(
                    "not everything was uploaded: {}. The collection here is not affected; pounce send goes on with it",
                    e.as_deref().unwrap_or_default()
                ),
            ),
        }
        let _ = write_status(st, path);
    }
}

fn end(up: &mut Upload, state: UploadState, why: &str) {
    up.state = state;
    up.error = Some(why.into());
    up.finished_utc = Some(now_utc());
}

/// Whether an upload that was asked for has not put everything there.
pub fn missing(st: &Status) -> bool {
    st.upload
        .as_ref()
        .is_some_and(|u| u.state != UploadState::Complete)
}

/// The collection did not get finished: what is there of it is no use
/// without the rest.
pub fn never(st: &mut Status) {
    if let Some(u) = st
        .upload
        .as_mut()
        .filter(|u| u.state != UploadState::Complete)
    {
        let some = u.files.iter().any(|f| f.complete);
        end(
            u,
            UploadState::NotRun,
            if some {
                "the collection was not finished; the parts of it that were uploaded lack the rest and the manifest"
            } else {
                "the collection was not finished"
            },
        );
    }
}

/// Whether `pounce send` can go on with it.
pub fn resumable(st: &Status) -> bool {
    matches!(st.state, State::Complete | State::CompleteWithProblems) && missing(st)
}

/// Write down which files `--upload` names, for `--cleanup` to delete.
pub fn note_files(o: &mut Opts) {
    let files = o.upload.iter().filter(|u| *u != "-" && !is_link(u));
    o.upload_files.extend(files.map(PathBuf::from));
}

/// The run ended, and its upload with it.
pub fn gone(st: &mut Status, why: &str) {
    if let Some(u) = st.upload.as_mut().filter(|u| u.state.pending()) {
        let s = match u.state {
            UploadState::Running => UploadState::Interrupted,
            _ => UploadState::NotRun,
        };
        end(u, s, why);
        u.pid = None;
        u.pid_start = None;
    }
}

struct Worker {
    /// Made in the thread: reading the certificates takes a moment.
    client: Option<Client>,
    idle: Option<Duration>,
    proxy: Option<ureq::Proxy>,
    bandwidth: Option<u64>,
    secrets: Secrets,
    patience: Duration,
    sessions: Sessions,
    links: Links,
    shared: Shared,
    last: Arc<AtomicBool>,
}

impl Worker {
    /// The client knows of more: the addresses the service gave it.
    fn hide(&self, m: &str) -> String {
        let s = self.client.as_ref().map_or(&self.secrets, |c| &c.secrets);
        s.hide(m)
    }

    fn log(&self, level: &'static str, m: String) {
        let m = self.hide(&m);
        lock(&self.shared).log.push_back((level, m));
    }

    fn work(mut self, jobs: Receiver<Option<Job>>) {
        let client = Client::new(
            self.secrets.clone(),
            self.bandwidth,
            self.proxy.take(),
            self.idle,
        );
        if let Some(p) = &client.proxy {
            self.log("INFO", format!("the upload goes through the proxy {p}"));
        }
        self.client = Some(client);
        self.greet();
        let mut dead: Option<(UploadState, String)> = None;
        for j in jobs.into_iter().map_while(|j| j) {
            let n = self.entry(&j);
            if dead.is_some() {
                continue;
            }
            let Some(link) = self.links.for_file(j.number).cloned() else {
                let why = format!("no upload link is left for {}", j.name);
                self.log("ERROR", why.clone());
                dead = Some((UploadState::Failed, why));
                continue;
            };
            lock(&self.shared).up.state = UploadState::Running;
            if let Err(f) = self.file(&j, &link, n) {
                let (state, why) = match f {
                    Fail::Stopped(w) => (UploadState::Interrupted, w),
                    Fail::Never(w) | Fail::Again(w, _) => (UploadState::Failed, w),
                };
                let why = self.hide(&format!("{}: {why}", j.name));
                self.log("ERROR", format!("upload: {why}"));
                dead = Some((state, why));
            }
        }
        let mut t = lock(&self.shared);
        t.up.trouble = None;
        match dead {
            Some((s, why)) => end(&mut t.up, s, &why),
            None if t.up.files.is_empty() => {
                end(&mut t.up, UploadState::NotRun, "there was nothing to send")
            }
            None => {
                t.up.state = UploadState::Complete;
                t.up.finished_utc = Some(now_utc());
            }
        }
    }

    /// Ask the service's host for nothing, once: whether it can be reached
    /// at all, said while there is still time to do something about it, and
    /// what its clock says.
    fn greet(&mut self) {
        let c = self.client.as_mut().expect("made at the start");
        let origin = self.links.list[0].origin();
        let t = Instant::now();
        let got = c.head(&origin);
        let took = t.elapsed();
        match got {
            Ok(a) => {
                let now = jiff::Timestamp::now();
                let Some(d) = a.header("date").map(str::to_string) else {
                    return;
                };
                let Ok(at) = jiff::fmt::rfc2822::parse(&d) else {
                    return;
                };
                let host = now.checked_sub(took / 2).unwrap_or(now);
                let s = host.duration_since(at.timestamp()).as_secs();
                let said = format!(
                    "the storage service's clock said {}: this host's was {}",
                    at.timestamp(),
                    match s {
                        // its answer has whole seconds
                        -1..=1 => "the same, to the second".to_string(),
                        s if s > 0 => format!("{s} s ahead of it"),
                        s => format!("{} s behind it", -s),
                    }
                );
                self.log("INFO", said.clone());
                lock(&self.shared).clock = Some(said);
            }
            Err(Fail::Again(e, _) | Fail::Never(e)) => {
                self.log(
                    "WARN",
                    format!("the storage service {origin} cannot be reached now: {e}"),
                );
                lock(&self.shared).up.trouble = Some(e);
            }
            Err(Fail::Stopped(_)) => {}
        }
    }

    /// The file's place in the status, with what an earlier upload of it to
    /// the same object came to.
    fn entry(&self, j: &Job) -> usize {
        let object = self
            .links
            .for_file(j.number)
            .map(|l| l.object(&j.name).id)
            .unwrap_or_default();
        let new = Sent {
            file_name: j.name.clone(),
            size: j.size,
            sha256: j.sha256.clone(),
            object,
            ..Sent::default()
        };
        let files = &mut lock(&self.shared).up.files;
        match files.iter().position(|f| f.file_name == j.name) {
            Some(n) => {
                let f = &mut files[n];
                if (&f.sha256, f.size, &f.object) != (&new.sha256, new.size, &new.object) {
                    *f = new;
                }
                n
            }
            None => {
                files.push(new);
                files.len() - 1
            }
        }
    }

    /// Send one file, however often it takes.
    fn file(&mut self, j: &Job, link: &link::Link, n: usize) -> Result<(), Fail> {
        let before = lock(&self.shared).up.files[n].clone();
        if before.complete {
            self.log("INFO", format!("upload: {} is there already", j.name));
            return Ok(());
        }
        if let Some(m) = link.most.filter(|m| j.size > *m) {
            return Err(Fail::Never(format!(
                "it has {}, and the link takes files of at most {}: collect with --part-size",
                reserve::size(j.size),
                reserve::size(m)
            )));
        }
        if before.sent > 0 {
            self.log(
                "INFO",
                format!(
                    "upload: {} goes on after {}",
                    j.name,
                    reserve::size(before.sent)
                ),
            );
        }
        let to = link.object(&j.name);
        let mut src = Source::new(&j.path, &j.name, j.size, &j.sha256);
        let mut g = Going::from(before.sent, j.size);
        let shared = self.shared.clone();
        let told = move |sent: u64| lock(&shared).up.files[n].sent = sent;
        let (mut last, mut best, mut tries) = (Instant::now(), g.sent, 0u32);
        let started = Instant::now();
        // patience counts from when the collecting is over: until then there
        // is time anyway
        let mut waiting_since: Option<Instant> = None;
        let done = loop {
            let mut s = Sender {
                client: self.client.as_mut().expect("made at the start"),
                sessions: &mut self.sessions,
                told: &told,
            };
            let (why, wait) = match s.once(&mut src, &to, &mut g) {
                Ok(d) => break d,
                Err(Fail::Again(why, wait)) => (why, wait),
                Err(f) => return Err(f),
            };
            if g.sent > best {
                (best, tries, last) = (g.sent, 0, Instant::now());
            }
            tries += 1;
            let why = self.hide(&why);
            let new = {
                let mut t = lock(&self.shared);
                let new = t.up.trouble.as_ref() != Some(&why);
                t.up.trouble = Some(why.clone());
                new
            };
            if new {
                self.log("WARN", format!("upload: {}: {why}; trying again", j.name));
            }
            if self.last.load(Relaxed) {
                let since = *waiting_since.get_or_insert_with(Instant::now);
                if since.max(last).elapsed() >= self.patience && tries >= 3 {
                    return Err(Fail::Never(format!(
                        "given up after {} tries without progress: {why}",
                        tries
                    )));
                }
            }
            let longest = Duration::from_secs(60).min(self.patience / 10);
            let next = Duration::from_millis(500) * 2u32.pow(tries.min(8));
            // what the service asks for, but not for ever
            let next = next
                .min(longest)
                .max(wait.unwrap_or_default().min(Duration::from_secs(300)));
            let t = Instant::now();
            while t.elapsed() < next {
                stop::check().map_err(|e| Fail::Stopped(e.to_string()))?;
                std::thread::sleep(Duration::from_millis(100).min(next));
            }
        };
        self.log(
            "INFO",
            format!(
                "uploaded {}: {} in {} s{}",
                j.name,
                reserve::size(j.size),
                started.elapsed().as_secs(),
                done.as_ref()
                    .map(|d| format!(", its content confirmed by the service ({d})"))
                    .unwrap_or_default()
            ),
        );
        let mut t = lock(&self.shared);
        t.up.trouble = None;
        let f = &mut t.up.files[n];
        f.sent = f.size;
        f.complete = true;
        f.confirmed_by = done;
        f.finished_utc = Some(now_utc());
        Ok(())
    }
}

// ------------------------------------------------------------- pounce send

/// The options of `pounce send`.
const OWN: &[&str] = &[
    "upload",
    "bandwidth",
    "proxy",
    "foreground",
    "config",
    "no_config",
    "upload_patience",
    "upload_file",
    "run_id",
];

/// `pounce send <collection>`: send a finished collection, or the rest of
/// one.
pub fn cmd_send(args: &[String]) -> i32 {
    let o = parse(args);
    let o = match o {
        Ok(o) => o,
        Err(e) => return usage_err(&e),
    };
    let Some(p) = o.positional.first().filter(|_| o.positional.len() == 1) else {
        return usage_err("send needs one collection: any file of it, or its status file");
    };
    let path = PathBuf::from(p);
    let Some(path) = cleanup::status_of(&path).filter(|p| p.is_file()) else {
        return usage_err(&format!(
            "{}: not a run's status file, nor a collection with its status file beside it",
            hide_links(p)
        ));
    };
    let mut st = match Status::read(&path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("pounce: {}: {e}", path.display());
            return 1;
        }
    };
    let child = o.run_id.is_some();
    match cleanup::now(&st) {
        cleanup::Now::Running | cleanup::Now::Unknown => {
            eprintln!("pounce: the run is still going (pounce status shows how far it is)");
            return 5;
        }
        cleanup::Now::Gone(why) => {
            eprintln!("pounce: the collection was not finished ({why}), so it is not sent");
            return 1;
        }
        _ => {}
    }
    if !matches!(st.state, State::Complete | State::CompleteWithProblems) {
        eprintln!("pounce: the collection was not finished and verified, so it is not sent");
        return 1;
    }
    let settings = match Settings::of(&o) {
        Ok(Some(s)) => s,
        Ok(None) => return usage_err("send needs --upload <link>: where to"),
        Err(e) => return usage_err(&e),
    };
    if let Err(e) = settings.fits(st.parts.len() > 1) {
        return usage_err(&e);
    }
    if let Err(e) = o.proxy.as_deref().map(proxy).transpose() {
        return usage_err(&e);
    }
    let dir = path.parent().unwrap_or(Path::new("")).to_path_buf();
    // what the status file says of paths is not believed: the files lie
    // beside it, or there is nothing to send
    let own = |name: &str| {
        Layout::of(Path::new(name))
            .is_some_and(|l| l.dir == Path::new("") && dir.join(l.status()) == path)
    };
    if st.parts.is_empty() || st.parts.iter().any(|x| !own(&x.file_name)) {
        eprintln!(
            "pounce: {} does not list the collection's files",
            path.display()
        );
        return 1;
    }
    let first = Path::new(&st.parts[0].file_name);
    let encrypted = Layout::kind_of(first).is_some_and(|k| k.encrypted);
    let manifest = dir.join(
        Layout::of(first)
            .expect("checked above")
            .manifest(encrypted),
    );
    let base = path.to_string_lossy();
    let base = base
        .strip_suffix(".status.json")
        .unwrap_or(&base)
        .to_string();
    if !o.foreground && !child {
        return launch(args, &o, &settings.links, &path, &base);
    }

    #[cfg(target_os = "linux")]
    {
        crate::linux::private_output();
        if child {
            let _ = crate::linux::leave_session();
        }
    }
    stop::watch();
    let mut log = match Log::append(&PathBuf::from(format!("{base}.log"))) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("pounce: {base}.log: {e}");
            return 1;
        }
    };
    gone(&mut st, "the run ended before the upload did");
    crate::parse::gone(&mut st, "the run ended before the parser was done");
    log.after_seal("INFO", &format!("pounce {} send", crate::VERSION));
    let sessions = PathBuf::from(format!("{base}{SESSIONS}"));
    let mut u = match Uploader::start(settings, st.upload.take(), &sessions) {
        Ok(u) => u,
        Err(e) => {
            eprintln!("pounce: {e}");
            return 1;
        }
    };
    {
        let mut t = lock(&u.shared);
        t.up.pid = Some(std::process::id());
        t.up.pid_start = os::pid_start(std::process::id());
    }
    st.upload = Some(u.now());
    if let Err(e) = write_status(&st, &path) {
        eprintln!("pounce: {}: {e}", path.display());
        return 1;
    }
    u.offer(&st.parts);
    let sha = st
        .manifest_file_sha256
        .as_ref()
        .or(st.manifest_sha256.as_ref());
    let given = u.offer_manifest(&manifest, sha.map(String::as_str).unwrap_or_default());
    u.finish(&mut st, &path, &mut log);
    if let (Err(e), Some(up)) = (given, &mut st.upload) {
        log.after_seal("ERROR", &format!("the manifest was not sent: {e}"));
        end(up, UploadState::Failed, &e);
        let _ = write_status(&st, &path);
    }
    if o.foreground {
        println!("upload      {}", outcome(&st));
    }
    if missing(&st) {
        NOT_SENT
    } else {
        0
    }
}

/// What came of it, in one line.
pub fn outcome(st: &Status) -> String {
    let Some(u) = &st.upload else {
        return "none".into();
    };
    match (&u.state, &u.error) {
        (UploadState::Complete, _) => {
            format!("complete: {} file(s) at {}", u.files.len(), u.to)
        }
        (_, e) => format!("NOT complete: {}", e.as_deref().unwrap_or("still going")),
    }
}

fn parse(args: &[String]) -> Result<Opts, String> {
    let o = crate::parse_opts(args)?;
    o.only("send", OWN)?;
    config::apply(args, o, &crate::exe_dir())
}

fn launch(args: &[String], o: &Opts, links: &Links, status: &Path, base: &str) -> i32 {
    let mut a = vec!["send".to_string()];
    a.extend(for_child(args, o, links));
    a.extend(["--run-id".into(), "send".into()]);
    let mut child = match crate::run::detach(&a, stdin_of(o, links)) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("pounce: cannot start the detached upload: {e}");
            return 1;
        }
    };
    println!("pid      {}", child.id());
    println!("status   {}", status.display());
    println!("log      {base}.log");
    // Until the status file is its own. What it says before that may be of an
    // upload to another place, that ended well long ago.
    let t0 = Instant::now();
    while t0.elapsed() < Duration::from_secs(10) {
        std::thread::sleep(Duration::from_millis(100));
        // asked first, so that the file read after it is as it was left
        let over = child.try_wait().ok().flatten();
        let st = Status::read(status).ok();
        let pid = st.as_ref().and_then(|s| s.upload.as_ref()?.pid);
        if let Some(how) = over {
            return match (how.code(), st) {
                (Some(c @ (0 | NOT_SENT)), Some(st)) => {
                    println!("state    {}", outcome(&st));
                    c
                }
                _ => {
                    eprintln!("pounce: the detached upload did not start ({how})");
                    1
                }
            };
        }
        if pid == Some(child.id()) {
            println!(
                "state    sending (check again with: pounce status \"{}\")",
                status.display()
            );
            return 0;
        }
    }
    println!(
        "state    not known yet (check with: pounce status \"{}\")",
        status.display()
    );
    0
}

/// The arguments of a detached copy: without the links, which would stand in
/// the process list for as long as it runs. It gets them on its standard
/// input.
pub fn for_child(args: &[String], o: &Opts, links: &Links) -> Vec<String> {
    if !o.given.contains("upload") {
        // those of the settings file, which it reads itself
        return args.to_vec();
    }
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--upload" {
            i += 2;
            continue;
        }
        out.push(args[i].clone());
        i += 1;
    }
    out.extend(["--upload".into(), "-".into()]);
    for f in &links.files {
        let f = std::path::absolute(f).unwrap_or_else(|_| f.clone());
        out.extend(["--upload-file".into(), f.to_string_lossy().into_owned()]);
    }
    out
}

/// What the detached copy reads.
pub fn stdin_of(o: &Opts, links: &Links) -> Option<String> {
    o.given.contains("upload").then(|| links.to_lines())
}

/// The command line as it may be logged.
pub fn shown_args(args: &[String]) -> String {
    let mut v: Vec<String> = Vec::new();
    for a in args {
        let one = v.last().is_some_and(|p| p == "--upload") && is_link(a);
        v.push(if one { "<link>".into() } else { hide_links(a) });
    }
    v.join(" ")
}
