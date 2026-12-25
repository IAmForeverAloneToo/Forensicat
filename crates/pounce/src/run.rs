//! One collection run: the detached launch, the log and status file, the
//! engine, the manifest and the final verify.

use std::collections::BTreeMap;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::process::Child;
use std::time::{Duration, Instant};

use forensicat_core::crypt::{self, Recipients};
use forensicat_core::layout::{Kind, Layout};
use forensicat_core::manifest::{
    Clock, Collector, Compression, Encryption, FileStatus, FreeSpace, Host, Manifest, Setting,
    TargetStatus, FORMAT, FORMAT_VERSION,
};
use forensicat_core::private;
use forensicat_core::status::{Parse, State, Status, Upload, STATUS_FORMAT};
use forensicat_core::targets::List;
use forensicat_core::writer::{
    is_stopped, sha256_bytes, sha256_file, Codec, CollectionWriter, Output, DEFAULT_SEGMENT_TARGET,
};
use serde_json::json;

use crate::engine::{before_snapshot, sensitive_selected, write_status, Engine, Fatal, Selection};
use crate::log::{now_utc, Log};
use crate::memory::Level;
use crate::reserve::{self, Reserve};
use crate::source::{NoFiles, Source};
use crate::upload::link::is_link;
use crate::upload::{self, Settings, Uploader};
use crate::windows::{self, Opened};
use crate::{cleanup, clock, config, os, parse, stop};
use crate::{exe_dir, os_of, pace_name, selection, settle, usage_err, Opts, Os, VERSION};

fn sanitise(s: &str) -> String {
    let t: String = s
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if t.is_empty() {
        "unknown".into()
    } else {
        t
    }
}

// ------------------------------------------------------------------ collect

struct Paths {
    /// The collection's name when it is one file and not encrypted; its
    /// files are named after it.
    collection: PathBuf,
    /// The first of its files.
    first: PathBuf,
    manifest: PathBuf,
    status: PathBuf,
    log: PathBuf,
    work: PathBuf,
    /// The addresses of started uploads.
    sessions: PathBuf,
    /// Where the parser writes, with --parse.
    timeline: PathBuf,
}

fn paths(out: &Path, name: &str, codec: Codec, parts: bool, encrypted: bool) -> Paths {
    let layout = Layout {
        dir: out.into(),
        base: format!("{name}{}", codec.extension()),
    };
    Paths {
        collection: out.join(&layout.base),
        first: layout.path(Kind {
            part: parts.then_some(1),
            encrypted,
        }),
        manifest: layout.manifest(encrypted),
        status: out.join(format!("{name}.status.json")),
        log: out.join(format!("{name}.log")),
        work: out.join(format!("{name}.work")),
        sessions: out.join(format!("{name}{}", upload::SESSIONS)),
        timeline: out.join(format!("{name}{}", cleanup::TIMELINE)),
    }
}

impl Paths {
    /// The files of the collection that are there.
    fn files(&self) -> Vec<PathBuf> {
        Layout::of(&self.collection)
            .into_iter()
            .flat_map(|l| l.files())
            .map(|(_, p)| p)
            .collect()
    }
}

/// The part size, unless it is to be one file.
fn part_size(o: &Opts) -> Option<u64> {
    o.part_size.filter(|n| *n > 0)
}

fn codec_of(o: &Opts) -> Codec {
    match o.compression.as_deref() {
        Some("xz") => Codec::Xz {
            preset: 9,
            extreme: true,
        },
        _ => Codec::Zstd { level: 3 },
    }
}

pub fn cmd_collect(args: &[String]) -> i32 {
    let (o, (list, target_notes, targets_sha)) = match settle(args) {
        Ok(x) => x,
        Err(e) => return usage_err(&e),
    };
    if let Some(p) = o.positional.first() {
        return usage_err(&format!("unexpected argument {p:?}"));
    }
    let sel = match selection(&o, &list.targets) {
        Ok(s) => s,
        Err(e) => return usage_err(&e),
    };
    let live = o.source.is_none();
    if let Some(n) = o.memory.first().filter(|_| !live) {
        return usage_err(&format!(
            "{n} is for collecting a running host: memory is taken from nothing else"
        ));
    }
    if os_of(&o) == Os::Linux {
        if let Some(n) = o.memory.for_windows() {
            return usage_err(&format!(
                "{n} is for Windows: on Linux pounce reads the memory itself (--memory full)"
            ));
        }
    }
    if let Some(t) = &sel.memory.tool {
        if !t.path().is_file() {
            return usage_err(&format!("memory tool {}: not found", t.path().display()));
        }
    }
    if live {
        if !cfg!(any(windows, target_os = "linux")) {
            return usage_err("collecting this host works on Windows and Linux only; use --source to read a copied tree or an NTFS image");
        }
        if o.os.is_some() {
            return usage_err(
                "--os goes with --source or `pounce targets`: this host is what it is",
            );
        }
        if cfg!(windows) && !os::is_elevated() {
            return usage_err(
                "run as administrator (or SYSTEM): the snapshot and the protected files need it",
            );
        }
    } else if let Some(s) = &o.source {
        if o.time_server.is_some() {
            return usage_err(
                "--time-server checks the clock of the host it runs on; it says nothing about --source",
            );
        }
        if !s.exists() {
            return usage_err(&format!("--source {}: not found", s.display()));
        }
    }
    let linux = os_of(&o) == Os::Linux;
    if !o.source_volumes.is_empty() {
        if live || linux {
            return usage_err(
                "--source-volume goes with --source, for a Windows host; a run on the host itself finds its drives",
            );
        }
        let system = o.volume.as_deref().unwrap_or("C:");
        for (letter, p) in &o.source_volumes {
            if letter == system {
                return usage_err(&format!("--source-volume {letter}: --source stands for it"));
            }
            if !p.exists() {
                return usage_err(&format!(
                    "--source-volume {letter}={}: not found",
                    p.display()
                ));
            }
        }
    }
    if linux {
        if !cfg!(target_os = "linux") {
            return usage_err("a Linux tree can be read on Linux only: Windows loses its links, owners and permissions");
        }
        if o.no_vss || o.volume.is_some() {
            return usage_err("--no-vss and --volume are for Windows");
        }
        if o.source.as_ref().is_some_and(|s| !s.is_dir()) {
            return usage_err("--source for Linux is a folder: mount a disk image read-only and give its mount point");
        }
    }
    let child = o.run_id.is_some();
    let upload = match Settings::of(&o) {
        Ok(u) => u,
        Err(e) => return usage_err(&e),
    };
    if let Some(Err(e)) = upload.as_ref().map(|u| u.fits(part_size(&o).is_some())) {
        return usage_err(&e);
    }
    // said now, not after hours of collecting
    if o.parse && !child {
        if let Some(e) = parse::refused(!o.encrypt_to.is_empty()) {
            return usage_err(&e);
        }
    }
    #[cfg(target_os = "linux")]
    crate::linux::private_output();
    let out = o.out.clone().unwrap_or_else(exe_dir);
    let new_dir = !out.exists();
    if let Err(e) = std::fs::create_dir_all(&out) {
        eprintln!("pounce: cannot create {}: {e}", out.display());
        return 1;
    }
    let out = std::fs::canonicalize(&out)
        .map(windows::strip_verbatim)
        .unwrap_or(out);
    let host_name = if live {
        live_host_name()
    } else if let Some(n) = o.source.as_ref().filter(|_| linux).and_then(|s| {
        // the name the copied system gives itself
        let t = std::fs::read_to_string(s.join("etc/hostname")).ok()?;
        let n = t.lines().map(str::trim).find(|l| !l.is_empty())?;
        Some(n.to_string())
    }) {
        n
    } else {
        o.source
            .as_ref()
            .and_then(|s| s.file_stem())
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default()
    };
    let codec = codec_of(&o);
    let name = o.run_id.clone().unwrap_or_else(|| {
        let stamp = jiff::Timestamp::now()
            .to_zoned(jiff::tz::TimeZone::UTC)
            .strftime("%Y%m%dT%H%M%SZ")
            .to_string();
        format!("pounce_{}_{stamp}", sanitise(&host_name))
    });
    let p = paths(
        &out,
        &name,
        codec,
        part_size(&o).is_some(),
        !o.encrypt_to.is_empty(),
    );
    if !child {
        let mut own = p.files();
        own.extend([&p.manifest, &p.status, &p.log, &p.work, &p.timeline].map(Clone::clone));
        for f in &own {
            if f.exists() {
                eprintln!("pounce: {} already exists; not overwriting it", f.display());
                return 1;
            }
        }
        if let Err(e) = Reserve::new(&out, keep_of(&o)).check() {
            eprintln!("pounce: {}: {e}; nothing was collected", out.display());
            if new_dir {
                let _ = std::fs::remove_dir(&out);
            }
            return 1;
        }
    }
    if o.foreground || child {
        return collect(
            &o,
            &list,
            target_notes,
            targets_sha,
            &sel,
            &name,
            &p,
            live,
            &host_name,
            upload,
        );
    }
    launch(args, &o, upload.as_ref(), &name, &p)
}

fn keep_of(o: &Opts) -> u64 {
    o.min_free_space.unwrap_or(reserve::DEFAULT)
}

#[cfg(target_os = "linux")]
fn live_host_name() -> String {
    crate::linux::host_name()
}
#[cfg(not(target_os = "linux"))]
fn live_host_name() -> String {
    std::env::var("COMPUTERNAME").unwrap_or_default()
}

fn new_status(name: &str, p: &Paths, state: State) -> Status {
    let now = now_utc();
    Status {
        format: STATUS_FORMAT.into(),
        collection: name.into(),
        state,
        started_utc: now.clone(),
        updated_utc: now,
        collection_file: p.first.to_string_lossy().into_owned(),
        manifest_file: p.manifest.to_string_lossy().into_owned(),
        log_file: p.log.to_string_lossy().into_owned(),
        ..Default::default()
    }
}

/// How the launcher detached the collector, passed to it in its environment.
const DETACH_NOTE_ENV: &str = "POUNCE_DETACH_NOTE";

/// Start a detached copy of this program, which reads `input` first.
pub fn detach(child_args: &[String], input: Option<String>) -> Result<Child, String> {
    let exe =
        std::env::current_exe().map_err(|e| format!("cannot find this program's path: {e}"))?;
    // The child owns the status file from its first write, so how it was
    // detached reaches it in its environment rather than through the file
    // (a launcher write after the spawn would race the child's).
    let spawn = |flags: u32, note: &str| {
        let mut c = std::process::Command::new(&exe);
        c.args(child_args)
            .env(DETACH_NOTE_ENV, note)
            .stdin(match input {
                Some(_) => std::process::Stdio::piped(),
                None => std::process::Stdio::null(),
            })
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            c.creation_flags(flags);
        }
        // on Linux the child starts a session of its own instead, which the
        // leader of a process group may not
        #[cfg(target_os = "linux")]
        let _ = flags;
        #[cfg(all(unix, not(target_os = "linux")))]
        {
            use std::os::unix::process::CommandExt;
            let _ = flags;
            c.process_group(0);
        }
        c.spawn()
    };
    const DETACHED_PROCESS: u32 = 0x0000_0008;
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
    const CREATE_BREAKAWAY_FROM_JOB: u32 = 0x0100_0000;
    let base = DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP;
    let child = spawn(
        base | CREATE_BREAKAWAY_FROM_JOB,
        if cfg!(windows) {
            "detached: own process group, no console, broken away from any job object"
        } else {
            "detached: own session, no terminal"
        },
    )
    .or_else(|e1| {
        if !cfg!(windows) {
            return Err(e1);
        }
        spawn(
            base,
            &format!(
                "detached without leaving the launcher's job object (breakaway refused: {e1}); if the \
                 live response tool ends its job when the command returns, this run ends with it"
            ),
        )
    });
    let mut child = child.map_err(|e| e.to_string())?;
    if let (Some(t), Some(mut to)) = (&input, child.stdin.take()) {
        std::io::Write::write_all(&mut to, t.as_bytes())
            .map_err(|e| format!("it does not take the upload link: {e}"))?;
    }
    Ok(child)
}

/// Start the detached collector and report where to look.
fn launch(args: &[String], o: &Opts, upload: Option<&Settings>, name: &str, p: &Paths) -> i32 {
    let st = new_status(name, p, State::Starting);
    if let Err(e) = write_status(&st, &p.status) {
        eprintln!("pounce: cannot write {}: {e}", p.status.display());
        return 1;
    }
    let mut child_args: Vec<String> = match upload {
        Some(u) => upload::for_child(args, o, &u.links),
        None => args.to_vec(),
    };
    if child_args.first().map(String::as_str) == Some("collect") {
        child_args.remove(0);
    }
    child_args.push("--run-id".into());
    child_args.push(name.into());
    let input = upload.and_then(|u| upload::stdin_of(o, &u.links));
    let child = match detach(&child_args, input) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("pounce: cannot start the detached collector: {e}");
            return 1;
        }
    };
    println!("run      {name}");
    println!("pid      {}", child.id());
    println!("status   {}", p.status.display());
    println!("log      {}", p.log.display());
    // give the collector a moment to say it started
    let t0 = Instant::now();
    while t0.elapsed() < Duration::from_secs(3) {
        std::thread::sleep(Duration::from_millis(200));
        if let Ok(s) = Status::read(&p.status) {
            if s.state != State::Starting {
                println!("state    {:?}", s.state);
                return 0;
            }
        }
    }
    println!(
        "state    starting (check again with: pounce status \"{}\")",
        p.status.display()
    );
    0
}

#[allow(clippy::too_many_arguments)]
fn collect(
    o: &Opts,
    list: &List,
    target_notes: Vec<String>,
    targets_sha: Option<String>,
    sel: &Selection,
    name: &str,
    p: &Paths,
    live: bool,
    host_name: &str,
    upload: Option<Settings>,
) -> i32 {
    let started = now_utc();
    stop::watch();
    let linux = os_of(o) == Os::Linux;
    #[cfg(target_os = "linux")]
    let session = o.run_id.is_some().then(crate::linux::leave_session);
    let mut st = Status::read(&p.status).unwrap_or_else(|_| new_status(name, p, State::Running));
    st.state = State::Running;
    st.pid = Some(std::process::id());
    st.pid_start = os::pid_start(std::process::id());
    st.started_utc = started.clone();
    st.parse = o.parse.then(Parse::default);
    st.upload = upload.as_ref().map(|u| Upload {
        service: u.links.service().name().into(),
        to: u.links.safe(),
        ..Upload::default()
    });
    if o.run_id.is_some() {
        if let Some(n) = std::env::var_os(DETACH_NOTE_ENV) {
            st.notes.push(n.to_string_lossy().into_owned());
        }
    }
    let _ = write_status(&st, &p.status);
    let mut log = match Log::create(&p.log) {
        Ok(l) => l,
        Err(e) => {
            return fail_early(
                &mut st,
                p,
                &format!("cannot create {}: {e}", p.log.display()),
            );
        }
    };
    let exe = std::env::current_exe().ok();
    let exe_sha = exe.as_deref().and_then(|e| sha256_file(e).ok());
    log.info(&format!("pounce {VERSION} started, collection {name}"));
    log.info(&format!(
        "binary {} sha256 {}",
        exe.as_ref()
            .map(|e| e.display().to_string())
            .unwrap_or_default(),
        exe_sha.clone().unwrap_or_else(|| "unreadable".into())
    ));
    log.info(&format!(
        "arguments: {}",
        upload::shown_args(&std::env::args().skip(1).collect::<Vec<_>>())
    ));
    if o.given.contains("upload") && o.upload.iter().any(|u| is_link(u)) {
        log.warn("the upload link was given on the command line, which this host's process list, shell history and logs can keep; give it in a file or on standard input (--upload -)");
    }
    #[cfg(target_os = "linux")]
    if let Some(Err(e)) = session {
        log.warn(&format!(
            "still in the launcher's session ({e}): this run may end with it"
        ));
    }
    if let Some(u) = &o.used {
        log.info(&format!(
            "settings from {} sha256 {}: {}",
            u.path.display(),
            u.sha256,
            o.from_file.iter().copied().collect::<Vec<_>>().join(", ")
        ));
    }
    for n in &o.notes {
        log.info(n);
    }
    let sens = sensitive_selected(&list.targets, sel);
    if !sens.is_empty() {
        let ids = sens.iter().map(|t| t.id.as_str()).collect::<Vec<_>>();
        log.info(&format!(
            "sensitive targets {}: {}",
            if sel.sensitive {
                "with their contents (--sensitive include)"
            } else {
                "recorded without the secrets' contents (--sensitive include takes them)"
            },
            ids.join(", ")
        ));
    }
    if !list.secrets.is_empty() {
        log.info(&format!(
            "{} rules for secrets apply to every target",
            list.secrets.len()
        ));
    }
    if let Some(c) = &o.case {
        log.info(&format!("case {c}"));
    }
    if let Some(op) = &o.operator {
        log.info(&format!("operator {op}"));
    }
    if let (Some(t), Some(h)) = (&o.targets, &targets_sha) {
        log.info(&format!("--targets {} sha256 {h}", t.display()));
    }
    for n in &target_notes {
        log.info(n);
    }
    for n in &st.notes {
        log.info(n);
    }
    let os = if live { os::os_description() } else { None };
    log.info(&format!(
        "host {host_name}{}",
        os.as_ref().map(|s| format!(", {s}")).unwrap_or_default()
    ));
    let mut clock = live.then(os::clock);
    if let Some(c) = &clock {
        log.info(&clock_line(c));
    }
    let out_dir = p.collection.parent().unwrap_or(Path::new("."));
    let free_before = os::free_space(out_dir);
    let keep = keep_of(o);
    if let (Some(f), true) = (free_before, keep > 0) {
        log.info(&format!(
            "{} free where the collection goes; {} of it stays free",
            reserve::size(f),
            reserve::size(keep)
        ));
    }

    let mut warnings: Vec<String> = Vec::new();
    let volume = if linux {
        "/".to_string()
    } else {
        o.volume
            .clone()
            .unwrap_or_else(|| windows::default_volume(live))
    };
    if live {
        #[cfg(target_os = "linux")]
        crate::linux::prepare_live(sel.priority, &mut log);
        if !linux {
            windows::prepare_live(sel.priority, &mut log);
        }
    }
    if live && linux && !os::is_elevated() {
        let w = "not run as root: files and processes of other users are out of reach, and are reported as failed";
        log.warn(w);
        warnings.push(w.into());
    }
    if live {
        log.info(&format!(
            "memory level {} ({})",
            sel.memory.level.name(),
            sel.memory.source
        ));
        for n in &sel.memory.notes {
            log.info(n);
        }
    }
    // what changes by the second comes first, before the snapshot
    let with_memory = live && (sel.memory.level >= Level::Targeted || sel.lsass);
    #[cfg(windows)]
    let live_data = live.then(|| {
        windows::live::Live::capture(
            &crate::engine::live_lists(&list.targets, sel),
            with_memory,
            &mut log,
        )
    });
    // asked now, so that the answer is there when the rest is
    let asking = o.time_server.as_deref().map(clock::start);
    #[cfg(target_os = "linux")]
    let mut live_data = (live && linux).then(|| {
        crate::linux::live::Live::capture(
            &crate::engine::live_lists(&list.targets, sel),
            with_memory,
            sel.sensitive,
            &mut log,
        )
    });
    if let Err(e) = private::dir(&p.work) {
        return fail_early(
            &mut st,
            p,
            &format!("cannot create {}: {e}", p.work.display()),
        );
    }

    // ---------------------------------------------------------- the engine
    let codec = codec_of(o);
    let seg_target = o.segment_target.unwrap_or(DEFAULT_SEGMENT_TARGET);
    let recipients = match &o.encrypt_to[..] {
        [] => None,
        given => match Recipients::parse(given) {
            Ok(r) => Some(r),
            Err(e) => return fail_early(&mut st, p, &format!("--encrypt-to: {e}")),
        },
    };
    // from here on, so that its thread and its first question are not in the
    // way of what changes by the second
    let up_settings = upload
        .as_ref()
        .map(|u| (u.links.service().name(), u.links.safe()));
    let uploader = match upload
        .map(|u| Uploader::start(u, None, &p.sessions))
        .transpose()
    {
        Ok(u) => u,
        Err(e) => return fail_early(&mut st, p, &format!("--upload: {e}")),
    };
    let output = Output {
        part_size: part_size(o),
        recipients,
        finished: uploader.as_ref().map(Uploader::as_they_come),
    };
    let mut writer = match CollectionWriter::create_as(&p.collection, codec, seg_target, output) {
        Ok(w) => w,
        Err(e) => {
            return fail_early(
                &mut st,
                p,
                &format!("cannot create {}: {e}", p.first.display()),
            );
        }
    };
    if sel.priority {
        let n = std::thread::available_parallelism().map_or(1, |n| n.get());
        writer.set_threads(n.min(MOST_THREADS) as u32);
    }
    let threads = writer.threads();
    let seg_target = writer.segment_target();
    #[cfg(target_os = "linux")]
    let linux_src = linux.then(|| {
        crate::linux::LinuxSource::new(
            o.source
                .as_ref()
                .map(|s| std::fs::canonicalize(s).unwrap_or_else(|_| s.clone()))
                .unwrap_or_else(|| PathBuf::from("/")),
            live,
            p.collection
                .parent()
                .map(|d| (d.to_path_buf(), format!("{name}."))),
        )
    });
    #[cfg(target_os = "linux")]
    let linux_host = linux_src.as_ref().map(|l| {
        let (ctx, h, notes) = crate::linux::host_ctx(l, &mut log);
        warnings.extend(notes);
        (ctx, h)
    });
    let before = windows::host_before(&volume);
    let keeping = Reserve::new(out_dir, keep);
    let mut engine = Engine::new(&NoFiles, &before, writer, p.work.clone(), keeping, &mut log);
    engine.priority = sel.priority;
    engine.upload = uploader;
    engine.secrets = list.clone();
    #[cfg(windows)]
    if let Some(mut l) = live_data {
        if with_memory {
            engine.memory = Some(crate::memory::Run {
                plan: sel.memory.clone(),
                procs: std::mem::take(&mut l.procs),
                dumped: Default::default(),
            });
        }
        engine.live = Some(Box::new(l));
    }
    #[cfg(target_os = "linux")]
    if let (Some(src), Some((ctx, h))) = (&linux_src, &linux_host) {
        engine.look_at(src, ctx);
        engine.linux = Some((src, h));
        if let Some(mut l) = live_data.take() {
            if with_memory {
                engine.memory = Some(crate::memory::Run {
                    plan: sel.memory.clone(),
                    procs: std::mem::take(&mut l.procs),
                    dumped: Default::default(),
                });
            }
            l.places = crate::linux::container_places(src, h, &ctx.users);
            engine.live = Some(Box::new(l));
        }
    }
    if with_memory {
        engine.status = Some((st, p.status.clone()));
        let r = whole(|| engine.run_some(&list.targets, sel, &before_snapshot));
        st = engine.status.take().map(|(s, _)| s).expect("status kept");
        if let Err(f) = r {
            return broken(&mut st, p, engine.log, &mut engine.w, &f);
        }
    }

    // ---------------------------------------------------------- the source
    let opened = match &o.source {
        _ if linux => Opened {
            kind: if live { "live" } else { "directory" },
            dir: None,
            ntfs: None,
            raw_note: None,
            raw_error: None,
            snapshots: Vec::new(),
            shadow_id: None,
        },
        None => {
            let how = windows::Reading {
                no_snapshot: o.no_vss.then(|| "--no-vss".into()),
                raw: None,
            };
            windows::open_live(how, &volume, &mut st, &p.status, engine.log)
        }
        Some(s) => match windows::open_given(s, &volume, engine.log) {
            Ok(x) => x,
            Err(e) => {
                // nothing is in it yet
                drop(engine);
                for f in p.files() {
                    let _ = std::fs::remove_file(f);
                }
                return fail_early(&mut st, p, &format!("--source {}: {e}", s.display()));
            }
        },
    };
    let Opened {
        kind: source_kind,
        dir,
        ntfs,
        raw_note,
        raw_error,
        mut snapshots,
        mut shadow_id,
    } = opened;
    #[cfg(target_os = "linux")]
    let linux_view: Option<&dyn Source> = linux_src.as_ref().map(|s| s as &dyn Source);
    #[cfg(not(target_os = "linux"))]
    let linux_view: Option<&dyn Source> = None;
    let src: &dyn Source = match (linux_view, &dir, &ntfs) {
        (Some(l), _, _) => l,
        (None, Some(d), _) => d,
        (None, None, Some(n)) => n,
        _ => unreachable!("open_live and open_given open one of the two"),
    };

    // ---------------------------------------------------------- the host
    let opened_host;
    #[cfg(target_os = "linux")]
    let known = linux_host.as_ref().map(|(ctx, _)| ctx);
    #[cfg(not(target_os = "linux"))]
    let known: Option<&crate::engine::HostCtx> = None;
    let host = match known {
        Some(h) => h,
        None => {
            opened_host = windows::host_ctx(src, live, &volume, &o.source_volumes, engine.log);
            &opened_host
        }
    };
    engine.log.info(&format!(
        "{} user profile(s): {}",
        host.users.len() + host.windows.away.len(),
        host.users
            .iter()
            .chain(host.windows.away.iter().map(|(_, u)| u))
            .map(|u| u.name.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    ));

    let others = (!linux).then(|| {
        let drives = windows::others::drives(live, &volume, &o.source_volumes, engine.log);
        windows::others::volumes(drives, host, o.no_vss, engine.log)
    });

    // ---------------------------------------------------------- collect
    engine.look_at(src, host);
    engine.others = others.as_ref();
    engine.raw = ntfs.as_ref();
    engine.raw_note = raw_note;
    engine.raw_error = raw_error;
    engine.status = Some((st, p.status.clone()));
    if let Some(l) = &mut engine.live {
        l.own_shadow(shadow_id.as_deref());
    }
    let result = whole(|| engine.run_all(&list.targets, sel));
    let Engine {
        mut w,
        files,
        sensitive_files,
        links,
        targets: tres,
        phases,
        status,
        warnings: more,
        upload: uploader,
        ..
    } = engine;
    warnings.extend(more);
    let mut st = status.map(|(s, _)| s).expect("status kept");
    if let Some(x) = &others {
        // one is open still when the run was stopped while it read there
        x.close(&mut st, &mut log);
        snapshots.append(&mut x.snapshots.borrow_mut());
    }
    windows::remove_snapshot(&mut shadow_id, &mut snapshots, &mut st, &mut log);
    let _ = write_status(&st, &p.status);
    if let Err(f) = result {
        return broken(&mut st, p, &mut log, &mut w, &f);
    }
    if let (Some(a), Some(c)) = (asking, &mut clock) {
        let got = a.finish(CLOCK_WAIT);
        let told = clock::told(&got);
        if got.error.is_some() {
            log.warn(&told);
            warnings.push(told);
        } else {
            log.info(&told);
        }
        c.check = Some(got);
    }
    if let Some(u) = &uploader {
        u.say(&mut |l, m| log.line(l, m));
        if let (Some(said), Some(c)) = (u.clock(), &mut clock) {
            c.sources.push(said);
        }
    }
    let free_after = os::free_space(out_dir);

    // ---------------------------------------------------------- manifest
    let finished = now_utc();
    let mut settings = BTreeMap::new();
    // `key` is the option that decides it; `other` says where the value came
    // from when no option did
    let mut set = |name: &str, value: serde_json::Value, key: &str, other: &str| {
        let source = if o.given.contains(key) {
            "flag"
        } else if o.from_file.contains(key) {
            config::NAME
        } else {
            other
        };
        settings.insert(
            name.to_string(),
            Setting {
                value,
                source: source.into(),
            },
        );
    };
    let text = |p: &Path| p.to_string_lossy().into_owned();
    let file =
        |p: Option<&PathBuf>, sha: Option<&str>| json!({"file": p.map(|p| text(p)), "sha256": sha});
    set("profile", json!(sel.profile), "profile", "default");
    set(
        "pace",
        json!(pace_name(sel.priority)),
        "pace",
        if sel.priority { "profile" } else { "default" },
    );
    set(
        "compression",
        json!(codec.method()),
        "compression",
        "default",
    );
    set("part_size", json!(part_size(o)), "part_size", "default");
    set("encrypt_to", json!(o.encrypt_to), "encrypt_to", "default");
    set(
        "sensitive",
        json!(if sel.sensitive { "include" } else { "exclude" }),
        "sensitive",
        "default",
    );
    set("include", json!(o.includes), "include", "default");
    set("skip", json!(o.skips), "skip", "default");
    if live {
        set(
            "memory",
            json!(sel.memory.level.name()),
            "",
            sel.memory.source,
        );
    }
    if live && !linux {
        let tool = sel.memory.tool.as_ref();
        set(
            "memory_tool",
            json!(tool.map(|t| text(t.path()))),
            "memory_tool",
            if tool.is_some() {
                "detected"
            } else {
                "default"
            },
        );
        set("lsass", json!(sel.lsass), "lsass", "default");
    }
    set(
        "out",
        json!(p.collection.parent().map(text)),
        "out",
        "default",
    );
    if !linux {
        set("vss", json!(!o.no_vss && live), "no_vss", "default");
    }
    set("os", json!(os_of(o).name()), "os", "default");
    set(
        "source",
        json!(o.source.as_deref().map(text)),
        "source",
        "default",
    );
    if !o.source_volumes.is_empty() {
        let given: BTreeMap<_, _> = o
            .source_volumes
            .iter()
            .map(|(v, p)| (v.clone(), text(p)))
            .collect();
        set("source_volumes", json!(given), "source_volume", "default");
    }
    set(
        "targets",
        file(o.targets.as_ref(), targets_sha.as_deref()),
        "targets",
        "default",
    );
    set(
        "config",
        file(
            o.used.as_ref().map(|u| &u.path),
            o.used.as_ref().map(|u| u.sha256.as_str()),
        ),
        "config",
        if o.used.is_some() {
            "detected"
        } else {
            "default"
        },
    );
    set("min_free_space", json!(keep), "min_free_space", "default");
    if live {
        set(
            "time_server",
            json!(o.time_server),
            "time_server",
            "default",
        );
    }
    set("cleanup", json!(o.cleanup), "cleanup", "default");
    set("parse", json!(o.parse), "parse", "default");
    set(
        "upload",
        // the link itself is a secret
        json!(up_settings.map(|(service, to)| json!({"service": service, "to": to}))),
        "upload",
        "default",
    );
    if uploader.is_some() {
        set("bandwidth", json!(o.bandwidth), "bandwidth", "default");
        set("proxy", json!(o.proxy), "proxy", "default");
    }
    set(
        "segment_target_bytes",
        json!(seg_target),
        "segment_target",
        "default",
    );
    set(
        "detached",
        json!(o.run_id.is_some()),
        "foreground",
        "default",
    );
    let read = others.map(|x| x.read.take()).unwrap_or_default();
    for v in std::iter::once(&volume).chain(&read) {
        if live && on_collected_volume(&p.collection, v) {
            warnings.push(format!(
                "the collection was written to {v}, a volume it was collected from: its writes can overwrite deleted data there, and its files are in that volume's $MFT and journal"
            ));
        }
    }
    let (complete, partial, failed) = files.iter().fold((0, 0, 0), |a, f| match f.status {
        FileStatus::Complete => (a.0 + 1, a.1, a.2),
        FileStatus::Partial => (a.0, a.1 + 1, a.2),
        FileStatus::Failed => (a.0, a.1, a.2 + 1),
    });
    let tgt_problems = tres
        .iter()
        .filter(|t| matches!(t.status, TargetStatus::Failed | TargetStatus::Partial))
        .count();
    log.info(&format!(
        "finished: {complete} complete, {partial} partial, {failed} failed file(s); {tgt_problems} target(s) partial or failed"
    ));
    let (linked, same) = files
        .iter()
        .filter(|f| f.same_as.is_some())
        .fold((0u64, 0u64), |a, f| (a.0 + 1, a.1 + f.size.unwrap_or(0)));
    if linked > 0 {
        log.info(&format!(
            "{linked} file(s) have the content of one stored before and were stored as links to it: {} saved",
            reserve::size(same)
        ));
    }
    let left_out = sensitive_files
        .iter()
        .filter(|f| f.stored_as.is_none())
        .count();
    if left_out > 0 {
        log.info(&format!(
            "{left_out} secret file(s) found and recorded without their contents; the manifest lists each under sensitive_files"
        ));
    }
    let manifest = Manifest {
        format: FORMAT.into(),
        format_version: FORMAT_VERSION,
        collection: name.into(),
        collector: Collector {
            name: "pounce".into(),
            version: VERSION.into(),
            binary_sha256: exe_sha,
            binary_path: exe.map(|e| e.to_string_lossy().into_owned()),
        },
        case: o.case.clone(),
        operator: o.operator.clone(),
        host: Host {
            name_reported: host_name.into(),
            name_sanitised: sanitise(host_name),
            os,
            source: source_kind.into(),
            system_volume: if live {
                volume.clone()
            } else {
                o.source
                    .as_ref()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_default()
            },
        },
        started_utc: started,
        finished_utc: finished,
        settings,
        compression: Compression {
            method: codec.method().into(),
            level: match codec {
                Codec::Zstd { level } => level,
                Codec::Xz { preset, .. } => preset as i32,
            },
            extreme: matches!(codec, Codec::Xz { extreme: true, .. }),
            threads,
            segment_target_bytes: seg_target,
        },
        file_name: p
            .collection
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned(),
        parts: Vec::new(),
        encryption: (!o.encrypt_to.is_empty()).then(|| Encryption {
            format: crypt::FORMAT.into(),
            recipients: o.encrypt_to.iter().map(|k| k.trim().to_string()).collect(),
        }),
        segments: Vec::new(),
        final_segment_offset: 0,
        files,
        sensitive_files,
        links,
        targets: tres,
        phases,
        snapshots,
        free_space: FreeSpace {
            path: p
                .collection
                .parent()
                .map(|x| x.to_string_lossy().into_owned())
                .unwrap_or_default(),
            before_bytes: free_before,
            after_bytes: free_after,
        },
        clock,
        warnings,
    };
    set_phase(&mut st, p, "finishing");
    let log_text = log.text.clone();
    let sealed = w.finish(&log_text, |s| {
        let mut m = manifest.clone();
        m.segments = s.segments.to_vec();
        m.parts = s.parts.to_vec();
        m.final_segment_offset = s.final_segment_offset;
        m.to_bytes()
    });
    let done = match sealed {
        Ok(d) => d,
        Err(e) => {
            log.after_seal("ERROR", &format!("finishing the collection failed: {e}"));
            st.state = State::Failed;
            st.error = Some(format!("finishing the collection failed: {e}"));
            st.exit_code = Some(1);
            parse::never(&mut st);
            upload::never(&mut st);
            st.finished_utc = Some(now_utc());
            st.updated_utc = now_utc();
            let _ = write_status(&st, &p.status);
            let _ = std::fs::remove_dir_all(&p.work);
            return 1;
        }
    };
    let msha = sha256_bytes(&done.manifest);
    // encrypted like the rest: it names every file of the host
    let beside = match &o.encrypt_to[..] {
        [] => Ok(done.manifest),
        given => Recipients::parse(given)
            .map_err(std::io::Error::other)
            .and_then(|r| r.encrypt(&done.manifest)),
    };
    let written = beside.and_then(|b| {
        if !o.encrypt_to.is_empty() {
            st.manifest_file_sha256 = Some(sha256_bytes(&b));
        }
        std::io::Write::write_all(&mut private::file(&p.manifest)?, &b)
    });
    if let Err(e) = written {
        log.after_seal(
            "ERROR",
            &format!("cannot write {}: {e}", p.manifest.display()),
        );
    }
    log.after_seal(
        "INFO",
        &format!(
            "collection {} sealed; manifest sha256 {msha}",
            p.collection.display()
        ),
    );
    let total: u64 = done.parts.iter().filter_map(|x| x.size).sum();
    if part_size(o).is_some() || !o.encrypt_to.is_empty() {
        for x in &done.parts {
            log.after_seal(
                "INFO",
                &format!(
                    "file {}: {} bytes, sha256 {}",
                    x.file_name,
                    x.size.unwrap_or(0),
                    x.sha256.as_deref().unwrap_or("-")
                ),
            );
        }
    }
    if let Some(n) = too_large(total, part_size(o)) {
        log.after_seal("WARN", &n);
        st.notes.push(n);
    }
    st.manifest_sha256 = Some(msha.clone());
    st.segments = done.segments;
    st.parts = done.parts;
    set_phase(&mut st, p, "verify");
    let rep = forensicat_core::verify::verify(&p.first, Some(&msha));
    let good = rep.intact() || rep.as_written();
    let code = match good {
        // this host cannot open it, but knows what went in
        true if partial + failed > 0 || tgt_problems > 0 => 3,
        true => 0,
        false => 2,
    };
    let verdict = if rep.as_written() {
        format!(
            "as written: {} file(s), {} bytes, have the hashes they were written with; the contents were not read back, since only the private key opens them",
            rep.parts.len(),
            rep.size
        )
    } else if rep.intact() {
        format!(
            "intact: {} segment(s), {} entries, {} bytes checked",
            rep.segments_checked, rep.entries_checked, rep.bytes_checked
        )
    } else {
        format!(
            "NOT intact: {}",
            rep.problems
                .iter()
                .map(|x| format!("{} {}", x.code, x.message))
                .collect::<Vec<_>>()
                .join("; ")
        )
    };
    log.after_seal(
        if good { "INFO" } else { "ERROR" },
        &format!("verify: {verdict}"),
    );
    let _ = std::fs::remove_dir_all(&p.work);
    st.state = match code {
        0 => State::Complete,
        3 => State::CompleteWithProblems,
        _ => State::Failed,
    };
    st.phase = None;
    st.target = None;
    st.verify = Some(verdict.clone());
    st.exit_code = Some(code);
    st.finished_utc = Some(now_utc());
    st.updated_utc = now_utc();
    st.bytes_written = total;
    st.warnings = log.warnings;
    if !good {
        parse::never(&mut st);
        upload::never(&mut st);
    }
    let _ = write_status(&st, &p.status);
    if o.foreground {
        let files = p.files();
        print!("collection  {}", files[0].display());
        match files.last().and_then(|f| f.file_name()) {
            Some(last) if files.len() > 1 => {
                println!(" to {} ({} files)", last.to_string_lossy(), files.len())
            }
            _ => println!(),
        }
        println!("manifest    {} (sha256 {msha})", p.manifest.display());
        println!("files       {complete} complete, {partial} partial, {failed} failed");
        println!("verify      {verdict}");
    }
    // the collection's own result is final and written down before this
    let mut said = code;
    if let (true, Some(mut u)) = (good, uploader) {
        u.offer(&st.parts);
        let sha = st.manifest_file_sha256.as_ref().unwrap_or(&msha);
        if let Err(e) = u.offer_manifest(&p.manifest, sha) {
            log.after_seal("ERROR", &format!("the manifest is not sent: {e}"));
        }
        u.finish(&mut st, &p.status, &mut log);
        if o.foreground {
            println!("upload      {}", upload::outcome(&st));
        }
    }
    if good && o.parse {
        parse::Job {
            collection: &p.first,
            out: &p.timeline,
            status: &p.status,
            files: &manifest.files,
            priority: sel.priority,
            keep,
        }
        .run(&mut st, &mut log);
        if parse::missing(&st) {
            said = parse::NO_TIMELINE;
        }
        if let (true, Some(x)) = (o.foreground, &st.parse) {
            match &x.error {
                Some(e) => println!("timeline    NOT made: {e}"),
                None => println!(
                    "timeline    {} ({})",
                    p.timeline.display(),
                    x.said.as_deref().unwrap_or_default()
                ),
            }
        }
    }
    if good && upload::missing(&st) {
        said = upload::NOT_SENT;
    }
    if o.cleanup {
        if matches!(code, 0 | 3) && upload::missing(&st) {
            log.after_seal(
                "WARN",
                "--cleanup: pounce and the file with the upload link are kept, because pounce send has to go on with the upload",
            );
        } else if matches!(code, 0 | 3) {
            let mut o = o.clone();
            upload::note_files(&mut o);
            let o = &o;
            if !cleanup::tools(o, Some(log)) {
                st.notes
                    .push("--cleanup did not remove everything it should: see the log".into());
                let _ = write_status(&st, &p.status);
            }
        } else {
            log.after_seal(
                "WARN",
                "--cleanup: pounce is kept, because the run did not succeed",
            );
        }
    }
    said
}

/// The most cores a priority run compresses with: more would mostly wait
/// for the disk.
const MOST_THREADS: usize = 8;

/// How long the run waits at its end for a time server that has not
/// answered yet.
const CLOCK_WAIT: Duration = Duration::from_secs(5);

/// Some ways to fetch a file stop at 4 GB, and a run that is over cannot be
/// cut into parts any more.
fn too_large(total: u64, parts: Option<u64>) -> Option<String> {
    (parts.is_none() && total > 4_000_000_000).then(|| {
        format!(
            "the collection is one file of {}: if it cannot be fetched because of its size, collect again with --part-size, which cuts it into files of 1 GiB",
            reserve::size(total)
        )
    })
}

fn clock_line(c: &Clock) -> String {
    let mut l = match c.utc_offset_minutes {
        Some(m) => format!(
            "clock: local time is UTC{}{:02}:{:02}",
            if m < 0 { '-' } else { '+' },
            m.abs() / 60,
            m.abs() % 60
        ),
        None => "clock: the offset of local time is not known".into(),
    };
    if let Some(z) = &c.time_zone {
        l.push_str(&format!(" ({z})"));
    }
    if let Some(b) = &c.boot_utc {
        l.push_str(&format!(", started {b}"));
    }
    if !c.sources.is_empty() {
        l.push_str(&format!("; {}", c.sources.join("; ")));
    }
    l
}

fn set_phase(st: &mut Status, p: &Paths, phase: &str) {
    st.phase = Some(phase.into());
    st.target = None;
    st.file = None;
    st.updated_utc = now_utc();
    let _ = write_status(st, &p.status);
}

/// Run a part of the collection so that a fault in it still ends the run in
/// order: with its snapshot removed and its status saying what happened.
fn whole(f: impl FnOnce() -> Result<(), Fatal>) -> Result<(), Fatal> {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or_else(|_| {
        Err(Fatal(std::io::Error::other(
            "a fault in pounce (see standard error, with --foreground)",
        )))
    })
}

/// End a run that cannot go on: it was stopped, or its collection cannot be
/// written. What it finished stays, listed in the status file.
fn broken(st: &mut Status, p: &Paths, log: &mut Log, w: &mut CollectionWriter, f: &Fatal) -> i32 {
    let _ = w.sync();
    st.segments = w.segments().to_vec();
    st.parts = w.parts();
    let (state, msg) = if is_stopped(&f.0) {
        (State::Interrupted, f.0.to_string())
    } else {
        (
            State::Failed,
            format!("writing the collection failed: {}", f.0),
        )
    };
    log.error(&msg);
    log.info(&format!(
        "the run ends here, unfinished: {} segment(s) are whole and listed in the status file",
        st.segments.len()
    ));
    st.warnings = log.warnings;
    // the disk may be full of the segment that was not finished, and then
    // not even this can be written: that segment is of no use, so it goes
    if write_status(st, &p.status).is_err() {
        if w.cut() {
            log.warn(
                "the unfinished end of the collection was cut off, after the last segment that is whole, to make room for this and the status",
            );
        }
        st.parts = w.parts();
    }
    end_early(st, p, state, &msg)
}

/// Whether the collection sits on the volume it was taken from.
#[cfg(not(target_os = "linux"))]
fn on_collected_volume(collection: &Path, volume: &str) -> bool {
    collection
        .to_string_lossy()
        .to_ascii_uppercase()
        .starts_with(&volume.to_ascii_uppercase())
}
#[cfg(target_os = "linux")]
fn on_collected_volume(collection: &Path, volume: &str) -> bool {
    use std::os::unix::fs::MetadataExt;
    let dev = |p: &Path| std::fs::metadata(p).map(|m| m.dev()).ok();
    dev(collection).is_some() && dev(collection) == dev(Path::new(volume))
}

fn fail_early(st: &mut Status, p: &Paths, msg: &str) -> i32 {
    end_early(st, p, State::Failed, msg)
}

fn end_early(st: &mut Status, p: &Paths, state: State, msg: &str) -> i32 {
    eprintln!("pounce: {msg}");
    st.state = state;
    st.error = Some(msg.into());
    st.exit_code = Some(1);
    parse::never(st);
    upload::never(st);
    st.updated_utc = now_utc();
    st.finished_utc = Some(st.updated_utc.clone());
    // first, so that the status can be written when the disk was full
    let _ = std::fs::remove_dir_all(&p.work);
    let _ = write_status(st, &p.status);
    1
}
