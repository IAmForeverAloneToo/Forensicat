//! One collection run: the detached launch, the log and status file, the
//! engine, the manifest and the final verify.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use forensicat_core::manifest::{
    Collector, Compression, FileStatus, FreeSpace, Host, Manifest, Setting, TargetStatus, FORMAT,
    FORMAT_VERSION,
};
use forensicat_core::status::{State, Status, STATUS_FORMAT};
use forensicat_core::targets::List;
use forensicat_core::writer::{
    sha256_bytes, sha256_file, Codec, CollectionWriter, DEFAULT_SEGMENT_TARGET,
};
use serde_json::json;

use crate::engine::{before_snapshot, sensitive_selected, write_status, Engine, Fatal, Selection};
use crate::log::{now_utc, Log};
use crate::memory::Level;
use crate::os;
use crate::source::{NoFiles, Source};
use crate::windows::{self, Opened};
use crate::{exe_dir, load_targets, os_of, parse_opts, selection, usage_err, Opts, Os, VERSION};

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
    collection: PathBuf,
    manifest: PathBuf,
    status: PathBuf,
    log: PathBuf,
    work: PathBuf,
}

fn paths(out: &Path, name: &str, codec: Codec) -> Paths {
    Paths {
        collection: out.join(format!("{name}{}", codec.extension())),
        manifest: out.join(format!("{name}.manifest.json")),
        status: out.join(format!("{name}.status.json")),
        log: out.join(format!("{name}.log")),
        work: out.join(format!("{name}.work")),
    }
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
    let o = match parse_opts(args) {
        Ok(o) => o,
        Err(e) => return usage_err(&e),
    };
    if let Some(p) = o.positional.first() {
        return usage_err(&format!("unexpected argument {p:?}"));
    }
    let (list, target_notes, targets_sha) = match load_targets(&o) {
        Ok(x) => x,
        Err(e) => return usage_err(&e),
    };
    let sel = match selection(&o, &list.targets) {
        Ok(s) => s,
        Err(e) => return usage_err(&e),
    };
    let live = o.source.is_none();
    if !live || os_of(&o) == Os::Linux {
        if let Some(n) = o.memory.first() {
            return usage_err(&format!(
                "{n} is for collecting a running Windows host: memory is taken from nothing else"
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
        if !s.exists() {
            return usage_err(&format!("--source {}: not found", s.display()));
        }
    }
    let linux = os_of(&o) == Os::Linux;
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
    #[cfg(target_os = "linux")]
    crate::linux::private_output();
    let out = o.out.clone().unwrap_or_else(exe_dir);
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
    let p = paths(&out, &name, codec);
    let child = o.run_id.is_some();
    if !child {
        for f in [&p.collection, &p.manifest, &p.status, &p.log, &p.work] {
            if f.exists() {
                eprintln!("pounce: {} already exists; not overwriting it", f.display());
                return 1;
            }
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
        );
    }
    launch(args, &name, &p)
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
        pid: None,
        phase: None,
        target: None,
        started_utc: now.clone(),
        updated_utc: now,
        finished_utc: None,
        file: None,
        files_stored: 0,
        files_partial: 0,
        files_failed: 0,
        bytes_read: 0,
        bytes_written: 0,
        warnings: 0,
        collection_file: p.collection.to_string_lossy().into_owned(),
        manifest_file: p.manifest.to_string_lossy().into_owned(),
        log_file: p.log.to_string_lossy().into_owned(),
        manifest_sha256: None,
        verify: None,
        exit_code: None,
        error: None,
        segments: Vec::new(),
        notes: Vec::new(),
    }
}

/// How the launcher detached the collector, passed to it in its environment.
const DETACH_NOTE_ENV: &str = "POUNCE_DETACH_NOTE";

/// Start a detached copy of this program and report where to look.
fn launch(args: &[String], name: &str, p: &Paths) -> i32 {
    let st = new_status(name, p, State::Starting);
    if let Err(e) = write_status(&st, &p.status) {
        eprintln!("pounce: cannot write {}: {e}", p.status.display());
        return 1;
    }
    let exe = match std::env::current_exe() {
        Ok(e) => e,
        Err(e) => {
            eprintln!("pounce: cannot find this program's path: {e}");
            return 1;
        }
    };
    let mut child_args: Vec<String> = args.to_vec();
    if child_args.first().map(String::as_str) == Some("collect") {
        child_args.remove(0);
    }
    child_args.push("--run-id".into());
    child_args.push(name.into());
    // The child owns the status file from its first write, so how it was
    // detached reaches it in its environment rather than through the file
    // (a launcher write after the spawn would race the child's).
    let spawn = |flags: u32, note: &str| {
        let mut c = std::process::Command::new(&exe);
        c.args(&child_args)
            .env(DETACH_NOTE_ENV, note)
            .stdin(std::process::Stdio::null())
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
    let child = match spawn(
        base | CREATE_BREAKAWAY_FROM_JOB,
        if cfg!(windows) {
            "detached: own process group, no console, broken away from any job object"
        } else {
            "detached: own session, no terminal"
        },
    ) {
        Ok(c) => c,
        Err(e1) if cfg!(windows) => match spawn(
            base,
            &format!(
                "detached without leaving the launcher's job object (breakaway refused: {e1}); if the \
                 live response tool ends its job when the command returns, this run ends with it"
            ),
        ) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("pounce: cannot start the detached collector: {e}");
                return 1;
            }
        },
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
) -> i32 {
    let started = now_utc();
    let linux = os_of(o) == Os::Linux;
    #[cfg(target_os = "linux")]
    let session = o.run_id.is_some().then(crate::linux::leave_session);
    let mut st = Status::read(&p.status).unwrap_or_else(|_| new_status(name, p, State::Running));
    st.state = State::Running;
    st.pid = Some(std::process::id());
    st.started_utc = started.clone();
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
        std::env::args().skip(1).collect::<Vec<_>>().join(" ")
    ));
    #[cfg(target_os = "linux")]
    if let Some(Err(e)) = session {
        log.warn(&format!(
            "still in the launcher's session ({e}): this run may end with it"
        ));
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
    let free_before = os::free_space(p.collection.parent().unwrap_or(Path::new(".")));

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
        crate::linux::prepare_live(&mut log);
        if !linux {
            windows::prepare_live(&mut log);
        }
    }
    if live && linux && !os::is_elevated() {
        let w = "not run as root: files and processes of other users are out of reach, and are reported as failed";
        log.warn(w);
        warnings.push(w.into());
    }
    if live && !linux {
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
    let with_memory = live && !linux && (sel.memory.level >= Level::Targeted || sel.lsass);
    #[cfg(windows)]
    let live_data = live.then(|| {
        windows::live::Live::capture(
            &crate::engine::live_lists(&list.targets, sel),
            with_memory,
            &mut log,
        )
    });
    #[cfg(target_os = "linux")]
    let mut live_data = (live && linux).then(|| {
        crate::linux::live::Live::capture(
            &crate::engine::live_lists(&list.targets, sel),
            sel.sensitive,
            &mut log,
        )
    });
    if let Err(e) = std::fs::create_dir_all(&p.work) {
        return fail_early(
            &mut st,
            p,
            &format!("cannot create {}: {e}", p.work.display()),
        );
    }

    // ---------------------------------------------------------- the engine
    let codec = codec_of(o);
    let seg_target = o.segment_target.unwrap_or(DEFAULT_SEGMENT_TARGET);
    let writer = match CollectionWriter::create(&p.collection, codec, seg_target) {
        Ok(w) => w,
        Err(e) => {
            return fail_early(
                &mut st,
                p,
                &format!("cannot create {}: {e}", p.collection.display()),
            );
        }
    };
    let before = windows::host_before(&volume);
    let mut engine = Engine::new(&NoFiles, &before, writer, p.work.clone(), &mut log);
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
    if with_memory {
        engine.status = Some((st, p.status.clone()));
        let r = engine.run_some(&list.targets, sel, &before_snapshot);
        st = engine.status.take().map(|(s, _)| s).expect("status kept");
        if let Err(Fatal(e)) = r {
            let msg = format!("writing the collection failed: {e}");
            engine.log.error(&msg);
            return fail_early(&mut st, p, &msg);
        }
    }

    // ---------------------------------------------------------- the source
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
        None => windows::open_live(o.no_vss, &volume, &mut st, &p.status, engine.log),
        Some(s) => match windows::open_given(s, &volume, engine.log) {
            Ok(x) => x,
            Err(e) => {
                // nothing is in it yet
                drop(engine);
                let _ = std::fs::remove_file(&p.collection);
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
    #[cfg(target_os = "linux")]
    let (host, linux_host) = match &linux_src {
        Some(l) => {
            let (ctx, h, notes) = crate::linux::host_ctx(l, engine.log);
            warnings.extend(notes);
            (ctx, Some(h))
        }
        None => (windows::host_ctx(src, live, &volume, engine.log), None),
    };
    #[cfg(not(target_os = "linux"))]
    let host = windows::host_ctx(src, live, &volume, engine.log);
    engine.log.info(&format!(
        "{} user profile(s): {}",
        host.users.len(),
        host.users
            .iter()
            .map(|u| u.name.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    ));

    // ---------------------------------------------------------- collect
    engine.look_at(src, &host);
    #[cfg(target_os = "linux")]
    {
        engine.linux = linux_src.as_ref().zip(linux_host.as_ref());
        if let (Some(mut l), Some((src, h))) = (live_data.take(), engine.linux) {
            l.places = crate::linux::container_places(src, h, &host.users);
            engine.live = Some(Box::new(l));
        }
    }
    engine.raw = ntfs.as_ref();
    engine.raw_note = raw_note;
    engine.raw_error = raw_error;
    engine.status = Some((st, p.status.clone()));
    if let Some(l) = &mut engine.live {
        l.own_shadow(shadow_id.as_deref());
    }
    let result = engine.run_all(&list.targets, sel);
    let Engine {
        w,
        files,
        sensitive_files,
        links,
        targets: tres,
        phases,
        status,
        warnings: more,
        ..
    } = engine;
    warnings.extend(more);
    let mut st = status.map(|(s, _)| s).expect("status kept");
    windows::remove_snapshot(&mut shadow_id, &mut snapshots, &mut log);
    if let Err(fatal) = result {
        log.error(&format!("writing the collection failed: {}", fatal.0));
        st.state = State::Failed;
        st.error = Some(format!("writing the collection failed: {}", fatal.0));
        st.finished_utc = Some(now_utc());
        st.exit_code = Some(1);
        let _ = write_status(&st, &p.status);
        let _ = std::fs::remove_dir_all(&p.work);
        return 1;
    }
    let free_after = os::free_space(p.collection.parent().unwrap_or(Path::new(".")));

    // ---------------------------------------------------------- manifest
    let finished = now_utc();
    let mut settings = BTreeMap::new();
    let set = |m: &mut BTreeMap<String, Setting>, k: &str, v: serde_json::Value, given: bool| {
        m.insert(
            k.into(),
            Setting {
                value: v,
                source: if given { "flag" } else { "default" }.into(),
            },
        );
    };
    set(
        &mut settings,
        "profile",
        json!(sel.profile),
        o.profile.is_some(),
    );
    set(
        &mut settings,
        "compression",
        json!(codec.method()),
        o.compression.is_some(),
    );
    set(
        &mut settings,
        "sensitive",
        json!(if sel.sensitive { "include" } else { "exclude" }),
        o.sensitive.is_some(),
    );
    set(
        &mut settings,
        "include",
        json!(o.includes),
        !o.includes.is_empty(),
    );
    if live && !linux {
        settings.insert(
            "memory".into(),
            Setting {
                value: json!(sel.memory.level.name()),
                source: sel.memory.source.into(),
            },
        );
        let tool = sel.memory.tool.as_ref();
        settings.insert(
            "memory_tool".into(),
            Setting {
                value: json!(tool.map(|t| t.path().to_string_lossy().into_owned())),
                source: match (tool.is_some(), o.memory.tool.is_some()) {
                    (_, true) => "flag",
                    (true, false) => "detected",
                    (false, false) => "default",
                }
                .into(),
            },
        );
        set(&mut settings, "lsass", json!(sel.lsass), sel.lsass);
    }
    set(&mut settings, "skip", json!(o.skips), !o.skips.is_empty());
    set(
        &mut settings,
        "out",
        json!(p
            .collection
            .parent()
            .map(|x| x.to_string_lossy().into_owned())),
        o.out.is_some(),
    );
    if !linux {
        set(&mut settings, "vss", json!(!o.no_vss && live), o.no_vss);
    }
    set(&mut settings, "os", json!(os_of(o).name()), o.os.is_some());
    set(
        &mut settings,
        "source",
        json!(o.source.as_ref().map(|s| s.to_string_lossy().into_owned())),
        o.source.is_some(),
    );
    set(
        &mut settings,
        "targets",
        json!({"file": o.targets.as_ref().map(|s| s.to_string_lossy().into_owned()), "sha256": targets_sha}),
        o.targets.is_some(),
    );
    set(
        &mut settings,
        "segment_target_bytes",
        json!(seg_target),
        o.segment_target.is_some(),
    );
    set(
        &mut settings,
        "detached",
        json!(o.run_id.is_some()),
        o.foreground,
    );
    if live && on_collected_volume(&p.collection, &volume) {
        warnings.push(format!(
            "the collection was written to {volume}, the volume it was collected from: its writes can overwrite deleted data there"
        ));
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
            threads: 1,
            segment_target_bytes: seg_target,
        },
        file_name: p
            .collection
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned(),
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
        warnings,
    };
    let log_text = log.text.clone();
    let mbytes = match w.finish(&log_text, |segs, fin| {
        let mut m = manifest.clone();
        m.segments = segs.to_vec();
        m.final_segment_offset = fin;
        m.to_bytes()
    }) {
        Ok(b) => b,
        Err(e) => {
            log.after_seal("ERROR", &format!("finishing the collection failed: {e}"));
            st.state = State::Failed;
            st.error = Some(format!("finishing the collection failed: {e}"));
            st.exit_code = Some(1);
            st.finished_utc = Some(now_utc());
            let _ = write_status(&st, &p.status);
            let _ = std::fs::remove_dir_all(&p.work);
            return 1;
        }
    };
    let msha = sha256_bytes(&mbytes);
    if let Err(e) = std::fs::write(&p.manifest, &mbytes) {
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
    let rep = forensicat_core::verify::verify(&p.collection, Some(&msha));
    let code = rep.exit_code();
    let verdict = if rep.intact() {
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
        if rep.intact() { "INFO" } else { "ERROR" },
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
    st.manifest_sha256 = Some(msha.clone());
    st.verify = Some(verdict.clone());
    st.exit_code = Some(code);
    st.finished_utc = Some(now_utc());
    st.updated_utc = now_utc();
    st.bytes_written = std::fs::metadata(&p.collection)
        .map(|m| m.len())
        .unwrap_or(0);
    st.warnings = log.warnings;
    if let Ok(m) = serde_json::from_slice::<Manifest>(&mbytes) {
        st.segments = m.segments;
    }
    let _ = write_status(&st, &p.status);
    if o.foreground {
        println!("collection  {}", p.collection.display());
        println!("manifest    {} (sha256 {msha})", p.manifest.display());
        println!("files       {complete} complete, {partial} partial, {failed} failed");
        println!("verify      {verdict}");
    }
    code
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
    eprintln!("pounce: {msg}");
    st.state = State::Failed;
    st.error = Some(msg.into());
    st.exit_code = Some(1);
    st.finished_utc = Some(now_utc());
    let _ = write_status(st, &p.status);
    let _ = std::fs::remove_dir_all(&p.work);
    1
}
