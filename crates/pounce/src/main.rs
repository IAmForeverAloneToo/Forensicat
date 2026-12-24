//! pounce: the Forensicat collector. See docs/pounce.md.

mod command;
mod engine;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(any(windows, target_os = "linux"))]
mod live;
mod log;
#[cfg_attr(not(windows), allow(dead_code))]
mod memory;
mod os;
#[cfg(any(windows, test))]
mod pe_version;
mod run;
mod source;
mod windows;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use forensicat_core::manifest::{FORMAT, FORMAT_VERSION};
use forensicat_core::status::{State, Status};
use forensicat_core::targets::{self, Target};
use forensicat_core::writer::sha256_bytes;

use engine::{decide, Decision, Selection};

const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The Linux target list, compiled into every build so that `pounce targets
/// --os linux` works anywhere.
const LINUX_TARGETS: &str = include_str!("../targets/linux.yaml");

const USAGE: &str = "pounce: the Forensicat collector (Windows, Linux)

USAGE
  pounce [collect] [options]       collect this host (as administrator, SYSTEM or
                                   root; without root, a Linux run takes what it can)
  pounce status [file-or-folder]   show a run's status file
  pounce verify <collection>       check a collection against its manifest
  pounce targets [options]         list the targets and whether a run would take them
  pounce selftest-vss [--out DIR]  Windows: snapshot, raw NTFS and file API reads agree

COLLECT OPTIONS
  --profile quick|standard|full    what to take (default: standard)
  --out <dir>                      where the collection goes (default: beside pounce)
  --sensitive include|exclude      private keys, cloud tokens, credential files and DPAPI
                                   material: exclude (default) records each file's path,
                                   owner, size, times and SHA-256; include takes contents
  --compression zstd|xz            zstd (default, level 3) or xz (preset 9, extreme)
  --case <id>, --operator <name>   recorded in the manifest and the custody log
  --include <name>                 add an opt-in target group (Windows: search_index,
                                   browser_cache, recall_images; and pagefile, hiberfil,
                                   swapfile, crash_dumps, which the full profile takes)
  --skip <name>                    leave out a group (Windows: windows_old,
                                   credential_hives, live_data: process, socket
                                   and other live lists; Linux: filesystem_walk,
                                   web_content, containers, live_data,
                                   commands, package_checks)
  --memory none|triage|targeted|full
                                   Windows: none; the live lists; and dumps of the
                                   processes the target list's rules pick; and an image of
                                   the physical memory. Default: the profile's (quick
                                   triage, standard targeted, full full), or full when one
                                   go-winpmem is beside pounce
  --memory-tool <exe>              Windows: take the image with this program (implies
                                   --memory full); go-winpmem needs nothing more
  --memory-tool-args \"<args>\"       its switches, {out} standing for the image's path
  --memory-tool-sha256 <hash>      do not run it unless it has this SHA-256
  --lsass                          Windows: dump lsass.exe too (it holds the credentials of
                                   whoever is signed in; never taken otherwise)
  --targets <file.yaml>            add or replace targets (same keys as the built-in list)
  --foreground                     run in this process instead of detaching
  --no-vss                         Windows: read the live volume, no snapshot (locked files fail;
                                   hives fall back to reg save)
  --source <dir|ntfs-image>        read a copied tree or an NTFS image instead of this
                                   host (no commands, no snapshot); for tests
  --os windows|linux               what --source holds (default: worked out from it),
                                   or whose list `pounce targets` shows
  --volume <X:>                    Windows: the drive letter recorded for --source
                                   (default C:)

Without --foreground, pounce starts a detached copy of itself, prints the run ID and
the status file, and exits. Exit codes: 0 complete, 3 complete with partial or failed
files or targets (named in the manifest), 2 the collection does not verify, 1 the run stopped
on an error, 64 usage.";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = match args.first().map(String::as_str) {
        Some("-h" | "--help" | "help") => {
            println!("{USAGE}");
            0
        }
        Some("-V" | "--version") => {
            println!("pounce {VERSION} (collection format {FORMAT} {FORMAT_VERSION})");
            0
        }
        Some("status") => cmd_status(&args[1..]),
        Some("verify") => cmd_verify(&args[1..]),
        Some("targets") => cmd_targets(&args[1..]),
        #[cfg(windows)]
        Some("selftest-vss") => windows::selftest::cmd_selftest_vss(&args[1..]),
        #[cfg(not(windows))]
        Some("selftest-vss") => usage_err("selftest-vss runs on Windows only"),
        // one process, dumped by a copy of pounce that may die of it
        #[cfg(windows)]
        Some("dump-process") => windows::memory::cmd_dump_process(&args[1..]),
        Some("collect") => run::cmd_collect(&args[1..]),
        _ => run::cmd_collect(&args),
    };
    ExitCode::from(code.clamp(0, 255) as u8)
}

fn usage_err(msg: &str) -> i32 {
    eprintln!("pounce: {msg}\n\nRun pounce --help for the options.");
    64
}

// ------------------------------------------------------------------ options

/// The system a run collects from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Os {
    Windows,
    Linux,
}

impl Os {
    fn name(self) -> &'static str {
        match self {
            Os::Windows => "windows",
            Os::Linux => "linux",
        }
    }
}

#[derive(Debug, Default, Clone)]
struct Opts {
    profile: Option<String>,
    out: Option<PathBuf>,
    sensitive: Option<bool>,
    compression: Option<String>,
    case: Option<String>,
    operator: Option<String>,
    includes: BTreeSet<String>,
    skips: BTreeSet<String>,
    targets: Option<PathBuf>,
    foreground: bool,
    no_vss: bool,
    source: Option<PathBuf>,
    volume: Option<String>,
    os: Option<Os>,
    run_id: Option<String>,
    segment_target: Option<u64>,
    memory: memory::Asked,
    positional: Vec<String>,
    manifest_sha256: Option<String>,
}

fn parse_opts(args: &[String]) -> Result<Opts, String> {
    let mut o = Opts::default();
    let mut i = 0;
    let val = |i: &mut usize, name: &str| -> Result<String, String> {
        *i += 1;
        args.get(*i)
            .cloned()
            .ok_or_else(|| format!("{name} needs a value"))
    };
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "--profile" => {
                let v = val(&mut i, a)?;
                if !targets::PROFILES.contains(&v.as_str()) {
                    return Err(format!("--profile {v}: use quick, standard or full"));
                }
                o.profile = Some(v);
            }
            "--out" => o.out = Some(PathBuf::from(val(&mut i, a)?)),
            "--sensitive" => {
                o.sensitive = Some(match val(&mut i, a)?.as_str() {
                    "include" => true,
                    "exclude" => false,
                    v => return Err(format!("--sensitive {v}: use include or exclude")),
                })
            }
            "--compression" => {
                let v = val(&mut i, a)?;
                if v != "zstd" && v != "xz" {
                    return Err(format!("--compression {v}: use zstd or xz"));
                }
                o.compression = Some(v);
            }
            "--case" => o.case = Some(val(&mut i, a)?),
            "--operator" => o.operator = Some(val(&mut i, a)?),
            "--include" => {
                o.includes.insert(val(&mut i, a)?);
            }
            "--skip" => {
                o.skips.insert(val(&mut i, a)?);
            }
            "--memory" => {
                let v = val(&mut i, a)?;
                o.memory.level =
                    Some(memory::Level::from_name(&v).ok_or_else(|| {
                        format!("--memory {v}: use none, triage, targeted or full")
                    })?);
            }
            "--memory-tool" => o.memory.tool = Some(PathBuf::from(val(&mut i, a)?)),
            "--memory-tool-args" => o.memory.args = Some(val(&mut i, a)?),
            "--memory-tool-sha256" => o.memory.sha256 = Some(val(&mut i, a)?),
            "--lsass" => o.memory.lsass = true,
            "--targets" => o.targets = Some(PathBuf::from(val(&mut i, a)?)),
            "--foreground" => o.foreground = true,
            "--no-vss" => o.no_vss = true,
            "--source" => o.source = Some(PathBuf::from(val(&mut i, a)?)),
            "--volume" => {
                let v = val(&mut i, a)?;
                if v.len() != 2 || !v.ends_with(':') || !v.as_bytes()[0].is_ascii_alphabetic() {
                    return Err(format!(
                        "--volume {v}: give a drive letter and colon, like C:"
                    ));
                }
                o.volume = Some(v.to_ascii_uppercase());
            }
            "--os" => {
                o.os = Some(match val(&mut i, a)?.as_str() {
                    "windows" => Os::Windows,
                    "linux" => Os::Linux,
                    v => return Err(format!("--os {v}: use windows or linux")),
                })
            }
            "--run-id" => o.run_id = Some(val(&mut i, a)?),
            "--segment-size" => {
                let v = val(&mut i, a)?;
                o.segment_target = Some(
                    targets::parse_size(&v)
                        .ok_or_else(|| format!("--segment-size {v}: not a size"))?,
                );
            }
            "--manifest-sha256" => o.manifest_sha256 = Some(val(&mut i, a)?),
            _ if a.starts_with('-') => return Err(format!("unknown option {a}")),
            _ => o.positional.push(a.to_string()),
        }
        i += 1;
    }
    Ok(o)
}

fn exe_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from("."))
}

/// Which system's targets apply: `--os`, else what `--source` looks like,
/// else the system this build is for.
fn os_of(o: &Opts) -> Os {
    if let Some(os) = o.os {
        return os;
    }
    match &o.source {
        #[cfg(target_os = "linux")]
        Some(s) if s.is_dir() && linux::looks_like_linux(s) => Os::Linux,
        Some(_) => Os::Windows,
        None if cfg!(target_os = "linux") => Os::Linux,
        None => Os::Windows,
    }
}

/// The target list, the notes from merging --targets, the file's SHA-256.
type Loaded = (targets::List, Vec<String>, Option<String>);

fn load_targets(o: &Opts) -> Result<Loaded, String> {
    let text = match os_of(o) {
        Os::Windows => windows::TARGETS,
        Os::Linux => LINUX_TARGETS,
    };
    let base = targets::parse_list(text).map_err(|e| format!("built-in target list: {e}"))?;
    let Some(p) = &o.targets else {
        return Ok((base, Vec::new(), None));
    };
    let text = std::fs::read_to_string(p).map_err(|e| format!("--targets {}: {e}", p.display()))?;
    let extra =
        targets::parse_list(&text).map_err(|e| format!("--targets {}: {e}", p.display()))?;
    let (merged, notes) = targets::merge(base.targets, extra.targets);
    // the file's rules first: the first that matches a path decides
    let secrets = extra.secrets.into_iter().chain(base.secrets).collect();
    let list = targets::List {
        targets: merged,
        secrets,
    };
    Ok((list, notes, Some(sha256_bytes(text.as_bytes()))))
}

/// What the run does about memory. Only a run on a live Windows host takes
/// any, and only there is a tool beside pounce looked for.
fn memory_plan(o: &Opts, profile: &str) -> Result<memory::Plan, String> {
    let dir = exe_dir();
    let mut beside = Vec::new();
    if cfg!(windows) && o.source.is_none() && os_of(o) == Os::Windows {
        beside = std::fs::read_dir(&dir)
            .map(|d| {
                d.flatten()
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_default();
        beside.sort();
    }
    memory::plan(&o.memory, profile, &dir, &beside)
}

fn selection(o: &Opts, list: &[Target]) -> Result<Selection, String> {
    let opt_ins: BTreeSet<&str> = list.iter().filter_map(|t| t.opt_in.as_deref()).collect();
    let skippable: BTreeSet<&str> = list
        .iter()
        .flat_map(|t| t.skip_option.iter().map(String::as_str))
        .collect();
    for i in &o.includes {
        if !opt_ins.contains(i.as_str()) {
            return Err(format!(
                "--include {i}: the groups are {}",
                opt_ins.iter().copied().collect::<Vec<_>>().join(", ")
            ));
        }
    }
    for s in &o.skips {
        if !skippable.contains(s.as_str()) {
            return Err(format!(
                "--skip {s}: the groups are {}",
                skippable.iter().copied().collect::<Vec<_>>().join(", ")
            ));
        }
    }
    let profile = o.profile.clone().unwrap_or_else(|| "standard".into());
    Ok(Selection {
        memory: memory_plan(o, &profile)?,
        lsass: o.memory.lsass,
        profile,
        includes: o.includes.clone(),
        skips: o.skips.clone(),
        sensitive: o.sensitive.unwrap_or(false),
    })
}

// ------------------------------------------------------------------ status

fn find_status(arg: Option<&String>) -> Result<PathBuf, String> {
    let p = arg.map(PathBuf::from).unwrap_or_else(exe_dir);
    if p.is_file() {
        return Ok(p);
    }
    if !p.is_dir() {
        return Err(format!("{} not found", p.display()));
    }
    let mut best: Option<(std::time::SystemTime, PathBuf)> = None;
    for e in std::fs::read_dir(&p)
        .map_err(|e| format!("{}: {e}", p.display()))?
        .flatten()
    {
        let path = e.path();
        if path.to_string_lossy().ends_with(".status.json") {
            let t = e
                .metadata()
                .and_then(|m| m.modified())
                .unwrap_or(std::time::UNIX_EPOCH);
            if best.as_ref().is_none_or(|b| t > b.0) {
                best = Some((t, path));
            }
        }
    }
    best.map(|b| b.1)
        .ok_or_else(|| format!("no *.status.json in {}", p.display()))
}

fn cmd_status(args: &[String]) -> i32 {
    let o = match parse_opts(args) {
        Ok(o) => o,
        Err(e) => return usage_err(&e),
    };
    let path = match find_status(o.positional.first()) {
        Ok(p) => p,
        Err(e) => return usage_err(&e),
    };
    let st = match Status::read(&path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("pounce: {}: {e}", path.display());
            return 1;
        }
    };
    println!("{}", serde_json::to_string_pretty(&st).unwrap_or_default());
    let running = matches!(st.state, State::Starting | State::Running);
    if running {
        if let Some(pid) = st.pid {
            if os::pid_alive(pid) == Some(false) {
                println!(
                    "\ninterrupted: the collector (pid {pid}) is no longer running and the run did not finish; \
                     the {} segment(s) listed above were written whole",
                    st.segments.len()
                );
                return 1;
            }
        }
        println!(
            "\nrunning: phase {}, {} file(s) stored",
            st.phase.as_deref().unwrap_or("-"),
            st.files_stored
        );
        return 5;
    }
    match st.state {
        State::Complete => 0,
        State::CompleteWithProblems => 3,
        _ => 1,
    }
}

fn cmd_verify(args: &[String]) -> i32 {
    let o = match parse_opts(args) {
        Ok(o) => o,
        Err(e) => return usage_err(&e),
    };
    let Some(c) = o.positional.first() else {
        return usage_err("verify needs the collection file");
    };
    let rep = forensicat_core::verify::verify(Path::new(c), o.manifest_sha256.as_deref());
    println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
    rep.exit_code()
}

fn cmd_targets(args: &[String]) -> i32 {
    let o = match parse_opts(args) {
        Ok(o) => o,
        Err(e) => return usage_err(&e),
    };
    let (list, notes, _) = match load_targets(&o) {
        Ok(x) => x,
        Err(e) => return usage_err(&e),
    };
    let list = list.targets;
    let sel = match selection(&o, &list) {
        Ok(s) => s,
        Err(e) => return usage_err(&e),
    };
    // one write at the end, so a closed pipe (| head) ends the listing
    // quietly instead of panicking in println
    let mut text = String::new();
    for n in notes {
        text.push_str(&format!("# {n}\n"));
    }
    text.push_str(&format!(
        "# {}, profile {}{}; {} targets\n",
        os_of(&o).name(),
        sel.profile,
        if os_of(&o) == Os::Windows {
            format!(", memory {}", sel.memory.level.name())
        } else {
            String::new()
        },
        list.len()
    ));
    for t in &list {
        let (take, why) = match decide(t, &sel) {
            Decision::Run => ("take", String::new()),
            Decision::Record => (
                "record",
                "secrets recorded without their contents; --sensitive include takes them".into(),
            ),
            Decision::Skip(w) => ("skip", w),
        };
        text.push_str(&format!(
            "{take:<6}  {:<48} {:<16} {:<13} {}{}\n",
            t.id,
            t.phase,
            format!("{:?}", t.kind).to_lowercase(),
            t.profiles.join(","),
            if why.is_empty() {
                String::new()
            } else {
                format!("  ({why})")
            }
        ));
    }
    let _ = std::io::Write::write_all(&mut std::io::stdout().lock(), text.as_bytes());
    0
}
