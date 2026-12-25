//! pounce: the Forensicat collector. See docs/pounce.md.

// a library then, whose program part nothing calls
#![cfg_attr(fuzzing, allow(dead_code))]

mod cleanup;
mod clock;
mod command;
mod config;
mod engine;
#[cfg(fuzzing)]
pub mod fuzz;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(any(windows, target_os = "linux"))]
mod live;
mod log;
#[cfg_attr(not(windows), allow(dead_code))]
mod memory;
mod os;
mod parse;
#[cfg(any(windows, test, fuzzing))]
mod pe_version;
mod reserve;
mod run;
mod source;
mod stop;
mod upload;
mod windows;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use forensicat_core::crypt::{Identities, Recipients};
use forensicat_core::manifest::{FORMAT, FORMAT_VERSION};
use forensicat_core::status::{State, Status};
use forensicat_core::targets::{self, Target};
use forensicat_core::writer::{sha256_bytes, DEFAULT_PART, LEAST_PART};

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
  pounce verify <collection>       check a collection against its manifest (any file of
                                   it will do; --identity <key file> opens an encrypted
                                   one, --manifest-sha256 <hex> is what it should be)
  pounce send <collection> --upload <where>
                                   send a finished collection, or what is left of one
  pounce cleanup [run] [options]   remove what a run that was killed left on this host
  pounce targets [options]         list the targets and whether a run would take them
  pounce selftest-vss [--out DIR]  Windows: snapshot, raw NTFS and file API reads agree

COLLECT OPTIONS
  --profile quick|standard|full    what to take (default: standard)
  --out <dir>                      where the collection goes (default: beside pounce)
  --sensitive include|exclude      private keys, cloud tokens, credential files and DPAPI
                                   material: exclude (default) records each file's path,
                                   owner, size, times and SHA-256; include takes contents
  --compression zstd|xz            zstd (default, level 3) or xz (preset 9, extreme)
  --part-size [size]               cut the collection into files of at most this size
                                   (1GiB when no size is named; at least 1MiB); joined
                                   in order they are the collection
  --encrypt-to <public key>        encrypt it with age to this key (age1...; repeat for
                                   more); only the private key, which stays with you, opens
                                   it. The log and the status file are not encrypted
  --case <id>, --operator <name>   recorded in the manifest and the custody log
  --include <name>                 add an opt-in target group (Windows: search_index,
                                   browser_cache, recall_images, outlook_mail,
                                   screenshots, defender_quarantine, exchange_logs,
                                   pagefile, hiberfil, swapfile, crash_dumps); the full
                                   profile takes them all
  --skip <name>                    leave out a group (Windows: windows_old,
                                   credential_hives, other_volumes: the drives
                                   besides the system one, live_data: process, socket
                                   and other live lists; Linux: filesystem_walk,
                                   web_content, containers, live_data,
                                   commands, package_checks)
  --memory none|triage|targeted|full
                                   none; the live lists; and dumps of the processes the
                                   target list's rules pick; and an image of the physical
                                   memory. Default: the profile's (quick triage, standard
                                   targeted, full full). On Windows the image needs a tool,
                                   and one go-winpmem beside pounce makes full the default;
                                   on Linux pounce takes it itself
  --memory-tool <exe>              Windows: take the image with this program (implies
                                   --memory full); go-winpmem needs nothing more
  --memory-tool-args \"<args>\"       its switches, {out} standing for the image's path
  --memory-tool-sha256 <hash>      do not run it unless it has this SHA-256
  --lsass                          Windows: dump lsass.exe too (it holds the credentials of
                                   whoever is signed in; never taken otherwise)
  --priority, --low-impact         normal priority, all cores, the quick profile's targets first
                                   and slow ones (Windows.old, filesystem_walk) left out
                                   unless --include names them; or in the background on one
                                   core. Default: low impact; priority with --profile quick
  --min-free-space <size>          stop taking files when less than this is free where the
                                   collection goes (default 1GiB; 0 turns this off)
  --time-server <host[:port]>      ask this time server once how wrong the host's clock is
  --upload <where>                 send the collection to Azure, Google, Amazon S3 or any HTTPS
                                   address, and keep it here too. <where> is a file with a link
                                   in it that allows writing only, - for standard input, or the
                                   link itself (which this host's process list then shows).
                                   Parts go while the rest is still being collected. pounce
                                   send goes on with an upload that was cut off
  --bandwidth <size>               send at most this much a second (5MiB; default: no limit)
  --proxy <host:port>              send through this HTTP proxy (default: the one the
                                   environment or Windows names)
  --parse                          when the collection is finished, have the forensicat beside
                                   pounce make its timeline, in <name>.timeline. This needs far
                                   more disk and time on the host than collecting does. What
                                   becomes of it changes nothing about the collection
  --cleanup                        when the run has succeeded, delete pounce.toml, the memory
                                   tool, the target list, with --parse the parser, and pounce
                                   from pounce's folder
  --config <file>, --no-config     read this settings file, or none; by default pounce.toml
                                   beside pounce is read. An option wins over the file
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
  --source-volume <X:=dir|image>   Windows: what stands for another drive of the --source
                                   host; can be given more than once

CLEANUP OPTIONS
  pounce cleanup with nothing else looks at every run where runs go by default; name a folder, a
  status file or a collection for others. It keeps what was collected.
  --output                         delete the named run's collection, manifest, log and status
                                   file too, once the collection has been verified
  --force                          with --output: also when it does not verify
  --snapshot <id>                  delete this snapshot, which cleanup listed as uncertain
  --tools                          delete pounce and what it was given, as --cleanup does

Without --foreground, pounce starts a detached copy of itself, prints the run ID and
the status file, and exits. Exit codes: 0 complete, 3 complete with partial or failed
files or targets (named in the manifest), 2 the collection does not verify, 1 the run stopped
on an error or was stopped, 64 usage. verify: also 4, encrypted and only compared with the
hashes in the status file, for want of --identity. status: 5 still running. With --parse, a run and
its status: 6, the collection is finished and good but there is no timeline. With --upload, and of
send: 7, it is finished and good here, but not all of it is at the storage service. cleanup: 0 nothing is
left, 3 something is, 5 a run is still going.";

fn main() -> ExitCode {
    // before anything asks where Windows is, or loads a library
    #[cfg(windows)]
    windows::api::own_ground();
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
        Some("send") => upload::cmd_send(&args[1..]),
        Some("cleanup") => cleanup::cmd_cleanup(&args[1..]),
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
    // what it quotes can hold an upload link
    let msg = upload::link::hide_links(msg);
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
    /// Zero: one file.
    part_size: Option<u64>,
    encrypt_to: Vec<String>,
    case: Option<String>,
    operator: Option<String>,
    includes: BTreeSet<String>,
    skips: BTreeSet<String>,
    targets: Option<PathBuf>,
    foreground: bool,
    no_vss: bool,
    source: Option<PathBuf>,
    volume: Option<String>,
    /// `--source-volume`: a drive letter and the folder or image for it.
    source_volumes: Vec<(String, PathBuf)>,
    os: Option<Os>,
    run_id: Option<String>,
    segment_target: Option<u64>,
    memory: memory::Asked,
    positional: Vec<String>,
    manifest_sha256: Option<String>,
    /// `--priority` or `--low-impact`.
    priority: Option<bool>,
    min_free_space: Option<u64>,
    time_server: Option<String>,
    cleanup: bool,
    parse: bool,
    /// Links, files with links, or `-`.
    upload: Vec<String>,
    /// The files that the links came from, told to a detached copy.
    upload_files: Vec<PathBuf>,
    bandwidth: Option<u64>,
    proxy: Option<String>,
    /// For tests: how many seconds an upload goes on without progress.
    upload_patience: Option<u64>,
    config: Option<PathBuf>,
    no_config: bool,
    // of `pounce cleanup`
    output: bool,
    force: bool,
    tools: bool,
    snapshot: Option<String>,
    // of `pounce verify`
    identity: Vec<PathBuf>,
    /// The options given on the command line, by their settings key.
    given: BTreeSet<String>,
    /// The settings that come from the settings file, and which file.
    from_file: BTreeSet<&'static str>,
    used: Option<config::Used>,
    /// What the log should say of the settings.
    notes: Vec<String>,
}

impl Opts {
    /// Refuse an option of another command. `own` are the keys of this one's.
    fn only(&self, command: &str, own: &[&str]) -> Result<(), String> {
        match self.given.iter().find(|g| !own.contains(&g.as_str())) {
            Some(g) => Err(format!(
                "--{} is not an option of pounce {command}",
                g.replace('_', "-")
            )),
            None => Ok(()),
        }
    }
}

/// The options of `pounce cleanup` and `pounce verify`, which a collection
/// has no use for.
const NOT_FOR_A_RUN: &[&str] = &[
    "output",
    "force",
    "tools",
    "snapshot",
    "manifest_sha256",
    "identity",
];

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
        if let Some(n) = a.strip_prefix("--") {
            o.given.insert(match n {
                "priority" | "low-impact" => "pace".into(),
                n => n.replace('-', "_"),
            });
        }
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
            "--part-size" => {
                // the size can be left out
                let n = args.get(i + 1);
                let n = n.filter(|n| n.starts_with(|c: char| c.is_ascii_digit()));
                let size = match n {
                    None => DEFAULT_PART,
                    Some(v) => {
                        i += 1;
                        targets::parse_size(v).ok_or_else(|| {
                            format!("--part-size {v}: not a size (write 2GiB, 500MiB or bytes)")
                        })?
                    }
                };
                if size != 0 && size < LEAST_PART {
                    return Err(format!(
                        "--part-size {}: a part is at least 1 MiB (0: no parts)",
                        args[i]
                    ));
                }
                o.part_size = Some(size);
            }
            "--encrypt-to" => {
                o.encrypt_to.push(val(&mut i, a)?);
                Recipients::parse(&o.encrypt_to).map_err(|e| format!("--encrypt-to: {e}"))?;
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
            "--priority" | "--low-impact" => {
                let p = a == "--priority";
                if o.priority.is_some_and(|q| q != p) {
                    return Err("--priority and --low-impact exclude each other".into());
                }
                o.priority = Some(p);
            }
            "--min-free-space" => {
                let v = val(&mut i, a)?;
                o.min_free_space = Some(targets::parse_size(&v).ok_or_else(|| {
                    format!("--min-free-space {v}: not a size (write 2GiB, 500MiB or bytes)")
                })?);
            }
            "--time-server" => {
                let v = val(&mut i, a)?;
                clock::server(&v)?;
                o.time_server = Some(v);
            }
            "--cleanup" => o.cleanup = true,
            "--parse" => o.parse = true,
            "--upload" => o.upload.push(val(&mut i, a)?),
            "--upload-file" => o.upload_files.push(PathBuf::from(val(&mut i, a)?)),
            "--upload-patience" => {
                o.upload_patience = Some(
                    val(&mut i, a)?
                        .parse()
                        .map_err(|_| "--upload-patience: not a number of seconds")?,
                )
            }
            "--bandwidth" => {
                let v = val(&mut i, a)?;
                let n = v.strip_suffix("/s").unwrap_or(&v);
                o.bandwidth = Some(targets::parse_size(n).ok_or_else(|| {
                    format!("--bandwidth {v}: not a size (write 5MiB, 500KiB or bytes a second)")
                })?);
            }
            "--proxy" => {
                let v = val(&mut i, a)?;
                upload::proxy(&v)?;
                o.proxy = Some(v);
            }
            "--config" => o.config = Some(PathBuf::from(val(&mut i, a)?)),
            "--no-config" => o.no_config = true,
            "--output" => o.output = true,
            "--force" => o.force = true,
            "--tools" => o.tools = true,
            "--snapshot" => o.snapshot = Some(val(&mut i, a)?),
            "--targets" => o.targets = Some(PathBuf::from(val(&mut i, a)?)),
            "--foreground" => o.foreground = true,
            "--no-vss" => o.no_vss = true,
            "--source" => o.source = Some(PathBuf::from(val(&mut i, a)?)),
            "--volume" => o.volume = Some(drive_letter(a, &val(&mut i, a)?)?),
            "--source-volume" => {
                let v = val(&mut i, a)?;
                let (letter, path) = v.split_once('=').ok_or_else(|| {
                    format!(
                        "--source-volume {v}: give a drive and what stands for it, like D:=folder"
                    )
                })?;
                let letter = drive_letter(a, letter)?;
                if o.source_volumes.iter().any(|x| x.0 == letter) {
                    return Err(format!("--source-volume names {letter} twice"));
                }
                o.source_volumes.push((letter, PathBuf::from(path)));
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
            "--identity" => o.identity.push(PathBuf::from(val(&mut i, a)?)),
            "--manifest-sha256" => o.manifest_sha256 = Some(val(&mut i, a)?),
            _ if a.starts_with('-') => return Err(format!("unknown option {a}")),
            _ => o.positional.push(a.to_string()),
        }
        i += 1;
    }
    Ok(o)
}

fn drive_letter(option: &str, v: &str) -> Result<String, String> {
    if v.len() != 2 || !v.ends_with(':') || !v.as_bytes()[0].is_ascii_alphabetic() {
        return Err(format!(
            "{option} {v}: give a drive letter and colon, like C:"
        ));
    }
    Ok(v.to_ascii_uppercase())
}

fn pace_name(priority: bool) -> &'static str {
    if priority {
        "priority"
    } else {
        "low-impact"
    }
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
        // in the order of the phases, wherever a target stands in the list
        let (targets, _) = targets::merge(base.targets, Vec::new());
        let list = targets::List { targets, ..base };
        return Ok((list, Vec::new(), None));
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
        ..base
    };
    Ok((list, notes, Some(sha256_bytes(text.as_bytes()))))
}

/// What the run does about memory. Only a run on a live host takes any, and
/// only on Windows is a tool beside pounce looked for.
fn memory_plan(o: &Opts, profile: &str) -> Result<memory::Plan, String> {
    let from_file = |p: &memory::Plan| {
        p.source == "flag" && !o.given.contains("memory") && !o.given.contains("memory_tool")
    };
    if os_of(o) == Os::Linux {
        let mut p = memory::plan_linux(&o.memory, profile);
        if from_file(&p) {
            p.source = config::NAME;
        }
        return Ok(p);
    }
    let dir = exe_dir();
    let mut beside = Vec::new();
    let mut notes = Vec::new();
    if cfg!(windows) && o.source.is_none() && os_of(o) == Os::Windows {
        beside = std::fs::read_dir(&dir)
            .map(|d| {
                d.flatten()
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_default();
        beside.sort();
        // a tool nobody named runs as administrator because of its name and
        // place, so it must not be one that any user could have put there
        beside.retain(|n| {
            if !memory::is_winpmem(n) {
                return true;
            }
            match os::trusted(&dir.join(n)) {
                Ok(()) => true,
                Err(e) => {
                    notes.push(format!(
                        "{n} is beside pounce but not used: {e}. Name it with --memory-tool if it is yours"
                    ));
                    false
                }
            }
        });
    }
    match memory::plan(&o.memory, profile, &dir, &beside) {
        Ok(mut p) => {
            p.notes.extend(notes);
            if from_file(&p) {
                p.source = config::NAME;
            }
            Ok(p)
        }
        Err(e) if notes.is_empty() => Err(e),
        Err(e) => Err(format!("{e}. {}", notes.join("; "))),
    }
}

/// Take the groups of the other system's list out of what a settings file
/// asks for: one file can serve both.
fn drop_other_groups(o: &mut Opts, list: &[Target]) -> Result<(), String> {
    let other = match os_of(o) {
        Os::Windows => LINUX_TARGETS,
        Os::Linux => windows::TARGETS,
    };
    let other = targets::parse_list(other).map_err(|e| format!("built-in target list: {e}"))?;
    let has = |l: &[Target], g: &str| {
        l.iter()
            .any(|t| t.opt_in.iter().chain(&t.skip_option).any(|x| x == g))
    };
    let mut notes = Vec::new();
    for key in ["include", "skip"] {
        if !o.from_file.contains(key) {
            continue;
        }
        let set = if key == "include" {
            &mut o.includes
        } else {
            &mut o.skips
        };
        set.retain(|g| {
            let keep = has(list, g) || !has(&other.targets, g);
            if !keep {
                notes.push(format!(
                    "{key} {g} in the settings file is for the other system"
                ));
            }
            keep
        });
    }
    // an option wins over the file here too
    if o.given.contains("skip") && !o.given.contains("include") {
        o.includes = &o.includes - &o.skips;
    } else if o.given.contains("include") && !o.given.contains("skip") {
        o.skips = &o.skips - &o.includes;
    }
    o.notes.extend(notes);
    Ok(())
}

fn selection(o: &Opts, list: &[Target]) -> Result<Selection, String> {
    // a slow target is asked for by its group's name as well
    let opt_ins: BTreeSet<&str> = list
        .iter()
        .filter_map(|t| t.opt_in.as_deref().or(t.group().filter(|_| t.slow)))
        .collect();
    let skippable: BTreeSet<&str> = list
        .iter()
        .flat_map(|t| t.skip_option.iter().map(String::as_str))
        .collect();
    // say where a wrong name is, when it is not on the command line
    let place = |key: &str| {
        if o.from_file.contains(key) && !o.given.contains(key) {
            format!("in {}: {key}", config::NAME)
        } else {
            format!("--{key}")
        }
    };
    for i in &o.includes {
        if !opt_ins.contains(i.as_str()) {
            return Err(format!(
                "{} {i}: the groups are {}",
                place("include"),
                opt_ins.iter().copied().collect::<Vec<_>>().join(", ")
            ));
        }
    }
    for s in &o.skips {
        if !skippable.contains(s.as_str()) {
            return Err(format!(
                "{} {s}: the groups are {}",
                place("skip"),
                skippable.iter().copied().collect::<Vec<_>>().join(", ")
            ));
        }
    }
    if let Some(g) = o.includes.intersection(&o.skips).next() {
        return Err(format!("--include {g} and --skip {g} exclude each other"));
    }
    let profile = o.profile.clone().unwrap_or_else(|| "standard".into());
    let priority = o.priority.unwrap_or(profile == "quick");
    Ok(Selection {
        memory: memory_plan(o, &profile)?,
        lsass: o.memory.lsass,
        profile,
        includes: o.includes.clone(),
        skips: o.skips.clone(),
        sensitive: o.sensitive.unwrap_or(false),
        priority,
    })
}

// ------------------------------------------------------------------ status

/// Where runs write when nothing else is said: the settings file's `out`, or
/// pounce's own folder.
fn results_dir() -> PathBuf {
    let own = exe_dir();
    config::apply(&[], Opts::default(), &own)
        .ok()
        .and_then(|o| o.out)
        .filter(|p| p.is_dir())
        .unwrap_or(own)
}

fn find_status(arg: Option<&String>) -> Result<PathBuf, String> {
    let p = arg.map(PathBuf::from).unwrap_or_else(results_dir);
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
    let o = match parse_opts(args).and_then(|o| o.only("status", &[]).map(|()| o)) {
        Ok(o) => o,
        Err(e) => return usage_err(&e),
    };
    let path = match find_status(o.positional.first()) {
        Ok(p) => p,
        Err(e) => return usage_err(&e),
    };
    let mut st = match Status::read(&path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("pounce: {}: {e}", path.display());
            return 1;
        }
    };
    let now = cleanup::now(&st);
    // the collector cannot say this of itself once it is gone
    if let cleanup::Now::Gone(_) = now {
        st.state = State::Interrupted;
    }
    if let cleanup::Now::Gone(why) | cleanup::Now::Unfinished(why) = &now {
        parse::gone(&mut st, why);
        upload::gone(&mut st, why);
    }
    let mut text = serde_json::to_string_pretty(&st).unwrap_or_default();
    let code = match now {
        cleanup::Now::Finished | cleanup::Now::Unfinished(_) => match st.state {
            State::Complete | State::CompleteWithProblems if upload::missing(&st) => {
                text.push_str(&format!(
                    "\n\nthe collection is finished; its upload is {}. pounce send \"{}\" --upload <where> goes on with it",
                    upload::outcome(&st),
                    path.display()
                ));
                upload::NOT_SENT
            }
            State::Complete | State::CompleteWithProblems if parse::missing(&st) => {
                text.push_str(
                    "\n\nthe collection is finished; its timeline was not made (see parse)",
                );
                parse::NO_TIMELINE
            }
            State::Complete => 0,
            State::CompleteWithProblems => 3,
            _ => 1,
        },
        cleanup::Now::Running if !matches!(st.state, State::Starting | State::Running) => {
            let sending = st.upload.as_ref().is_some_and(|u| u.state.pending());
            text.push_str(&format!(
                "\n\nthe collection is finished and can be fetched; it is being {}",
                if sending {
                    "uploaded"
                } else {
                    "parsed: its timeline is being made"
                }
            ));
            5
        }
        cleanup::Now::Gone(why) => {
            text.push_str(&format!(
                "\n\ninterrupted: {why}; the {} segment(s) listed above were written whole (pounce verify checks them)",
                st.segments.len()
            ));
            1
        }
        cleanup::Now::Running | cleanup::Now::Unknown => {
            text.push_str(&format!(
                "\n\nrunning: phase {}, {} file(s) stored",
                st.phase.as_deref().unwrap_or("-"),
                st.files_stored
            ));
            5
        }
    };
    if cleanup::leaves(&path, &st) && code != 5 {
        text.push_str(&format!(
            "\n\nit left something on this host: pounce cleanup \"{}\" removes it",
            path.display()
        ));
    }
    println!("{text}");
    code
}

fn cmd_verify(args: &[String]) -> i32 {
    let own = &["manifest_sha256", "identity"];
    let o = match parse_opts(args).and_then(|o| o.only("verify", own).map(|()| o)) {
        Ok(o) => o,
        Err(e) => return usage_err(&e),
    };
    let Some(c) = o.positional.first() else {
        return usage_err("verify needs the collection file");
    };
    let ids = match Identities::read_all(&o.identity) {
        Ok(i) => i,
        Err(e) => return usage_err(&format!("--identity {e}")),
    };
    let rep = forensicat_core::verify::verify_with(
        Path::new(c),
        o.manifest_sha256.as_deref(),
        ids.as_ref(),
    );
    println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
    if !rep.contents_checked {
        eprintln!("{}", rep.unchecked_note());
    }
    rep.exit_code()
}

/// The options of a run, its settings file read, and its target list.
fn settle(args: &[String]) -> Result<(Opts, Loaded), String> {
    let o = parse_opts(args)?;
    if let Some(g) = NOT_FOR_A_RUN.iter().find(|g| o.given.contains(**g)) {
        return Err(format!(
            "--{} is not an option of a run",
            g.replace('_', "-")
        ));
    }
    let mut o = config::apply(args, o, &exe_dir())?;
    let loaded = load_targets(&o)?;
    drop_other_groups(&mut o, &loaded.0.targets)?;
    Ok((o, loaded))
}

fn cmd_targets(args: &[String]) -> i32 {
    let (o, (list, mut notes, _)) = match settle(args) {
        Ok(x) => x,
        Err(e) => return usage_err(&e),
    };
    if let Some(u) = &o.used {
        notes.push(format!("settings from {}", u.path.display()));
    }
    notes.extend(o.notes.iter().cloned());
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
        "# {}, profile {}, {}, memory {}; {} targets\n",
        os_of(&o).name(),
        sel.profile,
        pace_name(sel.priority),
        sel.memory.level.name(),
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
