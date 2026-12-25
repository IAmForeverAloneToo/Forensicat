//! Target lists: what to collect, as YAML, compiled into the collector and
//! extendable with `--targets <file>`.
//!
//! A target describes one thing to collect. Paths are `/`-separated and
//! relative to the target's scope root (the system volume, each user
//! profile, Windows.old, each Windows.old profile). A path component may hold
//! `*`, `?` and `{a,b}` alternation, matched case-insensitively as Windows
//! does; `**` matches any number of directories. Each wildcard component
//! captures the name it matched, numbered from 1 in path order, for use in
//! `dest`. docs/pounce.md documents every key.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io;

use yaml_rust2::{Yaml, YamlLoader};

use crate::live;
use crate::manifest::{Sparse, UnixMeta};

/// Run order: the scripts' order of volatility, credential hives last. The
/// Windows and Linux lists each use some of them.
pub const PHASES: &[&str] = &[
    "network",
    "live",
    "memory",
    "filesystem",
    // what the host's own programs print: after the walk, because running a
    // program moves its access time
    "commands",
    "registry",
    "eventlogs",
    "logs",
    "config",
    "execution",
    "userdata",
    "browser",
    "persistence",
    "web",
    "containers",
    // checks that read every installed file
    "packages",
    "windows_old",
    "other_volumes",
    "memory_files",
    "credential_hives",
];

/// Profiles, smallest first.
pub const PROFILES: &[&str] = &["quick", "standard", "full"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Scope {
    /// The system volume's root.
    System,
    /// Each user profile's folder.
    User,
    /// `Windows.old` on the system volume.
    WindowsOld,
    /// Each profile folder under `Windows.old/Users`.
    WindowsOldUser,
    /// The root of each drive but the system one (Windows). All that is taken
    /// from a drive is taken in one go, in phase `other_volumes`.
    OtherVolume,
    /// Commands and live data, which are not tied to a folder.
    Host,
    /// Each web document root: the usual folders and those the Apache and
    /// nginx configuration name (Linux).
    WebRoot,
    /// Each Docker data folder: `/var/lib/docker`, the snap's, and the
    /// `data-root` in `/etc/docker/daemon.json` (Linux).
    DockerRoot,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    /// Each matching file.
    File,
    /// Each matching directory, with everything under it.
    Dir,
    /// `$MFT`, `$Boot`, `$LogFile`, `$UsnJrnl:$J` and `$UsnJrnl:$Max`, read
    /// from the volume by the NTFS reader.
    NtfsMetadata,
    /// A CSV listing of what the matching directories hold (or of the
    /// matching files themselves, with `list_matches`).
    Listing,
    /// A program's output.
    Command,
    /// The Recycle Bin: whole under `cap`, else its `$I` records only.
    RecycleBin,
    /// One walk of every local file system: a body file of every name, and
    /// listings of what stands out (Linux). `dest` is a folder.
    FilesystemWalk,
    /// The program of each running process whose file is gone, read through
    /// `/proc/<pid>/exe` (Linux, live only). `dest` is a folder.
    DeletedExe,
    /// `/etc/shadow` with the hashes taken out: which accounts have a
    /// password, of what kind, and its dates (Linux).
    ShadowSummary,
    /// One list of live data (docs/live-data-format.md).
    Live,
    /// The computer's physical memory, through a memory tool (Windows, live
    /// only). `dest` is a folder.
    MemoryImage,
    /// A dump of each process `select` picks (Windows, live only). `dest` is
    /// a folder.
    ProcessDump,
    /// A file Windows writes memory to and keeps open: a page file, the
    /// hibernation file. Read from the volume by the NTFS reader.
    MemoryFile,
    /// A CSV line on a drive: its label, file system, size and free space
    /// (scope `other_volume`).
    VolumeInfo,
}

/// What a `process_dump` or `memory_file` target picks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Select {
    /// Processes whose program file is no longer there.
    ImageDeleted,
    /// Processes whose program lies in one of `items` (folders users can
    /// write to) and carries no valid signature.
    Unsigned,
    /// Processes whose program lies in one of `items`, folders everyone can
    /// write to. For Linux, whose programs carry no signature.
    InFolder,
    /// Processes named in `items` with a connection to a public address.
    OutsideConnection,
    /// Processes named in `items`.
    Named,
    /// The process that holds the sign-in secrets; only with `--lsass`.
    Lsass,
    /// `path`, and every other page file the registry lists.
    PageFiles,
    /// `path`, and every other swap file the registry lists.
    SwapFiles,
}

impl Select {
    const NAMES: [(&'static str, Select); 8] = [
        ("image_deleted", Select::ImageDeleted),
        ("unsigned", Select::Unsigned),
        ("in_folder", Select::InFolder),
        ("outside_connection", Select::OutsideConnection),
        ("named", Select::Named),
        ("lsass", Select::Lsass),
        ("page_files", Select::PageFiles),
        ("swap_files", Select::SwapFiles),
    ];
    fn of_files(self) -> bool {
        matches!(self, Select::PageFiles | Select::SwapFiles)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Sidecars {
    None,
    /// `.LOG`, `.LOG1`, `.LOG2` beside a hive.
    HiveLogs,
    /// `-wal`, `-shm` beside a SQLite database, 512 MiB at most each.
    Sqlite,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandRun {
    /// Written as `=== title ===` before the run's output, when set.
    pub title: Option<String>,
    pub args: Vec<String>,
    /// Linux: the output file, in the target's `dest` folder.
    pub file: Option<String>,
    /// Linux: command lines that tell the same thing, best first. The next is
    /// used when the program of one is not there or fails.
    pub any: Vec<Vec<String>>,
    /// Linux: run only while one of these programs runs. Asking a service
    /// that is off can start it.
    pub needs: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub id: String,
    pub description: String,
    pub phase: String,
    pub scope: Scope,
    pub kind: Kind,
    pub path: Option<String>,
    pub items: Vec<String>,
    /// Label and path for `{root_name}` and `{root}`.
    pub roots: Vec<(String, String)>,
    pub dest: String,
    pub exclude: Vec<String>,
    pub sidecars: Sidecars,
    pub max_file_bytes: Option<u64>,
    /// The profiles that run it (`quick`, `standard`, `full`). Default:
    /// standard and full; full only for an `opt_in` target.
    pub profiles: Vec<String>,
    /// Holds secrets (credentials, private keys, DPAPI material). Its files
    /// are recorded (path, owner, size, times, SHA-256) without their
    /// contents unless the run says `--sensitive include`.
    pub sensitive: bool,
    /// Sensitive targets: globs of file names that hold no secret, whose
    /// contents are always taken. A file of such a name that contains a
    /// private key is still treated as a secret.
    pub public: Vec<String>,
    /// Where the target comes from: the list and the commit it was ported
    /// from (`DFIR Invoke-DFIRCollector.ps1 1.34.0 @4682c45`, `KapeFiles
    /// 38c09d3 Targets/Apps/AnyDesk.tkape`).
    pub upstream: Option<String>,
    /// Also collected outside its profiles with `--include <name>`; in the
    /// full profile by default.
    pub opt_in: Option<String>,
    /// Not run when `--include <name>` (or the full profile) is in effect.
    pub unless_included: Option<String>,
    /// Not run with `--skip <name>`, for any of these names.
    pub skip_option: Vec<String>,
    /// When the file cannot be copied and the source is the live system,
    /// `reg save` this key instead (`{sid}` allowed).
    pub fallback_reg_save: Option<String>,
    /// Listing: how many levels below each matched directory (None: all).
    pub depth: Option<u32>,
    /// Listing: list the matched paths themselves rather than their content.
    pub list_matches: bool,
    /// Command, Windows: program, relative to the system directory (System32).
    /// On Linux each run names its own.
    pub exe: Option<String>,
    pub runs: Vec<CommandRun>,
    /// Command: runs repeated for each user hive loaded under HKEY_USERS.
    pub runs_per_sid: Vec<CommandRun>,
    /// Command: the program writes `{outfile}` rather than standard output.
    pub capture_file: bool,
    pub timeout_secs: u64,
    /// Recycle Bin: the largest bin copied whole. Dir: how much of each
    /// matching folder is taken, newest files first.
    pub cap_bytes: Option<u64>,
    /// Recycle Bin: where its listing goes.
    pub listing_dest: Option<String>,
    /// Read each file through for a private key before storing it; one that
    /// holds a key is treated as a secret.
    pub scan_keys: bool,
    /// Match names whatever their case, on a system that tells case apart.
    pub ignore_case: bool,
    /// Live: which list.
    pub live: Option<live::List>,
    /// Other drives: only those with one of these file systems (`NTFS`,
    /// `ReFS`); all when empty.
    pub filesystems: Vec<String>,
    /// Process dump and memory file: which ones.
    pub select: Option<Select>,
    /// Process dump: how many processes at most.
    pub max_count: Option<u64>,
    /// Takes long for what it gives: left out in priority mode, unless
    /// `--include` names its group.
    pub slow: bool,
}

impl Target {
    /// The group `--include` or `--skip` knows it by: with several, the last,
    /// which is the narrowest.
    pub fn group(&self) -> Option<&str> {
        let skip = self.skip_option.last().map(String::as_str);
        self.opt_in.as_deref().or(skip)
    }
}

/// A rule of a list's `secrets`: files whose contents are secret whichever
/// target finds them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Secret {
    /// Path pattern; `~/` stands for any user's home folder.
    pub path: String,
    /// Globs of file names under it that hold no secret.
    pub public: Vec<String>,
}

/// A rule of a list's `anywhere`: files that the parser reads wherever they
/// lie in a disk image, besides those the targets take.
#[derive(Debug, Clone)]
pub struct Anywhere {
    pub id: String,
    paths: Vec<Pattern>,
    /// Globs of file names the rule leaves out.
    not: Vec<Vec<char>>,
}

impl Anywhere {
    /// Whether the rule takes the file at `path` (its components, each as
    /// [`any_case`] makes it).
    pub fn takes(&self, path: &[Vec<char>]) -> bool {
        path.last().is_some_and(|name| {
            self.paths.iter().any(|p| p.matches(path))
                && !self.not.iter().any(|g| glob_chars(g, name))
        })
    }
}

/// A path pattern made ready to be compared with many paths, whatever their
/// case.
#[derive(Debug, Clone)]
struct Pattern(Vec<Part>);

#[derive(Debug, Clone)]
enum Part {
    AnyDepth,
    /// Any of these globs.
    Name(Vec<Vec<char>>),
}

impl Part {
    fn matches(&self, name: &[char]) -> bool {
        match self {
            Part::AnyDepth => true,
            Part::Name(alts) => alts.iter().any(|a| glob_chars(a, name)),
        }
    }
}

impl Pattern {
    fn new(pattern: &str) -> Pattern {
        let part = |c: &str| match parse_comp(c) {
            Comp::AnyDepth => Part::AnyDepth,
            Comp::Literal(l) => Part::Name(vec![any_case(&l)]),
            Comp::Glob(alts) => Part::Name(alts.iter().map(|a| any_case(a)).collect()),
        };
        Pattern(pattern.split('/').map(part).collect())
    }

    /// As [`path_match`] does.
    fn matches(&self, path: &[Vec<char>]) -> bool {
        fn go(pat: &[Part], path: &[Vec<char>]) -> bool {
            match pat.split_first() {
                None => path.is_empty(),
                Some((Part::AnyDepth, [])) => !path.is_empty(),
                Some((Part::AnyDepth, rest)) => (0..=path.len()).any(|i| go(rest, &path[i..])),
                Some((name, rest)) => {
                    path.first().is_some_and(|n| name.matches(n)) && go(rest, &path[1..])
                }
            }
        }
        // the name tells most files apart at once
        match (self.0.last(), path.last()) {
            (Some(p), Some(name)) => p.matches(name) && go(&self.0, path),
            _ => false,
        }
    }
}

/// A name as comparisons that ignore case see it.
pub fn any_case(name: &str) -> Vec<char> {
    name.chars().flat_map(char::to_lowercase).collect()
}

/// A parsed target file.
#[derive(Debug, Clone, Default)]
pub struct List {
    pub targets: Vec<Target>,
    pub secrets: Vec<Secret>,
    pub anywhere: Vec<Anywhere>,
}

/// The built-in list for Windows. The collector works through its targets;
/// the parser takes the same files out of a disk image, and its `anywhere`
/// rules besides.
pub const WINDOWS: &str = include_str!("../../pounce/targets/windows.yaml");

impl List {
    /// The secret rule covering `path` (relative to the source root), given
    /// the home folders. The first that matches decides. `any_case`: match
    /// whatever the case, as Windows does.
    pub fn secret<'l>(
        &'l self,
        path: &str,
        homes: &[String],
        any_case: bool,
    ) -> Option<&'l Secret> {
        let low = |s: &str| {
            if any_case {
                s.to_lowercase()
            } else {
                s.to_string()
            }
        };
        let (path, homes) = (low(path), homes.iter().map(|h| low(h)).collect::<Vec<_>>());
        let path = path.as_str();
        self.secrets.iter().find(|s| {
            let pattern = low(&s.path);
            if let Some(rest) = pattern.strip_prefix("~/") {
                homes.iter().any(|h| {
                    let under = if h.is_empty() {
                        Some(path)
                    } else {
                        path.strip_prefix(h.as_str())
                            .and_then(|p| p.strip_prefix('/'))
                    };
                    under.is_some_and(|u| path_match(rest, u))
                })
            } else {
                path_match(&pattern, path)
            }
        })
    }
}

/// Whether a whole path matches a pattern (case-sensitive; `**` matches any
/// number of components, and at the end at least one).
pub fn path_match(pattern: &str, path: &str) -> bool {
    fn go(pat: &[Comp], path: &[&str]) -> bool {
        let Some((first, rest)) = pat.split_first() else {
            return path.is_empty();
        };
        match first {
            Comp::AnyDepth if rest.is_empty() => !path.is_empty(),
            Comp::AnyDepth => (0..=path.len()).any(|i| go(rest, &path[i..])),
            Comp::Literal(l) => path.first() == Some(&l.as_str()) && go(rest, &path[1..]),
            Comp::Glob(alts) => {
                path.first()
                    .is_some_and(|n| alts.iter().any(|a| glob_match_cs(a, n)))
                    && go(rest, &path[1..])
            }
        }
    }
    let pat: Vec<Comp> = pattern.split('/').map(parse_comp).collect();
    let path: Vec<&str> = path.split('/').collect();
    go(&pat, &path)
}

#[derive(Debug)]
pub struct TargetError(pub String);

impl std::fmt::Display for TargetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

const KEYS: &[&str] = &[
    "id",
    "description",
    "phase",
    "scope",
    "kind",
    "path",
    "items",
    "roots",
    "dest",
    "exclude",
    "sidecars",
    "max_file_bytes",
    "profiles",
    "sensitive",
    "public",
    "upstream",
    "opt_in",
    "unless_included",
    "skip_option",
    "fallback_reg_save",
    "depth",
    "list_matches",
    "exe",
    "runs",
    "runs_per_sid",
    "capture_file",
    "timeout_secs",
    "cap_bytes",
    "listing_dest",
    "scan_keys",
    "ignore_case",
    "live",
    "filesystems",
    "select",
    "max_count",
    "slow",
];

fn err(id: &str, msg: impl std::fmt::Display) -> TargetError {
    TargetError(format!("target {id:?}: {msg}"))
}

fn as_str(y: &Yaml) -> Option<String> {
    match y {
        Yaml::String(s) => Some(s.clone()),
        Yaml::Integer(i) => Some(i.to_string()),
        Yaml::Real(r) => Some(r.clone()),
        Yaml::Boolean(b) => Some(b.to_string()),
        _ => None,
    }
}

fn str_list(id: &str, key: &str, y: &Yaml) -> Result<Vec<String>, TargetError> {
    match y {
        Yaml::Array(a) => a
            .iter()
            .map(|v| as_str(v).ok_or_else(|| err(id, format!("{key} must be a list of strings"))))
            .collect(),
        Yaml::BadValue => Ok(Vec::new()),
        _ => Err(err(id, format!("{key} must be a list"))),
    }
}

/// `512MiB`, `2GiB`, `1024` (bytes).
pub fn parse_size(s: &str) -> Option<u64> {
    let s = s.trim();
    let (num, mul) = if let Some(n) = s.strip_suffix("GiB") {
        (n, 1u64 << 30)
    } else if let Some(n) = s.strip_suffix("MiB") {
        (n, 1u64 << 20)
    } else if let Some(n) = s.strip_suffix("KiB") {
        (n, 1u64 << 10)
    } else {
        (s, 1)
    };
    num.trim().parse::<u64>().ok()?.checked_mul(mul)
}

/// Command lines, each a text split at its spaces (there is no shell and no
/// quoting) or a list of arguments.
fn command_lines(id: &str, y: &Yaml) -> Result<Vec<Vec<String>>, TargetError> {
    let Yaml::Array(a) = y else {
        if matches!(y, Yaml::BadValue) {
            return Ok(Vec::new());
        }
        return Err(err(id, "any must be a list of command lines"));
    };
    a.iter()
        .map(|c| {
            let words = match c {
                Yaml::String(s) => s.split_whitespace().map(str::to_string).collect(),
                _ => str_list(id, "any", c)?,
            };
            match words.first() {
                None => Err(err(id, "any has an empty command line")),
                Some(p) if p.contains('/') || p == ".." => Err(err(
                    id,
                    format!(
                        "{p:?}: name the program only; it is looked for in the system's folders"
                    ),
                )),
                _ => Ok(words),
            }
        })
        .collect()
}

fn runs(id: &str, key: &str, y: &Yaml) -> Result<Vec<CommandRun>, TargetError> {
    let Yaml::Array(a) = y else {
        if matches!(y, Yaml::BadValue) {
            return Ok(Vec::new());
        }
        return Err(err(id, format!("{key} must be a list")));
    };
    let mut out = Vec::new();
    for r in a {
        match r {
            Yaml::Array(_) => out.push(CommandRun {
                title: None,
                args: str_list(id, key, r)?,
                file: None,
                any: Vec::new(),
                needs: Vec::new(),
            }),
            Yaml::Hash(h) => {
                for k in h.keys() {
                    let k = as_str(k).unwrap_or_default();
                    if !["title", "args", "file", "any", "needs"].contains(&k.as_str()) {
                        return Err(err(id, format!("{key}: unknown key {k:?}")));
                    }
                }
                out.push(CommandRun {
                    title: as_str(&r["title"]),
                    args: str_list(id, key, &r["args"])?,
                    file: as_str(&r["file"]),
                    any: command_lines(id, &r["any"])?,
                    needs: match &r["needs"] {
                        Yaml::String(s) => vec![s.clone()],
                        y => str_list(id, "needs", y)?,
                    },
                })
            }
            _ => {
                return Err(err(
                    id,
                    format!("{key}: each run is a list of arguments or {{title, args}}"),
                ))
            }
        }
    }
    Ok(out)
}

fn parse_target(y: &Yaml) -> Result<Target, TargetError> {
    let Yaml::Hash(h) = y else {
        return Err(TargetError("each target must be a mapping".into()));
    };
    let id = as_str(&y["id"]).ok_or_else(|| TargetError("a target has no id".into()))?;
    for k in h.keys() {
        let k = as_str(k).unwrap_or_default();
        if !KEYS.contains(&k.as_str()) {
            return Err(err(&id, format!("unknown key {k:?}")));
        }
    }
    let get = |k: &str| as_str(&y[k]);
    let phase = get("phase").ok_or_else(|| err(&id, "no phase"))?;
    if !PHASES.contains(&phase.as_str()) {
        return Err(err(
            &id,
            format!("phase {phase:?} is not one of {PHASES:?}"),
        ));
    }
    let scope = match get("scope").as_deref() {
        Some("system") => Scope::System,
        Some("user") => Scope::User,
        Some("windows_old") => Scope::WindowsOld,
        Some("windows_old_user") => Scope::WindowsOldUser,
        Some("other_volume") => Scope::OtherVolume,
        Some("host") => Scope::Host,
        Some("web_root") => Scope::WebRoot,
        Some("docker_root") => Scope::DockerRoot,
        o => {
            return Err(err(
                &id,
                format!("scope {o:?} is not system, user, windows_old, windows_old_user, other_volume, host, web_root or docker_root"),
            ))
        }
    };
    let kind = match get("kind").as_deref() {
        Some("file") => Kind::File,
        Some("dir") => Kind::Dir,
        Some("ntfs_metadata") => Kind::NtfsMetadata,
        Some("listing") => Kind::Listing,
        Some("command") => Kind::Command,
        Some("recycle_bin") => Kind::RecycleBin,
        Some("filesystem_walk") => Kind::FilesystemWalk,
        Some("deleted_exe") => Kind::DeletedExe,
        Some("shadow_summary") => Kind::ShadowSummary,
        Some("live") => Kind::Live,
        Some("memory_image") => Kind::MemoryImage,
        Some("process_dump") => Kind::ProcessDump,
        Some("memory_file") => Kind::MemoryFile,
        Some("volume_info") => Kind::VolumeInfo,
        o => {
            return Err(err(
                &id,
                format!(
                    "kind {o:?} is not file, dir, ntfs_metadata, listing, command, recycle_bin, filesystem_walk, deleted_exe, shadow_summary, live, memory_image, process_dump, memory_file or volume_info"
                ),
            ))
        }
    };
    let sidecars = match get("sidecars").as_deref() {
        None => Sidecars::None,
        Some("hive_logs") => Sidecars::HiveLogs,
        Some("sqlite") => Sidecars::Sqlite,
        Some(o) => {
            return Err(err(
                &id,
                format!("sidecars {o:?} is not hive_logs or sqlite"),
            ))
        }
    };
    let size = |k: &str| -> Result<Option<u64>, TargetError> {
        match get(k) {
            None => Ok(None),
            Some(s) => parse_size(&s).map(Some).ok_or_else(|| {
                err(
                    &id,
                    format!("{k} {s:?} is not a size (bytes, KiB, MiB or GiB)"),
                )
            }),
        }
    };
    let roots = match &y["roots"] {
        Yaml::Hash(m) => m
            .iter()
            .map(|(k, v)| match (as_str(k), as_str(v)) {
                (Some(k), Some(v)) => Ok((k, v)),
                _ => Err(err(&id, "roots maps names to paths")),
            })
            .collect::<Result<Vec<_>, _>>()?,
        Yaml::BadValue => Vec::new(),
        _ => return Err(err(&id, "roots must be a mapping")),
    };
    let flag = |k: &str| -> Result<bool, TargetError> {
        match &y[k] {
            Yaml::Boolean(b) => Ok(*b),
            Yaml::BadValue => Ok(false),
            _ => Err(err(&id, format!("{k} must be true or false"))),
        }
    };
    let t = Target {
        description: get("description").unwrap_or_else(|| id.clone()),
        phase,
        scope,
        kind,
        path: get("path"),
        items: str_list(&id, "items", &y["items"])?,
        roots,
        dest: get("dest").ok_or_else(|| err(&id, "no dest"))?,
        exclude: str_list(&id, "exclude", &y["exclude"])?,
        sidecars,
        max_file_bytes: size("max_file_bytes")?,
        profiles: {
            let p = str_list(&id, "profiles", &y["profiles"])?;
            if let Some(bad) = p.iter().find(|x| !PROFILES.contains(&x.as_str())) {
                return Err(err(
                    &id,
                    format!("profile {bad:?} is not one of {PROFILES:?}"),
                ));
            }
            if !p.is_empty() {
                p
            } else if matches!(kind, Kind::MemoryImage | Kind::ProcessDump) {
                // the memory level decides
                PROFILES.iter().map(|p| p.to_string()).collect()
            } else if y["opt_in"].as_str().is_some() {
                vec!["full".to_string()]
            } else {
                vec!["standard".to_string(), "full".to_string()]
            }
        },
        sensitive: flag("sensitive")?,
        public: str_list(&id, "public", &y["public"])?,
        upstream: get("upstream"),
        opt_in: get("opt_in"),
        unless_included: get("unless_included"),
        skip_option: match &y["skip_option"] {
            Yaml::Array(_) => str_list(&id, "skip_option", &y["skip_option"])?,
            _ => get("skip_option").into_iter().collect(),
        },
        fallback_reg_save: get("fallback_reg_save"),
        depth: match &y["depth"] {
            Yaml::Integer(i) if *i >= 0 => Some(*i as u32),
            Yaml::BadValue => None,
            _ => return Err(err(&id, "depth must be a whole number")),
        },
        list_matches: flag("list_matches")?,
        exe: get("exe"),
        runs: runs(&id, "runs", &y["runs"])?,
        runs_per_sid: runs(&id, "runs_per_sid", &y["runs_per_sid"])?,
        capture_file: flag("capture_file")?,
        timeout_secs: match &y["timeout_secs"] {
            Yaml::Integer(i) if *i > 0 => *i as u64,
            Yaml::BadValue => 300,
            _ => return Err(err(&id, "timeout_secs must be a positive whole number")),
        },
        cap_bytes: size("cap_bytes")?,
        listing_dest: get("listing_dest"),
        slow: flag("slow")?,
        scan_keys: flag("scan_keys")?,
        ignore_case: flag("ignore_case")?,
        live: match get("live") {
            None => None,
            Some(n) => Some(live::List::from_name(&n).ok_or_else(|| {
                let names: Vec<_> = live::List::ALL.iter().map(|l| l.name()).collect();
                err(
                    &id,
                    format!("live {n:?} is not one of {}", names.join(", ")),
                )
            })?),
        },
        filesystems: str_list(&id, "filesystems", &y["filesystems"])?,
        select: match get("select") {
            None => None,
            Some(n) => Some(
                Select::NAMES
                    .iter()
                    .find(|x| x.0 == n)
                    .map(|x| x.1)
                    .ok_or_else(|| {
                        let names: Vec<_> = Select::NAMES.iter().map(|x| x.0).collect();
                        err(
                            &id,
                            format!("select {n:?} is not one of {}", names.join(", ")),
                        )
                    })?,
            ),
        },
        max_count: match &y["max_count"] {
            Yaml::Integer(i) if *i > 0 => Some(*i as u64),
            Yaml::BadValue => None,
            _ => return Err(err(&id, "max_count must be a positive whole number")),
        },
        id: id.clone(),
    };
    // what each kind needs
    match t.kind {
        Kind::File | Kind::Dir | Kind::Listing | Kind::RecycleBin | Kind::MemoryFile
            if t.path.is_none() =>
        {
            return Err(err(&id, "needs a path"))
        }
        Kind::MemoryFile if t.path.iter().any(|p| p.contains(['*', '?', '{'])) => {
            return Err(err(&id, "a memory_file names one file, with no wildcard"))
        }
        Kind::ProcessDump if t.select.is_none_or(Select::of_files) => {
            return Err(err(
                &id,
                "a process_dump needs select: image_deleted, unsigned, in_folder, outside_connection, named or lsass",
            ))
        }
        Kind::ProcessDump
            if t.items.is_empty()
                && !matches!(t.select, Some(Select::ImageDeleted | Select::Lsass)) =>
        {
            return Err(err(
                &id,
                "this select needs items: folders for unsigned and in_folder, program names for the others",
            ))
        }
        _ if t.select.is_some_and(|s| {
            t.kind
                != if s.of_files() {
                    Kind::MemoryFile
                } else {
                    Kind::ProcessDump
                }
        }) =>
        {
            return Err(err(&id, "this select does not go with this kind"))
        }
        _ if t.max_count.is_some() && t.kind != Kind::ProcessDump => {
            return Err(err(&id, "max_count applies to a process_dump only"))
        }
        Kind::Command if t.runs.iter().any(|r| !r.any.is_empty() || r.file.is_some()) => {
            // the Linux form
            if t.exe.is_some() || !t.runs_per_sid.is_empty() || t.capture_file {
                return Err(err(
                    &id,
                    "exe, runs_per_sid and capture_file do not go with any",
                ));
            }
            for r in &t.runs {
                let named = r.file.as_deref().is_some_and(|f| {
                    !f.is_empty() && f != "." && f != ".." && !f.contains(['/', '\\'])
                });
                if !named || r.any.is_empty() || !r.args.is_empty() || r.title.is_some() {
                    return Err(err(
                        &id,
                        "each run needs a file name and any: [command line, ...]",
                    ));
                }
            }
        }
        Kind::Command if t.exe.is_none() || (t.runs.is_empty() && t.runs_per_sid.is_empty()) => {
            return Err(err(&id, "a command needs exe and runs (or runs_per_sid)"))
        }
        Kind::Command
            if t.exe.as_deref().is_some_and(|e| {
                e.contains('/')
                    || e.starts_with('\\')
                    || e.contains(':')
                    || e.split('\\').any(|c| c == "..")
            }) =>
        {
            return Err(err(
                &id,
                "exe is relative to the system directory (System32), with no .. and no drive",
            ))
        }
        _ if t.sensitive && !matches!(t.kind, Kind::File | Kind::Dir) => {
            return Err(err(&id, "only a file or dir target can be sensitive"))
        }
        _ if !t.public.is_empty() && !t.sensitive => {
            return Err(err(&id, "public applies to a sensitive target only"))
        }
        Kind::Live if t.live.is_none() => return Err(err(&id, "kind live needs live: <list>")),
        _ if t.live.is_some() && t.kind != Kind::Live => {
            return Err(err(&id, "live applies to kind live only"))
        }
        Kind::RecycleBin if t.listing_dest.is_none() => {
            return Err(err(&id, "a recycle_bin needs listing_dest"))
        }
        _ => {}
    }
    for p in t.path.iter().chain(&t.items) {
        // an alternation is one path component: {a,b} cannot hold a /
        let mut rest = p.as_str();
        while let Some(a) = rest.find('{') {
            let Some(b) = rest[a..].find('}') else {
                return Err(err(&id, "path has a { with no }"));
            };
            if rest[a..a + b].contains('/') {
                return Err(err(
                    &id,
                    format!(
                        "{} spans a /: an alternation is one path component (use items)",
                        &rest[a..=a + b]
                    ),
                ));
            }
            rest = &rest[a + b + 1..];
        }
    }
    let live = matches!(t.kind, Kind::Live | Kind::MemoryImage | Kind::ProcessDump);
    if t.scope == Scope::Host && !live && t.kind != Kind::Command {
        return Err(err(
            &id,
            "only commands, live data and memory have scope host",
        ));
    }
    if live && t.scope != Scope::Host {
        return Err(err(&id, "live data and memory have scope host"));
    }
    let other = t.scope == Scope::OtherVolume;
    if other != (t.phase == "other_volumes") {
        return Err(err(
            &id,
            "scope other_volume and phase other_volumes go together",
        ));
    }
    if (t.kind == Kind::VolumeInfo || !t.filesystems.is_empty()) && !other {
        return Err(err(
            &id,
            "volume_info and filesystems apply to scope other_volume only",
        ));
    }
    if t.cap_bytes.is_some() && !matches!(t.kind, Kind::RecycleBin | Kind::Dir | Kind::ProcessDump)
    {
        return Err(err(
            &id,
            "cap_bytes applies to a recycle_bin, dir or process_dump only",
        ));
    }
    if t.kind == Kind::MemoryFile && t.scope != Scope::System {
        return Err(err(&id, "a memory_file has scope system"));
    }
    if t.dest.starts_with('/') || t.dest.split('/').any(|c| c == "..") || t.dest.contains('\\') {
        return Err(err(
            &id,
            "dest must be a relative /-separated path with no ..",
        ));
    }
    Ok(t)
}

fn parse_secret(y: &Yaml) -> Result<Secret, TargetError> {
    let bad = |m: String| TargetError(format!("secrets: {m}"));
    let Yaml::Hash(h) = y else {
        return Err(bad("each rule is a mapping with path".into()));
    };
    for k in h.keys() {
        let k = as_str(k).unwrap_or_default();
        if k != "path" && k != "public" {
            return Err(bad(format!("unknown key {k:?}")));
        }
    }
    let path = as_str(&y["path"]).ok_or_else(|| bad("a rule has no path".into()))?;
    if path.starts_with('/') || path.is_empty() {
        return Err(bad(format!(
            "{path:?}: give the path relative to the root, or under ~/"
        )));
    }
    Ok(Secret {
        path,
        public: str_list("secrets", "public", &y["public"])?,
    })
}

fn parse_anywhere(y: &Yaml) -> Result<Anywhere, TargetError> {
    let bad = |m: String| TargetError(format!("anywhere: {m}"));
    let Yaml::Hash(h) = y else {
        return Err(bad("each rule is a mapping with id and paths".into()));
    };
    for k in h.keys() {
        let k = as_str(k).unwrap_or_default();
        if !["id", "paths", "not"].contains(&k.as_str()) {
            return Err(bad(format!("unknown key {k:?}")));
        }
    }
    let id = as_str(&y["id"]).ok_or_else(|| bad("a rule has no id".into()))?;
    let paths = str_list(&id, "paths", &y["paths"])?;
    if paths.is_empty() || paths.iter().any(|p| p.is_empty() || p.starts_with('/')) {
        return Err(bad(format!("{id}: give paths relative to the root")));
    }
    let not = str_list(&id, "not", &y["not"])?;
    Ok(Anywhere {
        id,
        paths: paths.iter().map(|p| Pattern::new(p)).collect(),
        not: not.iter().map(|g| any_case(g)).collect(),
    })
}

/// Parse a target list (a mapping with a `targets` list) for its targets.
pub fn parse(text: &str) -> Result<Vec<Target>, TargetError> {
    parse_list(text).map(|l| l.targets)
}

/// Parse a target file: `targets`, and the `secrets` and `anywhere` rules if
/// it has any.
pub fn parse_list(text: &str) -> Result<List, TargetError> {
    let docs = YamlLoader::load_from_str(text).map_err(|e| TargetError(e.to_string()))?;
    let [doc] = docs.as_slice() else {
        return Err(TargetError(
            "a target file holds exactly one YAML document".into(),
        ));
    };
    if let Yaml::Hash(h) = doc {
        for k in h.keys() {
            if !matches!(
                as_str(k).as_deref(),
                Some("targets" | "secrets" | "anywhere")
            ) {
                return Err(TargetError(format!(
                    "unknown top-level key {k:?}; the file holds `targets:`, `secrets:` and `anywhere:`"
                )));
            }
        }
    }
    let Yaml::Array(list) = &doc["targets"] else {
        return Err(TargetError("the file must hold `targets:`, a list".into()));
    };
    let mut out = Vec::new();
    let mut ids = HashSet::new();
    for t in list {
        let t = parse_target(t)?;
        if !ids.insert(t.id.clone()) {
            return Err(TargetError(format!("target id {:?} appears twice", t.id)));
        }
        out.push(t);
    }
    let list = |key: &str| match &doc[key] {
        Yaml::Array(a) => Ok(&a[..]),
        Yaml::BadValue => Ok(&[][..]),
        _ => Err(TargetError(format!("{key} must be a list"))),
    };
    Ok(List {
        targets: out,
        secrets: list("secrets")?
            .iter()
            .map(parse_secret)
            .collect::<Result<_, _>>()?,
        anywhere: list("anywhere")?
            .iter()
            .map(parse_anywhere)
            .collect::<Result<_, _>>()?,
    })
}

/// The built-in list with `extra` merged in: a target with an existing id
/// replaces it in place, a new one is added at the end of its phase.
pub fn merge(mut base: Vec<Target>, extra: Vec<Target>) -> (Vec<Target>, Vec<String>) {
    let mut notes = Vec::new();
    for t in extra {
        if let Some(slot) = base.iter_mut().find(|b| b.id == t.id) {
            notes.push(format!("target {} replaced by --targets", t.id));
            *slot = t;
        } else {
            notes.push(format!("target {} added by --targets", t.id));
            base.push(t);
        }
    }
    // stable order: phase, then file order
    let pos = |p: &str| PHASES.iter().position(|x| *x == p).unwrap_or(usize::MAX);
    base.sort_by_key(|t| pos(&t.phase));
    (base, notes)
}

// ---------------------------------------------------------------- matching

/// What a source knows about an entry besides its name and size.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Meta {
    /// ISO 8601 UTC with seven fractional digits, as .NET's `ToString('o')`.
    pub created_utc: Option<String>,
    pub modified_utc: Option<String>,
    pub accessed_utc: Option<String>,
    /// Last write, whole seconds since 1970 (the tar header's mtime).
    pub mtime_unix: Option<i64>,
    /// Windows file attributes (`FILE_ATTRIBUTE_*`), when the source has them.
    pub attributes: Option<u32>,
    /// NTFS MFT record number, when the source reads the MFT.
    pub mft_record: Option<u64>,
    /// Where a junction or symbolic link leads (Windows; a Unix source says
    /// it in `unix`).
    pub link_target: Option<String>,
    /// What a Unix source knows besides (None on Windows).
    pub unix: Option<Box<UnixEntry>>,
}

impl Meta {
    /// Where the entry points, when it is a symbolic link.
    pub fn link(&self) -> Option<&str> {
        self.unix.as_ref().and_then(|u| u.link.as_deref())
    }
    /// A socket, pipe or device: named by its type, never read.
    pub fn special(&self) -> Option<&'static str> {
        self.unix.as_ref().and_then(|u| u.special)
    }
    /// Why the source could not examine the entry, when it could not.
    pub fn unexamined(&self) -> Option<&str> {
        self.unix.as_ref().and_then(|u| u.unexamined.as_deref())
    }
}

/// A Unix source's knowledge of an entry.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UnixEntry {
    pub meta: UnixMeta,
    /// The whole `st_mode`: type and permission bits.
    pub st_mode: u32,
    pub links: u32,
    /// Where it points, when the entry is a symbolic link.
    pub link: Option<String>,
    /// `socket`, `pipe`, `block device` or `character device`.
    pub special: Option<&'static str>,
    /// Set by a read that hands over a sparse file's data only.
    pub sparse: Option<Sparse>,
    /// Why nothing but the name is known: another user's FUSE mount, say,
    /// which refuses even root.
    pub unexamined: Option<String>,
}

/// One directory entry, as a source lists it.
#[derive(Debug, Clone)]
pub struct Entry {
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
    pub meta: Meta,
}

/// Lists directories of a source. Paths are `/`-separated, relative to the
/// source's root, `""` being the root.
pub trait Lister {
    fn list(&self, dir: &str) -> io::Result<Vec<Entry>>;
    /// A Unix source: names differ by case, links are listed (and followed
    /// where a pattern names them), and `lookup` and `resolve` work.
    fn unix(&self) -> bool {
        false
    }
    /// The junctions and symbolic links in `dir`, which `list` leaves out
    /// (Windows, where nothing follows them). Asked for after `list`.
    fn links(&self, _dir: &str) -> Vec<Entry> {
        Vec::new()
    }
    /// One entry, without listing its folder (which may be unreadable).
    fn lookup(&self, _path: &str) -> io::Result<Entry> {
        Err(io::ErrorKind::Unsupported.into())
    }
    /// Follow the links in `path` inside the source's root. Returns the path
    /// with none left in it, and what is there.
    fn resolve(&self, _path: &str) -> io::Result<(String, Entry)> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

/// A symbolic link to a folder that a pattern led through.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Followed {
    pub path: String,
    pub meta: Meta,
}

/// Caches listings for one run (a snapshot does not change underneath).
pub struct Cached<'a> {
    inner: &'a dyn Lister,
    cache: std::cell::RefCell<HashMap<String, std::rc::Rc<Vec<Entry>>>>,
    followed: std::cell::RefCell<Vec<Followed>>,
    passed_by: std::cell::RefCell<Vec<Followed>>,
}

impl<'a> Cached<'a> {
    pub fn new(inner: &'a dyn Lister) -> Self {
        Cached {
            inner,
            cache: Default::default(),
            followed: Default::default(),
            passed_by: Default::default(),
        }
    }
    pub fn unix(&self) -> bool {
        self.inner.unix()
    }
    pub fn lookup(&self, path: &str) -> io::Result<Entry> {
        self.inner.lookup(path)
    }
    /// The links to folders that patterns led through since the last call.
    pub fn take_followed(&self) -> Vec<Followed> {
        std::mem::take(&mut *self.followed.borrow_mut())
    }
    /// The junctions and links (Windows) that a pattern names, or that lie
    /// in a folder that was taken, since the last call: what is behind them
    /// was not read.
    pub fn take_passed_by(&self) -> Vec<Followed> {
        std::mem::take(&mut *self.passed_by.borrow_mut())
    }
    fn pass_by(&self, dir: &str, e: Entry) {
        self.passed_by.borrow_mut().push(Followed {
            path: join(dir, &e.name),
            meta: e.meta,
        });
    }
    pub fn list(&self, dir: &str) -> io::Result<std::rc::Rc<Vec<Entry>>> {
        let key = if self.inner.unix() {
            dir.to_string()
        } else {
            dir.to_ascii_lowercase()
        };
        if let Some(v) = self.cache.borrow().get(&key) {
            return Ok(v.clone());
        }
        let v = std::rc::Rc::new(self.inner.list(dir)?);
        self.cache.borrow_mut().insert(key, v.clone());
        Ok(v)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Comp {
    Literal(String),
    Glob(Vec<String>),
    AnyDepth,
}

fn split_alternation(s: &str) -> Vec<String> {
    // a{b,c}d -> [abd, acd]; one group per component is enough here
    if let (Some(a), Some(b)) = (s.find('{'), s.find('}')) {
        if a < b {
            let (pre, rest) = s.split_at(a);
            let inner = &rest[1..b - a];
            let post = &rest[b - a + 1..];
            return inner
                .split(',')
                .flat_map(|alt| split_alternation(&format!("{pre}{alt}{post}")))
                .collect();
        }
    }
    vec![s.to_string()]
}

fn parse_comp(c: &str) -> Comp {
    if c == "**" {
        Comp::AnyDepth
    } else if c.contains(['*', '?', '{']) {
        Comp::Glob(split_alternation(c))
    } else {
        Comp::Literal(c.to_string())
    }
}

/// Case-insensitive glob match of `*` and `?` (ASCII and Unicode simple case).
pub fn glob_match(pat: &str, name: &str) -> bool {
    glob_chars(&any_case(pat), &any_case(name))
}

/// The same, telling case apart.
pub fn glob_match_cs(pat: &str, name: &str) -> bool {
    let p: Vec<char> = pat.chars().collect();
    let n: Vec<char> = name.chars().collect();
    glob_chars(&p, &n)
}

fn glob_chars(p: &[char], n: &[char]) -> bool {
    let (mut pi, mut ni) = (0usize, 0usize);
    let (mut star, mut mark) = (None, 0usize);
    while ni < n.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == n[ni]) {
            pi += 1;
            ni += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ni;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ni = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn eq_ci(a: &str, b: &str) -> bool {
    a.chars()
        .flat_map(char::to_lowercase)
        .eq(b.chars().flat_map(char::to_lowercase))
}

/// What a pattern matched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Match {
    /// Path relative to the source root, as the source spells it.
    pub path: String,
    pub is_dir: bool,
    pub size: u64,
    pub meta: Meta,
    /// Names matched by the wildcard components, in order.
    pub captures: Vec<String>,
}

impl Match {
    fn new(path: String, e: &Entry, captures: Vec<String>) -> Self {
        Match {
            path,
            is_dir: e.is_dir,
            size: e.size,
            meta: e.meta.clone(),
            captures,
        }
    }
}

/// Directories that could not be listed while matching.
#[derive(Debug, Clone)]
pub struct ListFailure {
    pub dir: String,
    pub error: String,
}

/// Match `pattern` (relative to `base`, itself relative to the source root)
/// against the source. `want_dir`: the last component must be a directory
/// (else a file). Results are sorted by path.
pub fn expand(
    src: &Cached<'_>,
    base: &str,
    pattern: &str,
    want_dir: bool,
) -> (Vec<Match>, Vec<ListFailure>) {
    expand_with(src, base, pattern, want_dir, false)
}

/// `expand`, matching names whatever their case on a Unix source too when
/// `ignore_case` is set.
pub fn expand_with(
    src: &Cached<'_>,
    base: &str,
    pattern: &str,
    want_dir: bool,
    ignore_case: bool,
) -> (Vec<Match>, Vec<ListFailure>) {
    let comps: Vec<Comp> = pattern
        .split('/')
        .filter(|c| !c.is_empty() && *c != ".")
        .map(parse_comp)
        .collect();
    let mut out = Vec::new();
    let mut fails = Vec::new();
    if src.unix() {
        let mut w = UnixWalk {
            src,
            want_dir,
            ignore_case,
            out: &mut out,
            fails: &mut fails,
        };
        if comps.is_empty() && want_dir {
            // `path: .`: the scope's folder itself
            match src.lookup(base) {
                Ok(e) => w.hit(base.to_string(), &e, &[], Vec::new()),
                Err(e) => w.fail(base, &e),
            }
        }
        w.walk(base, &comps, Vec::new());
    } else if comps.is_empty() && want_dir {
        // `path: .`: the scope's folder itself
        out.push(Match {
            path: base.to_string(),
            is_dir: true,
            size: 0,
            meta: Meta::default(),
            captures: Vec::new(),
        });
    } else {
        walk(
            src,
            base,
            &comps,
            want_dir,
            Vec::new(),
            &mut out,
            &mut fails,
        );
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    out.dedup_by(|a, b| a.path == b.path);
    (out, fails)
}

fn join(dir: &str, name: &str) -> String {
    if dir.is_empty() {
        name.to_string()
    } else {
        format!("{dir}/{name}")
    }
}

fn walk(
    src: &Cached<'_>,
    dir: &str,
    comps: &[Comp],
    want_dir: bool,
    caps: Vec<String>,
    out: &mut Vec<Match>,
    fails: &mut Vec<ListFailure>,
) {
    let Some((first, rest)) = comps.split_first() else {
        return;
    };
    let entries = match src.list(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return,
        Err(e) => {
            fails.push(ListFailure {
                dir: dir.to_string(),
                error: e.to_string(),
            });
            return;
        }
    };
    let last = rest.is_empty();
    match first {
        Comp::AnyDepth => {
            // zero directories
            walk(src, dir, rest, want_dir, caps.clone(), out, fails);
            for e in entries.iter().filter(|e| e.is_dir) {
                walk(
                    src,
                    &join(dir, &e.name),
                    comps,
                    want_dir,
                    caps.clone(),
                    out,
                    fails,
                );
            }
        }
        _ => {
            for e in entries.iter() {
                let (hit, captured) = match first {
                    Comp::Literal(l) => (eq_ci(l, &e.name), false),
                    Comp::Glob(alts) => (alts.iter().any(|a| glob_match(a, &e.name)), true),
                    Comp::AnyDepth => unreachable!(),
                };
                if !hit {
                    continue;
                }
                let mut caps = caps.clone();
                if captured {
                    caps.push(e.name.clone());
                }
                let path = join(dir, &e.name);
                if last {
                    if e.is_dir == want_dir {
                        out.push(Match {
                            path,
                            is_dir: e.is_dir,
                            size: e.size,
                            meta: e.meta.clone(),
                            captures: caps,
                        });
                    }
                } else if e.is_dir {
                    walk(src, &path, rest, want_dir, caps, out, fails);
                }
            }
            if let Comp::Literal(l) = first {
                for e in src.inner.links(dir) {
                    if eq_ci(l, &e.name) {
                        src.pass_by(dir, e);
                    }
                }
            }
        }
    }
}

/// `walk` for a Unix source. A literal component is looked up rather than
/// listed, because a folder can let through what it does not let list. A
/// link to a folder is followed when a pattern component names or matches
/// it, and matching goes on at the folder's real path; `**` does not follow
/// links, so it cannot loop.
struct UnixWalk<'w, 'c> {
    src: &'w Cached<'c>,
    want_dir: bool,
    ignore_case: bool,
    out: &'w mut Vec<Match>,
    fails: &'w mut Vec<ListFailure>,
}

/// Nothing is there, as opposed to something that could not be read.
fn is_absent(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
    )
}

impl UnixWalk<'_, '_> {
    fn fail(&mut self, path: &str, e: &io::Error) {
        if !is_absent(e) {
            self.fails.push(ListFailure {
                dir: path.to_string(),
                error: e.to_string(),
            });
        }
    }

    fn walk(&mut self, dir: &str, comps: &[Comp], caps: Vec<String>) {
        let Some((first, rest)) = comps.split_first() else {
            return;
        };
        if let Comp::Literal(l) = first {
            if !self.ignore_case {
                let path = join(dir, l);
                match self.src.lookup(&path) {
                    Ok(e) => self.hit(path, &e, rest, caps),
                    Err(e) => self.fail(&path, &e),
                }
                return;
            }
        }
        let entries = match self.src.list(dir) {
            Ok(e) => e,
            Err(e) => return self.fail(dir, &e),
        };
        if *first == Comp::AnyDepth {
            self.walk(dir, rest, caps.clone());
            for e in entries.iter().filter(|e| e.is_dir) {
                self.walk(&join(dir, &e.name), comps, caps.clone());
            }
            return;
        }
        for e in entries.iter() {
            let (hit, captured) = match first {
                Comp::Literal(l) => (eq_ci(l, &e.name), false),
                Comp::Glob(alts) if self.ignore_case => {
                    (alts.iter().any(|a| glob_match(a, &e.name)), true)
                }
                Comp::Glob(alts) => (alts.iter().any(|a| glob_match_cs(a, &e.name)), true),
                Comp::AnyDepth => unreachable!(),
            };
            if hit {
                let mut caps = caps.clone();
                if captured {
                    caps.push(e.name.clone());
                }
                self.hit(join(dir, &e.name), e, rest, caps);
            }
        }
    }

    fn hit(&mut self, path: String, e: &Entry, rest: &[Comp], caps: Vec<String>) {
        if let Some(why) = e.meta.unexamined() {
            self.fails.push(ListFailure {
                dir: path,
                error: why.to_string(),
            });
            return;
        }
        let last = rest.is_empty();
        if last && !self.want_dir {
            if !e.is_dir {
                self.out.push(Match::new(path, e, caps));
            }
            return;
        }
        if e.is_dir {
            if last {
                self.out.push(Match::new(path, e, caps));
            } else {
                self.walk(&path, rest, caps);
            }
            return;
        }
        if e.meta.link().is_none() {
            return;
        }
        let (real, re) = match self.src.inner.resolve(&path) {
            Ok(r) => r,
            Err(x) => return self.fail(&path, &x),
        };
        if !re.is_dir {
            return;
        }
        self.src.followed.borrow_mut().push(Followed {
            path: path.clone(),
            meta: e.meta.clone(),
        });
        // /proc's links (net, self) name the process asking, so their real
        // path would hold this process's number: keep the path as asked
        let to = if path.starts_with("proc/") {
            path
        } else {
            real
        };
        if last {
            self.out.push(Match::new(to, &re, caps));
        } else {
            self.walk(&to, rest, caps);
        }
    }
}

/// Every file under `dir` (relative paths below it), depth-first, sorted.
/// `exclude`: names directly under `dir` to leave out, or with `**/` before
/// them names at any depth.
pub fn tree(
    src: &Cached<'_>,
    dir: &str,
    exclude: &[String],
    max_depth: Option<u32>,
    include_dirs: bool,
) -> (Vec<Match>, Vec<ListFailure>) {
    let mut out = Vec::new();
    let mut fails = Vec::new();
    let mut stack = vec![(dir.to_string(), String::new(), 0u32)];
    while let Some((abs, rel, depth)) = stack.pop() {
        let entries = match src.list(&abs) {
            Ok(e) => e,
            Err(e) => {
                fails.push(ListFailure {
                    dir: abs.clone(),
                    error: e.to_string(),
                });
                continue;
            }
        };
        let excluded = |name: &str| {
            exclude.iter().any(|x| {
                let deep = x.strip_prefix("**/");
                if deep.is_none() && !rel.is_empty() {
                    return false;
                }
                let x = deep.unwrap_or(x);
                if src.unix() {
                    glob_match_cs(x, name)
                } else {
                    glob_match(x, name)
                }
            })
        };
        for e in src.inner.links(&abs) {
            if excluded(&e.name) {
                continue;
            }
            if include_dirs {
                out.push(Match {
                    path: join(&rel, &e.name),
                    is_dir: e.is_dir,
                    size: 0,
                    meta: e.meta,
                    captures: Vec::new(),
                });
            } else {
                src.pass_by(&abs, e);
            }
        }
        for e in entries.iter() {
            if excluded(&e.name) {
                continue;
            }
            if let Some(why) = e.meta.unexamined() {
                fails.push(ListFailure {
                    dir: join(&abs, &e.name),
                    error: why.to_string(),
                });
                continue;
            }
            let r = join(&rel, &e.name);
            if e.is_dir {
                if include_dirs {
                    out.push(Match {
                        path: r.clone(),
                        is_dir: true,
                        size: 0,
                        meta: e.meta.clone(),
                        captures: Vec::new(),
                    });
                }
                if max_depth.is_none_or(|m| depth < m) {
                    stack.push((join(&abs, &e.name), r, depth + 1));
                }
            } else {
                out.push(Match {
                    path: r,
                    is_dir: false,
                    size: e.size,
                    meta: e.meta.clone(),
                    captures: Vec::new(),
                });
            }
        }
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    (out, fails)
}

/// Replace `{name}` placeholders from `vars`; others are left as they are.
pub fn fill(template: &str, vars: &BTreeMap<&str, String>) -> String {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(a) = rest.find('{') {
        out.push_str(&rest[..a]);
        let after = &rest[a + 1..];
        match after.find('}') {
            Some(b) if vars.contains_key(&after[..b]) => {
                out.push_str(&vars[&after[..b]]);
                rest = &after[b + 1..];
            }
            _ => {
                out.push('{');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

/// A name made safe as one path component in a collection (Windows names
/// can hold nothing a tar path cannot, but a component must not be `..`).
pub fn safe_component(s: &str) -> String {
    let t: String = s
        .chars()
        .map(|c| {
            if c == '/' || c == '\\' || c == '\0' {
                '_'
            } else {
                c
            }
        })
        .collect();
    if t == "." || t == ".." || t.is_empty() {
        format!("_{t}")
    } else {
        t
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Mem(BTreeMap<String, Vec<Entry>>);
    impl Lister for Mem {
        fn list(&self, dir: &str) -> io::Result<Vec<Entry>> {
            self.0
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(dir))
                .map(|(_, v)| v.clone())
                .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))
        }
    }

    fn f(n: &str) -> Entry {
        Entry {
            name: n.into(),
            is_dir: false,
            size: 1,
            meta: Meta::default(),
        }
    }
    fn d(n: &str) -> Entry {
        Entry {
            name: n.into(),
            is_dir: true,
            size: 0,
            meta: Meta::default(),
        }
    }

    #[test]
    fn memory_targets() {
        let one = |rest: &str| {
            parse(&format!(
                "targets:\n- {{id: a, phase: memory, dest: d, {rest}}}"
            ))
            .map(|mut v| v.remove(0))
            .map_err(|e| e.to_string())
        };
        let t = one("scope: host, kind: memory_image").unwrap();
        assert_eq!((t.kind, t.profiles.len()), (Kind::MemoryImage, 3));
        let t = one("scope: host, kind: process_dump, select: named, items: [a.exe], max_count: 2")
            .unwrap();
        assert_eq!((t.select, t.max_count), (Some(Select::Named), Some(2)));
        let t = one("scope: system, kind: memory_file, path: pagefile.sys, select: page_files, opt_in: pagefile")
            .unwrap();
        assert_eq!(t.profiles, ["full"]);
        for (rest, why) in [
            ("scope: system, kind: memory_image", "scope host"),
            ("scope: host, kind: process_dump", "needs select"),
            (
                "scope: host, kind: process_dump, select: page_files",
                "needs select",
            ),
            (
                "scope: host, kind: process_dump, select: nobody",
                "not one of",
            ),
            (
                "scope: host, kind: process_dump, select: unsigned",
                "needs items",
            ),
            (
                "scope: host, kind: memory_image, select: lsass",
                "does not go with",
            ),
            (
                "scope: host, kind: memory_image, max_count: 1",
                "process_dump only",
            ),
            (
                "scope: host, kind: process_dump, select: lsass, max_count: 0",
                "positive",
            ),
            ("scope: system, kind: memory_file", "needs a path"),
            (
                "scope: system, kind: memory_file, path: '*.sys'",
                "no wildcard",
            ),
            (
                "scope: user, kind: memory_file, path: a.sys",
                "scope system",
            ),
            (
                "scope: system, kind: memory_file, path: a.sys, select: lsass",
                "does not go with",
            ),
        ] {
            let e = one(rest).unwrap_err();
            assert!(e.contains(why), "{rest}: {e}");
        }
    }

    #[test]
    fn other_drives_and_caps() {
        let one = |rest: &str| {
            parse(&format!("targets:\n- {{id: a, dest: d, {rest}}}"))
                .map(|mut v| v.remove(0))
                .map_err(|e| e.to_string())
        };
        let t = one(
            "phase: other_volumes, scope: other_volume, kind: ntfs_metadata, filesystems: [NTFS]",
        )
        .unwrap();
        assert_eq!(
            (t.scope, t.filesystems),
            (Scope::OtherVolume, vec!["NTFS".into()])
        );
        let t = one("phase: web, scope: system, kind: dir, path: x, cap_bytes: 2GiB").unwrap();
        assert_eq!(t.cap_bytes, Some(2 << 30));
        for (rest, why) in [
            (
                "phase: other_volumes, scope: system, kind: file, path: x",
                "go together",
            ),
            (
                "phase: web, scope: other_volume, kind: file, path: x",
                "go together",
            ),
            (
                "phase: web, scope: system, kind: volume_info",
                "other_volume only",
            ),
            (
                "phase: web, scope: system, kind: file, path: x, filesystems: [NTFS]",
                "other_volume only",
            ),
            (
                "phase: web, scope: system, kind: file, path: x, cap_bytes: 1GiB",
                "cap_bytes",
            ),
        ] {
            let e = one(rest).unwrap_err();
            assert!(e.contains(why), "{rest}: {e}");
        }
    }

    #[test]
    fn a_whole_drive_and_names_left_out_at_any_depth() {
        let mut m = BTreeMap::new();
        m.insert("".into(), vec![d("a"), d("Cache"), f("x")]);
        m.insert("a".into(), vec![d("Cache"), f("y")]);
        m.insert("Cache".into(), vec![f("top")]);
        m.insert("a/Cache".into(), vec![f("deep")]);
        let mem = Mem(m);
        let c = Cached::new(&mem);
        let (hits, _) = expand(&c, "", ".", true);
        assert_eq!(hits.len(), 1);
        assert_eq!((hits[0].path.as_str(), hits[0].is_dir), ("", true));
        // a file target has no use for the folder itself
        assert!(expand(&c, "", ".", false).0.is_empty());
        let names = |exclude: &str| {
            let (all, fails) = tree(&c, "", &[exclude.into()], None, false);
            assert!(fails.is_empty());
            all.into_iter().map(|e| e.path).collect::<Vec<_>>()
        };
        assert_eq!(names("cache"), ["a/Cache/deep", "a/y", "x"]);
        assert_eq!(names("**/cache"), ["a/y", "x"]);
    }

    #[test]
    fn secret_rules_whatever_the_case() {
        let l = parse_list(
            "secrets: [{path: '~/.Codex/auth*.json'}]\ntargets:\n- {id: a, phase: web, scope: system, kind: file, path: x, dest: d}",
        )
        .unwrap();
        let homes = vec!["Users/Ann".to_string()];
        let path = "users/ann/.codex/AUTH.json";
        assert!(l.secret(path, &homes, true).is_some());
        assert!(l.secret(path, &homes, false).is_none());
        assert!(l
            .secret("users/bob/.codex/auth.json", &homes, true)
            .is_none());
    }

    #[test]
    fn globs_alternation_captures_and_any_depth() {
        let mut m = BTreeMap::new();
        m.insert("".into(), vec![d("User Data")]);
        m.insert(
            "User Data".into(),
            vec![d("Default"), d("Profile 1"), d("Other"), d("Snapshots")],
        );
        m.insert(
            "User Data/Default".into(),
            vec![f("History"), f("history-journal")],
        );
        m.insert("User Data/Profile 1".into(), vec![f("HISTORY")]);
        m.insert("User Data/Other".into(), vec![f("History")]);
        m.insert("User Data/Snapshots".into(), vec![d("1.0")]);
        m.insert("User Data/Snapshots/1.0".into(), vec![d("Default")]);
        m.insert("User Data/Snapshots/1.0/Default".into(), vec![f("History")]);
        let mem = Mem(m);
        let c = Cached::new(&mem);
        let (hits, fails) = expand(&c, "", "user data/{Default,Profile *}/History", false);
        assert!(fails.is_empty());
        let got: Vec<_> = hits
            .iter()
            .map(|h| (h.path.as_str(), h.captures.clone()))
            .collect();
        assert_eq!(
            got,
            vec![
                ("User Data/Default/History", vec!["Default".to_string()]),
                ("User Data/Profile 1/HISTORY", vec!["Profile 1".to_string()]),
            ]
        );
        let (hits, _) = expand(&c, "User Data", "Snapshots/*/*/History", false);
        assert_eq!(hits[0].captures, vec!["1.0", "Default"]);
        let (hits, _) = expand(&c, "", "**/History", false);
        assert_eq!(hits.len(), 4);
        let (t, _) = tree(&c, "User Data", &["Other".into()], None, false);
        assert_eq!(t.len(), 4);
    }

    #[test]
    fn secret_rules() {
        let l = parse_list(
            "targets: []\nsecrets:\n  - {path: \"etc/{shadow,gshadow}*\"}\n  - {path: \"~/.ssh/**\", public: [\"*.pub\"]}\n  - {path: \"**/private/**\"}\n",
        )
        .unwrap();
        let homes = vec!["root".to_string(), "home/ann".to_string()];
        let hit = |p: &str| l.secret(p, &homes, false).map(|s| s.path.as_str());
        assert_eq!(hit("etc/shadow-"), Some("etc/{shadow,gshadow}*"));
        assert_eq!(hit("etc/Shadow"), None);
        assert_eq!(hit("etc/shadow-maint/useradd-post.d/x"), None);
        assert_eq!(hit("home/ann/.ssh/id_ed25519"), Some("~/.ssh/**"));
        assert_eq!(hit("home/ann/.ssh/old/id_rsa"), Some("~/.ssh/**"));
        assert_eq!(hit("home/anna/.ssh/id_rsa"), None);
        assert_eq!(hit("home/ann/.ssh"), None);
        assert_eq!(hit("private/x"), Some("**/private/**"));
        assert_eq!(hit("etc/ssl/private/a/b.key"), Some("**/private/**"));
        assert_eq!(hit("etc/ssl/private"), None);
    }

    #[test]
    fn glob_and_fill() {
        assert!(glob_match("setupapi*.log", "SetupAPI.dev.log"));
        assert!(glob_match("$I*", "$IABC.txt"));
        assert!(!glob_match("*.evtx", "a.evtx.bak"));
        let mut v = BTreeMap::new();
        v.insert("user", "bob".to_string());
        assert_eq!(fill("05/{user}/{x}", &v), "05/bob/{x}");
        assert_eq!(parse_size("512MiB"), Some(512 << 20));
    }

    #[test]
    fn command_lines_of_a_linux_target() {
        let y = |runs: &str| {
            parse_list(&format!(
                "targets:\n  - {{id: a, phase: commands, scope: host, kind: command, skip_option: [commands, x], dest: d, runs: [{runs}]}}\n"
            ))
        };
        let t = y("{file: a.txt, any: [\"ss -tan\", [\"ls\", \"a b\"]], needs: dockerd}, {file: b.txt, any: [w], needs: [a, b]}")
            .unwrap()
            .targets
            .remove(0);
        assert_eq!(t.skip_option, ["commands", "x"]);
        assert_eq!(t.runs[0].any, [vec!["ss", "-tan"], vec!["ls", "a b"]]);
        assert_eq!(t.runs[0].file.as_deref(), Some("a.txt"));
        assert_eq!(t.runs[0].needs, ["dockerd"]);
        assert_eq!(t.runs[1].needs, ["a", "b"]);
        // a folder, no file to put it in, nothing to run
        for bad in [
            "{file: a.txt, any: [\"/tmp/ss -t\"]}",
            "{file: a.txt, any: [\"../ss\"]}",
            "{any: [ss]}",
            "{file: a.txt}",
            "{file: a.txt, any: [\"\"]}",
            "{file: ../a.txt, any: [ss]}",
        ] {
            assert!(y(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn refuses_unknown_keys_and_bad_dest() {
        let y = "targets:\n  - {id: a, phase: registry, scope: system, kind: file, path: x, dest: y, bogus: 1}\n";
        assert!(parse(y).unwrap_err().0.contains("unknown key"));
        let y = "targets:\n  - {id: a, phase: registry, scope: system, kind: file, path: x, dest: ../y}\n";
        assert!(parse(y).is_err());
        let y = "targets: []\nsecrets:\n  - {path: /etc/shadow}\n";
        assert!(parse_list(y)
            .unwrap_err()
            .0
            .contains("relative to the root"));
        let y = "targets:\n  - {id: a, phase: registry, scope: user, kind: file, path: \"{A,B/C}\", dest: y}\n";
        assert!(parse(y).unwrap_err().0.contains("spans a /"));
    }

    #[test]
    fn anywhere_rules_match_wherever_a_file_lies() {
        let list = parse_list(
            "targets: []\nanywhere:\n  - id: a\n    paths: [\"**/Tasks/**\", \"**/{x*,Y}.log{,.LOG1}\"]\n    not: [\"xx*\"]\n",
        )
        .unwrap();
        let takes = |path: &str| {
            let path: Vec<Vec<char>> = path.split('/').map(any_case).collect();
            list.anywhere[0].takes(&path)
        };
        for yes in [
            "tasks/a",
            "a/b/TASKS/c/d",
            "x.LOG",
            "d/x1.log.log1",
            "d/y.log",
        ] {
            assert!(takes(yes), "{yes}");
        }
        for no in [
            "tasks",
            "a/tasks2/b",
            "xx.log",
            "d/y1.log",
            "y.log/z",
            "x.log.log2",
        ] {
            assert!(!takes(no), "{no}");
        }
        for bad in [
            "targets: []\nanywhere: [{paths: [a]}]",
            "targets: []\nanywhere: [{id: a}]",
            "targets: []\nanywhere: [{id: a, paths: [/a]}]",
            "targets: []\nanywhere: [{id: a, paths: [a], more: b}]",
            "targets: []\nanywhere: a",
        ] {
            assert!(parse_list(bad).is_err(), "{bad}");
        }
        assert!(parse_list(WINDOWS).unwrap().anywhere.len() > 20);
    }
}
