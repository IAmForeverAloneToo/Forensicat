//! Everything that is about Windows: finding the profiles, the snapshot, raw
//! NTFS reads, the Windows-only target kinds, and the calls into the OS.
//! Reading a copied Windows tree or an NTFS image works on any system, so
//! only `api` and the live steps differ off Windows, where they refuse.

pub mod api;
#[cfg(windows)]
pub mod host;
pub mod live;
pub mod memory;
pub mod ntfs;
pub mod others;
#[cfg(windows)]
pub mod selftest;
mod targets;

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::Instant;

use forensicat_core::manifest::Snapshot;
use forensicat_core::status::{Made, MadeKind, MadeState, Status};
use forensicat_core::targets as core_targets;

use crate::engine::{write_status, HostCtx, User};
use crate::log::{now_utc, Log};
use crate::source::{open_for_backup, DirSource, Source};
use ntfs::{Aligned, NtfsSource};
pub use targets::attributes_text;

pub const TARGETS: &str = include_str!("../../targets/windows.yaml");

/// What a run knows about a Windows host beyond its user profiles.
#[derive(Debug, Default)]
pub struct Host {
    /// The Windows folder relative to the volume root (`Windows`).
    pub windir: String,
    /// The profiles under `Windows.old/Users`.
    pub old_users: Vec<User>,
    /// The profiles on other drives than the one read, each with its drive.
    pub away: Vec<(String, User)>,
    /// SIDs of the user hives loaded under HKEY_USERS.
    pub hku_sids: Vec<String>,
    /// Where the programs are (`C:\Windows\System32`), live runs only.
    pub system32: Option<PathBuf>,
    /// Where Windows writes its memory when it crashes, relative to the
    /// volume root: the large file, and the folder of the small ones.
    pub crash_dump: String,
    pub minidump_dir: String,
}

#[cfg(windows)]
pub fn strip_verbatim(p: PathBuf) -> PathBuf {
    let s = p.to_string_lossy();
    if let Some(r) = s.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{r}"))
    } else if let Some(r) = s.strip_prefix(r"\\?\") {
        PathBuf::from(r)
    } else {
        p
    }
}
#[cfg(not(windows))]
pub fn strip_verbatim(p: PathBuf) -> PathBuf {
    p
}

/// A snapshot as Windows lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(not(windows), allow(dead_code))]
pub struct ShadowInfo {
    pub id: String,
    /// The volume's own name (`\\?\Volume{...}\`).
    pub volume: String,
    pub created_utc: Option<String>,
    pub client_accessible: Option<bool>,
}

#[cfg(windows)]
pub fn prepare_live(priority: bool, log: &mut Log) {
    match api::enable_privilege("SeBackupPrivilege") {
        Ok(()) => log.info("SeBackupPrivilege enabled"),
        Err(e) => log.warn(&format!("SeBackupPrivilege not enabled: {e}")),
    }
    if priority {
        log.info("normal CPU, disk and memory priority");
        return;
    }
    match api::background_mode() {
        Ok(()) => log.info("collecting thread in background mode (THREAD_MODE_BACKGROUND_BEGIN)"),
        Err(e) => log.warn(&format!("background priority not set: {e}")),
    }
}
#[cfg(not(windows))]
pub fn prepare_live(_: bool, _: &mut Log) {}

#[cfg(windows)]
fn create_snapshot(volume: &str, log: &mut Log) -> Result<(String, String, String), String> {
    let t = Instant::now();
    let s = api::create_shadow(volume)?;
    let created = now_utc();
    log.info(&format!(
        "snapshot {} of {volume} created in {:.1} s: {}",
        s.id,
        t.elapsed().as_secs_f64(),
        s.device
    ));
    Ok((s.id, s.device, created))
}
#[cfg(not(windows))]
fn create_snapshot(_: &str, _: &mut Log) -> Result<(String, String, String), String> {
    Err("snapshots are Windows only".into())
}

/// The snapshots there are, for telling this run's from them.
fn shadow_ids(log: &mut Log) -> Vec<String> {
    #[cfg(windows)]
    match api::shadows() {
        Ok(v) => return v.into_iter().map(|s| s.id).collect(),
        Err(e) => log.warn(&format!("{e}; the snapshots already there are not noted")),
    }
    let _ = log;
    Vec::new()
}

/// Note in the status what has become of the snapshot `id`; or, when it is not
/// known there yet, of the one asked for last.
fn note_snapshot(st: &mut Status, state: MadeState, id: Option<&str>) {
    let mut all = st.made.iter_mut().filter(|m| m.kind == MadeKind::Snapshot);
    let found = match id {
        Some(i) => {
            let mut all: Vec<_> = all.collect();
            let known = all.iter().position(|m| m.id.as_deref() == Some(i));
            let at = known.or_else(|| all.iter().rposition(|m| m.id.is_none()));
            at.map(|n| all.swap_remove(n))
        }
        None => all.rfind(|m| m.id.is_none()),
    };
    if let Some(m) = found {
        m.state = state;
        if let Some(i) = id {
            m.id = Some(i.into());
        }
    }
}

pub fn remove_snapshot(
    id: &mut Option<String>,
    snaps: &mut [Snapshot],
    st: &mut Status,
    log: &mut Log,
) {
    let Some(i) = id.take() else { return };
    #[cfg(windows)]
    let r = api::delete_shadow(&i);
    #[cfg(not(windows))]
    let r: Result<(), String> = Err("snapshots are Windows only".into());
    let s = snaps
        .iter_mut()
        .find(|s| s.id.as_deref() == Some(i.as_str()));
    match r {
        Ok(()) => {
            log.info(&format!("snapshot {i} removed"));
            note_snapshot(st, MadeState::Removed, Some(&i));
            if let Some(s) = s {
                s.state = "removed".into();
            }
        }
        Err(e) => {
            log.error(&format!("snapshot {i} NOT removed: {e}; remove it with: pounce cleanup, or vssadmin delete shadows /shadow={i}"));
            if let Some(s) = s {
                s.state = "still present".into();
                s.notes.push(e);
            }
        }
    }
}

/// What a run reads from, once opened: a directory tree, an NTFS volume, or
/// (live) both, the tree for files and the volume for its metadata.
pub struct Opened {
    /// `live`, `directory` or `ntfs_image`, for the manifest.
    pub kind: &'static str,
    pub dir: Option<DirSource>,
    pub ntfs: Option<NtfsSource>,
    /// Why the metadata is not read (a directory source has none).
    pub raw_note: Option<String>,
    /// Why the volume could not be opened for raw reads (a failure).
    pub raw_error: Option<String>,
    pub snapshots: Vec<Snapshot>,
    /// The shadow copy to delete when the run ends.
    pub shadow_id: Option<String>,
}

impl Opened {
    /// The files: of the tree when there is one, else of the volume.
    pub fn source(&self) -> Option<&dyn Source> {
        match (&self.dir, &self.ntfs) {
            (Some(d), _) => Some(d),
            (None, Some(n)) => Some(n),
            _ => None,
        }
    }
}

/// How to read a live volume.
#[derive(Default)]
pub struct Reading {
    /// Why no snapshot is made; one is when None.
    pub no_snapshot: Option<String>,
    /// Why its NTFS metadata is not read; it is when None.
    pub raw: Option<String>,
}

/// The system drive of this host; `C:` for a `--source`.
pub fn default_volume(live: bool) -> String {
    live.then(|| std::env::var("SystemDrive").ok())
        .flatten()
        .unwrap_or_else(|| "C:".into())
}

fn set_phase(st: &mut Status, path: &Path, phase: &str) {
    st.phase = Some(phase.into());
    st.updated_utc = now_utc();
    let _ = write_status(st, path);
}

fn no_snapshot(volume: &str, note: String) -> Snapshot {
    Snapshot {
        volume: volume.into(),
        id: None,
        device: None,
        created_utc: None,
        state: "not created".into(),
        notes: vec![note],
    }
}

/// Snapshot the live volume (unless told not to), and open the snapshot, or
/// the live volume when there is none, for file reads and raw NTFS reads.
pub fn open_live(
    how: Reading,
    volume: &str,
    st: &mut Status,
    status_path: &Path,
    log: &mut Log,
) -> Opened {
    let mut snapshots = Vec::new();
    let mut shadow_id = None;
    let live = || {
        (
            PathBuf::from(format!("{volume}\\")),
            "live",
            format!(r"\\.\{volume}"),
        )
    };
    let (root, origin, device) = if let Some(why) = how.no_snapshot {
        log.warn(&format!(
            "{why}: reading the live volume {volume}; files in use will fail to copy"
        ));
        snapshots.push(no_snapshot(volume, why));
        live()
    } else {
        let before = shadow_ids(log);
        // before it exists, so that a run killed right after is not silent
        st.made.push(Made {
            kind: MadeKind::Snapshot,
            state: MadeState::Making,
            since_utc: now_utc(),
            id: None,
            volume: Some(volume.into()),
            service: None,
            file: None,
            before,
        });
        set_phase(st, status_path, "snapshot");
        match create_snapshot(volume, log) {
            Ok((id, device, created)) => {
                note_snapshot(st, MadeState::Present, Some(&id));
                st.notes.push(format!(
                    "snapshot {id} ({device}) created for this run; if the run is killed, remove it with: pounce cleanup"
                ));
                let _ = write_status(st, status_path);
                shadow_id = Some(id.clone());
                snapshots.push(Snapshot {
                    volume: volume.into(),
                    id: Some(id),
                    device: Some(device.clone()),
                    created_utc: Some(created),
                    state: "present".into(),
                    notes: Vec::new(),
                });
                (PathBuf::from(format!("{device}\\")), "snapshot", device)
            }
            Err(e) => {
                // when Windows made one after all, the message says so, and
                // cleanup looks for it
                if !e.contains("NOT removed again") {
                    note_snapshot(st, MadeState::Removed, None);
                }
                log.error(&format!("snapshot of {volume} failed: {e}"));
                log.warn("continuing on the live volume: files in use will fail to copy");
                snapshots.push(no_snapshot(volume, e));
                live()
            }
        }
    };
    let ds = DirSource::new(root, volume, origin);
    if let Err(e) = core_targets::Lister::list(&ds, "") {
        log.error(&format!(
            "cannot list the root of {}: {e}",
            ds.os_path("").display()
        ));
    }
    if how.raw.is_some() {
        return Opened {
            kind: "live",
            dir: Some(ds),
            ntfs: None,
            raw_note: how.raw,
            raw_error: None,
            snapshots,
            shadow_id,
        };
    }
    // Opening the volume reads its whole $MFT index, which can take a
    // while on a large volume: say so first, so the wait is visible.
    log.info(&format!("opening {device} for raw NTFS reads"));
    set_phase(st, status_path, "opening the volume for raw NTFS reads");
    let t_raw = Instant::now();
    let mut ntfs = None;
    let mut raw_error = None;
    // a volume can be damaged in ways its reader does not expect, and the
    // snapshot has to go whatever happens
    let opened =
        std::panic::catch_unwind(|| open_raw(&device, volume, origin)).unwrap_or_else(|_| {
            Err(io::Error::other(
                "the NTFS reader failed (see standard error)",
            ))
        });
    match opened {
        Ok(n) => {
            log.info(&format!(
                "raw NTFS reads from {device}: {} (opened in {:.1} s)",
                n.description,
                t_raw.elapsed().as_secs_f64()
            ));
            ntfs = Some(n);
        }
        Err(e) => {
            log.error(&format!("cannot read {device} as NTFS: {e}"));
            raw_error = Some(format!("cannot read {device} as NTFS: {e}"));
        }
    }
    Opened {
        kind: "live",
        dir: Some(ds),
        ntfs,
        raw_note: None,
        raw_error,
        snapshots,
        shadow_id,
    }
}

/// Open what `--source` names: a copied tree, or an NTFS image.
pub fn open_given(path: &Path, volume: &str, log: &mut Log) -> io::Result<Opened> {
    let mut o = Opened {
        kind: "directory",
        dir: None,
        ntfs: None,
        raw_note: None,
        raw_error: None,
        snapshots: Vec::new(),
        shadow_id: None,
    };
    if path.is_dir() {
        o.dir = Some(DirSource::new(path.to_path_buf(), volume, "directory"));
        o.raw_note = Some("a directory source holds no NTFS metadata".into());
    } else {
        o.kind = "ntfs_image";
        let n = NtfsSource::open_image(path, volume)?;
        log.info(&format!("source {}: {}", path.display(), n.description));
        o.ntfs = Some(n);
    }
    Ok(o)
}

/// A volume device as something to read at any offset, and its size.
fn open_disk(device: &str) -> io::Result<(ntfs::Disk, u64)> {
    let mut f = open_for_backup(Path::new(device))?;
    let mut head = vec![0u8; 4096];
    f.seek(SeekFrom::Start(0))?;
    f.read_exact(&mut head)?;
    let len =
        ntfs::ntfs_size_from_boot(&head).ok_or_else(|| io::Error::other("no NTFS boot sector"))?;
    Ok((Box::new(Aligned::new(f, 4096, 1 << 20, len)), len))
}

/// The live volume `drive` (`C:`).
fn live_disk(drive: &str) -> io::Result<ntfs::Disk> {
    open_disk(&format!(r"\\.\{drive}")).map(|d| d.0)
}

/// Open a volume device for raw NTFS reads (metadata only).
fn open_raw(device: &str, volume: &str, origin: &'static str) -> io::Result<NtfsSource> {
    let (disk, len) = open_disk(device)?;
    NtfsSource::open_volume(
        disk,
        0,
        len,
        volume,
        origin,
        format!("NTFS volume of {len} bytes"),
        false,
    )
}

// ------------------------------------------------------------------ host

fn is_skipped_profile(name: &str) -> bool {
    ["Public", "Default", "Default User", "All Users"]
        .iter()
        .any(|x| x.eq_ignore_ascii_case(name))
}

/// The script's rule: two profiles with the same folder name are both kept,
/// each as `<name>_<SID>`.
fn dedupe_names(users: &mut [User], log: &mut Log) {
    let mut by: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (i, u) in users.iter().enumerate() {
        by.entry(u.name.to_lowercase()).or_default().push(i);
    }
    for idx in by.values().filter(|v| v.len() > 1) {
        let mut taken = BTreeSet::new();
        log.warn(&format!(
            "{} profiles share the folder name {}; each is collected as <name>_<SID>",
            idx.len(),
            users[idx[0]].name
        ));
        for (n, &i) in idx.iter().enumerate() {
            let sid = users[i].sid.clone().unwrap_or_else(|| "nosid".into());
            let mut new = format!("{}_{sid}", users[i].name);
            if !taken.insert(new.to_lowercase()) {
                new = format!("{}_{sid}_{}", users[i].name, n + 1);
                taken.insert(new.to_lowercase());
            }
            users[i].name = new;
        }
    }
}

fn folder_users(src: &dyn Source, dir: &str) -> Vec<User> {
    let Ok(list) = core_targets::Lister::list(src, dir) else {
        return Vec::new();
    };
    list.iter()
        .filter(|e| e.is_dir && !is_skipped_profile(&e.name))
        .map(|e| User {
            name: e.name.clone(),
            rel: if dir.is_empty() {
                e.name.clone()
            } else {
                format!("{dir}/{}", e.name)
            },
            sid: None,
        })
        .collect()
}

/// Where CrashControl has Windows write its dumps, relative to the volume
/// root, or the defaults Microsoft documents
/// (learn.microsoft.com/en-us/troubleshoot/windows-server/performance/memory-dump-file-options).
fn crash_paths(live: bool, volume: &str, windir: &str, log: &mut Log) -> (String, String) {
    let set: [Option<String>; 2] = if live {
        #[cfg(windows)]
        let v = api::crash_paths();
        #[cfg(not(windows))]
        let v = [None, None];
        v
    } else {
        [None, None]
    };
    let mut at = [format!("{windir}/MEMORY.DMP"), format!("{windir}/Minidump")];
    for (p, d) in set.into_iter().zip(&mut at) {
        let Some(p) = p.filter(|p| !p.is_empty()) else {
            continue;
        };
        match p.get(..3) {
            Some(r) if r.eq_ignore_ascii_case(&format!("{volume}\\")) => {
                *d = p[3..].trim_end_matches('\\').replace('\\', "/")
            }
            _ => log.warn(&format!(
                "Windows writes crash dumps to {p}, which is not on {volume}; not collected from there"
            )),
        }
    }
    at.into()
}

/// The host as far as it is known before anything on its disk is read:
/// enough for what is taken from the running system.
pub fn host_before(volume: &str) -> HostCtx {
    let windir = live_windir(volume);
    HostCtx {
        live: true,
        volume: volume.into(),
        users: Vec::new(),
        windows: Host {
            system32: Some(system32(volume, &windir)),
            windir,
            ..Default::default()
        },
    }
}

fn system32(volume: &str, windir: &str) -> PathBuf {
    PathBuf::from(format!("{volume}\\{}\\System32", windir.replace('/', "\\")))
}

fn live_windir(volume: &str) -> String {
    std::env::var("SystemRoot")
        .ok()
        .and_then(|r| {
            let v = format!("{}\\", volume.to_ascii_uppercase());
            r.to_ascii_uppercase()
                .starts_with(&v)
                .then(|| r[v.len()..].replace('\\', "/"))
        })
        .unwrap_or_else(|| "Windows".into())
}

/// The profiles on the drives given with `--source-volume`: the folders in
/// `Users` that hold a user hive.
fn given_users(given: &[(String, PathBuf)], log: &mut Log) -> Vec<(String, User)> {
    let mut out = Vec::new();
    for (letter, path) in given {
        // one that does not open is reported when its turn comes
        let Ok(o) = open_given(path, letter, log) else {
            continue;
        };
        let Some(src) = o.source() else { continue };
        let holds_hive = |u: &User| {
            core_targets::Lister::list(src, &u.rel).is_ok_and(|l| {
                l.iter()
                    .any(|e| !e.is_dir && e.name.eq_ignore_ascii_case("NTUSER.DAT"))
            })
        };
        let users = folder_users(src, "Users");
        out.extend(
            users
                .into_iter()
                .filter(holds_hive)
                .map(|u| (letter.clone(), u)),
        );
    }
    out
}

pub fn host_ctx(
    src: &dyn Source,
    live: bool,
    volume: &str,
    given: &[(String, PathBuf)],
    log: &mut Log,
) -> HostCtx {
    let root = core_targets::Lister::list(src, "").unwrap_or_default();
    let find = |n: &str| {
        root.iter()
            .find(|e| e.is_dir && e.name.eq_ignore_ascii_case(n))
            .map(|e| e.name.clone())
    };
    let windir = if live {
        live_windir(volume)
    } else {
        find("Windows").unwrap_or_else(|| "Windows".into())
    };
    let users_dir = find("Users").unwrap_or_else(|| "Users".into());
    let mut users = Vec::new();
    let mut away = given_users(given, log);
    #[cfg(windows)]
    if live {
        let mut seen = BTreeSet::new();
        let mut list = api::profile_list();
        list.sort_by_key(|(sid, _)| sid.ends_with(".bak"));
        let prefix = format!("{}\\", volume.to_ascii_uppercase());
        for (sid, path) in list {
            let base_sid = sid.trim_end_matches(".bak");
            if matches!(base_sid, "S-1-5-18" | "S-1-5-19" | "S-1-5-20") {
                continue;
            }
            let lower = path.to_lowercase();
            if lower.ends_with("\\systemprofile")
                || lower.ends_with("\\localservice")
                || lower.ends_with("\\networkservice")
            {
                continue;
            }
            let b = path.as_bytes();
            if b.len() < 4 || !b[0].is_ascii_alphabetic() || &b[1..3] != b":\\" {
                log.warn(&format!(
                    "profile {path} ({sid}) is not on a drive of this host; not collected"
                ));
                continue;
            }
            let own = path.to_ascii_uppercase().starts_with(&prefix);
            let rel = path[3..].trim_end_matches('\\').replace('\\', "/");
            if !seen.insert(path.to_lowercase()) {
                log.warn(&format!(
                    "ProfileList holds more than one key for {path}; ignoring {sid}"
                ));
                continue;
            }
            let (parent, leaf) = match rel.rfind('/') {
                Some(i) => (rel[..i].to_string(), rel[i + 1..].to_string()),
                None => (String::new(), rel.clone()),
            };
            if !own {
                // whether it is there shows when its drive is read
                away.push((
                    path[..2].to_ascii_uppercase(),
                    User {
                        name: leaf,
                        rel,
                        sid: Some(sid),
                    },
                ));
                continue;
            }
            let exists = core_targets::Lister::list(src, &parent)
                .map(|l| {
                    l.iter()
                        .any(|e| e.is_dir && e.name.eq_ignore_ascii_case(&leaf))
                })
                .unwrap_or(false);
            if !exists {
                log.warn(&format!(
                    "profile path not present (roaming or unmounted?): {path}"
                ));
                continue;
            }
            users.push(User {
                name: leaf,
                rel,
                sid: Some(sid),
            });
        }
    }
    if !live {
        users = folder_users(src, &users_dir);
    }
    // two profiles on different drives can share a folder name too
    let own = users.len();
    users.extend(away.iter().map(|(_, u)| u.clone()));
    dedupe_names(&mut users, log);
    for (slot, u) in away.iter_mut().zip(users.drain(own..)) {
        slot.1 = u;
    }
    let old_root = find("Windows.old");
    let mut old_users = match &old_root {
        Some(r) => {
            let ou = format!("{r}/Users");
            folder_users(src, &ou)
        }
        None => Vec::new(),
    };
    dedupe_names(&mut old_users, log);
    #[cfg(windows)]
    let hku_sids = if live { api::hku_sids() } else { Vec::new() };
    #[cfg(not(windows))]
    let hku_sids = Vec::new();
    let system32 = live.then(|| system32(volume, &windir));
    let (crash_dump, minidump_dir) = crash_paths(live, volume, &windir, log);
    HostCtx {
        live,
        volume: volume.into(),
        users,
        windows: Host {
            windir,
            old_users,
            away,
            hku_sids,
            system32,
            crash_dump,
            minidump_dir,
        },
    }
}
