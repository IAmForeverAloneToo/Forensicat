//! Which files of a volume in a disk image Forensicat reads.
//!
//! A Windows system volume holds hundreds of thousands of files and Forensicat
//! decodes a few dozen kinds. From an image it reads
//!
//! - the files that `pounce` takes from a running system in its `standard`
//!   profile, by the same target list and the same code
//!   (`forensicat_core::pick`), so that an image and a collection of one
//!   system give the same files;
//! - and, because an image is searched whole, the files its decoders read
//!   wherever else they lie: the list's `anywhere` rules.
//!
//! Both are in `crates/pounce/targets/windows.yaml`. The decoders check every
//! file's content, so one that is not what its name says is reported as
//! unsupported, as in a collected folder. `--image-files all` takes every
//! allocated file instead (docs/disk-images.md).

use std::collections::{BTreeMap, BTreeSet, HashMap};

use forensicat_core::pick::{self, Decision, Place, Tree, User, NTFS_METADATA};
use forensicat_core::targets::{self, any_case, Cached, Kind, Lister, Meta, Scope, Target};
use sootmark_disk::{FileEntry, StreamKind};

/// The profile whose files an image gives.
const PROFILE: &str = "standard";

/// What chose a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum By<'a> {
    /// A target of the collector's.
    Target(&'a str),
    /// A rule for files wherever they lie.
    Anywhere(&'a str),
}

/// The target list, ready for the volumes of an image.
pub struct Chooser {
    list: targets::List,
}

impl Chooser {
    pub fn new() -> Result<Chooser, String> {
        let list = targets::parse_list(targets::WINDOWS)
            .map_err(|e| format!("built-in target list: {e}"))?;
        Ok(Chooser { list })
    }

    /// The files of a volume to read, as positions in `entries`, each with
    /// what chose it. `ntfs`: the volume has NTFS metadata.
    pub fn choose(&self, entries: &[FileEntry], ntfs: bool) -> BTreeMap<usize, By<'_>> {
        let mut out = BTreeMap::new();
        let mut tree = Tree::new();
        let mut at: HashMap<String, usize> = HashMap::new();
        for (i, e) in entries.iter().enumerate() {
            if e.kind != StreamKind::Data || e.stream.is_some() {
                continue;
            }
            let meta = Meta {
                mtime_unix: e
                    .times
                    .modified
                    .and_then(|t| t.ticks())
                    .map(|t| t.div_euclid(10_000_000)),
                ..Meta::default()
            };
            tree.file(&e.path, e.size, meta);
            at.entry(pick::key(&e.path)).or_insert(i);
        }
        tree.sort();
        let system = System::of(&tree, entries);
        let cache = Cached::new(&tree);
        let place = system.place(&cache);
        for t in self.targets(&system) {
            if t.kind == Kind::NtfsMetadata && ntfs {
                let metadata = entries.iter().enumerate().filter(|(_, e)| is_metadata(e));
                for (i, _) in metadata {
                    out.entry(i).or_insert(By::Target(&t.id));
                }
            }
            for path in pick::files(&place, t) {
                if let Some(&i) = at.get(&path.to_lowercase()) {
                    out.entry(i).or_insert(By::Target(&t.id));
                }
            }
        }
        for (i, e) in entries.iter().enumerate() {
            if e.kind != StreamKind::Data || e.stream.is_some() || out.contains_key(&i) {
                continue;
            }
            if let Some(rule) = self.anywhere(&e.path) {
                out.insert(i, By::Anywhere(rule));
            }
        }
        out
    }

    /// The targets a run of `pounce` in the standard profile works through
    /// on this volume: those of the system's own drive, or those of any
    /// other drive and of the profiles that lie there.
    fn targets(&self, system: &System) -> impl Iterator<Item = &Target> {
        let none = BTreeSet::new();
        let choice = pick::Choice {
            profile: PROFILE,
            includes: &none,
            skips: &none,
            // a secret that the collector records with its hash and without
            // its contents is read here for no more than that either
            sensitive: false,
            priority: false,
        };
        let windows = system.windows;
        self.list
            .targets
            .iter()
            .filter(move |t| match t.scope {
                Scope::User => true,
                Scope::OtherVolume => !windows,
                _ => windows,
            })
            .filter(|t| !matches!(pick::decide(t, &choice), Decision::Skip(_)))
            .collect::<Vec<_>>()
            .into_iter()
    }

    /// The rule that takes a file wherever it lies.
    fn anywhere(&self, path: &[String]) -> Option<&str> {
        let path: Vec<Vec<char>> = path.iter().map(|c| any_case(c)).collect();
        let rule = self.list.anywhere.iter().find(|r| r.takes(&path))?;
        Some(&rule.id)
    }
}

fn is_metadata(e: &FileEntry) -> bool {
    e.kind == StreamKind::Data
        && NTFS_METADATA.iter().any(|(_, path, stream)| {
            e.stream.as_deref() == *stream
                && e.path.len() == path.len()
                && e.path.iter().zip(*path).all(|(a, b)| a == b)
        })
}

/// What the target list needs to know of a volume.
struct System {
    /// The volume has a Windows folder.
    windows: bool,
    windir: String,
    users: Vec<User>,
    old_users: Vec<User>,
}

impl System {
    fn of(tree: &Tree, entries: &[FileEntry]) -> System {
        let root = tree.list("").unwrap_or_default();
        let find = |n: &str| {
            root.iter()
                .find(|e| e.is_dir && e.name.eq_ignore_ascii_case(n))
                .map(|e| e.name.clone())
        };
        let windir = find("Windows");
        // The collector knows the profiles from the registry. Here they are
        // the folders in Users, and every other folder that holds a user
        // hive: a profile can lie anywhere.
        let mut users = find("Users").map_or(Vec::new(), |u| pick::folder_users(tree, &u));
        let mut known: BTreeSet<String> = users.iter().map(|u| u.rel.to_lowercase()).collect();
        for e in entries {
            let Some((name, folder)) = e.path.split_last() else {
                continue;
            };
            let hive = name.eq_ignore_ascii_case("NTUSER.DAT")
                && e.kind == StreamKind::Data
                && e.stream.is_none();
            if hive && !of_windows(folder) && known.insert(pick::key(folder)) {
                users.push(User {
                    name: folder.last().cloned().unwrap_or_default(),
                    rel: folder.join("/"),
                    sid: None,
                });
            }
        }
        System {
            windows: windir.is_some(),
            windir: windir.unwrap_or_else(|| "Windows".into()),
            users,
            old_users: find("Windows.old").map_or(Vec::new(), |o| {
                pick::folder_users(tree, &format!("{o}/Users"))
            }),
        }
    }

    fn place<'a>(&'a self, src: &'a Cached<'a>) -> Place<'a> {
        Place {
            src,
            users: &self.users,
            old_users: &self.old_users,
            web_roots: &[],
            docker_roots: &[],
            vars: BTreeMap::from([("windir", self.windir.clone()), ("volume", "C:".into())]),
        }
    }
}

/// A folder with a user hive that is no user's profile: the volume's root,
/// the templates for new profiles, and what belongs to Windows itself or to
/// the one before it.
fn of_windows(folder: &[String]) -> bool {
    let is = |c: &String, names: &[&str]| names.iter().any(|n| n.eq_ignore_ascii_case(c));
    match (folder.first(), folder.last()) {
        (Some(first), Some(last)) => {
            is(first, &["Windows", "Windows.old"])
                || is(last, &["Default", "Default User", "Public", "All Users"])
        }
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The `anywhere` rule for a path. The browsers' rules count as one.
    fn s(p: &str) -> Option<&'static str> {
        static CHOOSER: std::sync::OnceLock<Chooser> = std::sync::OnceLock::new();
        let c = CHOOSER.get_or_init(|| Chooser::new().unwrap());
        let v: Vec<String> = p.split('/').map(String::from).collect();
        match c.anywhere(&v) {
            Some(r) if r.starts_with("browser") => Some("browser"),
            r => r,
        }
    }

    fn file(path: &str) -> FileEntry {
        let (path, stream) = match path.split_once(':') {
            Some((a, b)) => (a, Some(b.to_string())),
            None => (path, None),
        };
        FileEntry {
            path: path.split('/').map(String::from).collect(),
            record: 0,
            stream,
            kind: StreamKind::Data,
            size: 1,
            times: Default::default(),
        }
    }

    /// What is chosen of these files, each as `path by`.
    fn chosen(paths: &[&str]) -> Vec<String> {
        let entries: Vec<FileEntry> = paths.iter().map(|p| file(p)).collect();
        let c = Chooser::new().unwrap();
        c.choose(&entries, true)
            .into_iter()
            .map(|(i, by)| match by {
                By::Target(id) => format!("{} target {id}", paths[i]),
                By::Anywhere(id) => format!("{} anywhere {id}", paths[i]),
            })
            .collect()
    }

    #[test]
    fn a_system_volume_gives_what_a_live_run_takes() {
        assert_eq!(
            chosen(&[
                "$MFT",
                "$LogFile",
                "$Bitmap",
                "$Extend/$UsnJrnl:$J",
                "$Extend/$UsnJrnl:$Max",
                "$Secure:$SDS",
                "Windows/System32/config/SYSTEM",
                "Windows/System32/config/SYSTEM.LOG1",
                "Windows/System32/drivers/etc/hosts",
                "Windows/System32/notepad.exe",
                "Users/alice/NTUSER.DAT",
                "Users/alice/.ssh/id_ed25519",
                "Users/alice/OneDrive - Example/Desktop/tool.lnk",
                "Users/alice/Downloads/tool.lnk",
                "Users/alice/Downloads/photo.jpg",
                "Users/Default/AppData/Local/IconCache.db",
                // a profile outside Users
                "Profiles/bob/NTUSER.DAT",
                "Profiles/bob/AppData/Local/IconCache.db",
                "Windows.old/Windows/SchedLgU.txt",
                "Windows.old/Users/carol/NTUSER.DAT",
                "hiberfil.sys",
            ]),
            [
                "$MFT target filesystem.ntfs_metadata",
                "$LogFile target filesystem.ntfs_metadata",
                "$Extend/$UsnJrnl:$J target filesystem.ntfs_metadata",
                "$Extend/$UsnJrnl:$Max target filesystem.ntfs_metadata",
                "Windows/System32/config/SYSTEM target credential_hives.system",
                "Windows/System32/config/SYSTEM.LOG1 target credential_hives.system",
                "Windows/System32/drivers/etc/hosts target persistence.hosts",
                "Users/alice/NTUSER.DAT target registry.ntuser",
                "Users/alice/.ssh/id_ed25519 target userdata.ssh",
                "Users/alice/OneDrive - Example/Desktop/tool.lnk target userdata.desktop_lnk",
                "Users/alice/Downloads/tool.lnk anywhere lnk",
                "Profiles/bob/NTUSER.DAT target registry.ntuser",
                "Profiles/bob/AppData/Local/IconCache.db target userdata.iconcache_legacy",
                "Windows.old/Windows/SchedLgU.txt target windows_old.schedlgu",
                "Windows.old/Users/carol/NTUSER.DAT target windows_old.user_hives",
            ]
        );
    }

    #[test]
    fn a_volume_without_windows_is_another_drive() {
        assert_eq!(
            chosen(&[
                "$MFT",
                "$Recycle.Bin/S-1-5-21-1-2-3-1001/$RABC123.docx",
                "inetpub/logs/LogFiles/W3SVC1/u_ex260101.log",
                "ProgramData/Tailscale/tailscaled.log",
                "Users/alice/NTUSER.DAT",
                "Users/alice/AppData/Local/IconCache.db",
                "Backup/Security.evtx",
                "Backup/notes.txt",
            ]),
            [
                "$MFT target other_volumes.ntfs_metadata",
                "$Recycle.Bin/S-1-5-21-1-2-3-1001/$RABC123.docx target other_volumes.recycle_bin",
                "inetpub/logs/LogFiles/W3SVC1/u_ex260101.log target other_volumes.iis_logs",
                "Users/alice/NTUSER.DAT target registry.ntuser",
                "Users/alice/AppData/Local/IconCache.db target userdata.iconcache_legacy",
                "Backup/Security.evtx anywhere event_log",
            ]
        );
    }

    #[test]
    fn selects_the_decoded_artifacts() {
        assert_eq!(
            s("Windows/System32/winevt/Logs/Security.evtx"),
            Some("event_log")
        );
        assert_eq!(s("Windows/System32/config/SYSTEM"), Some("registry"));
        assert_eq!(s("Windows/System32/config/SYSTEM.LOG1"), Some("registry"));
        assert_eq!(
            s("Windows/System32/config/RegBack/SOFTWARE"),
            Some("registry")
        );
        assert_eq!(s("Windows/System32/SYSTEM"), None);
        assert_eq!(s("Users/alice/NTUSER.DAT"), Some("registry"));
        assert_eq!(s("Users/alice/ntuser.dat.LOG2"), Some("registry"));
        assert_eq!(
            s("Users/alice/AppData/Local/Microsoft/Windows/UsrClass.dat"),
            Some("registry")
        );
        assert_eq!(
            s("Windows/AppCompat/Programs/Amcache.hve"),
            Some("registry")
        );
        assert_eq!(s("Windows/Prefetch/CMD.EXE-0BD30981.pf"), Some("prefetch"));
        assert_eq!(s("Users/a/Desktop/x.lnk"), Some("lnk"));
        assert_eq!(
            s("Users/a/AppData/Roaming/Microsoft/Windows/Recent/AutomaticDestinations/5f7b5f1e01b83767.automaticDestinations-ms"),
            Some("jump_list")
        );
        assert_eq!(
            s("Users/a/AppData/Roaming/Microsoft/Windows/Recent/CustomDestinations/ABCDEFGHIJ0123456789.temp"),
            Some("jump_list")
        );
        assert_eq!(
            s("$Recycle.Bin/S-1-5-21-1-2-3-1001/$IABC123.txt"),
            Some("recycle_bin")
        );
        assert_eq!(s("$Recycle.Bin/S-1-5-21-1-2-3-1001/$RABC123.txt"), None);
        assert_eq!(s("RECYCLER/S-1-5-21-1/INFO2"), Some("recycle_bin"));
        assert_eq!(s("Windows/appcompat/pca/PcaAppLaunchDic.txt"), Some("pca"));
        assert_eq!(s("Windows/INF/setupapi.dev.log"), Some("setupapi"));
        assert_eq!(
            s("Windows/System32/LogFiles/Firewall/pfirewall.log.old"),
            Some("firewall_log")
        );
        assert_eq!(
            s("Users/a/Documents/20260101/PowerShell_transcript.HOST.abc.20260101.txt"),
            Some("powershell_transcript")
        );
        assert_eq!(
            s("ProgramData/Microsoft/Windows Defender/Scans/History/Service/DetectionHistory/02/{GUID}"),
            Some("defender_detection_history")
        );
        assert_eq!(
            s("Users/a/AppData/Local/Google/Chrome/User Data/Default/History"),
            Some("browser")
        );
        assert_eq!(
            s("Users/a/AppData/Local/Microsoft/Edge/User Data/Default/Network/Cookies-journal"),
            Some("browser")
        );
        assert_eq!(
            s("Users/a/AppData/Roaming/Mozilla/Firefox/Profiles/x.default/places.sqlite-wal"),
            Some("browser")
        );
        assert_eq!(s("Users/a/Documents/History"), None);
        for n in [
            "Login Data",
            "Login Data For Account-journal",
            "Top Sites",
            "Shortcuts",
            "Favicons",
            "Media History",
            "Network Action Predictor",
            "DIPS-wal",
            "Collections/collectionsSQLite",
            "Preferences",
            "Secure Preferences",
            "Bookmarks",
            "Bookmarks.bak",
            "AccountBookmarks",
            "Current Tabs",
            "Last Session",
            "Sessions/Tabs_13442623499256851",
            "Cache/index",
            "Cache/Cache_Data/data_1",
            "Cache/Cache_Data/sqldb0",
        ] {
            let p = format!("Users/a/AppData/Local/Google/Chrome/User Data/Default/{n}");
            assert_eq!(s(&p), Some("browser"), "{p}");
            let p = format!("Users/a/AppData/Roaming/Opera Software/Opera Stable/{n}");
            assert_eq!(s(&p), Some("browser"), "{p}");
        }
        for n in [
            "Cache/Cache_Data/f_00001a",
            "GPUCache/data_1",
            "Visited Links",
        ] {
            let p = format!("Users/a/AppData/Local/Google/Chrome/User Data/Default/{n}");
            assert_eq!(s(&p), None, "{p}");
        }
        for n in [
            "formhistory.sqlite",
            "permissions.sqlite",
            "favicons.sqlite-wal",
            "content-prefs.sqlite",
            "logins.db",
            "logins.json",
            "logins-backup.json",
            "extensions.json",
            "sessionstore.jsonlz4",
            "sessionstore-backups/recovery.baklz4",
            "cache2/entries/0FC75AE6B4B3A5B1C1C0A7B3C6C3F2B1A0E9D8C7",
        ] {
            let p = format!("Users/a/AppData/Local/Mozilla/Firefox/Profiles/x.default/{n}");
            assert_eq!(s(&p), Some("browser"), "{p}");
        }
        for n in ["key4.db", "cache2/index", "prefs.js"] {
            let p = format!("Users/a/AppData/Local/Mozilla/Firefox/Profiles/x.default/{n}");
            assert_eq!(s(&p), None, "{p}");
        }
        assert_eq!(s("Users/a/Desktop/logins.json"), None);
        assert_eq!(s("Windows/System32/sru/SRUDB.dat"), Some("srum"));
        assert_eq!(s("Windows/System32/sru/SRU.log"), Some("srum"));
        assert_eq!(
            s("Users/a/AppData/Local/ConnectedDevicesPlatform/L.a/ActivitiesCache.db"),
            Some("windows_timeline")
        );
        assert_eq!(
            s("Users/a/AppData/Local/ConnectedDevicesPlatform/L.a/ActivitiesCache.db-wal"),
            Some("windows_timeline")
        );
        assert_eq!(s("Users/a/Desktop/ActivitiesCache.db"), None);
        assert_eq!(
            s("Users/a/AppData/Local/Microsoft/Windows/Notifications/wpndatabase.db-shm"),
            Some("windows_push_notifications")
        );
        assert_eq!(
            s("Users/a/AppData/Local/Microsoft/Windows/Notifications/wpnidm/x.png"),
            None
        );
        assert_eq!(
            s("Users/a/AppData/Local/Microsoft/Windows/WebCache/WebCacheV01.dat"),
            Some("webcache")
        );
        assert_eq!(
            s("Users/a/AppData/Local/Microsoft/Windows/WebCache/V0100024.log"),
            Some("webcache")
        );
        assert_eq!(
            s("Users/a/AppData/Local/Microsoft/Windows/WebCache/other.dat"),
            None
        );
        assert_eq!(
            s("Windows/System32/Tasks/Microsoft/Windows/Defrag/ScheduledDefrag"),
            Some("scheduled_task")
        );
        assert_eq!(s("Windows/SysWOW64/Tasks/x"), Some("scheduled_task"));
        assert_eq!(s("Windows/Tasks/At1.job"), Some("scheduled_task"));
        assert_eq!(s("Windows/Tasks/SA.DAT"), None);
        assert_eq!(s("Users/a/Tasks/x"), None);
        for n in ["qmgr.db", "edb.log", "edb.chk", "qmgr.jfm", "qmgr0.dat"] {
            let p = format!("ProgramData/Microsoft/Network/Downloader/{n}");
            assert_eq!(s(&p), Some("bits"), "{p}");
        }
        assert_eq!(s("ProgramData/Other/Downloader/qmgr.db"), None);
        for n in [
            "Current.mdb",
            "{8FA5CCA3-2D3D-446F-95F7-984E0701F416}.mdb",
            "Svc.log",
            "Current.jfm",
        ] {
            let p = format!("Windows/System32/LogFiles/Sum/{n}");
            assert_eq!(s(&p), Some("user_access_logging"), "{p}");
        }
        assert_eq!(s("Users/a/Sum/Current.mdb"), None);
        for (p, want) in [
            (
                "ProgramData/Microsoft/Diagnosis/EventTranscript/EventTranscript.db-wal",
                Some("windows_event_transcript"),
            ),
            (
                "ProgramData/Microsoft/Windows/CapabilityAccessManager/CapabilityAccessManager.db",
                Some("windows_app_permissions"),
            ),
            (
                "Users/a/AppData/Local/CoreAIPlatform.00/UKP/{DA73A0DB-DDF4-4A81-9506-CCB5DE8B0F14}/ukg.db",
                Some("windows_recall"),
            ),
            ("Users/a/ukg.db", None),
            (
                "ProgramData/Microsoft/Windows/WER/ReportArchive/AppCrash_x.exe_1/Report.wer",
                Some("windows_error_report"),
            ),
            (
                "Users/a/AppData/Local/Packages/Microsoft.WindowsNotepad_8wekyb3d8bbwe/LocalState/TabState/x.0.bin",
                Some("windows_notepad"),
            ),
            ("Users/a/TabState/x.bin", None),
        ] {
            assert_eq!(s(p), want, "{p}");
        }
        assert_eq!(
            s("Users/a/AppData/Local/Microsoft/Outlook/a@example.com.ost"),
            Some("outlook_pst")
        );
        assert_eq!(
            s("Users/a/Documents/Outlook Files/Archive.PST"),
            Some("outlook_pst")
        );
        assert_eq!(s("Users/a/Documents/notes.post"), None);
        assert_eq!(
            s("Windows/System32/WDI/LogFiles/BootPerfDiagLogger.etl"),
            Some("etl")
        );
        assert_eq!(s("Windows/Prefetch/ReadyBoot/ReadyBoot.etl"), Some("etl"));
        assert_eq!(s("Windows/Panther/setup.etl"), Some("etl"));
        assert_eq!(
            s("Windows/System32/LogFiles/WMI/RtBackup/EtwRTEventLog-System.ETL"),
            Some("etl")
        );
        assert_eq!(s("Windows/Logs/CBS/CBS.log"), None);
        assert_eq!(s("Users/a/Documents/trace.etl.txt"), None);
        assert_eq!(s("Windows/System32/notepad.exe"), None);
    }

    #[test]
    fn selects_application_logs() {
        const DEFENDER: &str = "ProgramData/Microsoft/Windows Defender/Support";
        const ROAMING: &str = "Users/a/AppData/Roaming";
        for (p, want) in [
            (format!("{DEFENDER}/MPLog-20200801-144809.log"), "defender_log"),
            (format!("{DEFENDER}/MPDetection-20210213-115635.log"), "defender_log"),
            ("Windows/Temp/MpCmdRun.log".into(), "defender_log"),
            ("ProgramData/AnyDesk/ad_svc.trace".into(), "anydesk"),
            (format!("{ROAMING}/AnyDesk/ad_1a2b/ad.trace"), "anydesk"),
            ("ProgramData/AnyDesk/connection_trace.txt".into(), "anydesk"),
            (format!("{ROAMING}/AnyDesk/file_transfer_trace.txt"), "anydesk"),
            ("Program Files/TeamViewer/Connections_incoming.txt".into(), "teamviewer"),
            ("Program Files/TeamViewer/TeamViewer15_Logfile_OLD.log".into(), "teamviewer"),
            (format!("{ROAMING}/TeamViewer/Connections.txt"), "teamviewer"),
            ("Program Files (x86)/ScreenConnect/App_Data/Session.db-wal".into(), "screenconnect"),
            ("Program Files (x86)/ScreenConnect/App_Data/User.xml".into(), "screenconnect"),
            ("ProgramData/ScreenConnect Client (0123456789abcdef)/user.config".into(), "screenconnect"),
            (
                format!("{ROAMING}/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt"),
                "powershell_history",
            ),
            (
                "ProgramData/Microsoft/IntuneManagementExtension/Logs/IntuneManagementExtension.log".into(),
                "intune_log",
            ),
        ] {
            assert_eq!(s(&p), Some(want), "{p}");
        }
        for p in [
            "ProgramData/AnyDesk/service.conf",
            "Users/a/Desktop/connection_trace.txt",
            "Program Files/Other/user.config",
            "Program Files/TeamViewer/TeamViewer.exe",
            "ProgramData/Microsoft/Windows Defender/Support/MPOperationalEvents.txt",
        ] {
            assert_eq!(s(p), None, "{p}");
        }
    }
}
