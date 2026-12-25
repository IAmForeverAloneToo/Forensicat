//! Which files of a volume in a disk image Forensicat reads.
//!
//! A Windows system volume holds hundreds of thousands of files and Forensicat
//! decodes a few dozen kinds, so by default only the files those decoders
//! read are taken from an image, chosen by path and name the way a triage
//! collector chooses them (the same files the DFIR collector and KAPE's
//! public target lists copy). Each rule names the decoder it feeds. The
//! decoders still check every selected file's content, so a file selected
//! by name that is not what its name says is reported as unsupported, as in
//! a collected directory. `--image-files all` takes every allocated file
//! instead (see docs/disk-images.md).
//!
//! Matching ignores letter case, as Windows does. A new decoder that reads a
//! file kind from collections needs a rule here to read it from images too.

/// The rule that selects a file at `path` (components from the volume root)
/// and data stream `stream` (`None`: the file's content), or `None`.
pub fn select(path: &[String], stream: Option<&str>) -> Option<&'static str> {
    let lower: Vec<String> = path.iter().map(|c| c.to_lowercase()).collect();
    let l: Vec<&str> = lower.iter().map(String::as_str).collect();
    if let Some(s) = stream {
        // The USN change journal's records are the $J stream of
        // $Extend\$UsnJrnl; no other alternate data stream is decoded.
        return (l == ["$extend", "$usnjrnl"] && s.eq_ignore_ascii_case("$J"))
            .then_some("usn_journal");
    }
    let name = *l.last()?;
    let parent = if l.len() >= 2 { l[l.len() - 2] } else { "" };
    if l == ["$mft"] {
        return Some("mft");
    }
    if l == ["$logfile"] {
        return Some("ntfs_log");
    }
    if name.ends_with(".evtx") {
        return Some("event_log");
    }
    if is_hive_or_log(name, parent) {
        return Some("registry");
    }
    if name.ends_with(".pf") {
        return Some("prefetch");
    }
    if name.ends_with(".lnk") {
        return Some("lnk");
    }
    if name.ends_with(".automaticdestinations-ms") || name.ends_with(".customdestinations-ms") {
        return Some("jump_list");
    }
    // Explorer writes a custom jump list to a temporary file in the same
    // folder before renaming it; the decoder recognises one by content.
    if parent == "customdestinations" {
        return Some("jump_list");
    }
    if l.len() == 3 && l[0] == "$recycle.bin" && name.starts_with("$i") {
        return Some("recycle_bin");
    }
    if name == "info2" && l.iter().any(|c| *c == "recycler" || *c == "recycled") {
        return Some("recycle_bin");
    }
    if matches!(
        name,
        "pcaapplaunchdic.txt" | "pcageneraldb0.txt" | "pcageneraldb1.txt"
    ) {
        return Some("pca");
    }
    if name.starts_with("setupapi") && name.ends_with(".log") {
        return Some("setupapi");
    }
    if name.starts_with("pfirewall.log") || (parent == "firewall" && name.contains(".log")) {
        return Some("firewall_log");
    }
    if name.starts_with("powershell_transcript.") && name.ends_with(".txt") {
        return Some("powershell_transcript");
    }
    const DETECTION: [&str; 5] = [
        "windows defender",
        "scans",
        "history",
        "service",
        "detectionhistory",
    ];
    if l.windows(DETECTION.len()).any(|w| w == DETECTION) {
        return Some("defender_detection_history");
    }
    if is_browser_file(&l, name) {
        return Some("browser");
    }
    if parent == "sru" {
        return Some("srum");
    }
    // The Windows Timeline (ConnectedDevicesPlatform\<account>\ActivitiesCache.db)
    // and the push notification database (Windows\Notifications\wpndatabase.db),
    // with their -wal and -shm files
    let sqlite_base = ["-wal", "-shm", "-journal"]
        .iter()
        .find_map(|s| name.strip_suffix(s))
        .unwrap_or(name);
    if sqlite_base == "activitiescache.db" && l.contains(&"connecteddevicesplatform") {
        return Some("windows_timeline");
    }
    if sqlite_base == "wpndatabase.db" && parent == "notifications" {
        return Some("windows_push_notifications");
    }
    // WebCacheV01.dat and the ESE files beside it (V01*.log, V01.chk,
    // V01res*.jrs, WebCacheV01.jfm), which the decoder lists
    if parent == "webcache" && (name.starts_with("webcachev") || name.starts_with("v01")) {
        return Some("webcache");
    }
    // User Access Logging: the databases of LogFiles\Sum with the ESE files
    // beside them
    if parent == "sum" && l.contains(&"logfiles") {
        return Some("user_access_logging");
    }
    // The diagnostic events, the record of camera and microphone use, and
    // Recall's window database (CoreAIPlatform.00\UKP\{GUID}\ukg.db)
    if sqlite_base == "eventtranscript.db" {
        return Some("windows_event_transcript");
    }
    if sqlite_base == "capabilityaccessmanager.db" {
        return Some("windows_app_permissions");
    }
    if sqlite_base == "ukg.db" && l.contains(&"ukp") {
        return Some("windows_recall");
    }
    // Windows Error Reporting's reports and Notepad's tabs and windows
    if name.ends_with(".wer") {
        return Some("windows_error_report");
    }
    if name.ends_with(".bin")
        && matches!(parent, "tabstate" | "windowstate")
        && l.iter().any(|c| c.starts_with("microsoft.windowsnotepad_"))
    {
        return Some("windows_notepad");
    }
    // Scheduled tasks: the XML files under System32\Tasks (SysWOW64\Tasks for
    // 32-bit) in the task folders, and Windows\Tasks\*.job
    if l.windows(2)
        .any(|w| w[1] == "tasks" && matches!(w[0], "system32" | "syswow64"))
        || (parent == "tasks" && name.ends_with(".job"))
    {
        return Some("scheduled_task");
    }
    // BITS: qmgr.db with the ESE files beside it, qmgr0.dat and qmgr1.dat
    // (ProgramData, or All Users\Application Data on Windows XP)
    if parent == "downloader"
        && (name.starts_with("qmgr") || name.starts_with("edb"))
        && l.contains(&"network")
    {
        return Some("bits");
    }
    if let Some(r) = application_log(&l, name, sqlite_base) {
        return Some(r);
    }
    // Outlook data files are usually under AppData\Local\Microsoft\Outlook
    // or Documents\Outlook Files, but a PST can be saved anywhere, so the
    // extension decides wherever the file is. In a
    // folder the decoder recognises a store by its !BDN header whatever its
    // name; from an image only these names are taken by default.
    if name.ends_with(".pst") || name.ends_with(".ost") {
        return Some("outlook_pst");
    }
    // Event trace logs sit in many folders (the WDI boot and shutdown
    // traces, ReadyBoot's beside Prefetch, Windows Error Reporting's, and
    // any an administrator or a tool recorded), so the extension decides
    // wherever the file is. The decoder still checks each one's content.
    if name.ends_with(".etl") {
        return Some("etl");
    }
    None
}

/// A hive Windows keeps (`config\SYSTEM` and its siblings, `NTUSER.DAT`,
/// `UsrClass.dat`, `Amcache.hve`), or one of its transaction logs
/// (`.LOG`, `.LOG1`, `.LOG2`) beside it.
fn is_hive_or_log(name: &str, parent: &str) -> bool {
    let base = ["", ".log", ".log1", ".log2"]
        .iter()
        .rev()
        .find_map(|suffix| {
            if suffix.is_empty() {
                Some(name)
            } else {
                name.strip_suffix(suffix)
            }
        })
        .unwrap_or(name);
    match base {
        "ntuser.dat" | "usrclass.dat" | "amcache.hve" => true,
        "system" | "software" | "sam" | "security" | "default" => {
            parent == "config" || parent == "regback"
        }
        _ => false,
    }
}

/// The logs `crate::applogs` reads, in the folders their programs keep them.
fn application_log(l: &[&str], name: &str, sqlite_base: &str) -> Option<&'static str> {
    let within = |folder: &str| l[..l.len() - 1].contains(&folder);
    if within("windows defender")
        && (name.starts_with("mplog-") || name.starts_with("mpdetection-"))
        && name.ends_with(".log")
        || name == "mpcmdrun.log"
    {
        return Some("defender_log");
    }
    if within("anydesk")
        && (name.ends_with(".trace")
            || matches!(name, "connection_trace.txt" | "file_transfer_trace.txt"))
    {
        return Some("anydesk");
    }
    if within("teamviewer")
        && (name.starts_with("connections") && name.ends_with(".txt")
            || name.starts_with("teamviewer") && name.contains("_logfile"))
    {
        return Some("teamviewer");
    }
    if within("screenconnect") && (sqlite_base == "session.db" || name == "user.xml")
        || name == "user.config" && l.iter().any(|c| c.starts_with("screenconnect client"))
    {
        return Some("screenconnect");
    }
    if within("psreadline") && name.ends_with("_history.txt") {
        return Some("powershell_history");
    }
    if within("intunemanagementextension") && name.contains(".log") {
        return Some("intune_log");
    }
    None
}

/// The files of a Chromium browser's profile under a `User Data` or
/// `Opera Software` folder, and of Firefox's under `Profiles`, that
/// Forensicat reads (docs/browser.md, docs/browser-profile.md), databases with
/// their `-wal`, `-journal` and `-shm` files. A cache's `f_xxxxxx` files are
/// bodies alone, which are not read.
fn is_browser_file(l: &[&str], name: &str) -> bool {
    let base = ["-wal", "-journal", "-shm"]
        .iter()
        .find_map(|s| name.strip_suffix(s))
        .unwrap_or(name);
    let parent = l.len().checked_sub(2).map_or("", |i| l[i]);
    if l.contains(&"user data") || l.contains(&"opera software") {
        return matches!(
            base,
            "history"
                | "cookies"
                | "web data"
                | "extension activity"
                | "login data"
                | "login data for account"
                | "top sites"
                | "shortcuts"
                | "favicons"
                | "media history"
                | "network action predictor"
                | "dips"
                | "collectionssqlite"
        ) || matches!(
            name,
            "preferences"
                | "secure preferences"
                | "bookmarks"
                | "bookmarks.bak"
                | "accountbookmarks"
                | "current session"
                | "current tabs"
                | "last session"
                | "last tabs"
        ) || parent == "sessions"
            || matches!(parent, "cache" | "cache_data") && !name.starts_with("f_");
    }
    if l.contains(&"profiles") {
        return matches!(
            base,
            "places.sqlite"
                | "cookies.sqlite"
                | "downloads.sqlite"
                | "formhistory.sqlite"
                | "permissions.sqlite"
                | "favicons.sqlite"
                | "content-prefs.sqlite"
                | "logins.db"
        ) || matches!(
            name,
            "logins.json"
                | "logins-backup.json"
                | "extensions.json"
                | "sessionstore.js"
                | "sessionstore.jsonlz4"
        ) || parent == "sessionstore-backups"
            || parent == "entries" && l.contains(&"cache2");
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(p: &str) -> Option<&'static str> {
        let (p, stream) = match p.split_once(':') {
            Some((a, b)) => (a, Some(b)),
            None => (p, None),
        };
        let v: Vec<String> = p.split('/').map(String::from).collect();
        select(&v, stream)
    }

    #[test]
    fn selects_the_decoded_artifacts() {
        assert_eq!(s("$MFT"), Some("mft"));
        assert_eq!(s("$LogFile"), Some("ntfs_log"));
        assert_eq!(s("Users/a/$LogFile"), None);
        assert_eq!(s("$Extend/$UsnJrnl:$J"), Some("usn_journal"));
        assert_eq!(s("$Extend/$UsnJrnl:$Max"), None);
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
