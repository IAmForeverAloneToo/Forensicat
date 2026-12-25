//! Every Windows target added since the first list, against a made-up host:
//! what stands where the program keeps it must arrive where the list says,
//! secrets must only be recorded, and other drives must be read too.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use forensicat_core::manifest::{FileRecord, Manifest, TargetStatus};
use forensicat_core::targets::{self, Kind, Scope};
use forensicat_core::verify;

const BIN: &str = env!("CARGO_BIN_EXE_pounce");
const LIST: &str = include_str!("../targets/windows.yaml");

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("pounce-wt-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

fn put(root: &Path, rel: &str, data: &[u8]) {
    let p = root.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, data).unwrap();
}

fn collect(src: &Path, out: &Path, args: &[&str]) -> (Output, Manifest) {
    let r = Command::new(BIN)
        .arg("--source")
        .arg(src)
        .arg("--out")
        .arg(out)
        .arg("--foreground")
        .args(args)
        .output()
        .unwrap();
    let m = fs::read_dir(out)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .find(|p| p.to_string_lossy().ends_with(".manifest.json"))
        .unwrap_or_else(|| panic!("no manifest: {}", String::from_utf8_lossy(&r.stderr)));
    let m = serde_json::from_slice(&fs::read(m).unwrap()).unwrap();
    (r, m)
}

fn by_path(m: &Manifest) -> BTreeMap<&str, &FileRecord> {
    m.files.iter().map(|f| (f.path.as_str(), f)).collect()
}

fn sha(b: &[u8]) -> String {
    forensicat_core::writer::sha256_bytes(b)
}

/// A file of the collection, as text.
fn content(out: &Path, path: &str) -> String {
    let coll = fs::read_dir(out)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .find(|p| p.to_string_lossy().ends_with(".tar.zst"))
        .unwrap();
    let mut find = Find(path, None, None);
    verify::verify_visit(&coll, None, None, &mut find);
    if let Some(first) = find.2 {
        // stored once, under an earlier name
        return content(out, &first);
    }
    find.1
        .unwrap_or_else(|| panic!("{path} is not in the collection"))
}

struct Find<'a>(&'a str, Option<String>, Option<String>);

impl verify::Visit for Find<'_> {
    fn file(&mut self, name: &str, _: u64, data: &mut dyn Read) -> io::Result<()> {
        if name == self.0 {
            let mut s = String::new();
            data.read_to_string(&mut s)?;
            self.1 = Some(s);
        }
        Ok(())
    }
    fn link(&mut self, name: &str, target: &str) -> io::Result<()> {
        if name == self.0 {
            self.2 = Some(target.into());
        }
        Ok(())
    }
}

const U: &str = "Users/bob";
const PKG: &str = "Users/bob/AppData/Local/Packages";

/// How a file must come out of a standard run.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Std {
    /// taken
    Take,
    /// its hash and times only, without `--sensitive include`
    Record,
    /// only with the full profile
    Full,
}
use Std::{Full, Record, Take};

/// target, file on the host, where it goes, what a standard run does
fn cases() -> Vec<(&'static str, String, String, Std)> {
    let u = |t: &'static str, from: &str, to: &str, s| (t, format!("{U}/{from}"), to.into(), s);
    let p = |t: &'static str, from: &str, to: &str, s| (t, format!("{PKG}/{from}"), to.into(), s);
    let c = |t: &'static str, from: &str, to: &str, s| (t, from.into(), to.into(), s);
    let ud = |t: &'static str, from: &str, dir: &str, s| {
        (
            t,
            format!("{U}/{from}"),
            format!("05_UserData/bob/{dir}/{from}"),
            s,
        )
    };
    let remote = |from: &str| {
        (
            "execution.remote_tools_system",
            from.to_string(),
            format!("04_Execution/RemoteAccess/Other/{from}"),
            Take,
        )
    };
    let remote_user = |from: &str, s| {
        (
            "execution.remote_tools_user",
            format!("{U}/{from}"),
            format!("04_Execution/RemoteAccess/Other/bob/{from}"),
            s,
        )
    };
    let files = |from: &str, s| ud("userdata.ai_agent_files", from, "AIAgents", s);
    let sessions = |from: &str| ud("userdata.ai_agent_sessions", from, "AIAgents", Take);
    let code = |from: &str| ud("userdata.vscode", from, "Editors", Take);
    let tunnel = |from: &str, s| ud("userdata.vscode_tunnels", from, "Editors", s);
    let notepad = "Microsoft.WindowsNotepad_8wekyb3d8bbwe";
    let teams = "MSTeams_8wekyb3d8bbwe/LocalCache/Microsoft/MSTeams";
    let claude = "AppData/Local/Packages/Claude_pzs8sxrjxfjjc/LocalCache/Roaming/Claude";
    vec![
        p("userdata.notepad", &format!("{notepad}/LocalState/TabState/a1.bin"), "05_UserData/bob/Notepad/a1.bin", Take),
        p("userdata.notepad", &format!("{notepad}/LocalState/WindowState/w1.bin"), "05_UserData/bob/Notepad/w1.bin", Take),
        p("userdata.notepad", &format!("{notepad}/Settings/settings.dat"), "05_UserData/bob/Notepad/settings.dat", Take),
        ud("userdata.teams_classic", "AppData/Roaming/Microsoft/Teams/IndexedDB/https_teams.microsoft.com_0.indexeddb.leveldb/000003.log", "Teams/classic", Take),
        ud("userdata.teams_classic", "AppData/Roaming/Microsoft/Teams/desktop-config.json", "Teams/classic", Take),
        ud("userdata.teams", &format!("AppData/Local/Packages/{teams}/Logs/MSTeams_2026.log"), "Teams", Take),
        ud("userdata.teams", &format!("AppData/Local/Packages/{teams}/EBWebView/WV2Profile_tfw/IndexedDB/x.leveldb/000001.ldb"), "Teams", Take),
        u("userdata.onedrive", "AppData/Local/Microsoft/OneDrive/logs/Personal/SyncEngine.odl", "05_UserData/bob/CloudSync/OneDrive/logs/Personal/SyncEngine.odl", Take),
        u("userdata.onedrive", "AppData/Local/Microsoft/OneDrive/settings/Personal/SyncEngineDatabase.db", "05_UserData/bob/CloudSync/OneDrive/settings/Personal/SyncEngineDatabase.db", Take),
        u("userdata.google_drive", "AppData/Local/Google/DriveFS/1234/metadata_sqlite_db", "05_UserData/bob/CloudSync/Google/DriveFS/1234/metadata_sqlite_db", Take),
        ud("userdata.dropbox", "AppData/Local/Dropbox/info.json", "CloudSync/Dropbox", Take),
        ud("userdata.dropbox", "AppData/Local/Dropbox/instance1/sync/nucleus.sqlite3", "CloudSync/Dropbox", Take),
        ud("userdata.box", "AppData/Local/Box/Box/logs/Box.log", "CloudSync/Box", Take),
        u("userdata.megasync", "AppData/Local/Mega Limited/MEGAsync/logs/MEGAsync.log", "05_UserData/bob/CloudSync/MEGAsync/logs/MEGAsync.log", Take),
        u("browser.chromium_files", "AppData/Local/Google/Chrome/User Data/Default/Secure Preferences", "06_Browser/bob/Chrome/Default/Secure Preferences", Take),
        u("browser.chromium_files", "AppData/Local/Google/Chrome/User Data/Default/DIPS", "06_Browser/bob/Chrome/Default/DIPS", Take),
        u("browser.chromium_files", "AppData/Local/Google/Chrome/User Data/Default/DIPS-wal", "06_Browser/bob/Chrome/Default/DIPS-wal", Take),
        u("browser.chromium_files", "AppData/Local/Google/Chrome/User Data/Profile 1/Login Data For Account", "06_Browser/bob/Chrome/Profile 1/Login Data For Account", Take),
        u("browser.chromium_files", "AppData/Local/Microsoft/Edge/User Data/Default/Bookmarks.bak", "06_Browser/bob/Edge/Default/Bookmarks.bak", Take),
        u("browser.chromium_files", "AppData/Local/Microsoft/Edge/User Data/Default/AccountBookmarks", "06_Browser/bob/Edge/Default/AccountBookmarks", Take),
        u("browser.chromium_files", "AppData/Local/Microsoft/Edge/User Data/Default/Last Tabs", "06_Browser/bob/Edge/Default/Last Tabs", Take),
        u("browser.firefox_files", "AppData/Roaming/Mozilla/Firefox/Profiles/ab.default/logins.db", "06_Browser/bob/Firefox/ab.default/logins.db", Take),
        u("browser.firefox_files", "AppData/Roaming/Mozilla/Firefox/Profiles/ab.default/logins-backup.json", "06_Browser/bob/Firefox/ab.default/logins-backup.json", Take),
        u("browser.firefox_session_upgrade", "AppData/Roaming/Mozilla/Firefox/Profiles/ab.default/sessionstore-backups/upgrade.jsonlz4-20261218144139", "06_Browser/bob/Firefox/ab.default/sessionstore-backups/upgrade.jsonlz4-20261218144139", Take),
        files(".claude/settings.json", Take),
        files(".claude/hooks/pre/run.ps1", Take),
        files(".claude/.credentials.json", Record),
        files(".claude.json", Record),
        files(".codex/config.toml", Take),
        files(".codex/auth.json", Record),
        files(".gemini/settings.json", Take),
        files(".gemini/oauth_creds.json", Record),
        files(".copilot/config.json", Record),
        files(".cursor/hooks.json", Take),
        files(".cursor/mcp.json", Record),
        files(".config/opencode/opencode.json", Record),
        files(".local/share/opencode/auth.json", Record),
        files("Documents/Cline/Rules/r.md", Take),
        files("AppData/Roaming/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json", Record),
        files("AppData/Roaming/Claude/claude_desktop_config.json", Record),
        sessions(".claude/projects/C--work/1.jsonl"),
        sessions(".claude/history.jsonl"),
        sessions(".codex/sessions/2026/12/01/rollout-1.jsonl"),
        sessions(".gemini/tmp/ab/chats/s.json"),
        sessions(".copilot/session-state/1/events.jsonl"),
        sessions(".cursor/projects/p/terminals/1.txt"),
        sessions(".local/share/opencode/opencode.db"),
        sessions(".local/share/opencode/opencode.db-wal"),
        sessions(".cline/data/sessions/1/s.json"),
        sessions("AppData/Roaming/Code/User/globalStorage/rooveterinaryinc.roo-cline/tasks/1/ui_messages.json"),
        sessions(&format!("{claude}/claude-code-sessions/a/b.json")),
        code("AppData/Roaming/Code/User/settings.json"),
        code("AppData/Roaming/Code/User/History/1f/entries.json"),
        code("AppData/Roaming/Code/User/globalStorage/state.vscdb"),
        code("AppData/Roaming/Code/User/workspaceStorage/1f/chatSessions/s.json"),
        code("AppData/Roaming/Code/Backups/1f/untitled/x"),
        code("AppData/Roaming/Code - Insiders/logs/20261201/main.log"),
        code("AppData/Roaming/VSCodium/User/workspaceStorage/2/workspace.json"),
        code("AppData/Roaming/Cursor/User/globalStorage/storage.json"),
        tunnel(".vscode/extensions/extensions.json", Take),
        tunnel(".vscode/cli/tunnel-service.log", Take),
        tunnel(".vscode/cli/token.json", Record),
        u("userdata.quick_assist", "AppData/Local/Temp/QuickAssist/qa.log", "04_Execution/RemoteAccess/QuickAssist/bob/qa.log", Take),
        p("userdata.phone_link", "Microsoft.YourPhone_8wekyb3d8bbwe/LocalCache/Indexed/g/System/Database/phone.db", "05_UserData/bob/PhoneLink/g/System/Database/phone.db", Take),
        ud("userdata.sandbox_and_wsl_config", "Downloads/run.wsb", "SandboxAndWSL", Take),
        ud("userdata.sandbox_and_wsl_config", ".wslconfig", "SandboxAndWSL", Take),
        ud("userdata.outlook_mail", "AppData/Local/Microsoft/Outlook/bob.ost", "Outlook", Full),
        ud("userdata.outlook_mail", "AppData/Local/Microsoft/Windows/INetCache/Content.Outlook/AB12/invoice.docm", "Outlook", Full),
        ud("userdata.screenshots", "Pictures/Screenshots/s1.png", "Screenshots", Full),
        ud("userdata.screenshots", "AppData/Local/Packages/Microsoft.ScreenSketch_8wekyb3d8bbwe/TempState/Snips/1/s.png", "Screenshots", Full),
        ud("userdata.file_transfer_clients", "AppData/Roaming/FileZilla/sitemanager.xml", "FileTransfer", Record),
        ud("userdata.file_transfer_clients", "AppData/Roaming/FileZilla/queue.sqlite3", "FileTransfer", Take),
        ud("userdata.file_transfer_clients", "AppData/Roaming/WinSCP.ini", "FileTransfer", Record),
        c("userdata.rclone_system", "Windows/ServiceProfiles/LocalService/.config/rclone/rclone.conf", "05_UserData/_system/Windows/ServiceProfiles/LocalService/.config/rclone/rclone.conf", Record),
        remote("Program Files (x86)/Splashtop/Splashtop Remote/Server/log/SPLog.txt"),
        remote("ProgramData/SimpleHelp/logs/l.txt"),
        remote("Program Files/ATERA Networks/AteraAgent/log.txt"),
        remote("Program Files/Mesh Agent/MeshAgent.msh"),
        remote("ProgramData/LogMeIn/Logs/LogMeIn.log"),
        remote("ProgramData/SupremoRemoteDesktop/Log/Supremo.00.Incoming.log"),
        remote("Program Files (x86)/UltraViewer/ConnectionLog.Log"),
        remote("ProgramData/ZohoMeeting/log/z.log"),
        remote("ProgramData/DWAgent/dwagent.log"),
        remote("Windows/Action1/logs/Action1.log"),
        remote("ProgramData/TightVNC/Server/Logs/tvnserver.log"),
        remote("ProgramData/Kaseya/Log/Endpoint/k.log"),
        remote("Windows/ServiceProfiles/LocalService/AppData/Roaming/RustDesk/log/server/r.log"),
        remote_user("AppData/Roaming/RustDesk/log/r.log", Take),
        remote_user("AppData/Roaming/RustDesk/config/RustDesk.toml", Record),
        remote_user("AppData/Local/RealVNC/vncviewer.log", Take),
        c("execution.tailscale", "ProgramData/Tailscale/tailscaled.log1.txt", "04_Execution/RemoteAccess/Tailscale/tailscaled.log1.txt", Take),
        c("execution.tailscale", "ProgramData/Tailscale/server-state.conf", "04_Execution/RemoteAccess/Tailscale/server-state.conf", Record),
        c("execution.ccm_logs", "Windows/CCM/Logs/Scripts.log", "04_Execution/CCM_Logs/Scripts.log", Take),
        c("execution.defender_quarantine", "ProgramData/Microsoft/Windows Defender/Quarantine/ResourceData/AB/ABCD", "09_LiveData/Defender/Quarantine/ResourceData/AB/ABCD", Full),
        c("persistence.shim_databases", "Windows/apppatch/Custom/Custom64/{1}.sdb", "07_Persistence/ShimDatabases/Custom64/{1}.sdb", Take),
        c("persistence.group_policy", "Windows/System32/GroupPolicy/Machine/Scripts/Startup/s.bat", "07_Persistence/GroupPolicy/Windows/System32/GroupPolicy/Machine/Scripts/Startup/s.bat", Take),
        c("persistence.group_policy", "ProgramData/Microsoft/Group Policy/History/{2}/Machine/x.xml", "07_Persistence/GroupPolicy/ProgramData/Microsoft/Group Policy/History/{2}/Machine/x.xml", Take),
        u("persistence.group_policy_user", "AppData/Local/Microsoft/Group Policy/History/{3}/User/x.xml", "07_Persistence/GroupPolicy/Users/bob/{3}/User/x.xml", Take),
        c("web.iis_logs", "inetpub/logs/LogFiles/W3SVC1/u_ex261201.log", "13_ServerLogs/IIS/inetpub/logs/LogFiles/W3SVC1/u_ex261201.log", Take),
        c("web.iis_logs", "Windows/System32/LogFiles/W3SVC2/ex.log", "13_ServerLogs/IIS/Windows/System32/LogFiles/W3SVC2/ex.log", Take),
        c("web.http_errors", "Windows/System32/LogFiles/HTTPERR/httperr1.log", "13_ServerLogs/HTTPERR/httperr1.log", Take),
        c("web.iis_config", "Windows/System32/inetsrv/config/applicationHost.config", "13_ServerLogs/IIS_config/applicationHost.config", Take),
        c("web.exchange_attack_logs", "Program Files/Microsoft/Exchange Server/V15/Logging/HttpProxy/Ecp/H1.LOG", "13_ServerLogs/Exchange/V15/Logging/HttpProxy/Ecp/H1.LOG", Take),
        c("web.exchange_logs", "Program Files/Microsoft/Exchange Server/V15/Logging/Ews/E1.LOG", "13_ServerLogs/Exchange/V15/Logging/Ews/E1.LOG", Full),
        c("web.exchange_logs", "Program Files/Microsoft/Exchange Server/V15/TransportRoles/Logs/MessageTracking/M.LOG", "13_ServerLogs/Exchange/V15/TransportRoles/Logs/MessageTracking/M.LOG", Full),
        c("web.mssql_errorlog", "Program Files/Microsoft SQL Server/MSSQL16.MSSQLSERVER/MSSQL/LOG/ERRORLOG.1", "13_ServerLogs/MSSQL/MSSQL16.MSSQLSERVER/ERRORLOG.1", Take),
    ]
}

/// Listings: target, its CSV, a name that must be in it, and whether the full
/// profile, which takes the files, leaves the listing out.
const LISTINGS: [(&str, &str, &str, bool); 5] = [
    (
        "userdata.outlook_mail_listing",
        "05_UserData/bob/Outlook_listing.csv",
        "invoice.docm",
        true,
    ),
    (
        "userdata.screenshots_listing",
        "05_UserData/bob/Screenshots_listing.csv",
        "s1.png",
        true,
    ),
    (
        "execution.defender_quarantine_listing",
        "09_LiveData/Defender/Quarantine_listing.csv",
        "ABCD",
        true,
    ),
    (
        "userdata.wsl_disks_new",
        "05_UserData/bob/WSL_disks_listing.csv",
        "ext4.vhdx",
        false,
    ),
    (
        "web.content_listing",
        "13_ServerLogs/web_content_listing.csv",
        "shell.aspx",
        false,
    ),
];

/// On the host, and never in a collection.
const NEVER: [&str; 6] = [
    "Users/bob/AppData/Local/Google/DriveFS/1234/content_cache/d1/report.docx",
    "Users/bob/AppData/Local/Box/Box/cache/file",
    "Users/bob/AppData/Local/wsl/{9}/ext4.vhdx",
    "Users/bob/.claude/statsig/x",
    "Users/bob/.vscode/extensions/ms-python/out/main.js",
    "inetpub/wwwroot/aspnet_client/shell.aspx",
];

#[test]
fn every_added_target_takes_what_it_names() {
    let list = targets::parse_list(LIST).unwrap().targets;
    let cases = cases();
    // no target that reads files was added without a case here
    let added = LIST
        .split_once("added for roadmap piece C7")
        .expect("the section's heading")
        .1;
    let tested: BTreeSet<&str> = cases
        .iter()
        .map(|c| c.0)
        .chain(LISTINGS.iter().map(|l| l.0))
        .collect();
    for t in &list {
        if added.contains(&format!("- id: {}\n", t.id)) && t.scope != Scope::OtherVolume {
            assert!(tested.contains(t.id.as_str()), "{} has no case", t.id);
        }
    }

    let src = tmp("src");
    put(&src, "Windows/System32/config/SYSTEM", b"regf");
    put(&src, "Users/bob/NTUSER.DAT", b"regf bob");
    for (_, from, _, _) in &cases {
        put(&src, from, format!("content of {from}").as_bytes());
    }
    for from in NEVER {
        put(&src, from, format!("content of {from}").as_bytes());
    }
    // a key in a file that no rule names
    let key = b"-----BEGIN OPENSSH PRIVATE KEY-----\nTESTONLY";
    let pasted = "Users/bob/.claude/projects/C--work/tool-results/1.txt";
    put(&src, pasted, key);

    for (name, args) in [
        ("standard", &[][..]),
        ("full", &["--profile", "full", "--sensitive", "include"][..]),
    ] {
        let full = name == "full";
        let out = tmp(name);
        let (r, m) = collect(&src, &out, args);
        assert_eq!(
            r.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&r.stdout)
        );
        let f = by_path(&m);
        for (target, from, to, how) in &cases {
            let data = format!("content of {from}");
            let source = format!("C:\\{}", from.replace('/', "\\"));
            let taken = full || *how == Take;
            let got = f.get(to.as_str());
            assert_eq!(
                got.is_some(),
                taken,
                "{name}, {target}: {to}\nof that target: {:#?}",
                m.files
                    .iter()
                    .filter(|x| x.target == *target)
                    .map(|x| &x.path)
                    .collect::<Vec<_>>()
            );
            if let Some(g) = got {
                assert_eq!(g.sha256.as_deref(), Some(sha(data.as_bytes()).as_str()));
                assert_eq!(g.source, source);
            }
            let recorded = m.sensitive_files.iter().find(|s| s.source == source);
            assert_eq!(recorded.is_some(), *how == Record, "{name}: {source}");
            if let Some(s) = recorded {
                assert_eq!(s.sha256.as_deref(), Some(sha(data.as_bytes()).as_str()));
                assert_eq!(s.stored_as.is_some(), full, "{source}");
            }
        }
        let hashes: BTreeSet<_> = m.files.iter().filter_map(|x| x.sha256.clone()).collect();
        for from in NEVER {
            assert!(
                !hashes.contains(&sha(format!("content of {from}").as_bytes())),
                "{name}: {from}"
            );
        }
        assert_eq!(hashes.contains(&sha(key)), full, "the pasted key");
        for (target, to, holds, only_standard) in LISTINGS {
            let t = m.targets.iter().find(|t| t.id == target).unwrap();
            if full && only_standard {
                assert_eq!(t.status, TargetStatus::Skipped, "{target}");
            } else {
                assert!(content(&out, to).contains(holds), "{name}: {to}");
            }
        }
        // nothing is found in two places
        let mut from = BTreeMap::new();
        for x in m.files.iter().filter(|x| x.source.starts_with("C:")) {
            if let Some(other) = from.insert(&x.source, &x.path) {
                assert_eq!(other, &x.path, "{} is taken twice", x.source);
            }
        }
        fs::remove_dir_all(&out).unwrap();
    }
    fs::remove_dir_all(&src).unwrap();
}

/// The quick profile takes the small ones that matter first.
#[test]
fn the_quick_profile_has_the_small_added_targets() {
    let out = Command::new(BIN)
        .args(["targets", "--os", "windows", "--profile", "quick"])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    let taken: Vec<&str> = text
        .lines()
        .filter(|l| l.starts_with("take") || l.starts_with("record"))
        .filter_map(|l| l.split_whitespace().nth(1))
        .collect();
    for id in [
        "userdata.notepad",
        "userdata.ai_agent_files",
        "persistence.shim_databases",
        "persistence.group_policy",
    ] {
        assert!(taken.contains(&id), "{id}");
    }
    assert!(!taken.iter().any(|id| id.starts_with("other_volumes.")));
    // the credential hives come last, wherever a target stands in the list
    assert!(taken.last().unwrap().starts_with("credential_hives."));
}

/// A junction (Windows) or symbolic link to a folder.
fn link_dir(to: &Path, at: &Path) {
    #[cfg(unix)]
    std::os::unix::fs::symlink(to, at).unwrap();
    #[cfg(windows)]
    {
        let args = [Path::new("/c"), Path::new("mklink"), Path::new("/J")];
        // cmd takes what follows a forward slash for an option
        let back = |p: &Path| p.components().collect::<PathBuf>();
        let r = Command::new("cmd")
            .args(args)
            .arg(back(at))
            .arg(back(to))
            .output();
        assert!(r.unwrap().status.success(), "{}", at.display());
    }
}

/// Links are listed with where they lead, not followed, and a target that
/// stops at one says so. Windows 10 keeps Internet Explorer's cache in
/// INetCache, with a junction to it at the old name.
#[test]
fn junctions_are_listed_and_not_followed() {
    let c = tmp("links");
    let win = "Users/bob/AppData/Local/Microsoft/Windows";
    put(&c, "Windows/System32/config/SYSTEM", b"regf");
    put(&c, "Users/bob/NTUSER.DAT", b"regf bob");
    put(
        &c,
        &format!("{win}/INetCache/IE/ABCD1234/page[1].htm"),
        b"page",
    );
    link_dir(
        &c.join(win).join("INetCache"),
        &c.join(win).join("Temporary Internet Files"),
    );
    put(&c, "elsewhere/behind.txt", b"behind the link");
    link_dir(&c.join("elsewhere"), &c.join("Users/bob/shortcut"));
    let out = tmp("links-out");
    let (r, m) = collect(&c, &out, &[]);
    let stdout = String::from_utf8_lossy(&r.stdout);
    assert_eq!(r.status.code(), Some(0), "{stdout}");
    let f = by_path(&m);
    let page = f["06_Browser/bob/IE_Cache/ABCD1234/page[1].htm"];
    assert_eq!(page.sha256, Some(sha(b"page")));
    let t = m.targets.iter().find(|t| t.id == "browser.ie_cache");
    let t = t.unwrap();
    assert_eq!((t.files, t.status), (1, TargetStatus::Collected));
    let note = r"Windows\Temporary Internet Files leads to ";
    assert!(
        t.notes
            .iter()
            .any(|n| n.contains(note) && n.ends_with("INetCache and was not followed")),
        "{:?}",
        t.notes
    );
    let listing = content(&out, "01_FileSystem/DirectoryListings/listing_C__Users.csv");
    let row = |name: &str| listing.lines().find(|l| l.contains(name));
    let link = row(r"C:\Users\bob\shortcut").unwrap_or_else(|| panic!("{listing}"));
    assert!(link.contains("elsewhere"), "{link}");
    assert!(row("behind.txt").is_none(), "{listing}");
    fs::remove_dir_all(&out).unwrap();
    fs::remove_dir_all(&c).unwrap();
}

fn age(root: &Path, rel: &str, days: u64) {
    let t = std::time::SystemTime::now() - std::time::Duration::from_secs(days * 86400);
    fs::File::options()
        .write(true)
        .open(root.join(rel))
        .unwrap()
        .set_modified(t)
        .unwrap();
}

/// Other drives: one that Windows would call D:, with a profile that was
/// moved there, a Recycle Bin and web logs, and E: with nothing on it.
#[test]
fn other_drives_are_read_with_the_profiles_on_them() {
    let (c, d, e) = (tmp("c"), tmp("d"), tmp("e"));
    put(&c, "Windows/System32/config/SYSTEM", b"regf");
    put(&c, "Users/bob/NTUSER.DAT", b"regf bob");
    put(&d, "Users/dora/NTUSER.DAT", b"regf dora");
    put(&d, "Users/dora/.wslconfig", b"[wsl2]");
    put(&d, "Users/dora/.ssh/id_ed25519", b"PRIVATE");
    put(&d, "$Recycle.Bin/S-1-5-21-1/$IAAAAAA.txt", b"$I record");
    put(&d, "$Recycle.Bin/S-1-5-21-1/$RAAAAAA.txt", b"deleted");
    put(&d, "inetpub/logs/LogFiles/W3SVC1/u_ex1.log", b"GET /");
    put(&d, "a/b/c/d/e/too-deep.txt", b"x");
    put(&d, "a/b/c/d/deep.txt", b"x");
    put(&d, "System Volume Information/tracking.log", b"x");
    let given = |l: &str, p: &Path| format!("{l}={}", p.display());
    let (dg, eg) = (given("d:", &d), given("E:", &e));
    let args = ["--source-volume", &dg, "--source-volume", &eg];
    let out = tmp("vol-out");
    let (r, m) = collect(&c, &out, &args);
    let stdout = String::from_utf8_lossy(&r.stdout);
    assert_eq!(r.status.code(), Some(0), "{stdout}");
    let f = by_path(&m);
    let from = |p: &str| {
        f.get(p)
            .unwrap_or_else(|| panic!("{p} missing: {:#?}", f.keys().collect::<Vec<_>>()))
            .source
            .clone()
    };
    assert_eq!(
        from("11_OtherVolumes/D/_RecycleBin/S-1-5-21-1/$RAAAAAA.txt"),
        r"D:\$Recycle.Bin\S-1-5-21-1\$RAAAAAA.txt"
    );
    from("11_OtherVolumes/D/_RecycleBin_listing.csv");
    assert_eq!(
        from("11_OtherVolumes/D/IIS/inetpub/logs/LogFiles/W3SVC1/u_ex1.log"),
        r"D:\inetpub\logs\LogFiles\W3SVC1\u_ex1.log"
    );
    let info = content(&out, "11_OtherVolumes/D/_volume_info.csv");
    assert!(info.contains("D:"), "{info}");
    from("11_OtherVolumes/E/_volume_info.csv");
    let listing = content(&out, "11_OtherVolumes/D/listing_D.csv");
    assert!(listing.contains(r"D:\a\b\c\d\deep.txt"), "{listing}");
    assert!(!listing.contains("too-deep.txt"), "{listing}");
    assert!(listing.contains("tracking.log"), "{listing}");
    // the profile on D: is collected like one on C:, secrets kept out
    assert_eq!(
        from("02_Registry/Users/bob/NTUSER.DAT"),
        r"C:\Users\bob\NTUSER.DAT"
    );
    assert_eq!(
        from("02_Registry/Users/dora/NTUSER.DAT"),
        r"D:\Users\dora\NTUSER.DAT"
    );
    from("05_UserData/dora/SandboxAndWSL/.wslconfig");
    let key = m
        .sensitive_files
        .iter()
        .find(|s| s.source == r"D:\Users\dora\.ssh\id_ed25519")
        .expect("the key on D: is recorded");
    assert!(key.stored_as.is_none());
    let t: BTreeMap<_, _> = m.targets.iter().map(|t| (t.id.as_str(), t)).collect();
    assert_eq!(
        t["other_volumes.recycle_bin"].status,
        TargetStatus::Collected
    );
    assert_eq!(t["registry.ntuser"].files, 2);
    assert!(m.settings.contains_key("source_volumes"));
    fs::remove_dir_all(&out).unwrap();

    // left out by name: neither the drive's targets nor its snapshot
    let out = tmp("vol-skip");
    let (_, m) = collect(
        &c,
        &out,
        &[&args[..], &["--skip", "other_volumes"]].concat(),
    );
    assert!(!m
        .files
        .iter()
        .any(|f| f.path.starts_with("11_OtherVolumes")));
    fs::remove_dir_all(&out).unwrap();

    for bad in [
        vec!["--source-volume", "D:"],
        vec!["--source-volume", "D:=/nowhere/at/all"],
        vec!["--source-volume", "C:=/tmp"],
        vec![
            "--source-volume",
            dg.as_str(),
            "--source-volume",
            dg.as_str(),
        ],
    ] {
        let out = tmp("vol-bad");
        let r = Command::new(BIN)
            .arg("--source")
            .arg(&c)
            .arg("--out")
            .arg(&out)
            .args(&bad)
            .output()
            .unwrap();
        assert_eq!(r.status.code(), Some(64), "{bad:?}");
        assert_eq!(fs::read_dir(&out).unwrap().count(), 0, "{bad:?}");
        fs::remove_dir_all(&out).unwrap();
    }
    for x in [c, d, e] {
        fs::remove_dir_all(x).unwrap();
    }
}

/// A folder over its cap gives its newest files, and the manifest says that
/// some were left.
#[test]
fn a_capped_folder_gives_its_newest_files() {
    let src = tmp("cap-src");
    put(&src, "Windows/System32/config/SYSTEM", b"regf");
    for (name, days) in [("old", 30), ("mid", 10), ("new", 1)] {
        let rel = format!("inetpub/logs/LogFiles/W3SVC1/{name}.log");
        put(&src, &rel, &[b'x'; 1000]);
        age(&src, &rel, days);
    }
    let list = tmp("cap-list").join("t.yaml");
    let t = LIST
        .split_once("  - id: web.iis_logs\n")
        .unwrap()
        .1
        .split_once("\n  - id:")
        .unwrap()
        .0
        .replace("cap_bytes: 2GiB", "cap_bytes: 2500");
    fs::write(&list, format!("targets:\n  - id: web.iis_logs\n{t}\n")).unwrap();
    let out = tmp("cap-out");
    let (_, m) = collect(&src, &out, &["--targets", list.to_str().unwrap()]);
    let names: Vec<_> = m
        .files
        .iter()
        .filter(|f| f.target == "web.iis_logs")
        .map(|f| f.path.rsplit('/').next().unwrap())
        .collect();
    assert_eq!(names.len(), 2, "{names:?}");
    assert!(names.contains(&"new.log") && names.contains(&"mid.log"));
    let t = m.targets.iter().find(|t| t.id == "web.iis_logs").unwrap();
    assert!(!t.notes.is_empty());
    println!("{:?} {:?}", t.status, t.notes);
    for d in [&src, &out, list.parent().unwrap()] {
        fs::remove_dir_all(d).unwrap();
    }
}

/// A target that names a drive's file system, or a listing of a whole drive,
/// only makes sense for other drives.
#[test]
fn other_volume_targets_say_where_they_go() {
    for t in targets::parse_list(LIST).unwrap().targets {
        let other = t.scope == Scope::OtherVolume;
        assert_eq!(t.dest.starts_with("11_OtherVolumes/"), other, "{}", t.id);
        assert_eq!(
            t.kind == Kind::VolumeInfo,
            t.id == "other_volumes.volume_info"
        );
        if other {
            assert!(t.dest.contains("{volume_letter}"), "{}", t.id);
            assert_eq!(t.skip_option.as_slice(), ["other_volumes"], "{}", t.id);
        }
    }
}
