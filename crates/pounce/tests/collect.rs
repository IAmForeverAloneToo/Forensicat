//! pounce run end to end against a synthetic Windows tree (--source <dir>)
//! and, when the dfVFS sample is present, an NTFS image. Live collection is
//! tested on GitHub's Windows runners (.github/workflows/collector.yml).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use forensicat_core::manifest::{FileStatus, Manifest, TargetStatus};
use forensicat_core::status::{State, Status};
use forensicat_core::targets;

const BIN: &str = env!("CARGO_BIN_EXE_pounce");

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("pounce-test-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

fn put(root: &Path, rel: &str, data: &[u8]) {
    let p = root.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, data).unwrap();
}

/// A small Windows-shaped tree covering each target kind and the rules the
/// script followed (OneDrive folders, duplicate profile names, excludes,
/// sidecars, the Recycle Bin cap, sensitive targets).
fn windows_tree(root: &Path) {
    put(root, "Windows/System32/config/SYSTEM", b"regf system hive");
    put(root, "Windows/System32/config/SYSTEM.LOG1", b"log1");
    put(root, "Windows/System32/config/SYSTEM.LOG2", b"log2");
    put(root, "Windows/System32/config/SOFTWARE", b"regf software");
    put(root, "Windows/System32/config/SAM", b"regf sam");
    put(
        root,
        "Windows/System32/winevt/Logs/Security.evtx",
        b"ElfFile security",
    );
    put(
        root,
        "Windows/System32/winevt/Logs/System.evtx",
        b"ElfFile system",
    );
    put(
        root,
        "Windows/System32/winevt/Logs/notes.txt",
        b"not an event log",
    );
    put(
        root,
        "Windows/Prefetch/CMD.EXE-0BD30981.pf",
        b"MAM prefetch",
    );
    put(
        root,
        "Windows/System32/drivers/etc/hosts",
        b"127.0.0.1 localhost\n",
    );
    put(
        root,
        "Windows/System32/Tasks/Microsoft/Windows/Defrag/ScheduledDefrag",
        b"<Task/>",
    );
    put(root, "Windows/INF/setupapi.dev.log", b"setupapi");
    put(root, "Windows/System32/config/systemprofile/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt", b"whoami\n");
    put(root, "ProgramData/ssh/sshd_config", b"Port 22\n");
    put(
        root,
        "ProgramData/ssh/administrators_authorized_keys",
        b"ssh-ed25519 AAAA\n",
    );
    put(
        root,
        "ProgramData/ssh/ssh_host_ed25519_key",
        b"PRIVATE HOST KEY",
    );
    put(
        root,
        "ProgramData/ssh/ssh_host_ed25519_key.pub",
        b"public host key",
    );
    put(
        root,
        "ProgramData/Microsoft/Diagnosis/EventTranscript/EventTranscript.db",
        b"SQLite format 3\0",
    );
    put(
        root,
        "ProgramData/Microsoft/Diagnosis/EventTranscript/EventTranscript.db-wal",
        b"wal",
    );
    put(
        root,
        "$Recycle.Bin/S-1-5-21-1-2-3-1001/$IABC123.txt",
        b"$I record",
    );
    put(
        root,
        "$Recycle.Bin/S-1-5-21-1-2-3-1001/$RABC123.txt",
        b"deleted content",
    );
    // a profile with OneDrive Known Folder Move and a local Desktop too
    let bob = "Users/bob";
    put(root, &format!("{bob}/NTUSER.DAT"), b"regf bob");
    put(root, &format!("{bob}/ntuser.dat.LOG1"), b"bob log1");
    put(
        root,
        &format!("{bob}/AppData/Local/Microsoft/Windows/UsrClass.dat"),
        b"regf classes",
    );
    put(root, &format!("{bob}/Desktop/local.lnk"), b"L\0\0\0 local");
    put(
        root,
        &format!("{bob}/OneDrive - Contoso/Desktop/cloud.lnk"),
        b"L\0\0\0 cloud",
    );
    put(
        root,
        &format!("{bob}/OneDrive - Contoso/Desktop/readme.txt"),
        b"not a shortcut",
    );
    put(
        root,
        &format!("{bob}/AppData/Local/Google/Chrome/User Data/Default/History"),
        b"SQLite format 3\0chrome",
    );
    put(
        root,
        &format!("{bob}/AppData/Local/Google/Chrome/User Data/Default/History-journal"),
        b"journal",
    );
    put(
        root,
        &format!("{bob}/AppData/Local/Google/Chrome/User Data/Profile 2/Network/Cookies"),
        b"SQLite format 3\0cookies",
    );
    put(
        root,
        &format!("{bob}/AppData/Local/Google/Chrome/User Data/Other/History"),
        b"not a profile folder",
    );
    put(
        root,
        &format!("{bob}/AppData/Roaming/Opera Software/Opera Stable/History"),
        b"SQLite format 3\0opera",
    );
    put(
        root,
        &format!("{bob}/AppData/Roaming/Microsoft/Windows/Recent/report.docx.lnk"),
        b"L\0\0\0 recent",
    );
    put(root, &format!("{bob}/AppData/Roaming/Microsoft/Windows/Recent/AutomaticDestinations/5f7b5f1e01b83767.automaticDestinations-ms"), b"jump list");
    put(
        root,
        &format!("{bob}/AppData/Roaming/Microsoft/Credentials/ABCDEF"),
        b"credential blob",
    );
    put(root, &format!("{bob}/.ssh/id_ed25519"), b"PRIVATE USER KEY");
    put(root, &format!("{bob}/Downloads/tool.zip"), b"PK\x03\x04");
    put(root, &format!("{bob}/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/Visual Studio Code Host_history.txt"), b"ls\n");
    put(root, "Users/carol/NTUSER.DAT", b"regf carol");
    put(root, "Users/Public/NTUSER.DAT", b"never collected");
    put(
        root,
        "Windows.old/Windows/System32/config/SYSTEM",
        b"regf old system",
    );
    put(
        root,
        "Windows.old/Users/alice/NTUSER.DAT",
        b"regf old alice",
    );
}

fn manifest_of(out: &Path) -> (PathBuf, Manifest, Vec<u8>) {
    let m = fs::read_dir(out)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .find(|p| p.to_string_lossy().ends_with(".manifest.json"))
        .expect("manifest beside the collection");
    let bytes = fs::read(&m).unwrap();
    (m, serde_json::from_slice(&bytes).unwrap(), bytes)
}

fn files_by_path(m: &Manifest) -> BTreeMap<String, &forensicat_core::manifest::FileRecord> {
    m.files.iter().map(|f| (f.path.clone(), f)).collect()
}

fn sha(b: &[u8]) -> String {
    forensicat_core::writer::sha256_bytes(b)
}

#[test]
fn builtin_list_parses_and_every_target_names_its_upstream() {
    let list =
        targets::parse(include_str!("../targets/windows.yaml")).expect("built-in list parses");
    assert!(list.len() >= 150, "{} targets", list.len());
    for t in &list {
        assert!(t.upstream.is_some(), "{} has no upstream", t.id);
        assert!(t.dest.split('/').all(|c| c != ".."), "{}", t.id);
    }
    let sensitive: Vec<_> = list
        .iter()
        .filter(|t| t.sensitive)
        .map(|t| t.id.as_str())
        .collect();
    assert_eq!(
        sensitive,
        [
            "userdata.credentials",
            "userdata.dpapi",
            "persistence.openssh_host_keys",
            "userdata.ssh",
            "userdata.cloud_cli_dirs",
            "userdata.credential_files",
            "userdata.rclone_system",
            "execution.tailscale"
        ]
    );
}

/// Private keys, tokens and credential files are recorded without their
/// contents unless asked for; the SSH files that hold no secret are always
/// taken; and the manifest, the log and `pounce targets` say so.
#[test]
fn secrets_are_recorded_and_taken_only_when_asked_for() {
    let src = tmp("sens-src");
    windows_tree(&src);
    let ssh = "Users/bob/.ssh";
    put(
        &src,
        &format!("{ssh}/authorized_keys"),
        b"ssh-ed25519 AAAA a",
    );
    put(
        &src,
        &format!("{ssh}/known_hosts.old"),
        b"host ssh-ed25519 AA",
    );
    put(&src, &format!("{ssh}/config"), b"Host jump");
    put(
        &src,
        &format!("{ssh}/id_ed25519.pub"),
        b"ssh-ed25519 AAAA b",
    );
    // a private key saved under a public key's name is still a secret
    let misnamed = b"-----BEGIN OPENSSH PRIVATE KEY-----\nTESTONLY";
    put(&src, &format!("{ssh}/backup.pub"), misnamed);
    put(&src, "Users/bob/.aws/credentials", b"[default] test");
    put(&src, "Users/bob/.git-credentials", b"https://test");
    // a secret's sidecar is one too
    let filezilla = "Users/bob/AppData/Roaming/FileZilla/sitemanager.xml";
    put(&src, filezilla, b"<Pass>test</Pass>");
    put(&src, &format!("{filezilla}-wal"), b"<Pass>late</Pass>");
    let public = [
        "authorized_keys",
        "known_hosts.old",
        "config",
        "id_ed25519.pub",
    ];
    const DC: &str = "05_UserData/bob/DeveloperCredentials";
    const FZ: &str = "05_UserData/bob/FileTransfer/AppData/Roaming/FileZilla";
    const TRANSFER: &str = "userdata.file_transfer_clients";
    let host_key = "07_Persistence/OpenSSH_Server/ssh_host_ed25519_key";
    // source, collection path, target, content
    let secrets: Vec<(&str, String, &str, &[u8])> = vec![
        (
            r"C:\Users\bob\.ssh\id_ed25519",
            format!("{DC}/.ssh/id_ed25519"),
            "userdata.ssh",
            b"PRIVATE USER KEY",
        ),
        (
            r"C:\Users\bob\.ssh\backup.pub",
            format!("{DC}/.ssh/backup.pub"),
            "userdata.ssh",
            misnamed,
        ),
        (
            r"C:\Users\bob\.aws\credentials",
            format!("{DC}/.aws/credentials"),
            "userdata.cloud_cli_dirs",
            b"[default] test",
        ),
        (
            r"C:\Users\bob\.git-credentials",
            format!("{DC}/.git-credentials"),
            "userdata.credential_files",
            b"https://test",
        ),
        (
            r"C:\ProgramData\ssh\ssh_host_ed25519_key",
            host_key.into(),
            "persistence.openssh_host_keys",
            b"PRIVATE HOST KEY",
        ),
        (
            r"C:\Users\bob\AppData\Roaming\FileZilla\sitemanager.xml",
            format!("{FZ}/sitemanager.xml"),
            TRANSFER,
            b"<Pass>test</Pass>",
        ),
        (
            r"C:\Users\bob\AppData\Roaming\FileZilla\sitemanager.xml-wal",
            format!("{FZ}/sitemanager.xml-wal"),
            TRANSFER,
            b"<Pass>late</Pass>",
        ),
    ];
    for (n, (args, value, source)) in [
        (&[][..], "exclude", "default"),
        (&["--sensitive", "exclude"][..], "exclude", "flag"),
        (&["--sensitive", "include"][..], "include", "flag"),
        // the quick profile covers SSH, cloud and credential files too
        (&["--profile", "quick"][..], "exclude", "default"),
    ]
    .into_iter()
    .enumerate()
    {
        let quick = n == 3;
        let out = tmp(&format!("sens-out-{n}"));
        let r = Command::new(BIN)
            .arg("--source")
            .arg(&src)
            .arg("--out")
            .arg(&out)
            .arg("--foreground")
            .args(args)
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&r.stderr);
        assert_eq!(r.status.code(), Some(0), "{err}");
        let (mpath, m, _) = manifest_of(&out);
        assert_eq!(m.settings["sensitive"].value, value);
        assert_eq!(m.settings["sensitive"].source, source);
        let include = value == "include";
        let f = files_by_path(&m);
        for p in public {
            assert!(f.contains_key(&format!("{DC}/.ssh/{p}")), "{args:?} {p}");
        }
        for (from, path, target, data) in &secrets {
            if quick && ["persistence.openssh_host_keys", TRANSFER].contains(target) {
                continue;
            }
            assert_eq!(f.contains_key(path), include, "{args:?} {path}");
            let s = m
                .sensitive_files
                .iter()
                .find(|s| s.source == *from)
                .unwrap_or_else(|| panic!("{args:?} {from} not recorded"));
            assert_eq!(s.target, *target);
            assert_eq!(s.stored_as.as_deref(), include.then_some(path.as_str()));
            assert_eq!(s.size, Some(data.len() as u64));
            assert_eq!(s.sha256.as_deref(), Some(sha(data).as_str()));
            assert!(s.modified_utc.is_some() && s.error.is_none(), "{s:?}");
            let t = m.targets.iter().find(|t| t.id == *target).unwrap();
            let want = if include {
                TargetStatus::Collected
            } else {
                TargetStatus::Recorded
            };
            assert_eq!(t.status, want, "{}", t.id);
        }
        // the public files are not listed as secrets, and no secret is
        // stored under another name
        assert!(m
            .sensitive_files
            .iter()
            .all(|s| !public.iter().any(|p| s.source.ends_with(p))));
        if !include {
            let hashes: Vec<_> = m.sensitive_files.iter().map(|s| &s.sha256).collect();
            assert!(!m.files.iter().any(|f| hashes.contains(&&f.sha256)));
        }
        let log =
            fs::read_to_string(mpath.to_string_lossy().replace(".manifest.json", ".log")).unwrap();
        let line = log
            .lines()
            .find(|l| l.contains("sensitive targets "))
            .expect("the log names the sensitive targets");
        assert!(line.contains("userdata.ssh"), "{line}");
        assert_eq!(line.contains("without the secrets' contents"), !include);
        assert_eq!(
            log.contains("recorded without their contents; the manifest lists"),
            !include
        );
        fs::remove_dir_all(&out).unwrap();
    }
    let r = Command::new(BIN)
        .args(["targets", "--os", "windows"])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&r.stdout);
    let l = text.lines().find(|l| l.contains(" userdata.ssh ")).unwrap();
    assert!(l.starts_with("record"), "{l}");
    fs::remove_dir_all(&src).unwrap();
}

/// A private key in a database's `-wal` file (where a change is until the
/// database takes it over), a deleted one in the Recycle Bin and one in a note
/// that was never saved are secrets, and what is beside them is not.
#[test]
fn keys_are_found_wherever_they_hide() {
    const KEY: &[u8] = b"x -----BEGIN OPENSSH PRIVATE KEY-----\nTESTONLY";
    let utf16: Vec<u8> = std::str::from_utf8(KEY)
        .unwrap()
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let code = "AppData/Roaming/Code/User/globalStorage/state.vscdb";
    let tabs = "AppData/Local/Packages/Microsoft.WindowsNotepad_8wekyb3d8bbwe/LocalState/TabState";
    let bin = "$Recycle.Bin/S-1-5-21-1-2-3-1001";
    let home = "home/ann/.config/Code/User/globalStorage/state.vscdb";
    for (os, files) in [
        (
            "windows",
            vec![
                (
                    format!("Users/bob/{code}"),
                    &b"SQLite format 3\0"[..],
                    false,
                ),
                (format!("Users/bob/{code}-wal"), KEY, true),
                (format!("Users/bob/{code}-shm"), b"index", false),
                (format!("Users/bob/{tabs}/a.bin"), &utf16, true),
                (format!("Users/bob/{tabs}/b.bin"), b"NP a note", false),
                (format!("{bin}/$RAAAAAA.pem"), KEY, true),
                (format!("{bin}/$IAAAAAA.pem"), b"\x02 its record", false),
                (format!("{bin}/$RBBBBBB/id_rsa"), KEY, true),
                (format!("{bin}/$RCCCCCC.txt"), b"a text", false),
            ],
        ),
        (
            "linux",
            vec![
                (
                    "etc/passwd".into(),
                    b"ann:x:1000:1000::/home/ann:/bin/sh\n",
                    false,
                ),
                (home.into(), b"SQLite format 3\0", false),
                (format!("{home}-wal"), KEY, true),
                (format!("{home}-journal"), b"older pages", false),
                // the database itself has the key: what is beside it goes too
                (
                    "home/ann/.config/Cursor/User/globalStorage/state.vscdb".into(),
                    KEY,
                    true,
                ),
                (
                    "home/ann/.config/Cursor/User/globalStorage/state.vscdb-wal".into(),
                    b"late",
                    true,
                ),
            ],
        ),
    ] {
        if os == "linux" && cfg!(windows) {
            continue; // a Linux tree is read on Linux only
        }
        let src = tmp(&format!("hide-src-{os}"));
        if os == "windows" {
            windows_tree(&src);
        }
        for (path, data, _) in &files {
            put(&src, path, data);
        }
        for include in [false, true] {
            let out = tmp(&format!("hide-out-{os}-{include}"));
            let r = Command::new(BIN)
                .args(["--foreground", "--os", os, "--profile", "standard"])
                .args(["--sensitive", if include { "include" } else { "exclude" }])
                .arg("--source")
                .arg(&src)
                .arg("--out")
                .arg(&out)
                .output()
                .unwrap();
            assert_eq!(r.status.code(), Some(0), "{r:?}");
            let (_, m, _) = manifest_of(&out);
            for (path, data, secret) in &files {
                let leaf = path.replace('/', if os == "windows" { "\\" } else { "/" });
                let listed = m.sensitive_files.iter().find(|s| s.source.ends_with(&leaf));
                let hash = sha(data);
                let stored = m
                    .files
                    .iter()
                    .any(|f| f.sha256.as_deref() == Some(&hash) && f.source.ends_with(&leaf));
                assert_eq!(listed.is_some(), *secret, "{os} {path}");
                assert_eq!(stored, include || !secret, "{os} {path} {include}");
                if let Some(s) = listed {
                    assert_eq!(s.sha256.as_deref(), Some(hash.as_str()));
                }
            }
            fs::remove_dir_all(&out).unwrap();
        }
        fs::remove_dir_all(&src).unwrap();
    }
}

/// A secret that cannot be read is still recorded, with the reason.
#[cfg(unix)]
#[test]
fn an_unreadable_secret_is_recorded_with_its_error() {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::process::CommandExt;
    let src = tmp("sens-deny-src");
    windows_tree(&src);
    let key = src.join("Users/bob/.ssh/id_ed25519");
    fs::set_permissions(&key, fs::Permissions::from_mode(0o000)).unwrap();
    let out = tmp("sens-deny-out");
    fs::set_permissions(&out, fs::Permissions::from_mode(0o777)).unwrap();
    let mut c = Command::new(BIN);
    c.arg("--source").arg(&src).arg("--out").arg(&out);
    c.arg("--foreground");
    if fs::read(&key).is_ok() {
        c.uid(65534); // root reads any file, so run the collector as nobody
    }
    let r = c.output().unwrap();
    // the run finished, and says that something is missing
    assert_eq!(
        r.status.code(),
        Some(3),
        "{}",
        String::from_utf8_lossy(&r.stderr)
    );
    let (_, m, _) = manifest_of(&out);
    let s = m
        .sensitive_files
        .iter()
        .find(|s| s.source.ends_with("id_ed25519"))
        .unwrap();
    assert!(s.sha256.is_none() && s.error.is_some(), "{s:?}");
    let t = m.targets.iter().find(|t| t.id == "userdata.ssh").unwrap();
    assert_eq!(t.status, TargetStatus::Partial);
    fs::remove_dir_all(&src).unwrap();
    fs::remove_dir_all(&out).unwrap();
}

/// Page, swap, hibernation and crash files: by name or in the full profile
/// only. Memory itself comes from a running Windows only, and asking for it
/// anywhere else is refused.
#[test]
fn memory_files_are_taken_when_asked_for() {
    let src = tmp("mem-src");
    windows_tree(&src);
    let files: [(&str, &str, &str); 8] = [
        ("pagefile.sys", "C/pagefile.sys", "pagefile"),
        ("swapfile.sys", "C/swapfile.sys", "swapfile"),
        ("hiberfil.sys", "C/hiberfil.sys", "hiberfil"),
        ("Windows/MEMORY.DMP", "crash/MEMORY.DMP", "crash_dumps"),
        (
            "Windows/Minidump/122426-1.dmp",
            "crash/Minidump/122426-1.dmp",
            "crash_dumps",
        ),
        (
            "Windows/LiveKernelReports/WATCHDOG/W-1.dmp",
            "crash/LiveKernelReports/W-1.dmp",
            "crash_dumps",
        ),
        (
            "Windows/LiveKernelReports/USB-1.dmp",
            "crash/LiveKernelReports/USB-1.dmp",
            "crash_dumps",
        ),
        (
            "Users/bob/AppData/Local/CrashDumps/app.exe.12.dmp",
            "crash/bob/app.exe.12.dmp",
            "crash_dumps",
        ),
    ];
    for (from, _, _) in &files {
        put(&src, from, from.as_bytes());
    }
    let run = |n: &str, args: &[&str]| {
        let out = tmp(n);
        let r = Command::new(BIN)
            .arg("--source")
            .arg(&src)
            .arg("--out")
            .arg(&out)
            .arg("--foreground")
            .args(args)
            .output()
            .unwrap();
        (out, r)
    };
    for (n, args, wanted) in [
        ("mem-standard", &[][..], &[][..]),
        ("mem-one", &["--include", "pagefile"][..], &["pagefile"][..]),
        (
            "mem-full",
            &["--profile", "full"][..],
            &["pagefile", "swapfile", "hiberfil", "crash_dumps"][..],
        ),
    ] {
        let (out, r) = run(n, args);
        assert_eq!(
            r.status.code(),
            Some(0),
            "{n}: {}",
            String::from_utf8_lossy(&r.stdout)
        );
        let (_, m, _) = manifest_of(&out);
        let f = files_by_path(&m);
        for (from, to, group) in &files {
            let got = f.get(&format!("12_Memory/files/{to}"));
            assert_eq!(got.is_some(), wanted.contains(group), "{n}: {from}");
            if let Some(g) = got {
                assert_eq!(g.sha256.as_deref(), Some(sha(from.as_bytes()).as_str()));
            }
        }
        fs::remove_dir_all(&out).unwrap();
    }
    for args in [
        &["--memory", "full"][..],
        &["--memory", "targeted"],
        &["--lsass"],
        &["--memory-tool", "x.exe", "--memory-tool-args", "{out}"],
    ] {
        let (out, r) = run("mem-refused", args);
        let err = String::from_utf8_lossy(&r.stderr);
        assert_eq!(r.status.code(), Some(64), "{args:?}: {err}");
        assert_eq!(fs::read_dir(&out).unwrap().count(), 0, "{args:?}");
        fs::remove_dir_all(&out).unwrap();
    }
    fs::remove_dir_all(&src).unwrap();
}

#[test]
fn an_absent_target_says_what_is_not_there() {
    let base = tmp("absent");
    let source = base.join("host");
    put(&source, "Windows/System32/config/SYSTEM", b"regf");
    for (n, why, user) in [
        (
            1,
            "no Windows.old folder on this host",
            "no Windows.old folder on this host",
        ),
        (
            2,
            "nothing at Windows/System32/config/{SYSTEM,SOFTWARE,SAM,SECURITY,DEFAULT} in Windows.old",
            "no user's folder in Windows.old",
        ),
    ] {
        let out = base.join(format!("out{n}"));
        let ran = Command::new(BIN)
            .args(["--foreground", "--no-config", "--source"])
            .arg(&source)
            .arg("--out")
            .arg(&out)
            .output()
            .unwrap();
        assert!(ran.status.success(), "{ran:?}");
        let (_, m, _) = manifest_of(&out);
        for (id, why) in [("windows_old.hives", why), ("windows_old.user_hives", user)] {
            let t = m.targets.iter().find(|t| t.id == id).unwrap();
            assert_eq!(t.status, TargetStatus::Absent, "{id}");
            assert_eq!(t.notes, [why], "{id}");
        }
        put(&source, "Windows.old/readme.txt", b"empty");
    }
    fs::remove_dir_all(base).unwrap();
}

#[test]
fn directory_source_standard_profile() {
    let src = tmp("dir-src");
    windows_tree(&src);
    let out = tmp("dir-out");
    let r = Command::new(BIN)
        .args(["--source"])
        .arg(&src)
        .args(["--out"])
        .arg(&out)
        .args([
            "--foreground",
            "--segment-size",
            "200",
            "--case",
            "IR-1",
            "--operator",
            "tester",
        ])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&r.stdout);
    assert_eq!(
        r.status.code(),
        Some(0),
        "{stdout}\n{}",
        String::from_utf8_lossy(&r.stderr)
    );
    let (mpath, m, mbytes) = manifest_of(&out);
    let f = files_by_path(&m);
    let has = |p: &str, data: &[u8]| {
        let r = f
            .get(p)
            .unwrap_or_else(|| panic!("{p} missing; have {:?}", f.keys().collect::<Vec<_>>()));
        assert_eq!(r.status, FileStatus::Complete, "{p}");
        assert_eq!(r.sha256.as_deref(), Some(sha(data).as_str()), "{p}");
    };
    has("02_Registry/SYSTEM", b"regf system hive");
    has("02_Registry/SYSTEM.LOG1", b"log1");
    has("02_Registry/SYSTEM.LOG2", b"log2");
    has("02_Registry/SAM", b"regf sam");
    has("02_Registry/Users/bob/NTUSER.DAT", b"regf bob");
    has("02_Registry/Users/bob/NTUSER.DAT.LOG1", b"bob log1");
    has("02_Registry/Users/carol/NTUSER.DAT", b"regf carol");
    has("03_EventLogs/Security.evtx", b"ElfFile security");
    has("03_EventLogs/System.evtx", b"ElfFile system");
    assert!(!f.contains_key("03_EventLogs/notes.txt"));
    has("04_Execution/Prefetch/CMD.EXE-0BD30981.pf", b"MAM prefetch");
    has("04_Execution/SetupAPI/setupapi.dev.log", b"setupapi");
    has("04_Execution/EventTranscript.db", b"SQLite format 3\0");
    has("04_Execution/EventTranscript.db-wal", b"wal");
    has("07_Persistence/hosts", b"127.0.0.1 localhost\n");
    has(
        "07_Persistence/ScheduledTasks/System32/Microsoft/Windows/Defrag/ScheduledDefrag",
        b"<Task/>",
    );
    has("07_Persistence/OpenSSH_Server/sshd_config", b"Port 22\n");
    has(
        "07_Persistence/OpenSSH_Server/ssh_host_ed25519_key.pub",
        b"public host key",
    );
    assert!(
        !f.contains_key("07_Persistence/OpenSSH_Server/ssh_host_ed25519_key"),
        "host private key excluded"
    );
    has(
        "05_UserData/systemprofile_System32/PSReadLine/ConsoleHost_history.txt",
        b"whoami\n",
    );
    has(
        "05_UserData/bob/PSReadLine/Visual Studio Code Host_history.txt",
        b"ls\n",
    );
    // two Desktop folders: each labelled
    has(
        "05_UserData/bob/Desktop_lnk/bob_Desktop/local.lnk",
        b"L\0\0\0 local",
    );
    has(
        "05_UserData/bob/Desktop_lnk/OneDrive - Contoso_Desktop/cloud.lnk",
        b"L\0\0\0 cloud",
    );
    assert!(!f.keys().any(|k| k.ends_with("readme.txt")));
    // Chromium profiles and their sidecars, not the "Other" folder
    has(
        "06_Browser/bob/Chrome/Default/History",
        b"SQLite format 3\0chrome",
    );
    has("06_Browser/bob/Chrome/Default/History-journal", b"journal");
    has(
        "06_Browser/bob/Chrome/Profile 2/Network/Cookies",
        b"SQLite format 3\0cookies",
    );
    assert!(!f.keys().any(|k| k.contains("/Other/")));
    has(
        "06_Browser/bob/Opera/Opera Stable/History",
        b"SQLite format 3\0opera",
    );
    has(
        "05_UserData/bob/RecentItems/report.docx.lnk",
        b"L\0\0\0 recent",
    );
    has(
        "05_UserData/bob/JumpLists/AutomaticDestinations/5f7b5f1e01b83767.automaticDestinations-ms",
        b"jump list",
    );
    assert!(!f
        .keys()
        .any(|k| k.starts_with("05_UserData/bob/RecentItems/AutomaticDestinations")));
    // the Recycle Bin is under the cap: whole, with its listing
    has(
        "05_UserData/_RecycleBin/S-1-5-21-1-2-3-1001/$IABC123.txt",
        b"$I record",
    );
    has(
        "05_UserData/_RecycleBin/S-1-5-21-1-2-3-1001/$RABC123.txt",
        b"deleted content",
    );
    assert!(f.contains_key("05_UserData/_RecycleBin_listing.csv"));
    assert!(f.contains_key("05_UserData/bob/Downloads_listing.csv"));
    has("10_WindowsOld/Registry/SYSTEM", b"regf old system");
    has(
        "10_WindowsOld/Registry/Users/alice/NTUSER.DAT",
        b"regf old alice",
    );
    // sensitive: recorded, and nothing of theirs stored
    assert!(!f
        .keys()
        .any(|k| k.contains("Credentials") || k.contains(".ssh") || k.contains("DPAPI")));
    let t: BTreeMap<_, _> = m.targets.iter().map(|t| (t.id.as_str(), t)).collect();
    assert_eq!(t["userdata.ssh"].status, TargetStatus::Recorded);
    assert_eq!(t["network.ipconfig_all"].status, TargetStatus::Skipped);
    assert_eq!(t["filesystem.ntfs_metadata"].status, TargetStatus::Skipped);
    assert_eq!(
        t["execution.search_index_edb"].status,
        TargetStatus::Skipped
    );
    assert_eq!(t["registry.ntuser"].status, TargetStatus::Collected);
    assert_eq!(t["execution.ual"].status, TargetStatus::Absent);
    assert!(!f.keys().any(|k| k.contains("Public")));
    // manifest facts
    assert_eq!(m.case.as_deref(), Some("IR-1"));
    assert_eq!(m.operator.as_deref(), Some("tester"));
    assert_eq!(m.compression.method, "zstd");
    assert!(
        m.segments.len() > 5,
        "small segment target gives many segments"
    );
    assert_eq!(m.host.source, "directory");
    assert_eq!(m.settings["sensitive"].value, "exclude");
    // the status file says complete, with the manifest's hash
    let st_path = mpath
        .to_string_lossy()
        .replace(".manifest.json", ".status.json");
    let st = Status::read(Path::new(&st_path)).unwrap();
    assert_eq!(st.state, State::Complete);
    assert_eq!(st.manifest_sha256.as_deref(), Some(sha(&mbytes).as_str()));
    assert!(st.verify.as_deref().unwrap().starts_with("intact"));
    // pounce verify, and GNU tar reading the same file
    let coll = mpath
        .to_string_lossy()
        .replace(".manifest.json", ".tar.zst");
    let v = Command::new(BIN).args(["verify", &coll]).output().unwrap();
    assert_eq!(v.status.code(), Some(0));
    let listing = Command::new("sh")
        .arg("-c")
        .arg(format!("zstd -dc '{coll}' | tar -tf -"))
        .output()
        .unwrap();
    if listing.status.success() {
        let names = String::from_utf8_lossy(&listing.stdout);
        assert!(names.lines().any(|l| l == "02_Registry/SYSTEM"));
        assert_eq!(names.lines().last(), Some("manifest.json"));
    } else if std::env::var_os("FCAT_REQUIRE_CLI").is_some() {
        panic!(
            "zstd | tar failed: {}",
            String::from_utf8_lossy(&listing.stderr)
        );
    }
    // the work folder is gone
    assert!(!fs::read_dir(&out)
        .unwrap()
        .flatten()
        .any(|e| e.path().to_string_lossy().ends_with(".work")));
    fs::remove_dir_all(&src).unwrap();
    fs::remove_dir_all(&out).unwrap();
}

#[test]
fn detached_run_reports_through_its_status_file() {
    let src = tmp("det-src");
    windows_tree(&src);
    let out = tmp("det-out");
    let t0 = Instant::now();
    let r = Command::new(BIN)
        .args(["--source"])
        .arg(&src)
        .args(["--out"])
        .arg(&out)
        .args(["--profile", "quick", "--compression", "xz"])
        .output()
        .unwrap();
    assert_eq!(
        r.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&r.stderr)
    );
    assert!(t0.elapsed() < Duration::from_secs(10));
    let text = String::from_utf8_lossy(&r.stdout);
    let status_line = text
        .lines()
        .find(|l| l.starts_with("status"))
        .expect("status path printed");
    let status = PathBuf::from(status_line.trim_start_matches("status").trim());
    let deadline = Instant::now() + Duration::from_secs(60);
    let st = loop {
        let st = Status::read(&status).unwrap();
        if !matches!(st.state, State::Starting | State::Running) {
            break st;
        }
        assert!(Instant::now() < deadline, "still {:?}", st.state);
        std::thread::sleep(Duration::from_millis(200));
    };
    assert_eq!(st.state, State::Complete, "{st:?}");
    assert!(
        st.notes.iter().any(|n| n.starts_with("detached")),
        "{:?}",
        st.notes
    );
    let s = Command::new(BIN).arg("status").arg(&out).output().unwrap();
    assert_eq!(s.status.code(), Some(0));
    let (_, m, _) = manifest_of(&out);
    assert_eq!(m.compression.method, "xz");
    assert!(m.file_name.ends_with(".tar.xz"));
    fs::remove_dir_all(&src).unwrap();
    fs::remove_dir_all(&out).unwrap();
}

/// The dfVFS NTFS sample, when fetched (scripts/fetch-samples.sh with
/// tests/fixtures/image-samples.lock); `FCAT_NTFS_IMAGE` names it. The
/// metadata pounce stores must match The Sleuth Kit's `icat` byte for byte
/// (run in CI, where sleuthkit is installed).
#[test]
fn ntfs_image_metadata_matches_icat() {
    let Some(img) = std::env::var_os("FCAT_NTFS_IMAGE").map(PathBuf::from) else {
        eprintln!("FCAT_NTFS_IMAGE not set: skipped");
        return;
    };
    let out = tmp("img-out");
    let r = Command::new(BIN)
        .args(["--source"])
        .arg(&img)
        .args(["--out"])
        .arg(&out)
        .args(["--foreground", "--profile", "quick"])
        .output()
        .unwrap();
    assert_eq!(
        r.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&r.stdout)
    );
    let (_, m, _) = manifest_of(&out);
    let f = files_by_path(&m);
    for (name, inode) in [("$MFT", "0"), ("$LogFile", "2"), ("$Boot", "7")] {
        let rec = f[&format!("01_FileSystem/{name}")];
        assert_eq!(rec.method, "raw_ntfs");
        let icat = Command::new("icat")
            .arg(&img)
            .arg(inode)
            .output()
            .expect("icat (sleuthkit) installed");
        assert!(icat.status.success());
        assert_eq!(
            rec.sha256.as_deref(),
            Some(sha(&icat.stdout).as_str()),
            "{name}"
        );
    }
    fs::remove_dir_all(&out).unwrap();
}

/// A library that somebody left beside pounce under the name of one of
/// Windows' own is not loaded. These are not among the ones that Windows
/// itself takes from System32 only.
#[cfg(all(windows, target_env = "msvc"))]
#[test]
fn libraries_beside_pounce_are_not_loaded() {
    let d = tmp("beside");
    let exe = d.join("pounce.exe");
    fs::copy(BIN, &exe).unwrap();
    for name in ["iphlpapi.dll", "propsys.dll", "version.dll"] {
        fs::write(d.join(name), b"MZ, and nothing that Windows could load").unwrap();
    }
    let r = Command::new(&exe).arg("--version").output().unwrap();
    assert!(r.status.success(), "{r:?}");
    assert!(String::from_utf8_lossy(&r.stdout).starts_with("pounce "));
    fs::remove_dir_all(&d).unwrap();
}
