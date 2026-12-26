//! pounce on a Linux tree (--source <dir>): links, odd names, case, secrets,
//! accounts and the generated listings. Live collection on real distributions
//! is tested in .github/workflows/linux-collector.yml.
#![cfg(target_os = "linux")]

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

use forensicat_core::manifest::{FileRecord, Manifest, TargetStatus};
use forensicat_core::targets;

const BIN: &str = env!("CARGO_BIN_EXE_pounce");
const PEM: &[u8] = b"-----BEGIN OPENSSH PRIVATE KEY-----\nMADE-UP\n";
/// Bytes no collection may hold unless secrets are asked for.
const SECRET: &str = "S3CR3T-CANARY";

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("pounce-linux-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

fn put(root: &Path, rel: &str, data: &[u8]) {
    let p = root.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, data).unwrap();
}

fn link(root: &Path, rel: &str, to: &str) {
    let p = root.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    symlink(to, p).unwrap();
}

fn linux_tree(root: &Path) {
    let secret = |s: &str| format!("{s} {SECRET}\n").into_bytes();
    put(root, "etc/passwd", b"root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33::/var/www:/usr/sbin/nologin\nann:x:1000:1000::/home/ann:/bin/bash\ntoor:x:0:0::/root:/bin/sh\nann:x:1001:1001::/data/ann2:/bin/sh\ndaemon:x:1:1::/usr/sbin:/bin/sh\n");
    put(root, "etc/group", b"root:x:0:\nann:x:1000:\n");
    put(
        root,
        "etc/shadow",
        format!("root:$6${SECRET}$x:20000:0:99999:7:::\nann:!:20001:0:99999:7:::\n").as_bytes(),
    );
    put(root, "etc/shadow-", &secret("old"));
    put(root, "etc/hostname", b"web01\n");
    put(root, "etc/ssh/sshd_config", b"Port 22\n");
    put(root, "etc/ssh/ssh_host_rsa_key", &secret("key"));
    put(root, "etc/ssh/ssh_host_rsa_key.pub", b"ssh-rsa AAAA\n");
    put(
        root,
        "etc/NetworkManager/system-connections/wifi.nmconnection",
        &secret("psk="),
    );
    // a key where no rule expects one
    put(
        root,
        "etc/app/deploy.conf",
        &[PEM, SECRET.as_bytes()].concat(),
    );
    put(root, "usr/share/zoneinfo/Asia/Tokyo", b"TZif2 tokyo");
    link(root, "etc/localtime", "/usr/share/zoneinfo/Asia/Tokyo");
    link(root, "etc/dangling", "/nowhere");
    put(
        root,
        "etc/nginx/sites-available/default",
        b"server {\n  root /data/site;\n}\n",
    );
    put(
        root,
        "etc/docker/daemon.json",
        b"{\"data-root\": \"/data/docker\"}",
    );
    // names that are not text, hold a separator Windows uses, or differ by case
    let d = root.join("etc/odd");
    fs::create_dir_all(&d).unwrap();
    fs::write(d.join(OsStr::from_bytes(b"raw\xff.conf")), b"bytes").unwrap();
    fs::write(d.join("dev-disk\\x2duuid.swap"), b"unit").unwrap();
    fs::write(d.join("Case"), b"upper").unwrap();
    fs::write(d.join("case"), b"lower").unwrap();
    // a folder reached only through a link
    put(root, "data/log/auth.log", b"sshd\n");
    put(root, "data/log/wtmp", b"wtmp");
    link(root, "var/log", "/data/log");
    // users
    put(root, "root/.bash_history", b"id\n");
    put(root, "home/ann/.zsh_history", b"ls\n");
    link(root, "home/ann/.bash_history", "/dev/null");
    link(root, "home/ann/.mysql_history", "../../etc/shadow");
    put(root, "home/ann/.ssh/id_ed25519", &secret("k"));
    put(root, "home/ann/.ssh/authorized_keys", b"ssh-ed25519 AAAA\n");
    put(root, "home/ann/.aws/credentials", &secret("aws"));
    put(
        root,
        "home/ann/.config/google-chrome/Default/History",
        b"SQLite format 3\0h",
    );
    put(
        root,
        "home/ann/.config/google-chrome/Default/History-wal",
        b"wal",
    );
    put(
        root,
        "home/ann/.config/google-chrome/Default/history",
        b"not it",
    );
    put(
        root,
        "home/ann/.vscode-server/data/logs/20261223T000000/remoteagent.log",
        b"log",
    );
    put(root, "home/ann/.vscode/cli/token.json", &secret("t"));
    put(
        root,
        "home/ann/.vscode/cli/code_tunnel.json",
        b"{\"name\":\"box\"}",
    );
    put(root, "data/ann2/.bash_history", b"second home\n");
    put(
        root,
        "home/ldapuser/.bash_history",
        b"from a directory service\n",
    );
    // web content
    put(root, "data/site/shell.PHP", b"<?php system($_GET[0]);");
    put(root, "data/site/logo.png", b"png");
    // systemd, Docker, cloud-init
    put(root, "usr/lib/systemd/system/a.service", b"[Service]\n");
    link(root, "lib", "usr/lib");
    put(
        root,
        "usr/lib/systemd/system-generators/evil",
        b"#!/bin/sh\n",
    );
    put(root, "data/docker/containers/abc/config.v2.json", b"{}");
    put(
        root,
        "data/docker/containers/abc/abc-json.log",
        b"{\"log\":\"x\"}\n",
    );
    put(
        root,
        "var/lib/cloud/instance/user-data.txt",
        b"#cloud-config\n",
    );
    let chmod =
        |p: &str, m: u32| fs::set_permissions(root.join(p), fs::Permissions::from_mode(m)).unwrap();
    put(root, "usr/bin/tool", b"ELF");
    chmod("usr/bin/tool", 0o4755);
    put(root, "tmp/a|b\nc", b"x");
    chmod("tmp/a|b\nc", 0o666);
}

struct Run {
    out: PathBuf,
    m: Manifest,
    unpacked: PathBuf,
    code: Option<i32>,
}

fn run(src: &Path, name: &str, args: &[&str]) -> Run {
    let out = tmp(name);
    let r = Command::new(BIN)
        .args(["--foreground", "--source"])
        .arg(src)
        .arg("--out")
        .arg(&out)
        .args(args)
        .output()
        .unwrap();
    let mut col = None;
    for e in fs::read_dir(&out).unwrap().flatten() {
        let p = e.path();
        let n = p.to_string_lossy().into_owned();
        assert!(!n.ends_with(".work"), "work folder left behind");
        if n.ends_with(".tar.zst") {
            col = Some(p);
        }
    }
    let col =
        col.unwrap_or_else(|| panic!("no collection: {}", String::from_utf8_lossy(&r.stderr)));
    let mpath = forensicat_core::verify::manifest_path(&col).unwrap();
    let m: Manifest = serde_json::from_slice(&fs::read(mpath).unwrap()).unwrap();
    let unpacked = out.join("unpacked");
    fs::create_dir(&unpacked).unwrap();
    let t = Command::new("tar")
        .args(["--zstd", "-xf"])
        .arg(&col)
        .arg("-C")
        .arg(&unpacked)
        .status()
        .unwrap();
    assert!(t.success());
    Run {
        out,
        m,
        unpacked,
        code: r.status.code(),
    }
}

impl Run {
    fn files(&self) -> BTreeMap<&str, &FileRecord> {
        self.m.files.iter().map(|f| (f.path.as_str(), f)).collect()
    }
    fn status(&self, id: &str) -> TargetStatus {
        self.m.targets.iter().find(|t| t.id == id).unwrap().status
    }
    fn text(&self, p: &str) -> String {
        String::from_utf8_lossy(&fs::read(self.unpacked.join(p)).unwrap()).into_owned()
    }
    /// Whether any byte of any collected file, the log or manifest, holds `s`.
    fn holds(&self, s: &str) -> bool {
        !Command::new("grep")
            .args(["-rqaF", s])
            .arg(&self.unpacked)
            .status()
            .unwrap()
            .code()
            .is_some_and(|c| c == 1)
    }
}

#[test]
fn list_parses_and_every_target_names_its_upstream() {
    let l = targets::parse_list(include_str!("../targets/linux.yaml")).unwrap();
    for t in &l.targets {
        assert!(t.upstream.is_some(), "{} has no upstream", t.id);
        assert!(
            t.dest.starts_with("rootfs/{path}") || t.dest.as_bytes()[2] == b'_',
            "{}: {}",
            t.id,
            t.dest
        );
    }
    assert!(l.secrets.len() > 20);
}

#[test]
fn a_linux_tree() {
    let src = tmp("tree");
    linux_tree(&src);
    let r = run(&src, "standard", &[]);
    let f = r.files();
    assert_eq!(r.code, Some(0), "{:?}", r.m.targets);
    assert_eq!(r.m.host.name_reported, "web01");

    // content is where the file was, byte for byte
    assert_eq!(r.text("rootfs/etc/ssh/sshd_config"), "Port 22\n");
    assert_eq!(r.text("rootfs/etc/localtime"), "TZif2 tokyo");
    let lt = f["rootfs/etc/localtime"];
    assert_eq!(lt.source, "/etc/localtime");
    assert_eq!(
        lt.link_target.as_deref(),
        Some("/usr/share/zoneinfo/Asia/Tokyo")
    );
    for x in f.values().filter(|x| x.path.starts_with("rootfs/")) {
        assert!(x.modified_utc.is_some(), "{}", x.path);
        assert!(x.unix.is_some(), "{}", x.path);
    }

    // /var/log is a link: its files are stored at their real path, once
    assert_eq!(r.text("rootfs/data/log/auth.log"), "sshd\n");
    assert!(f.contains_key("rootfs/data/log/wtmp"));
    let links: BTreeMap<_, _> =
        r.m.links
            .iter()
            .map(|l| (l.source.as_str(), l.link_target.as_str()))
            .collect();
    assert_eq!(links["/var/log"], "/data/log");
    assert_eq!(links["/etc/dangling"], "/nowhere");
    assert_eq!(links["/home/ann/.bash_history"], "/dev/null");

    // names
    assert_eq!(
        f["rootfs/etc/odd/raw%FF.conf"].source,
        "/etc/odd/raw\\xFF.conf"
    );
    assert_eq!(
        f["rootfs/etc/odd/dev-disk%5Cx2duuid.swap"].source,
        "/etc/odd/dev-disk\\x2duuid.swap"
    );
    let both: Vec<_> = f
        .values()
        .filter(|x| x.source.eq_ignore_ascii_case("/etc/odd/case"))
        .map(|x| r.text(&x.path))
        .collect();
    assert_eq!(both.len(), 2);
    assert!(both.contains(&"upper".into()) && both.contains(&"lower".into()));
    // case matters on Linux, except in web script names
    let chrome = "rootfs/home/ann/.config/google-chrome/Default";
    assert!(f.contains_key(format!("{chrome}/History-wal").as_str()));
    assert!(!f.contains_key(format!("{chrome}/history").as_str()));
    assert!(f.contains_key("rootfs/data/site/shell.PHP"));
    assert!(!f.contains_key("rootfs/data/site/logo.png"));

    // users: a directory-service user, and an account with two homes
    assert!(f.contains_key("rootfs/home/ldapuser/.bash_history"));
    assert_eq!(r.text("rootfs/data/ann2/.bash_history"), "second home\n");
    let w = r.m.warnings.join("\n");
    assert!(w.contains("2 lines for the account ann"), "{w}");
    assert!(w.contains("UID 0 belongs to more than one account"), "{w}");

    // the top-priority gaps
    for p in [
        "rootfs/usr/lib/systemd/system/a.service",
        "rootfs/usr/lib/systemd/system-generators/evil",
        "rootfs/data/docker/containers/abc/config.v2.json",
        "rootfs/data/docker/containers/abc/abc-json.log",
        "rootfs/var/lib/cloud/instance/user-data.txt",
        "rootfs/home/ann/.vscode/cli/code_tunnel.json",
        "rootfs/home/ann/.vscode-server/data/logs/20261223T000000/remoteagent.log",
    ] {
        assert!(f.contains_key(p), "{p}");
    }
    assert_eq!(r.status("live.deleted_programs"), TargetStatus::Skipped);

    // secrets: listed with a hash, and nowhere in the collection
    assert!(!r.holds(SECRET));
    let secret: BTreeMap<_, _> =
        r.m.sensitive_files
            .iter()
            .map(|s| (s.source.as_str(), s))
            .collect();
    for p in [
        "/etc/shadow",
        "/etc/shadow-",
        "/etc/ssh/ssh_host_rsa_key",
        "/etc/NetworkManager/system-connections/wifi.nmconnection",
        "/etc/app/deploy.conf",
        "/home/ann/.ssh/id_ed25519",
        "/home/ann/.aws/credentials",
        "/home/ann/.vscode/cli/token.json",
        // a history that is a link to a secret
        "/home/ann/.mysql_history",
    ] {
        let s = secret.get(p).unwrap_or_else(|| panic!("{p} not listed"));
        assert_eq!(s.stored_as, None);
        assert_eq!(s.sha256.as_ref().map(String::len), Some(64));
        assert!(s.unix.is_some());
    }
    assert_eq!(secret.len(), 9);
    assert!(f.contains_key("rootfs/home/ann/.ssh/authorized_keys"));
    let acc = r.text("02_SystemConfig/accounts.csv");
    assert!(
        acc.contains("\"root\",\"set\",\"SHA-512\",\"2024-10-04\""),
        "{acc}"
    );

    // the walk: every name once, on one line each
    let body = r.text("01_FileSystem/bodyfile.txt");
    let names: Vec<&str> = body.lines().map(|l| l.split('|').nth(1).unwrap()).collect();
    assert!(body.lines().all(|l| l.split('|').count() == 11));
    assert!(names.contains(&"/tmp/a\\x7Cb\\x0Ac"));
    assert!(names.contains(&"/etc/odd/raw\\xFF.conf"));
    assert!(names.contains(&"/lib -> usr/lib"));
    let on_disk = Command::new("find")
        .arg(&src)
        .args(["-printf", "x"])
        .output()
        .unwrap();
    assert_eq!(names.len(), on_disk.stdout.len());
    assert!(r
        .text("01_FileSystem/suid_sgid.csv")
        .contains("/usr/bin/tool"));
    assert!(r
        .text("01_FileSystem/world_writable.csv")
        .contains("/tmp/a|b\nc"));

    fs::remove_dir_all(&r.out).unwrap();
    let r = run(&src, "include", &["--sensitive", "include"]);
    assert!(r.holds(SECRET));
    assert!(r.m.sensitive_files.iter().all(|s| s.stored_as.is_some()));
    assert_eq!(r.m.sensitive_files.len(), 9);
    fs::remove_dir_all(&r.out).unwrap();
    fs::remove_dir_all(&src).unwrap();
}

#[test]
fn a_huge_sparse_file_is_stored_as_its_data() {
    use std::os::unix::fs::FileExt;
    let src = tmp("sparse");
    put(&src, "etc/passwd", b"root:x:0:0::/root:/bin/sh\n");
    fs::create_dir_all(src.join("var/log")).unwrap();
    // lastlog on a host with directory-service UIDs: terabytes, nearly all
    // of it holes
    let f = fs::File::create(src.join("var/log/lastlog")).unwrap();
    f.write_all_at(b"root's login", 0).unwrap();
    f.write_all_at(b"UID 2000000000", 292 * 2_000_000_000)
        .unwrap();
    f.set_len(292 * 2_000_000_001).unwrap();
    drop(f);
    let r = run(&src, "sparse-out", &[]);
    let files = r.files();
    let l = files["rootfs/var/log/lastlog"];
    let s = l.sparse.as_ref().expect("stored sparse");
    assert_eq!(s.logical_size, 292 * 2_000_000_001);
    assert_eq!(l.size, Some(s.extents.iter().map(|e| e.1).sum()));
    assert!(l.size.unwrap() < 1 << 20);
    // put back together from the map
    let data = fs::read(r.unpacked.join(&l.path)).unwrap();
    let mut at = 0;
    let mut found = Vec::new();
    for (off, len) in &s.extents {
        let part = &data[at..at + *len as usize];
        at += *len as usize;
        for (o, want) in [
            (0u64, &b"root's login"[..]),
            (292 * 2_000_000_000, b"UID 2000000000"),
        ] {
            if (*off..off + len).contains(&o) {
                let i = (o - off) as usize;
                assert_eq!(&part[i..i + want.len()], want);
                found.push(o);
            }
        }
    }
    assert_eq!(found.len(), 2);
    fs::remove_dir_all(&r.out).unwrap();
    fs::remove_dir_all(&src).unwrap();
}

#[test]
fn unreadable_and_special_files_are_reported() {
    let src = tmp("denied");
    put(&src, "etc/passwd", b"root:x:0:0::/root:/bin/sh\n");
    let l = src.join("var/log");
    fs::create_dir_all(&l).unwrap();
    // a pipe with nobody writing would hang a reader that opened it
    assert!(Command::new("mkfifo")
        .arg(l.join("pipe"))
        .status()
        .unwrap()
        .success());
    let looped = src.join("var/spool");
    fs::create_dir_all(&looped).unwrap();
    symlink("cron", looped.join("cron")).unwrap();
    let r = run(&src, "denied-out", &[]);
    let t = |id: &str| r.m.targets.iter().find(|t| t.id == id).unwrap();
    assert!(
        t("logs.var_log").notes.join(" ").contains("pipe"),
        "{:?}",
        t("logs.var_log")
    );
    // a link to itself cannot be followed: a failure, not an absence
    assert_eq!(t("execution.job_spools").status, TargetStatus::Failed);
    assert_eq!(r.code, Some(3), "an incomplete target is not a clean run");
    fs::remove_dir_all(&r.out).unwrap();
    fs::remove_dir_all(&src).unwrap();
}

#[test]
fn options_that_do_not_apply_are_refused() {
    let src = tmp("opts");
    put(&src, "etc/passwd", b"root:x:0:0::/root:/bin/sh\n");
    let s = src.to_str().unwrap();
    for args in [
        &["--foreground", "--source", s, "--no-vss"][..],
        &["--foreground", "--source", s, "--volume", "D:"],
        &["--foreground", "--os", "linux"],
        &["--foreground", "--source", s, "--os", "plan9"],
        &["--foreground", "--source", s, "--memory", "targeted"],
        &["--foreground", "--lsass"],
        &["--foreground", "--memory-tool", "avml"],
    ] {
        let r = Command::new(BIN)
            .args(args)
            .arg("--out")
            .arg(&src)
            .output()
            .unwrap();
        assert_eq!(r.status.code(), Some(64), "{args:?}");
    }
    fs::remove_dir_all(&src).unwrap();
}

/// Docker and a web server that have nothing in their folders yet: the folder
/// is there, and the run must not say that it is not.
#[test]
fn empty_roots_are_not_missing() {
    let note = |r: &Run, id: &str| {
        let t = r.m.targets.iter().find(|t| t.id == id).unwrap();
        assert_eq!(t.status, TargetStatus::Absent, "{id}");
        t.notes.join("; ")
    };
    let src = tmp("empty_roots");
    put(&src, "etc/passwd", b"root:x:0:0::/root:/bin/sh\n");
    let r = run(&src, "empty_roots_none", &[]);
    for id in ["containers.docker_config", "containers.docker_logs"] {
        assert_eq!(note(&r, id), "no Docker data folder on this host");
    }
    assert_eq!(note(&r, "web.scripts"), "no web root on this host");

    std::fs::create_dir_all(src.join("var/lib/docker/containers")).unwrap();
    std::fs::create_dir_all(src.join("var/www")).unwrap();
    std::fs::create_dir_all(src.join("srv/www")).unwrap();
    let r = run(&src, "empty_roots_empty", &[]);
    assert_eq!(
        note(&r, "containers.docker_logs"),
        "nothing at containers/*/*-json.log*, containers/*/local-logs/container.log* in /var/lib/docker"
    );
    let n = note(&r, "containers.docker_config");
    assert!(
        n.starts_with("nothing at containers/*/") && n.ends_with(" in /var/lib/docker"),
        "{n}"
    );
    let n = note(&r, "web.scripts");
    assert!(n.ends_with(" in /var/www, /srv/www"), "{n}");
}
