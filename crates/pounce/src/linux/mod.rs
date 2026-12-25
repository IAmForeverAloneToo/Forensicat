//! Everything that is about Linux: the file reader, the accounts, web roots
//! and Docker folders of a host, the walk of its file systems, and the
//! Linux-only target kinds. The target list is `targets/linux.yaml`.

pub mod command;
pub mod host;
pub mod live;
pub mod memory;
pub mod names;
pub mod source;
mod targets;
mod walk;

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::Path;

use forensicat_core::targets::{tree, Cached};

use crate::engine::{HostCtx, User};
use crate::log::Log;
pub use source::LinuxSource;
pub use walk::mode_string;

/// What a run knows about a Linux host beyond its accounts.
#[derive(Debug, Default)]
pub struct Host {
    pub web_roots: Vec<String>,
    pub docker_roots: Vec<String>,
}

/// Home folders that are placeholders, not anyone's.
fn placeholder_home(h: &str) -> bool {
    matches!(
        h,
        "" | "nonexistent" | "bin" | "sbin" | "usr/sbin" | "usr/bin" | "proc" | "dev" | "run"
    ) || ["dev/", "proc/", "run/", "var/run/"]
        .iter()
        .any(|p| h.starts_with(p))
        || h == "var/run"
}

/// Accounts with a home folder on this host: those of `/etc/passwd` (service
/// accounts too, since a web shell runs as one), and any folder under `/home`
/// that no local account names, for users that come from a directory service.
/// The second value holds what is odd about the accounts.
fn users(src: &LinuxSource) -> (Vec<User>, Vec<String>) {
    let mut out: Vec<User> = Vec::new();
    let mut notes = Vec::new();
    let mut homes: BTreeMap<String, String> = BTreeMap::new();
    let mut names_seen: BTreeMap<String, u32> = BTreeMap::new();
    let mut uids: BTreeMap<u32, Vec<String>> = BTreeMap::new();
    let mut add = |name: &str, rel: &str, notes: &mut Vec<String>| {
        if placeholder_home(rel) {
            return;
        }
        let real = match src.real_path(rel) {
            Ok(r) => r,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) =>
            {
                return
            }
            Err(e) => {
                notes.push(format!("home folder of {name} (/{rel}) not read: {e}"));
                return;
            }
        };
        if placeholder_home(&real)
            || !source::lstat(&src.os_path(&real))
                .is_ok_and(|s| s.file_type() == rustix::fs::FileType::Directory)
        {
            return;
        }
        if let Some(first) = homes.get(&real) {
            if first != name {
                notes.push(format!(
                    "accounts {first} and {name} share the home folder /{}: collected once, as {first}",
                    names::shown(&real)
                ));
            }
            return;
        }
        let safe = forensicat_core::targets::safe_component(name);
        let taken = |n: &str| out.iter().any(|u| u.name == n);
        let label = if taken(&safe) {
            // one account name with two homes: keep both, the first plain
            format!(
                "{safe}__{}",
                forensicat_core::targets::safe_component(&real)
            )
        } else {
            safe
        };
        homes.insert(real.clone(), name.to_string());
        out.push(User {
            name: label,
            rel: real,
            sid: None,
        });
    };
    for line in src.text("etc/passwd").unwrap_or_default().lines() {
        let f: Vec<&str> = line.split(':').collect();
        let (Some(uid), Some(home)) = (f.get(2).and_then(|x| x.parse::<u32>().ok()), f.get(5))
        else {
            continue;
        };
        if f[0].is_empty() || f[0].starts_with('#') {
            continue;
        }
        *names_seen.entry(f[0].to_string()).or_default() += 1;
        uids.entry(uid).or_default().push(f[0].to_string());
        // nobody has no home of its own; IDs above it are ordinary accounts
        if uid != 65534 {
            add(f[0], home.trim_matches('/'), &mut notes);
        }
    }
    let homes_dir = src.os_path("home");
    if let Ok(rd) = std::fs::read_dir(&homes_dir) {
        let mut found: Vec<String> = rd
            .flatten()
            .map(|e| {
                names::from_bytes(std::os::unix::ffi::OsStrExt::as_bytes(
                    e.file_name().as_os_str(),
                ))
            })
            .collect();
        found.sort();
        for n in found {
            let rel = format!("home/{n}");
            // only where no account has claimed it, so no note is wanted
            let mut quiet = Vec::new();
            add(&names::shown(&n), &rel, &mut quiet);
        }
    }
    for (n, c) in names_seen.iter().filter(|(_, c)| **c > 1) {
        notes.push(format!(
            "/etc/passwd has {c} lines for the account {n}: useradd refuses that, so one was written by hand"
        ));
    }
    for (uid, who) in &uids {
        let distinct: BTreeSet<&String> = who.iter().collect();
        if distinct.len() > 1 {
            notes.push(format!(
                "UID {uid} belongs to more than one account: {}{}",
                who.join(", "),
                if *uid == 0 {
                    " (each of them is root)"
                } else {
                    ""
                }
            ));
        }
    }
    (out, notes)
}

/// `DocumentRoot` of an Apache line, `root` of an nginx one.
fn configured_root(line: &str, nginx: bool) -> Option<String> {
    let l = line.trim_start();
    let word = if nginx { "root" } else { "documentroot" };
    let head = l.get(..word.len())?;
    let named = if nginx {
        head == word
    } else {
        head.eq_ignore_ascii_case(word)
    };
    let rest = &l[word.len()..];
    if !named || !rest.starts_with([' ', '\t']) {
        return None;
    }
    let v = if nginx {
        rest.split(';').next()?.trim()
    } else {
        rest.trim()
    };
    let v = match v.strip_prefix(['"', '\'']) {
        Some(q) => q.split(['"', '\'']).next()?,
        None => v.split_whitespace().next()?,
    };
    (v.starts_with('/') && !v.contains('$')).then(|| v.trim_matches('/').to_string())
}

fn existing_dirs(src: &LinuxSource, list: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for c in list {
        let Ok(real) = src.real_path(&c) else {
            continue;
        };
        if !real.is_empty()
            && !out.contains(&real)
            && source::lstat(&src.os_path(&real))
                .is_ok_and(|s| s.file_type() == rustix::fs::FileType::Directory)
        {
            out.push(real);
        }
    }
    // a root inside another would put every file under it in twice
    let all = out.clone();
    out.retain(|c| {
        !all.iter().any(|r| {
            r != c
                && c.strip_prefix(r.as_str())
                    .is_some_and(|x| x.starts_with('/'))
        })
    });
    out
}

fn web_roots(src: &LinuxSource) -> Vec<String> {
    let mut found: Vec<String> = ["var/www", "srv/www", "srv/http", "usr/share/nginx/html"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let cache = Cached::new(src);
    for (dir, nginx) in [
        ("etc/apache2", false),
        ("etc/httpd", false),
        ("etc/nginx", true),
    ] {
        let (files, _) = tree(&cache, dir, &[], None, false);
        for f in files
            .iter()
            .filter(|f| f.meta.link().is_none() && f.meta.special().is_none() && f.size <= 4 << 20)
        {
            if let Some(t) = src.text(&format!("{dir}/{}", f.path)) {
                found.extend(t.lines().filter_map(|l| configured_root(l, nginx)));
            }
        }
    }
    existing_dirs(src, found)
}

fn docker_roots(src: &LinuxSource) -> Vec<String> {
    let mut found = vec![
        "var/lib/docker".to_string(),
        "var/snap/docker/common/var-lib-docker".to_string(),
    ];
    if let Some(j) = src
        .text("etc/docker/daemon.json")
        .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
    {
        for k in ["data-root", "graph"] {
            if let Some(p) = j[k].as_str() {
                found.push(p.trim_matches('/').to_string());
            }
        }
    }
    existing_dirs(src, found)
}

pub fn host_ctx(src: &LinuxSource, log: &mut Log) -> (HostCtx, Host, Vec<String>) {
    let (users, notes) = users(src);
    for n in &notes {
        log.warn(n);
    }
    let host = Host {
        web_roots: web_roots(src),
        docker_roots: docker_roots(src),
    };
    if !host.web_roots.is_empty() {
        log.info(&format!("web roots: /{}", host.web_roots.join(", /")));
    }
    (
        HostCtx {
            live: src.live,
            volume: String::new(),
            users,
            windows: Default::default(),
        },
        host,
        notes,
    )
}

/// Where container engines keep their files on this host.
pub fn container_places(src: &LinuxSource, h: &Host, users: &[User]) -> live::Places {
    live::Places {
        docker: h.docker_roots.iter().map(|r| src.os_path(r)).collect(),
        homes: users
            .iter()
            .map(|u| {
                let path = src.os_path(&u.rel);
                // the owner of the folder is whose containers they are
                let uid = source::lstat(&path).ok().map(|s| s.uid);
                live::Home {
                    owner: forensicat_core::live::Account {
                        uid,
                        name: uid.and_then(|u| src.ids.users.get(&u).cloned()),
                        sid: None,
                    },
                    path,
                }
            })
            .collect(),
    }
}

/// The name this host gives itself.
pub fn host_name() -> String {
    rustix::system::uname()
        .nodename()
        .to_string_lossy()
        .into_owned()
}

/// The distribution's name for itself and the running kernel.
pub fn os_description() -> Option<String> {
    let src = source::read_text("/etc/os-release")
        .or_else(|_| source::read_text("/usr/lib/os-release"))
        .unwrap_or_default();
    // read as data: a shell would run what an attacker put there
    let field = |k: &str| {
        src.lines().find_map(|l| {
            l.strip_prefix(k)
                .and_then(|v| v.strip_prefix('='))
                .map(|v| v.trim().trim_matches(['"', '\'']).to_string())
        })
    };
    let u = rustix::system::uname();
    let name = field("PRETTY_NAME")
        .or_else(|| field("NAME"))
        .or_else(|| {
            source::read_text("/etc/redhat-release")
                .ok()
                .map(|s| s.trim().to_string())
        })
        .unwrap_or_else(|| "Linux".into());
    Some(format!(
        "{name}, kernel {} {}",
        u.release().to_string_lossy(),
        u.machine().to_string_lossy()
    ))
}

pub fn is_root() -> bool {
    rustix::process::geteuid().is_root()
}

pub fn free_space(p: &Path) -> Option<u64> {
    let s = rustix::fs::statvfs(p).ok()?;
    Some(s.f_bavail.saturating_mul(s.f_frsize))
}

/// Before anything is written: only this user may read what pounce creates.
pub fn private_output() {
    rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o077));
}

/// Leave the session that started this run, so that its end does not end us.
pub fn leave_session() -> Result<(), String> {
    rustix::process::setsid()
        .map(|_| ())
        .map_err(|e| e.to_string())
}

pub fn prepare_live(priority: bool, log: &mut Log) {
    if priority {
        log.info("normal CPU and disk priority");
    } else {
        host::low_impact(log);
    }
}

/// Whether a folder holds a Linux system rather than a Windows one.
pub fn looks_like_linux(root: &Path) -> bool {
    root.join("etc").is_dir()
        && !std::fs::read_dir(root).is_ok_and(|rd| {
            rd.flatten()
                .any(|e| e.file_name().eq_ignore_ascii_case("windows"))
        })
}

/// What `fuzz.rs` gives random bytes to.
#[cfg(fuzzing)]
pub fn fuzz(what: &str, b: &[u8]) {
    match what {
        "walk" => walk::fuzz(b),
        "shadow" => targets::fuzz(b),
        "maps" => memory::fuzz(b),
        _ => live::fuzz(what, b),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn web_roots_from_configuration_lines() {
        let a = |l: &str| configured_root(l, false);
        let n = |l: &str| configured_root(l, true);
        assert_eq!(
            a("  DocumentRoot \"/srv/my site\"").as_deref(),
            Some("srv/my site")
        );
        assert_eq!(
            a("\tdocumentroot /var/www/html").as_deref(),
            Some("var/www/html")
        );
        assert_eq!(a("# DocumentRoot /x"), None);
        assert_eq!(a("DocumentRootX /x"), None);
        assert_eq!(a("DocumentRoot htdocs"), None);
        assert_eq!(n("  root /data/www; # x").as_deref(), Some("data/www"));
        assert_eq!(n("root $base/www;"), None);
        assert_eq!(n("rooted /x;"), None);
    }

    #[test]
    fn placeholder_homes() {
        for h in [
            "",
            "nonexistent",
            "usr/sbin",
            "run/sshd",
            "var/run/x",
            "dev/null",
        ] {
            assert!(placeholder_home(h), "{h}");
        }
        for h in ["root", "home/a", "var/www", "var/lib/postgresql", "devel"] {
            assert!(!placeholder_home(h), "{h}");
        }
    }
}
