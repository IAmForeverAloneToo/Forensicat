//! Installed packages: dpkg, apk and pacman keep theirs in text files, which
//! are read as they are; RPM's database is read by `rpm`.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::time::Duration;

use forensicat_core::live::Software;
use serde_json::json;

use crate::linux::command::{find, output, NotFound};
use crate::linux::source::{self, iso};
use crate::live::Taken;

fn read(p: impl AsRef<Path>) -> Option<String> {
    source::read(p.as_ref())
        .ok()
        .map(|b| String::from_utf8_lossy(&b).into_owned())
}

/// `Name: value` lines of one stanza; a line that begins with a space goes on
/// with the one above and is left out.
fn stanza(s: &str) -> BTreeMap<&str, &str> {
    s.lines()
        .filter(|l| !l.starts_with([' ', '\t']))
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k, v.trim()))
        .collect()
}

fn dpkg(text: &str, installed: &dyn Fn(&str, &str) -> Option<String>) -> Vec<Software> {
    let mut out = Vec::new();
    for s in text.split("\n\n") {
        let f = stanza(s);
        let Some(name) = f.get("Package") else {
            continue;
        };
        let arch = f.get("Architecture").copied().unwrap_or_default();
        out.push(Software {
            name: Some(name.to_string()),
            version: f.get("Version").map(|v| v.to_string()),
            publisher: f.get("Maintainer").map(|v| v.to_string()),
            install_date: installed(name, arch),
            scope: "machine".into(),
            architecture: (!arch.is_empty()).then(|| arch.to_string()),
            state: f
                .get("Status")
                .filter(|s| **s != "install ok installed")
                .map(|s| s.to_string()),
            source: "dpkg".into(),
            key: if arch.is_empty() {
                name.to_string()
            } else {
                format!("{name}:{arch}")
            },
            ..Software::default()
        });
    }
    out
}

/// apk's `installed`: one letter, a colon, the value.
fn apk(text: &str) -> Vec<Software> {
    let mut out = Vec::new();
    for s in text.split("\n\n") {
        let f = stanza(s);
        let Some(name) = f.get("P") else { continue };
        out.push(Software {
            name: Some(name.to_string()),
            version: f.get("V").map(|v| v.to_string()),
            publisher: f.get("m").map(|v| v.to_string()),
            scope: "machine".into(),
            architecture: f.get("A").map(|v| v.to_string()),
            source: "apk".into(),
            key: name.to_string(),
            ..Software::default()
        });
    }
    out
}

/// pacman's `desc`: `%NAME%`, the value on the next line, an empty line.
fn pacman(text: &str) -> Option<Software> {
    let get = |k: &str| {
        let mut l = text.lines().skip_while(|l| *l != k);
        l.next()?;
        l.next().filter(|v| !v.is_empty()).map(str::to_string)
    };
    let name = get("%NAME%")?;
    Some(Software {
        version: get("%VERSION%"),
        publisher: get("%PACKAGER%"),
        install_date: get("%INSTALLDATE%").and_then(|d| iso((d.parse().ok()?, 0))),
        scope: "machine".into(),
        architecture: get("%ARCH%"),
        source: "pacman".into(),
        key: name.clone(),
        name: Some(name),
        ..Software::default()
    })
}

const RPM_FORMAT: &str =
    "%{NAME}\\t%{EPOCH}\\t%{VERSION}-%{RELEASE}\\t%{ARCH}\\t%{VENDOR}\\t%{INSTALLTIME}\\n";

fn rpm(text: &str) -> Vec<Software> {
    let some = |v: &str| (v != "(none)" && !v.is_empty()).then(|| v.to_string());
    text.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split('\t').collect();
            let [name, epoch, version, arch, vendor, time] = f[..] else {
                return None;
            };
            let version = match some(epoch) {
                Some(e) => format!("{e}:{version}"),
                None => version.to_string(),
            };
            Some(Software {
                name: Some(name.into()),
                key: match some(arch) {
                    Some(a) => format!("{name}-{version}.{a}"),
                    None => format!("{name}-{version}"),
                },
                version: Some(version),
                publisher: some(vendor),
                install_date: time.parse().ok().and_then(|t| iso((t, 0))),
                scope: "machine".into(),
                architecture: some(arch),
                source: "rpm".into(),
                ..Software::default()
            })
        })
        .collect()
}

/// `None` when there is no package database of a kind pounce knows.
pub fn software() -> Option<Taken<Software>> {
    let mut t = Taken::default();
    let mut any = false;
    // when a package was last installed or upgraded is the time of its list
    // of files
    let installed = |name: &str, arch: &str| {
        [format!("{name}.list"), format!("{name}:{arch}.list")]
            .iter()
            .find_map(|f| {
                let p = Path::new("/var/lib/dpkg/info").join(f);
                iso(crate::linux::source::lstat(&p).ok()?.mtime)
            })
    };
    if let Some(s) = read("/var/lib/dpkg/status") {
        any = true;
        t.rows.extend(dpkg(&s, &installed));
    }
    // images without a package manager have one file for each package
    for e in fs::read_dir("/var/lib/dpkg/status.d")
        .into_iter()
        .flatten()
        .flatten()
    {
        if let Some(s) = read(e.path()) {
            any = true;
            t.rows.extend(dpkg(&s, &|_, _| None));
        }
    }
    for p in ["/lib/apk/db/installed", "/usr/lib/apk/db/installed"] {
        if let Some(s) = read(p) {
            any = true;
            t.rows.extend(apk(&s));
            break;
        }
    }
    for e in fs::read_dir("/var/lib/pacman/local")
        .into_iter()
        .flatten()
        .flatten()
    {
        if let Some(s) = read(e.path().join("desc")) {
            any = true;
            t.rows.extend(pacman(&s));
        }
    }
    let has_rpm = ["/var/lib/rpm", "/usr/lib/sysimage/rpm", "/usr/share/rpm"]
        .iter()
        .any(|d| {
            ["rpmdb.sqlite", "Packages", "Packages.db"]
                .iter()
                .any(|f| Path::new(d).join(f).exists())
        });
    if has_rpm {
        any = true;
        let r = match find("rpm") {
            Ok(exe) => output(
                &exe,
                &["-qa", "--queryformat", RPM_FORMAT],
                Duration::from_secs(120),
            ),
            Err(NotFound::Missing) => {
                Err("there is an RPM database here and no rpm to read it with".into())
            }
            Err(NotFound::Refused(w)) => Err(w),
        };
        match r {
            Ok(b) => t.rows.extend(rpm(&String::from_utf8_lossy(&b))),
            Err(e) => t.problem(json!({ "source": "rpm" }), &e),
        }
    }
    t.rows
        .sort_by(|a, b| (&a.source, &a.key).cmp(&(&b.source, &b.key)));
    any.then_some(t)
}

/// What `fuzz.rs` gives random bytes to.
#[cfg(fuzzing)]
pub fn fuzz(b: &[u8]) {
    let t = String::from_utf8_lossy(b);
    (dpkg(&t, &|_, _| None), apk(&t), pacman(&t), rpm(&t));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn databases() {
        let d = dpkg(
            "Package: bash\nStatus: install ok installed\nMaintainer: A <a@example.org>\nArchitecture: amd64\nVersion: 5.2-1\nDescription: shell\n Package: not this\n\nPackage: old\nStatus: deinstall ok config-files\nArchitecture: all\nVersion: 1\n",
            &|n, a| Some(format!("{n}/{a}")),
        );
        assert_eq!(d.len(), 2);
        assert_eq!(
            (d[0].key.as_str(), d[0].state.as_deref()),
            ("bash:amd64", None)
        );
        assert_eq!(d[0].install_date.as_deref(), Some("bash/amd64"));
        assert_eq!(d[1].state.as_deref(), Some("deinstall ok config-files"));
        let a = apk("C:Q1x=\nP:musl\nV:1.2.5-r0\nA:x86_64\nm:B <b@example.org>\n\nP:zlib\nV:1\n");
        assert_eq!((a.len(), a[0].version.as_deref()), (2, Some("1.2.5-r0")));
        let p = pacman(
            "%NAME%\nglibc\n\n%VERSION%\n2.40-1\n\n%ARCH%\nx86_64\n\n%INSTALLDATE%\n1766500000\n",
        )
        .unwrap();
        assert_eq!(p.version.as_deref(), Some("2.40-1"));
        assert_eq!(
            p.install_date.as_deref(),
            Some("2025-12-23T14:26:40.000000000Z")
        );
        let r = rpm("bash\t(none)\t5.1-9\tx86_64\tRed Hat, Inc.\t1766500000\ngpg-pubkey\t(none)\tfd-5\t(none)\t(none)\t1766500000\nperl\t4\t5.32-1\tx86_64\tV\t1\n");
        assert_eq!(r.len(), 3);
        assert_eq!(r[0].key, "bash-5.1-9.x86_64");
        assert_eq!(
            (r[1].architecture.as_deref(), r[1].publisher.as_deref()),
            (None, None)
        );
        assert_eq!(r[2].version.as_deref(), Some("4:5.32-1"));
    }
}
