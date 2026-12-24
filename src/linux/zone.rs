//! What a Linux system in the input says about itself: its time zone and its
//! account names. Both come from the evidence only. The analysis machine's
//! zone and zone files are never used, and a zone that is not recorded is not
//! guessed: times then stay local (docs/linux-logs.md).
//!
//! A system is the folder that holds `etc/`: the files under it are that
//! system's files. Its zone is, in this order:
//!
//! 1. the content of `etc/localtime`, a TZif file (RFC 9636): the rules glibc
//!    itself used to write local times on that system;
//! 2. the zone named by the target of the `etc/localtime` link;
//! 3. the name in `etc/timezone` (Debian and its relatives);
//! 4. `ZONE=` or `TIMEZONE=` in `etc/sysconfig/clock` (older Red Hat, SUSE).
//!
//! A name is looked up in the IANA database compiled into this program.

use std::collections::BTreeMap;

use jiff::tz::{TimeZone, TimeZoneDatabase};
use serde_json::{json, Value};

use crate::discover::{Discovered, Kind};
use crate::localtime::Zone;

pub const LOCALTIME: &str = "etc/localtime";
pub const TIMEZONE: &str = "etc/timezone";
pub const CLOCK: &str = "etc/sysconfig/clock";
pub const PASSWD: &str = "etc/passwd";
const FILES: [&str; 4] = [LOCALTIME, TIMEZONE, CLOCK, PASSWD];
/// A zone or account file is not read past this size.
pub const READ_LIMIT: u64 = 4 << 20;

/// The system folder (without a trailing `/`) and which of [`FILES`] a path is.
pub fn system_file(rel: &str) -> Option<(&str, &'static str)> {
    FILES.iter().find_map(|f| {
        let root = rel.strip_suffix(f)?;
        if root.is_empty() {
            Some(("", *f))
        } else {
            root.strip_suffix('/').map(|r| (r, *f))
        }
    })
}

/// Whether a file is one of the time zone files.
pub fn is_zone_file(rel: &str) -> bool {
    system_file(rel).is_some_and(|(_, f)| f != PASSWD)
}

/// Whether a file is a system's account list.
pub fn is_account_file(rel: &str) -> bool {
    system_file(rel).is_some_and(|(_, f)| f == PASSWD)
}

/// One Linux system in the input.
#[derive(Debug, Clone)]
pub struct System {
    /// Its folder in the input; empty when it is the input itself.
    pub root: String,
    pub zone: Result<Zone, String>,
    /// How the zone was found and anything that disagrees with it.
    pub zone_notes: Vec<String>,
    /// Account names by user ID, from `etc/passwd`.
    pub users: BTreeMap<u32, String>,
    /// Users by home directory, from `etc/passwd`.
    pub homes: BTreeMap<String, String>,
}

impl System {
    pub fn to_json(&self) -> Value {
        let mut v = json!({
            "root": if self.root.is_empty() { "." } else { &self.root },
            "accounts": self.users.len(),
            "notes": self.zone_notes,
        });
        match &self.zone {
            Ok(z) => {
                v["status"] = "derived".into();
                v["time_zone"] = z.name.clone().into();
                v["sources"] = json!(z.sources);
            }
            Err(why) => {
                v["status"] = "unknown".into();
                v["reason"] = why.clone().into();
            }
        }
        v
    }
}

/// `Europe/Berlin` from `../usr/share/zoneinfo/Europe/Berlin`. The `posix/`
/// and `right/` trees hold the same zones.
pub fn name_from_link(target: &str) -> Option<String> {
    let t = target.trim_end_matches(['\0', '\n', '\r']);
    let (_, n) = t.rsplit_once("zoneinfo/")?;
    let n = n
        .strip_prefix("posix/")
        .or_else(|| n.strip_prefix("right/"))
        .unwrap_or(n);
    plausible_name(n)
}

fn plausible_name(n: &str) -> Option<String> {
    (!n.is_empty()
        && n.len() <= 64
        && n.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/_+-".contains(&b)))
    .then(|| n.to_string())
}

/// The name in `etc/timezone`: the first line that is not a comment.
fn name_from_timezone(text: &str) -> Option<String> {
    text.lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with('#'))
        .and_then(plausible_name)
}

/// `ZONE="America/New York"` (Red Hat) or `TIMEZONE="Europe/Berlin"` (SUSE).
fn name_from_clock(text: &str) -> Option<String> {
    ["TIMEZONE", "ZONE"].iter().find_map(|k| {
        text.lines().rev().find_map(|l| {
            let v = l.trim().strip_prefix(k)?.strip_prefix('=')?;
            plausible_name(&v.trim().trim_matches(['"', '\'']).replace(' ', "_"))
        })
    })
}

/// The POSIX TZ string at the end of a TZif file of version 2 or later.
fn tzif_footer(data: &[u8]) -> Option<String> {
    let body = data.strip_suffix(b"\n")?;
    let at = body.iter().rposition(|&b| b == b'\n')?;
    let s = std::str::from_utf8(&body[at + 1..]).ok()?;
    (!s.is_empty() && s.len() < 128 && s.bytes().all(|b| b.is_ascii_graphic()))
        .then(|| s.to_string())
}

/// Whether two zones give the same offset on every day of 1990 to 2040.
fn same_rules(a: &TimeZone, b: &TimeZone) -> bool {
    (0..51 * 366).all(|d| {
        jiff::Timestamp::from_second(631_152_000 + d * 86_400)
            .is_ok_and(|t| a.to_offset(t) == b.to_offset(t))
    })
}

/// The files read for one system.
#[derive(Default)]
struct Raw {
    localtime: Option<Vec<u8>>,
    link: Option<String>,
    timezone: Option<String>,
    clock: Option<String>,
    passwd: Option<String>,
}

fn derive(root: &str, raw: &Raw) -> System {
    let path = |f: &str| {
        if root.is_empty() {
            f.to_string()
        } else {
            format!("{root}/{f}")
        }
    };
    let db = TimeZoneDatabase::bundled();
    let mut notes = Vec::new();
    let named: Vec<(&str, String)> = [
        (LOCALTIME, raw.link.as_deref().and_then(name_from_link)),
        (
            TIMEZONE,
            raw.timezone.as_deref().and_then(name_from_timezone),
        ),
        (CLOCK, raw.clock.as_deref().and_then(name_from_clock)),
    ]
    .into_iter()
    .filter_map(|(f, n)| n.map(|n| (f, n)))
    .collect();
    let mut zone: Option<(TimeZone, String, String)> = None;
    if let Some(data) = &raw.localtime {
        match TimeZone::tzif("etc/localtime", data) {
            Ok(tz) => {
                let mut name = None;
                for (f, n) in &named {
                    match db.get(n) {
                        Ok(z) if same_rules(&tz, &z) => {
                            name.get_or_insert_with(|| n.clone());
                        }
                        Ok(_) => notes.push(format!(
                            "{} names {n}, whose rules are not the ones in {}: the rules in {} are used, as the system itself did",
                            if *f == LOCALTIME { format!("the link {}", path(f)) } else { path(f) },
                            path(LOCALTIME),
                            path(LOCALTIME)
                        )),
                        Err(_) => notes.push(format!("{} names {n}, which is not a known zone", path(f))),
                    }
                }
                let name = name.unwrap_or_else(|| {
                    tzif_footer(data).map_or_else(
                        || "unnamed zone in etc/localtime".to_string(),
                        |t| format!("unnamed zone ({t})"),
                    )
                });
                zone = Some((tz, name, path(LOCALTIME)));
            }
            Err(e) => notes.push(format!(
                "{} is not a readable time zone file: {e}",
                path(LOCALTIME)
            )),
        }
    }
    if zone.is_none() {
        for (f, n) in &named {
            match db.get(n) {
                Ok(z) => {
                    if let Some((_, other, from)) = &zone {
                        if other != n {
                            notes.push(format!(
                                "{} names {n}, but {from} names {other}, which is used",
                                path(f)
                            ));
                        }
                        continue;
                    }
                    zone = Some((z, n.clone(), path(f)));
                }
                Err(_) => notes.push(format!("{} names {n}, which is not a known zone", path(f))),
            }
        }
    }
    let mut users = BTreeMap::new();
    let mut homes = BTreeMap::new();
    for l in raw.passwd.as_deref().unwrap_or_default().lines() {
        let p: Vec<&str> = l.split(':').collect();
        if p.len() < 7 || p[0].is_empty() {
            continue;
        }
        if let Ok(uid) = p[2].parse::<u32>() {
            // the C library returns the first entry for an ID
            users.entry(uid).or_insert_with(|| p[0].to_string());
            let home = p[5].trim_matches('/');
            if !home.is_empty() && uid != 65534 {
                homes
                    .entry(home.to_string())
                    .or_insert_with(|| p[0].to_string());
            }
        }
    }
    System {
        root: root.to_string(),
        zone: match zone {
            Some((tz, name, from)) => Ok(Zone::from_iana(tz, name, vec![from])),
            None if notes.is_empty() => Err(format!(
                "{} holds no etc/localtime, etc/timezone or etc/sysconfig/clock",
                if root.is_empty() { "the input" } else { root }
            )),
            None => Err(notes.join("; ")),
        },
        zone_notes: notes,
        users,
        homes,
    }
}

/// Every Linux system in the input, by its folder. `read` gives the first
/// bytes of a file, or the target of a symbolic link; `links` the targets a
/// collection recorded for files it stored by content.
pub fn systems(
    found: &[Discovered],
    links: &BTreeMap<String, String>,
    read: &mut dyn FnMut(&Discovered) -> Option<Vec<u8>>,
) -> BTreeMap<String, System> {
    let mut raws: BTreeMap<String, Raw> = BTreeMap::new();
    let text = |b: Vec<u8>| String::from_utf8_lossy(&b).into_owned();
    for d in found {
        let Some((root, f)) = system_file(&d.rel) else {
            continue;
        };
        let raw = raws.entry(root.to_string()).or_default();
        let Some(bytes) = read(d) else { continue };
        match (f, &d.kind) {
            (LOCALTIME, Kind::Symlink) => raw.link = Some(text(bytes)),
            (LOCALTIME, _) => raw.localtime = Some(bytes),
            (_, Kind::Symlink) => {}
            (TIMEZONE, _) => raw.timezone = Some(text(bytes)),
            (CLOCK, _) => raw.clock = Some(text(bytes)),
            _ => raw.passwd = Some(text(bytes)),
        }
    }
    for (rel, target) in links {
        if let Some((root, LOCALTIME)) = system_file(rel) {
            raws.entry(root.to_string()).or_default().link = Some(target.clone());
        }
    }
    raws.into_iter()
        .map(|(root, raw)| {
            let s = derive(&root, &raw);
            (root, s)
        })
        .collect()
}

/// The system a file belongs to: the deepest system folder above it.
pub fn system_of<'a>(systems: &'a BTreeMap<String, System>, rel: &str) -> Option<&'a System> {
    systems
        .values()
        .filter(|s| {
            s.root.is_empty()
                || rel
                    .strip_prefix(s.root.as_str())
                    .is_some_and(|r| r.starts_with('/'))
        })
        .max_by_key(|s| s.root.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn raw(localtime: Option<&str>, link: Option<&str>, tz: Option<&str>) -> Raw {
        // a real TZif file: jiff's bundled database hands out zones, not
        // files, so the test takes the bytes from jiff-tzdb's own table via
        // the committed fixture
        Raw {
            localtime: localtime.map(|_| BERLIN.to_vec()),
            link: link.map(str::to_string),
            timezone: tz.map(str::to_string),
            ..Raw::default()
        }
    }

    const BERLIN: &[u8] = include_bytes!("../../tests/fixtures/linux/Europe_Berlin.tzif");

    #[test]
    fn system_folders() {
        assert_eq!(system_file("etc/localtime"), Some(("", LOCALTIME)));
        assert_eq!(system_file("rootfs/etc/passwd"), Some(("rootfs", PASSWD)));
        assert_eq!(system_file("rootfs/xetc/passwd"), None);
        assert_eq!(system_file("backup-etc/timezone"), None);
        assert!(is_zone_file("a/etc/sysconfig/clock"));
        assert!(!is_zone_file("a/etc/passwd"));
    }

    #[test]
    fn names() {
        assert_eq!(
            name_from_link("../usr/share/zoneinfo/America/Argentina/Buenos_Aires").as_deref(),
            Some("America/Argentina/Buenos_Aires")
        );
        assert_eq!(
            name_from_link("/usr/share/zoneinfo/posix/UTC\0").as_deref(),
            Some("UTC")
        );
        assert_eq!(name_from_link("/etc/other"), None);
        assert_eq!(
            name_from_clock("HWCLOCK=\"-u\"\nZONE=\"America/New York\"\n").as_deref(),
            Some("America/New_York")
        );
        assert_eq!(
            name_from_timezone("# x\n\nEtc/UTC\n").as_deref(),
            Some("Etc/UTC")
        );
        assert_eq!(name_from_timezone("../../x y\n"), None);
    }

    #[test]
    fn content_wins_and_a_disagreement_is_noted() {
        let s = derive("r", &raw(Some(""), None, Some("Asia/Tokyo\n")));
        let z = s.zone.unwrap();
        assert_eq!(z.name, "unnamed zone (CET-1CEST,M3.5.0,M10.5.0/3)");
        assert_eq!(z.sources, ["r/etc/localtime"]);
        assert_eq!(s.zone_notes.len(), 1);
        let s = derive(
            "r",
            &raw(Some(""), Some("/usr/share/zoneinfo/Europe/Berlin"), None),
        );
        assert_eq!(s.zone.unwrap().name, "Europe/Berlin");
        assert!(s.zone_notes.is_empty());
    }

    #[test]
    fn a_name_alone_is_looked_up_and_none_is_not_guessed() {
        let s = derive("", &raw(None, None, Some("Asia/Tokyo\n")));
        let z = s.zone.unwrap();
        // 2024-01-01T09:00 in Tokyo is midnight UTC
        let t = crate::artifacts::text::civil_ticks(2024, 1, 1, 9, 0, 0, 0).unwrap();
        let c = z.to_utc(t).unwrap();
        assert_eq!(c.offset_minutes, 540);
        assert_eq!(c.utc_ticks, t - 9 * 3600 * 10_000_000);
        let s = derive("", &raw(None, None, Some("Mars/Base\n")));
        assert!(s.zone.unwrap_err().contains("not a known zone"));
        assert!(derive("", &Raw::default()).zone.is_err());
    }

    #[test]
    fn the_deepest_system_owns_a_file() {
        let mut m = BTreeMap::new();
        for r in ["", "a", "a/b"] {
            m.insert(r.to_string(), derive(r, &Raw::default()));
        }
        assert_eq!(system_of(&m, "a/b/var/log/x").unwrap().root, "a/b");
        assert_eq!(system_of(&m, "ab/var/log/x").unwrap().root, "");
        m.remove("");
        assert!(system_of(&m, "ab/var/log/x").is_none());
    }

    #[test]
    fn accounts() {
        let s = derive(
            "",
            &Raw {
                passwd: Some("root:x:0:0:root:/root:/bin/bash\nal:x:1000:1000::/home/al:/bin/sh\ntoor:x:0:0::/root:/bin/sh\nbad\n".into()),
                ..Raw::default()
            },
        );
        assert_eq!(s.users[&0], "root");
        assert_eq!(s.homes["home/al"], "al");
        assert_eq!(s.users.len(), 2);
    }
}
