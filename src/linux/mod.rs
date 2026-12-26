//! Linux login records and text logs: `wtmp`, `btmp`, `utmp`, `lastlog`,
//! syslog files, the audit log, shell histories and package manager logs,
//! compressed or not. docs/linux-logs.md describes each.
//!
//! The readers are this crate's own. Files are recognised by content as well
//! as by name, so a renamed copy or a rotated log is read too, and a file
//! that only has the name is reported, not decoded.
//!
//! Local times are converted with the time zone of the system the file came
//! from ([`zone`]). A log that writes no year gets one only from evidence in
//! the input ([`year`]). Where the input does not say, the time stays local
//! or without a year, and the event says so.

pub mod audit;
pub mod databases;
pub mod history;
pub mod message;
pub mod packages;
pub mod rows;
pub mod source;
pub mod syslog;
pub mod utmp;
pub mod year;
pub mod zone;

use std::collections::BTreeMap;
use std::io;
use std::path::Path;

use serde_json::{json, Value};

use crate::artifacts::{Emitter, Stats};
use crate::discover::Discovered;
use crate::evtx_source::Sink;
use crate::localtime::Zone;
use crate::model::{Severity, SourceRef};
use source::{Source, Sparse};
use year::LastWritten;
use zone::System;

pub const LOGIN_RECORDS: &str = "linux_login_records";
pub const LOGIN_DATABASE: &str = "linux_login_database";
pub const SYSLOG: &str = "linux_syslog";
pub const AUDIT: &str = "linux_audit";
pub const SHELL_HISTORY: &str = "shell_history";
pub const PACKAGE_LOG: &str = "package_log";
/// A system's time zone files: read for the zone, no events.
pub const TIME_ZONE: &str = "linux_time_zone";

/// `etc/passwd`: read for the account names by user ID, no events.
pub const ACCOUNTS: &str = "linux_accounts";

/// The artifacts this module's readers write events for. [`LOGIN_DATABASE`]
/// is read by the SQLite reader (`crate::browser`).
pub const ARTIFACTS: [&str; 5] = [LOGIN_RECORDS, SYSLOG, AUDIT, SHELL_HISTORY, PACKAGE_LOG];

pub const DECODER: &str = "Forensicat Linux log readers (src/linux)";
pub const DECODER_SOURCE: &str = "this repository";

/// Errors about single lines or records are written one by one up to this
/// many of a kind in a file; one more line gives the count of the rest.
pub const MAX_LINE_ERRORS: u64 = 50;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Utmp(utmp::File, utmp::Layout),
    Lastlog(utmp::Layout),
    Audit,
    Syslog,
    History(history::Shell),
    Packages(packages::Manager),
    TimeZone,
    Accounts,
    /// Named like one of these logs and holding nothing.
    Empty(&'static str),
}

impl Kind {
    pub fn artifact(self) -> &'static str {
        match self {
            Kind::Utmp(..) | Kind::Lastlog(_) => LOGIN_RECORDS,
            Kind::Audit => AUDIT,
            Kind::Syslog => SYSLOG,
            Kind::History(_) => SHELL_HISTORY,
            Kind::Packages(_) => PACKAGE_LOG,
            Kind::TimeZone => TIME_ZONE,
            Kind::Accounts => ACCOUNTS,
            Kind::Empty(a) => a,
        }
    }
}

pub enum Detection {
    Found(Kind, Source),
    /// Named like one of these files, but its content says it is not.
    Unsupported(String),
    No,
}

/// Names whose empty file is still a finding: the log exists and holds
/// nothing.
const KNOWN_NAMES: [(&str, &str); 24] = [
    ("wtmp", LOGIN_RECORDS),
    ("btmp", LOGIN_RECORDS),
    ("utmp", LOGIN_RECORDS),
    ("lastlog", LOGIN_RECORDS),
    ("syslog", SYSLOG),
    ("messages", SYSLOG),
    ("auth.log", SYSLOG),
    ("secure", SYSLOG),
    ("kern.log", SYSLOG),
    ("daemon.log", SYSLOG),
    ("user.log", SYSLOG),
    ("cron", SYSLOG),
    ("cron.log", SYSLOG),
    ("maillog", SYSLOG),
    ("mail.log", SYSLOG),
    ("audit.log", AUDIT),
    (".bash_history", SHELL_HISTORY),
    (".zsh_history", SHELL_HISTORY),
    ("fish_history", SHELL_HISTORY),
    ("dpkg.log", PACKAGE_LOG),
    ("yum.log", PACKAGE_LOG),
    ("dnf.log", PACKAGE_LOG),
    ("dnf.rpm.log", PACKAGE_LOG),
    ("pacman.log", PACKAGE_LOG),
];

/// The name without what log rotation and compression add: `wtmp-20231105`,
/// `auth.log.2.gz`, `messages.1`.
fn stem(name: &str) -> &str {
    let mut n = name;
    for s in [".gz", ".xz", ".zst", ".bz2"] {
        n = n.strip_suffix(s).unwrap_or(n);
    }
    loop {
        let cut = n.rfind(['.', '-']).filter(|&i| {
            i > 0 && i + 1 < n.len() && n[i + 1..].bytes().all(|b| b.is_ascii_digit())
        });
        match cut {
            Some(i) => n = &n[..i],
            None => return n,
        }
    }
}

/// A login record file by name: exactly, or with something after it that is
/// not a letter (`utmp_x86_64`, `wtmp.old`).
fn login_name(name: &str) -> Option<utmp::File> {
    [
        ("wtmp", utmp::File::Wtmp),
        ("btmp", utmp::File::Btmp),
        ("utmp", utmp::File::Utmp),
    ]
    .into_iter()
    .find_map(|(n, f)| {
        let r = name.strip_prefix(n)?;
        let r = r.strip_prefix('x').unwrap_or(r);
        (!r.starts_with(|c: char| c.is_ascii_alphanumeric())).then_some(f)
    })
}

/// How much of a file detection looks at.
const HEAD: usize = 64 << 10;

/// Which of these logs a file is.
pub fn detect(rel: &str, path: &Path, cx: &Context) -> io::Result<Detection> {
    let full = rel.rsplit('/').next().unwrap_or(rel).to_ascii_lowercase();
    if zone::is_zone_file(rel) {
        return Ok(Detection::Found(Kind::TimeZone, Source::new(path)?));
    }
    if zone::is_account_file(rel) {
        return Ok(Detection::Found(Kind::Accounts, Source::new(path)?));
    }
    let name = stem(&full);
    let src = Source::new(path)?.with_sparse(cx.sparse.get(rel))?;
    let size = std::fs::metadata(path)?.len();
    if size == 0 {
        return Ok(match KNOWN_NAMES.iter().find(|(n, _)| *n == name) {
            Some((_, a)) => Detection::Found(Kind::Empty(a), src),
            None => Detection::No,
        });
    }
    let plain = (src.compression == source::Compression::None).then_some(size);
    if full.ends_with(".bz2") && KNOWN_NAMES.iter().any(|(n, _)| *n == name) {
        return Ok(Detection::Unsupported(
            "a log compressed with bzip2, which is not read: decompress it and read it again"
                .into(),
        ));
    }
    let head = src.head(HEAD);
    if head.is_empty() {
        return Ok(match KNOWN_NAMES.iter().find(|(n, _)| *n == name) {
            Some((_, a)) => Detection::Found(Kind::Empty(a), src),
            None => Detection::No,
        });
    }
    // the length of the file as it was, when that is known without reading it
    let len = src.sparse.as_ref().map(|s| s.logical_size).or(plain);
    if let Some(f) = login_name(&full) {
        if let Some(l) = utmp::layout_of(&head) {
            return Ok(Detection::Found(Kind::Utmp(f, l), src));
        }
        if !syslog::head_fits(&head) {
            return Ok(if head.iter().all(|&b| b == 0) {
                // a blanked file still has its records to report
                let l = utmp::layout_of_zeros(len, utmp::Layout::record_size);
                Detection::Found(Kind::Utmp(f, l), src)
            } else {
                Detection::Unsupported(format!(
                    "named like a login record file ({}) but its bytes fit no layout glibc writes (384- or 400-byte records); not decoded",
                    f.name()
                ))
            });
        }
    }
    if name == "lastlog" {
        return Ok(match utmp::lastlog_layout(&src) {
            Some(l) => Detection::Found(Kind::Lastlog(l), src),
            None if head.iter().all(|&b| b == 0) => {
                let l = utmp::layout_of_zeros(len, utmp::Layout::lastlog_size);
                Detection::Found(Kind::Lastlog(l), src)
            }
            None => Detection::Unsupported(
                "named lastlog but its bytes fit no layout glibc writes (292- or 296-byte records); not decoded".into(),
            ),
        });
    }
    if audit::head_fits(&head) {
        return Ok(Detection::Found(Kind::Audit, src));
    }
    if let Some(s) = history::detect(&full, &head) {
        return Ok(Detection::Found(Kind::History(s), src));
    }
    if let Some(m) = packages::detect(&full, &head) {
        return Ok(Detection::Found(Kind::Packages(m), src));
    }
    if syslog::head_fits(&head) {
        return Ok(Detection::Found(Kind::Syslog, src));
    }
    if utmp::looks_like_records(&head, plain) {
        if let Some(l) = utmp::layout_of(&head) {
            return Ok(Detection::Found(Kind::Utmp(utmp::File::Wtmp, l), src));
        }
    }
    Ok(Detection::No)
}

/// What every file is read with: the systems in the input and the dates a
/// collection recorded.
#[derive(Debug, Default)]
pub struct Context {
    pub systems: BTreeMap<String, System>,
    /// Modification times a collection's manifest gives, by path.
    modified: BTreeMap<String, String>,
    /// The maps of files it stored as their data only, by path.
    sparse: BTreeMap<String, Sparse>,
}

impl Context {
    /// `manifest` is a collection's, as JSON; `read` gives a file's bytes or
    /// a link's target.
    pub fn build(
        found: &[Discovered],
        manifest: Option<&Value>,
        read: &mut dyn FnMut(&Discovered) -> Option<Vec<u8>>,
    ) -> Context {
        let mut modified = BTreeMap::new();
        let mut links = BTreeMap::new();
        let mut sparse = BTreeMap::new();
        for f in manifest
            .and_then(|m| m["files"].as_array())
            .into_iter()
            .flatten()
        {
            let Some(p) = f["path"].as_str() else {
                continue;
            };
            if let Some(t) = f["modified_utc"].as_str() {
                modified.insert(p.to_string(), t.to_string());
            }
            if let Some(t) = f["link_target"].as_str() {
                links.insert(p.to_string(), t.to_string());
            }
            if let Some(m) = Sparse::from_json(&f["sparse"]) {
                sparse.insert(p.to_string(), m);
            }
        }
        // a link whose target was not collected has its host path only
        for l in manifest
            .and_then(|m| m["links"].as_array())
            .into_iter()
            .flatten()
        {
            if let (Some(p), Some(t)) = (l["source"].as_str(), l["link_target"].as_str()) {
                links
                    .entry(format!("rootfs{p}"))
                    .or_insert_with(|| t.to_string());
            }
        }
        Context {
            systems: zone::systems(found, &links, read),
            modified,
            sparse,
        }
    }

    fn system(&self, rel: &str) -> Option<&System> {
        zone::system_of(&self.systems, rel)
    }

    fn zone(&self, rel: &str) -> Result<Zone, String> {
        match self.system(rel) {
            Some(s) => s.zone.clone(),
            None => Err("the input holds no time zone file (etc/localtime, etc/timezone, etc/sysconfig/clock) for the system this file is from".into()),
        }
    }

    /// When a log was last written, for its year ([`year`]).
    fn last_written(&self, rel: &str, src: &Source) -> Option<LastWritten> {
        if let Some(t) = self.modified.get(rel) {
            if let Ok(at) = crate::timefmt::parse_utc(t) {
                return Some(LastWritten {
                    at,
                    from: format!("the file's modification time in the collection ({t})"),
                });
            }
        }
        if let Some(s) = src.gzip_mtime {
            let at = crate::artifacts::ticks_from_unix_seconds(i64::from(s))?;
            return Some(LastWritten {
                at,
                from: format!(
                    "the time in the file's gzip header ({})",
                    crate::timefmt::format_ticks(at)?
                ),
            });
        }
        let name = rel.rsplit('/').next().unwrap_or(rel);
        let (y, m, d) = year::date_in_name(name)?;
        Some(LastWritten {
            at: crate::artifacts::text::civil_ticks(y, m, d, 23, 59, 59, 0).ok()?,
            from: format!("the date in the file's name ({name})"),
        })
    }

    /// For the manifest: each Linux system and its time zone.
    pub fn to_json(&self) -> Value {
        self.systems.values().map(System::to_json).collect()
    }

    /// The report's section on Linux systems; empty when there are none.
    pub fn report_section(&self) -> String {
        use crate::report::{code, text};
        if self.systems.is_empty() {
            return String::new();
        }
        let mut out = String::from("## Linux systems\n\nLocal times in a system's logs are converted with that system's own time zone.\n\n");
        for s in self.systems.values() {
            let root = if s.root.is_empty() { "." } else { &s.root };
            match &s.zone {
                Ok(z) => out.push_str(&format!(
                    "- {}: time zone {}, from {}\n",
                    code(root),
                    text(&z.name),
                    z.sources
                        .iter()
                        .map(|s| code(s))
                        .collect::<Vec<_>>()
                        .join(", ")
                )),
                Err(why) => out.push_str(&format!(
                    "- {}: time zone unknown, so local times are not converted: {}\n",
                    code(root),
                    text(why)
                )),
            }
            if s.zone.is_ok() {
                for n in &s.zone_notes {
                    out.push_str(&format!("  - {}\n", text(n)));
                }
            }
        }
        out.push('\n');
        out
    }
}

/// The data stopped before its end: a damaged compressed file or a disk
/// error. What was read before it stands, but a checksum is only seen to be
/// wrong at its end, so the text before it can hold the damage.
pub(crate) fn read_error<S: Sink>(
    em: &mut Emitter<'_, S>,
    e: &io::Error,
    offset: u64,
) -> io::Result<()> {
    em.error(
        Severity::Error,
        "read",
        "linux.read_stopped",
        format!(
            "reading stopped before the end of the file: {e}{}",
            match e.kind() {
                io::ErrorKind::InvalidData | io::ErrorKind::InvalidInput | io::ErrorKind::Other =>
                    "; the compressed data is damaged, so lines already read from it can be wrong too",
                _ => "",
            }
        ),
        (offset > 0).then_some(offset),
    )
}

/// Decode one file [`detect`] found.
pub fn process<S: Sink>(
    kind: Kind,
    file: &Source,
    src: &SourceRef,
    cx: &Context,
    sink: &mut S,
) -> io::Result<Stats> {
    let mut em = Emitter::new(src, sink);
    let rel = src.relative_path.as_str();
    let system = cx.system(rel);
    let zone = cx.zone(rel);
    let written = cx.last_written(rel, file);
    let mut facts = match kind {
        Kind::Utmp(f, l) => {
            utmp::decode(f, file, l, &mut em)?;
            json!({})
        }
        Kind::Lastlog(l) => {
            utmp::decode_lastlog(file, l, system, &mut em)?;
            json!({})
        }
        Kind::Audit => audit::decode(file, system, &mut em)?,
        Kind::Syslog => syslog::decode(file, &zone, written.as_ref(), &mut em)?,
        Kind::History(s) => history::decode(s, file, rel, system, &mut em)?,
        Kind::Packages(m) => packages::decode(m, file, &zone, written.as_ref(), &mut em)?,
        Kind::TimeZone => {
            em.stats.format = "time zone setting".into();
            json!({})
        }
        Kind::Accounts => {
            em.stats.format = "account list".into();
            json!({"accounts": system.map(|s| s.users.len())})
        }
        Kind::Empty(_) => {
            em.stats.format = "empty file".into();
            json!({})
        }
    };
    if !facts.is_object() {
        facts = json!({});
    }
    if let Some(c) = file.compression.name() {
        facts["compression"] = c.into();
    }
    if em.stats.local_times_converted + em.stats.local_times_not_converted > 0
        || kind == Kind::TimeZone
    {
        facts["time_zone"] = match &zone {
            Ok(z) => json!({"name": z.name, "sources": z.sources}),
            Err(why) => json!({"unknown": why}),
        };
    }
    if let Some(m) = facts.as_object_mut() {
        m.retain(|_, v| !v.is_null());
        if !m.is_empty() {
            em.stats.linux = Some(Box::new(facts));
        }
    }
    Ok(em.stats)
}

/// Why a file read without a problem has no events.
pub fn no_events_reason(kind: Kind, stats: &Stats) -> String {
    match kind {
        Kind::TimeZone => match stats.linux.as_ref().map(|l| &l["time_zone"]) {
            Some(z) if z["name"].is_string() => format!(
                "read for the system's time zone: {}",
                z["name"].as_str().unwrap_or("")
            ),
            _ => "read for the system's time zone, which could not be told from it".into(),
        },
        Kind::Accounts => "read for the names of the system's accounts".into(),
        Kind::Empty(_) => "the file is empty".into(),
        _ => "decoded; it holds no entries".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stems() {
        for (n, want) in [
            ("wtmp-20231105", "wtmp"),
            ("auth.log.2.gz", "auth.log"),
            ("messages.1", "messages"),
            ("syslog", "syslog"),
            ("x-20231105-1699142400.xz", "x"),
            (".bash_history", ".bash_history"),
        ] {
            assert_eq!(stem(n), want);
        }
        assert_eq!(login_name("utmp_x86_64"), Some(utmp::File::Utmp));
        assert_eq!(login_name("wtmp.1"), Some(utmp::File::Wtmp));
        assert_eq!(login_name("wtmpdump"), None);
        assert_eq!(login_name("utmpx"), Some(utmp::File::Utmp));
    }

    #[test]
    fn last_written_prefers_the_collection() {
        let mut cx = Context::default();
        cx.modified
            .insert("a/syslog-20200101.gz".into(), "2023-11-05T10:11:12Z".into());
        let src = Source {
            path: Default::default(),
            compression: source::Compression::Gzip,
            gzip_mtime: Some(1_700_000_000),
            sparse: None,
        };
        let from = |rel: &str, s: &Source| cx.last_written(rel, s).map(|w| w.from);
        assert!(from("a/syslog-20200101.gz", &src)
            .unwrap()
            .contains("collection"));
        assert!(from("b/syslog-20200101.gz", &src)
            .unwrap()
            .contains("gzip header (2023-11-14"));
        let plain = Source {
            gzip_mtime: None,
            ..src
        };
        assert!(from("b/syslog-20200101.gz", &plain)
            .unwrap()
            .contains("name"));
        assert!(from("b/syslog.1", &plain).is_none());
    }
}
