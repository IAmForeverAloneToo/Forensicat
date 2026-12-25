//! A pounce collection as input (`<name>.tar.zst` or `.tar.xz`, that file in
//! parts, or either encrypted, with its manifest beside it): verified against its manifest while
//! it is unpacked into the run's work folder, then read like the folder it
//! unpacks to. docs/collection-format.md describes the format.

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use forensicat_core::crypt::{is_age, Identities};
use forensicat_core::layout::Layout;
use forensicat_core::manifest::Manifest;
use forensicat_core::verify::{self, Visit};
use serde_json::{json, Value};

use crate::discover::{self, DiscoverError, Discovered};
use crate::model::Severity;
use crate::report::{code, text};

pub const READER: &str = "forensicat-core (this repository, crates/forensicat-core)";

/// Writes each verified entry under `root`.
struct Unpack {
    root: PathBuf,
    failures: Vec<(String, String)>,
    count: u64,
    /// Verified, not written: name and size.
    memory: Vec<(String, u64)>,
}

/// Memory images, process dumps and the files Windows keeps memory in.
/// Nothing here reads them, and unpacking one would take as much disk as the
/// host has memory.
fn is_memory(name: &str) -> bool {
    name.starts_with("12_Memory/") && !name.ends_with(".json") && !name.ends_with(".txt")
}

/// Whether Windows takes a file name for a device in any folder: `NUL`,
/// `con.txt`. A write goes to the device then, and a read can wait for ever.
fn is_device(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or(name).trim_end();
    let stem = stem.to_ascii_uppercase();
    let port = |s: &str| {
        let n = stem.strip_prefix(s).unwrap_or_default();
        let mut c = n.chars();
        c.next()
            .is_some_and(|d| ('1'..='9').contains(&d) || "¹²³".contains(d))
            && c.next().is_none()
    };
    ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"].contains(&stem.as_str())
        || port("COM")
        || port("LPT")
}

/// `a/b/c` as a path under `root`, or why it cannot be one.
fn safe_join(root: &Path, name: &str) -> Result<PathBuf, String> {
    let mut p = root.to_path_buf();
    for c in name.split('/') {
        if c.is_empty() || c == "." || c == ".." || c.contains('\\') || c.contains('\0') {
            return Err(format!("entry name {name:?} is not a safe relative path"));
        }
        if cfg!(windows) && (c.contains(':') || c.ends_with(['.', ' ']) || is_device(c)) {
            return Err(format!("entry name {name:?} cannot be written on Windows"));
        }
        p.push(c);
    }
    Ok(p)
}

impl Visit for Unpack {
    /// A copy, if this file system has no links or the reader's own file is
    /// not to be shared.
    fn link(&mut self, name: &str, target: &str) -> io::Result<()> {
        let done = safe_join(&self.root, name).and_then(|to| {
            let from = safe_join(&self.root, target)?;
            if let Some(parent) = to.parent() {
                fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            fs::hard_link(&from, &to)
                .or_else(|_| {
                    let mut f = File::options().write(true).create_new(true).open(&to)?;
                    io::copy(&mut File::open(&from)?, &mut f).map(|_| ())
                })
                .map_err(|e| e.to_string())
        });
        match done {
            Ok(()) => self.count += 1,
            Err(e) => self.failures.push((name.to_string(), e)),
        }
        Ok(())
    }

    fn file(&mut self, name: &str, size: u64, data: &mut dyn Read) -> io::Result<()> {
        if is_memory(name) {
            self.memory.push((name.to_string(), size));
            return Ok(());
        }
        // A local failure (disk full, a name the OS refuses) is the reader's
        // problem, not the collection's: it is recorded here and the rest of
        // the entry is left for verify to hash.
        let path = match safe_join(&self.root, name) {
            Ok(p) => p,
            Err(e) => {
                self.failures.push((name.to_string(), e));
                return Ok(());
            }
        };
        let res = (|| -> io::Result<()> {
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut f = File::options().write(true).create_new(true).open(&path)?;
            io::copy(data, &mut f)?;
            f.flush()
        })();
        match res {
            Ok(()) => self.count += 1,
            Err(e) => {
                let _ = fs::remove_file(&path);
                self.failures.push((name.to_string(), e.to_string()));
            }
        }
        Ok(())
    }
}

/// An error about `rel` inside the collection (empty: the whole
/// collection). The message names the path, because a discover error's
/// record carries only its message.
fn err(rel: &str, code: &'static str, severity: Severity, message: String) -> DiscoverError {
    DiscoverError {
        rel: rel.to_string(),
        code,
        severity,
        message: if rel.is_empty() {
            message
        } else {
            format!("{rel}: {message}")
        },
    }
}

/// Verify and unpack `input` into `dest` (created here), then list it.
/// Returns the input's description for manifest.json and what was found.
/// `ids` opens an encrypted one.
pub fn open(
    input: &Path,
    dest: &Path,
    ids: Option<&Identities>,
) -> (Value, Vec<Discovered>, Vec<DiscoverError>) {
    let mut files: Vec<Value> = verify::collection_files(input)
        .iter()
        .map(|p| {
            json!({
                "file_name": p.file_name().map(|n| n.to_string_lossy().into_owned()),
                "size": fs::metadata(p).map(|m| m.len()).ok(),
                "sha256": discover::sha256_file(p).ok(),
            })
        })
        .collect();
    let mpath = verify::manifest_path(input);
    let mbytes = mpath.as_ref().and_then(|p| fs::read(p).ok());
    let mbytes = match (mbytes, ids) {
        (Some(b), Some(ids)) if is_age(&b) => ids.decrypt(&b).ok(),
        (b, _) => b,
    };
    let manifest: Option<Manifest> = mbytes.as_ref().and_then(|b| serde_json::from_slice(b).ok());
    let mut meta = json!({
        "kind": "forensicat_collection",
        "manifest_file": mpath.as_ref().and_then(|p| p.file_name()).map(|n| n.to_string_lossy().into_owned()),
        "manifest_sha256": mbytes.as_ref().map(|b| forensicat_core::writer::sha256_bytes(b)),
        "reader": {"decoder": READER},
    });
    if files.len() == 1 {
        for (k, v) in files.remove(0).as_object().into_iter().flatten() {
            meta[k] = v.clone();
        }
    } else {
        let whole = Layout::of(input).map(|l| l.base);
        meta["file_name"] = json!(whole);
        meta["size"] = json!(files.iter().filter_map(|f| f["size"].as_u64()).sum::<u64>());
        meta["parts"] = json!(files);
    }
    if let Some(m) = &manifest {
        meta["collection"] = json!({
            "name": m.collection,
            "collector": format!("{} {}", m.collector.name, m.collector.version),
            "collector_sha256": m.collector.binary_sha256,
            "case": m.case,
            "operator": m.operator,
            "host": m.host.name_reported,
            "os": m.host.os,
            "source": m.host.source,
            "started_utc": m.started_utc,
            "finished_utc": m.finished_utc,
            "compression": m.compression.method,
            "clock": m.clock,
            "encrypted_to": m.encryption.as_ref().map(|e| &e.recipients),
            "links_to_identical_files": m.files.iter().filter(|f| f.same_as.is_some()).count(),
            "sensitive_files": m.sensitive_files.len(),
            "sensitive_files_without_contents":
                m.sensitive_files.iter().filter(|f| f.stored_as.is_none()).count(),
        });
    }
    let mut errors = Vec::new();
    if let Err(e) = fs::create_dir(dest) {
        errors.push(err(
            "",
            "collection.unpack_failed",
            Severity::Error,
            format!(
                "cannot create {}: {e}; nothing in the collection was read",
                dest.display()
            ),
        ));
        return (meta, Vec::new(), errors);
    }
    let mut un = Unpack {
        root: dest.to_path_buf(),
        failures: Vec::new(),
        count: 0,
        memory: Vec::new(),
    };
    let rep = verify::verify_visit(input, None, ids, &mut un);
    meta["verify"] = json!({
        "intact": rep.intact(),
        "segments_checked": rep.segments_checked,
        "entries_checked": rep.entries_checked,
        "bytes_checked": rep.bytes_checked,
        "files_complete": rep.files_complete,
        "files_partial": rep.files_partial,
        "files_failed": rep.files_failed,
        "problems": rep.problems,
        "files_affected": rep.files_affected,
    });
    if !rep.intact() {
        // nothing from a collection that does not match its manifest is read
        let _ = fs::remove_dir_all(dest);
        for p in &rep.problems {
            errors.push(err(
                p.path.as_deref().unwrap_or(""),
                "collection.not_intact",
                Severity::Error,
                format!("{}: {}", p.code, p.message),
            ));
        }
        errors.push(err(
            "",
            "collection.not_intact",
            Severity::Error,
            format!(
                "the collection does not match its manifest, so nothing in it was read; forensicat verify lists every problem and the {} file(s) affected",
                rep.files_affected.len()
            ),
        ));
        return (meta, Vec::new(), errors);
    }
    // what the collector itself could not take, as it recorded it
    for p in &rep.recorded_problems {
        errors.push(err(
            p.path.as_deref().unwrap_or(""),
            if p.code == "file.partial" {
                "collection.file_partial"
            } else {
                "collection.file_failed"
            },
            Severity::Warning,
            format!(
                "the collector recorded this file as {}: {}",
                if p.code == "file.partial" {
                    "partial"
                } else {
                    "failed"
                },
                p.message
            ),
        ));
    }
    for (name, e) in &un.failures {
        errors.push(err(
            name,
            "collection.unpack_failed",
            Severity::Error,
            format!("verified, but could not be unpacked for reading: {e}"),
        ));
    }
    meta["unpacked_files"] = json!(un.count);
    if !un.memory.is_empty() {
        meta["memory_not_read"] = json!(un
            .memory
            .iter()
            .map(|(p, n)| json!({"path": p, "size": n}))
            .collect::<Vec<_>>());
    }
    let (found, walk_errors) = discover::walk(dest);
    errors.extend(walk_errors);
    (meta, found, errors)
}

/// What the collector found out about the host's clock. Times in the outputs
/// are as the host recorded them, so this says how far to trust them.
fn clock_line(c: &Value) -> Option<String> {
    let host = text(c["host_utc"].as_str()?);
    let zone = match c["utc_offset_minutes"].as_i64() {
        Some(m) => format!(
            "UTC{}{:02}:{:02}",
            if m < 0 { '-' } else { '+' },
            m.abs() / 60,
            m.abs() % 60
        ),
        None => "at an unknown offset from UTC".into(),
    };
    let name = match c["time_zone"].as_str() {
        Some(z) => format!(" ({})", text(z)),
        None => String::new(),
    };
    let k = &c["check"];
    let server = text(k["server"].as_str().unwrap_or("-"));
    let check = match (k["offset_ms"].as_i64(), k["error"].as_str()) {
        (Some(0), _) => format!("it agreed with {server} to the millisecond"),
        (Some(o), _) => format!(
            "it was {}.{:03} s {} {server} (`input.collection.clock` in `manifest.json`); no time in the outputs is changed for that",
            o.abs() / 1000,
            o.abs() % 1000,
            if o > 0 { "behind" } else { "ahead of" }
        ),
        (None, Some(e)) => format!("checking it against {server} failed: {}", text(e)),
        (None, None) => "not checked against a time server".into(),
    };
    Some(format!(
        "- Host's clock: {host} at the start, local time {zone}{name}; {check}\n"
    ))
}

/// The report's paragraph on the collection, when the input was one.
pub fn report_section(input: &Value) -> String {
    if input["kind"] != "forensicat_collection" {
        return String::new();
    }
    let c = &input["collection"];
    let v = &input["verify"];
    let s = |x: &Value| text(x.as_str().unwrap_or("-"));
    let mut out = String::from("## Collection\n\n");
    let size = input["size"].as_u64().unwrap_or(0);
    let name = code(input["file_name"].as_str().unwrap_or("-"));
    out.push_str(&match input["parts"].as_array() {
        Some(p) => format!(
            "- File: {name} in {} parts ({size} bytes; `input.parts` in `manifest.json` has the SHA-256 of each)\n",
            p.len()
        ),
        None => format!("- File: {name} ({size} bytes, SHA-256 `{}`)\n", s(&input["sha256"])),
    });
    out.push_str(&format!(
        "- Manifest SHA-256: `{}`\n",
        s(&input["manifest_sha256"])
    ));
    if c.is_object() {
        out.push_str(&format!(
            "- Collected by {} on {} ({}), {} to {} UTC\n- Case: {}; operator: {}\n",
            s(&c["collector"]),
            s(&c["host"]),
            s(&c["os"]),
            s(&c["started_utc"]),
            s(&c["finished_utc"]),
            s(&c["case"]),
            s(&c["operator"])
        ));
        if let Some(l) = clock_line(&c["clock"]) {
            out.push_str(&l);
        }
        let (all, without) = (
            c["sensitive_files"].as_u64().unwrap_or(0),
            c["sensitive_files_without_contents"].as_u64().unwrap_or(0),
        );
        if all > 0 {
            out.push_str(&format!(
                "- Private keys, tokens and other secrets found on the host: {all}, {without} of them recorded without their contents (`sensitive_files` in the collection's manifest lists each with its owner, times and SHA-256)\n"
            ));
        }
    }
    if let Some(m) = input["memory_not_read"].as_array() {
        let bytes: u64 = m.iter().filter_map(|f| f["size"].as_u64()).sum();
        out.push_str(&format!(
            "- Memory images, process dumps and page files: {} file(s), {bytes} bytes, verified but not read: Forensicat does not analyse memory, a tool such as Volatility does (`input.memory_not_read` in `manifest.json` lists them)\n",
            m.len()
        ));
    }
    out.push_str(&format!(
        "- Verify: {}; {} segment(s), {} entries, {} bytes checked; the collector recorded {} partial and {} failed file(s)\n",
        if v["intact"] == true { "intact" } else { "NOT intact, nothing was read" },
        v["segments_checked"].as_u64().unwrap_or(0),
        v["entries_checked"].as_u64().unwrap_or(0),
        v["bytes_checked"].as_u64().unwrap_or(0),
        v["files_partial"].as_u64().unwrap_or(0),
        v["files_failed"].as_u64().unwrap_or(0),
    ));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_that_are_no_files() {
        for n in [
            "NUL", "con.txt", "Aux .a.b", "COM1", "lpt9.log", "com¹", "CONIN$",
        ] {
            assert!(is_device(n), "{n}");
        }
        for n in [
            "null",
            "console.log",
            "COM",
            "COM0",
            "COM10",
            "x.nul",
            "auxiliary",
        ] {
            assert!(!is_device(n), "{n}");
        }
        let root = Path::new("r");
        for n in ["../a", "a/../b", "/a", "a//b", "a\\b", "./a", "a\0", ""] {
            assert!(safe_join(root, n).is_err(), "{n:?}");
        }
        assert_eq!(
            safe_join(root, "a/b.c").unwrap(),
            root.join("a").join("b.c")
        );
        assert_eq!(safe_join(root, "C/NUL").is_err(), cfg!(windows));
    }

    #[test]
    fn the_clock_in_the_report() {
        let line = |check: Value| {
            clock_line(&json!({
                "host_utc": "2026-12-24T01:00:00.0000000Z", "utc_offset_minutes": -210,
                "time_zone": "Newfoundland Standard Time", "check": check,
            }))
            .unwrap()
        };
        let l = line(json!({"server": "ntp", "offset_ms": -61_005, "error": null}));
        assert!(l.contains("UTC-03:30 (Newfoundland") && l.contains("61.005 s ahead of ntp"));
        let l = line(json!({"server": "ntp", "offset_ms": 90, "error": null}));
        assert!(l.contains("0.090 s behind ntp"), "{l}");
        assert!(line(Value::Null).contains("not checked"));
        assert!(line(json!({"server": "ntp", "error": "no answer"})).contains("failed: no answer"));
        // a collection from before the clock was noted
        assert_eq!(clock_line(&Value::Null), None);
    }
}
