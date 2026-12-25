//! What the fuzzing calls in pounce (docs/hostile-input.md): the parsers of
//! what a host, a disk or a server gives it. Built for `fuzz/` only, which
//! makes a library of this program.

use std::io::{Cursor, Read};
use std::path::Path;

use crate::linux::names;
use crate::source::Source;
use forensicat_core::targets::Lister;

/// The names `one` knows.
pub const PARSERS: &[&str] = &[
    "clock",
    "config",
    "upload_answer",
    "upload_link",
    "version",
    "ntfs",
    "names",
    "walk",
    "shadow",
    "maps",
    "process",
    "net",
    "modules",
    "services",
    "software",
    "containers",
];

pub fn one(what: &str, b: &[u8], dir: &Path) {
    match what {
        "clock" => crate::clock::fuzz(b),
        "config" => crate::config::fuzz(b),
        "upload_answer" => crate::upload::fuzz_answer(b),
        "upload_link" => crate::upload::link::fuzz(b),
        "version" => {
            let _ = crate::pe_version::read(&mut Cursor::new(b));
        }
        "ntfs" => ntfs(b, dir),
        "names" => {
            let s = names::from_bytes(b);
            assert_eq!(names::to_bytes(&s), b);
            let stored = names::stored(&s);
            assert!(!stored.contains(|c: char| c == '\\' || c == ':' || c.is_control()));
        }
        _ => crate::linux::fuzz(what, b),
    }
}

/// A volume of which every file is listed and read, as from a snapshot.
fn ntfs(b: &[u8], dir: &Path) {
    let p = dir.join("volume.raw");
    std::fs::write(&p, b).unwrap();
    let Ok(s) = crate::windows::ntfs::NtfsSource::open_image(&p, "C:") else {
        return;
    };
    let mut folders = vec![String::new()];
    let mut seen = 0;
    while let Some(f) = folders.pop() {
        for e in s.list(&f).unwrap_or_default() {
            seen += 1;
            // more names than the volume can hold would be a loop
            assert!(seen <= b.len(), "a loop of folders");
            let path = if f.is_empty() {
                e.name.clone()
            } else {
                format!("{f}/{}", e.name)
            };
            if e.is_dir {
                folders.push(path);
            } else {
                let _ = s.read(&path, &mut |r, _, _| {
                    std::io::copy(&mut r.take(1 << 24), &mut std::io::sink()).map(drop)
                });
            }
        }
    }
}
