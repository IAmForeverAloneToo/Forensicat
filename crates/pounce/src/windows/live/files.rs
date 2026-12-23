//! What is known about each program file the lists name: size, times,
//! hashes and version resource. Each file is read once.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};

use forensicat_core::live::{filetime_utc, utf16_text, FileFacts, List};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_SEQUENTIAL_SCAN, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE,
};

use super::paths::{not_local, verbatim};
use super::sys::{error_text, is_remote_drive};
use crate::pe_version;
use crate::windows::api::enumerated_attributes;

/// A larger file is listed without hashes.
const MAX_HASHED: u64 = 2 << 30;

#[derive(Default)]
pub struct Files {
    /// By lower-case path.
    seen: BTreeMap<String, FileFacts>,
    /// Named, but not read yet.
    later: BTreeMap<String, (String, BTreeSet<&'static str>)>,
}

impl Files {
    /// The facts of the file at `path`, read now or remembered.
    pub fn facts(&mut self, path: &str, by: List) -> &FileFacts {
        let f = self
            .seen
            .entry(path.to_lowercase())
            .or_insert_with(|| read(path));
        if !f.named_by.iter().any(|b| b == by.name()) {
            f.named_by.push(by.name().into());
        }
        f
    }

    /// The SHA-256, or why there is none.
    pub fn sha256(&mut self, path: &str, by: List) -> Result<String, String> {
        let f = self.facts(path, by);
        match &f.sha256 {
            Some(h) => Ok(h.clone()),
            None => Err(f
                .unread
                .get("sha256")
                .cloned()
                .unwrap_or_else(|| "not read".into())),
        }
    }

    /// Note a file to be read when the file list is written.
    pub fn name(&mut self, path: &str, by: List) {
        let l = self.later.entry(path.to_lowercase()).or_default();
        l.0 = path.into();
        l.1.insert(by.name());
    }

    pub fn into_records(mut self) -> Vec<FileFacts> {
        for (path, by) in std::mem::take(&mut self.later).into_values() {
            for b in by {
                if let Some(l) = List::from_name(b) {
                    self.facts(&path, l);
                }
            }
        }
        let mut v: Vec<FileFacts> = self.seen.into_values().collect();
        for f in &mut v {
            f.named_by.sort();
        }
        v
    }
}

fn read(path: &str) -> FileFacts {
    let mut f = FileFacts {
        path: path.into(),
        ..Default::default()
    };
    if let Err(why) = fill(path, &mut f) {
        for k in ["sha256", "sha1"] {
            f.unread.insert(k.into(), why.clone());
        }
        if f.size_bytes.is_none() {
            for k in ["size_bytes", "created_utc", "modified_utc"] {
                f.unread.insert(k.into(), why.clone());
            }
        }
    }
    f
}

fn fill(path: &str, f: &mut FileFacts) -> Result<(), String> {
    // FILE_ATTRIBUTE_OFFLINE, _RECALL_ON_OPEN, _RECALL_ON_DATA_ACCESS
    const NOT_ON_DISK: u32 = 0x1000 | 0x4_0000 | 0x40_0000;
    if let Some(why) = not_local(path, is_remote_drive) {
        return Err(why);
    }
    let v = verbatim(path);
    if enumerated_attributes(&v).is_some_and(|a| a & NOT_ON_DISK != 0) {
        return Err("a cloud file whose content is not on the disk; not read".into());
    }
    let io = |e: std::io::Error| match e.raw_os_error() {
        Some(c) => error_text(c as u32),
        None => e.to_string(),
    };
    let mut file = std::fs::File::options()
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_SEQUENTIAL_SCAN)
        .open(&v)
        .map_err(io)?;
    let m = file.metadata().map_err(io)?;
    if m.is_dir() {
        return Err("a folder, not a file".into());
    }
    f.size_bytes = Some(m.file_size());
    f.created_utc = filetime_utc(m.creation_time());
    f.modified_utc = filetime_utc(m.last_write_time());
    if m.file_size() > MAX_HASHED {
        return Err(format!("over the {MAX_HASHED}-byte limit; not hashed"));
    }
    let (mut h2, mut h1) = (Sha256::new(), Sha1::new());
    let mut b = vec![0u8; 1 << 20];
    loop {
        match file.read(&mut b) {
            Ok(0) => break,
            Ok(n) => {
                h2.update(&b[..n]);
                h1.update(&b[..n]);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(io(e)),
        }
    }
    let hex = |d: &[u8]| d.iter().map(|x| format!("{x:02x}")).collect::<String>();
    f.sha256 = Some(hex(&h2.finalize()));
    f.sha1 = Some(hex(&h1.finalize()));
    version(&mut file, f);
    Ok(())
}

/// The version resource, as the file itself has it.
fn version(file: &mut std::fs::File, f: &mut FileFacts) {
    let v = match pe_version::read(file) {
        Ok(Some(v)) => v,
        Ok(None) => return,
        Err(why) => {
            f.unread.insert("file_version".into(), why);
            return;
        }
    };
    let mut lossy = std::mem::take(&mut f.lossy);
    let mut unread = std::mem::take(&mut f.unread);
    let mut get = |key: &str, field: &str| {
        let Some(u) = v.string(key)? else {
            unread.insert(field.into(), "not stored as text in the file".into());
            return None;
        };
        let s = utf16_text(u, field, &mut lossy);
        let s = s.trim().to_string();
        (!s.is_empty()).then_some(s)
    };
    f.company = get("CompanyName", "company");
    f.description = get("FileDescription", "description");
    f.product = get("ProductName", "product");
    f.file_version = get("FileVersion", "file_version");
    f.original_name = get("OriginalFilename", "original_name");
    f.lossy = lossy;
    f.unread = unread;
    f.version_number = v.number;
}
