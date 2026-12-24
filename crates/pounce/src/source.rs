//! Where pounce reads from: the `Source` trait, and a directory tree read
//! through the file API (the live system, a mounted snapshot, or a folder
//! given with `--source`). NTFS volumes are in `windows/ntfs.rs`.

use std::cell::RefCell;
use std::collections::HashMap;
use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use forensicat_core::targets::{Entry, Lister, Meta};

pub type Consume<'a> = dyn FnMut(&mut dyn Read, u64, &Meta) -> io::Result<()> + 'a;

pub trait Source: Lister {
    /// Open `path` (relative, `/`-separated) and hand its content, size and
    /// times to `consume`.
    fn read(&self, path: &str, consume: &mut Consume<'_>) -> io::Result<()>;
    /// The path as it is on the host (`C:\Windows\...`).
    fn host_path(&self, path: &str) -> String;
    /// `snapshot`, `live`, `directory` or `image`.
    fn origin(&self) -> &'static str;
    /// The owner's SID in the file's security descriptor, where the source
    /// can say (a directory tree on Windows).
    fn owner_sid(&self, _path: &str) -> Option<String> {
        None
    }
    /// Whether the file last read changed between its opening and the end
    /// of the read, where the source watches for that (Linux).
    fn changed_while_read(&self) -> bool {
        false
    }
}

/// Nothing to read from: what a run has before its snapshot.
pub struct NoFiles;

impl Lister for NoFiles {
    fn list(&self, _: &str) -> io::Result<Vec<Entry>> {
        Err(io::Error::new(io::ErrorKind::NotFound, "not open yet"))
    }
}

impl Source for NoFiles {
    fn read(&self, _: &str, _: &mut Consume<'_>) -> io::Result<()> {
        Err(io::Error::new(io::ErrorKind::NotFound, "not open yet"))
    }
    fn host_path(&self, path: &str) -> String {
        path.into()
    }
    fn origin(&self) -> &'static str {
        "live"
    }
}

// ------------------------------------------------------------------ times

/// .NET's round-trip format for a UTC time: seven fractional digits and Z.
pub fn iso_ticks(unix_secs: i64, nanos: u32) -> Option<String> {
    let ts = jiff::Timestamp::new(unix_secs, nanos as i32).ok()?;
    let dt = ts.to_zoned(jiff::tz::TimeZone::UTC).datetime();
    Some(format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:07}Z",
        dt.year(),
        dt.month(),
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second(),
        nanos / 100
    ))
}

fn iso_system(t: io::Result<std::time::SystemTime>) -> (Option<String>, Option<i64>) {
    let Ok(t) = t else { return (None, None) };
    let (secs, nanos) = match t.duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => (d.as_secs() as i64, d.subsec_nanos()),
        Err(e) => {
            let d = e.duration();
            let mut s = -(d.as_secs() as i64);
            let mut n = d.subsec_nanos();
            if n > 0 {
                s -= 1;
                n = 1_000_000_000 - n;
            }
            (s, n)
        }
    };
    (iso_ticks(secs, nanos), Some(secs))
}

pub fn meta_of(md: &std::fs::Metadata) -> Meta {
    let (created_utc, _) = iso_system(md.created());
    let (modified_utc, mtime_unix) = iso_system(md.modified());
    let (accessed_utc, _) = iso_system(md.accessed());
    #[cfg(windows)]
    let attributes = {
        use std::os::windows::fs::MetadataExt;
        Some(md.file_attributes())
    };
    #[cfg(not(windows))]
    let attributes = None;
    Meta {
        created_utc,
        modified_utc,
        accessed_utc,
        mtime_unix,
        attributes,
        mft_record: None,
        link_target: None,
        unix: None,
    }
}

/// `FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS`: a cloud file (OneDrive and the
/// like) whose content is not on the disk. Reading it would download it.
pub const RECALL_ON_DATA_ACCESS: u32 = 0x0040_0000;
/// `FILE_ATTRIBUTE_RECALL_ON_OPEN`.
pub const RECALL_ON_OPEN: u32 = 0x0004_0000;
const PLACEHOLDER: &str =
    "cloud placeholder whose content is not on this disk; not read, because reading it would download it";

// ------------------------------------------------------------- directories

/// A directory tree read through the file API.
pub struct DirSource {
    root: PathBuf,
    /// What the root is on the host (`C:`), for host paths.
    host_root: String,
    origin: &'static str,
    /// The junctions and symbolic links met in each folder that was listed.
    links: RefCell<HashMap<String, Vec<Entry>>>,
}

impl DirSource {
    pub fn new(root: PathBuf, host_root: &str, origin: &'static str) -> Self {
        DirSource {
            root,
            host_root: host_root.trim_end_matches(['\\', '/']).to_string(),
            origin,
            links: RefCell::default(),
        }
    }

    /// The OS path for a relative `/`-separated path. Built with `\` on
    /// Windows, because a `\\?\` path is passed to the OS unparsed.
    pub fn os_path(&self, rel: &str) -> PathBuf {
        if rel.is_empty() {
            return self.root.clone();
        }
        let sep = std::path::MAIN_SEPARATOR;
        let mut s = self.root.as_os_str().to_os_string();
        let root = self.root.to_string_lossy();
        if !root.ends_with(['\\', '/']) {
            s.push(sep.to_string());
        }
        s.push(rel.replace('/', &sep.to_string()));
        PathBuf::from(s)
    }
}

impl Lister for DirSource {
    fn list(&self, dir: &str) -> io::Result<Vec<Entry>> {
        let (mut out, mut links) = (Vec::new(), Vec::new());
        for e in std::fs::read_dir(self.os_path(dir))? {
            let e = e?;
            let name = e.file_name().to_string_lossy().into_owned();
            // symlink_metadata: a junction or symbolic link is not followed
            // (a profile's "Application Data" junction loops otherwise)
            let md = match e.metadata() {
                Ok(m) => m,
                Err(_) => match std::fs::symlink_metadata(e.path()) {
                    Ok(m) => m,
                    Err(_) => continue,
                },
            };
            let ft = md.file_type();
            if ft.is_symlink() {
                const DIRECTORY: u32 = 0x10;
                let mut meta = meta_of(&md);
                let to = std::fs::read_link(e.path()).unwrap_or_default();
                meta.link_target = Some(to.to_string_lossy().into_owned());
                links.push(Entry {
                    name,
                    is_dir: meta.attributes.is_some_and(|a| a & DIRECTORY != 0),
                    size: 0,
                    meta,
                });
                continue;
            }
            out.push(Entry {
                name,
                is_dir: ft.is_dir(),
                size: if ft.is_dir() { 0 } else { md.len() },
                meta: meta_of(&md),
            });
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        if !links.is_empty() {
            self.links.borrow_mut().insert(dir.to_lowercase(), links);
        }
        Ok(out)
    }

    fn links(&self, dir: &str) -> Vec<Entry> {
        let links = self.links.borrow();
        links.get(&dir.to_lowercase()).cloned().unwrap_or_default()
    }
}

impl Source for DirSource {
    fn read(&self, path: &str, consume: &mut Consume<'_>) -> io::Result<()> {
        let p = self.os_path(path);
        // checked before opening: opening a RECALL_ON_OPEN file downloads it
        if crate::windows::api::enumerated_attributes(&p)
            .is_some_and(|a| a & (RECALL_ON_DATA_ACCESS | RECALL_ON_OPEN) != 0)
        {
            return Err(io::Error::other(PLACEHOLDER));
        }
        let mut f = open_for_backup(&p)?;
        let md = f.metadata()?;
        if md.is_dir() {
            return Err(io::Error::other("is a directory"));
        }
        let meta = meta_of(&md);
        if meta
            .attributes
            .is_some_and(|a| a & (RECALL_ON_DATA_ACCESS | RECALL_ON_OPEN) != 0)
        {
            return Err(io::Error::other(PLACEHOLDER));
        }
        consume(&mut f, md.len(), &meta)
    }

    fn host_path(&self, path: &str) -> String {
        if path.is_empty() {
            return format!("{}\\", self.host_root);
        }
        format!("{}\\{}", self.host_root, path.replace('/', "\\"))
    }

    fn origin(&self) -> &'static str {
        self.origin
    }

    fn owner_sid(&self, path: &str) -> Option<String> {
        let p = self.os_path(path);
        // as in `read`: opening a cloud placeholder can download it
        if crate::windows::api::enumerated_attributes(&p)
            .is_some_and(|a| a & (RECALL_ON_DATA_ACCESS | RECALL_ON_OPEN) != 0)
        {
            return None;
        }
        crate::windows::api::owner_sid(&open_for_backup(&p).ok()?)
    }
}

/// Open for reading with backup semantics on Windows, so SeBackupPrivilege
/// lets the read past the file's ACL. Sharing read, write and delete: the
/// live file stays usable by the system.
pub fn open_for_backup(p: &Path) -> io::Result<File> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
        File::options()
            .read(true)
            .share_mode(7)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(p)
    }
    #[cfg(not(windows))]
    {
        File::open(p)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dotnet_round_trip_times() {
        assert_eq!(
            iso_ticks(1_786_354_130, 123_456_789).as_deref(),
            Some("2026-08-10T09:28:50.1234567Z")
        );
    }
}
