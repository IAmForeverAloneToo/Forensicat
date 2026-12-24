//! A Linux directory tree: this host's root, or a mounted image or copy given
//! with `--source`. It reads without following links it was not asked to,
//! never opens a pipe, socket or device, and leaves access times alone where
//! the system lets it.

use std::cell::Cell;
use std::collections::HashMap;
use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Read};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

use forensicat_core::manifest::{Sparse, UnixMeta};
use forensicat_core::targets::{Entry, Lister, Meta, UnixEntry};
use rustix::fs::{AtFlags, FileType, Mode, OFlags, SeekFrom, StatxFlags, CWD};

use super::names;
use crate::source::{Consume, Source};

/// A sparse file at least this long is stored as its data only.
const SPARSE_FROM: u64 = 256 << 20;
/// The most a `/proc` file may hold.
const PROC_MAX: u64 = 64 << 20;
/// The most `read` takes.
const READ_MAX: u64 = 256 << 20;

/// What statx says, or lstat on a kernel without it (before 4.11).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stat {
    pub mode: u32,
    pub nlink: u32,
    pub uid: u32,
    pub gid: u32,
    pub ino: u64,
    pub size: u64,
    /// 512-byte blocks allocated.
    pub blocks: u64,
    pub dev: (u32, u32),
    pub atime: (i64, u32),
    pub mtime: (i64, u32),
    pub ctime: (i64, u32),
    /// Birth time, where the kernel and the file system keep one.
    pub btime: Option<(i64, u32)>,
}

impl Stat {
    pub fn file_type(&self) -> FileType {
        FileType::from_raw_mode(self.mode)
    }
}

fn from_statx(s: &rustix::fs::Statx) -> Stat {
    let t = |t: rustix::fs::StatxTimestamp| (t.tv_sec, t.tv_nsec);
    Stat {
        mode: u32::from(s.stx_mode),
        nlink: s.stx_nlink,
        uid: s.stx_uid,
        gid: s.stx_gid,
        ino: s.stx_ino,
        size: s.stx_size,
        blocks: s.stx_blocks,
        dev: (s.stx_dev_major, s.stx_dev_minor),
        atime: t(s.stx_atime),
        mtime: t(s.stx_mtime),
        ctime: t(s.stx_ctime),
        btime: (s.stx_mask & StatxFlags::BTIME.bits() != 0).then(|| t(s.stx_btime)),
    }
}

fn from_md(md: &std::fs::Metadata) -> Stat {
    use std::os::unix::fs::MetadataExt;
    let d = md.dev();
    Stat {
        mode: md.mode(),
        nlink: md.nlink() as u32,
        uid: md.uid(),
        gid: md.gid(),
        ino: md.ino(),
        size: md.size(),
        blocks: md.blocks(),
        dev: (rustix::fs::major(d), rustix::fs::minor(d)),
        atime: (md.atime(), md.atime_nsec() as u32),
        mtime: (md.mtime(), md.mtime_nsec() as u32),
        ctime: (md.ctime(), md.ctime_nsec() as u32),
        btime: None,
    }
}

/// The kernel has no statx, or a container's filter refuses it.
fn no_statx(e: rustix::io::Errno) -> bool {
    e == rustix::io::Errno::NOSYS || e == rustix::io::Errno::PERM
}

/// Of the entry itself, never what a link points to; does not trigger an
/// automount.
pub fn lstat(p: &Path) -> io::Result<Stat> {
    match rustix::fs::statx(
        CWD,
        p,
        AtFlags::SYMLINK_NOFOLLOW | AtFlags::NO_AUTOMOUNT,
        StatxFlags::BASIC_STATS | StatxFlags::BTIME,
    ) {
        Ok(s) => Ok(from_statx(&s)),
        Err(e) if no_statx(e) => Ok(from_md(&std::fs::symlink_metadata(p)?)),
        Err(e) => Err(e.into()),
    }
}

pub fn fstat(f: &File) -> io::Result<Stat> {
    match rustix::fs::statx(
        f,
        c"",
        AtFlags::EMPTY_PATH,
        StatxFlags::BASIC_STATS | StatxFlags::BTIME,
    ) {
        Ok(s) => Ok(from_statx(&s)),
        Err(e) if no_statx(e) => Ok(from_md(&f.metadata()?)),
        Err(e) => Err(e.into()),
    }
}

/// RFC 3339 UTC with the nine fractional digits Linux keeps.
pub fn iso(t: (i64, u32)) -> Option<String> {
    let ts = jiff::Timestamp::new(t.0, t.1.min(999_999_999) as i32).ok()?;
    Some(format!("{ts:.9}"))
}

/// Names for user and group IDs, from the source's own `/etc/passwd` and
/// `/etc/group`. pounce asks no directory service.
#[derive(Debug, Default, Clone)]
pub struct Ids {
    pub users: HashMap<u32, String>,
    pub groups: HashMap<u32, String>,
}

pub struct LinuxSource {
    root: PathBuf,
    pub live: bool,
    pub ids: Ids,
    /// This run's own output, left out of what it collects: the folder, and
    /// how each file's name starts.
    hidden: Option<(PathBuf, String)>,
    changed: Cell<bool>,
}

fn special(t: FileType) -> Option<&'static str> {
    match t {
        FileType::Socket => Some("socket"),
        FileType::Fifo => Some("pipe"),
        FileType::BlockDevice => Some("block device"),
        FileType::CharacterDevice => Some("character device"),
        _ => None,
    }
}

impl LinuxSource {
    pub fn new(root: PathBuf, live: bool, hidden: Option<(PathBuf, String)>) -> Self {
        let mut s = LinuxSource {
            root,
            live,
            ids: Ids::default(),
            hidden,
            changed: Cell::new(false),
        };
        let table = |rel: &str| -> HashMap<u32, String> {
            let mut m = HashMap::new();
            for line in s.text(rel).unwrap_or_default().lines() {
                let f: Vec<&str> = line.split(':').collect();
                if let Some(id) = f.get(2).and_then(|x| x.parse().ok()) {
                    m.entry(id).or_insert_with(|| f[0].to_string());
                }
            }
            m
        };
        s.ids = Ids {
            users: table("etc/passwd"),
            groups: table("etc/group"),
        };
        s
    }

    pub fn os_path(&self, rel: &str) -> PathBuf {
        if rel.is_empty() {
            return self.root.clone();
        }
        self.root.join(OsString::from_vec(names::to_bytes(rel)))
    }

    /// What is behind an open file.
    pub fn stat_open(&self, f: &File) -> io::Result<Stat> {
        fstat(f)
    }

    pub fn is_hidden(&self, p: &Path) -> bool {
        self.hidden.as_ref().is_some_and(|(dir, start)| {
            p.parent() == Some(dir)
                && p.file_name()
                    .is_some_and(|n| n.as_bytes().starts_with(start.as_bytes()))
        })
    }

    /// A small text file (links followed inside the root), or None.
    pub fn text(&self, rel: &str) -> Option<String> {
        let real = self.real_path(rel).ok()?;
        let p = self.os_path(&real);
        if lstat(&p).ok()?.file_type() != FileType::RegularFile {
            return None;
        }
        let mut b = Vec::new();
        open(&p).ok()?.take(16 << 20).read_to_end(&mut b).ok()?;
        Some(String::from_utf8_lossy(&b).into_owned())
    }

    pub fn meta(&self, st: &Stat, link: Option<String>) -> Meta {
        Meta {
            created_utc: st.btime.and_then(iso),
            modified_utc: iso(st.mtime),
            accessed_utc: iso(st.atime),
            mtime_unix: Some(st.mtime.0),
            attributes: None,
            mft_record: None,
            link_target: None,
            unix: Some(Box::new(UnixEntry {
                meta: UnixMeta {
                    uid: st.uid,
                    user: self.ids.users.get(&st.uid).cloned(),
                    gid: st.gid,
                    group: self.ids.groups.get(&st.gid).cloned(),
                    mode: format!("{:04o}", st.mode & 0o7777),
                    inode: st.ino,
                    device: format!("{}:{}", st.dev.0, st.dev.1),
                    changed_utc: iso(st.ctime),
                },
                st_mode: st.mode,
                links: st.nlink,
                link,
                special: special(st.file_type()),
                sparse: None,
                unexamined: None,
            })),
        }
    }

    pub fn entry(&self, p: &Path, name: String) -> io::Result<Entry> {
        let st = lstat(p)?;
        let link = if st.file_type() == FileType::Symlink {
            Some(names::from_bytes(
                std::fs::read_link(p)?.as_os_str().as_bytes(),
            ))
        } else {
            None
        };
        let is_dir = st.file_type() == FileType::Directory;
        Ok(Entry {
            name,
            is_dir,
            size: if is_dir { 0 } else { st.size },
            meta: self.meta(&st, link),
        })
    }

    /// `path` with every link in it followed, staying inside the root (an
    /// absolute link in a mounted image means the image's root).
    pub fn real_path(&self, path: &str) -> io::Result<String> {
        let mut todo: Vec<String> = path.split('/').rev().map(str::to_string).collect();
        let mut done: Vec<String> = Vec::new();
        let mut hops = 0;
        while let Some(c) = todo.pop() {
            match c.as_str() {
                "" | "." => continue,
                ".." => {
                    done.pop();
                    continue;
                }
                _ => {}
            }
            done.push(c);
            let p = self.os_path(&done.join("/"));
            if lstat(&p)?.file_type() != FileType::Symlink {
                continue;
            }
            hops += 1;
            if hops > 40 {
                return Err(io::Error::other("too many levels of symbolic links"));
            }
            let to = names::from_bytes(std::fs::read_link(&p)?.as_os_str().as_bytes());
            done.pop();
            if to.starts_with('/') {
                done.clear();
            }
            todo.extend(to.split('/').rev().map(str::to_string));
        }
        Ok(done.join("/"))
    }
}

/// Open for reading, never through a link, never waiting on a pipe, and
/// without changing the access time where this user may ask for that (root,
/// or the file's owner).
pub fn open(p: &Path) -> io::Result<File> {
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    match rustix::fs::open(p, flags | OFlags::NOATIME, Mode::empty()) {
        Err(rustix::io::Errno::PERM) => Ok(rustix::fs::open(p, flags, Mode::empty())?.into()),
        r => Ok(r?.into()),
    }
}

/// The same, but through a link where the last name is one, as `/proc/<pid>/exe` is.
/// Only an ordinary file: a pipe or device is not even opened.
pub fn open_followed(p: &Path) -> io::Result<File> {
    let flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOCTTY;
    let st = rustix::fs::stat(p)?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(io::Error::other("not an ordinary file"));
    }
    match rustix::fs::open(p, flags | OFlags::NOATIME, Mode::empty()) {
        Err(rustix::io::Errno::PERM) => Ok(rustix::fs::open(p, flags, Mode::empty())?.into()),
        r => Ok(r?.into()),
    }
}

/// A whole configuration or database file that pounce itself needs to know.
/// `std::fs::read` would change its access time, and wait forever on a pipe
/// that a user put in its place.
pub fn read(p: &Path) -> io::Result<Vec<u8>> {
    let mut b = Vec::new();
    open_followed(p)?.take(READ_MAX + 1).read_to_end(&mut b)?;
    if b.len() as u64 > READ_MAX {
        return Err(io::Error::other("larger than 256 MiB"));
    }
    Ok(b)
}

/// The same, as text.
pub fn read_text(p: impl AsRef<Path>) -> io::Result<String> {
    String::from_utf8(read(p.as_ref())?).map_err(io::Error::other)
}

/// The data extents of a sparse file, or None when the file system cannot say.
fn extents(f: &File, size: u64) -> Option<Vec<(u64, u64)>> {
    let mut out = Vec::new();
    let mut at = 0u64;
    while at < size {
        let start = match rustix::fs::seek(f, SeekFrom::Data(at)) {
            Ok(x) => x,
            Err(rustix::io::Errno::NXIO) => break,
            Err(_) => return None,
        };
        let end = rustix::fs::seek(f, SeekFrom::Hole(start)).ok()?.min(size);
        if start >= size || end <= start {
            break;
        }
        out.push((start, end - start));
        at = end;
    }
    Some(out)
}

/// Reads a file's extents one after another.
struct Extents<'f> {
    f: &'f File,
    left: std::vec::IntoIter<(u64, u64)>,
    now: (u64, u64),
}

impl Read for Extents<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        use std::os::unix::fs::FileExt;
        while self.now.1 == 0 {
            match self.left.next() {
                Some(e) => self.now = e,
                None => return Ok(0),
            }
        }
        let want = self.now.1.min(buf.len() as u64) as usize;
        let n = self.f.read_at(&mut buf[..want], self.now.0)?;
        if n == 0 {
            // cut short underneath: end here, so the copy is marked partial
            self.now = (0, 0);
            self.left = Vec::new().into_iter();
            return Ok(0);
        }
        self.now.0 += n as u64;
        self.now.1 -= n as u64;
        Ok(n)
    }
}

impl Lister for LinuxSource {
    fn list(&self, dir: &str) -> io::Result<Vec<Entry>> {
        let base = self.os_path(dir);
        let mut out = Vec::new();
        let mut refused: Vec<(String, io::Error)> = Vec::new();
        for e in std::fs::read_dir(&base)? {
            let e = e?;
            let p = e.path();
            if self.is_hidden(&p) {
                continue;
            }
            match self.entry(&p, names::from_bytes(e.file_name().as_bytes())) {
                Ok(x) => out.push(x),
                // gone since the folder was read
                Err(x) if x.kind() == io::ErrorKind::NotFound => {}
                Err(x) => refused.push((names::from_bytes(e.file_name().as_bytes()), x)),
            }
        }
        // a folder this user may list but not enter fails as a whole; one odd
        // entry in it does not
        if out.is_empty() {
            if let Some((_, x)) = refused.first() {
                return Err(io::Error::new(
                    x.kind(),
                    format!("its entries cannot be examined: {x}"),
                ));
            }
        }
        for (name, x) in refused {
            out.push(Entry {
                name,
                is_dir: false,
                size: 0,
                meta: Meta {
                    unix: Some(Box::new(UnixEntry {
                        unexamined: Some(x.to_string()),
                        ..UnixEntry::default()
                    })),
                    ..Meta::default()
                },
            });
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    fn unix(&self) -> bool {
        true
    }

    fn lookup(&self, path: &str) -> io::Result<Entry> {
        let p = self.os_path(path);
        if self.is_hidden(&p) {
            return Err(io::ErrorKind::NotFound.into());
        }
        self.entry(&p, path.rsplit('/').next().unwrap_or(path).to_string())
    }

    fn resolve(&self, path: &str) -> io::Result<(String, Entry)> {
        let real = self.real_path(path)?;
        let e = self.lookup(&real)?;
        Ok((real, e))
    }
}

impl Source for LinuxSource {
    fn read(&self, path: &str, consume: &mut Consume<'_>) -> io::Result<()> {
        self.changed.set(false);
        let asked = self.entry(&self.os_path(path), String::new())?;
        let link = asked.meta.link().map(str::to_string);
        let real = if link.is_some() {
            self.real_path(path)?
        } else {
            path.to_string()
        };
        let p = self.os_path(&real);
        let kind = lstat(&p)?.file_type();
        if let Some(s) = special(kind) {
            return Err(io::Error::other(format!("is a {s}; not read")));
        }
        if kind != FileType::RegularFile {
            return Err(io::Error::other("is not a regular file"));
        }
        let mut f = open(&p)?;
        let before = fstat(&f)?;
        if before.file_type() != FileType::RegularFile {
            return Err(io::Error::other("is no longer a regular file"));
        }
        let mut meta = self.meta(&before, link);
        if self.live && before.size == 0 && (real.starts_with("proc/") || real.starts_with("sys/"))
        {
            // the kernel makes the content as it is read and gives no length
            let mut b = Vec::new();
            (&mut f).take(PROC_MAX + 1).read_to_end(&mut b)?;
            if b.len() as u64 > PROC_MAX {
                return Err(io::Error::other("holds more than 64 MiB; not taken"));
            }
            return consume(&mut &b[..], b.len() as u64, &meta);
        }
        let holey =
            before.size >= SPARSE_FROM && before.blocks.saturating_mul(512) < before.size / 2;
        match holey.then(|| extents(&f, before.size)).flatten() {
            Some(ext) => {
                let stored = ext.iter().map(|e| e.1).sum();
                if let Some(u) = &mut meta.unix {
                    u.sparse = Some(Sparse {
                        logical_size: before.size,
                        extents: ext.clone(),
                    });
                }
                let mut r = Extents {
                    f: &f,
                    left: ext.into_iter(),
                    now: (0, 0),
                };
                consume(&mut r, stored, &meta)?;
            }
            None => consume(&mut (&mut f).take(before.size), before.size, &meta)?,
        }
        if let Ok(after) = fstat(&f) {
            self.changed.set(
                (after.size, after.mtime, after.ctime) != (before.size, before.mtime, before.ctime),
            );
        }
        Ok(())
    }

    fn host_path(&self, path: &str) -> String {
        format!("/{}", names::shown(path))
    }

    fn origin(&self) -> &'static str {
        if self.live {
            "live"
        } else {
            "directory"
        }
    }

    fn changed_while_read(&self) -> bool {
        self.changed.get()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A user chooses what is in some of the files pounce asks: container
    /// settings in a home, for one.
    #[test]
    fn own_reads_leave_no_trace_and_cannot_hang() {
        let d = std::env::temp_dir().join(format!("pounce-read-{}", std::process::id()));
        std::fs::create_dir(&d).unwrap();
        let f = d.join("containers.json");
        std::fs::write(&f, "[]").unwrap();
        // older than the last write, so that relatime records the next read
        let old = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000_000);
        let set = std::fs::FileTimes::new().set_accessed(old);
        File::options()
            .write(true)
            .open(&f)
            .unwrap()
            .set_times(set)
            .unwrap();
        let link = d.join("link");
        std::os::unix::fs::symlink(&f, &link).unwrap();
        assert_eq!(read(&f).unwrap(), b"[]");
        assert_eq!(read_text(&link).unwrap(), "[]");
        let accessed = || std::fs::metadata(&f).unwrap().accessed().unwrap();
        assert_eq!(accessed(), old);

        let pipe = d.join("pipe");
        rustix::fs::mknodat(CWD, &pipe, FileType::Fifo, Mode::RUSR, 0).unwrap();
        assert_eq!(read(&pipe).unwrap_err().to_string(), "not an ordinary file");
        assert!(read(&d).is_err());

        let big = d.join("big");
        File::create(&big).unwrap().set_len(READ_MAX + 1).unwrap();
        assert_eq!(read(&big).unwrap_err().to_string(), "larger than 256 MiB");
        std::fs::remove_dir_all(&d).unwrap();
    }
}
