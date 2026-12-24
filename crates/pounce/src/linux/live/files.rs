//! What is known about each program file the lists name: size, times, owner
//! and hashes. Each file is read once, and a file that has no name any more
//! is read through a process that still uses it.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::Read;
use std::os::unix::ffi::OsStringExt;
use std::path::PathBuf;
use std::time::Duration;

use forensicat_core::live::{utf8_text, Account, FileFacts, Group, List};
use rustix::fs::{FileType, Mode, OFlags};
use sha1::Sha1;
use sha2::{Digest, Sha256};

use super::guard::Guard;
use crate::linux::source::{self, Ids};
use crate::linux::walk::remote_mounts;

/// A larger file is listed without hashes.
const MAX_HASHED: u64 = 2 << 30;
/// How many ways to reach a file are remembered: a process can end.
const WAYS: usize = 8;

/// Which file: a path means another file in another mount namespace, and a
/// deleted one may share its path with what replaced it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Place {
    pub path: Vec<u8>,
    /// Its mount namespace, when that is not pounce's own.
    pub space: Option<u64>,
    /// For a deleted file, what tells it from others that had the same name:
    /// its inode number. Programs that only ever were in memory often share one
    /// name.
    pub deleted: Option<u64>,
}

#[derive(Default)]
struct Named {
    by: Vec<&'static str>,
    ways: Vec<PathBuf>,
    facts: Option<FileFacts>,
    architecture: Option<&'static str>,
}

pub struct Files {
    seen: BTreeMap<Place, Named>,
    /// The program of each process.
    pub exes: Vec<(u32, Place)>,
    /// Mount points of file systems on other machines.
    remote: Vec<(PathBuf, String)>,
    ids: Ids,
    guard: Guard,
}

impl Files {
    pub fn new(ids: Ids) -> Self {
        let mounts = std::fs::read_to_string("/proc/mounts").unwrap_or_default();
        Files {
            seen: BTreeMap::new(),
            exes: Vec::new(),
            remote: remote_mounts(&mounts),
            ids,
            guard: Guard::new(Duration::from_secs(120), 3),
        }
    }

    pub fn ids(&self) -> Ids {
        self.ids.clone()
    }

    /// The way to a file with a name: its path, or for another mount
    /// namespace its path below the root of a process there.
    pub fn through(&self, p: &Place, pid: u32) -> PathBuf {
        let mut b = Vec::new();
        if p.space.is_some() {
            b.extend_from_slice(format!("/proc/{pid}/root").as_bytes());
        }
        b.extend_from_slice(&p.path);
        PathBuf::from(std::ffi::OsString::from_vec(b))
    }

    /// Note a file and a way to reach it. It is read later.
    pub fn name(&mut self, p: &Place, way: impl Into<PathBuf>, by: List) {
        let n = self.seen.entry(p.clone()).or_default();
        if !n.by.contains(&by.name()) {
            n.by.push(by.name());
        }
        if n.ways.len() < WAYS {
            n.ways.push(way.into());
        }
    }

    /// The facts of a file that was named, read now or remembered.
    pub fn facts(&mut self, p: &Place) -> Option<&FileFacts> {
        let n = self.seen.get_mut(p)?;
        if n.facts.is_none() {
            let remote = self
                .remote
                .iter()
                .find(|(at, _)| p.space.is_none() && to_path(&p.path).starts_with(at));
            let (mut f, architecture) = match remote {
                Some((at, kind)) => (
                    refused(&format!(
                        "on a network file system ({kind} at {}); not opened",
                        at.display()
                    )),
                    None,
                ),
                None => {
                    let ways = n.ways.clone();
                    let ids = self.ids.clone();
                    self.guard
                        .run(move || read(&ways, &ids))
                        .unwrap_or_else(|e| (refused(&e), None))
                }
            };
            f.path = utf8_text(&p.path, "path", &mut f.lossy);
            f.deleted = p.deleted.map(|_| true);
            f.mount_namespace = p.space;
            n.facts = Some(f);
            n.architecture = architecture;
        }
        n.facts.as_ref()
    }

    /// The SHA-256, or why there is none.
    pub fn sha256(&mut self, p: &Place) -> Result<String, String> {
        let Some(f) = self.facts(p) else {
            return Err("not read".into());
        };
        f.sha256.clone().ok_or_else(|| {
            f.unread
                .get("sha256")
                .cloned()
                .unwrap_or_else(|| "not read".into())
        })
    }

    /// What processor a program that was read is for.
    pub fn architecture(&self, p: &Place) -> Option<&'static str> {
        self.seen.get(p)?.architecture
    }

    /// `path` on this host, named by `by`: its SHA-256, or why there is none.
    pub fn host_file(&mut self, path: &str, by: List) -> Result<String, String> {
        let p = Place {
            path: path.as_bytes().to_vec(),
            space: None,
            deleted: None,
        };
        self.name(&p, path, by);
        self.sha256(&p)
    }

    pub fn into_records(mut self) -> Vec<FileFacts> {
        let places: Vec<Place> = self.seen.keys().cloned().collect();
        for p in &places {
            self.facts(p);
        }
        self.seen
            .into_values()
            .filter_map(|n| {
                let mut f = n.facts?;
                f.named_by = n.by.iter().map(|b| b.to_string()).collect();
                f.named_by.sort();
                Some(f)
            })
            .collect()
    }
}

fn to_path(b: &[u8]) -> PathBuf {
    PathBuf::from(std::ffi::OsString::from_vec(b.to_vec()))
}

fn refused(why: &str) -> FileFacts {
    let mut f = FileFacts::default();
    for k in [
        "size_bytes",
        "created_utc",
        "modified_utc",
        "sha256",
        "sha1",
    ] {
        f.unread.insert(k.into(), why.into());
    }
    f
}

/// Read the file by the first way that still works.
fn read(ways: &[PathBuf], ids: &Ids) -> (FileFacts, Option<&'static str>) {
    let mut first = None;
    for w in ways {
        match open(w) {
            Ok(file) => return facts(file, ids),
            Err(e) => {
                first.get_or_insert_with(|| match e.raw_os_error() {
                    // a process that has ended takes its links with it
                    Some(2 | 3) if w.starts_with("/proc") => {
                        "the process that used it has ended".to_string()
                    }
                    Some(1 | 13) => "permission denied".to_string(),
                    Some(2) => "not found".to_string(),
                    _ => e.to_string(),
                });
            }
        }
    }
    (
        refused(&first.unwrap_or_else(|| "no way to reach it".into())),
        None,
    )
}

/// Follows the last link: `/proc/<pid>/exe` is one.
fn open(p: &PathBuf) -> std::io::Result<File> {
    let flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOCTTY;
    // a device or pipe must not even be opened; stat does not open it
    let st = rustix::fs::stat(p)?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(std::io::Error::other("not an ordinary file"));
    }
    match rustix::fs::open(p, flags | OFlags::NOATIME, Mode::empty()) {
        Err(rustix::io::Errno::PERM) => Ok(rustix::fs::open(p, flags, Mode::empty())?.into()),
        r => Ok(r?.into()),
    }
}

fn facts(mut file: File, ids: &Ids) -> (FileFacts, Option<&'static str>) {
    let st = match source::fstat(&file) {
        Ok(s) => s,
        Err(e) => return (refused(&e.to_string()), None),
    };
    let mut f = FileFacts {
        size_bytes: Some(st.size),
        created_utc: st.btime.and_then(source::iso),
        modified_utc: source::iso(st.mtime),
        changed_utc: source::iso(st.ctime),
        owner: Some(Account {
            uid: Some(st.uid),
            name: ids.users.get(&st.uid).cloned(),
            sid: None,
        }),
        group: Some(Group {
            gid: st.gid,
            name: ids.groups.get(&st.gid).cloned(),
        }),
        mode: Some(format!("{:04o}", st.mode & 0o7777)),
        inode: Some(st.ino),
        device: Some(format!("{}:{}", st.dev.0, st.dev.1)),
        ..FileFacts::default()
    };
    let mut fail = |why: String| {
        for k in ["sha256", "sha1"] {
            f.unread.insert(k.into(), why.clone());
        }
    };
    if st.size > MAX_HASHED {
        fail(format!("over the {MAX_HASHED}-byte limit; not hashed"));
        return (f, None);
    }
    let mut architecture = None;
    let mut started = false;
    let (mut h2, mut h1) = (Sha256::new(), Sha1::new());
    let mut b = vec![0u8; 1 << 20];
    loop {
        match file.read(&mut b) {
            Ok(0) => break,
            Ok(n) => {
                if !started {
                    architecture = elf_architecture(&b[..n]);
                    started = true;
                }
                h2.update(&b[..n]);
                h1.update(&b[..n]);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => {
                fail(e.to_string());
                return (f, architecture);
            }
        }
    }
    let hex = |d: &[u8]| d.iter().map(|x| format!("{x:02x}")).collect::<String>();
    f.sha256 = Some(hex(&h2.finalize()));
    f.sha1 = Some(hex(&h1.finalize()));
    (f, architecture)
}

/// The architecture an ELF file says it is for.
pub fn elf_architecture(head: &[u8]) -> Option<&'static str> {
    if head.len() < 20 || !head.starts_with(b"\x7fELF") {
        return None;
    }
    // byte 5 is the byte order, 18 and 19 the machine (elf(5))
    let m = [head[18], head[19]];
    let machine = match head[5] {
        1 => u16::from_le_bytes(m),
        2 => u16::from_be_bytes(m),
        _ => return None,
    };
    Some(match machine {
        3 => "x86",
        8 => "mips",
        20 => "ppc",
        21 => "ppc64",
        22 => "s390x",
        40 => "arm",
        62 => "x64",
        183 => "arm64",
        243 => "riscv",
        258 => "loongarch",
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn files_by_name_and_through_a_process() {
        let dir = std::env::temp_dir().join(format!("pounce-live-files-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("a");
        std::fs::write(&p, b"abc").unwrap();
        let mut f = Files::new(Ids::default());
        let path = p.to_str().unwrap();
        let sha = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        assert_eq!(f.host_file(path, List::Service).as_deref(), Ok(sha));
        // a deleted file at the same path is another file
        let open = File::open(&p).unwrap();
        std::fs::write(dir.join("b"), b"new").unwrap();
        std::fs::rename(dir.join("b"), &p).unwrap();
        let place = Place {
            path: path.into(),
            space: None,
            deleted: Some(7),
        };
        use std::os::fd::AsRawFd;
        f.name(&place, "/proc/self/fd/999999", List::Process);
        f.name(
            &place,
            format!("/proc/self/fd/{}", open.as_raw_fd()),
            List::Module,
        );
        assert_eq!(f.sha256(&place).as_deref(), Ok(sha));
        // nor is another deleted one with that name the same
        let other = Place {
            deleted: Some(8),
            ..place.clone()
        };
        f.name(&other, &p, List::Process);
        assert_ne!(f.sha256(&other), f.sha256(&place));
        assert_eq!(f.host_file("/nope", List::Service), Err("not found".into()));
        assert!(f.host_file("/dev/zero", List::Service).is_err());
        let r = f.into_records();
        assert_eq!(r.len(), 5);
        let gone = r
            .iter()
            .find(|x| x.deleted == Some(true) && x.named_by == ["module", "process"])
            .unwrap();
        assert_eq!(gone.size_bytes, Some(3));
        assert_eq!(
            gone.sha1.as_deref(),
            Some("a9993e364706816aba3e25717850c26c9cd0d89d")
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn architectures() {
        let me = std::fs::read("/proc/self/exe").unwrap();
        let want = if cfg!(target_arch = "aarch64") {
            "arm64"
        } else {
            "x64"
        };
        assert_eq!(elf_architecture(&me[..64]), Some(want));
        assert_eq!(elf_architecture(b"#!/bin/sh and more text"), None);
    }
}
