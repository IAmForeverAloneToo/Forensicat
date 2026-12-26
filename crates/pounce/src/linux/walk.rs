//! One walk of every local file system, giving a body file (a line of
//! metadata for every name) and listings of what stands out: SUID and SGID
//! files, files anyone may write, files whose owner has no account, files
//! with capabilities, and programs changed in the last 90 days.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::io::{self, BufWriter, Write};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

use forensicat_core::targets::Entry;
use rustix::fs::FileType;

use super::source::{lstat, LinuxSource, Stat};
use crate::engine::{csv_line, UNIX_LISTING_HEADER};

/// Kernel file systems and run-time state, left out as `find` in the old
/// script left them out.
const PRUNED: [&str; 6] = ["/proc", "/sys", "/dev", "/run", "/var/run", "/var/lock"];
/// File systems on other machines, or served by a program that can hang.
const REMOTE: [&str; 21] = [
    "nfs",
    "nfs3",
    "nfs4",
    "cifs",
    "smb3",
    "smbfs",
    "fuse",
    "fuse.sshfs",
    "fuse.gvfsd-fuse",
    "fuse.portal",
    "fuse.rclone",
    "fuse.s3fs",
    "fuse.glusterfs",
    "ceph",
    "glusterfs",
    "lustre",
    "gpfs",
    "afs",
    "9p",
    "ncpfs",
    "autofs",
];
const BINARY_DIRS: [&str; 6] = [
    "usr/bin",
    "usr/sbin",
    "bin",
    "sbin",
    "usr/local/bin",
    "usr/local/sbin",
];
const RECENT_DAYS: i64 = 90;

/// `/proc/mounts` writes space, tab, newline, `\` and `#` as `\040` and so on.
pub fn unescape_mount(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let oct = b
            .get(i + 1..i + 4)
            .filter(|d| b[i] == b'\\' && d.iter().all(|c| (b'0'..=b'7').contains(c)));
        match oct {
            Some(d) => {
                let v = d.iter().fold(0u32, |a, c| a * 8 + u32::from(c - b'0'));
                out.push(v as u8);
                i += 4;
            }
            None => {
                out.push(b[i]);
                i += 1;
            }
        }
    }
    out
}

/// Mount points of remote file systems, with their type. Of several mounts at
/// one place the last is the one seen there: systemd mounts `/efi` or `/boot`
/// over its own `autofs` when it is first used, and that is a local disk.
pub fn remote_mounts(mounts: &str) -> Vec<(PathBuf, String)> {
    let mut last: BTreeMap<PathBuf, &str> = BTreeMap::new();
    for l in mounts.lines() {
        let mut f = l.split(' ').skip(1);
        if let (Some(at), Some(kind)) = (f.next(), f.next()) {
            let at = std::ffi::OsString::from_vec(unescape_mount(at));
            last.insert(PathBuf::from(at), kind);
        }
    }
    last.into_iter()
        .filter(|(_, kind)| REMOTE.contains(kind))
        .map(|(at, kind)| (at, kind.to_string()))
        .collect()
}

/// A line of `/proc/self/mountinfo`: the file system, the folder of it that
/// is mounted, and where.
#[derive(Debug, Clone, PartialEq)]
struct Mount {
    dev: String,
    root: PathBuf,
    at: PathBuf,
}

/// The mounts of `/proc/self/mountinfo` in its order, which is that of
/// mounting, one for each place: of several at one place the last is the one
/// seen there.
fn mount_table(info: &str) -> Vec<Mount> {
    let path = |s: &str| PathBuf::from(std::ffi::OsString::from_vec(unescape_mount(s)));
    let mut last: BTreeMap<PathBuf, (usize, Mount)> = BTreeMap::new();
    for (n, l) in info.lines().enumerate() {
        let f: Vec<&str> = l.split(' ').take(5).collect();
        if let [_, _, dev, root, at] = f[..] {
            let m = Mount {
                dev: dev.to_string(),
                root: path(root),
                at: path(at),
            };
            last.insert(m.at.clone(), (n, m));
        }
    }
    let mut all: Vec<_> = last.into_values().collect();
    all.sort_by_key(|(n, _)| *n);
    all.into_iter().map(|(_, m)| m).collect()
}

/// Folders that show again what the walk meets elsewhere, because a disk or a
/// part of it is mounted a second time.
#[derive(Debug, Default, PartialEq)]
struct Twice {
    /// The second place, and the one the walk lists.
    again: BTreeMap<PathBuf, PathBuf>,
    /// Where the walk goes nevertheless: what another mount covers at the
    /// first place can be seen at the second, and other file systems can be
    /// mounted below it.
    still: BTreeSet<PathBuf>,
}

/// Find them. `same` says whether two paths are one and the same folder: the
/// table alone does not tell what a later mount covers.
fn mounted_twice(
    mounts: &[Mount],
    pruned: &HashSet<PathBuf>,
    same: &dyn Fn(&Path, &Path) -> bool,
) -> Twice {
    let out = |p: &Path| p.ancestors().any(|a| pruned.contains(a));
    let mut todo: Vec<&Mount> = mounts.iter().filter(|m| !out(&m.at)).collect();
    // the place to list is /, or else the one mounted first
    todo.sort_by_key(|m| m.at != Path::new("/"));
    let mut res = Twice::default();
    let mut kept: Vec<&Mount> = Vec::new();
    for m in todo {
        // where `a` shows the folder that `b` is a mount of
        let within = |a: &Mount, b: &Mount| {
            if a.dev != b.dev {
                return None;
            }
            let rest = b.root.strip_prefix(&a.root).ok()?;
            let p = match rest.as_os_str().is_empty() {
                true => a.at.clone(),
                false => a.at.join(rest),
            };
            Some(p).filter(|p| !out(p))
        };
        // leaving out a place that others are listed at would lose them
        let free = |res: &Twice, p: &Path| !res.again.values().any(|f| f.starts_with(p));
        let first = kept.iter().find_map(|k| {
            within(k, m).filter(|p| {
                // a folder mounted on itself, or below itself, is no second one
                !p.starts_with(&m.at)
                    && !p.ancestors().any(|a| res.again.contains_key(a))
                    && same(p, &m.at)
            })
        });
        if let Some(p) = first.filter(|_| free(&res, &m.at)) {
            res.again.insert(m.at.clone(), p);
            continue;
        }
        // a btrfs disk mounted whole shows its subvolume that is / as well
        for k in &kept {
            if let Some(p) = within(m, k) {
                if !k.at.starts_with(&p) && free(&res, &p) && same(&p, &k.at) {
                    res.again.insert(p, k.at.clone());
                }
            }
        }
        kept.push(m);
    }

    let mounted: BTreeSet<&Path> = mounts.iter().map(|m| m.at.as_path()).collect();
    for (again, first) in &res.again {
        let covered = mounted
            .iter()
            .copied()
            .chain(pruned.iter().map(PathBuf::as_path))
            .filter_map(|q| q.strip_prefix(first).ok())
            .filter(|rest| !rest.as_os_str().is_empty())
            .map(|rest| again.join(rest))
            // the second place has the same mount, or what is mounted is the
            // folder itself (Docker does so): nothing is uncovered
            .filter(|p| !mounted.contains(p.as_path()))
            .filter(|p| !p.strip_prefix(again).is_ok_and(|r| same(p, &first.join(r))));
        let below = mounted
            .iter()
            .filter(|q| q.starts_with(again) && **q != again)
            .map(|q| q.to_path_buf());
        res.still.extend(
            covered
                .chain(below)
                .filter(|p| !out(p) && !res.again.contains_key(p)),
        );
    }
    // the walk gets to these from the one above them
    let all = res.still.clone();
    res.still.retain(|p| {
        !p.ancestors()
            .skip(1)
            .take_while(|a| !res.again.contains_key(*a))
            .any(|a| all.contains(a))
    });
    res
}

/// Both are there, are folders, and are the same one.
fn same_folder(a: &Path, b: &Path) -> bool {
    match (lstat(a), lstat(b)) {
        (Ok(a), Ok(b)) => a.file_type() == FileType::Directory && (a.dev, a.ino) == (b.dev, b.ino),
        _ => false,
    }
}

/// `drwxr-xr-x`, as `ls` and `find` write it.
pub fn mode_string(m: u32) -> String {
    let t = match FileType::from_raw_mode(m) {
        FileType::Directory => 'd',
        FileType::Symlink => 'l',
        FileType::Socket => 's',
        FileType::Fifo => 'p',
        FileType::BlockDevice => 'b',
        FileType::CharacterDevice => 'c',
        FileType::RegularFile => '-',
        _ => '?',
    };
    let bit = |b: u32, c: char| if m & b != 0 { c } else { '-' };
    let exec = |x: u32, s: u32, on: char, off: char| match (m & x != 0, m & s != 0) {
        (true, true) => on,
        (false, true) => off,
        (true, false) => 'x',
        (false, false) => '-',
    };
    [
        t,
        bit(0o400, 'r'),
        bit(0o200, 'w'),
        exec(0o100, 0o4000, 's', 'S'),
        bit(0o040, 'r'),
        bit(0o020, 'w'),
        exec(0o010, 0o2000, 's', 'S'),
        bit(0o004, 'r'),
        bit(0o002, 'w'),
        exec(0o001, 0o1000, 't', 'T'),
    ]
    .iter()
    .collect()
}

/// A name as a body file field: `|` and control characters would let a file
/// name forge fields or whole lines, so they are written `\x7C`, `\x0A`.
fn body_name(b: &[u8], out: &mut Vec<u8>) {
    for chunk in b.utf8_chunks() {
        for c in chunk.valid().chars() {
            if c == '|' || c.is_control() {
                let mut buf = [0u8; 4];
                for x in c.encode_utf8(&mut buf).bytes() {
                    let _ = write!(out, "\\x{x:02X}");
                }
            } else {
                let mut buf = [0u8; 4];
                out.extend(c.encode_utf8(&mut buf).bytes());
            }
        }
        for x in chunk.invalid() {
            let _ = write!(out, "\\x{x:02X}");
        }
    }
}

fn body_line(path: &[u8], link: Option<&[u8]>, s: &Stat, out: &mut Vec<u8>) {
    out.clear();
    out.extend(b"0|");
    body_name(path, out);
    if let Some(l) = link {
        out.extend(b" -> ");
        body_name(l, out);
    }
    let _ = writeln!(
        out,
        "|{}|{}|{}|{}|{}|{}|{}|{}|{}",
        s.ino,
        mode_string(s.mode),
        s.uid,
        s.gid,
        s.size,
        s.atime.0,
        s.mtime.0,
        s.ctime.0,
        s.btime.map(|b| b.0).unwrap_or(0)
    );
}

const CAPS: [&str; 41] = [
    "chown",
    "dac_override",
    "dac_read_search",
    "fowner",
    "fsetid",
    "kill",
    "setgid",
    "setuid",
    "setpcap",
    "linux_immutable",
    "net_bind_service",
    "net_broadcast",
    "net_admin",
    "net_raw",
    "ipc_lock",
    "ipc_owner",
    "sys_module",
    "sys_rawio",
    "sys_chroot",
    "sys_ptrace",
    "sys_pacct",
    "sys_admin",
    "sys_boot",
    "sys_nice",
    "sys_resource",
    "sys_time",
    "sys_tty_config",
    "mknod",
    "lease",
    "audit_write",
    "audit_control",
    "setfcap",
    "mac_override",
    "mac_admin",
    "syslog",
    "wake_alarm",
    "block_suspend",
    "audit_read",
    "perfmon",
    "bpf",
    "checkpoint_restore",
];

/// The `security.capability` attribute (`struct vfs_cap_data`): permitted,
/// inheritable, whether they are effective at once, and the user namespace's
/// root when it names one.
fn capability(x: &[u8]) -> Option<[String; 4]> {
    let word = |i: usize| Some(u32::from_le_bytes(x.get(i..i + 4)?.try_into().ok()?));
    let magic = word(0)?;
    let rev = magic >> 24;
    let (mut p, mut i) = (u64::from(word(4)?), u64::from(word(8)?));
    if rev >= 2 {
        p |= u64::from(word(12)?) << 32;
        i |= u64::from(word(16)?) << 32;
    }
    let names = |set: u64| {
        (0..64)
            .filter(|b| set >> b & 1 == 1)
            .map(|b| match CAPS.get(b) {
                Some(n) => format!("cap_{n}"),
                None => format!("cap_{b}"),
            })
            .collect::<Vec<_>>()
            .join(",")
    };
    Some([
        names(p),
        names(i),
        if magic & 1 == 1 { "yes" } else { "no" }.to_string(),
        if rev == 3 {
            word(20)?.to_string()
        } else {
            String::new()
        },
    ])
}

fn xattr(p: &Path, name: &str) -> Option<Vec<u8>> {
    let mut buf = [0u8; 256];
    let n = rustix::fs::lgetxattr(p, name, &mut buf[..]).ok()?;
    Some(buf[..n].to_vec())
}

struct Out {
    path: PathBuf,
    w: BufWriter<std::fs::File>,
    rows: u64,
}

impl Out {
    fn create(dir: &Path, name: &str) -> io::Result<Out> {
        let path = dir.join(name);
        let f = std::fs::File::options()
            .write(true)
            .create_new(true)
            .open(&path)?;
        Ok(Out {
            path,
            w: BufWriter::with_capacity(1 << 18, f),
            rows: 0,
        })
    }
    fn row(&mut self, fields: &[String]) -> io::Result<()> {
        self.rows += 1;
        self.w.write_all(csv_line(fields).as_bytes())
    }
}

/// What the walk wrote and what it could not see.
#[derive(Default)]
pub struct Walked {
    /// Spool file, name in the collection, rows.
    pub outputs: Vec<(PathBuf, &'static str, u64)>,
    pub entries: u64,
    /// Folders that could not be listed or entries not examined.
    pub failures: u64,
    pub first_failures: Vec<String>,
    /// Remote mounts left out.
    pub remote: Vec<String>,
    /// Places where something would be mounted on first use, and is not. The
    /// walk stays out: going in would mount it.
    pub on_demand: Vec<String>,
    /// Second places of a mounted disk, or part of one, left out because the
    /// walk lists the first.
    pub again: Vec<String>,
}

impl Walked {
    fn fail(&mut self, p: &Path, e: &io::Error) {
        if e.kind() == io::ErrorKind::NotFound {
            return; // gone since its folder was read
        }
        self.failures += 1;
        if self.first_failures.len() < 5 {
            self.first_failures
                .push(format!("{}: {e}", p.to_string_lossy()));
        }
    }
}

/// Walk the source from its root, writing into `work`. `tick` is called
/// every few thousand entries, and an error from it ends the walk.
pub fn walk(
    src: &LinuxSource,
    work: &Path,
    tick: &mut dyn FnMut() -> io::Result<()>,
) -> io::Result<Walked> {
    let mut res = Walked::default();
    let root = src.os_path("");
    let mut pruned: HashSet<PathBuf> = HashSet::new();
    let mut starts = vec![root.clone()];
    if src.live {
        pruned.extend(PRUNED.iter().map(PathBuf::from));
        let mounts = std::fs::read("/proc/self/mounts")
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .unwrap_or_default();
        for (at, kind) in remote_mounts(&mounts) {
            if kind == "autofs" {
                res.on_demand.push(at.display().to_string());
            } else {
                res.remote.push(format!("{} ({kind})", at.display()));
            }
            pruned.insert(at);
        }
        let info = std::fs::read("/proc/self/mountinfo")
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .unwrap_or_default();
        let twice = mounted_twice(&mount_table(&info), &pruned, &same_folder);
        for (at, first) in twice.again {
            res.again
                .push(format!("{} ({})", at.display(), first.display()));
            pruned.insert(at);
        }
        starts.extend(twice.still);
        // the one part of /dev that holds ordinary files
        let shm = PathBuf::from("/dev/shm");
        if !pruned.contains(&shm) && lstat(&shm).is_ok_and(|s| s.file_type() == FileType::Directory)
        {
            starts.push(shm);
        }
    }
    let binaries: HashSet<PathBuf> = BINARY_DIRS.iter().map(|d| src.os_path(d)).collect();
    let now = jiff::Timestamp::now().as_second();

    let mut body = Out::create(work, "bodyfile.txt")?;
    let header: Vec<String> = UNIX_LISTING_HEADER.iter().map(|s| s.to_string()).collect();
    let listing = |name: &str, extra: &[&str]| -> io::Result<Out> {
        let mut o = Out::create(work, name)?;
        let mut h = header.clone();
        h.extend(extra.iter().map(|s| s.to_string()));
        o.w.write_all("\u{feff}".as_bytes())?;
        o.w.write_all(csv_line(&h).as_bytes())?;
        Ok(o)
    };
    let mut suid = listing("suid_sgid.csv", &[])?;
    let mut writable = listing("world_writable.csv", &[])?;
    let mut unowned = listing("owner_not_in_passwd.csv", &[])?;
    let mut caps = listing(
        "capabilities.csv",
        &["Permitted", "Inheritable", "Effective", "RootUid"],
    )?;
    let mut recent = listing("recent_binaries.csv", &[])?;

    let mut line = Vec::new();
    // (path, it is under a folder of programs)
    let mut stack: Vec<(PathBuf, bool)> = starts.into_iter().rev().map(|p| (p, false)).collect();
    let root_text = root.as_os_str().as_bytes().to_vec();
    while let Some((p, in_bin)) = stack.pop() {
        if pruned.contains(&p) && p != root || src.is_hidden(&p) {
            continue;
        }
        let entry: Entry = match src.entry(&p, String::new()) {
            Ok(e) => e,
            Err(e) => {
                res.fail(&p, &e);
                continue;
            }
        };
        let st = match lstat(&p) {
            Ok(s) => s,
            Err(e) => {
                res.fail(&p, &e);
                continue;
            }
        };
        res.entries += 1;
        if res.entries % 4096 == 0 {
            tick()?;
        }
        // the path on the host: below a --source folder, from its root
        let full = p.as_os_str().as_bytes();
        let host: Vec<u8> = if root_text == b"/" {
            full.to_vec()
        } else {
            let rest = full.strip_prefix(&root_text[..]).unwrap_or(full);
            if rest.starts_with(b"/") {
                rest.to_vec()
            } else {
                [b"/", rest].concat()
            }
        };
        let link = entry.meta.link().map(super::names::to_bytes);
        body_line(&host, link.as_deref(), &st, &mut line);
        body.w.write_all(&line)?;
        body.rows += 1;

        let in_bin = in_bin || binaries.contains(&p);
        let file = st.file_type() == FileType::RegularFile;
        let mut fields: Option<Vec<String>> = None;
        let mut row = || {
            fields
                .get_or_insert_with(|| {
                    crate::engine::unix_row(
                        &super::names::shown(&super::names::from_bytes(&host)),
                        entry.is_dir,
                        entry.size,
                        &entry.meta,
                    )
                })
                .clone()
        };
        if file && st.mode & 0o6000 != 0 {
            suid.row(&row())?;
        }
        if file && st.mode & 0o002 != 0 {
            writable.row(&row())?;
        }
        if !src.ids.users.contains_key(&st.uid) || !src.ids.groups.contains_key(&st.gid) {
            unowned.row(&row())?;
        }
        if file {
            if let Some(c) = xattr(&p, "security.capability") {
                let mut r = row();
                match capability(&c) {
                    Some(x) => r.extend(x),
                    None => r.extend([
                        format!("not understood: {}", forensicat_core::writer::hex(&c)),
                        String::new(),
                        String::new(),
                        String::new(),
                    ]),
                }
                caps.row(&r)?;
            }
            if in_bin && (now - st.mtime.0).div_euclid(86_400) < RECENT_DAYS {
                recent.row(&row())?;
            }
        }
        if st.file_type() == FileType::Directory {
            match std::fs::read_dir(&p) {
                Ok(rd) => {
                    let mut below = Vec::new();
                    for e in rd {
                        match e {
                            Ok(e) => below.push(e.path()),
                            Err(e) => {
                                res.fail(&p, &e);
                                break;
                            }
                        }
                    }
                    below.sort();
                    stack.extend(below.into_iter().rev().map(|c| (c, in_bin)));
                }
                Err(e) => res.fail(&p, &e),
            }
        }
    }
    for (mut o, name) in [
        (body, "bodyfile.txt"),
        (suid, "suid_sgid.csv"),
        (writable, "world_writable.csv"),
        (unowned, "owner_not_in_passwd.csv"),
        (caps, "capabilities.csv"),
        (recent, "recent_binaries.csv"),
    ] {
        o.w.flush()?;
        res.outputs.push((o.path, name, o.rows));
    }
    Ok(res)
}

/// What `fuzz.rs` gives random bytes to.
#[cfg(fuzzing)]
pub fn fuzz(b: &[u8]) {
    capability(b);
    let text = String::from_utf8_lossy(b);
    remote_mounts(&text);
    mounted_twice(&mount_table(&text), &HashSet::new(), &|_, _| true);
    body_name(b, &mut Vec::new());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mounts_and_modes() {
        let m = "srv:/x /mnt/my\\040share\\134a nfs4 rw 0 0\n/dev/sda1 / ext4 rw 0 0\nx /run/user/1/gvfs fuse.gvfsd-fuse rw 0 0\nd /data fuseblk rw 0 0\n";
        let r = remote_mounts(m);
        assert_eq!(r[0].0, PathBuf::from("/mnt/my share\\a"));
        assert_eq!(r[1].1, "fuse.gvfsd-fuse");
        assert_eq!(r.len(), 2);
        // Rocky Linux 9: the EFI partition, before and after its first use
        let auto = "systemd-1 /efi autofs rw,relatime,fd=57,direct 0 0\n";
        assert_eq!(remote_mounts(auto)[0].1, "autofs");
        let used = format!("{auto}/dev/vda2 /efi vfat rw,relatime 0 0\n");
        assert!(remote_mounts(&used).is_empty());
        let over = "/dev/sdb1 /srv ext4 rw 0 0\nhost:/x /srv nfs4 rw 0 0\n";
        assert_eq!(remote_mounts(over)[0].1, "nfs4");
        assert_eq!(mode_string(0o104755), "-rwsr-xr-x");
        assert_eq!(mode_string(0o041777), "drwxrwxrwt");
        assert_eq!(mode_string(0o102644), "-rw-r-Sr--");
    }

    /// The second places, and where the walk goes nevertheless, on a system
    /// that has these mounts.
    fn twice(info: &str) -> (Vec<(String, String)>, Vec<String>) {
        let pruned = PRUNED.iter().map(PathBuf::from).collect();
        let mounts = mount_table(info);
        // the file system a path is on, and its place there
        let on = |p: &Path| {
            let under = mounts.iter().filter(|m| p.starts_with(&m.at));
            let m = under.max_by_key(|m| m.at.components().count()).unwrap();
            let rest = p.strip_prefix(&m.at).unwrap();
            (
                m.dev.clone(),
                m.root
                    .components()
                    .chain(rest.components())
                    .collect::<PathBuf>(),
            )
        };
        let t = mounted_twice(&mounts, &pruned, &|a, b| on(a) == on(b));
        let s = |p: PathBuf| p.display().to_string();
        (
            t.again.into_iter().map(|(a, b)| (s(a), s(b))).collect(),
            t.still.into_iter().map(s).collect(),
        )
    }
    fn pairs(p: &[(&str, &str)]) -> Vec<(String, String)> {
        let own = |(a, b): &(&str, &str)| (a.to_string(), b.to_string());
        p.iter().map(own).collect()
    }

    #[test]
    fn a_disk_mounted_twice_is_walked_once() {
        // as WSL does: its disk again at /mnt/wslg/distro
        let wsl = "60 50 8:32 / / rw - ext4 /dev/sdc rw\n\
                   61 60 0:20 / /mnt/wslg rw - tmpfs none rw\n\
                   62 61 8:32 / /mnt/wslg/distro ro - ext4 /dev/sdc rw\n\
                   63 60 0:21 / /proc rw - proc proc rw\n\
                   64 60 0:22 / /tmp rw - tmpfs t rw\n\
                   65 64 0:22 /a /tmp/a rw - tmpfs t rw\n\
                   66 60 8:32 /var/lib/docker /var/lib/docker rw - ext4 /dev/sdc rw\n\
                   67 66 0:23 / /var/lib/docker/x/merged rw - overlay o rw\n";
        let (again, still) = twice(wsl);
        assert_eq!(again, pairs(&[("/mnt/wslg/distro", "/")]));
        // what lies under other mounts is seen there only
        let at = |s: &str| format!("/mnt/wslg/distro/{s}");
        let want = ["mnt/wslg", "proc", "tmp", "var/lib/docker/x/merged"].map(at);
        assert_eq!(still, want);

        // folders mounted on themselves are there once
        assert!(
            twice("1 0 8:1 / / rw - ext4 a rw\n2 1 8:1 /srv /srv rw - ext4 a rw\n")
                .0
                .is_empty()
        );
        // one place, or two of different disks
        assert!(
            twice("1 0 8:1 / / rw - ext4 a rw\n2 1 8:2 / /srv rw - ext4 b rw\n")
                .0
                .is_empty()
        );
    }

    #[test]
    fn parts_of_a_disk_mounted_twice() {
        // a folder of the root disk, with another disk mounted below it
        let bind = "1 0 8:1 / / rw - ext4 a rw\n\
                    2 1 8:1 /home/my\\040data /srv rw - ext4 a rw\n\
                    3 2 8:2 / /srv/disk rw - ext4 b rw\n";
        assert_eq!(
            twice(bind),
            (
                pairs(&[("/srv", "/home/my data")]),
                vec!["/srv/disk".into()]
            )
        );
        // btrfs: subvolumes are separate, the whole disk shows both again
        let btrfs = "1 0 0:30 /@ / rw - btrfs a rw\n\
                     2 1 0:30 /@home /home rw - btrfs a rw\n";
        assert!(twice(btrfs).0.is_empty());
        let top = format!("{btrfs}3 1 0:30 / /mnt/top rw - btrfs a rw\n");
        assert_eq!(
            twice(&top).0,
            pairs(&[("/mnt/top/@", "/"), ("/mnt/top/@home", "/home")])
        );
        // Rocky Linux 9: systemd mounts the EFI partition at /efi on first
        // use, and /etc/fstab has it at /boot/efi
        let efi = "1 0 253:0 / / rw - xfs a rw\n\
                   2 1 0:40 / /efi rw - autofs systemd-1 rw\n\
                   3 1 252:2 / /boot/efi rw - vfat b rw\n\
                   4 2 252:2 / /efi rw - vfat b rw\n";
        assert_eq!(twice(efi).0, pairs(&[("/efi", "/boot/efi")]));
        // the first place is one the walk does not enter
        let run = "1 0 8:1 / / rw - ext4 a rw\n\
                   2 1 8:2 / /run/media/usb rw - ext4 b rw\n\
                   3 1 8:2 / /media/usb rw - ext4 b rw\n";
        assert!(twice(run).0.is_empty());
    }

    #[test]
    fn a_name_cannot_forge_a_line() {
        let mut v = Vec::new();
        body_name(b"a|b\n0|/etc/x\xff", &mut v);
        assert_eq!(v, b"a\\x7Cb\\x0A0\\x7C/etc/x\\xFF");
    }

    #[test]
    fn capability_attribute() {
        // what `setcap cap_net_raw+ep` writes: revision 2, effective
        let x = [
            1, 0, 0, 2, 0, 0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        assert_eq!(
            capability(&x),
            Some([
                "cap_net_raw".into(),
                String::new(),
                "yes".into(),
                String::new()
            ])
        );
        assert_eq!(capability(&x[..10]), None);
    }
}
