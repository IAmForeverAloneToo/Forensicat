//! A process's memory as an ELF core file, read through `/proc/<pid>` while
//! the process goes on running. It is neither stopped nor traced, so it has
//! only the registers that the kernel shows for a waiting thread, and a busy
//! process changes while it is read.

use std::fs::File;
use std::io::{self, Read};
use std::os::unix::fs::FileExt;

use crate::memory::read_pages;

/// A mapping, as `/proc/<pid>/smaps` has it.
#[derive(Debug, Clone, Default, PartialEq)]
struct Map {
    start: u64,
    end: u64,
    /// `PF_X`, `PF_W`, `PF_R` of the ELF format.
    flags: u32,
    offset: u64,
    inode: u64,
    path: Vec<u8>,
    /// Bytes of it that are in memory or in swap.
    held: Option<u64>,
    /// Device memory: reading it can do things to the device.
    device: bool,
    /// The line of it that `/proc/<pid>/maps` would have.
    line: Vec<u8>,
}

fn maps(text: &[u8]) -> Vec<Map> {
    let mut v: Vec<Map> = Vec::new();
    for l in text.split(|c| *c == b'\n') {
        let word = |i: usize| {
            l.split(|c| *c == b' ')
                .filter(|w| !w.is_empty())
                .nth(i)
                .and_then(|w| std::str::from_utf8(w).ok())
                .unwrap_or_default()
        };
        let hex = |s: &str| u64::from_str_radix(s, 16).ok();
        let range = word(0).split_once('-');
        if let Some((start, end)) = range
            .and_then(|(a, z)| Some((hex(a)?, hex(z)?)))
            .filter(|(a, z)| a <= z)
        {
            let (perms, path) = (word(1), l.iter().position(|c| matches!(c, b'/' | b'[')));
            v.push(Map {
                start,
                end,
                flags: perms.bytes().take(3).fold(0, |f, c| match c {
                    b'r' => f | 4,
                    b'w' => f | 2,
                    b'x' => f | 1,
                    _ => f,
                }),
                offset: hex(word(2)).unwrap_or(0),
                inode: word(4).parse().unwrap_or(0),
                path: path.map(|i| l[i..].to_vec()).unwrap_or_default(),
                line: l.to_vec(),
                ..Map::default()
            });
            continue;
        }
        let Some(m) = v.last_mut() else { continue };
        match word(0) {
            "Rss:" | "Swap:" => {
                if let Ok(kib) = word(1).parse::<u64>() {
                    *m.held.get_or_insert(0) += kib << 10;
                }
            }
            "VmFlags:" => {
                m.device = l.split(|c| *c == b' ').any(|w| w == b"io" || w == b"pf");
            }
            _ => {}
        }
    }
    v
}

/// The pages of `m` that `pagemap` says are in memory or in swap, as runs of
/// (address, length). Asking for another page would have it read from disk.
fn runs(m: &Map, pagemap: &File, page: u64) -> io::Result<Vec<(u64, u64)>> {
    const THERE: u64 = 1 << 63 | 1 << 62;
    /// The kernel does not count swapped pages of shared memory in every
    /// version, so only where looking at each page would take long is a
    /// mapping left once all that it holds has been seen.
    const LARGE: u64 = 4 << 30;
    let mut out: Vec<(u64, u64)> = Vec::new();
    let mut b = vec![0u8; 1 << 19];
    let (mut at, mut seen) = (m.start, 0);
    while at < m.end {
        let n = (((m.end - at) / page) * 8).min(b.len() as u64) as usize;
        pagemap.read_exact_at(&mut b[..n], at / page * 8)?;
        for e in b[..n].chunks(8) {
            if u64::from_ne_bytes(e.try_into().unwrap()) & THERE != 0 {
                seen += page;
                match out.last_mut() {
                    Some(r) if r.0 + r.1 == at => r.1 += page,
                    _ => out.push((at, page)),
                }
            }
            at += page;
        }
        if m.end - m.start > LARGE && m.held.is_some_and(|h| seen >= h) {
            break;
        }
    }
    Ok(out)
}

/// Join runs whose gaps are small, until there are at most `most`: the file
/// has one header for each, and at most 65,534.
fn join(mut v: Vec<(u64, u64, u32)>, most: usize, page: u64) -> Vec<(u64, u64, u32)> {
    let mut gap = page;
    while v.len() > most && gap < 1 << 40 {
        let mut out: Vec<(u64, u64, u32)> = Vec::new();
        for r in v {
            match out.last_mut() {
                Some(l) if l.2 == r.2 && r.0 - (l.0 + l.1) <= gap => l.1 = r.0 + r.1 - l.0,
                _ => out.push(r),
            }
        }
        v = out;
        gap *= 4;
    }
    v.truncate(most);
    v
}

fn note(kind: u32, desc: &[u8], out: &mut Vec<u8>) {
    for x in [5, desc.len() as u32, kind] {
        out.extend(x.to_le_bytes());
    }
    out.extend(b"CORE\0\0\0\0");
    out.extend(desc);
    out.resize(out.len().next_multiple_of(4), 0);
}

/// `NT_FILE`: which file each mapping is of.
fn file_note(maps: &[Map], page: u64) -> Vec<u8> {
    let named: Vec<&Map> = maps.iter().filter(|m| m.inode != 0).collect();
    let mut b = Vec::new();
    for x in [named.len() as u64, page] {
        b.extend(x.to_le_bytes());
    }
    for m in &named {
        for x in [m.start, m.end, m.offset / page] {
            b.extend(x.to_le_bytes());
        }
    }
    for m in &named {
        b.extend(&m.path);
        b.push(0);
    }
    b
}

/// `NT_PRPSINFO`: the kernel's `struct elf_prpsinfo` for 64-bit systems.
fn info_note(stat: &str, uid: u32, gid: u32, args: &[u8]) -> Vec<u8> {
    let (name, rest) = stat
        .split_once('(')
        .and_then(|x| x.1.rsplit_once(')'))
        .unwrap_or_default();
    let f: Vec<&str> = rest.split_whitespace().collect();
    let num = |i: usize| f.get(i).and_then(|x| x.parse::<i64>().ok()).unwrap_or(0);
    let pid = stat.split(' ').next().and_then(|p| p.parse().ok());
    let state = f.first().and_then(|s| s.bytes().next()).unwrap_or(b'R');
    let mut b = vec![0, state, u8::from(state == b'Z'), num(16) as i8 as u8];
    b.extend([0; 4]);
    b.extend((num(6) as u64).to_le_bytes());
    b.extend([uid.to_le_bytes(), gid.to_le_bytes()].concat());
    for x in [
        pid.unwrap_or(0),
        num(1) as i32,
        num(2) as i32,
        num(3) as i32,
    ] {
        b.extend(x.to_le_bytes());
    }
    let mut text = |s: &[u8], n: usize| {
        let end = b.len() + n;
        b.extend(&s[..s.len().min(n - 1)]);
        b.resize(end, 0);
    };
    text(name.as_bytes(), 16);
    let args: Vec<u8> = args
        .iter()
        .map(|c| if *c == 0 { b' ' } else { *c })
        .collect();
    text(args.trim_ascii_end(), 80);
    b
}

/// `NT_PRSTATUS`, one for each thread: gdb needs them to open the file. Of the
/// registers it has what `/proc/<pid>/task/<tid>/syscall` says while the
/// thread waits: the system call, the stack pointer and the program counter.
/// The rest are zero, and all are for a thread that is running.
fn thread_note(tid: i32, syscall: &str) -> Vec<u8> {
    const ARM: bool = cfg!(target_arch = "aarch64");
    const REGS: usize = 112;
    let mut b = vec![0; if ARM { 392 } else { 336 }];
    b[32..36].copy_from_slice(&tid.to_le_bytes());
    let w: Vec<&str> = syscall.split_whitespace().collect();
    let mut set = |reg: usize, v: Option<u64>| {
        if let Some(v) = v {
            b[REGS + reg * 8..][..8].copy_from_slice(&v.to_le_bytes());
        }
    };
    if let [first, .., sp, pc] = w[..] {
        let hex = |s: &str| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok();
        let call = first.parse::<i64>().ok().map(|n| n as u64);
        let (sp_at, pc_at, call_at) = if ARM { (31, 32, 8) } else { (19, 16, 15) };
        set(sp_at, hex(sp));
        set(pc_at, hex(pc));
        set(call_at, call);
    }
    b
}

/// The threads of a process, the first one first.
fn threads(pid: u32) -> Vec<i32> {
    let dir = std::fs::read_dir(format!("/proc/{pid}/task"));
    let mut v: Vec<i32> = dir
        .into_iter()
        .flatten()
        .filter_map(|e| e.ok()?.file_name().to_str()?.parse().ok())
        .collect();
    v.sort_by_key(|t| (*t != pid as i32, *t));
    v
}

const EHDR: u64 = 64;
const PHDR: u64 = 56;

/// The file's headers and notes, up to where the first page begins.
fn head(notes: &[u8], segs: &[(u64, u64, u32)], page: u64) -> Vec<u8> {
    let count = segs.len() as u64 + 1;
    let at_notes = EHDR + PHDR * count;
    let mut b = b"\x7fELF\x02\x01\x01".to_vec();
    b.resize(16, 0);
    let machine: u16 = if cfg!(target_arch = "aarch64") {
        183
    } else {
        62
    };
    b.extend(4u16.to_le_bytes()); // ET_CORE
    b.extend(machine.to_le_bytes());
    b.extend(1u32.to_le_bytes());
    for x in [0, EHDR, 0] {
        b.extend(x.to_le_bytes());
    }
    b.extend(0u32.to_le_bytes());
    for x in [EHDR as u16, PHDR as u16, count as u16, 0, 0, 0] {
        b.extend(x.to_le_bytes());
    }
    let mut ph = |kind: u32, flags: u32, of: [u64; 6]| {
        b.extend([kind.to_le_bytes(), flags.to_le_bytes()].concat());
        for x in of {
            b.extend(x.to_le_bytes());
        }
    };
    let n = notes.len() as u64;
    ph(4, 0, [at_notes, 0, 0, n, 0, 4]);
    let mut at = (at_notes + n).next_multiple_of(page);
    for (start, len, flags) in segs {
        ph(1, *flags, [at, *start, 0, *len, *len, page]);
        at += len;
    }
    b.extend(notes);
    b.resize(b.len().next_multiple_of(page as usize), 0);
    b
}

pub struct Core {
    mem: File,
    pid: u32,
    head: Vec<u8>,
    given: usize,
    segs: Vec<(u64, u64, u32)>,
    /// The segment being read, and how far.
    i: usize,
    done: u64,
    buf: Vec<u8>,
    at: usize,
    page: u64,
    /// Pages that were there when the dump began and could not be read:
    /// (address, length).
    pub lost: Vec<(u64, u64)>,
    /// `/proc/<pid>/maps` as it was.
    pub maps: Vec<u8>,
}

impl Core {
    /// `ticks` says which process `pid` was when it was picked.
    pub fn open(pid: u32, ticks: u64) -> Result<Core, String> {
        let dir = format!("/proc/{pid}");
        let gone = "it has ended";
        let get = |n: &str| {
            std::fs::read(format!("{dir}/{n}")).map_err(|e| match e.raw_os_error() {
                Some(libc::ENOENT | libc::ESRCH) => gone.to_string(),
                _ => format!("{dir}/{n}: {e}"),
            })
        };
        // opened first: from here on it is this process's memory or none
        let mem = File::open(format!("{dir}/mem"));
        if crate::linux::host::start_ticks(pid) != Some(ticks) {
            return Err(gone.into());
        }
        let mem = mem.map_err(|e| {
            let yama = std::fs::read_to_string("/proc/sys/kernel/yama/ptrace_scope");
            if yama.is_ok_and(|s| s.trim() == "3") {
                format!("{dir}/mem: {e}: kernel.yama.ptrace_scope is 3, which lets nobody read another process's memory until the next boot")
            } else if !super::capable(super::CAP_SYS_PTRACE) {
                format!("{dir}/mem: {e}: this process has no CAP_SYS_PTRACE, as in most containers and without root")
            } else {
                format!("{dir}/mem: {e}")
            }
        })?;
        let page = rustix::param::page_size() as u64;
        let all = maps(&get("smaps")?);
        let pagemap =
            File::open(format!("{dir}/pagemap")).map_err(|e| format!("{dir}/pagemap: {e}"))?;
        let mut segs = Vec::new();
        for m in &all {
            let skip = m.device
                || m.path.starts_with(b"[vvar")
                || m.path == b"[vsyscall]"
                || (m.end - m.start) % page != 0;
            // a mapping can go while this looks at it
            let Some(r) = (!skip).then(|| runs(m, &pagemap, page).ok()).flatten() else {
                continue;
            };
            segs.extend(r.into_iter().map(|(at, n)| (at, n, m.flags)));
        }
        if segs.is_empty() {
            return Err("it has no memory of its own".into());
        }
        let segs = join(segs, 16_384, page);
        let stat = String::from_utf8_lossy(&get("stat")?).into_owned();
        let status = String::from_utf8_lossy(&get("status")?).into_owned();
        let id = |k: &str| {
            status
                .lines()
                .find_map(|l| l.strip_prefix(k)?.split_whitespace().next()?.parse().ok())
                .unwrap_or(0)
        };
        let mut notes = Vec::new();
        for t in threads(pid) {
            let call = std::fs::read_to_string(format!("{dir}/task/{t}/syscall"));
            note(1, &thread_note(t, &call.unwrap_or_default()), &mut notes);
        }
        let args = get("cmdline").unwrap_or_default();
        note(
            3,
            &info_note(&stat, id("Uid:"), id("Gid:"), &args),
            &mut notes,
        );
        if let Ok(a) = get("auxv") {
            note(6, &a, &mut notes);
        }
        note(0x4649_4c45, &file_note(&all, page), &mut notes);
        Ok(Core {
            mem,
            pid,
            head: head(&notes, &segs, page),
            given: 0,
            segs,
            i: 0,
            done: 0,
            buf: Vec::new(),
            at: 0,
            page,
            lost: Vec::new(),
            maps: all
                .iter()
                .flat_map(|m| m.line.iter().copied().chain(*b"\n"))
                .collect(),
        })
    }

    /// The size of the whole file.
    pub fn len(&self) -> u64 {
        self.head.len() as u64 + self.memory()
    }

    /// Bytes of memory in it.
    pub fn memory(&self) -> u64 {
        self.segs.iter().map(|s| s.1).sum()
    }

    pub fn lost_bytes(&self) -> u64 {
        self.lost.iter().map(|l| l.1).sum()
    }

    /// Whether the process still has memory: one that has ended does not.
    pub fn there(&self) -> bool {
        let mut b = Vec::new();
        File::open(format!("/proc/{}/auxv", self.pid))
            .and_then(|f| f.take(16).read_to_end(&mut b))
            .is_ok_and(|n| n > 0)
    }
}

impl Read for Core {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        const CHUNK: u64 = 1 << 20;
        if self.given < self.head.len() {
            let n = (&self.head[self.given..]).read(out)?;
            self.given += n;
            return Ok(n);
        }
        if self.at == self.buf.len() {
            let Some(&(start, len, _)) = self.segs.get(self.i) else {
                return Ok(0);
            };
            let n = (len - self.done).min(CHUNK);
            self.buf.clear();
            self.buf.resize(n as usize, 0);
            self.at = 0;
            read_pages(
                &mut |at, b| self.mem.read_exact_at(b, at).is_ok(),
                start + self.done,
                &mut self.buf,
                self.page as usize,
                &mut self.lost,
            );
            self.done += n;
            if self.done == len {
                self.i += 1;
                self.done = 0;
            }
        }
        let n = (&self.buf[self.at..]).read(out)?;
        self.at += n;
        Ok(n)
    }
}

/// What `fuzz.rs` gives random bytes to.
#[cfg(fuzzing)]
pub fn fuzz(b: &[u8]) {
    maps(b);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mappings_and_what_they_hold() {
        let t = b"00400000-00402000 r-xp 00001000 fe:00 12   /opt/a b\nRss: 4 kB\nSwap: 8 kB\nVmFlags: rd ex\n\
                  7f0000000000-7f0000001000 rw-s 00000000 00:05 9 /dev/mem\nVmFlags: rd wr io pf\n\
                  ffffffffff600000-ffffffffff601000 --xp 00000000 00:00 0 [vsyscall]\n";
        let v = maps(t);
        assert_eq!(v.len(), 3);
        assert_eq!(
            (v[0].start, v[0].end, v[0].flags),
            (0x40_0000, 0x40_2000, 5)
        );
        assert_eq!(
            (v[0].offset, v[0].inode, v[0].held),
            (0x1000, 12, Some(12 << 10))
        );
        assert_eq!(v[0].path, b"/opt/a b");
        assert!(!v[0].device && v[1].device);
        assert_eq!((v[2].path.as_slice(), v[2].flags), (&b"[vsyscall]"[..], 1));
    }

    #[test]
    fn many_small_segments_are_joined() {
        let v: Vec<_> = (0..100).map(|i| (i * 8192, 4096, 6)).collect();
        assert_eq!(join(v.clone(), 100, 4096), v);
        assert_eq!(join(v, 50, 4096), [(0, 99 * 8192 + 4096, 6)]);
        let mixed: Vec<_> = (0..10).map(|i| (i * 4096, 4096, i as u32 % 2)).collect();
        assert_eq!(join(mixed, 4, 4096).len(), 4);
    }

    #[test]
    fn a_waiting_thread_has_its_place() {
        let b = thread_note(7, "34 0x1 0x2 0x3 0x4 0x5 0x6 0x7ffc00001000 0x401234\n");
        let regs = b[112..].chunks(8).map(|x| {
            let mut w = [0; 8];
            w[..x.len()].copy_from_slice(x);
            u64::from_le_bytes(w)
        });
        assert_eq!(b[32], 7);
        assert_eq!(regs.filter(|x| *x != 0).count(), 3);
        assert!(thread_note(7, "running\n")[36..].iter().all(|x| *x == 0));
    }

    /// Dumps this very process, and finds a page of it where it is.
    #[test]
    fn a_running_process() {
        let here: Vec<u8> = (0..40_000u32).flat_map(|i| i.to_le_bytes()).collect();
        let pid = std::process::id();
        let ticks = crate::linux::host::start_ticks(pid).unwrap();
        assert!(Core::open(pid, ticks + 1).is_err());
        let mut c = Core::open(pid, ticks).unwrap();
        let (len, mut b) = (c.len(), Vec::new());
        c.read_to_end(&mut b).unwrap();
        assert_eq!(b.len() as u64, len);
        assert!(c.there());
        let u = |at: usize| u64::from_le_bytes(b[at..at + 8].try_into().unwrap()) as usize;
        let count = u16::from_le_bytes([b[56], b[57]]) as usize;
        let at = here.as_ptr() as usize;
        let seg = (1..count)
            .map(|i| 64 + i * 56)
            .find(|p| (u(p + 16)..u(p + 16) + u(p + 32)).contains(&at))
            .unwrap();
        let off = u(seg + 8) + at - u(seg + 16);
        assert!(b[off..off + here.len()] == here[..]);
    }
}
