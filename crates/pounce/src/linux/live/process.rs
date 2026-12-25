//! Processes, what they have open and the program files they have mapped,
//! from `/proc`. Each process is read once, through one handle on its folder,
//! so that no process that takes over its ID in between can mix in.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::Read;
use std::os::fd::OwnedFd;
use std::time::Duration;

use forensicat_core::live::{
    utf8_text, Account, Group, List, Lossy, Module, OpenFile, Parent, ParentStatus, Process, Region,
};
use rustix::fs::{AtFlags, Mode, OFlags};
use serde_json::json;

use super::files::{Files, Place};
use super::guard::Guard;
use crate::linux::source::Ids;
use crate::live::Taken;

/// The most of a command line or an environment that is kept.
const MAX_ARGS: u64 = 1 << 20;
const MAX_MAPS: u64 = 64 << 20;

/// Environment variables that say how a process was started and what was
/// slipped into it, and are not a place for secrets. Of all others only the
/// name is kept, unless the run includes secrets.
const PLAIN_VARIABLES: [&str; 52] = [
    "BASH_ENV",
    "container",
    "CONTAINER_ID",
    "DBUS_SESSION_BUS_ADDRESS",
    "DESKTOP_SESSION",
    "DISPLAY",
    "EDITOR",
    "ENV",
    "GCONV_PATH",
    "HISTCONTROL",
    "HISTFILE",
    "HISTFILESIZE",
    "HISTIGNORE",
    "HISTSIZE",
    "HOME",
    "HOSTNAME",
    "INVOCATION_ID",
    "JOURNAL_STREAM",
    "KUBERNETES_SERVICE_HOST",
    "LANG",
    "LC_ALL",
    "LD_AUDIT",
    "LD_LIBRARY_PATH",
    "LD_PRELOAD",
    "LISTEN_FDS",
    "LISTEN_PID",
    "LOGNAME",
    "MAIL",
    "NOTIFY_SOCKET",
    "OLDPWD",
    "PATH",
    "PERL5LIB",
    "PERL5OPT",
    "PROMPT_COMMAND",
    "PWD",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "RUBYOPT",
    "SHELL",
    "SHLVL",
    "SSH_AUTH_SOCK",
    "SSH_CLIENT",
    "SSH_CONNECTION",
    "SSH_TTY",
    "SUDO_COMMAND",
    "SUDO_GID",
    "SUDO_UID",
    "SUDO_USER",
    "TERM",
    "TZ",
    "USER",
    "XDG_SESSION_ID",
];

/// Why a read failed, as far as it matters here.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Why {
    /// The process has ended, or the file is not there.
    Gone,
    Said(String),
}

type Got<T> = Result<T, Why>;

fn why(e: std::io::Error) -> Why {
    match rustix::io::Errno::from_io_error(&e) {
        Some(rustix::io::Errno::NOENT | rustix::io::Errno::SRCH) => Why::Gone,
        Some(rustix::io::Errno::ACCESS | rustix::io::Errno::PERM) => {
            Why::Said("permission denied".into())
        }
        _ => Why::Said(e.to_string()),
    }
}

/// One thing a process has open.
#[derive(Debug, Clone)]
struct Fd {
    fd: u32,
    to: Vec<u8>,
    access: Option<&'static str>,
    /// For a file without a name: its size.
    deleted: Option<Option<u64>>,
}

/// What `/proc/<pid>` says, as bytes.
#[derive(Debug)]
struct Raw {
    stat: Got<Vec<u8>>,
    status: Vec<u8>,
    cmdline: Got<Vec<u8>>,
    environ: Got<Vec<u8>>,
    exe: Got<(Vec<u8>, bool)>,
    cwd: Got<Vec<u8>>,
    root: Got<Vec<u8>>,
    spaces: Vec<(&'static str, Got<u64>)>,
    cgroup: Vec<u8>,
    login: (Option<u32>, Option<u32>),
    fds: Got<Vec<Fd>>,
    maps: Option<Got<Vec<u8>>>,
}

fn file(dir: &OwnedFd, name: &str, most: u64) -> Got<Vec<u8>> {
    let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK;
    let f: std::fs::File = rustix::fs::openat(dir, name, flags, Mode::empty())
        .map_err(|e| why(e.into()))?
        .into();
    let mut b = Vec::new();
    f.take(most).read_to_end(&mut b).map_err(why)?;
    Ok(b)
}

fn link(dir: &OwnedFd, name: &str) -> Got<Vec<u8>> {
    rustix::fs::readlinkat(dir, name, Vec::new())
        .map(|c| c.into_bytes())
        .map_err(|e| why(e.into()))
}

const DELETED: &[u8] = b" (deleted)";

/// A link's text without the kernel's ` (deleted)`, and whether the file is.
/// A file can have such a name too, so the name is looked up.
fn deleted(dir: &OwnedFd, name: &str, to: Vec<u8>) -> (Vec<u8>, Option<Option<u64>>) {
    let Some(short) = to.strip_suffix(DELETED) else {
        return (to, None);
    };
    let through = rustix::fs::statat(dir, name, AtFlags::empty());
    if let (Ok(a), Ok(b)) = (&through, rustix::fs::lstat(&to[..])) {
        if (a.st_ino, a.st_dev) == (b.st_ino, b.st_dev) {
            return (to, None);
        }
    }
    let size = through.ok().map(|s| s.st_size as u64);
    (short.to_vec(), Some(size))
}

const SPACES: [&str; 4] = ["mnt", "net", "pid", "user"];

/// The number in `net:[4026531840]`.
fn bracketed(b: &[u8]) -> Option<u64> {
    let s = std::str::from_utf8(b).ok()?;
    s.split_once('[')?.1.strip_suffix(']')?.parse().ok()
}

fn read_fds(dir: &OwnedFd) -> Got<Vec<Fd>> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let d = rustix::fs::openat(dir, "fd", flags, Mode::empty()).map_err(|e| why(e.into()))?;
    let mut out = Vec::new();
    for e in rustix::fs::Dir::read_from(&d).map_err(|e| why(e.into()))? {
        let e = e.map_err(|e| why(e.into()))?;
        let Ok(name) = e.file_name().to_str() else {
            continue;
        };
        let Ok(fd) = name.parse::<u32>() else {
            continue;
        };
        let to = match link(&d, name) {
            Ok(to) => to,
            // closed since: nothing to say
            Err(Why::Gone) => continue,
            // root without CAP_SYS_PTRACE may list them and read none
            Err(w) => return Err(w),
        };
        // the link's own permissions are how the file was opened
        let access = rustix::fs::statat(&d, name, AtFlags::SYMLINK_NOFOLLOW)
            .ok()
            .and_then(|s| match s.st_mode & 0o600 {
                0o400 => Some("read"),
                0o200 => Some("write"),
                0o600 => Some("read_write"),
                _ => None,
            });
        let (to, deleted) = deleted(&d, name, to);
        out.push(Fd {
            fd,
            to,
            access,
            deleted,
        });
    }
    out.sort_by_key(|f| f.fd);
    Ok(out)
}

/// `memory`: also what needs the lock of the process's memory map.
fn raw(pid: u32, maps: bool, memory: bool) -> Got<Raw> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let dir = rustix::fs::open(format!("/proc/{pid}"), flags, Mode::empty())
        .map_err(|e| why(e.into()))?;
    let hangs = || Err(Why::Said("not read: reading it did not end".into()));
    let number = |name: &str| -> Option<u32> {
        let b = file(&dir, name, 64).ok()?;
        let n: u32 = std::str::from_utf8(&b).ok()?.trim().parse().ok()?;
        (n != u32::MAX).then_some(n)
    };
    Ok(Raw {
        stat: file(&dir, "stat", 1 << 16),
        status: file(&dir, "status", 1 << 20).unwrap_or_default(),
        cmdline: if memory {
            file(&dir, "cmdline", MAX_ARGS)
        } else {
            hangs()
        },
        environ: if memory {
            file(&dir, "environ", MAX_ARGS)
        } else {
            hangs()
        },
        exe: link(&dir, "exe").map(|to| {
            let (p, d) = deleted(&dir, "exe", to);
            (p, d.is_some())
        }),
        cwd: link(&dir, "cwd"),
        root: link(&dir, "root"),
        spaces: SPACES
            .iter()
            .map(|n| {
                let v = link(&dir, &format!("ns/{n}"))
                    .and_then(|b| bracketed(&b).ok_or(Why::Said("not a number".into())));
                (*n, v)
            })
            .collect(),
        cgroup: file(&dir, "cgroup", 1 << 20).unwrap_or_default(),
        login: (number("loginuid"), number("sessionid")),
        fds: read_fds(&dir),
        maps: maps.then(|| {
            if memory {
                file(&dir, "maps", MAX_MAPS)
            } else {
                hangs()
            }
        }),
    })
}

// --------------------------------------------------------------- parsing

/// The fields of `/proc/<pid>/stat` that are used.
#[derive(Debug, PartialEq, Eq)]
struct Stat {
    name: Vec<u8>,
    state: char,
    parent: u32,
    group: u32,
    terminal: u32,
    flags: u64,
    user_ticks: u64,
    kernel_ticks: u64,
    threads: u32,
    start_ticks: u64,
    pages: u64,
}

/// The name is in parentheses and can hold any byte, parentheses included,
/// so the last one ends it.
fn parse_stat(b: &[u8]) -> Option<Stat> {
    let a = b.iter().position(|c| *c == b'(')?;
    let z = b.iter().rposition(|c| *c == b')')?;
    let rest = std::str::from_utf8(b.get(z + 1..)?).ok()?;
    let f: Vec<&str> = rest.split_ascii_whitespace().collect();
    // f[0] is field 3 of proc_pid_stat(5)
    let n = |i: usize| -> Option<i64> { f.get(i - 3)?.parse().ok() };
    Some(Stat {
        name: b.get(a + 1..z)?.to_vec(),
        state: f.first()?.chars().next()?,
        parent: n(4)? as u32,
        group: n(5)?.max(0) as u32,
        terminal: n(7)? as u32,
        flags: n(9)? as u64,
        user_ticks: n(14)? as u64,
        kernel_ticks: n(15)? as u64,
        threads: n(20)? as u32,
        start_ticks: f.get(22 - 3)?.parse().ok()?,
        pages: n(24)?.max(0) as u64,
    })
}

fn state_name(c: char) -> String {
    match c {
        'R' => "running",
        'S' => "sleeping",
        'D' => "disk_sleep",
        'T' => "stopped",
        't' => "traced",
        'Z' => "zombie",
        'X' | 'x' => "dead",
        'I' => "idle",
        c => return c.to_string(),
    }
    .into()
}

/// The device number of a controlling terminal (Linux' admin-guide/devices.txt).
fn terminal_name(n: u32) -> Option<String> {
    if n == 0 {
        return None;
    }
    let (major, minor) = ((n >> 8) & 0xfff, (n & 0xff) | ((n >> 12) & 0xf_ff00));
    Some(match (major, minor) {
        (136..=143, m) => format!("pts/{}", (major - 136) * 256 + m),
        (4, m) if m < 64 => format!("tty{m}"),
        (4, m) => format!("ttyS{}", m - 64),
        (5, 1) => "console".into(),
        // ttyAMA0, hvc0, ttyUSB0: the kernel has their names
        _ => std::fs::read_to_string(format!("/sys/dev/char/{major}:{minor}/uevent"))
            .ok()
            .and_then(|u| {
                u.lines()
                    .find_map(|l| l.strip_prefix("DEVNAME="))
                    .map(str::to_string)
            })
            .unwrap_or_else(|| format!("{major}:{minor}")),
    })
}

/// The container a control group path names: the 64 hexadecimal digits that
/// Docker, Podman, containerd and CRI-O use, or the name LXC and LXD use.
pub fn container_of(cgroup: &str) -> Option<String> {
    for path in cgroup.lines().filter_map(|l| l.splitn(3, ':').nth(2)) {
        for c in path.rsplit('/') {
            let c = c.strip_suffix(".scope").unwrap_or(c);
            // Podman's monitor of a container is outside it
            if c.contains("conmon") {
                continue;
            }
            if let Some(n) = c.strip_prefix("lxc.payload.") {
                return Some(n.to_string());
            }
            let id = c.rsplit(['-', ':']).next().unwrap_or(c);
            if id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Some(id.to_string());
            }
        }
        if let Some(n) = path.strip_prefix("/lxc/") {
            return n.split('/').next().map(str::to_string);
        }
    }
    None
}

/// Version 2's group, else the one systemd keeps, else the first that is not
/// the root.
fn control_group(cgroup: &str) -> Option<&str> {
    let of = |head: &str| {
        cgroup
            .lines()
            .find_map(|l| l.split_once(':')?.1.strip_prefix(head))
            .filter(|p| *p != "/")
    };
    of(":").or_else(|| of("name=systemd:")).or_else(|| {
        cgroup
            .lines()
            .filter_map(|l| l.splitn(3, ':').nth(2))
            .find(|p| *p != "/")
    })
}

/// A line of `/proc/<pid>/maps`.
struct Mapping {
    start: u64,
    end: u64,
    exec: bool,
    access: String,
    inode: u64,
    path: Vec<u8>,
}

fn parse_map(l: &[u8]) -> Option<Mapping> {
    // address perms offset dev inode, then spaces, then the path to the end
    let mut rest = l;
    let mut word = || {
        let a = rest.iter().position(|c| *c != b' ')?;
        let z = rest[a..]
            .iter()
            .position(|c| *c == b' ')
            .map_or(rest.len(), |i| a + i);
        let w = std::str::from_utf8(&rest[a..z]).ok()?;
        rest = &rest[z..];
        Some(w)
    };
    let (range, perms, _, _, inode) = (word()?, word()?, word()?, word()?, word()?);
    let (a, z) = range.split_once('-')?;
    let hex = |s| u64::from_str_radix(s, 16).ok();
    let (start, end) = (hex(a)?, hex(z).filter(|z| Some(*z) >= hex(a))?);
    let at = rest.iter().position(|c| *c != b' ').unwrap_or(rest.len());
    Some(Mapping {
        start,
        end,
        exec: perms.as_bytes().get(2) == Some(&b'x'),
        access: perms.chars().take(3).collect(),
        inode: inode.parse().ok()?,
        path: rest[at..].to_vec(),
    })
}

/// Memory that can run and has no file, neighbours with the same rights as one.
/// The kernel's own pages, which every process has, are left out.
fn unbacked_code(maps: &[u8]) -> Vec<Region> {
    let mut all: Vec<(Mapping, u64)> = Vec::new();
    for m in maps.split(|c| *c == b'\n').filter_map(parse_map) {
        let own = [
            &b"[vdso]"[..],
            b"[vsyscall]",
            b"[uprobes]",
            b"[sigpage]",
            b"[vectors]",
        ];
        if !m.exec || m.inode != 0 || m.path.starts_with(b"/") || own.contains(&&m.path[..]) {
            continue;
        }
        match all.last_mut() {
            Some((a, end)) if *end == m.start && a.access == m.access && a.path == m.path => {
                *end = m.end;
            }
            _ => {
                let end = m.end;
                all.push((m, end));
            }
        }
    }
    all.into_iter()
        .map(|(m, end)| Region {
            base: format!("{:#x}", m.start),
            size_bytes: end - m.start,
            access: m.access,
            name: (!m.path.is_empty()).then(|| String::from_utf8_lossy(&m.path).into_owned()),
        })
        .collect()
}

/// Splits a process's arguments: the whole as one text, and each when the
/// text alone would not show where they end.
fn arguments(b: &[u8], lossy: &mut Lossy) -> (Option<String>, Vec<String>) {
    let end = b.iter().rposition(|c| *c != 0).map_or(0, |i| i + 1);
    let b = &b[..end];
    if b.is_empty() {
        return (None, Vec::new());
    }
    let joined: Vec<u8> = b.iter().map(|c| if *c == 0 { b' ' } else { *c }).collect();
    let line = utf8_text(&joined, "command_line", lossy);
    let parts: Vec<&[u8]> = b.split(|c| *c == 0).collect();
    let unclear = |p: &&[u8]| p.is_empty() || p.iter().any(u8::is_ascii_whitespace);
    // one part only is a process that wrote its own title, or a plain name
    let args = if parts.len() > 1 && parts.iter().any(unclear) {
        parts
            .iter()
            .map(|p| String::from_utf8_lossy(p).into_owned())
            .collect()
    } else {
        Vec::new()
    };
    (Some(line), args)
}

/// Splits an environment into what is kept and the names of the rest.
fn environment(b: &[u8], all: bool, lossy: &mut Lossy) -> (BTreeMap<String, String>, Vec<String>) {
    let mut kept = BTreeMap::new();
    let mut names = BTreeSet::new();
    for v in b.split(|c| *c == 0).filter(|v| !v.is_empty()) {
        // a process can write anything there: without a = it is not a
        // variable, and could be a piece of one
        let Some(i) = v.iter().position(|c| *c == b'=') else {
            continue;
        };
        let name = String::from_utf8_lossy(&v[..i]).into_owned();
        if all || PLAIN_VARIABLES.contains(&name.as_str()) {
            let field = format!("environment.{name}");
            kept.entry(name)
                .or_insert_with(|| utf8_text(&v[i + 1..], &field, lossy));
        } else {
            names.insert(name);
        }
    }
    (kept, names.into_iter().collect())
}

// ------------------------------------------------------------------ lists

/// What other lists need to know about a process.
#[derive(Debug, Clone, Default)]
pub struct Known {
    pub name: String,
    pub start_utc: Option<String>,
    pub start_ticks: u64,
    pub net: Option<u64>,
    pub parent: u32,
    pub container: Option<String>,
    /// Its arguments, for finding a container's monitor.
    pub command: Vec<Vec<u8>>,
}

/// Everything one pass over `/proc` gave.
#[derive(Default)]
pub struct Pass {
    pub processes: Taken<Process>,
    pub open_files: Taken<OpenFile>,
    pub modules: Taken<Module>,
    pub known: BTreeMap<u32, Known>,
    /// Socket number to the processes that hold it, the oldest first.
    pub sockets: HashMap<u64, Vec<u32>>,
    /// BPF program ID to the processes that hold it.
    pub bpf: BTreeMap<u32, BTreeSet<u32>>,
    /// Processes whose open files this user may not see.
    pub unseen: u32,
}

/// When things happened, from counts of clock ticks since the start.
#[derive(Clone, Copy)]
pub struct Clock {
    boot_ns: i128,
    ticks: u64,
}

impl Clock {
    pub fn now() -> Clock {
        use rustix::time::{clock_gettime, ClockId, Timespec};
        let ns = |t: Timespec| i128::from(t.tv_sec) * 1_000_000_000 + i128::from(t.tv_nsec);
        Clock {
            boot_ns: ns(clock_gettime(ClockId::Realtime)) - ns(clock_gettime(ClockId::Boottime)),
            ticks: rustix::param::clock_ticks_per_second().max(1),
        }
    }

    fn at(self, after_boot_ns: i128, digits: usize) -> Option<String> {
        let t = jiff::Timestamp::from_nanosecond(self.boot_ns + after_boot_ns).ok()?;
        Some(format!("{t:.digits$}"))
    }

    /// `ticks` after the start. A tick is a hundredth of a second.
    pub fn ticks_utc(self, ticks: u64) -> Option<String> {
        self.at(
            i128::from(ticks) * 1_000_000_000 / i128::from(self.ticks),
            2,
        )
    }

    pub fn ns_utc(self, ns: u64) -> Option<String> {
        self.at(i128::from(ns), 6)
    }

    pub fn boot_utc(self) -> Option<String> {
        self.at(0, 2)
    }

    fn ms(self, ticks: u64) -> u64 {
        ticks.saturating_mul(1000) / self.ticks
    }
}

pub fn pids() -> Result<Vec<u32>, String> {
    let rd = std::fs::read_dir("/proc").map_err(|e| format!("could not list /proc: {e}"))?;
    let mut v: Vec<u32> = rd
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.parse().ok())
        .collect();
    v.sort_unstable();
    Ok(v)
}

/// One value of `/proc/<pid>/status`.
fn status_value<'b>(status: &'b str, key: &str) -> Option<&'b str> {
    status
        .lines()
        .find_map(|l| l.strip_prefix(key)?.strip_prefix(':'))
        .map(str::trim)
}

pub struct Wanted {
    pub modules: bool,
    /// Keep every environment variable's value.
    pub secrets: bool,
}

pub fn read(ids: &Ids, clock: Clock, want: &Wanted, files: &mut Files) -> Result<Pass, String> {
    let mut p = Pass::default();
    let mut guard = Guard::new(Duration::from_secs(5), 16);
    let page = rustix::param::page_size() as u64;
    let own_mnt = own_space("mnt");
    let modules = want.modules;
    for pid in pids()? {
        let hung = guard.hung;
        let mut r = guard.run(move || raw(pid, modules, true));
        if guard.hung > hung {
            p.processes.problem(
                json!({ "pid": pid }),
                "reading its command line, environment or open files did not end; the rest was read",
            );
            r = guard.run(move || raw(pid, modules, false));
        }
        let r = match r {
            Ok(Ok(r)) => r,
            Ok(Err(Why::Gone)) => {
                p.processes
                    .problem(json!({ "pid": pid }), "ended before it was read");
                p.processes.expected += 1;
                continue;
            }
            Ok(Err(Why::Said(e))) | Err(e) => {
                p.processes.problem(json!({ "pid": pid }), &e);
                continue;
            }
        };
        let stat = match &r.stat {
            Ok(b) => parse_stat(b),
            Err(_) => None,
        };
        let Some(stat) = stat else {
            p.processes
                .problem(json!({ "pid": pid }), "ended before it was read");
            p.processes.expected += 1;
            continue;
        };
        one(&mut p, pid, stat, r, ids, clock, want, page, own_mnt, files);
    }
    // parents, now that every process is known
    for q in &mut p.processes.rows {
        let Some(parent) = &mut q.parent else {
            continue;
        };
        match p.known.get(&parent.pid) {
            None => parent.status = ParentStatus::Exited,
            Some(k) if k.start_ticks <= p.known[&q.pid].start_ticks => {
                parent.status = ParentStatus::Running;
                parent.name = Some(k.name.clone());
                parent.start_utc = k.start_utc.clone();
            }
            Some(_) => parent.status = ParentStatus::IdReused,
        }
    }
    for v in p.sockets.values_mut() {
        v.sort_by_key(|x| (p.known.get(x).map_or(u64::MAX, |k| k.start_ticks), *x));
        v.dedup();
    }
    Ok(p)
}

/// The number of one of pounce's own namespaces.
pub fn own_space(name: &str) -> Option<u64> {
    let to = std::fs::read_link(format!("/proc/self/ns/{name}")).ok()?;
    bracketed(to.as_os_str().as_encoded_bytes())
}

#[allow(clippy::too_many_arguments)]
fn one(
    p: &mut Pass,
    pid: u32,
    stat: Stat,
    r: Raw,
    ids: &Ids,
    clock: Clock,
    want: &Wanted,
    page: u64,
    own_mnt: Option<u64>,
    files: &mut Files,
) {
    /// `PF_KTHREAD` of the kernel's include/linux/sched.h.
    const KERNEL_THREAD: u64 = 0x20_0000;
    let mut lossy = Lossy::new();
    let status = String::from_utf8_lossy(&r.status);
    let value = |k: &str| status_value(&status, k);
    let kernel = stat.flags & KERNEL_THREAD != 0;
    let zombie = matches!(stat.state, 'Z' | 'X' | 'x');
    // neither a kernel thread nor a zombie has memory, files or a program
    let program = !kernel && !zombie;
    let cgroup = String::from_utf8_lossy(&r.cgroup);
    let container = container_of(&cgroup);
    let mut q = Process {
        pid,
        name: utf8_text(&stat.name, "name", &mut lossy),
        start_utc: clock.ticks_utc(stat.start_ticks),
        parent: (stat.parent != 0).then_some(Parent {
            pid: stat.parent,
            status: ParentStatus::Unknown,
            name: None,
            start_utc: None,
        }),
        session_id: r.login.1,
        threads: Some(stat.threads),
        cpu_user_ms: Some(clock.ms(stat.user_ticks)),
        cpu_kernel_ms: Some(clock.ms(stat.kernel_ticks)),
        memory_bytes: Some(stat.pages * page),
        state: Some(state_name(stat.state)),
        kernel_thread: kernel.then_some(true),
        process_group: (stat.group != 0).then_some(stat.group),
        terminal: terminal_name(stat.terminal),
        ..Process::default()
    };
    let uids: Vec<u32> = value("Uid")
        .unwrap_or_default()
        .split_whitespace()
        .filter_map(|x| x.parse().ok())
        .collect();
    // in a container the number is that container's account, not the host's,
    // unless pounce runs in the same one
    let mnt = r.spaces.iter().find(|(n, _)| *n == "mnt");
    let named = container.is_none()
        || mnt.is_some_and(|(_, v)| v.as_ref().ok().copied() == own_mnt && own_mnt.is_some());
    let account = |uid: u32| Account {
        uid: Some(uid),
        name: ids.users.get(&uid).filter(|_| named).cloned(),
        sid: None,
    };
    match uids[..] {
        [real, effective, ..] => {
            q.user = Some(account(effective));
            q.real_user = (real != effective).then(|| account(real));
        }
        _ => {
            q.unread.insert("user".into(), "not in its status".into());
        }
    }
    q.login_user = r.login.0.map(|u| Account {
        uid: Some(u),
        name: ids.users.get(&u).cloned(),
        sid: None,
    });
    q.group = value("Gid")
        .and_then(|v| v.split_whitespace().nth(1)?.parse().ok())
        .map(|gid| Group {
            gid,
            name: ids.groups.get(&gid).filter(|_| named).cloned(),
        });
    q.capabilities = value("CapEff")
        .and_then(|v| u64::from_str_radix(v, 16).ok())
        .map(|v| format!("{v:#x}"));
    q.traced_by = value("TracerPid")
        .and_then(|v| v.parse().ok())
        .filter(|t| *t != 0);
    q.namespace_pid = value("NSpid")
        .and_then(|v| v.split_whitespace().last()?.parse().ok())
        .filter(|n| *n != pid);
    q.container_id = container;
    q.control_group = control_group(&cgroup).map(str::to_string);

    let mut unread = |field: &str, w: Why| {
        if let (Why::Said(m), true) = (w, program) {
            q.unread.insert(field.into(), m);
        }
    };
    let mut spaces = BTreeMap::new();
    for (n, v) in r.spaces {
        match v {
            Ok(v) => {
                spaces.insert(n.to_string(), v);
            }
            Err(w) => unread("namespaces", w),
        }
    }
    let mnt = spaces.get("mnt").copied();
    let foreign = mnt.filter(|m| Some(*m) != own_mnt);
    let exe = match r.exe {
        Ok(v) => Some(v),
        Err(w) => {
            unread("image_path", w);
            None
        }
    };
    let cwd = r.cwd.map_err(|w| unread("working_directory", w)).ok();
    let root = r.root.map_err(|w| unread("root_directory", w)).ok();
    let cmdline = r.cmdline.map_err(|w| unread("command_line", w)).ok();
    let environ = r.environ.map_err(|w| unread("environment", w)).ok();
    let fds = match r.fds {
        Ok(v) => v,
        Err(w) => {
            if program && w != Why::Gone {
                p.unseen += 1;
            }
            unread("handles", w);
            Vec::new()
        }
    };
    let maps = match r.maps {
        Some(Ok(v)) => v,
        Some(Err(w)) => {
            if let (Why::Said(m), true) = (w, program) {
                p.modules.problem(json!({ "pid": pid }), &m);
                p.modules.expected += usize::from(!crate::linux::is_root());
            }
            Vec::new()
        }
        None => Vec::new(),
    };
    q.unbacked_code = unbacked_code(&maps);
    q.namespaces = spaces;
    q.working_directory = cwd.map(|b| utf8_text(&b, "working_directory", &mut lossy));
    q.root_directory = root
        .filter(|b| b != b"/")
        .map(|b| utf8_text(&b, "root_directory", &mut lossy));
    let mut command = Vec::new();
    if let Some(b) = cmdline {
        if b.len() as u64 == MAX_ARGS {
            q.unread
                .insert("command_line".into(), "only its first MiB was read".into());
        }
        command = b.split(|c| *c == 0).map(<[u8]>::to_vec).collect();
        (q.command_line, q.arguments) = arguments(&b, &mut lossy);
    }
    if let Some(b) = environ {
        if b.len() as u64 == MAX_ARGS {
            q.unread
                .insert("environment".into(), "only its first MiB was read".into());
        }
        (q.environment, q.environment_withheld) = environment(&b, want.secrets, &mut lossy);
    }
    if let Some((path, gone)) = exe {
        q.image_path = Some(utf8_text(&path, "image_path", &mut lossy));
        q.image_deleted = gone.then_some(true);
        let deleted = gone.then(|| {
            let shown = [&path[..], DELETED].concat();
            maps.split(|c| *c == b'\n')
                .filter_map(parse_map)
                .find(|m| m.inode != 0 && unescape_newline(&m.path) == shown)
                // not in its map: a number that is only this process's
                .map_or(u64::MAX - u64::from(pid), |m| m.inode)
        });
        let place = Place {
            path,
            space: foreign,
            deleted,
        };
        files.name(&place, format!("/proc/{pid}/exe"), List::Process);
        files.exes.push((pid, place));
    }
    if program && !q.unread.contains_key("handles") {
        q.handles = Some(fds.len() as u32);
    }

    let known = Known {
        name: q.name.clone(),
        start_utc: q.start_utc.clone(),
        start_ticks: stat.start_ticks,
        net: q.namespaces.get("net").copied(),
        parent: stat.parent,
        container: q.container_id.clone(),
        command,
    };
    for f in fds {
        let (kind, inode) = fd_kind(&f.to);
        if let (Some(i), "socket") = (inode, kind.as_str()) {
            p.sockets.entry(i).or_default().push(pid);
        }
        if f.to == b"anon_inode:bpf-prog" {
            if let Some(id) = bpf_id(pid, f.fd) {
                p.bpf.entry(id).or_default().insert(pid);
            }
        }
        let mut lossy = Lossy::new();
        p.open_files.rows.push(OpenFile {
            pid,
            process_name: Some(known.name.clone()),
            process_start_utc: known.start_utc.clone(),
            fd: f.fd,
            kind,
            path: utf8_text(&f.to, "path", &mut lossy),
            access: f.access.map(str::to_string),
            deleted: f.deleted.is_some().then_some(true),
            inode,
            size_bytes: f.deleted.flatten(),
            lossy,
            ..OpenFile::default()
        });
    }
    modules(p, pid, &known, foreign, &maps, files);
    q.lossy = lossy;
    p.known.insert(pid, known);
    p.processes.rows.push(q);
}

/// The kind of thing a descriptor's link text names, and a socket's or
/// pipe's number.
fn fd_kind(to: &[u8]) -> (String, Option<u64>) {
    if to.starts_with(b"/memfd:") {
        return ("memory".into(), None);
    }
    if to.starts_with(b"/") {
        return ("file".into(), None);
    }
    match to.iter().position(|c| *c == b':') {
        Some(i) => {
            let word = String::from_utf8_lossy(&to[..i]).into_owned();
            let word = if word == "anon_inode" {
                "kernel".into()
            } else {
                word
            };
            (word, bracketed(&to[i + 1..]))
        }
        None => ("file".into(), None),
    }
}

/// `prog_id` of a BPF program's descriptor.
fn bpf_id(pid: u32, fd: u32) -> Option<u32> {
    let t = std::fs::read_to_string(format!("/proc/{pid}/fdinfo/{fd}")).ok()?;
    status_value(&t, "prog_id")?.parse().ok()
}

fn modules(
    p: &mut Pass,
    pid: u32,
    known: &Known,
    foreign: Option<u64>,
    maps: &[u8],
    files: &mut Files,
) {
    /// One file's mappings: the lowest address, the bytes, and one mapping.
    struct Seen {
        base: u64,
        bytes: u64,
        exec: bool,
        one: (u64, u64),
    }
    let mut seen: BTreeMap<(u64, Vec<u8>), Seen> = BTreeMap::new();
    for m in maps.split(|c| *c == b'\n').filter_map(parse_map) {
        if m.inode == 0 || !m.path.starts_with(b"/") {
            continue;
        }
        let s = seen.entry((m.inode, m.path)).or_insert(Seen {
            base: m.start,
            bytes: 0,
            exec: false,
            one: (m.start, m.end),
        });
        s.base = s.base.min(m.start);
        s.bytes += m.end - m.start;
        s.exec |= m.exec;
    }
    for ((inode, path), s) in seen.into_iter().filter(|(_, s)| s.exec) {
        // the kernel writes a line break in a name as \012
        let mut path = unescape_newline(&path);
        let gone = path.ends_with(DELETED);
        if gone {
            path.truncate(path.len() - DELETED.len());
        }
        let mut lossy = Lossy::new();
        let how = if gone {
            format!("/proc/{pid}/map_files/{:x}-{:x}", s.one.0, s.one.1)
        } else {
            String::new()
        };
        let place = Place {
            path,
            space: foreign,
            deleted: gone.then_some(inode),
        };
        let text = utf8_text(&place.path, "path", &mut lossy);
        let how = if how.is_empty() {
            files.through(&place, pid)
        } else {
            how.into()
        };
        files.name(&place, how, List::Module);
        p.modules.rows.push(Module {
            pid,
            process_name: Some(known.name.clone()),
            process_start_utc: known.start_utc.clone(),
            path: text,
            base: format!("{:#x}", s.base),
            size_bytes: s.bytes,
            deleted: gone.then_some(true),
            lossy,
            ..Module::default()
        });
    }
}

fn unescape_newline(b: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i..].starts_with(b"\\012") {
            out.push(b'\n');
            i += 4;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    out
}

/// Sockets opened since the pass: look again for the numbers in `missing`.
pub fn find_sockets(p: &mut Pass, missing: &BTreeSet<u64>) {
    let mut guard = Guard::new(Duration::from_secs(5), 4);
    for pid in p.known.keys().copied().collect::<Vec<_>>() {
        let fds = guard.run(move || {
            let mut v = Vec::new();
            let Ok(rd) = std::fs::read_dir(format!("/proc/{pid}/fd")) else {
                return v;
            };
            for e in rd.flatten() {
                if let Ok(to) = std::fs::read_link(e.path()) {
                    if let Some(i) = to
                        .as_os_str()
                        .as_encoded_bytes()
                        .strip_prefix(b"socket:")
                        .and_then(bracketed)
                    {
                        v.push(i);
                    }
                }
            }
            v
        });
        for i in fds.unwrap_or_default() {
            if missing.contains(&i) {
                let v = p.sockets.entry(i).or_default();
                if !v.contains(&pid) {
                    v.push(pid);
                }
            }
        }
    }
}

/// What `fuzz.rs` gives random bytes to.
#[cfg(fuzzing)]
pub fn fuzz(b: &[u8]) {
    let mut lossy = Lossy::new();
    let text = String::from_utf8_lossy(b);
    parse_stat(b);
    unbacked_code(b);
    arguments(b, &mut lossy);
    environment(b, false, &mut lossy);
    (container_of(&text), control_group(&text));
    fd_kind(b);
    status_value(&text, "Uid");
    unescape_newline(b);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stat_line_with_an_awkward_name() {
        let b = b"42 (a) b (\n) S 1 40 39 34817 40 4194560 1 2 3 4 150 25 0 0 20 0 7 0 123456 9999 321 18446744073709551615 0 0";
        let s = parse_stat(b).unwrap();
        assert_eq!(s.name, b"a) b (\n");
        assert_eq!((s.state, s.parent, s.group), ('S', 1, 40));
        assert_eq!((s.user_ticks, s.kernel_ticks, s.threads), (150, 25, 7));
        assert_eq!((s.start_ticks, s.pages), (123456, 321));
        assert_eq!(terminal_name(s.terminal).as_deref(), Some("pts/1"));
        assert_eq!(parse_stat(b"42 (x"), None);
        assert_eq!(terminal_name(0), None);
        assert_eq!(terminal_name(0x401).as_deref(), Some("tty1"));
        assert_eq!(terminal_name(0x440).as_deref(), Some("ttyS0"));
        assert_eq!(terminal_name(0xfff01).as_deref(), Some("4095:1"));
        // minor 300 of major 136 is split over the number
        assert_eq!(
            terminal_name((136 << 8) | (300 & 0xff) | ((300 & 0xff00) << 12)).as_deref(),
            Some("pts/300")
        );
    }

    #[test]
    fn containers_in_control_groups() {
        let id = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        for path in [
            format!("0::/system.slice/docker-{id}.scope"),
            format!("0::/docker/{id}"),
            format!("0::/docker/{id}/init.scope"),
            format!("0::/user.slice/user-1000.slice/user@1000.service/user.slice/libpod-{id}.scope/container"),
            format!("0::/kubepods.slice/kubepods-besteffort.slice/kubepods-besteffort-pod1.slice/cri-containerd-{id}.scope"),
            format!("12:pids:/kubepods/besteffort/pod1/{id}\n1:name=systemd:/x"),
            format!("0::/system.slice/containerd.service/kubepods-burstable-pod2.slice:cri-containerd:{id}"),
        ] {
            assert_eq!(container_of(&path).as_deref(), Some(id), "{path}");
        }
        assert_eq!(
            container_of("0::/lxc.payload.web/system.slice/ssh.service").as_deref(),
            Some("web")
        );
        assert_eq!(container_of("3:cpu:/lxc/web/init").as_deref(), Some("web"));
        assert_eq!(
            container_of(&format!("0::/machine.slice/libpod-conmon-{id}.scope")),
            None
        );
        assert_eq!(container_of("0::/system.slice/ssh.service"), None);
        assert_eq!(
            control_group("0::/system.slice/ssh.service\n"),
            Some("/system.slice/ssh.service")
        );
        assert_eq!(
            control_group("4:pids:/a\n1:name=systemd:/b\n0::/\n"),
            Some("/b")
        );
        assert_eq!(control_group("4:pids:/a\n0::/\n"), Some("/a"));
        assert_eq!(control_group("0::/\n"), None);
    }

    #[test]
    fn arguments_and_environment() {
        let mut l = Lossy::new();
        assert_eq!(
            arguments(b"sshd: ann@pts/0\0\0\0", &mut l),
            (Some("sshd: ann@pts/0".into()), vec![])
        );
        assert_eq!(
            arguments(b"ls\0-l\0", &mut l),
            (Some("ls -l".into()), vec![])
        );
        let (line, args) = arguments(b"sh\0-c\0echo  a\0\0", &mut l);
        // empty arguments at the end cannot be told from padding
        assert_eq!(line.as_deref(), Some("sh -c echo  a"));
        assert_eq!(args, ["sh", "-c", "echo  a"]);
        assert!(l.is_empty());
        assert_eq!(arguments(b"\0", &mut l), (None, vec![]));
        arguments(b"\xffx", &mut l);
        assert_eq!(l["command_line"], "ff78");

        let e = b"PATH=/bin\0AWS_SECRET_ACCESS_KEY=hush\0LD_PRELOAD=/tmp/x.so\0hush2\0http_proxy=u:hush@h\0PATH=/x\0";
        let mut l = Lossy::new();
        let (kept, names) = environment(e, false, &mut l);
        assert_eq!(kept["LD_PRELOAD"], "/tmp/x.so");
        assert_eq!(kept["PATH"], "/bin");
        assert_eq!(names, ["AWS_SECRET_ACCESS_KEY", "http_proxy"]);
        assert!(!format!("{kept:?}{names:?}").contains("hush"));
        let (kept, names) = environment(e, true, &mut l);
        assert_eq!(kept["AWS_SECRET_ACCESS_KEY"], "hush");
        assert!(names.is_empty());
    }

    #[test]
    fn mappings() {
        let m = parse_map(b"7f0a1000-7f0a3000 r-xp 00001000 fe:01 1234                       /usr/lib/a b.so (deleted)").unwrap();
        assert_eq!(
            (m.start, m.end, m.exec, m.inode),
            (0x7f0a1000, 0x7f0a3000, true, 1234)
        );
        assert_eq!(m.path, b"/usr/lib/a b.so (deleted)");
        let m = parse_map(b"7ffd000-7ffe000 rw-p 00000000 00:00 0 ").unwrap();
        assert!(!m.exec && m.path.is_empty());
        // found by the fuzzing: it ends before it starts
        assert!(unbacked_code(b"2000-1000 rwxp 00000000 00:00 0 ").is_empty());
        let code = unbacked_code(
            b"1000-2000 rwxp 00000000 00:00 0 \n2000-3000 rwxp 00000000 00:00 0 \n3000-4000 r-xp 00000000 00:00 0 [heap]\n\
              5000-6000 rw-p 00000000 00:00 0 \n6000-7000 r-xp 00000000 fe:01 9 /bin/x\n8000-9000 r-xp 00000000 00:00 0 [vdso]\n",
        );
        let shown: Vec<_> = code
            .iter()
            .map(|r| {
                (
                    r.base.as_str(),
                    r.size_bytes,
                    r.access.as_str(),
                    r.name.as_deref(),
                )
            })
            .collect();
        assert_eq!(
            shown,
            [
                ("0x1000", 0x2000, "rwx", None),
                ("0x3000", 0x1000, "r-x", Some("[heap]"))
            ]
        );
        assert_eq!(unescape_newline(b"/a\\012b"), b"/a\nb");
    }

    #[test]
    fn kinds_of_descriptors() {
        let k = |s: &str| fd_kind(s.as_bytes());
        assert_eq!(k("/etc/passwd"), ("file".into(), None));
        assert_eq!(k("/memfd:x"), ("memory".into(), None));
        assert_eq!(k("socket:[77]"), ("socket".into(), Some(77)));
        assert_eq!(k("pipe:[78]"), ("pipe".into(), Some(78)));
        assert_eq!(k("anon_inode:[eventpoll]"), ("kernel".into(), None));
        assert_eq!(k("anon_inode:bpf-prog"), ("kernel".into(), None));
        assert_eq!(k("net:[4026531840]"), ("net".into(), Some(4026531840)));
    }
}
