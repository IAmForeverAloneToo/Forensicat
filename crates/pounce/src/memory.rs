//! What memory a run takes: the level, the tool for a full image, the rules
//! that pick processes, and the reader that turns a memory driver's ranges
//! into one image. Nothing here asks the system for memory: that is in
//! `windows/memory/` and `linux/memory/`, and what those two share around it
//! in `take.rs`.

#[cfg(any(windows, target_os = "linux"))]
pub mod take;

use std::collections::HashMap;
use std::io::{self, Read};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use forensicat_core::targets::{glob_match, path_match, Kind, Select, Target};

/// How much memory work a run does. Each level includes the ones before it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    /// Nothing, the live lists included.
    None,
    /// The live lists: processes, modules, sockets and so on.
    Triage,
    /// Dumps of the processes the target list's rules pick.
    Targeted,
    /// An image of the physical memory.
    Full,
}

impl Level {
    pub fn from_name(n: &str) -> Option<Level> {
        [Level::None, Level::Triage, Level::Targeted, Level::Full]
            .into_iter()
            .find(|l| l.name() == n)
    }
    pub fn name(self) -> &'static str {
        match self {
            Level::None => "none",
            Level::Triage => "triage",
            Level::Targeted => "targeted",
            Level::Full => "full",
        }
    }
    fn of_profile(p: &str) -> Level {
        match p {
            "quick" => Level::Triage,
            "full" => Level::Full,
            _ => Level::Targeted,
        }
    }
}

/// What takes the image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Tool {
    /// go-winpmem: pounce has it load its driver, reads the driver's device
    /// and unloads it.
    WinPmem(PathBuf),
    /// Another program, run with these arguments, `{out}` being where it
    /// writes.
    Own(PathBuf, Vec<String>),
}

impl Tool {
    pub fn path(&self) -> &Path {
        match self {
            Tool::WinPmem(p) | Tool::Own(p, _) => p,
        }
    }
}

/// The memory options as given.
#[derive(Debug, Clone, Default)]
pub struct Asked {
    pub level: Option<Level>,
    pub tool: Option<PathBuf>,
    pub sha256: Option<String>,
    pub args: Option<String>,
    pub lsass: bool,
}

impl Asked {
    /// The first option given, if any: for a run that takes no memory.
    pub fn first(&self) -> Option<&'static str> {
        [
            (self.level.is_some_and(|l| l > Level::Triage), "--memory"),
            (self.tool.is_some(), "--memory-tool"),
            (self.sha256.is_some(), "--memory-tool-sha256"),
            (self.args.is_some(), "--memory-tool-args"),
            (self.lsass, "--lsass"),
        ]
        .into_iter()
        .find(|x| x.0)
        .map(|x| x.1)
    }

    /// The first option given that only a Windows host has a use for.
    pub fn for_windows(&self) -> Option<&'static str> {
        Asked {
            level: None,
            ..self.clone()
        }
        .first()
    }
}

/// What the run will do about memory, settled before it starts.
#[derive(Debug, Clone)]
pub struct Plan {
    pub level: Level,
    /// `flag`, `pounce.toml`, `detected` or `default`.
    pub source: &'static str,
    pub tool: Option<Tool>,
    pub sha256: Option<String>,
    pub notes: Vec<String>,
}

pub fn is_winpmem(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.starts_with("go-winpmem") && n.ends_with(".exe")
}

/// Memory tools a responder may have put beside pounce for which there is no
/// preset: their switches are not published, or not tried yet.
fn is_other_tool(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.ends_with(".exe")
        && ["dumpit", "mrc", "magnetramcapture", "ramcapture", "winpmem"]
            .iter()
            .any(|p| n.starts_with(p))
}

/// Settle the level on Linux, where pounce reads the memory itself.
pub fn plan_linux(a: &Asked, profile: &str) -> Plan {
    Plan {
        level: a.level.unwrap_or(Level::of_profile(profile)),
        source: if a.level.is_some() { "flag" } else { "default" },
        tool: None,
        sha256: None,
        notes: Vec::new(),
    }
}

/// Settle the level and the tool on Windows. `beside` holds the names of the files in
/// pounce's own folder `dir`. A flag wins over a tool found there, and that
/// over the profile.
pub fn plan(a: &Asked, profile: &str, dir: &Path, beside: &[String]) -> Result<Plan, String> {
    if a.tool.is_none() {
        for (given, name) in [
            (a.sha256.is_some(), "--memory-tool-sha256"),
            (a.args.is_some(), "--memory-tool-args"),
        ] {
            if given {
                return Err(format!("{name} goes with --memory-tool"));
            }
        }
    }
    if let Some(h) = &a.sha256 {
        if h.len() != 64 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("--memory-tool-sha256 is 64 hexadecimal digits".into());
        }
    }
    let mut p = Plan {
        level: a.level.unwrap_or(Level::of_profile(profile)),
        source: if a.level.is_some() { "flag" } else { "default" },
        tool: None,
        sha256: a.sha256.as_ref().map(|h| h.to_ascii_lowercase()),
        notes: Vec::new(),
    };
    if let Some(t) = &a.tool {
        if a.level.is_some_and(|l| l < Level::Full) {
            return Err(format!(
                "--memory-tool takes a full image, which --memory {} leaves out",
                p.level.name()
            ));
        }
        if a.level.is_none() {
            p.level = Level::Full;
            p.source = "flag";
        }
        let name = t
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        p.tool = Some(match &a.args {
            Some(args) => {
                let args = split_args(args)?;
                if !args.iter().any(|x| x.contains("{out}")) {
                    return Err(
                        "--memory-tool-args must hold {out}, where the image is written".into(),
                    );
                }
                Tool::Own(t.clone(), args)
            }
            None if is_winpmem(&name) => Tool::WinPmem(t.clone()),
            None => {
                return Err(format!(
                    "{name}: pounce knows go-winpmem's switches only; give this tool's with --memory-tool-args, {{out}} standing for the image's path"
                ))
            }
        });
        return Ok(p);
    }
    if let Some(o) = beside.iter().find(|n| is_other_tool(n)) {
        p.notes.push(format!(
            "{o} is beside pounce but not used: name it with --memory-tool and give its switches with --memory-tool-args"
        ));
    }
    let found: Vec<&String> = beside.iter().filter(|n| is_winpmem(n)).collect();
    match found.as_slice() {
        [] => {}
        [one] => {
            if a.level.is_none() && p.level < Level::Full {
                p.level = Level::Full;
                p.source = "detected";
                p.notes.push(format!(
                    "{one} is beside pounce: taking a full memory image (--memory overrides this)"
                ));
            }
            if p.level == Level::Full {
                p.tool = Some(Tool::WinPmem(dir.join(one)));
            }
        }
        more => p.notes.push(format!(
            "{} copies of go-winpmem are beside pounce, so none is used: name one with --memory-tool",
            more.len()
        )),
    }
    if p.level == Level::Full && p.tool.is_none() && a.level.is_some() {
        return Err(
            "--memory full needs a memory tool: put go-winpmem beside pounce, or name a tool with --memory-tool"
                .into(),
        );
    }
    Ok(p)
}

/// Split arguments at spaces, keeping what is inside double quotes together.
fn split_args(s: &str) -> Result<Vec<String>, String> {
    let (mut out, mut cur, mut quoted, mut any) = (Vec::new(), String::new(), false, false);
    for c in s.chars() {
        match c {
            '"' => {
                quoted = !quoted;
                any = true;
            }
            c if c.is_whitespace() && !quoted => {
                if any {
                    out.push(std::mem::take(&mut cur));
                }
                any = false;
            }
            c => {
                cur.push(c);
                any = true;
            }
        }
    }
    if quoted {
        return Err("--memory-tool-args: a double quote is not closed".into());
    }
    if any {
        out.push(cur);
    }
    Ok(out)
}

/// Why a memory target does not run at this level, if it does not.
pub fn left_out(t: &Target, level: Level, lsass: bool) -> Option<String> {
    match t.kind {
        Kind::Live if level == Level::None => Some("--memory none".into()),
        Kind::MemoryImage if level < Level::Full => Some(format!(
            "memory level {}; --memory full takes it",
            level.name()
        )),
        Kind::ProcessDump if t.select == Some(Select::Lsass) => {
            (!lsass).then(|| "only with --lsass".into())
        }
        Kind::ProcessDump if level < Level::Targeted => Some(format!(
            "memory level {}; --memory targeted takes it",
            level.name()
        )),
        _ => None,
    }
}

// --------------------------------------------------------------- processes

/// A process as the rules see it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Proc {
    pub pid: u32,
    /// When it started, as a FILETIME (Linux: in clock ticks since boot):
    /// with the ID, which process it is.
    pub created: u64,
    pub start_utc: Option<String>,
    pub name: String,
    /// Its program file (`C:\...`, `/...`).
    pub path: Option<String>,
    /// Linux: its file had no name any more when the process was read.
    pub deleted: bool,
    /// Linux: its program file, or its open files with its sockets, could not
    /// be read for want of a right.
    pub path_denied: bool,
    pub sockets_denied: bool,
    /// The public addresses it is connected to.
    pub outside: Vec<String>,
}

/// What the rules ask about a program file.
pub trait Files {
    /// Whether the process's program file is there; `None` when that cannot
    /// be told.
    fn exists(&self, p: &Proc) -> Option<bool>;
    /// Whether it carries a valid signature.
    fn signed(&self, path: &str) -> Result<bool, String>;
}

/// The processes a target's rule picks, each with why.
pub fn pick<'p>(
    t: &Target,
    procs: &'p [Proc],
    lsass: &str,
    files: &dyn Files,
) -> (Vec<(&'p Proc, String)>, Vec<String>) {
    // on Linux a process can name itself what it likes, so its program counts
    // too; and `python*` stands for each version of it
    let named = |p: &Proc| {
        let file = p.path.as_deref().and_then(|p| p.rsplit(['/', '\\']).next());
        t.items
            .iter()
            .any(|i| glob_match(i, &p.name) || file.is_some_and(|f| glob_match(i, f)))
    };
    let inside = |path: &str| {
        let p = path.replace('\\', "/").to_lowercase();
        let p = p.trim_start_matches('/');
        t.items.iter().any(|f| {
            let f = f.to_lowercase();
            path_match(&format!("{}/**", f.trim_start_matches('/')), p)
        })
    };
    let mut notes = Vec::new();
    let mut out = Vec::new();
    for p in procs {
        // on Windows 0 is the idle process and 4 the kernel
        if p.pid == 0 || (cfg!(windows) && p.pid == 4) || p.pid == std::process::id() {
            continue;
        }
        let path = p.path.as_deref().unwrap_or_default();
        let is_lsass = !lsass.is_empty() && path.eq_ignore_ascii_case(lsass);
        let why = match t.select {
            Some(Select::Lsass) => is_lsass.then(|| "asked for with --lsass".to_string()),
            Some(Select::ImageDeleted) => (!path.is_empty() && files.exists(p) == Some(false))
                .then(|| format!("its program file {path} is gone")),
            Some(Select::Unsigned) => {
                if !inside(path) || files.exists(p) == Some(false) {
                    None
                } else {
                    match files.signed(path) {
                        Ok(true) => None,
                        Ok(false) => Some(format!("{path} has no valid signature")),
                        Err(e) => {
                            Some(format!("the signature of {path} could not be checked: {e}"))
                        }
                    }
                }
            }
            Some(Select::InFolder) => inside(path)
                .then(|| format!("its program {path} is in a folder others can write to")),
            Some(Select::OutsideConnection) => (named(p) && !p.outside.is_empty())
                .then(|| format!("connected to {}", p.outside.join(", "))),
            Some(Select::Named) => named(p).then(|| "named by the target list".to_string()),
            _ => None,
        };
        match why {
            Some(_) if is_lsass && t.select != Some(Select::Lsass) => {
                notes.push("lsass.exe is dumped with --lsass only".into())
            }
            Some(w) => out.push((p, w)),
            None => {}
        }
    }
    (out, notes)
}

/// How many processes a target's rule could not judge, because what it goes by
/// could not be read.
pub fn unjudged(t: &Target, procs: &[Proc]) -> usize {
    procs
        .iter()
        .filter(|p| p.pid != std::process::id())
        .filter(|p| match t.select {
            Some(Select::ImageDeleted | Select::InFolder) => p.path_denied,
            Some(Select::OutsideConnection) => p.sockets_denied,
            _ => false,
        })
        .count()
}

/// Whether an address (an IPv6 one may carry `%scope`) is on the public
/// internet: not this host, a private or shared network, or a group.
pub fn public(addr: &str) -> bool {
    let a = addr.split('%').next().unwrap_or_default();
    let v4 = |a: std::net::Ipv4Addr| {
        let o = a.octets();
        !(a.is_unspecified()
            || a.is_loopback()
            || a.is_private()
            || a.is_link_local()
            || o[0] == 0
            || (o[0] == 100 && o[1] & 0xc0 == 64) // shared address space, RFC 6598
            || o[0] >= 224)
    };
    match a.parse::<IpAddr>() {
        Ok(IpAddr::V4(a)) => v4(a),
        Ok(IpAddr::V6(a)) => match a.to_ipv4_mapped() {
            Some(m) => v4(m),
            // 2000::/3 is what IANA has given out as global unicast
            None => a.segments()[0] & 0xe000 == 0x2000,
        },
        Err(_) => false,
    }
}

/// The run's memory work, while it is done.
pub struct Run {
    pub plan: Plan,
    pub procs: Vec<Proc>,
    /// The processes already dumped, and for which target.
    pub dumped: HashMap<(u32, u64), String>,
}

// ------------------------------------------------------------------- image

pub const PAGE: u64 = 4096;

/// Physical memory as a driver gives it.
pub trait Physical {
    /// Read at a physical address; fails when any page cannot be read.
    fn read_at(&mut self, at: u64, buf: &mut [u8]) -> io::Result<usize>;
}

/// Fill `buf` with whole pages from `start` on. One page that cannot be read
/// fails a whole read, so then each is read alone; those that fail are zeros
/// and are added to `lost`, joined where they touch: (start, length).
pub fn read_pages(
    read: &mut dyn FnMut(u64, &mut [u8]) -> bool,
    start: u64,
    buf: &mut [u8],
    page: usize,
    lost: &mut Vec<(u64, u64)>,
) {
    if read(start, buf) {
        return;
    }
    for (i, b) in buf.chunks_mut(page).enumerate() {
        let (at, n) = (start + (i * page) as u64, b.len() as u64);
        if read(at, b) {
            continue;
        }
        b.fill(0);
        match lost.last_mut() {
            Some(l) if l.0 + l.1 == at => l.1 += n,
            _ => lost.push((at, n)),
        }
    }
}

/// One image of the memory ranges, from address 0 to the last range's end:
/// what lies between ranges (device addresses) and every page the driver
/// cannot read are zeros, so an offset in the image is a physical address.
pub struct Image<'d> {
    dev: &'d mut dyn Physical,
    /// (start, length), in order, not overlapping.
    ranges: Vec<(u64, u64)>,
    pos: u64,
    buf: Vec<u8>,
    at: usize,
    /// Ranges inside `ranges` that could not be read, joined where they
    /// touch: (start, length).
    pub unreadable: Vec<(u64, u64)>,
}

impl<'d> Image<'d> {
    const CHUNK: u64 = 1 << 20;

    pub fn new(dev: &'d mut dyn Physical, mut ranges: Vec<(u64, u64)>) -> Result<Self, String> {
        ranges.retain(|r| r.1 > 0);
        ranges.sort();
        let mut end = 0;
        for &(s, n) in &ranges {
            if s % PAGE != 0 || n % PAGE != 0 || s < end {
                return Err(format!(
                    "the driver's memory ranges make no sense: {ranges:x?}"
                ));
            }
            // physical addresses have 52 bits at most
            end = s
                .checked_add(n)
                .filter(|e| *e <= 1 << 52)
                .ok_or_else(|| format!("the driver's memory ranges make no sense: {ranges:x?}"))?;
        }
        if ranges.is_empty() {
            return Err("the driver reports no memory".into());
        }
        Ok(Image {
            dev,
            ranges,
            pos: 0,
            buf: Vec::new(),
            at: 0,
            unreadable: Vec::new(),
        })
    }

    pub fn len(&self) -> u64 {
        self.ranges.last().map(|r| r.0 + r.1).unwrap_or(0)
    }

    /// Bytes of memory in the ranges.
    pub fn memory(&self) -> u64 {
        self.ranges.iter().map(|r| r.1).sum()
    }

    pub fn unreadable_bytes(&self) -> u64 {
        self.unreadable.iter().map(|r| r.1).sum()
    }

    /// Fill the buffer with memory at `pos`, `n` bytes of one range.
    fn fill(&mut self, n: usize) {
        self.buf.clear();
        self.buf.resize(n, 0);
        self.at = 0;
        let start = self.pos;
        let dev = &mut *self.dev;
        read_pages(
            &mut |at, b| matches!(dev.read_at(at, b), Ok(k) if k == b.len()),
            start,
            &mut self.buf,
            PAGE as usize,
            &mut self.unreadable,
        );
    }
}

impl Read for Image<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        if self.at == self.buf.len() {
            let Some(&(s, n)) = self.ranges.iter().find(|r| self.pos < r.0 + r.1) else {
                return Ok(0);
            };
            if self.pos < s {
                let k = (s - self.pos).min(out.len() as u64) as usize;
                out[..k].fill(0);
                self.pos += k as u64;
                return Ok(k);
            }
            self.fill((s + n - self.pos).min(Self::CHUNK) as usize);
        }
        let k = out.len().min(self.buf.len() - self.at);
        out[..k].copy_from_slice(&self.buf[self.at..self.at + k]);
        self.at += k;
        self.pos += k as u64;
        Ok(k)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use forensicat_core::targets;

    fn beside(n: &[&str]) -> Vec<String> {
        n.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn the_level_comes_from_the_flag_the_tool_or_the_profile() {
        let d = Path::new("dir");
        let none = Asked::default();
        let get = |a: &Asked, p: &str, b: &[&str]| plan(a, p, d, &beside(b)).unwrap();
        assert_eq!(get(&none, "quick", &[]).level, Level::Triage);
        assert_eq!(get(&none, "standard", &[]).level, Level::Targeted);
        // the full profile without a tool still runs, and says so later
        let p = get(&none, "full", &[]);
        assert_eq!((p.level, p.tool.is_none()), (Level::Full, true));

        let p = get(&none, "standard", &["Go-WinPmem_amd64_1.0-rc2_signed.exe"]);
        assert_eq!((p.level, p.source), (Level::Full, "detected"));
        assert!(matches!(p.tool, Some(Tool::WinPmem(t)) if t.starts_with("dir")));
        let p = get(&none, "standard", &["go-winpmem_a.exe", "go-winpmem_b.exe"]);
        assert_eq!((p.level, p.notes.len()), (Level::Targeted, 1));
        let p = get(&none, "standard", &["DumpIt.exe", "pounce.exe"]);
        assert_eq!((p.level, p.notes.len()), (Level::Targeted, 1));

        let triage = Asked {
            level: Some(Level::Triage),
            ..Default::default()
        };
        let p = get(&triage, "full", &["go-winpmem_a.exe"]);
        assert_eq!((p.level, p.source, p.tool), (Level::Triage, "flag", None));
    }

    #[test]
    fn a_tool_that_cannot_be_used_is_refused_before_the_run() {
        let bad = |a: Asked| plan(&a, "standard", Path::new("."), &[]).unwrap_err();
        assert!(bad(Asked {
            level: Some(Level::Full),
            ..Default::default()
        })
        .contains("needs a memory tool"));
        let tool = |args: Option<&str>| Asked {
            tool: Some("x/DumpIt.exe".into()),
            args: args.map(str::to_string),
            ..Default::default()
        };
        assert!(bad(tool(None)).contains("--memory-tool-args"));
        assert!(bad(tool(Some("/quiet"))).contains("{out}"));
        assert!(bad(tool(Some("\"{out}"))).contains("not closed"));
        assert!(bad(Asked {
            level: Some(Level::Triage),
            ..tool(Some("{out}"))
        })
        .contains("leaves out"));
        assert!(bad(Asked {
            sha256: Some("12".into()),
            ..tool(Some("{out}"))
        })
        .contains("64"));
        assert!(bad(Asked {
            args: Some("{out}".into()),
            ..Default::default()
        })
        .contains("goes with"));
        let p = plan(
            &tool(Some(r#"/o "{out}.raw"  /q "a b" """#)),
            "quick",
            Path::new("."),
            &[],
        )
        .unwrap();
        assert_eq!((p.level, p.source), (Level::Full, "flag"));
        let Some(Tool::Own(_, args)) = p.tool else {
            panic!("{:?}", p.tool)
        };
        assert_eq!(args, ["/o", "{out}.raw", "/q", "a b", ""]);
    }

    #[test]
    fn public_addresses() {
        for a in ["8.8.8.8", "2606:4700::1111", "::ffff:1.1.1.1", "172.32.0.1"] {
            assert!(public(a), "{a}");
        }
        for a in [
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "127.0.0.1",
            "169.254.1.1",
            "100.64.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
            "::1",
            "::",
            "fe80::1%12",
            "fd00::1",
            "ff02::1",
            "::ffff:10.0.0.1",
            "",
        ] {
            assert!(!public(a), "{a}");
        }
    }

    struct Fake;
    impl Files for Fake {
        fn exists(&self, p: &Proc) -> Option<bool> {
            let p = p.path.as_deref().unwrap();
            if p.starts_with(r"\\") {
                return None;
            }
            Some(!p.contains("gone"))
        }
        fn signed(&self, p: &str) -> Result<bool, String> {
            Ok(p.contains("signed"))
        }
    }

    #[test]
    fn rules_pick_processes() {
        let lsass = r"C:\Windows\System32\lsass.exe";
        let p = |pid, path: &str, outside: &[&str]| Proc {
            pid,
            name: path.rsplit('\\').next().unwrap().into(),
            path: (!path.is_empty()).then(|| path.into()),
            outside: beside(outside),
            ..Default::default()
        };
        let procs = [
            p(4, "", &[]),
            p(10, r"C:\Users\a\AppData\Local\x\evil.exe", &["8.8.8.8"]),
            p(11, r"c:\users\a\signed.exe", &[]),
            p(12, r"C:\Users\a\gone.exe", &[]),
            p(13, r"C:\Windows\System32\WScript.exe", &["1.1.1.1"]),
            p(14, r"C:\Windows\System32\wscript.exe", &[]),
            p(15, lsass, &["1.1.1.1"]),
            p(16, r"C:\Temp\lsass.exe", &[]),
            p(17, r"\\server\share\gone.exe", &[]),
            p(18, r"C:\Program Files\x\y.exe", &[]),
        ];
        let pids = |rule: &str| {
            let t = targets::parse(&format!(
                "targets:\n- {{id: a, phase: memory, scope: host, kind: process_dump, dest: d, {rule}}}"
            ))
            .unwrap();
            let (v, notes) = pick(&t[0], &procs, lsass, &Fake);
            (v.iter().map(|x| x.0.pid).collect::<Vec<_>>(), notes.len())
        };
        assert_eq!(pids("select: image_deleted"), (vec![12], 0));
        assert_eq!(
            pids(r#"select: unsigned, items: ["?:/Users", "?:/Temp"]"#),
            (vec![10, 16], 0)
        );
        assert_eq!(
            pids("select: outside_connection, items: [wscript.exe, lsass.exe]"),
            (vec![13], 1)
        );
        assert_eq!(pids("select: named, items: [y.exe]"), (vec![18], 0));
        assert_eq!(pids("select: lsass"), (vec![15], 0));
    }

    #[test]
    fn rules_pick_processes_on_linux() {
        let p = |pid, name: &str, path: &str, outside: &[&str]| Proc {
            pid,
            name: name.into(),
            path: (!path.is_empty()).then(|| path.into()),
            outside: beside(outside),
            ..Default::default()
        };
        let procs = [
            p(2, "kthreadd", "", &[]),
            p(4, "x", "/tmp/x", &[]),
            p(10, "kworker/u8:2", "/dev/shm/.a/gone", &[]),
            p(11, "worker", "/usr/bin/python3.12", &["8.8.8.8"]),
            p(12, "bash", "/usr/bin/bash", &[]),
            p(13, "a", "/tmpfiles/a", &["8.8.8.8"]),
            p(14, "x", "/memfd:gone", &[]),
        ];
        let pids = |rule: &str| {
            let t = targets::parse(&format!(
                "targets:\n- {{id: a, phase: memory, scope: host, kind: process_dump, dest: d, {rule}}}"
            ))
            .unwrap();
            let (v, notes) = pick(&t[0], &procs, "", &Fake);
            assert!(notes.is_empty(), "{notes:?}");
            v.iter().map(|x| x.0.pid).collect::<Vec<_>>()
        };
        assert_eq!(pids("select: image_deleted"), [10, 14]);
        assert_eq!(
            pids("select: in_folder, items: [/tmp, /dev/shm]"),
            if cfg!(windows) { vec![10] } else { vec![4, 10] }
        );
        assert_eq!(
            pids("select: outside_connection, items: [bash, 'python*']"),
            [11]
        );
        assert_eq!(pids("select: named, items: [bash]"), [12]);
        assert_eq!(pids("select: lsass"), [0u32; 0]);
    }

    #[test]
    fn processes_a_rule_cannot_judge_are_counted() {
        let procs = [
            Proc {
                pid: 10,
                path_denied: true,
                sockets_denied: true,
                ..Default::default()
            },
            Proc {
                pid: 11,
                sockets_denied: true,
                ..Default::default()
            },
            Proc {
                pid: 12,
                ..Default::default()
            },
        ];
        for (rule, n) in [
            ("select: image_deleted", 1),
            ("select: in_folder, items: [/tmp]", 1),
            ("select: outside_connection, items: [bash]", 2),
            ("select: named, items: [bash]", 0),
        ] {
            let t = targets::parse(&format!(
                "targets:\n- {{id: a, phase: memory, scope: host, kind: process_dump, dest: d, {rule}}}"
            ))
            .unwrap();
            assert_eq!(unjudged(&t[0], &procs), n, "{rule}");
        }
    }

    /// Memory whose bytes are its page number, with some pages unreadable.
    struct Mem(Vec<u64>, u64);
    impl Physical for Mem {
        fn read_at(&mut self, at: u64, buf: &mut [u8]) -> io::Result<usize> {
            self.1 += 1;
            let pages = at / PAGE..(at + buf.len() as u64).div_ceil(PAGE);
            if self.0.iter().any(|b| pages.contains(b)) {
                // as a driver may: part of the buffer already written
                buf[0] = 0xEE;
                return Err(io::Error::other("no"));
            }
            for (i, c) in buf.iter_mut().enumerate() {
                *c = ((at + i as u64) / PAGE) as u8 | 0x80;
            }
            Ok(buf.len())
        }
    }

    #[test]
    fn an_image_has_zeros_where_there_is_no_memory_or_no_answer() {
        let mut m = Mem(vec![20, 21, 700], 0);
        let ranges = vec![(600 * PAGE, 200 * PAGE), (PAGE, 99 * PAGE)];
        let mut i = Image::new(&mut m, ranges).unwrap();
        assert_eq!((i.len(), i.memory()), (800 * PAGE, 299 * PAGE));
        let mut got: Vec<u8> = Vec::new();
        // odd sizes, as any reader may ask for
        let mut b = [0u8; 5000];
        loop {
            match i.read(&mut b).unwrap() {
                0 => break,
                n => got.extend(&b[..n]),
            }
        }
        assert_eq!(got.len() as u64, 800 * PAGE);
        for (n, page) in got.chunks(PAGE as usize).enumerate() {
            let there = (1..100).contains(&n) || n >= 600;
            let want = if there && ![20, 21, 700].contains(&n) {
                n as u8 | 0x80
            } else {
                0
            };
            assert!(page.iter().all(|c| *c == want), "page {n}");
        }
        assert_eq!(i.unreadable, [(20 * PAGE, 2 * PAGE), (700 * PAGE, PAGE)]);
        assert_eq!(i.unreadable_bytes(), 3 * PAGE);
    }

    #[test]
    fn ranges_that_make_no_sense_are_refused() {
        for r in [
            vec![],
            vec![(0, 0)],
            vec![(5, PAGE)],
            vec![(0, 2 * PAGE), (PAGE, PAGE)],
            vec![(u64::MAX - 4095, PAGE)],
        ] {
            assert!(Image::new(&mut Mem(vec![], 0), r).is_err());
        }
    }
}
