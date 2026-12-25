//! What is loaded in the kernel: its modules, and BPF programs.

use std::collections::{BTreeMap, BTreeSet};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;

use forensicat_core::live::{Account, BpfProgram, KernelModule, List};

use super::files::Files;
use super::process::Clock;
use crate::linux::source::{self, Ids};
use crate::live::Taken;

/// A module's name as the kernel has it: file names can have `-` for `_`.
fn module_name(file: &str) -> Option<String> {
    let stem = [".ko", ".ko.gz", ".ko.xz", ".ko.zst"]
        .iter()
        .find_map(|e| file.strip_suffix(e))?;
    Some(stem.replace('-', "_"))
}

/// Module name to file, for the running kernel: what `modules.dep` says, as
/// `modprobe` does, then any other file in the folder.
fn module_files(dir: &Path) -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    let mut add = |p: &Path| {
        let name = p.file_name().and_then(|n| module_name(n.to_str()?));
        if let (Some(n), Some(p)) = (name, p.to_str()) {
            m.entry(n).or_insert_with(|| p.to_string());
        }
    };
    let dep = source::read_text(dir.join("modules.dep")).unwrap_or_default();
    for l in dep.lines() {
        if let Some((p, _)) = l.split_once(':') {
            let p = dir.join(p);
            if p.exists() {
                add(&p);
            }
        }
    }
    let mut todo = vec![dir.to_path_buf()];
    while let Some(d) = todo.pop() {
        for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
            // `build` and `source` are links to the kernel's sources
            match e.file_type() {
                Ok(t) if t.is_dir() => todo.push(e.path()),
                Ok(t) if t.is_file() => add(&e.path()),
                _ => {}
            }
        }
    }
    m
}

/// `/proc/modules`, newest first, as records without their files.
fn parse_modules(text: &str) -> Vec<KernelModule> {
    let lines: Vec<&str> = text.lines().filter(|l| !l.is_empty()).collect();
    let n = lines.len() as u32;
    lines
        .iter()
        .enumerate()
        .filter_map(|(i, l)| {
            // name size references users state address (taint)
            let f: Vec<&str> = l.split_ascii_whitespace().collect();
            Some(KernelModule {
                name: f.first()?.to_string(),
                size_bytes: f.get(1)?.parse().ok()?,
                load_order: Some(n - 1 - i as u32),
                used_by: f
                    .get(3)
                    .map(|u| {
                        u.split(',')
                            .filter(|u| !u.is_empty() && *u != "-")
                            .map(str::to_string)
                            .collect()
                    })
                    .unwrap_or_default(),
                state: f.get(4).map(|s| s.to_lowercase()),
                // zeros are what users who may not see it get
                base: f
                    .get(5)
                    .filter(|a| !a.trim_start_matches(['0', 'x']).is_empty())
                    .map(|a| format!("0x{}", a.trim_start_matches("0x").trim_start_matches('0'))),
                taint: f
                    .get(6)
                    .map(|t| t.trim_matches(['(', ')']).to_string())
                    .filter(|t| !t.is_empty()),
                ..KernelModule::default()
            })
        })
        .collect()
}

/// `None` when the kernel cannot load modules.
pub fn modules() -> Result<Option<Taken<KernelModule>>, String> {
    let text = match std::fs::read_to_string("/proc/modules") {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("/proc/modules: {e}")),
    };
    let mut t = Taken {
        rows: parse_modules(&text),
        ..Taken::default()
    };
    let listed: BTreeSet<String> = t.rows.iter().map(|m| m.name.clone()).collect();
    for e in std::fs::read_dir("/sys/module")
        .into_iter()
        .flatten()
        .flatten()
    {
        // only a module that was loaded has a state; built-in code has not
        let at = e.path();
        let Ok(state) = std::fs::read_to_string(at.join("initstate")) else {
            continue;
        };
        let name = e.file_name().to_string_lossy().into_owned();
        if listed.contains(&name) {
            continue;
        }
        // loaded or removed between the two reads
        let again = std::fs::read_to_string("/proc/modules").unwrap_or_default();
        if parse_modules(&again).iter().any(|m| m.name == name) || !at.exists() {
            continue;
        }
        t.rows.push(KernelModule {
            name,
            size_bytes: std::fs::read_to_string(at.join("coresize"))
                .ok()
                .and_then(|s| s.trim().parse().ok())
                .unwrap_or(0),
            state: Some(state.trim().to_string()),
            listed: Some(false),
            ..KernelModule::default()
        });
    }
    for m in &mut t.rows {
        let at = Path::new("/sys/module").join(&m.name);
        m.source_version = std::fs::read_to_string(at.join("srcversion"))
            .ok()
            .map(|s| s.trim().to_string());
    }
    Ok(Some(t))
}

/// The file each module would be loaded from. One that was loaded from
/// elsewhere has none.
pub fn module_paths(t: &mut Taken<KernelModule>, files: &mut Files) {
    let release = rustix::system::uname()
        .release()
        .to_string_lossy()
        .into_owned();
    let of = module_files(&Path::new("/lib/modules").join(release));
    for m in &mut t.rows {
        let Some(p) = of.get(&m.name) else { continue };
        m.path = Some(p.clone());
        match files.host_file(p, List::KernelModule) {
            Ok(h) => m.image_sha256 = Some(h),
            Err(e) => {
                m.unread.insert("image_sha256".into(), e);
            }
        }
    }
}

// -------------------------------------------------------------------- BPF

/// `enum bpf_prog_type` of the kernel's include/uapi/linux/bpf.h, in order.
const PROGRAM_TYPES: [&str; 33] = [
    "unspec",
    "socket_filter",
    "kprobe",
    "sched_cls",
    "sched_act",
    "tracepoint",
    "xdp",
    "perf_event",
    "cgroup_skb",
    "cgroup_sock",
    "lwt_in",
    "lwt_out",
    "lwt_xmit",
    "sock_ops",
    "sk_skb",
    "cgroup_device",
    "sk_msg",
    "raw_tracepoint",
    "cgroup_sock_addr",
    "lwt_seg6local",
    "lirc_mode2",
    "sk_reuseport",
    "flow_dissector",
    "cgroup_sysctl",
    "raw_tracepoint_writable",
    "cgroup_sockopt",
    "tracing",
    "struct_ops",
    "ext",
    "lsm",
    "sk_lookup",
    "syscall",
    "netfilter",
];

/// The start of `struct bpf_prog_info`. The kernel fills as much as it is
/// given room for.
#[repr(C, align(8))]
#[derive(Default)]
struct ProgInfo {
    kind: u32,
    id: u32,
    tag: [u8; 8],
    jited_len: u32,
    xlated_len: u32,
    jited: u64,
    xlated: u64,
    load_time: u64,
    uid: u32,
    map_count: u32,
    maps: u64,
    name: [u8; 16],
}

/// The members of `union bpf_attr` that are used here. The kernel wants what
/// it does not know to be zero.
#[repr(C, align(8))]
#[derive(Default)]
struct Attr {
    a: u32,
    b: u32,
    c: u64,
    zero: [u64; 4],
}

const PROG_GET_NEXT_ID: i64 = 11;
const PROG_GET_FD_BY_ID: i64 = 13;
const OBJ_GET_INFO_BY_FD: i64 = 15;

fn bpf(command: i64, a: &mut Attr) -> std::io::Result<i64> {
    // SAFETY: `a` is a whole, writable bpf_attr of the size that is given,
    // and what it points to lives in the callers for as long as the call.
    let r = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            command as libc::c_long,
            a as *mut Attr,
            size_of::<Attr>() as libc::c_long,
        )
    };
    if r < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        #[allow(clippy::unnecessary_cast)]
        Ok(r as i64)
    }
}

fn info(fd: &OwnedFd, i: &mut ProgInfo) -> std::io::Result<()> {
    let mut a = Attr {
        a: fd.as_raw_fd() as u32,
        b: size_of::<ProgInfo>() as u32,
        c: i as *mut ProgInfo as u64,
        ..Attr::default()
    };
    bpf(OBJ_GET_INFO_BY_FD, &mut a).map(|_| ())
}

pub enum Bpf {
    Programs(Taken<BpfProgram>),
    /// Why this kernel or user gets no list.
    None(String),
    Refused(String),
}

/// Every loaded BPF program. It opens each by its ID and asks what it is;
/// nothing is loaded.
pub fn bpf_programs(clock: Clock, ids: &Ids) -> Bpf {
    let mut t = Taken::default();
    let mut last = 0u32;
    loop {
        let mut a = Attr {
            a: last,
            ..Attr::default()
        };
        match bpf(PROG_GET_NEXT_ID, &mut a) {
            Ok(_) => {}
            Err(e) => match e.raw_os_error() {
                Some(libc::ENOENT) => break,
                Some(libc::ENOSYS) => return Bpf::None("this kernel has no BPF".into()),
                Some(libc::EINVAL) if last == 0 => {
                    return Bpf::None(
                        "this kernel cannot list BPF programs (Linux before 4.13)".into(),
                    )
                }
                Some(libc::EPERM) if crate::linux::is_root() => {
                    return Bpf::None(
                        "the kernel refuses to list BPF programs: this root has not every right, as in a container".into(),
                    )
                }
                Some(libc::EPERM) => {
                    return Bpf::Refused("BPF programs: permission denied (needs root)".into())
                }
                _ => return Bpf::Refused(format!("BPF programs: {e}")),
            },
        }
        // next_id is the second member
        let id = a.b;
        if id <= last {
            break;
        }
        last = id;
        match program(id, clock, ids) {
            Ok(p) => t.rows.push(p),
            // unloaded in between
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {}
            Err(e) => t.problem(serde_json::json!({ "id": id }), &e.to_string()),
        }
    }
    Bpf::Programs(t)
}

fn program(id: u32, clock: Clock, ids: &Ids) -> std::io::Result<BpfProgram> {
    let mut a = Attr {
        a: id,
        ..Attr::default()
    };
    let fd = bpf(PROG_GET_FD_BY_ID, &mut a)?;
    // SAFETY: the kernel just made this descriptor for us.
    let fd = unsafe { OwnedFd::from_raw_fd(fd as i32) };
    let mut i = ProgInfo::default();
    info(&fd, &mut i)?;
    // the first call says how many maps there are, a second gives them
    let mut maps = vec![0u32; i.map_count as usize];
    if !maps.is_empty() {
        let mut j = ProgInfo {
            map_count: i.map_count,
            maps: maps.as_mut_ptr() as u64,
            ..ProgInfo::default()
        };
        if info(&fd, &mut j).is_err() {
            maps.clear();
        }
    }
    let name: Vec<u8> = i.name.iter().copied().take_while(|c| *c != 0).collect();
    Ok(BpfProgram {
        id: i.id,
        program_type: PROGRAM_TYPES
            .get(i.kind as usize)
            .map_or_else(|| i.kind.to_string(), |s| s.to_string()),
        tag: i.tag.iter().map(|b| format!("{b:02x}")).collect(),
        name: (!name.is_empty()).then(|| String::from_utf8_lossy(&name).into_owned()),
        // kernels before 4.15 do not say
        loaded_utc: (i.load_time != 0)
            .then(|| clock.ns_utc(i.load_time))
            .flatten(),
        user: (i.load_time != 0).then(|| Account {
            uid: Some(i.uid),
            name: ids.users.get(&i.uid).cloned(),
            sid: None,
        }),
        size_bytes: Some(i.xlated_len),
        maps,
        ..BpfProgram::default()
    })
}

/// What `fuzz.rs` gives random bytes to.
#[cfg(fuzzing)]
pub fn fuzz(b: &[u8]) {
    parse_modules(&String::from_utf8_lossy(b));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_of_proc_modules() {
        let v = parse_modules(
            "evil 16384 0 - Live 0xffffffffc0a00000 (OE)\nnf_tables 372736 1 nft_ct,nft_x, Live 0x0000000000000000\n",
        );
        assert_eq!((v[0].name.as_str(), v[0].size_bytes), ("evil", 16384));
        assert_eq!(v[0].base.as_deref(), Some("0xffffffffc0a00000"));
        assert_eq!(
            (v[0].taint.as_deref(), v[0].load_order),
            (Some("OE"), Some(1))
        );
        assert!(v[0].used_by.is_empty());
        assert_eq!(v[1].used_by, ["nft_ct", "nft_x"]);
        assert_eq!((v[1].base.as_deref(), v[1].taint.as_deref()), (None, None));
        assert_eq!(
            (v[1].state.as_deref(), v[1].load_order),
            (Some("live"), Some(0))
        );
    }

    #[test]
    fn module_files_by_kernel_name() {
        let d = std::env::temp_dir().join(format!("pounce-ko-{}", std::process::id()));
        std::fs::create_dir_all(d.join("kernel/net")).unwrap();
        std::fs::create_dir_all(d.join("updates")).unwrap();
        for f in [
            "kernel/net/nf-x.ko.zst",
            "updates/nf-x.ko",
            "kernel/a.ko.xz",
            "kernel/b.txt",
        ] {
            std::fs::write(d.join(f), "").unwrap();
        }
        std::fs::write(d.join("modules.dep"), "updates/nf-x.ko: kernel/a.ko.xz\n").unwrap();
        let m = module_files(&d);
        assert_eq!(m.len(), 2);
        assert!(m["nf_x"].ends_with("updates/nf-x.ko"));
        assert!(m["a"].ends_with("kernel/a.ko.xz"));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn layouts() {
        // include/uapi/linux/bpf.h
        assert_eq!(std::mem::offset_of!(ProgInfo, load_time), 40);
        assert_eq!(std::mem::offset_of!(ProgInfo, maps), 56);
        assert_eq!(std::mem::offset_of!(ProgInfo, name), 64);
        assert_eq!((size_of::<ProgInfo>(), size_of::<Attr>()), (80, 48));
    }
}
