//! Processes and the modules each has loaded.

use std::ptr::null_mut;

use forensicat_core::live::{filetime_utc, utf16_text, Module, Parent, ParentStatus, Process};
use serde_json::json;
use windows_sys::Wdk::System::Threading::NtQueryInformationProcess;
use windows_sys::Win32::Foundation::{FILETIME, HANDLE, HMODULE, UNICODE_STRING};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows_sys::Win32::System::ProcessStatus::{
    K32EnumProcessModulesEx, K32GetMappedFileNameW, K32GetModuleFileNameExW,
    K32GetModuleInformation, LIST_MODULES_ALL, MODULEINFO,
};
use windows_sys::Win32::System::Threading::{
    GetProcessInformation, GetProcessTimes, OpenProcess, ProcessProtectionLevelInfo,
    QueryFullProcessImageNameW, PROCESS_QUERY_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_VM_READ,
};

use super::paths::DeviceMap;
use super::sys::{
    error_text, ft, last_error, status_text, system_information, token_facts, until_nul, Accounts,
    Buf, Handle,
};
use super::Taken;

/// SYSTEM_PROCESS_INFORMATION up to the counters used here. Microsoft's
/// header names some of these fields "Reserved"; the create time is checked
/// against GetProcessTimes for every process that can be opened.
#[repr(C)]
#[derive(Clone, Copy)]
struct SystemProcess {
    next: u32,
    threads: u32,
    working_set_private: i64,
    hard_faults: u32,
    threads_high: u32,
    cycles: u64,
    create_time: i64,
    user_time: i64,
    kernel_time: i64,
    name: UNICODE_STRING,
    base_priority: i32,
    pid: usize,
    parent_pid: usize,
    handles: u32,
    session: u32,
    unique_key: usize,
    peak_virtual: usize,
    virtual_size: usize,
    page_faults: u32,
    peak_working_set: usize,
    working_set: usize,
}

/// A process as the kernel's list has it.
#[derive(Debug, Clone)]
pub struct Entry {
    pub pid: u32,
    pub parent: u32,
    pub name: String,
    pub created: u64,
    record: Process,
}

/// The kernel's process list, read in one call.
pub fn list() -> Result<Vec<Entry>, String> {
    const SYSTEM_PROCESS_INFORMATION: i32 = 5;
    let b = system_information(SYSTEM_PROCESS_INFORMATION)?;
    let mut out = Vec::new();
    let mut at = 0usize;
    while let Some(p) = b.at::<SystemProcess>(at) {
        let mut r = Process {
            pid: p.pid as u32,
            ..Default::default()
        };
        let units = b
            .units(p.name.Buffer, p.name.Length as usize)
            .unwrap_or_default();
        r.name = if p.pid == 0 {
            "System Idle Process".into()
        } else {
            utf16_text(&units, "name", &mut r.lossy)
        };
        r.start_utc = filetime_utc(p.create_time as u64);
        r.session_id = Some(p.session);
        r.threads = Some(p.threads);
        r.handles = Some(p.handles);
        r.cpu_user_ms = Some(p.user_time as u64 / 10_000);
        r.cpu_kernel_ms = Some(p.kernel_time as u64 / 10_000);
        r.memory_bytes = Some(p.working_set as u64);
        out.push(Entry {
            pid: p.pid as u32,
            parent: p.parent_pid as u32,
            name: r.name.clone(),
            created: p.create_time as u64,
            record: r,
        });
        if p.next == 0 {
            return Ok(out);
        }
        at += p.next as usize;
    }
    Err("the process list ends in the middle of an entry".into())
}

/// Who started `e`, as far as the list can still tell.
fn parent_of(e: &Entry, all: &[Entry]) -> Option<Parent> {
    if e.pid == 0 || (e.pid == 4 && e.parent == 0) {
        return None;
    }
    let mut p = Parent {
        pid: e.parent,
        status: ParentStatus::Exited,
        name: None,
        start_utc: None,
    };
    if let Some(o) = all.iter().find(|o| o.pid == e.parent && o.pid != e.pid) {
        p.status = if o.pid == 0 || o.pid == 4 {
            ParentStatus::Running
        } else if o.created == 0 || e.created == 0 {
            ParentStatus::Unknown
        } else if o.created <= e.created {
            ParentStatus::Running
        } else {
            ParentStatus::IdReused
        };
        if p.status == ParentStatus::Running {
            p.name = Some(o.name.clone());
            p.start_utc = filetime_utc(o.created);
        }
    }
    Some(p)
}

/// Fill in what needs each process opened: image, command line, account.
pub fn details(all: &[Entry], devices: &DeviceMap, accounts: &mut Accounts) -> Taken<Process> {
    let mut t = Taken::default();
    for e in all {
        let mut r = e.record.clone();
        r.parent = parent_of(e, all);
        if e.pid != 0 {
            if let Err(why) = open_details(e, &mut r, devices, accounts) {
                for f in [
                    "image_path",
                    "command_line",
                    "user",
                    "logon_id",
                    "integrity",
                    "elevated",
                    "architecture",
                    "protection",
                ] {
                    r.unread.entry(f.into()).or_insert_with(|| why.clone());
                }
            }
        }
        t.rows.push(r);
    }
    t
}

const ENDED: &str = "the process ended before it could be read";
const REUSED: &str = "the process ended and its ID was given to another";
const ISOLATED: &str = "an isolated process, whose memory Windows itself cannot read";

fn open(pid: u32, access: u32) -> Result<Handle, String> {
    const ERROR_INVALID_PARAMETER: u32 = 87;
    let h = unsafe { OpenProcess(access, 0, pid) };
    if h.is_null() {
        let e = last_error();
        return Err(if e == ERROR_INVALID_PARAMETER {
            ENDED.into()
        } else {
            error_text(e)
        });
    }
    Ok(Handle(h))
}

fn created(h: &Handle) -> Option<u64> {
    let z = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let (mut c, mut x, mut k, mut u) = (z, z, z, z);
    (unsafe { GetProcessTimes(h.0, &mut c, &mut x, &mut k, &mut u) } != 0).then(|| ft(c))
}

/// Open the process of `e`, making sure it is still that one.
fn open_same(e: &Entry, access: u32) -> Result<Handle, String> {
    open_created(e.pid, e.created, access)
}

/// Open process `pid`, if it is still the one that started at `start`.
pub fn open_created(pid: u32, start: u64, access: u32) -> Result<Handle, String> {
    let h = open(pid, access)?;
    match created(&h) {
        Some(c) if c != start && pid != 4 => Err(REUSED.into()),
        _ => Ok(h),
    }
}

fn open_details(
    e: &Entry,
    r: &mut Process,
    devices: &DeviceMap,
    accounts: &mut Accounts,
) -> Result<(), String> {
    let h = open_same(e, PROCESS_QUERY_LIMITED_INFORMATION)?;
    match image_path(&h, devices, &mut r.lossy) {
        Ok(p) => r.image_path = p,
        Err(w) => {
            r.unread.insert("image_path".into(), w);
        }
    }
    const PROCESS_COMMAND_LINE_INFORMATION: i32 = 60;
    match unicode_string(&h, PROCESS_COMMAND_LINE_INFORMATION) {
        Ok(u) if u.is_empty() => {}
        Ok(u) => r.command_line = Some(utf16_text(&u, "command_line", &mut r.lossy)),
        // a process the kernel made has no command line to ask for
        Err(_) if r.image_path.is_none() => {}
        Err(w) => {
            let w = if is_isolated(&h) {
                format!("{ISOLATED}: {w}")
            } else {
                w
            };
            r.unread.insert("command_line".into(), w);
        }
    }
    match token_facts(h.0, accounts) {
        Ok(t) => {
            let missing = [
                ("user", t.user.is_none()),
                ("logon_id", t.logon_id.is_none()),
                ("integrity", t.integrity.is_none()),
            ];
            for (f, _) in missing.iter().filter(|m| m.1) {
                r.unread
                    .insert((*f).into(), "not readable from its token".into());
            }
            r.user = t.user;
            r.logon_id = t.logon_id;
            r.integrity = t.integrity;
            match t.elevated {
                Ok(v) => r.elevated = Some(v),
                Err(c) => {
                    r.unread.insert("elevated".into(), error_text(c));
                }
            }
        }
        Err(c) => {
            for f in ["user", "logon_id", "integrity", "elevated"] {
                r.unread.insert(f.into(), error_text(c));
            }
        }
    }
    if r.image_path.is_some() {
        match architecture(&h) {
            Ok(a) => r.architecture = Some(a),
            Err(w) => {
                r.unread.insert("architecture".into(), w);
            }
        }
    }
    match protection(&h) {
        Ok(p) => r.protection = p,
        Err(w) => {
            r.unread.insert("protection".into(), w);
        }
    }
    Ok(())
}

/// The program file; `None` for a process the kernel made without one
/// (System, Registry, Memory Compression).
fn image_path(
    h: &Handle,
    devices: &DeviceMap,
    lossy: &mut forensicat_core::live::Lossy,
) -> Result<Option<String>, String> {
    let mut b = vec![0u16; 32_768];
    let mut n = b.len() as u32;
    if unsafe { QueryFullProcessImageNameW(h.0, 0, b.as_mut_ptr(), &mut n) } != 0 && n > 0 {
        return Ok(Some(devices.win32(&utf16_text(
            &b[..n as usize],
            "image_path",
            lossy,
        ))));
    }
    let e = last_error();
    const PROCESS_IMAGE_FILE_NAME: i32 = 27;
    match unicode_string(h, PROCESS_IMAGE_FILE_NAME) {
        Ok(u) if !u.contains(&(b'\\' as u16)) => Ok(None),
        Ok(u) => Ok(Some(devices.win32(&utf16_text(&u, "image_path", lossy)))),
        Err(_) => Err(error_text(e)),
    }
}

/// An information class that returns a UNICODE_STRING and its text.
fn unicode_string(h: &Handle, class: i32) -> Result<Vec<u16>, String> {
    let mut size = 1024usize;
    let mut last = 0;
    for _ in 0..4 {
        let mut b = Buf::new(size);
        let mut need = 0u32;
        let st =
            unsafe { NtQueryInformationProcess(h.0, class, b.ptr(), b.len() as u32, &mut need) };
        if st >= 0 {
            let u = b
                .at::<UNICODE_STRING>(0)
                .ok_or("a short answer from the kernel")?;
            if u.Length == 0 {
                return Ok(Vec::new());
            }
            return b
                .units(u.Buffer, u.Length as usize)
                .ok_or_else(|| "text outside the kernel's answer".into());
        }
        last = st;
        if need as usize <= size {
            break;
        }
        size = need as usize;
    }
    Err(status_text(last))
}

/// One that runs beside Windows rather than in it, such as Credential
/// Guard's LsaIso.exe: IsSecureProcess in the kernel's basic information.
fn is_isolated(h: &Handle) -> bool {
    const PROCESS_BASIC_INFORMATION: i32 = 0;
    const SIZE: usize = 64; // PROCESS_EXTENDED_BASIC_INFORMATION
    let mut b = [0u64; SIZE / 8];
    b[0] = SIZE as u64;
    let st = unsafe {
        NtQueryInformationProcess(
            h.0,
            PROCESS_BASIC_INFORMATION,
            b.as_mut_ptr().cast(),
            SIZE as u32,
            std::ptr::null_mut(),
        )
    };
    st >= 0 && b[7] & 0x80 != 0
}

/// IsWow64Process2, looked up at run time: the first release of Windows
/// Server 2016 does not have it.
fn architecture(h: &Handle) -> Result<String, String> {
    const ARM64: u16 = 0xaa64;
    let (own, native) = machines(h)?;
    Ok(match (own, native) {
        // it answers the same for x64 and Arm64 programs there
        (0, ARM64) => return Err("x64 and Arm64 programs look the same to this call".into()),
        (0, 0x8664) | (0x8664, _) => "x64".into(),
        (0x014c, _) => "x86".into(),
        (0x01c0 | 0x01c4, _) => "arm".into(),
        (ARM64, _) => "arm64".into(),
        (o, n) => format!("0x{:04x}", if o == 0 { n } else { o }),
    })
}

/// The machine a program was made for (0: this one's own) and this one's,
/// as IMAGE_FILE_MACHINE_* numbers.
pub fn machines(h: &Handle) -> Result<(u16, u16), String> {
    type F = unsafe extern "system" fn(HANDLE, *mut u16, *mut u16) -> i32;
    let f: Option<F> = unsafe {
        let k = GetModuleHandleW(windows_sys::w!("kernel32.dll"));
        GetProcAddress(k, c"IsWow64Process2".as_ptr().cast())
            .map(|p| std::mem::transmute::<unsafe extern "system" fn() -> isize, F>(p))
    };
    let Some(f) = f else {
        return Err("this Windows has no IsWow64Process2".into());
    };
    let (mut own, mut native) = (0u16, 0u16);
    if unsafe { f(h.0, &mut own, &mut native) } == 0 {
        return Err(error_text(last_error()));
    }
    Ok((own, native))
}

fn protection(h: &Handle) -> Result<Option<String>, String> {
    let mut level = 0u32;
    if unsafe {
        GetProcessInformation(
            h.0,
            ProcessProtectionLevelInfo,
            (&mut level as *mut u32).cast(),
            4,
        )
    } == 0
    {
        return Err(error_text(last_error()));
    }
    // PROTECTION_LEVEL_* in processthreadsapi.h
    Ok(Some(match level {
        0xffff_fffe => return Ok(None),
        0 => "wintcb_light".into(),
        1 => "windows".into(),
        2 => "windows_light".into(),
        3 => "antimalware_light".into(),
        4 => "lsa_light".into(),
        5 => "wintcb".into(),
        6 => "codegen_light".into(),
        7 => "authenticode".into(),
        8 => "ppl_app".into(),
        n => format!("0x{n:x}"),
    }))
}

// --------------------------------------------------------------- modules

/// Every module of every process. The path is the file the kernel has
/// mapped, not the text in the process's own memory, which the process can
/// change.
pub fn modules(all: &[Entry], devices: &DeviceMap) -> Taken<Module> {
    let mut t = Taken::default();
    for e in all.iter().filter(|e| e.pid != 0) {
        if is_kernel_process(e) {
            continue;
        }
        let r = open_same(e, PROCESS_QUERY_INFORMATION | PROCESS_VM_READ)
            .and_then(|h| modules_of(e, &h, devices, &mut t.rows));
        if let Err(why) = r {
            let level = open_same(e, PROCESS_QUERY_LIMITED_INFORMATION)
                .map(|h| (protection(&h), is_isolated(&h)));
            let why = match level {
                Ok((_, true)) => {
                    t.expected += 1;
                    format!("{ISOLATED}: {why}")
                }
                // not an error to fix: Windows gives nobody this access
                Ok((Ok(Some(l)), _)) => {
                    t.expected += 1;
                    format!("a protected process ({l}): {why}")
                }
                Err(gone) if gone == ENDED || gone == REUSED => {
                    t.expected += 1;
                    gone
                }
                _ => why,
            };
            t.problem(json!({"pid": e.pid, "process_name": e.name}), &why);
        }
    }
    t
}

/// One the kernel made without a program file, which has no modules.
fn is_kernel_process(e: &Entry) -> bool {
    e.pid == 4
        || open(e.pid, PROCESS_QUERY_LIMITED_INFORMATION).is_ok_and(|h| {
            matches!(
                image_path(&h, &DeviceMap::default(), &mut Default::default()),
                Ok(None)
            )
        })
}

fn modules_of(
    e: &Entry,
    h: &Handle,
    devices: &DeviceMap,
    out: &mut Vec<Module>,
) -> Result<(), String> {
    let mut mods: Vec<HMODULE> = vec![null_mut(); 512];
    let n = loop {
        let mut need = 0u32;
        let size = (mods.len() * std::mem::size_of::<HMODULE>()) as u32;
        if unsafe {
            K32EnumProcessModulesEx(h.0, mods.as_mut_ptr(), size, &mut need, LIST_MODULES_ALL)
        } == 0
        {
            return Err(error_text(last_error()));
        }
        let n = need as usize / std::mem::size_of::<HMODULE>();
        if n <= mods.len() {
            break n;
        }
        mods.resize(n + 64, null_mut());
    };
    let mut failed = 0;
    let mut b = vec![0u16; 32_768];
    for &m in &mods[..n] {
        let mut info = MODULEINFO {
            lpBaseOfDll: null_mut(),
            SizeOfImage: 0,
            EntryPoint: null_mut(),
        };
        let size = std::mem::size_of::<MODULEINFO>() as u32;
        if unsafe { K32GetModuleInformation(h.0, m, &mut info, size) } == 0 {
            failed += 1;
            continue;
        }
        let mut r = Module {
            pid: e.pid,
            process_name: Some(e.name.clone()),
            process_start_utc: e.record.start_utc.clone(),
            base: format!("0x{:x}", info.lpBaseOfDll as usize),
            size_bytes: info.SizeOfImage.into(),
            ..Default::default()
        };
        let len = b.len() as u32;
        let mut n = unsafe { K32GetMappedFileNameW(h.0, info.lpBaseOfDll, b.as_mut_ptr(), len) };
        if n == 0 {
            n = unsafe { K32GetModuleFileNameExW(h.0, m, b.as_mut_ptr(), len) };
        }
        if n == 0 {
            failed += 1;
            continue;
        }
        let units = until_nul(&b[..n as usize]);
        r.path = devices.win32(&utf16_text(units, "path", &mut r.lossy));
        out.push(r);
    }
    if failed > 0 {
        return Err(format!(
            "{failed} of {n} modules could not be read; they may have been unloaded meanwhile"
        ));
    }
    Ok(())
}
