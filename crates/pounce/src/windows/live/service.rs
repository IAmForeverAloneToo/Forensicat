//! Services and drivers: what the service manager lists, what the registry
//! holds that it does not list, and what is loaded in the kernel.

use std::collections::BTreeSet;
use std::ptr::null_mut;

use forensicat_core::live::{utf16_text, utf8_text, KernelModule, List, Service};
use windows_sys::Win32::Foundation::{ERROR_INVALID_PARAMETER, ERROR_MORE_DATA};
use windows_sys::Win32::System::Registry::HKEY_LOCAL_MACHINE;
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, EnumServicesStatusExW, OpenSCManagerW, OpenServiceW, QueryServiceConfig2W,
    QueryServiceConfigW, ENUM_SERVICE_STATUS_PROCESSW, QUERY_SERVICE_CONFIGW, SC_ENUM_PROCESS_INFO,
    SC_HANDLE, SC_MANAGER_CONNECT, SC_MANAGER_ENUMERATE_SERVICE,
    SERVICE_CONFIG_DELAYED_AUTO_START_INFO, SERVICE_CONFIG_DESCRIPTION,
    SERVICE_CONFIG_FAILURE_ACTIONS, SERVICE_CONFIG_TRIGGER_INFO, SERVICE_DELAYED_AUTO_START_INFO,
    SERVICE_DESCRIPTIONW, SERVICE_FAILURE_ACTIONSW, SERVICE_QUERY_CONFIG, SERVICE_STATE_ALL,
    SERVICE_TRIGGER_INFO,
};

use super::files::Files;
use super::paths::{not_local, program_of, verbatim, DeviceMap};
use super::sys::{
    error_text, expand, is_remote_drive, last_error, pwstr, sized, system_information, until_nul,
    wide, Buf, Key,
};
use super::Taken;

struct Sc(SC_HANDLE);
impl Drop for Sc {
    fn drop(&mut self) {
        unsafe {
            CloseServiceHandle(self.0);
        }
    }
}

const SERVICES: &str = r"SYSTEM\CurrentControlSet\Services";

/// SERVICE_PKG_SERVICE in winnt.h.
fn packaged(t: u32) -> Option<bool> {
    (t & 0x200 != 0).then_some(true)
}

/// SERVICE_* in winnt.h. The bits for desktop interaction (0x100) and
/// packaged services (0x200) are not part of the name.
fn type_name(t: u32) -> String {
    match t & !0x300 {
        0x01 => "kernel_driver".into(),
        0x02 => "file_system_driver".into(),
        0x04 => "adapter".into(),
        0x08 => "recognizer_driver".into(),
        0x10 => "own_process".into(),
        // both bits: made to share, but Windows gave it a process of its own
        0x20 | 0x30 => "share_process".into(),
        0x50 => "user_own_process".into(),
        0x60 | 0x70 => "user_share_process".into(),
        0xd0 => "user_own_process_instance".into(),
        0xe0 | 0xf0 => "user_share_process_instance".into(),
        _ => format!("0x{t:x}"),
    }
}

fn state_name(s: u32) -> String {
    match s {
        1 => "stopped".into(),
        2 => "start_pending".into(),
        3 => "stop_pending".into(),
        4 => "running".into(),
        5 => "continue_pending".into(),
        6 => "pause_pending".into(),
        7 => "paused".into(),
        n => format!("0x{n:x}"),
    }
}

fn start_name(s: u32) -> String {
    match s {
        0 => "boot".into(),
        1 => "system".into(),
        2 => "automatic".into(),
        3 => "manual".into(),
        4 => "disabled".into(),
        n => format!("0x{n:x}"),
    }
}

fn is_driver(t: u32) -> bool {
    t & 0x0f != 0
}

/// A text of the service manager's answer; an empty one is no value.
fn text(p: *const u16, field: &str, s: &mut Service) -> Option<String> {
    let u = unsafe { pwstr(p) };
    (!u.is_empty()).then(|| utf16_text(&u, field, &mut s.lossy))
}

pub fn services(devices: &DeviceMap, files: &mut Files) -> Result<Taken<Service>, String> {
    let mut t = Taken::default();
    let scm = unsafe {
        OpenSCManagerW(
            null_mut(),
            null_mut(),
            SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE,
        )
    };
    if scm.is_null() {
        return Err(format!("OpenSCManager: {}", error_text(last_error())));
    }
    let scm = Sc(scm);
    let mut listed = BTreeSet::new();
    let mut resume = 0u32;
    // SERVICE_TYPE_ALL, and what it was before packaged services (0x200),
    // which an older Windows refuses
    let mut types = 0x3ff;
    let mut b = Buf::new(256 << 10); // the largest the call takes
    loop {
        let (mut need, mut n) = (0u32, 0u32);
        let ok = unsafe {
            EnumServicesStatusExW(
                scm.0,
                SC_ENUM_PROCESS_INFO,
                types,
                SERVICE_STATE_ALL,
                b.ptr(),
                b.len() as u32,
                &mut need,
                &mut n,
                &mut resume,
                null_mut(),
            )
        };
        let e = if ok == 0 { last_error() } else { 0 };
        if e == ERROR_INVALID_PARAMETER && types == 0x3ff {
            types = 0x1ff;
            continue;
        }
        if ok == 0 && e != ERROR_MORE_DATA {
            return Err(format!("EnumServicesStatusEx: {}", error_text(e)));
        }
        for i in 0..n as usize {
            let Some(r) = b.at::<ENUM_SERVICE_STATUS_PROCESSW>(
                i * std::mem::size_of::<ENUM_SERVICE_STATUS_PROCESSW>(),
            ) else {
                break;
            };
            let mut s = Service::default();
            let name = unsafe { pwstr(r.lpServiceName) };
            s.name = utf16_text(&name, "name", &mut s.lossy);
            s.display_name = text(r.lpDisplayName, "display_name", &mut s);
            let st = r.ServiceStatusProcess;
            s.service_type = type_name(st.dwServiceType);
            s.packaged = packaged(st.dwServiceType);
            s.state = state_name(st.dwCurrentState);
            s.pid = (st.dwProcessId != 0).then_some(st.dwProcessId);
            listed.insert(s.name.to_lowercase());
            config(&scm, &name, &mut s);
            registry(&mut s, st.dwServiceType);
            t.rows.push(s);
        }
        if ok != 0 {
            break;
        }
        if n == 0 {
            return Err("EnumServicesStatusEx: no progress".into());
        }
    }
    unlisted(&listed, &mut t);
    for s in &mut t.rows {
        programs(s, devices, files);
    }
    Ok(t)
}

/// What only a handle on the service gives.
fn config(scm: &Sc, name: &[u16], s: &mut Service) {
    const FIELDS: [&str; 8] = [
        "start_type",
        "command",
        "account",
        "depends_on",
        "description",
        "delayed_start",
        "failure_command",
        "triggers",
    ];
    let mut w = name.to_vec();
    w.push(0);
    let h = unsafe { OpenServiceW(scm.0, w.as_ptr(), SERVICE_QUERY_CONFIG) };
    if h.is_null() {
        let e = error_text(last_error());
        for f in FIELDS {
            s.unread.insert(f.into(), e.clone());
        }
        return;
    }
    let h = Sc(h);
    match sized(|p, n, need| unsafe { QueryServiceConfigW(h.0, p.cast(), n, need) }) {
        Ok(b) => {
            if let Some(c) = b.at::<QUERY_SERVICE_CONFIGW>(0) {
                s.start_type = Some(start_name(c.dwStartType));
                s.command = text(c.lpBinaryPathName, "command", s);
                s.account = text(c.lpServiceStartName, "account", s);
                s.depends_on = multi(c.lpDependencies);
            }
        }
        Err(e) => {
            for f in &FIELDS[..4] {
                s.unread.insert((*f).into(), error_text(e));
            }
        }
    }
    let query = |level| sized(|p, n, need| unsafe { QueryServiceConfig2W(h.0, level, p, n, need) });
    // a driver has no failure actions, delayed start or triggers to ask for
    let win32 = !matches!(
        s.service_type.as_str(),
        "kernel_driver" | "file_system_driver" | "adapter" | "recognizer_driver"
    );
    match query(SERVICE_CONFIG_DESCRIPTION) {
        Ok(b) => {
            if let Some(d) = b.at::<SERVICE_DESCRIPTIONW>(0) {
                s.description = text(d.lpDescription, "description", s);
            }
        }
        Err(e) => {
            // a description that names a resource which is not there
            s.unread.insert("description".into(), error_text(e));
        }
    }
    if !win32 {
        return;
    }
    match query(SERVICE_CONFIG_DELAYED_AUTO_START_INFO) {
        Ok(b) => {
            s.delayed_start = b
                .at::<SERVICE_DELAYED_AUTO_START_INFO>(0)
                .map(|d| d.fDelayedAutostart != 0);
        }
        Err(e) => {
            s.unread.insert("delayed_start".into(), error_text(e));
        }
    }
    match query(SERVICE_CONFIG_FAILURE_ACTIONS) {
        Ok(b) => {
            if let Some(f) = b.at::<SERVICE_FAILURE_ACTIONSW>(0) {
                s.failure_command = text(f.lpCommand, "failure_command", s);
            }
        }
        Err(e) => {
            s.unread.insert("failure_command".into(), error_text(e));
        }
    }
    match query(SERVICE_CONFIG_TRIGGER_INFO) {
        Ok(b) => {
            s.triggers = b
                .at::<SERVICE_TRIGGER_INFO>(0)
                .map(|t| t.cTriggers)
                .filter(|n| *n > 0);
        }
        Err(e) => {
            s.unread.insert("triggers".into(), error_text(e));
        }
    }
}

/// A list of texts, each ended by NUL, the list by an empty one.
fn multi(mut p: *const u16) -> Vec<String> {
    let mut out = Vec::new();
    if p.is_null() {
        return out;
    }
    loop {
        let u = unsafe { pwstr(p) };
        if u.is_empty() {
            return out;
        }
        out.push(String::from_utf16_lossy(&u));
        p = unsafe { p.add(u.len() + 1) };
    }
}

/// What only the registry holds: the DLL of a shared host's service and
/// when the key was last written.
fn registry(s: &mut Service, service_type: u32) {
    let k = match Key::open(HKEY_LOCAL_MACHINE, &format!(r"{SERVICES}\{}", s.name), 0) {
        Ok(k) => k,
        Err(e) => {
            s.unread.insert("key_modified_utc".into(), error_text(e));
            return;
        }
    };
    s.key_modified_utc = k.modified_utc();
    if is_driver(service_type) {
        return;
    }
    let dll_of = |k: &Key| {
        k.subkey("Parameters", 0)
            .ok()
            .and_then(|p| p.text("ServiceDll"))
            .or_else(|| k.text("ServiceDll"))
    };
    let mut dll = dll_of(&k);
    if dll.is_none() && service_type & 0x80 != 0 {
        // a user's instance (CDPUserSvc_1a2b3) of a service kept once
        if let Some((base, _)) = s.name.rsplit_once('_') {
            dll = Key::open(HKEY_LOCAL_MACHINE, &format!(r"{SERVICES}\{base}"), 0)
                .ok()
                .and_then(|k| dll_of(&k));
        }
    }
    if let Some(d) = dll {
        s.service_dll = Some(expand(&utf16_text(&d, "service_dll", &mut s.lossy)));
    }
}

/// Services the registry describes and the service manager does not list:
/// a service whose permissions hide it, or a key added since the start.
fn unlisted(listed: &BTreeSet<String>, t: &mut Taken<Service>) {
    let k = match Key::open(HKEY_LOCAL_MACHINE, SERVICES, 0) {
        Ok(k) => k,
        Err(e) => {
            t.problem(
                Default::default(),
                &format!("HKLM\\{SERVICES}: {}", error_text(e)),
            );
            return;
        }
    };
    let (names, stopped) = k.subkeys();
    if let Some(e) = stopped {
        t.problem(
            Default::default(),
            &format!(
                "the list of HKLM\\{SERVICES} stopped early: {}",
                error_text(e)
            ),
        );
    }
    for name in names {
        if listed.contains(&name.to_lowercase()) {
            continue;
        }
        let Ok(k) = k.subkey(&name, 0) else {
            t.problem(
                serde_json::json!({ "name": name }),
                "in the registry, not listed by the service manager, and its key cannot be opened",
            );
            continue;
        };
        // a key without both is not a service's
        let (Some(kind), Some(start)) = (k.dword("Type"), k.dword("Start")) else {
            continue;
        };
        let mut s = Service {
            name,
            service_type: type_name(kind),
            packaged: packaged(kind),
            state: "not_listed".into(),
            start_type: Some(start_name(start)),
            ..Default::default()
        };
        let mut get =
            |value: &str, field: &str| k.text(value).map(|u| utf16_text(&u, field, &mut s.lossy));
        let (display, command, account, failure) = (
            get("DisplayName", "display_name"),
            get("ImagePath", "command"),
            get("ObjectName", "account"),
            get("FailureCommand", "failure_command"),
        );
        s.display_name = display;
        s.command = command;
        s.account = account;
        s.failure_command = failure;
        registry(&mut s, kind);
        t.rows.push(s);
    }
}

fn is_file(p: &str) -> bool {
    not_local(p, is_remote_drive).is_none() && verbatim(p).is_file()
}

/// The program file and its hash, and the same for the DLL.
fn programs(s: &mut Service, devices: &DeviceMap, files: &mut Files) {
    let driver = s.service_type.ends_with("_driver");
    let command = s.command.as_deref().unwrap_or_default();
    s.image_path = if driver {
        // the kernel's paths; one with no path loads drivers\<name>.sys
        (!s.unread.contains_key("command")).then(|| devices.driver(&s.name, &expand(command)))
    } else {
        program_of(&expand(command), is_file).map(|p| in_system32(p, devices))
    };
    if let Some(p) = &s.image_path {
        match files.sha256(p, List::Service) {
            Ok(h) => s.image_sha256 = Some(h),
            Err(e) => {
                s.unread.insert("image_sha256".into(), e);
            }
        }
    }
    if let Some(d) = s.service_dll.take() {
        let d = in_system32(d, devices);
        match files.sha256(&d, List::Service) {
            Ok(h) => s.service_dll_sha256 = Some(h),
            Err(e) => {
                s.unread.insert("service_dll_sha256".into(), e);
            }
        }
        s.service_dll = Some(d);
    }
}

/// A bare name (`svchost.exe`) is found in System32.
fn in_system32(p: String, devices: &DeviceMap) -> String {
    let full = format!(r"{}\System32\{p}", devices.windir);
    if !p.contains(['\\', '/']) && is_file(&full) {
        full
    } else {
        p
    }
}

// --------------------------------------------------------- kernel modules

/// RTL_PROCESS_MODULE_INFORMATION, one loaded kernel image.
#[repr(C)]
#[derive(Clone, Copy)]
struct KernelImage {
    section: usize,
    mapped_base: usize,
    base: usize,
    size: u32,
    flags: u32,
    load_order: u16,
    init_order: u16,
    load_count: u16,
    name_offset: u16,
    path: [u8; 256],
}

fn each_kernel_image(mut f: impl FnMut(KernelImage)) -> Result<(), String> {
    const SYSTEM_MODULE_INFORMATION: i32 = 11;
    let b = system_information(SYSTEM_MODULE_INFORMATION)?;
    let n = b.at::<u32>(0).unwrap_or(0) as usize;
    for i in 0..n {
        let Some(m) = b.at::<KernelImage>(8 + i * std::mem::size_of::<KernelImage>()) else {
            return Err("the kernel's module list is shorter than it says".into());
        };
        f(m);
    }
    Ok(())
}

pub fn kernel_modules(
    devices: &DeviceMap,
    files: &mut Files,
) -> Result<Taken<KernelModule>, String> {
    let mut t = Taken::default();
    each_kernel_image(|m| {
        let end = m.path.iter().position(|&c| c == 0).unwrap_or(256);
        let path = &m.path[..end];
        let mut k = KernelModule {
            size_bytes: m.size.into(),
            load_order: Some(m.load_order.into()),
            ..Default::default()
        };
        let name = path.get(m.name_offset as usize..).unwrap_or(path);
        k.name = utf8_text(name, "name", &mut k.lossy);
        if m.base == 0 {
            k.unread.insert(
                "base".into(),
                "Windows hides kernel addresses from this account".into(),
            );
        } else {
            k.base = Some(format!("0x{:x}", m.base));
        }
        let p = devices.win32(&utf8_text(path, "path", &mut k.lossy));
        match files.sha256(&p, List::KernelModule) {
            Ok(h) => k.image_sha256 = Some(h),
            Err(e) => {
                k.unread.insert("image_sha256".into(), e);
            }
        }
        k.path = Some(p);
        t.rows.push(k);
    })?;
    Ok(t)
}

/// Whether the kernel has a driver of this file name loaded.
pub fn driver_loaded(file_name: &str) -> Result<bool, String> {
    let mut found = false;
    each_kernel_image(|m| {
        let end = m.path.iter().position(|&c| c == 0).unwrap_or(256);
        let path = &m.path[..end];
        let name = path.get(m.name_offset as usize..).unwrap_or(path);
        found |= name.eq_ignore_ascii_case(file_name.as_bytes());
    })?;
    Ok(found)
}

/// Named pipes, from the pipe file system's root folder.
pub fn pipes() -> Result<Taken<forensicat_core::live::NamedPipe>, String> {
    use forensicat_core::live::NamedPipe;
    use windows_sys::Win32::Foundation::{ERROR_NO_MORE_FILES, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        FindClose, FindFirstFileW, FindNextFileW, WIN32_FIND_DATAW,
    };
    let mut t = Taken::default();
    let w = wide(r"\\.\pipe\*");
    unsafe {
        let mut d: WIN32_FIND_DATAW = std::mem::zeroed();
        let h = FindFirstFileW(w.as_ptr(), &mut d);
        if h == INVALID_HANDLE_VALUE {
            return Err(format!(r"\\.\pipe\: {}", error_text(last_error())));
        }
        loop {
            let mut p = NamedPipe::default();
            p.name = utf16_text(until_nul(&d.cFileName), "name", &mut p.lossy);
            t.rows.push(p);
            if FindNextFileW(h, &mut d) == 0 {
                let e = last_error();
                FindClose(h);
                if e != ERROR_NO_MORE_FILES {
                    t.problem(
                        Default::default(),
                        &format!("the list stopped early: {}", error_text(e)),
                    );
                }
                return Ok(t);
            }
        }
    }
}
