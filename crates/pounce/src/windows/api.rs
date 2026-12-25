//! Windows-only parts: privileges, the snapshot, the registry lists, the
//! raw volume handle. Elsewhere each function says it is not available.

#![allow(clippy::missing_safety_doc)]

#[cfg(windows)]
mod imp {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::AsRawHandle;
    use std::ptr::{null, null_mut};

    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_NOT_ALL_ASSIGNED, HANDLE, LUID, STILL_ACTIVE,
    };
    use windows_sys::Win32::Security::{
        AdjustTokenPrivileges, GetKernelObjectSecurity, GetSecurityDescriptorOwner,
        GetTokenInformation, IsValidSid, LookupAccountSidW, LookupPrivilegeValueW, TokenElevation,
        LUID_AND_ATTRIBUTES, OWNER_SECURITY_INFORMATION, PSID, SE_PRIVILEGE_ENABLED,
        TOKEN_ADJUST_PRIVILEGES, TOKEN_ELEVATION, TOKEN_PRIVILEGES, TOKEN_QUERY,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        FindClose, FindFirstFileW, GetDiskFreeSpaceExW, WIN32_FIND_DATAW,
    };
    use windows_sys::Win32::System::LibraryLoader::{
        SetDefaultDllDirectories, LOAD_LIBRARY_SEARCH_SYSTEM32,
    };
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegEnumKeyExW, RegGetValueW, RegOpenKeyExW, HKEY, HKEY_CURRENT_USER,
        HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_READ, RRF_RT_REG_DWORD, RRF_RT_REG_EXPAND_SZ,
        RRF_RT_REG_MULTI_SZ, RRF_RT_REG_SZ,
    };
    use windows_sys::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetCurrentThread, GetExitCodeProcess, OpenProcess, OpenProcessToken,
        SetThreadPriority, PROCESS_QUERY_LIMITED_INFORMATION, THREAD_MODE_BACKGROUND_BEGIN,
        THREAD_MODE_BACKGROUND_END,
    };
    use windows_sys::Win32::System::WindowsProgramming::GetComputerNameW;

    fn wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(Some(0)).collect()
    }

    /// The drive and folder of Windows and the computer's name from Windows
    /// itself, put where this process and those it starts look for them, and
    /// libraries from System32 only. A user can set all of these variables in
    /// `HKCU\\Environment`, and an elevated pounce would take them over: the
    /// programs it runs would come from a folder of theirs.
    pub fn own_ground() {
        crate::windows::host::private_output();
        unsafe {
            SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
            let mut b = [0u16; 512];
            let n = GetSystemWindowsDirectoryW(b.as_mut_ptr(), b.len() as u32) as usize;
            if (3..b.len()).contains(&n) {
                let dir = String::from_utf16_lossy(&b[..n]);
                std::env::set_var("SystemDrive", dir.get(..2).unwrap_or("C:"));
                std::env::set_var("windir", &dir);
                std::env::set_var("ComSpec", format!(r"{dir}\System32\cmd.exe"));
                std::env::set_var("SystemRoot", dir);
            }
            let mut n = b.len() as u32;
            if GetComputerNameW(b.as_mut_ptr(), &mut n) != 0 {
                let name = String::from_utf16_lossy(&b[..n as usize]);
                std::env::set_var("COMPUTERNAME", name);
            }
        }
    }

    pub fn is_elevated() -> bool {
        unsafe {
            let mut tok: HANDLE = null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok) == 0 {
                return false;
            }
            let mut el = TOKEN_ELEVATION { TokenIsElevated: 0 };
            let mut len = 0u32;
            let ok = GetTokenInformation(
                tok,
                TokenElevation,
                &mut el as *mut _ as *mut _,
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut len,
            );
            CloseHandle(tok);
            ok != 0 && el.TokenIsElevated != 0
        }
    }

    pub fn enable_privilege(name: &str) -> Result<(), String> {
        unsafe {
            let mut tok: HANDLE = null_mut();
            if OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
                &mut tok,
            ) == 0
            {
                return Err(format!("OpenProcessToken failed: error {}", GetLastError()));
            }
            let mut luid = LUID {
                LowPart: 0,
                HighPart: 0,
            };
            let n = wide(name);
            if LookupPrivilegeValueW(null(), n.as_ptr(), &mut luid) == 0 {
                let e = GetLastError();
                CloseHandle(tok);
                return Err(format!("LookupPrivilegeValue({name}) failed: error {e}"));
            }
            let tp = TOKEN_PRIVILEGES {
                PrivilegeCount: 1,
                Privileges: [LUID_AND_ATTRIBUTES {
                    Luid: luid,
                    Attributes: SE_PRIVILEGE_ENABLED,
                }],
            };
            let ok = AdjustTokenPrivileges(tok, 0, &tp, 0, null_mut(), null_mut());
            let e = GetLastError();
            CloseHandle(tok);
            if ok == 0 {
                return Err(format!("AdjustTokenPrivileges({name}) failed: error {e}"));
            }
            if e == ERROR_NOT_ALL_ASSIGNED {
                return Err(format!("{name} is not held by this account"));
            }
            Ok(())
        }
    }

    /// Low CPU, I/O and memory priority for the calling thread, which does
    /// all of the collecting (pounce starts no worker threads; commands run
    /// as child processes at their own priority).
    ///
    /// Thread mode, not `PROCESS_MODE_BACKGROUND_BEGIN`: in a field test
    /// the process mode left the collector with a working set capped far
    /// below what opening a volume's `$MFT` index needs, and it paged for
    /// minutes; the thread mode did not. Microsoft documents both
    /// modes as lowering "resource scheduling priorities" and says nothing
    /// of the working set:
    /// learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-setthreadpriority
    pub fn background_mode() -> Result<(), String> {
        thread_mode(THREAD_MODE_BACKGROUND_BEGIN)
    }

    /// Back to normal priority: for reading memory, which goes on changing
    /// for as long as that takes.
    pub fn foreground_mode() -> Result<(), String> {
        thread_mode(THREAD_MODE_BACKGROUND_END)
    }

    fn thread_mode(mode: i32) -> Result<(), String> {
        unsafe {
            if SetThreadPriority(GetCurrentThread(), mode) == 0 {
                return Err(format!(
                    "SetThreadPriority failed: error {}",
                    GetLastError()
                ));
            }
        }
        Ok(())
    }

    pub fn pid_alive(pid: u32) -> Option<bool> {
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h.is_null() {
                // gone, or not ours to query (access denied): say only "gone"
                // when the error says the process does not exist
                return if GetLastError() == 87 {
                    Some(false)
                } else {
                    None
                };
            }
            let mut code = 0u32;
            let ok = GetExitCodeProcess(h, &mut code);
            CloseHandle(h);
            if ok == 0 {
                return None;
            }
            Some(code == STILL_ACTIVE as u32)
        }
    }

    /// A file's attributes as a directory enumeration reports them,
    /// without opening the file. `FILE_ATTRIBUTE_RECALL_ON_OPEN` appears
    /// only there, and opening such a file fetches it from the cloud
    /// (learn.microsoft.com/en-us/windows/win32/fileio/file-attribute-constants).
    pub fn enumerated_attributes(path: &std::path::Path) -> Option<u32> {
        let w = wide(&path.to_string_lossy());
        unsafe {
            let mut fd: WIN32_FIND_DATAW = std::mem::zeroed();
            let h = FindFirstFileW(w.as_ptr(), &mut fd);
            if h == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
                return None;
            }
            FindClose(h);
            Some(fd.dwFileAttributes)
        }
    }

    /// A SID as text (`S-1-5-18`), from its binary form
    /// (learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dtyp/f992ad60-0fe4-4b87-9fed-beb478836861).
    unsafe fn sid_text(sid: *const u8) -> String {
        let count = *sid.add(1) as usize;
        let auth = (2..8).fold(0u64, |v, i| v << 8 | *sid.add(i) as u64);
        let mut s = format!("S-{}-{auth}", *sid);
        for i in 0..count {
            let p = sid.add(8 + 4 * i) as *const [u8; 4];
            s.push_str(&format!("-{}", u32::from_le_bytes(*p)));
        }
        s
    }

    /// The owner in an open file's security descriptor.
    pub fn owner_sid(f: &std::fs::File) -> Option<String> {
        let h = f.as_raw_handle() as HANDLE;
        unsafe {
            let mut need = 0u32;
            GetKernelObjectSecurity(h, OWNER_SECURITY_INFORMATION, null_mut(), 0, &mut need);
            if need == 0 {
                return None;
            }
            // u64 elements: the descriptor must be aligned
            let mut buf = vec![0u64; (need as usize).div_ceil(8)];
            let sd = buf.as_mut_ptr() as *mut core::ffi::c_void;
            if GetKernelObjectSecurity(h, OWNER_SECURITY_INFORMATION, sd, need, &mut need) == 0 {
                return None;
            }
            let mut owner: PSID = null_mut();
            let mut defaulted = 0;
            if GetSecurityDescriptorOwner(sd, &mut owner, &mut defaulted) == 0
                || owner.is_null()
                || IsValidSid(owner) == 0
            {
                return None;
            }
            Some(sid_text(owner as *const u8))
        }
    }

    /// The account name of a well-known or built-in SID (`S-1-5-18`,
    /// `S-1-5-32-544`). Any other SID is not looked up: once Windows has
    /// checked its well-known, built-in and local accounts it asks the
    /// domain, and a collector should not cause that traffic
    /// (learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-lookupaccountsidw).
    pub fn builtin_account(sid: &str) -> Option<String> {
        if !matches!(sid, "S-1-5-18" | "S-1-5-19" | "S-1-5-20") && !sid.starts_with("S-1-5-32-") {
            return None;
        }
        let mut parts = sid.strip_prefix("S-1-")?.split('-');
        let auth: u64 = parts.next()?.parse().ok()?;
        let subs: Vec<u32> = parts.map(|p| p.parse().ok()).collect::<Option<_>>()?;
        let mut b = vec![1u8, subs.len() as u8];
        b.extend(&auth.to_be_bytes()[2..]);
        subs.iter().for_each(|s| b.extend(s.to_le_bytes()));
        // aligned to 4, as a SID is
        let mut al = vec![0u32; b.len().div_ceil(4)];
        unsafe {
            std::ptr::copy_nonoverlapping(b.as_ptr(), al.as_mut_ptr() as *mut u8, b.len());
            let mut name = [0u16; 257];
            let mut dom = [0u16; 257];
            let (mut nl, mut dl, mut kind) = (257u32, 257u32, 0);
            if LookupAccountSidW(
                null(),
                al.as_mut_ptr() as PSID,
                name.as_mut_ptr(),
                &mut nl,
                dom.as_mut_ptr(),
                &mut dl,
                &mut kind,
            ) == 0
            {
                return None;
            }
            let n = String::from_utf16_lossy(&name[..nl as usize]);
            let d = String::from_utf16_lossy(&dom[..dl as usize]);
            Some(if d.is_empty() { n } else { format!("{d}\\{n}") })
        }
    }

    pub fn free_space(path: &std::path::Path) -> Option<u64> {
        let w = wide(&path.to_string_lossy());
        let mut free = 0u64;
        unsafe {
            if GetDiskFreeSpaceExW(w.as_ptr(), &mut free, null_mut(), null_mut()) == 0 {
                return None;
            }
        }
        Some(free)
    }

    struct Key(HKEY);
    impl Drop for Key {
        fn drop(&mut self) {
            unsafe {
                RegCloseKey(self.0);
            }
        }
    }

    fn open(root: HKEY, path: &str) -> Option<Key> {
        let mut k: HKEY = null_mut();
        let p = wide(path);
        unsafe {
            if RegOpenKeyExW(root, p.as_ptr(), 0, KEY_READ, &mut k) != 0 {
                return None;
            }
        }
        Some(Key(k))
    }

    fn subkeys(k: &Key) -> Vec<String> {
        let mut out = Vec::new();
        let mut i = 0u32;
        loop {
            let mut buf = [0u16; 512];
            let mut len = buf.len() as u32;
            let r = unsafe {
                RegEnumKeyExW(
                    k.0,
                    i,
                    buf.as_mut_ptr(),
                    &mut len,
                    null(),
                    null_mut(),
                    null_mut(),
                    null_mut(),
                )
            };
            if r != 0 {
                break;
            }
            out.push(String::from_utf16_lossy(&buf[..len as usize]));
            i += 1;
        }
        out
    }

    fn string_value(root: HKEY, sub: &str, name: &str) -> Option<String> {
        let s = wide(sub);
        let n = wide(name);
        let mut len = 0u32;
        unsafe {
            if RegGetValueW(
                root,
                s.as_ptr(),
                n.as_ptr(),
                RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ,
                null_mut(),
                null_mut(),
                &mut len,
            ) != 0
            {
                return None;
            }
            let mut buf = vec![0u16; (len as usize).div_ceil(2) + 1];
            let mut len2 = (buf.len() * 2) as u32;
            if RegGetValueW(
                root,
                s.as_ptr(),
                n.as_ptr(),
                RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ,
                null_mut(),
                buf.as_mut_ptr() as *mut _,
                &mut len2,
            ) != 0
            {
                return None;
            }
            let chars = (len2 as usize / 2).min(buf.len());
            let end = buf[..chars].iter().position(|&c| c == 0).unwrap_or(chars);
            Some(String::from_utf16_lossy(&buf[..end]))
        }
    }

    /// The strings of a REG_MULTI_SZ value.
    fn strings_value(root: HKEY, sub: &str, name: &str) -> Vec<String> {
        let s = wide(sub);
        let n = wide(name);
        let mut buf = vec![0u16; 16 << 10];
        let mut len = (buf.len() * 2) as u32;
        let r = unsafe {
            RegGetValueW(
                root,
                s.as_ptr(),
                n.as_ptr(),
                RRF_RT_REG_MULTI_SZ,
                null_mut(),
                buf.as_mut_ptr() as *mut _,
                &mut len,
            )
        };
        if r != 0 {
            return Vec::new();
        }
        buf[..len as usize / 2]
            .split(|c| *c == 0)
            .filter(|s| !s.is_empty())
            .map(String::from_utf16_lossy)
            .collect()
    }

    /// The page files in use, as the kernel names them
    /// (`\??\C:\pagefile.sys`).
    pub fn paging_files() -> Vec<String> {
        const MM: &str = r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management";
        strings_value(HKEY_LOCAL_MACHINE, MM, "ExistingPageFiles")
    }

    /// CrashControl's DumpFile and MinidumpDir, expanded.
    pub fn crash_paths() -> [Option<String>; 2] {
        const CC: &str = r"SYSTEM\CurrentControlSet\Control\CrashControl";
        ["DumpFile", "MinidumpDir"].map(|n| string_value(HKEY_LOCAL_MACHINE, CC, n))
    }

    fn dword_value(root: HKEY, sub: &str, name: &str) -> Option<u32> {
        let s = wide(sub);
        let n = wide(name);
        let mut v = 0u32;
        let mut len = 4u32;
        unsafe {
            if RegGetValueW(
                root,
                s.as_ptr(),
                n.as_ptr(),
                RRF_RT_REG_DWORD,
                null_mut(),
                &mut v as *mut _ as *mut _,
                &mut len,
            ) != 0
            {
                return None;
            }
        }
        Some(v)
    }

    /// The proxy of the account's Internet settings, as written there: one
    /// `host:port` for everything, or `https=host:port;...`.
    pub fn internet_proxy() -> Option<String> {
        const IS: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
        let on = dword_value(HKEY_CURRENT_USER, IS, "ProxyEnable") == Some(1);
        on.then(|| string_value(HKEY_CURRENT_USER, IS, "ProxyServer"))?
    }

    /// ProfileList: (SID, ProfileImagePath expanded).
    pub fn profile_list() -> Vec<(String, String)> {
        const PL: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";
        let Some(k) = open(HKEY_LOCAL_MACHINE, PL) else {
            return Vec::new();
        };
        subkeys(&k)
            .into_iter()
            .filter_map(|sid| {
                let p = string_value(
                    HKEY_LOCAL_MACHINE,
                    &format!(r"{PL}\{sid}"),
                    "ProfileImagePath",
                )?;
                Some((sid, p))
            })
            .collect()
    }

    /// The user hives loaded under HKEY_USERS (not `.DEFAULT`, not
    /// `_Classes`).
    pub fn hku_sids() -> Vec<String> {
        let k = Key(HKEY_USERS);
        let mut v: Vec<String> = subkeys(&k)
            .into_iter()
            .filter(|s| !s.ends_with("_Classes") && s.starts_with("S-1-"))
            .collect();
        std::mem::forget(k); // a predefined key is not closed
        v.sort();
        v
    }

    /// The registry of Windows 11 still says "Windows 10"; its build number is
    /// what tells it apart, 22000 or higher.
    pub(super) fn product(name: &str, build: Option<&str>) -> String {
        match name.strip_prefix("Windows 10") {
            Some(edition) if build.and_then(|b| b.parse().ok()).unwrap_or(0) >= 22000u32 => {
                format!("Windows 11{edition}")
            }
            _ => name.to_owned(),
        }
    }

    pub fn os_description() -> Option<String> {
        const CV: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
        let name = string_value(HKEY_LOCAL_MACHINE, CV, "ProductName")?;
        let disp = string_value(HKEY_LOCAL_MACHINE, CV, "DisplayVersion");
        let build = string_value(HKEY_LOCAL_MACHINE, CV, "CurrentBuildNumber");
        let ubr = dword_value(HKEY_LOCAL_MACHINE, CV, "UBR");
        let mut s = product(&name, build.as_deref());
        if let Some(d) = disp {
            s.push_str(&format!(" {d}"));
        }
        if let Some(b) = build {
            s.push_str(&format!(" (build {b}"));
            if let Some(u) = ubr {
                s.push_str(&format!(".{u}"));
            }
            s.push(')');
        }
        Some(s)
    }

    /// How the Windows Time service is set to keep the clock right
    /// (learn.microsoft.com/en-us/windows-server/networking/windows-time-service/windows-time-service-tools-and-settings).
    pub fn time_service() -> Vec<String> {
        const W32: &str = r"SYSTEM\CurrentControlSet\Services\W32Time";
        const POLICY: &str = r"SOFTWARE\Policies\Microsoft\W32Time\Parameters";
        let mut out = Vec::new();
        out.push(match dword_value(HKEY_LOCAL_MACHINE, W32, "Start") {
            None => "there is no Windows Time service".into(),
            Some(n) => format!(
                "Windows Time service start type: {}",
                match n {
                    2 => "automatic".into(),
                    3 => "manual".into(),
                    4 => "disabled".into(),
                    n => n.to_string(),
                }
            ),
        });
        let own = format!(r"{W32}\Parameters");
        for (from, key) in [("setting", own.as_str()), ("policy", POLICY)] {
            for name in ["Type", "NtpServer"] {
                if let Some(v) = string_value(HKEY_LOCAL_MACHINE, key, name) {
                    let means = match v.as_str() {
                        "NoSync" => " (from nowhere)",
                        "NTP" => " (from the servers in NtpServer)",
                        "NT5DS" => " (from the domain)",
                        "AllSync" => " (from the domain and the servers in NtpServer)",
                        _ => "",
                    };
                    out.push(format!("{from} {name}: {v}{means}"));
                }
            }
        }
        out
    }

    // ------------------------------------------------------------ snapshot

    use serde::{Deserialize, Serialize};

    #[allow(non_camel_case_types, non_snake_case, dead_code)]
    #[derive(Deserialize, Debug)]
    struct Win32_ShadowCopy {
        ID: String,
        DeviceObject: String,
        VolumeName: Option<String>,
    }

    #[allow(non_snake_case)]
    #[derive(Serialize)]
    struct CreateIn {
        Volume: String,
        Context: String,
    }

    #[allow(non_snake_case)]
    #[derive(Deserialize)]
    struct CreateOut {
        ReturnValue: u32,
        ShadowID: Option<String>,
    }

    pub struct Shadow {
        pub id: String,
        pub device: String,
    }

    const CREATE_DOC: &str =
        "https://learn.microsoft.com/en-us/previous-versions/windows/desktop/vsswmi/create-method-in-class-win32-shadowcopy";

    #[allow(non_snake_case)]
    #[derive(Deserialize)]
    struct ShadowRow {
        ID: String,
        VolumeName: Option<String>,
        InstallDate: Option<String>,
        ClientAccessible: Option<bool>,
    }

    /// Every snapshot on the host.
    pub fn shadows() -> Result<Vec<crate::windows::ShadowInfo>, String> {
        let con = wmi::WMIConnection::new().map_err(|e| format!("WMI connection: {e}"))?;
        let rows: Vec<ShadowRow> = con
            .raw_query("SELECT ID, VolumeName, InstallDate, ClientAccessible FROM Win32_ShadowCopy")
            .map_err(|e| format!("list of snapshots: {e}"))?;
        Ok(rows
            .into_iter()
            .map(|r| crate::windows::ShadowInfo {
                id: r.ID,
                volume: r.VolumeName.unwrap_or_default(),
                created_utc: r
                    .InstallDate
                    .and_then(|d| crate::windows::live::paths::cim_datetime_utc(&d)),
                client_accessible: r.ClientAccessible,
            })
            .collect())
    }

    /// Win32_ShadowCopy.Create(volume, "ClientAccessible"), as the script
    /// does, then its device path. The snapshot goes again when that fails.
    pub fn create_shadow(volume: &str) -> Result<Shadow, String> {
        let con = wmi::WMIConnection::new().map_err(|e| format!("WMI connection: {e}"))?;
        let out: CreateOut = con
            .exec_class_method::<Win32_ShadowCopy, _>(
                "Create",
                CreateIn {
                    Volume: format!("{}\\", volume.trim_end_matches('\\')),
                    Context: "ClientAccessible".into(),
                },
            )
            .map_err(|e| format!("Win32_ShadowCopy.Create: {e}"))?;
        if out.ReturnValue != 0 {
            return Err(format!(
                "Win32_ShadowCopy.Create returned {} (the codes are listed at {CREATE_DOC})",
                out.ReturnValue
            ));
        }
        let id = out
            .ShadowID
            .ok_or("Win32_ShadowCopy.Create returned no ShadowID")?;
        let found: Result<Vec<Win32_ShadowCopy>, _> = con.raw_query(format!(
            "SELECT ID, DeviceObject, VolumeName FROM Win32_ShadowCopy WHERE ID = '{id}'"
        ));
        let why = match found {
            Ok(v) => match v.into_iter().next() {
                Some(s) => {
                    return Ok(Shadow {
                        id,
                        device: s.DeviceObject,
                    })
                }
                None => format!("snapshot {id} was created but the query does not find it"),
            },
            Err(e) => format!("query for snapshot {id}: {e}"),
        };
        Err(match delete_shadow(&id) {
            Ok(()) => format!("{why}; it was removed again"),
            Err(e) => format!("{why}; and it was NOT removed again: {e}"),
        })
    }

    /// Delete the one snapshot `id` (never any other).
    pub fn delete_shadow(id: &str) -> Result<(), String> {
        let con = wmi::WMIConnection::new().map_err(|e| format!("WMI connection: {e}"))?;
        con.delete_instance(&format!("Win32_ShadowCopy.ID=\"{id}\""))
            .map_err(|e| format!("delete snapshot {id}: {e}"))?;
        let left: Vec<Win32_ShadowCopy> = con
            .raw_query(format!(
                "SELECT ID, DeviceObject, VolumeName FROM Win32_ShadowCopy WHERE ID = '{id}'"
            ))
            .map_err(|e| format!("query after deleting {id}: {e}"))?;
        if left.is_empty() {
            Ok(())
        } else {
            Err(format!("snapshot {id} is still listed after the delete"))
        }
    }
}

#[cfg(windows)]
pub use imp::*;

#[cfg(not(windows))]
mod imp {
    pub fn enumerated_attributes(_: &std::path::Path) -> Option<u32> {
        None
    }
    pub fn owner_sid(_: &std::fs::File) -> Option<String> {
        None
    }
    pub fn builtin_account(_: &str) -> Option<String> {
        None
    }
}

#[cfg(not(windows))]
pub use imp::*;

#[cfg(all(test, windows))]
mod tests {
    use super::imp::product;

    #[test]
    fn windows_11_is_not_called_windows_10() {
        for (name, build, want) in [
            ("Windows 10 Enterprise", "26200", "Windows 11 Enterprise"),
            ("Windows 10 Pro", "22000", "Windows 11 Pro"),
            ("Windows 10 Pro", "19045", "Windows 10 Pro"),
            ("Windows 11 Pro", "28000", "Windows 11 Pro"),
            (
                "Windows Server 2025 Datacenter",
                "26100",
                "Windows Server 2025 Datacenter",
            ),
        ] {
            assert_eq!(product(name, Some(build)), want);
        }
        assert_eq!(product("Windows 10 Pro", None), "Windows 10 Pro");
    }
}
