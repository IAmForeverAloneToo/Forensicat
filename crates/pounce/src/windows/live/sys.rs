//! Small safe wrappers over the Windows calls the live readers use.

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::ptr::{null, null_mut};

use forensicat_core::live::{filetime_utc, Account};
use windows_sys::Wdk::System::SystemInformation::NtQuerySystemInformation;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, ERROR_INSUFFICIENT_BUFFER, FILETIME, HANDLE,
};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::{
    GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, LookupAccountSidW,
    TokenElevation, TokenIntegrityLevel, TokenSessionId, TokenStatistics, TokenUser, PSID,
    SID_NAME_USE, TOKEN_INFORMATION_CLASS, TOKEN_MANDATORY_LABEL, TOKEN_QUERY, TOKEN_STATISTICS,
    TOKEN_USER,
};
use windows_sys::Win32::Storage::FileSystem::{GetDriveTypeW, QueryDosDeviceW};
use windows_sys::Win32::System::Environment::ExpandEnvironmentStringsW;
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, RegQueryInfoKeyW, RegQueryValueExW, HKEY, KEY_READ,
    REG_EXPAND_SZ, REG_SZ,
};
use windows_sys::Win32::System::Threading::OpenProcessToken;

use super::paths::DeviceMap;

pub fn wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

/// UTF-16 units up to the first NUL.
pub fn until_nul(b: &[u16]) -> &[u16] {
    &b[..b.iter().position(|&c| c == 0).unwrap_or(b.len())]
}

/// # Safety
/// `p` is null or points at a NUL-terminated string.
pub unsafe fn pwstr(p: *const u16) -> Vec<u16> {
    if p.is_null() {
        return Vec::new();
    }
    let mut n = 0;
    while *p.add(n) != 0 {
        n += 1;
    }
    std::slice::from_raw_parts(p, n).to_vec()
}

pub fn last_error() -> u32 {
    unsafe { GetLastError() }
}

/// An error code with Windows' own words for it.
pub fn error_text(code: u32) -> String {
    let e = std::io::Error::from_raw_os_error(code as i32).to_string();
    // "Access is denied. (os error 5)"
    match e.rsplit_once(" (os error") {
        Some((m, _)) => format!("{} (error {code})", m.trim_end_matches('.')),
        None => format!("error {code}"),
    }
}

pub fn status_text(status: i32) -> String {
    format!("NTSTATUS 0x{:08X}", status as u32)
}

/// A buffer aligned for any structure Windows fills in.
pub struct Buf(Vec<u64>);

impl Buf {
    pub fn new(bytes: usize) -> Self {
        Buf(vec![0; bytes.div_ceil(8).max(1)])
    }
    pub fn len(&self) -> usize {
        self.0.len() * 8
    }
    pub fn ptr<T>(&mut self) -> *mut T {
        self.0.as_mut_ptr().cast()
    }
    /// The structure at `offset`, or `None` when it would not fit.
    pub fn at<T: Copy>(&self, offset: usize) -> Option<T> {
        let end = offset.checked_add(std::mem::size_of::<T>())?;
        if end > self.len() {
            return None;
        }
        Some(unsafe {
            self.0
                .as_ptr()
                .cast::<u8>()
                .add(offset)
                .cast::<T>()
                .read_unaligned()
        })
    }
    /// `bytes` bytes of UTF-16 at an address inside this buffer.
    pub fn units(&self, ptr: *const u16, bytes: usize) -> Option<Vec<u16>> {
        let start = (ptr as usize).checked_sub(self.0.as_ptr() as usize)?;
        (start.checked_add(bytes)? <= self.len()).then(|| {
            (0..bytes / 2)
                .filter_map(|i| self.at::<u16>(start + 2 * i))
                .collect()
        })
    }
}

/// `NtQuerySystemInformation`, with the buffer grown until it fits.
pub fn system_information(class: i32) -> Result<Buf, String> {
    const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004_u32 as i32;
    let mut size = 1 << 18;
    for _ in 0..12 {
        let mut b = Buf::new(size);
        let mut need = 0u32;
        let st = unsafe { NtQuerySystemInformation(class, b.ptr(), b.len() as u32, &mut need) };
        if st == STATUS_INFO_LENGTH_MISMATCH {
            // the list can grow between two calls
            size = (need as usize + (64 << 10)).max(size * 2);
            continue;
        }
        if st < 0 {
            return Err(format!(
                "NtQuerySystemInformation({class}): {}",
                status_text(st)
            ));
        }
        return Ok(b);
    }
    Err(format!(
        "NtQuerySystemInformation({class}): the list kept growing"
    ))
}

/// When the system started: `BootTime`, the first field of
/// SystemTimeOfDayInformation.
pub fn boot_utc() -> Option<String> {
    const SYSTEM_TIME_OF_DAY_INFORMATION: i32 = 3;
    let mut b = Buf::new(48);
    let mut n = 0;
    let st =
        unsafe { NtQuerySystemInformation(SYSTEM_TIME_OF_DAY_INFORMATION, b.ptr(), 48, &mut n) };
    if st < 0 {
        return None;
    }
    filetime_utc(b.at::<i64>(0)? as u64)
}

pub fn ft(t: FILETIME) -> u64 {
    (u64::from(t.dwHighDateTime) << 32) | u64::from(t.dwLowDateTime)
}

pub struct Handle(pub HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}

// -------------------------------------------------------------- accounts

/// # Safety
/// `sid` points at a valid SID.
pub unsafe fn sid_string(sid: PSID) -> Option<String> {
    let mut p = null_mut();
    if ConvertSidToStringSidW(sid, &mut p) == 0 {
        return None;
    }
    let s = String::from_utf16_lossy(&pwstr(p));
    LocalFree(p.cast());
    Some(s)
}

/// SIDs to names, each looked up once. Windows asks a domain controller for
/// a domain account's name.
#[derive(Default)]
pub struct Accounts(std::collections::HashMap<String, Option<String>>);

impl Accounts {
    /// # Safety
    /// `sid` points at a valid SID.
    pub unsafe fn account(&mut self, sid: PSID) -> Option<Account> {
        let text = sid_string(sid)?;
        let name = self
            .0
            .entry(text.clone())
            .or_insert_with(|| account_name(sid))
            .clone();
        Some(Account {
            sid: Some(text),
            uid: None,
            name,
        })
    }

    /// The account of a SID given as bytes (WMI's `CreatorSID`).
    pub fn of_bytes(&mut self, sid: &[u8]) -> Option<Account> {
        // revision, count, 6 bytes of authority, then `count` sub-authorities
        let count = *sid.get(1)? as usize;
        if sid[0] != 1 || count > 15 || sid.len() < 8 + 4 * count {
            return None;
        }
        let mut b = Buf::new(sid.len());
        unsafe {
            std::ptr::copy_nonoverlapping(sid.as_ptr(), b.ptr::<u8>(), sid.len());
            self.account(b.ptr())
        }
    }

    /// The account of a SID in text form (a key name under `HKEY_USERS`).
    pub fn of_text(&mut self, sid: &str) -> Account {
        use windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW;
        let w = wide(sid);
        let mut p: PSID = null_mut();
        unsafe {
            if ConvertStringSidToSidW(w.as_ptr(), &mut p) != 0 {
                let a = self.account(p);
                LocalFree(p.cast());
                if let Some(a) = a {
                    return a;
                }
            }
        }
        Account {
            sid: Some(sid.into()),
            ..Default::default()
        }
    }
}

unsafe fn account_name(sid: PSID) -> Option<String> {
    let mut name = [0u16; 512];
    let mut domain = [0u16; 512];
    let (mut n, mut d) = (name.len() as u32, domain.len() as u32);
    let mut kind: SID_NAME_USE = 0;
    if LookupAccountSidW(
        null(),
        sid,
        name.as_mut_ptr(),
        &mut n,
        domain.as_mut_ptr(),
        &mut d,
        &mut kind,
    ) == 0
    {
        return None;
    }
    let name = String::from_utf16_lossy(until_nul(&name));
    let domain = String::from_utf16_lossy(until_nul(&domain));
    Some(if domain.is_empty() {
        name
    } else {
        format!("{domain}\\{name}")
    })
}

// ---------------------------------------------------------------- tokens

pub struct TokenFacts {
    pub user: Option<Account>,
    pub logon_id: Option<String>,
    pub integrity: Option<String>,
    /// Or the error Windows gave.
    pub elevated: Result<bool, u32>,
    pub session_id: Option<u32>,
}

unsafe fn token_info(tok: &Handle, class: TOKEN_INFORMATION_CLASS) -> Result<Buf, u32> {
    let mut need = 0u32;
    GetTokenInformation(tok.0, class, null_mut(), 0, &mut need);
    if need == 0 {
        return Err(GetLastError());
    }
    let mut b = Buf::new(need as usize);
    if GetTokenInformation(tok.0, class, b.ptr(), b.len() as u32, &mut need) == 0 {
        return Err(GetLastError());
    }
    Ok(b)
}

/// A class whose answer is one number. Windows takes no other length than
/// four bytes for these, and does not say so when asked for the length.
unsafe fn token_number(tok: &Handle, class: TOKEN_INFORMATION_CLASS) -> Result<u32, u32> {
    let (mut v, mut need) = (0u32, 0u32);
    if GetTokenInformation(tok.0, class, (&mut v as *mut u32).cast(), 4, &mut need) == 0 {
        return Err(GetLastError());
    }
    Ok(v)
}

/// The SID of the account pounce runs as.
pub fn user_sid() -> Option<String> {
    use windows_sys::Win32::System::Threading::GetCurrentProcess;
    unsafe {
        let mut h: HANDLE = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut h) == 0 {
            return None;
        }
        let b = token_info(&Handle(h), TokenUser).ok()?;
        sid_string(b.at::<TOKEN_USER>(0)?.User.Sid)
    }
}

/// The account, logon, integrity level and elevation of a process.
pub fn token_facts(process: HANDLE, accounts: &mut Accounts) -> Result<TokenFacts, u32> {
    unsafe {
        let mut h: HANDLE = null_mut();
        if OpenProcessToken(process, TOKEN_QUERY, &mut h) == 0 {
            return Err(GetLastError());
        }
        let tok = Handle(h);
        let user = token_info(&tok, TokenUser)
            .ok()
            .and_then(|b| b.at::<TOKEN_USER>(0).map(|u| (b, u)))
            .and_then(|(_b, u)| accounts.account(u.User.Sid));
        let logon_id = token_info(&tok, TokenStatistics)
            .ok()
            .and_then(|b| b.at::<TOKEN_STATISTICS>(0))
            .map(|s| {
                let l = s.AuthenticationId;
                format!(
                    "0x{:x}",
                    (u64::from(l.HighPart as u32) << 32) | u64::from(l.LowPart)
                )
            });
        let integrity = token_info(&tok, TokenIntegrityLevel)
            .ok()
            .and_then(|b| b.at::<TOKEN_MANDATORY_LABEL>(0).map(|l| (b, l)))
            .map(|(_b, l)| {
                let n = *GetSidSubAuthorityCount(l.Label.Sid);
                integrity_name(*GetSidSubAuthority(l.Label.Sid, u32::from(n.max(1) - 1)))
            });
        let elevated = token_number(&tok, TokenElevation).map(|v| v != 0);
        let session_id = token_number(&tok, TokenSessionId).ok();
        Ok(TokenFacts {
            user,
            logon_id,
            integrity,
            elevated,
            session_id,
        })
    }
}

/// The SECURITY_MANDATORY_* values of winnt.h.
fn integrity_name(rid: u32) -> String {
    match rid {
        0x0000 => "untrusted".into(),
        0x1000 => "low".into(),
        0x2000 => "medium".into(),
        0x2100 => "medium_plus".into(),
        0x3000 => "high".into(),
        0x4000 => "system".into(),
        0x5000 => "protected".into(),
        n => format!("0x{n:x}"),
    }
}

// ----------------------------------------------------------------- disks

/// The drive letters and the devices behind them.
pub fn device_map() -> DeviceMap {
    let mut drives = Vec::new();
    for l in b'A'..=b'Z' {
        let drive = format!("{}:", l as char);
        let w = wide(&drive);
        let mut b = [0u16; 1024];
        let n = unsafe { QueryDosDeviceW(w.as_ptr(), b.as_mut_ptr(), b.len() as u32) };
        if n == 0 {
            continue;
        }
        let dev = String::from_utf16_lossy(until_nul(&b));
        // SUBST drives name another drive's folder, not a device
        if dev.starts_with(r"\Device\") {
            drives.push((dev, drive));
        }
    }
    let windir = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    DeviceMap::new(drives, windir)
}

pub fn is_remote_drive(root: &str) -> bool {
    const DRIVE_REMOTE: u32 = 4;
    let w = wide(root);
    unsafe { GetDriveTypeW(w.as_ptr()) == DRIVE_REMOTE }
}

pub fn expand(s: &str) -> String {
    let w = wide(s);
    unsafe {
        let n = ExpandEnvironmentStringsW(w.as_ptr(), null_mut(), 0);
        let mut b = vec![0u16; n as usize + 1];
        let n = ExpandEnvironmentStringsW(w.as_ptr(), b.as_mut_ptr(), b.len() as u32);
        if n == 0 || n as usize > b.len() {
            return s.into();
        }
        String::from_utf16_lossy(until_nul(&b))
    }
}

// -------------------------------------------------------------- registry

pub struct Key(HKEY);
impl Drop for Key {
    fn drop(&mut self) {
        unsafe {
            RegCloseKey(self.0);
        }
    }
}

impl Key {
    /// `view` is 0, `KEY_WOW64_64KEY` or `KEY_WOW64_32KEY`.
    pub fn open(root: HKEY, path: &str, view: u32) -> Result<Key, u32> {
        let p = wide(path);
        let mut k: HKEY = null_mut();
        match unsafe { RegOpenKeyExW(root, p.as_ptr(), 0, KEY_READ | view, &mut k) } {
            0 => Ok(Key(k)),
            e => Err(e),
        }
    }

    pub fn subkey(&self, name: &str, view: u32) -> Result<Key, u32> {
        Key::open(self.0, name, view)
    }

    /// The names of the keys below, and an error code when the list stopped
    /// early.
    pub fn subkeys(&self) -> (Vec<String>, Option<u32>) {
        const ERROR_NO_MORE_ITEMS: u32 = 259;
        let mut out = Vec::new();
        for i in 0.. {
            let mut b = [0u16; 256];
            let mut n = b.len() as u32;
            let r = unsafe {
                RegEnumKeyExW(
                    self.0,
                    i,
                    b.as_mut_ptr(),
                    &mut n,
                    null(),
                    null_mut(),
                    null_mut(),
                    null_mut(),
                )
            };
            match r {
                0 => out.push(String::from_utf16_lossy(&b[..n as usize])),
                ERROR_NO_MORE_ITEMS => break,
                e => return (out, Some(e)),
            }
        }
        (out, None)
    }

    pub fn modified_utc(&self) -> Option<String> {
        let mut t = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        let r = unsafe {
            RegQueryInfoKeyW(
                self.0,
                null_mut(),
                null_mut(),
                null(),
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
                &mut t,
            )
        };
        (r == 0).then(|| filetime_utc(ft(t))).flatten()
    }

    /// A text value as stored: `%SystemRoot%` stays as it is.
    pub fn text(&self, name: &str) -> Option<Vec<u16>> {
        const ERROR_MORE_DATA: u32 = 234;
        let w = wide(name);
        let mut size = 1024;
        loop {
            let mut b = Buf::new(size);
            let (mut kind, mut n) = (0, b.len() as u32);
            let r =
                unsafe { RegQueryValueExW(self.0, w.as_ptr(), null(), &mut kind, b.ptr(), &mut n) };
            if r == ERROR_MORE_DATA && (n as usize) > size && n < 16 << 20 {
                size = n as usize;
                continue;
            }
            if r != 0 || (kind != REG_SZ && kind != REG_EXPAND_SZ) {
                return None;
            }
            let units: Vec<u16> = (0..n as usize / 2).filter_map(|i| b.at(2 * i)).collect();
            let t = until_nul(&units).to_vec();
            return (!t.is_empty()).then_some(t);
        }
    }
}

impl Key {
    pub fn dword(&self, name: &str) -> Option<u32> {
        const REG_DWORD: u32 = 4;
        let w = wide(name);
        let (mut kind, mut v, mut n) = (0u32, 0u32, 4u32);
        let r = unsafe {
            RegQueryValueExW(
                self.0,
                w.as_ptr(),
                null(),
                &mut kind,
                (&mut v as *mut u32).cast(),
                &mut n,
            )
        };
        (r == 0 && kind == REG_DWORD && n == 4).then_some(v)
    }
}

/// Run a call that wants its buffer size first.
/// `f` gets a pointer, the size, and where to put the size it needs.
pub fn sized(mut f: impl FnMut(*mut u8, u32, &mut u32) -> i32) -> Result<Buf, u32> {
    let mut need = 0u32;
    let mut b = Buf::new(0);
    for _ in 0..6 {
        let len = b.len() as u32;
        if f(b.ptr(), len, &mut need) != 0 {
            return Ok(b);
        }
        let e = last_error();
        if e != ERROR_INSUFFICIENT_BUFFER {
            return Err(e);
        }
        b = Buf::new(need as usize + 64);
    }
    Err(ERROR_INSUFFICIENT_BUFFER)
}
