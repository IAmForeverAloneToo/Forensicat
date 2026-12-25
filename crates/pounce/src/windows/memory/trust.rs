//! What the process rules ask about a program file: is it still there, and
//! is it signed. Nothing is fetched from the network for either.

use std::os::windows::io::AsRawHandle;
use std::ptr::{null, null_mut};

use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::WinTrust::{
    WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_FILE_INFO,
    WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE, WTD_REVOCATION_CHECK_NONE,
    WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
};

use crate::memory::{Files, Proc};
use crate::windows::live::paths::{not_local, verbatim};
use crate::windows::live::sys::{is_remote_drive, wide};

use super::Dll;

type Verify = unsafe extern "system" fn(HANDLE, *mut GUID, *mut core::ffi::c_void) -> i32;
type Acquire = unsafe extern "system" fn(
    *mut isize,
    *const GUID,
    *const u16,
    *const core::ffi::c_void,
    u32,
) -> i32;
type CalcHash = unsafe extern "system" fn(isize, HANDLE, *mut u32, *mut u8, u32) -> i32;
type EnumCatalog = unsafe extern "system" fn(isize, *const u8, u32, u32, *mut isize) -> isize;
type ReleaseCatalog = unsafe extern "system" fn(isize, isize, u32) -> i32;
type Release = unsafe extern "system" fn(isize, u32) -> i32;

/// The programs on this host's own disks.
pub struct Programs {
    dll: Result<Dll, String>,
}

impl Programs {
    pub fn new() -> Self {
        Programs {
            dll: Dll::system("wintrust.dll"),
        }
    }

    /// The signature inside the file. A revoked certificate is not found
    /// out: that needs the network.
    unsafe fn embedded(&self, d: &Dll, path: &[u16]) -> Result<bool, String> {
        let verify: Verify = d.function(c"WinVerifyTrust")?;
        let mut file = WINTRUST_FILE_INFO {
            cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
            pcwszFilePath: path.as_ptr(),
            ..Default::default()
        };
        let mut data = WINTRUST_DATA {
            cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
            dwUIChoice: WTD_UI_NONE,
            dwUnionChoice: WTD_CHOICE_FILE,
            dwStateAction: WTD_STATEACTION_VERIFY,
            dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE,
            ..Default::default()
        };
        data.Anonymous.pFile = &mut file;
        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        let data_at: *mut WINTRUST_DATA = &mut data;
        let r = verify(INVALID_HANDLE_VALUE, &mut action, data_at.cast());
        (*data_at).dwStateAction = WTD_STATEACTION_CLOSE;
        verify(INVALID_HANDLE_VALUE, &mut action, data_at.cast());
        Ok(r == 0)
    }

    /// Whether one of Windows' catalogs lists the file, which is how most
    /// of Windows' own programs are signed.
    unsafe fn catalogued(&self, d: &Dll, f: &std::fs::File) -> Result<bool, String> {
        let acquire: Acquire = d.function(c"CryptCATAdminAcquireContext2")?;
        let calc: CalcHash = d.function(c"CryptCATAdminCalcHashFromFileHandle2")?;
        let find: EnumCatalog = d.function(c"CryptCATAdminEnumCatalogFromHash")?;
        let release_catalog: ReleaseCatalog = d.function(c"CryptCATAdminReleaseCatalogContext")?;
        let release: Release = d.function(c"CryptCATAdminReleaseContext")?;
        for algorithm in ["SHA256", "SHA1"] {
            let a = wide(algorithm);
            let mut ctx = 0isize;
            if acquire(&mut ctx, null(), a.as_ptr(), null(), 0) == 0 {
                continue;
            }
            let mut hash = [0u8; 64];
            let mut n = hash.len() as u32;
            let mut found = false;
            if calc(ctx, f.as_raw_handle(), &mut n, hash.as_mut_ptr(), 0) != 0 {
                let c = find(ctx, hash.as_ptr(), n, 0, null_mut());
                if c != 0 {
                    found = true;
                    release_catalog(ctx, c, 0);
                }
            }
            release(ctx, 0);
            if found {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

impl Files for Programs {
    fn exists(&self, p: &Proc) -> Option<bool> {
        let path = p.path.as_deref()?;
        if not_local(path, is_remote_drive).is_some() {
            return None;
        }
        match std::fs::symlink_metadata(verbatim(path)) {
            Ok(_) => Some(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(false),
            Err(_) => None,
        }
    }

    fn signed(&self, path: &str) -> Result<bool, String> {
        if let Some(why) = not_local(path, is_remote_drive) {
            return Err(why);
        }
        let d = self.dll.as_ref().map_err(String::clone)?;
        let p = verbatim(path);
        let f = std::fs::File::open(&p).map_err(|e| e.to_string())?;
        unsafe { Ok(self.embedded(d, &wide(&p.to_string_lossy()))? || self.catalogued(d, &f)?) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Wine has no catalogs and its programs no signature, so most of this
    /// needs a real Windows:
    /// notepad.exe is signed by catalog, and Explorer in the file itself.
    #[test]
    fn signatures() {
        let p = Programs::new();
        let me = std::env::current_exe().unwrap();
        let me = me.to_string_lossy();
        let there = |path: &str| {
            p.exists(&Proc {
                path: Some(path.into()),
                ..Proc::default()
            })
        };
        assert_eq!(there(&me), Some(true));
        assert_eq!(there(r"C:\no\such\program.exe"), Some(false));
        assert_eq!(there(r"\\server\share\x.exe"), None);
        assert!(p.signed(r"\\server\share\x.exe").is_err());
        if std::env::var_os("WINEPREFIX").is_none() {
            assert_eq!(p.signed(&me), Ok(false));
            assert_eq!(p.signed(r"C:\Windows\System32\notepad.exe"), Ok(true));
            assert_eq!(p.signed(r"C:\Windows\explorer.exe"), Ok(true));
        }
    }
}
