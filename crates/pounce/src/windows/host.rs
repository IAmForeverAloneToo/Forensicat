//! What pounce asks of the running Windows about itself: processes, the
//! clock, who owns a file, and deleting one that is in use.

use std::path::Path;
use std::ptr::null;

use forensicat_core::manifest::Clock;
use windows_sys::Win32::Foundation::FILETIME;
use windows_sys::Win32::Storage::FileSystem::{
    GetVolumeNameForVolumeMountPointW, MoveFileExW, MOVEFILE_DELAY_UNTIL_REBOOT,
};
use windows_sys::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows_sys::Win32::System::Time::{
    GetDynamicTimeZoneInformation, DYNAMIC_TIME_ZONE_INFORMATION, TIME_ZONE_ID_INVALID,
};

use super::api::{owner_sid, time_service};
use super::live::sys::{boot_utc, error_text, ft, last_error, until_nul, user_sid, wide, Handle};
use crate::log::now_utc;

/// When a process started, as a FILETIME.
pub fn pid_start(pid: u32) -> Option<String> {
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return None;
        }
        let h = Handle(h);
        let mut t: [FILETIME; 4] = std::mem::zeroed();
        let [a, b, c, d] = &mut t;
        if GetProcessTimes(h.0, a, b, c, d) == 0 {
            return None;
        }
        Some(ft(t[0]).to_string())
    }
}

/// Whether nobody but the system, an administrator, this user and whoever
/// owns pounce itself made `path`. An owner can always change a file.
pub fn trusted(path: &Path) -> Result<(), String> {
    const TRUSTED_INSTALLER: &str =
        "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
    const EVERYONE: &str = "S-1-1-0";
    let f = std::fs::File::open(path).map_err(|e| e.to_string())?;
    // FAT keeps no owner
    let Some(owner) = owner_sid(&f) else {
        return Ok(());
    };
    let pounce = || {
        let f = std::fs::File::open(std::env::current_exe().ok()?).ok()?;
        owner_sid(&f)
    };
    if ["S-1-5-18", "S-1-5-32-544", TRUSTED_INSTALLER, EVERYONE].contains(&owner.as_str())
        || user_sid().as_deref() == Some(owner.as_str())
        || pounce().as_deref() == Some(owner.as_str())
    {
        return Ok(());
    }
    Err(format!(
        "it belongs to {owner}, neither an administrator nor whoever runs or owns pounce"
    ))
}

/// The volume's own name (`\\?\Volume{...}\`) of a drive (`C:`).
pub fn volume_name(drive: &str) -> Option<String> {
    let at = wide(&format!("{}\\", drive.trim_end_matches('\\')));
    let mut b = [0u16; 64];
    let ok =
        unsafe { GetVolumeNameForVolumeMountPointW(at.as_ptr(), b.as_mut_ptr(), b.len() as u32) };
    (ok != 0).then(|| String::from_utf16_lossy(until_nul(&b)))
}

/// Have Windows delete a file when it starts next: for a program that runs.
pub fn delete_at_reboot(path: &Path) -> Result<(), String> {
    let w = wide(&path.to_string_lossy());
    if unsafe { MoveFileExW(w.as_ptr(), null(), MOVEFILE_DELAY_UNTIL_REBOOT) } == 0 {
        return Err(error_text(last_error()));
    }
    Ok(())
}

pub fn clock() -> Clock {
    let host_utc = now_utc();
    let mut z: DYNAMIC_TIME_ZONE_INFORMATION = unsafe { std::mem::zeroed() };
    const STANDARD: u32 = 1;
    const DAYLIGHT: u32 = 2;
    let (offset, name) = match unsafe { GetDynamicTimeZoneInformation(&mut z) } {
        TIME_ZONE_ID_INVALID => (None, None),
        id => {
            // UTC = local time + bias
            let extra = match id {
                STANDARD => z.StandardBias,
                DAYLIGHT => z.DaylightBias,
                _ => 0,
            };
            let key = String::from_utf16_lossy(until_nul(&z.TimeZoneKeyName));
            (
                Some(-i64::from(z.Bias + extra)),
                Some(key).filter(|k| !k.is_empty()),
            )
        }
    };
    Clock {
        host_utc,
        utc_offset_minutes: offset,
        time_zone: name,
        boot_utc: boot_utc(),
        sources: time_service(),
        check: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn this_process_and_its_files() {
        let me = std::process::id();
        assert!(pid_start(me).is_some_and(|s| s.parse::<u64>().unwrap() > 0));
        assert_eq!(pid_start(me), pid_start(me));
        assert_eq!(trusted(&std::env::current_exe().unwrap()), Ok(()));
        assert!(trusted(Path::new(r"C:\no such file")).is_err());
        let c = clock();
        assert!(c.utc_offset_minutes.unwrap().abs() <= 14 * 60);
        assert!(!c.sources.is_empty());
    }
}
