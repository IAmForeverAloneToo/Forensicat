//! What pounce asks of the running Windows about itself: processes, the
//! clock, who owns a file, and deleting one that is in use.

use std::fs::File;
use std::io;
use std::os::windows::io::FromRawHandle;
use std::path::{Component, Path, Prefix};
use std::ptr::{null, null_mut};

use forensicat_core::manifest::Clock;
use forensicat_core::private;
use windows_sys::Win32::Foundation::{LocalFree, FILETIME, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows_sys::Win32::Storage::FileSystem::{
    CreateDirectoryW, CreateFileW, GetDiskFreeSpaceExW, GetDriveTypeW, GetLogicalDrives,
    GetVolumeInformationW, GetVolumeNameForVolumeMountPointW, MoveFileExW, CREATE_NEW,
    FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_WRITE, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE,
    FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_WRITE_DATA, MOVEFILE_DELAY_UNTIL_REBOOT,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
    SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
use windows_sys::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows_sys::Win32::System::Time::{
    GetDynamicTimeZoneInformation, DYNAMIC_TIME_ZONE_INFORMATION, TIME_ZONE_ID_INVALID,
};

use super::api::{owner_sid, time_service};
use super::live::sys::{
    boot_utc, error_text, ft, is_remote_drive, last_error, until_nul, user_sid, wide, Handle,
};
use super::others::Drive;
use crate::log::{now_utc, Log};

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

/// A job of its own for a program pounce starts. Windows closes pounce's only
/// handle to it when pounce ends, however that happens, and the program ends
/// with the job.
pub struct Job(#[allow(dead_code)] Handle);

impl Job {
    pub fn of(child: &std::process::Child) -> Result<Job, String> {
        use std::os::windows::io::AsRawHandle;
        let failed = || Err(error_text(last_error()));
        unsafe {
            let h = CreateJobObjectW(null(), null());
            if h.is_null() {
                return failed();
            }
            let h = Handle(h);
            let mut i: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
            i.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            if SetInformationJobObject(
                h.0,
                JobObjectExtendedLimitInformation,
                (&raw const i).cast(),
                size_of_val(&i) as u32,
            ) == 0
                || AssignProcessToJobObject(h.0, child.as_raw_handle()) == 0
            {
                return failed();
            }
            Ok(Job(h))
        }
    }
}

/// What a run writes is for the system, administrators and the account it runs
/// as, whatever the folder it lies in lets others do.
pub fn private_output() {
    private::set(private::Maker {
        file: |path, append| {
            // winnt.h; what Rust's own `append` and `write` ask for
            const APPEND: u32 = (FILE_GENERIC_WRITE & !FILE_WRITE_DATA) | FILE_READ_ATTRIBUTES;
            let access = if append { APPEND } else { FILE_GENERIC_WRITE };
            let share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
            let p = wide_path(path);
            with_access(path, "", |sa| unsafe {
                let h = CreateFileW(
                    p.as_ptr(),
                    access,
                    share,
                    sa,
                    CREATE_NEW,
                    FILE_ATTRIBUTE_NORMAL,
                    null_mut(),
                );
                if h == INVALID_HANDLE_VALUE {
                    return Err(io::Error::last_os_error());
                }
                Ok(File::from_raw_handle(h))
            })
        },
        dir: |path| {
            let p = wide_path(path);
            with_access(path, "OICI", |sa| {
                match unsafe { CreateDirectoryW(p.as_ptr(), sa) } {
                    0 => Err(io::Error::last_os_error()),
                    _ => Ok(()),
                }
            })
        },
    });
}

/// A path as Windows takes it, one over 260 characters too.
fn wide_path(p: &Path) -> Vec<u16> {
    let full = std::path::absolute(p).unwrap_or_else(|_| p.into());
    let s = full.to_string_lossy().into_owned();
    if s.len() < 240 || s.starts_with(r"\\") {
        wide(&s)
    } else {
        wide(&format!(r"\\?\{s}"))
    }
}

/// Call `make` with the access list for a new file or folder, which leaves
/// out what the folder above would hand down. On a share the other computer
/// decides, whose accounts mean nothing here.
fn with_access<T>(
    path: &Path,
    inherit: &str,
    make: impl FnOnce(*const SECURITY_ATTRIBUTES) -> io::Result<T>,
) -> io::Result<T> {
    let full = std::path::absolute(path)?;
    let remote = match full.components().next() {
        Some(Component::Prefix(p)) => match p.kind() {
            Prefix::Disk(d) | Prefix::VerbatimDisk(d) => {
                is_remote_drive(&format!("{}:\\", char::from(d)))
            }
            _ => true,
        },
        _ => true,
    };
    if remote {
        return make(null());
    }
    let me = user_sid().unwrap_or_else(|| "BA".into());
    let list: String = ["SY", "BA", &me]
        .iter()
        .map(|who| format!("(A;{inherit};FA;;;{who})"))
        .collect();
    let text = wide(&format!("D:P{list}"));
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    unsafe {
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            text.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            null_mut(),
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };
        let r = make(&sa);
        LocalFree(sd);
        r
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

/// The fixed drives of this host but `system`, in the order of their letters.
/// A volume with no letter, or mounted in a folder, is not among them.
pub fn drives(system: &str, log: &mut Log) -> Vec<Drive> {
    // winbase.h
    const REMOVABLE: u32 = 2;
    const FIXED: u32 = 3;
    let mut seen: Vec<_> = volume_name(system).into_iter().collect();
    let mut out = Vec::new();
    let mask = unsafe { GetLogicalDrives() };
    for i in (0..26u8).filter(|i| mask & (1 << i) != 0) {
        let letter = format!("{}:", char::from(b'A' + i));
        if letter.eq_ignore_ascii_case(system) {
            continue;
        }
        let root = wide(&format!("{letter}\\"));
        match unsafe { GetDriveTypeW(root.as_ptr()) } {
            FIXED => {}
            REMOVABLE => {
                log.info(&format!("{letter} is a removable drive; not collected"));
                continue;
            }
            _ => continue,
        }
        // `subst` makes a letter for a folder, which has no volume of its own
        let Some(name) = volume_name(&letter) else {
            log.info(&format!(
                "{letter} has no volume of its own, like a letter subst makes for a folder; not collected"
            ));
            continue;
        };
        if seen.contains(&name) {
            log.info(&format!(
                "{letter} is a second letter of a volume already listed"
            ));
            continue;
        }
        seen.push(name);
        out.push(describe(letter, &root));
    }
    for d in &out {
        log.info(&format!(
            "other drive {}: {}",
            d.letter,
            match &d.problem {
                Some(p) => format!("not readable: {p}"),
                None => format!("{}, {} bytes", d.filesystem, d.total.unwrap_or(0)),
            }
        ));
    }
    out
}

fn describe(letter: String, root: &[u16]) -> Drive {
    let mut d = Drive {
        letter,
        ..Drive::default()
    };
    let (mut label, mut fs) = ([0u16; 261], [0u16; 261]);
    let ok = unsafe {
        GetVolumeInformationW(
            root.as_ptr(),
            label.as_mut_ptr(),
            label.len() as u32,
            null_mut(),
            null_mut(),
            null_mut(),
            fs.as_mut_ptr(),
            fs.len() as u32,
        )
    };
    if ok == 0 {
        // a drive BitLocker holds locked answers like this
        d.problem = Some(error_text(last_error()));
        return d;
    }
    d.label = String::from_utf16_lossy(until_nul(&label));
    d.filesystem = String::from_utf16_lossy(until_nul(&fs));
    let (mut total, mut free) = (0u64, 0u64);
    if unsafe { GetDiskFreeSpaceExW(root.as_ptr(), null_mut(), &mut total, &mut free) } != 0 {
        d.total = Some(total);
        d.free = Some(free);
    }
    d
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

    /// The access list of a file or folder, as text.
    fn access(p: &Path) -> String {
        use std::os::windows::fs::OpenOptionsExt;
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Security::Authorization::ConvertSecurityDescriptorToStringSecurityDescriptorW;
        use windows_sys::Win32::Security::{GetKernelObjectSecurity, DACL_SECURITY_INFORMATION};
        const BACKUP_SEMANTICS: u32 = 0x0200_0000;
        let f = File::options()
            .read(true)
            .custom_flags(BACKUP_SEMANTICS)
            .open(p)
            .unwrap();
        let mut b = vec![0u64; 512];
        let (mut n, mut text) = (0, null_mut());
        unsafe {
            let ok = GetKernelObjectSecurity(
                f.as_raw_handle(),
                DACL_SECURITY_INFORMATION,
                b.as_mut_ptr().cast(),
                4096,
                &mut n,
            );
            assert_ne!(ok, 0);
            let ok = ConvertSecurityDescriptorToStringSecurityDescriptorW(
                b.as_mut_ptr().cast(),
                SDDL_REVISION_1,
                DACL_SECURITY_INFORMATION,
                &mut text,
                &mut n,
            );
            assert_ne!(ok, 0);
            let s = std::slice::from_raw_parts(text, n as usize);
            String::from_utf16_lossy(until_nul(s))
        }
    }

    #[test]
    fn what_a_run_writes_is_not_for_everybody() {
        private_output();
        let d = std::env::temp_dir().join(format!("pounce-private-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        // as the root of a drive hands it down
        let open = std::process::Command::new("icacls")
            .arg(&d)
            .args([
                "/grant",
                "*S-1-5-11:(OI)(CI)M",
                "/grant",
                "*S-1-5-32-545:(OI)(CI)RX",
            ])
            .output()
            .unwrap();
        assert!(open.status.success(), "{open:?}");
        let long = d.join("n".repeat(200)).join("m".repeat(100));
        private::dir(long.parent().unwrap()).unwrap();
        let (file, log, dir) = (d.join("file"), d.join("log"), d.join("dir"));
        let mut f = private::file(&file).unwrap();
        io::Write::write_all(&mut f, b"abc").unwrap();
        let mut l = private::log(&log).unwrap();
        io::Write::write_all(&mut l, b"abc").unwrap();
        private::file(&long).unwrap();
        private::dir(&dir).unwrap();
        std::fs::write(dir.join("in it"), b"x").unwrap();
        for p in [&file, &log, &long, &dir, &dir.join("in it")] {
            let a = access(p);
            assert!(a.contains(";SY)") && a.contains(";BA)"), "{a}");
            // Authenticated Users, Users, Everyone
            for who in [";AU)", ";BU)", ";WD)"] {
                assert!(!a.contains(who), "{}: {a}", p.display());
            }
        }
        // it can be read back, and nothing takes its place
        assert_eq!(std::fs::read(&file).unwrap(), b"abc");
        assert_eq!(
            private::file(&file).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        assert!(private::dir(&dir).is_err());
        drop((f, l));
        io::Write::write_all(&mut private::again(&file).unwrap(), b"d").unwrap();
        assert_eq!(std::fs::read(&file).unwrap(), b"d");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn the_system_drive_is_none_of_the_others() {
        let system = std::env::var("SystemDrive").unwrap();
        let p = std::env::temp_dir().join(format!("pounce-drives-{}.log", std::process::id()));
        let mut log = Log::create(&p).unwrap();
        let got = drives(&system, &mut log);
        assert!(got.iter().all(|d| d.letter != system), "{got:?}");
        for d in got.iter().filter(|d| d.problem.is_none()) {
            assert!(!d.filesystem.is_empty() && d.total > d.free, "{d:?}");
        }
        // asked as another drive, the system drive is there and NTFS
        let got = drives("B:", &mut log);
        let c = got.iter().find(|d| d.letter == system).unwrap();
        assert_eq!(c.filesystem, "NTFS");
        drop(log);
        std::fs::remove_file(p).unwrap();
    }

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
