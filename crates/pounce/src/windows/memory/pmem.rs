//! WinPmem's driver: loaded by WinPmem's own program, read here, unloaded
//! and checked for here.
//!
//! The device, its control codes and the information it gives are those of
//! WinPmem's source: github.com/Velocidex/WinPmem, go-winpmem/api.go and
//! imager.go, src/userspace_interface/.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};

use windows_sys::Win32::System::Kernel::PROCESSOR_NUMBER;
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, ControlService, DeleteService, OpenSCManagerW, OpenServiceW,
    QueryServiceStatus, SC_HANDLE, SC_MANAGER_CONNECT, SERVICE_CONTROL_STOP, SERVICE_QUERY_STATUS,
    SERVICE_STATUS, SERVICE_STOP, SERVICE_STOPPED,
};
use windows_sys::Win32::System::SystemInformation::GROUP_AFFINITY;
use windows_sys::Win32::System::Threading::{
    GetCurrentProcessorNumberEx, GetCurrentThread, SetThreadGroupAffinity,
};
use windows_sys::Win32::System::IO::DeviceIoControl;

use crate::command::{self, Outcome};
use crate::memory::Physical;
use crate::windows::live::service::driver_loaded;
use crate::windows::live::sys::{error_text, last_error, wide};

/// The device WinPmem's driver makes, whatever its service is called.
pub const DEVICE: &str = r"\\.\pmem";

const ERROR_FILE_NOT_FOUND: i32 = 2;
const ERROR_SERVICE_DOES_NOT_EXIST: u32 = 1060;
const ERROR_SERVICE_NOT_ACTIVE: u32 = 1062;
const ERROR_SERVICE_MARKED_FOR_DELETE: u32 = 1072;

fn open_device() -> io::Result<File> {
    const FILE_SHARE_READ_WRITE: u32 = 3;
    File::options()
        .read(true)
        .write(true)
        .share_mode(FILE_SHARE_READ_WRITE)
        .open(DEVICE)
}

/// Whether some driver already serves the device: one that is not ours to
/// use or to unload.
pub fn device_present() -> bool {
    !matches!(open_device(), Err(e) if e.raw_os_error() == Some(ERROR_FILE_NOT_FOUND))
}

struct Service(SC_HANDLE);
impl Drop for Service {
    fn drop(&mut self) {
        unsafe {
            CloseServiceHandle(self.0);
        }
    }
}

/// Our service, or `None` when there is none of that name.
fn service(name: &str) -> Result<Option<Service>, String> {
    const DELETE: u32 = 0x0001_0000;
    unsafe {
        let m = OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT);
        if m.is_null() {
            return Err(format!("OpenSCManager: {}", error_text(last_error())));
        }
        let m = Service(m);
        let n = wide(name);
        let access = SERVICE_STOP | SERVICE_QUERY_STATUS | DELETE;
        let s = OpenServiceW(m.0, n.as_ptr(), access);
        if !s.is_null() {
            return Ok(Some(Service(s)));
        }
        match last_error() {
            ERROR_SERVICE_DOES_NOT_EXIST => Ok(None),
            e => Err(format!("OpenService {name}: {}", error_text(e))),
        }
    }
}

/// Stop the driver and delete its service.
fn remove_service(name: &str) -> Result<(), String> {
    let Some(s) = service(name)? else {
        return Ok(());
    };
    unsafe {
        let mut st: SERVICE_STATUS = std::mem::zeroed();
        if ControlService(s.0, SERVICE_CONTROL_STOP, &mut st) == 0 {
            let e = last_error();
            if e != ERROR_SERVICE_NOT_ACTIVE {
                return Err(format!("stopping {name}: {}", error_text(e)));
            }
        } else {
            let t = Instant::now();
            while st.dwCurrentState != SERVICE_STOPPED && t.elapsed() < Duration::from_secs(20) {
                std::thread::sleep(Duration::from_millis(100));
                if QueryServiceStatus(s.0, &mut st) == 0 {
                    break;
                }
            }
        }
        if DeleteService(s.0) == 0 {
            let e = last_error();
            if e != ERROR_SERVICE_MARKED_FOR_DELETE {
                return Err(format!("deleting {name}: {}", error_text(e)));
            }
        }
    }
    drop(s);
    // the service goes once the last handle to it is closed
    let t = Instant::now();
    while service(name)?.is_some() {
        if t.elapsed() > Duration::from_secs(10) {
            return Err(format!(
                "the service {name} is still there after its deletion"
            ));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Ok(())
}

/// The loaded driver. Unloaded when dropped, if [`Driver::unload`] was not
/// called.
pub struct Driver {
    service: String,
    file: PathBuf,
    loaded: bool,
}

impl Driver {
    /// How to get rid of it by hand.
    pub fn removal(service: &str, file: &Path) -> String {
        format!(
            "sc stop {service} & sc delete {service} & del \"{}\"",
            file.display()
        )
    }

    /// Have `tool` write its driver to `file` and start it as `service`,
    /// its output going to `out`.
    pub fn load(tool: &Path, service: &str, file: &Path, out: &File) -> Result<Driver, String> {
        let mut d = Driver {
            service: service.into(),
            file: file.into(),
            loaded: true,
        };
        let args = [
            "install",
            "--driver_path",
            &file.to_string_lossy(),
            "--service_name",
            service,
        ]
        .map(str::to_string);
        let r = match command::run(tool, &args, out, Duration::from_secs(120)) {
            Ok(Outcome::Exited(0)) => match open_device() {
                Ok(_) => return Ok(d),
                Err(e) => format!("the driver did not start: {DEVICE}: {e}"),
            },
            Ok(o) => format!(
                "the driver was not loaded: {} ended with {o:?}",
                tool.display()
            ),
            Err(e) => format!("{} could not be run: {e}", tool.display()),
        };
        // a failed start leaves the service and the file behind
        Err(match d.unload() {
            Ok(()) => r,
            Err(e) => format!("{r}; and {e}"),
        })
    }

    /// Unload it, delete its service and its file, and check that all of it
    /// is gone.
    pub fn unload(&mut self) -> Result<(), String> {
        self.loaded = false;
        let mut left = Vec::new();
        if let Err(e) = remove_service(&self.service) {
            left.push(e);
        }
        match std::fs::remove_file(&self.file) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => {
                left.push(format!("{} not deleted: {e}", self.file.display()))
            }
            _ => {}
        }
        if device_present() {
            left.push(format!("{DEVICE} still answers"));
        }
        let name = self
            .file
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        match driver_loaded(&name) {
            Ok(false) => {}
            Ok(true) => left.push(format!("{name} is still among the kernel's drivers")),
            Err(e) => left.push(format!("whether {name} is still loaded is unknown: {e}")),
        }
        if left.is_empty() {
            Ok(())
        } else {
            Err(format!(
                "the driver was NOT cleanly removed ({}); remove it with: {}",
                left.join("; "),
                Driver::removal(&self.service, &self.file)
            ))
        }
    }
}

/// Take away what a killed run left: `pounce cleanup`.
pub fn remove_left(service: &str, file: &Path) -> Result<(), String> {
    Driver {
        service: service.into(),
        file: file.into(),
        loaded: false,
    }
    .unload()
}

impl Drop for Driver {
    fn drop(&mut self) {
        if self.loaded {
            let _ = self.unload();
        }
    }
}

/// What the driver says of the memory.
pub struct Info {
    pub cr3: u64,
    pub kernel_base: u64,
    pub build: u64,
    /// (start, length)
    pub ranges: Vec<(u64, u64)>,
}

/// The device, and the one processor it is read on.
///
/// The driver points a single page-table entry at each page in turn and does
/// not flush the old translation (pte_remap_rogue_page in its pte_mmap.c, with
/// the flush commented out). A processor that has read before may still hold
/// it, so a thread that is moved there in the middle of a page goes on
/// reading an earlier page: about 4 pages in a million on GitHub's machines,
/// with nothing to show for it.
pub struct Device {
    file: File,
    processor: GROUP_AFFINITY,
}

/// The calling thread kept on one processor until this is dropped.
struct Pinned(GROUP_AFFINITY);

impl Pinned {
    fn to(processor: &GROUP_AFFINITY) -> io::Result<Pinned> {
        unsafe {
            let mut before: GROUP_AFFINITY = std::mem::zeroed();
            if SetThreadGroupAffinity(GetCurrentThread(), processor, &mut before) == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Pinned(before))
        }
    }
}

impl Drop for Pinned {
    fn drop(&mut self) {
        unsafe {
            SetThreadGroupAffinity(GetCurrentThread(), &self.0, null_mut());
        }
    }
}

/// The processor the calling thread runs on just now.
fn this_processor() -> GROUP_AFFINITY {
    unsafe {
        let mut n: PROCESSOR_NUMBER = std::mem::zeroed();
        GetCurrentProcessorNumberEx(&mut n);
        let mut a: GROUP_AFFINITY = std::mem::zeroed();
        a.Group = n.Group;
        a.Mask = 1 << n.Number;
        a
    }
}

fn ctl_code(function: u32) -> u32 {
    const FILE_DEVICE_UNKNOWN: u32 = 0x22;
    const METHOD_NEITHER: u32 = 3;
    const READ_AND_WRITE: u32 = 3;
    FILE_DEVICE_UNKNOWN << 16 | READ_AND_WRITE << 14 | function << 2 | METHOD_NEITHER
}

impl Device {
    /// Open the device, ready to read by mapping one page at a time: the
    /// mode WinPmem calls "the most reliable".
    pub fn open() -> Result<(Device, Info), String> {
        const SET_MODE: u32 = 0x101;
        const GET_INFO: u32 = 0x103;
        const MODE_PTE: u32 = 2;
        let f = open_device().map_err(|e| format!("{DEVICE}: {e}"))?;
        let d = Device {
            file: f,
            processor: this_processor(),
        };
        // better no image than one with wrong pages
        drop(Pinned::to(&d.processor).map_err(|e| format!("reading on one processor: {e}"))?);
        d.control(SET_MODE, &MODE_PTE.to_le_bytes(), &mut [])
            .map_err(|e| format!("the driver refused its page-mapping mode: {e}"))?;
        let mut b = vec![0u8; 64 << 10];
        d.control(GET_INFO, &[], &mut b)
            .map_err(|e| format!("the driver gave no memory information: {e}"))?;
        Ok((d, info(&b)?))
    }

    fn control(&self, function: u32, input: &[u8], output: &mut [u8]) -> Result<(), String> {
        let mut n = 0u32;
        let ok = unsafe {
            DeviceIoControl(
                self.file.as_raw_handle(),
                ctl_code(function),
                if input.is_empty() {
                    null()
                } else {
                    input.as_ptr().cast()
                },
                input.len() as u32,
                if output.is_empty() {
                    null_mut()
                } else {
                    output.as_mut_ptr().cast()
                },
                output.len() as u32,
                &mut n,
                null_mut(),
            )
        };
        if ok == 0 {
            return Err(error_text(last_error()));
        }
        Ok(())
    }
}

impl Physical for Device {
    fn read_at(&mut self, at: u64, buf: &mut [u8]) -> io::Result<usize> {
        let _pinned = match std::env::var_os("POUNCE_DIAG_UNPINNED") {
            Some(_) => None,
            None => Some(Pinned::to(&self.processor)?),
        };
        self.file.seek(SeekFrom::Start(at))?;
        self.file.read(buf)
    }
}

/// WINPMEM_MEMORY_INFO: 64-bit values throughout.
fn info(b: &[u8]) -> Result<Info, String> {
    const RUNS: usize = 20;
    // CR3, build, kernel base, KDBG, 64 KPCRs, four addresses, padding
    const COUNT: usize = 4 + 64 + 4 + 0xfe;
    let v = |i: usize| u64::from_le_bytes(b[8 * i..8 * i + 8].try_into().expect("8 bytes"));
    let n = v(COUNT) as usize;
    if n == 0 || n > RUNS {
        return Err(format!("the driver reports {n} memory ranges"));
    }
    Ok(Info {
        cr3: v(0),
        build: v(1),
        kernel_base: v(2),
        ranges: (0..n)
            .map(|i| (v(COUNT + 1 + 2 * i), v(COUNT + 2 + 2 * i)))
            .collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pinned_thread_stays_until_it_is_let_go() {
        let affinity = || {
            let here = this_processor();
            let p = Pinned::to(&here).unwrap();
            (p.0.Group, p.0.Mask)
        };
        let before = affinity();
        let one = this_processor();
        {
            let _p = Pinned::to(&one).unwrap();
            for _ in 0..100 {
                std::thread::yield_now();
                let now = this_processor();
                assert_eq!((now.Group, now.Mask), (one.Group, one.Mask));
            }
            assert_eq!(affinity(), (one.Group, one.Mask));
        }
        assert_eq!(affinity(), before);
    }

    #[test]
    fn control_codes_and_information() {
        assert_eq!((ctl_code(0x101), ctl_code(0x103)), (0x22C407, 0x22C40F));
        let mut b = vec![0u8; 64 << 10];
        let mut put = |at: usize, v: u64| b[at..at + 8].copy_from_slice(&v.to_le_bytes());
        put(0, 0x1ad000);
        put(8, 19045);
        put(16, 0xfffff800_00000000);
        // the offsets the C structure gives
        put(2608, 2);
        put(2616, 0x1000);
        put(2624, 0x9f000);
        put(2632, 0x100000);
        put(2640, 0x7000000);
        let i = info(&b).unwrap();
        assert_eq!((i.cr3, i.build), (0x1ad000, 19045));
        assert_eq!(i.ranges, [(0x1000, 0x9f000), (0x100000, 0x7000000)]);
        b[2608] = 21;
        assert!(info(&b).is_err());
    }

    #[test]
    fn nothing_to_remove_is_not_an_error() {
        assert!(!device_present());
        remove_service("pounce_pmem_no_such_service").unwrap();
    }
}
