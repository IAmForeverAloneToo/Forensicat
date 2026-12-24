//! `pounce dump-process`: writes one process's memory to a file. pounce
//! runs it as a program of its own, as Microsoft advises ("If possible,
//! MiniDumpWriteDump should be called from a separate process",
//! learn.microsoft.com/en-us/windows/win32/api/minidumpapiset/nf-minidumpapiset-minidumpwritedump),
//! so a dump that hangs or fails cannot take the collection with it.
//!
//! The dump is made of a snapshot of the process where Windows can take
//! one: the process keeps running, and is never left suspended if the
//! dump is stopped half-way.

use std::fs::File;
use std::os::windows::io::AsRawHandle;
use std::path::PathBuf;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::System::Diagnostics::Debug::{
    IsProcessSnapshotCallback, MiniDumpIgnoreInaccessibleMemory, MiniDumpWithFullMemory,
    MiniDumpWithFullMemoryInfo, MiniDumpWithHandleData, MiniDumpWithThreadInfo,
    MiniDumpWithUnloadedModules, CONTEXT_ALL_AMD64, MINIDUMP_CALLBACK_INFORMATION,
    MINIDUMP_CALLBACK_INPUT, MINIDUMP_CALLBACK_OUTPUT, MINIDUMP_TYPE,
};
use windows_sys::Win32::System::Diagnostics::ProcessSnapshotting::{
    PssCaptureSnapshot, PssFreeSnapshot, HPSS, PSS_CAPTURE_HANDLES,
    PSS_CAPTURE_HANDLE_BASIC_INFORMATION, PSS_CAPTURE_HANDLE_NAME_INFORMATION,
    PSS_CAPTURE_HANDLE_TYPE_SPECIFIC_INFORMATION, PSS_CAPTURE_THREADS, PSS_CAPTURE_THREAD_CONTEXT,
    PSS_CAPTURE_THREAD_CONTEXT_EXTENDED, PSS_CAPTURE_VA_CLONE, PSS_CREATE_BREAKAWAY,
    PSS_CREATE_BREAKAWAY_OPTIONAL, PSS_CREATE_RELEASE_SECTION, PSS_CREATE_USE_VM_ALLOCATIONS,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, PROCESS_CREATE_PROCESS, PROCESS_DUP_HANDLE, PROCESS_QUERY_INFORMATION,
    PROCESS_VM_OPERATION, PROCESS_VM_READ,
};

use super::Dll;
use crate::windows::api::enable_privilege;
use crate::windows::live::process::open_created;
use crate::windows::live::sys::{error_text, last_error};

type WriteDump = unsafe extern "system" fn(
    HANDLE,
    u32,
    HANDLE,
    MINIDUMP_TYPE,
    *const core::ffi::c_void,
    *const core::ffi::c_void,
    *const MINIDUMP_CALLBACK_INFORMATION,
) -> i32;

/// Tells MiniDumpWriteDump that the handle it got is a snapshot.
unsafe extern "system" fn is_snapshot(
    _: *mut core::ffi::c_void,
    input: *const MINIDUMP_CALLBACK_INPUT,
    output: *mut MINIDUMP_CALLBACK_OUTPUT,
) -> i32 {
    const S_FALSE: i32 = 1;
    if (*input).CallbackType == IsProcessSnapshotCallback as u32 {
        (*output).Anonymous.Status = S_FALSE;
    }
    1
}

struct Snapshot(HPSS);
impl Drop for Snapshot {
    fn drop(&mut self) {
        unsafe {
            PssFreeSnapshot(GetCurrentProcess(), self.0);
        }
    }
}

unsafe fn snapshot(process: HANDLE) -> Result<Snapshot, String> {
    let mut s: HPSS = null_mut();
    match PssCaptureSnapshot(
        process,
        PSS_CAPTURE_VA_CLONE
            | PSS_CAPTURE_HANDLES
            | PSS_CAPTURE_HANDLE_NAME_INFORMATION
            | PSS_CAPTURE_HANDLE_BASIC_INFORMATION
            | PSS_CAPTURE_HANDLE_TYPE_SPECIFIC_INFORMATION
            | PSS_CAPTURE_THREADS
            | PSS_CAPTURE_THREAD_CONTEXT
            | PSS_CAPTURE_THREAD_CONTEXT_EXTENDED
            | PSS_CREATE_BREAKAWAY
            | PSS_CREATE_BREAKAWAY_OPTIONAL
            | PSS_CREATE_USE_VM_ALLOCATIONS
            | PSS_CREATE_RELEASE_SECTION,
        CONTEXT_ALL_AMD64,
        &mut s,
    ) {
        0 => Ok(Snapshot(s)),
        e => Err(error_text(e)),
    }
}

/// Dump process `pid`, if it is still the one that started at `created`.
/// Returns how it was read.
fn dump(pid: u32, created: u64, out: &File) -> Result<String, String> {
    let d = Dll::system("dbghelp.dll")?;
    let write: WriteDump = unsafe { d.function(c"MiniDumpWriteDump")? };
    let read = PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | PROCESS_DUP_HANDLE;
    let kind = MiniDumpWithFullMemory
        | MiniDumpWithHandleData
        | MiniDumpWithUnloadedModules
        | MiniDumpWithFullMemoryInfo
        | MiniDumpWithThreadInfo
        | MiniDumpIgnoreInaccessibleMemory;
    let go = |h: HANDLE, cb: *const MINIDUMP_CALLBACK_INFORMATION| unsafe {
        if write(h, pid, out.as_raw_handle(), kind, null(), null(), cb) != 0 {
            return Ok(());
        }
        // the error is an HRESULT; those of Windows calls wrap its number
        let e = last_error();
        Err(if e >> 16 == 0x8007 {
            error_text(e & 0xffff)
        } else {
            format!("error 0x{e:08X}")
        })
    };
    let from_snapshot = || -> Result<(), String> {
        let h = open_created(
            pid,
            created,
            read | PROCESS_CREATE_PROCESS | PROCESS_VM_OPERATION,
        )?;
        let s = unsafe { snapshot(h.0)? };
        let cb = MINIDUMP_CALLBACK_INFORMATION {
            CallbackRoutine: Some(is_snapshot),
            CallbackParam: null_mut(),
        };
        go(s.0, &cb)
    };
    let why = match from_snapshot() {
        Ok(()) => return Ok("read from a snapshot of the process".into()),
        Err(e) => e,
    };
    out.set_len(0).map_err(|e| e.to_string())?;
    std::io::Seek::rewind(&mut &*out).map_err(|e| e.to_string())?;
    let h = open_created(pid, created, read)?;
    go(h.0, null()).map(|()| {
        format!("read from the process itself, which was held meanwhile (no snapshot: {why})")
    })
}

/// `pounce dump-process <pid> <created> <file>`, for pounce itself.
pub fn cmd_dump_process(args: &[String]) -> i32 {
    let [pid, created, file] = args else {
        eprintln!("pounce: dump-process is for pounce's own use");
        return 64;
    };
    let (Ok(pid), Ok(created)) = (pid.parse::<u32>(), created.parse::<u64>()) else {
        eprintln!("pounce: dump-process: not a process");
        return 64;
    };
    // for the processes of other accounts; without it the open fails and
    // says so
    let _ = enable_privilege("SeDebugPrivilege");
    let r = File::options()
        .write(true)
        .create_new(true)
        .open(PathBuf::from(file))
        .map_err(|e| format!("{file}: {e}"))
        .and_then(|f| dump(pid, created, &f));
    match r {
        Ok(how) => {
            println!("{how}");
            0
        }
        Err(e) => {
            println!("{e}");
            1
        }
    }
}
