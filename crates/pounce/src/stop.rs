//! Being asked to stop: Ctrl-C, or a signal on Linux. The first request ends
//! the run in order, so that its snapshot, driver and work folder go; a
//! second one ends it at once, and `pounce cleanup` does the rest.

use std::sync::atomic::{AtomicU32, Ordering};

static ASKED: AtomicU32 = AtomicU32::new(0);

/// How the run was asked to stop, if it was.
pub fn asked() -> Option<&'static str> {
    match ASKED.load(Ordering::Relaxed) {
        0 => None,
        1 => Some("SIGHUP"),
        2 => Some("Ctrl-C"),
        15 => Some("SIGTERM"),
        _ => Some("the system"),
    }
}

/// As an error for whoever is reading or writing.
pub fn check() -> std::io::Result<()> {
    match asked() {
        None => Ok(()),
        Some(by) => Err(forensicat_core::writer::stopped(format!("stopped by {by}"))),
    }
}

#[cfg(target_os = "linux")]
pub fn watch() {
    extern "C" fn on(signal: libc::c_int) {
        ASKED.store(signal as u32, Ordering::Relaxed);
    }
    for s in [libc::SIGHUP, libc::SIGINT, libc::SIGTERM] {
        unsafe {
            let mut old: libc::sigaction = std::mem::zeroed();
            // one that is ignored stays so: nohup asks for that
            if libc::sigaction(s, std::ptr::null(), &mut old) != 0
                || old.sa_sigaction == libc::SIG_IGN
            {
                continue;
            }
            let mut new: libc::sigaction = std::mem::zeroed();
            new.sa_sigaction = on as extern "C" fn(libc::c_int) as libc::sighandler_t;
            // the second time it does what it always did
            new.sa_flags = libc::SA_RESTART | libc::SA_RESETHAND;
            libc::sigaction(s, &new, std::ptr::null_mut());
        }
    }
}

#[cfg(windows)]
pub fn watch() {
    use windows_sys::Win32::System::Console::{
        SetConsoleCtrlHandler, CTRL_BREAK_EVENT, CTRL_C_EVENT,
    };
    unsafe extern "system" fn on(event: u32) -> i32 {
        let again = ASKED.swap(
            if event <= CTRL_BREAK_EVENT { 2 } else { 99 },
            Ordering::Relaxed,
        );
        if matches!(event, CTRL_C_EVENT | CTRL_BREAK_EVENT) {
            // 1: dealt with; 0: the default, which ends the process
            return i32::from(again == 0);
        }
        // the window is closing: Windows ends the process when this returns,
        // or after some seconds, so leave the run as many of them as it gets
        std::thread::sleep(std::time::Duration::from_secs(20));
        0
    }
    unsafe {
        SetConsoleCtrlHandler(Some(on), 1);
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
pub fn watch() {}
