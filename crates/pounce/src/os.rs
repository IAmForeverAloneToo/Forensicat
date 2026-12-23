//! The questions every run asks of the system it runs on, answered for each
//! OS: Windows in `windows/api.rs`, the rest here.

#[cfg(windows)]
pub use crate::windows::api::{free_space, is_elevated, os_description, pid_alive};

#[cfg(target_os = "linux")]
pub use crate::linux::{free_space, is_root as is_elevated, os_description};

/// Whether process `pid` exists, when the system can say.
#[cfg(target_os = "linux")]
pub fn pid_alive(pid: u32) -> Option<bool> {
    let proc = std::path::Path::new("/proc");
    proc.join("self")
        .exists()
        .then(|| proc.join(pid.to_string()).exists())
}

#[cfg(not(any(windows, target_os = "linux")))]
mod imp {
    use std::path::Path;

    pub fn is_elevated() -> bool {
        false
    }
    pub fn pid_alive(_: u32) -> Option<bool> {
        None
    }
    pub fn free_space(_: &Path) -> Option<u64> {
        None
    }
    pub fn os_description() -> Option<String> {
        None
    }
}
#[cfg(not(any(windows, target_os = "linux")))]
pub use imp::*;
