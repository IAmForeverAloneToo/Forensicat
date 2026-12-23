//! The questions every run asks of the system it runs on, answered for each
//! OS: Windows in `windows/api.rs`, the rest here.

#[cfg(windows)]
pub use crate::windows::api::{free_space, is_elevated, os_description, pid_alive};

#[cfg(not(windows))]
mod imp {
    use std::path::Path;

    /// Whether this process may read everything a live collection needs.
    pub fn is_elevated() -> bool {
        false
    }
    /// Whether process `pid` exists, when the system can say.
    pub fn pid_alive(pid: u32) -> Option<bool> {
        cfg!(target_os = "linux").then(|| Path::new(&format!("/proc/{pid}")).exists())
    }
    /// Bytes free for this user on the volume holding `path`.
    pub fn free_space(_: &Path) -> Option<u64> {
        None
    }
    /// The OS name and version.
    pub fn os_description() -> Option<String> {
        None
    }
}
#[cfg(not(windows))]
pub use imp::*;
