//! The questions every run asks of the system it runs on, answered for each
//! OS: Windows in `windows/api.rs`, the rest here.

#[cfg(windows)]
pub use crate::windows::api::{
    background_mode, foreground_mode, free_space, is_elevated, os_description, pid_alive,
};
#[cfg(windows)]
pub use crate::windows::host::{clock, pid_start, trusted};

#[cfg(target_os = "linux")]
pub use crate::linux::host::{
    background_mode, clock, foreground_mode, pid_alive, pid_start, trusted,
};
#[cfg(target_os = "linux")]
pub use crate::linux::{free_space, is_root as is_elevated, os_description};

#[cfg(not(any(windows, target_os = "linux")))]
mod imp {
    use std::path::Path;

    pub fn is_elevated() -> bool {
        false
    }
    pub fn pid_alive(_: u32) -> Option<bool> {
        None
    }
    pub fn pid_start(_: u32) -> Option<String> {
        None
    }
    pub fn trusted(_: &Path) -> Result<(), String> {
        Ok(())
    }
    pub fn clock() -> forensicat_core::manifest::Clock {
        forensicat_core::manifest::Clock {
            host_utc: crate::log::now_utc(),
            ..Default::default()
        }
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
