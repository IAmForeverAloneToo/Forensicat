//! What pounce asks of the running Linux system about itself: processes, the
//! clock, who may write a file, and priority.

use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use forensicat_core::manifest::Clock;

use super::source;
use crate::log::{now_utc, Log};
use crate::source::iso_ticks;

fn stat_fields(pid: u32) -> io::Result<Vec<String>> {
    let b = std::fs::read(format!("/proc/{pid}/stat"))?;
    let s = String::from_utf8_lossy(&b);
    // the name, in brackets, can hold anything; what follows cannot
    let rest = s.rsplit_once(')').map(|x| x.1).unwrap_or_default();
    Ok(rest.split_whitespace().map(str::to_string).collect())
}

/// When a process started: the boot it belongs to, and the clock ticks since
/// then (proc_pid_stat(5), field 22).
pub fn pid_start(pid: u32) -> Option<String> {
    let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").ok()?;
    Some(format!(
        "{}:{}",
        boot.trim(),
        stat_fields(pid).ok()?.get(19)?
    ))
}

/// The same in clock ticks alone, as the process list has it.
pub fn start_ticks(pid: u32) -> Option<u64> {
    stat_fields(pid).ok()?.get(19)?.parse().ok()
}

/// Whether process `pid` runs, when the system can say. One that has ended
/// and only waits for its parent does not.
pub fn pid_alive(pid: u32) -> Option<bool> {
    match stat_fields(pid) {
        Ok(f) => Some(!matches!(f.first()?.as_str(), "Z" | "X" | "x")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            Path::new("/proc/self").exists().then_some(false)
        }
        // it ended between two calls
        Err(e) if e.raw_os_error() == Some(libc::ESRCH) => Some(false),
        Err(_) => None,
    }
}

/// Whether nobody but root, this user and whoever owns pounce itself can
/// have written `path`.
pub fn trusted(path: &Path) -> Result<(), String> {
    let exe = std::env::current_exe().and_then(std::fs::metadata).ok();
    let me = rustix::process::geteuid().as_raw();
    let ours = |uid: u32| uid == 0 || uid == me || exe.as_ref().is_some_and(|e| e.uid() == uid);
    let l = std::fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    let f = std::fs::metadata(path).map_err(|e| e.to_string())?;
    if let Some(uid) = [l.uid(), f.uid()].into_iter().find(|u| !ours(*u)) {
        return Err(format!(
            "it belongs to user {uid}, neither root nor whoever runs or owns pounce"
        ));
    }
    // a group that can change pounce can change this too
    let group = exe.is_some_and(|e| e.gid() == f.gid() && e.mode() & 0o020 != 0);
    if f.mode() & 0o002 != 0 || (f.mode() & 0o020 != 0 && !group) {
        return Err(format!(
            "other users can write it (mode {:04o})",
            f.mode() & 0o7777
        ));
    }
    Ok(())
}

/// ioprio_set(2) for this thread, which libc has no wrapper for.
fn disk_priority(class: libc::c_int) -> io::Result<()> {
    const WHO_PROCESS: libc::c_int = 1;
    match unsafe { libc::syscall(libc::SYS_ioprio_set, WHO_PROCESS, 0, class << 13) } {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    }
}

const IDLE: libc::c_int = 3;

/// Lower this thread's claim on the CPU and the disk, for the collecting it
/// does. Threads started later inherit it.
pub fn low_impact(log: &mut Log) {
    match rustix::process::nice(19) {
        Ok(_) => log.info("CPU priority lowered (nice 19)"),
        Err(e) => log.warn(&format!("CPU priority not lowered: {e}")),
    }
    match disk_priority(IDLE) {
        Ok(()) => log
            .info("disk priority lowered (I/O class idle: served when nobody else needs the disk)"),
        Err(e) => log.warn(&format!("disk priority not lowered: {e}")),
    }
}

/// Normal priority, until [`background_mode`].
pub fn foreground_mode() -> Result<(), String> {
    rustix::process::setpriority_process(None, 0).map_err(|e| e.to_string())?;
    // class 0: what the CPU priority gives
    disk_priority(0).map_err(|e| e.to_string())
}

pub fn background_mode() -> Result<(), String> {
    rustix::process::setpriority_process(None, 19).map_err(|e| e.to_string())?;
    disk_priority(IDLE).map_err(|e| e.to_string())
}

fn configured(file: &str, keys: &[&str], out: &mut Vec<String>) {
    let Ok(b) = source::read(Path::new(file)) else {
        return;
    };
    for l in String::from_utf8_lossy(&b).lines() {
        let l = l.trim();
        let word = l.split([' ', '\t', '=']).next().unwrap_or_default();
        if keys.contains(&word) && l.len() > word.len() + 1 {
            let l: String = l.chars().take(200).collect();
            out.push(format!("{file}: {l}"));
        }
    }
}

fn sources() -> Vec<String> {
    let mut out = Vec::new();
    // adjtimex(2) with no mode only reads
    let mut t: libc::timex = unsafe { std::mem::zeroed() };
    let state = unsafe { libc::adjtimex(&mut t) };
    out.push(match state {
        -1 => format!(
            "the kernel does not say whether its clock is synchronised: {}",
            io::Error::last_os_error()
        ),
        s if s == libc::TIME_ERROR || t.status & libc::STA_UNSYNC != 0 => {
            "the kernel says its clock is not synchronised".into()
        }
        _ => "the kernel says its clock is synchronised".into(),
    });
    // a process name is cut to 15 characters
    const DAEMONS: [&str; 6] = [
        "chronyd",
        "systemd-timesyn",
        "ntpd",
        "ntp-daemon",
        "ptp4l",
        "phc2sys",
    ];
    let mut running: Vec<String> = std::fs::read_dir("/proc")
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().parse::<u32>().is_ok())
        .filter_map(|e| std::fs::read_to_string(e.path().join("comm")).ok())
        .map(|c| c.trim().to_string())
        .filter(|c| DAEMONS.contains(&c.as_str()))
        .collect();
    running.sort();
    running.dedup();
    out.push(if running.is_empty() {
        "no time service runs that pounce knows".into()
    } else {
        format!("running: {}", running.join(", "))
    });
    const CHRONY: [&str; 4] = ["server", "pool", "peer", "refclock"];
    for f in ["/etc/chrony.conf", "/etc/chrony/chrony.conf"] {
        configured(f, &CHRONY, &mut out);
    }
    let mut more: Vec<_> = std::fs::read_dir("/etc/chrony/sources.d")
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path().to_string_lossy().into_owned())
        .filter(|p| p.ends_with(".sources"))
        .collect();
    more.sort();
    for f in more {
        configured(&f, &CHRONY, &mut out);
    }
    for f in ["/etc/ntp.conf", "/etc/ntpsec/ntp.conf"] {
        configured(f, &["server", "pool", "peer"], &mut out);
    }
    configured(
        "/etc/systemd/timesyncd.conf",
        &["NTP", "FallbackNTP"],
        &mut out,
    );
    out.truncate(40);
    out
}

pub fn clock() -> Clock {
    let host_utc = now_utc();
    // the system's own zone, whatever TZ says where pounce was started
    let zone = source::read(Path::new("/etc/localtime"))
        .ok()
        .and_then(|b| jiff::tz::TimeZone::tzif("system", &b).ok());
    let name = std::fs::canonicalize("/etc/localtime")
        .ok()
        .and_then(|p| {
            p.to_str()?
                .split_once("/zoneinfo/")
                .map(|x| x.1.to_string())
        })
        .or_else(|| {
            let t = source::read_text("/etc/timezone").ok()?;
            Some(t.trim().to_string()).filter(|s| !s.is_empty())
        });
    let boot = std::fs::read_to_string("/proc/stat").ok().and_then(|s| {
        s.lines()
            .find_map(|l| l.strip_prefix("btime "))?
            .trim()
            .parse::<i64>()
            .ok()
    });
    Clock {
        host_utc,
        // no /etc/localtime means UTC (localtime(5))
        utc_offset_minutes: Some(zone.map_or(0, |z| {
            i64::from(z.to_offset(jiff::Timestamp::now()).seconds()) / 60
        })),
        time_zone: name,
        boot_utc: boot.and_then(|s| iso_ticks(s, 0)),
        sources: sources(),
        check: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn processes() {
        let me = std::process::id();
        assert_eq!(pid_alive(me), Some(true));
        assert_eq!(pid_start(me), pid_start(me));
        assert!(pid_start(me).unwrap().contains(':'));
        let mut c = std::process::Command::new("true").spawn().unwrap();
        // ended, and not waited for: a zombie
        while pid_alive(c.id()) == Some(true) {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert_eq!(pid_alive(c.id()), Some(false));
        c.wait().unwrap();
        assert_eq!(pid_alive(c.id()), Some(false));
    }

    #[test]
    fn who_may_have_written_a_file() {
        let p = std::env::temp_dir().join(format!("pounce-trust-{}", std::process::id()));
        std::fs::write(&p, "x").unwrap();
        let set = |m| std::fs::set_permissions(&p, std::fs::Permissions::from_mode(m)).unwrap();
        set(0o644);
        assert_eq!(trusted(&p), Ok(()));
        set(0o666);
        assert!(trusted(&p).unwrap_err().contains("0666"));
        set(0o644);
        if std::os::unix::fs::chown(&p, Some(54321), None).is_ok() {
            assert!(trusted(&p).unwrap_err().contains("54321"));
        }
        std::fs::remove_file(&p).unwrap();
        assert!(trusted(&p).is_err());
    }

    #[test]
    fn the_clock() {
        let c = clock();
        assert!(c.boot_utc.unwrap() < c.host_utc);
        assert!(c.utc_offset_minutes.unwrap().abs() <= 14 * 60);
        assert!(c.sources[0].starts_with("the kernel"));
    }
}
