//! Running the host's own programs. They are looked for in the system's
//! folders only, whatever `PATH` says, run without a shell, with an
//! environment of pounce's own, no input and a time limit.

use std::fs::File;
use std::io::{self, PipeReader, Read, Seek, Write};
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use rustix::event::{poll, PollFd, PollFlags, Timespec};
use rustix::fs::OFlags;
use rustix::process::{kill_process_group, Pid, Signal};

/// Where programs are looked for, in this order.
const FOLDERS: [&str; 8] = [
    "/usr/sbin",
    "/usr/bin",
    "/sbin",
    "/bin",
    "/usr/local/sbin",
    "/usr/local/bin",
    "/snap/bin",
    // RKE2 keeps crictl here
    "/var/lib/rancher/rke2/bin",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Exited(i32),
    /// Ended by this signal.
    Signal(i32),
    TimedOut(u64),
    /// Stopped: it had written more than this many bytes.
    TooMuch(u64),
    /// Stopped with the run.
    Stopped,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotFound {
    Missing,
    /// It is there, and running it as this user would be a risk.
    Refused(String),
}

/// The program `name`. One that another account can change is not run: that
/// account could have put anything in it.
pub fn find(name: &str) -> Result<PathBuf, NotFound> {
    find_in(name, &FOLDERS)
}

fn find_in(name: &str, folders: &[&str]) -> Result<PathBuf, NotFound> {
    let me = rustix::process::geteuid().as_raw();
    let mut refused = None;
    for d in folders {
        let p = Path::new(d).join(name);
        let Ok(m) = std::fs::metadata(&p) else {
            continue;
        };
        if !m.is_file() || m.mode() & 0o111 == 0 {
            continue;
        }
        if m.uid() != 0 && m.uid() != me {
            refused.get_or_insert(format!(
                "{} not run: it belongs to the user ID {}, not to root",
                p.display(),
                m.uid()
            ));
        } else if m.mode() & 0o002 != 0 {
            refused.get_or_insert(format!("{} not run: everyone can change it", p.display()));
        } else {
            return Ok(p);
        }
    }
    Err(refused.map_or(NotFound::Missing, NotFound::Refused))
}

/// Run `exe`, with both of its outputs appended to `out`. It ends with the
/// run, also when that is killed.
pub fn run(
    exe: &Path,
    args: &[String],
    out: &File,
    timeout: Duration,
    most: u64,
) -> io::Result<Outcome> {
    start(exe, args, out, None, timeout, most)
}

/// What a program writes, on its way to a file. It gets a pipe and not the file
/// itself: SELinux lets the programs it confines, such as chronyc, write to no
/// file in a folder it does not know. It swaps such an output for /dev/null, and
/// the program says nothing and exits with 0.
struct Output<'a> {
    from: Option<PipeReader>,
    to: &'a File,
}

impl Output<'_> {
    fn new(to: &File) -> io::Result<(Output<'_>, io::PipeWriter)> {
        let (from, w) = io::pipe()?;
        rustix::fs::fcntl_setfl(&from, OFlags::NONBLOCK)?;
        Ok((
            Output {
                from: Some(from),
                to,
            },
            w,
        ))
    }

    /// Passes on what is there now, and at most 1 MiB.
    fn pass_on(&mut self) -> io::Result<()> {
        let mut b = [0; 64 << 10];
        for _ in 0..16 {
            let Some(from) = &mut self.from else { break };
            match from.read(&mut b) {
                Ok(0) => self.from = None,
                Ok(n) => self.to.write_all(&b[..n])?,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
}

fn pass_on(all: &mut [Output]) -> io::Result<()> {
    all.iter_mut().try_for_each(Output::pass_on)
}

/// Until something was written, but no longer than `most`.
fn wait(all: &[Output], most: Duration) {
    let mut open: Vec<_> = all
        .iter()
        .filter_map(|o| Some(PollFd::new(o.from.as_ref()?, PollFlags::IN)))
        .collect();
    let most = Timespec::try_from(most).ok();
    // interrupted by a signal: the caller looks and comes back
    let _ = poll(&mut open, most.as_ref());
}

/// `err` is where standard error goes, if not to `out` as well.
fn start(
    exe: &Path,
    args: &[String],
    out: &File,
    err: Option<&File>,
    timeout: Duration,
    most: u64,
) -> io::Result<Outcome> {
    let (o, w) = Output::new(out)?;
    let mut pipes = vec![o];
    let w_err = match err {
        Some(f) => {
            let (o, w) = Output::new(f)?;
            pipes.push(o);
            w
        }
        None => w.try_clone()?,
    };
    let mut c = Command::new(exe);
    // SAFETY: prctl is a plain system call, which a new process may make
    unsafe {
        c.pre_exec(
            || match libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) {
                0 => Ok(()),
                _ => Err(io::Error::last_os_error()),
            },
        );
    }
    c.args(args)
        .env_clear()
        .env("PATH", FOLDERS.join(":"))
        .env("HOME", if super::is_root() { "/root" } else { "/" })
        .env("LC_ALL", "C")
        .env("TERM", "dumb")
        .env("PAGER", "cat")
        .env("SYSTEMD_PAGER", "")
        .env("SYSTEMD_COLORS", "0")
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(w)
        .stderr(w_err)
        // so that what it starts can be stopped with it
        .process_group(0);
    let child = c.spawn();
    // pounce's own ends for writing: with them open the pipes would never end
    drop(c);
    let mut c = child?;
    let t0 = Instant::now();
    let mut nap = Duration::from_millis(2);
    let mut failed = None;
    let stopped = loop {
        // in this order, so that what it wrote last is not missed. Something it
        // left running may hold the pipe open: that is not waited for
        let ended = c.try_wait()?;
        if let Err(e) = pass_on(&mut pipes) {
            failed = Some(e);
            break Outcome::Stopped;
        }
        if let Some(st) = ended {
            return Ok(match st.code() {
                Some(n) => Outcome::Exited(n),
                None => Outcome::Signal(st.signal().unwrap_or(0)),
            });
        }
        if t0.elapsed() >= timeout {
            break Outcome::TimedOut(timeout.as_secs());
        }
        if out.metadata().is_ok_and(|m| m.len() > most) {
            break Outcome::TooMuch(most);
        }
        if crate::stop::asked().is_some() {
            break Outcome::Stopped;
        }
        wait(&pipes, nap);
        nap = (nap * 2).min(Duration::from_millis(50));
    };
    if let Some(p) = Pid::from_raw(c.id() as i32) {
        let _ = kill_process_group(p, Signal::KILL);
    }
    let _ = c.kill();
    // one that is stuck in the kernel does not end even now: leave it
    let t1 = Instant::now();
    while t1.elapsed() < Duration::from_secs(5) && c.try_wait()?.is_none() {
        std::thread::sleep(Duration::from_millis(20));
    }
    match failed {
        // its output could not be written: the disk is full, for one
        Some(e) => Err(e),
        None => pass_on(&mut pipes).map(|()| stopped),
    }
}

/// Run a program for its standard output, held in memory. The error is what
/// it said, or why it did not run.
pub fn output(exe: &Path, args: &[&str], timeout: Duration) -> Result<Vec<u8>, String> {
    let name = exe.display();
    let memory = |n: &str| -> io::Result<File> {
        Ok(rustix::fs::memfd_create(n, rustix::fs::MemfdFlags::CLOEXEC)?.into())
    };
    let e = |e: io::Error| format!("{name}: {e}");
    let mut out = memory("pounce-out").map_err(e)?;
    let mut err = memory("pounce-err").map_err(e)?;
    let args: Vec<String> = args.iter().map(|a| a.to_string()).collect();
    let r = start(exe, &args, &out, Some(&err), timeout, 256 << 20).map_err(e)?;
    let text = |f: &mut File| {
        let mut b = Vec::new();
        f.rewind().and_then(|()| f.read_to_end(&mut b)).map_err(e)?;
        Ok::<_, String>(b)
    };
    match r {
        Outcome::Exited(0) => text(&mut out),
        Outcome::Exited(n) => {
            let said = text(&mut err)?;
            let said = String::from_utf8_lossy(&said);
            Err(format!(
                "{name}: exit code {n}: {}",
                said.trim().chars().take(300).collect::<String>()
            ))
        }
        Outcome::Signal(n) => Err(format!("{name}: ended by signal {n}")),
        Outcome::TimedOut(s) => Err(format!("{name}: stopped after {s} s")),
        Outcome::TooMuch(n) => Err(format!("{name}: stopped after {n} bytes")),
        Outcome::Stopped => Err(format!("{name}: stopped with the run")),
    }
}

/// An argument as a shell would need it, for people to read.
pub fn shown(a: &str) -> String {
    let plain = |c: char| c.is_ascii_alphanumeric() || "-_./:=,@%+*".contains(c);
    if !a.is_empty() && a.chars().all(plain) {
        a.to_string()
    } else {
        format!("'{}'", a.replace('\'', r"'\''"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn sh(script: &str, timeout: u64) -> (Outcome, String) {
        let mut f: File = rustix::fs::memfd_create("t", rustix::fs::MemfdFlags::CLOEXEC)
            .unwrap()
            .into();
        let args = ["-c".to_string(), script.to_string()];
        let r = run(
            Path::new("/bin/sh"),
            &args,
            &f,
            Duration::from_millis(timeout),
            1000,
        )
        .unwrap();
        let mut s = String::new();
        f.rewind().unwrap();
        f.read_to_string(&mut s).unwrap();
        (r, s)
    }

    #[test]
    fn output_exit_codes_and_limits() {
        let (r, s) = sh("echo out; echo err >&2; exit 3", 10_000);
        assert_eq!(r, Outcome::Exited(3));
        assert!(s.contains("out\n") && s.contains("err\n"));
        assert_eq!(sh("kill -9 $$", 10_000).0, Outcome::Signal(9));
        // what it started goes with it
        let (r, s) = sh("sleep 60 & echo $!; wait", 300);
        assert_eq!(r, Outcome::TimedOut(0));
        let child: u32 = s.trim().parse().unwrap();
        let t0 = Instant::now();
        let gone = || {
            std::fs::read_to_string(format!("/proc/{child}/stat"))
                .map_or(true, |s| s.contains(") Z "))
        };
        while !gone() && t0.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(gone(), "the program's child still runs");
        assert_eq!(
            sh("while :; do echo aaaaaaaaaaaaaaaaaaaaaaa; done", 10_000).0,
            Outcome::TooMuch(1000)
        );
    }

    #[test]
    fn output_goes_through_a_pipe() {
        // SELinux keeps the programs it confines from writing to our files
        let (r, s) = sh("readlink /proc/self/fd/1 /proc/self/fd/2", 10_000);
        assert_eq!(r, Outcome::Exited(0));
        assert!(
            s.lines().count() == 2 && s.lines().all(|l| l.starts_with("pipe:")),
            "{s}"
        );
        // more than a pipe holds, whole and in order
        let o = output(
            Path::new("/bin/sh"),
            &["-c", "seq 1 200000"],
            Duration::from_secs(60),
        )
        .unwrap();
        let want: String = (1..=200_000).map(|n| format!("{n}\n")).collect();
        assert!(
            o == want.as_bytes(),
            "{} bytes, not {}",
            o.len(),
            want.len()
        );
        // something left running holds the pipe open
        let t0 = Instant::now();
        let (r, s) = sh("sleep 20 & echo said", 15_000);
        assert_eq!((r, &*s), (Outcome::Exited(0), "said\n"));
        assert!(t0.elapsed() < Duration::from_secs(10));
        // both ends closed, and it goes on
        assert_eq!(
            sh("exec >&- 2>&-; sleep 0.3; exit 7", 10_000).0,
            Outcome::Exited(7)
        );
        // nowhere to put it: the program is stopped and the error told
        if let Ok(full) = File::options().write(true).open("/dev/full") {
            let args = ["-c".to_string(), "echo x; sleep 60".to_string()];
            let t0 = Instant::now();
            assert!(run(
                Path::new("/bin/sh"),
                &args,
                &full,
                Duration::from_secs(50),
                1000
            )
            .is_err());
            assert!(t0.elapsed() < Duration::from_secs(10));
        }
    }

    #[test]
    fn a_clean_environment() {
        let (_, s) = sh("echo \"$PATH|$LD_PRELOAD|$HOME|$PWD|$LC_ALL\"", 10_000);
        assert!(s.starts_with("/usr/sbin:/usr/bin:"), "{s}");
        assert!(s.trim_end().ends_with("|/|C"), "{s}");
        let o = output(
            Path::new("/bin/sh"),
            &["-c", "echo a; echo b >&2"],
            Duration::from_secs(9),
        );
        assert_eq!(o.as_deref(), Ok(&b"a\n"[..]));
        let o = output(
            Path::new("/bin/sh"),
            &["-c", "echo b >&2; exit 4"],
            Duration::from_secs(9),
        );
        assert_eq!(o, Err("/bin/sh: exit code 4: b".into()));
    }

    #[test]
    fn programs_others_can_change_are_not_run() {
        let d = std::env::temp_dir().join(format!("pounce-find-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join("tool");
        std::fs::write(&p, "x").unwrap();
        let mode = |m| std::fs::set_permissions(&p, PermissionsExt::from_mode(m)).unwrap();
        let dirs = [d.to_str().unwrap()];
        mode(0o644);
        assert_eq!(find_in("tool", &dirs), Err(NotFound::Missing));
        mode(0o757);
        assert!(matches!(find_in("tool", &dirs), Err(NotFound::Refused(_))));
        mode(0o755);
        assert_eq!(find_in("tool", &dirs), Ok(p.clone()));
        if crate::linux::is_root() {
            std::os::unix::fs::chown(&p, Some(4001), None).unwrap();
            assert!(matches!(find_in("tool", &dirs), Err(NotFound::Refused(_))));
        }
        assert_eq!(find_in("none", &dirs), Err(NotFound::Missing));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn arguments_for_people() {
        assert_eq!(shown("-nP"), "-nP");
        assert_eq!(shown("a b"), "'a b'");
        assert_eq!(shown("it's"), r"'it'\''s'");
        assert_eq!(shown(""), "''");
    }
}
