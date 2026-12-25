//! Running a program and keeping its output.

use std::fs::File;
use std::io::{self, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Exited with this code.
    Exited(i32),
    /// Killed after the timeout.
    TimedOut(u64),
    /// Killed because the caller said so.
    Stopped,
    /// Ended without an exit code (a signal, on Unix).
    Killed,
}

/// Run `exe` with `args`, standard output and standard error both appended
/// to `out` (as `2>&1` would), standard input empty, no window. It ends with
/// the run when that is asked to stop.
pub fn run(exe: &Path, args: &[String], out: &File, timeout: Duration) -> io::Result<Outcome> {
    run_while(exe, args, out, timeout, &mut || {
        crate::stop::asked().is_none()
    })
}

/// As [`run`], for as long as `go_on` says so. It is asked twenty times a
/// second.
pub fn run_while(
    exe: &Path,
    args: &[String],
    out: &File,
    timeout: Duration,
    go_on: &mut dyn FnMut() -> bool,
) -> io::Result<Outcome> {
    let mut cmd = Command::new(exe);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::from(out.try_clone()?))
        .stderr(Stdio::from(out.try_clone()?));
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
        own_environment(&mut cmd);
        // a library that is nowhere else is looked for in the current folder,
        // which may be anybody's
        if let Some(root) = std::env::var_os("SystemRoot").filter(|r| exe.starts_with(r)) {
            cmd.current_dir(Path::new(&root).join("System32"));
        }
    }
    let mut child = cmd.spawn()?;
    let start = Instant::now();
    loop {
        if let Some(st) = child.try_wait()? {
            return Ok(match st.code() {
                Some(c) => Outcome::Exited(c),
                None => Outcome::Killed,
            });
        }
        if start.elapsed() >= timeout {
            let _ = child.kill();
            let _ = child.wait();
            return Ok(Outcome::TimedOut(timeout.as_secs()));
        }
        if !go_on() {
            let _ = child.kill();
            let _ = child.wait();
            return Ok(Outcome::Stopped);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// What a program on Windows gets to know, and no more: other variables of
/// the user's can have it load a library of theirs (`COR_PROFILER` for one).
#[cfg(windows)]
fn own_environment(cmd: &mut Command) {
    const KEPT: [&str; 26] = [
        // set by pounce itself (windows/api.rs)
        "SystemRoot",
        "windir",
        "SystemDrive",
        "ComSpec",
        "COMPUTERNAME",
        // where things are, and what the machine is
        "TEMP",
        "TMP",
        "ProgramData",
        "ALLUSERSPROFILE",
        "PUBLIC",
        "ProgramFiles",
        "ProgramFiles(x86)",
        "ProgramW6432",
        "CommonProgramFiles",
        "CommonProgramFiles(x86)",
        "CommonProgramW6432",
        "USERPROFILE",
        "APPDATA",
        "LOCALAPPDATA",
        "USERNAME",
        "USERDOMAIN",
        "SESSIONNAME",
        "OS",
        "NUMBER_OF_PROCESSORS",
        "PROCESSOR_ARCHITECTURE",
        "PROCESSOR_IDENTIFIER",
    ];
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    cmd.env_clear()
        .envs(KEPT.iter().filter_map(|k| Some((k, std::env::var_os(k)?))))
        .env(
            "PATH",
            format!(r"{root}\System32;{root};{root}\System32\Wbem"),
        )
        .env("PATHEXT", ".COM;.EXE;.BAT;.CMD");
}

/// Write a section title as the script did between runs of one command.
pub fn title(out: &mut File, t: &str) -> io::Result<()> {
    writeln!(out, "=== {t} ===")
}

/// One argument shown the way a Windows command line would quote it.
pub fn show_arg(a: &str) -> String {
    if a.is_empty() || a.contains([' ', '\t', '"']) {
        format!("\"{}\"", a.replace('"', "\\\""))
    } else {
        a.to_string()
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn output_and_timeout() {
        let dir = std::env::temp_dir().join(format!("pounce-cmd-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("out.txt");
        let f = File::options().create(true).append(true).open(&p).unwrap();
        let sh = Path::new("/bin/sh");
        let r = run(
            sh,
            &["-c".into(), "echo out; echo err >&2; exit 3".into()],
            &f,
            Duration::from_secs(10),
        )
        .unwrap();
        assert_eq!(r, Outcome::Exited(3));
        let r = run(
            sh,
            &["-c".into(), "echo slow; sleep 5".into()],
            &f,
            Duration::from_millis(300),
        )
        .unwrap();
        assert_eq!(r, Outcome::TimedOut(0));
        let mut asked = 0;
        let r = run_while(
            sh,
            &["-c".into(), "sleep 5".into()],
            &f,
            Duration::from_secs(10),
            &mut || {
                asked += 1;
                asked < 3
            },
        )
        .unwrap();
        assert_eq!((r, asked), (Outcome::Stopped, 3));
        let text = std::fs::read_to_string(&p).unwrap();
        assert!(
            text.contains("out\n") && text.contains("err\n") && text.contains("slow\n"),
            "{text}"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;

    /// This test again, in a process that starts with these variables; true
    /// in that process.
    fn again(name: &str, vars: &[(&str, &str)]) -> bool {
        if std::env::var_os("POUNCE_TEST_AGAIN").is_some() {
            return true;
        }
        let r = Command::new(std::env::current_exe().unwrap())
            .args([&format!("command::windows_tests::{name}"), "--exact"])
            .env("POUNCE_TEST_AGAIN", "1")
            .envs(vars.iter().copied())
            .output()
            .unwrap();
        assert!(r.status.success(), "{r:?}");
        assert!(String::from_utf8_lossy(&r.stdout).contains("1 passed"));
        false
    }

    #[test]
    fn a_user_cannot_move_windows() {
        let evil = [
            ("SystemRoot", r"C:\Users\bob\Windows"),
            ("windir", r"C:\Users\bob\Windows"),
            ("SystemDrive", "X:"),
            ("COMPUTERNAME", "SOMEBODY"),
            ("COR_ENABLE_PROFILING", "1"),
            ("COR_PROFILER_PATH", r"C:\Users\bob\a.dll"),
        ];
        if !again("a_user_cannot_move_windows", &evil) {
            return;
        }
        crate::windows::api::own_ground();
        let root = std::env::var("SystemRoot").unwrap();
        assert!(!root.contains("bob"), "{root}");
        assert_eq!(std::env::var("windir").as_ref(), Ok(&root));
        assert_eq!(std::env::var("SystemDrive").unwrap(), root[..2]);
        assert_ne!(std::env::var("COMPUTERNAME").unwrap(), "SOMEBODY");

        let p = std::env::temp_dir().join(format!("pounce-env-{}.txt", std::process::id()));
        let f = File::options().create(true).append(true).open(&p).unwrap();
        let cmd = Path::new(&root).join("System32").join("cmd.exe");
        let args = ["/c".to_string(), "set & cd".to_string()];
        let r = run(&cmd, &args, &f, Duration::from_secs(60)).unwrap();
        let text = std::fs::read_to_string(&p).unwrap();
        std::fs::remove_file(&p).unwrap();
        assert_eq!(r, Outcome::Exited(0), "{text}");
        assert!(!text.contains("COR_") && !text.contains("bob"), "{text}");
        let last = text.lines().last().unwrap().to_lowercase();
        assert!(last.ends_with(r"\system32"), "{text}");
    }
}
