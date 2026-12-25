//! `--parse`: when the collection is finished, the parser beside pounce makes
//! its timeline. It is another program, with a process of its own: whatever
//! becomes of it, the collection and what the run says of that stay as they
//! are.

use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use forensicat_core::manifest::FileRecord;
use forensicat_core::private;
use forensicat_core::status::{Parse, ParseState, State, Status};
use forensicat_core::writer::sha256_file;

use crate::engine::write_status;
use crate::log::{now_utc, Log};
use crate::reserve::Reserve;
use crate::{exe_dir, os, stop, VERSION};

pub const NAME: &str = if cfg!(windows) {
    "forensicat.exe"
} else {
    "forensicat"
};

/// Exit code: the collection is finished and good, and there is no timeline.
pub const NO_TIMELINE: i32 = 6;

/// The parser beside pounce, if there is one that may be run.
pub fn find() -> Result<PathBuf, String> {
    let p = exe_dir().join(NAME);
    if !p.is_file() {
        return Err(format!(
            "--parse needs the parser beside pounce, and {} is not there",
            p.display()
        ));
    }
    // it runs with pounce's rights because of its name and place
    os::trusted(&p).map_err(|e| format!("{} is not run: {e}", p.display()))?;
    Ok(p)
}

/// What the parser says its version is: whether it runs here at all, and is
/// what its name says.
pub fn version(parser: &Path) -> Result<String, String> {
    let named = |e: String| format!("{} does not run: {e}", parser.display());
    let mut c = Command::new(parser);
    c.arg("--version")
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let (mut child, _with_us) = start(c, false).map_err(named)?;
    let t = Instant::now();
    let ended = loop {
        match child.try_wait() {
            Ok(Some(s)) => break Ok(s),
            Ok(None) if t.elapsed() < Duration::from_secs(60) => {
                std::thread::sleep(Duration::from_millis(20))
            }
            Ok(None) => break Err("no answer within a minute".to_string()),
            Err(e) => break Err(e.to_string()),
        }
    };
    if ended.is_err() {
        kill(&mut child);
    }
    let ended = ended.map_err(named)?;
    let mut said = Vec::new();
    if let Some(o) = child.stdout.take() {
        let _ = o.take(4096).read_to_end(&mut said);
    }
    let said = String::from_utf8_lossy(&said);
    match said.strip_prefix("forensicat ").map(str::split_whitespace) {
        Some(mut words) if ended.success() => Ok(words.next().unwrap_or_default().to_string()),
        _ => Err(named(format!(
            "asked for its version it says {:?} ({ended})",
            said.lines().next().unwrap_or_default()
        ))),
    }
}

/// Whether the timeline that was asked for is not there.
pub fn missing(st: &Status) -> bool {
    st.parse.as_ref().is_some_and(|p| !p.state.good())
}

/// The run ended, and the parser with it.
pub fn gone(st: &mut Status, why: &str) {
    if let Some(p) = st.parse.as_mut().filter(|p| p.state.pending()) {
        end(
            p,
            match p.state {
                ParseState::Running => ParseState::Interrupted,
                _ => ParseState::NotRun,
            },
            why,
        );
    }
}

fn end(p: &mut Parse, state: ParseState, why: &str) {
    p.state = state;
    p.error = Some(why.into());
    p.finished_utc = Some(now_utc());
}

/// One finished collection, and what its parser may use.
pub struct Job<'a> {
    /// The first of its files.
    pub collection: &'a Path,
    pub out: &'a Path,
    pub status: &'a Path,
    pub files: &'a [FileRecord],
    pub priority: bool,
    /// How much has to stay free.
    pub keep: u64,
}

impl Job<'_> {
    /// Make the timeline, and leave in `st.parse` what came of it. The rest
    /// of the status is final already.
    pub fn run(&self, st: &mut Status, log: &mut Log) {
        let mut p = st.parse.take().unwrap_or_default();
        let r = self.parse(&mut p, st, log);
        if let Err((state, why)) = r {
            end(&mut p, state, &why);
            // half a timeline is of no use, and can be large
            if p.output.is_some() {
                match remove(self.out) {
                    Ok(()) => p.output = None,
                    Err(e) => log.after_seal(
                        "WARN",
                        &format!("parser: {} NOT removed: {e}", self.out.display()),
                    ),
                }
            }
            log.after_seal(
                "ERROR",
                &format!("no timeline was made: {why}. The collection is not affected"),
            );
        }
        st.parse = Some(p);
        self.write(st);
    }

    fn write(&self, st: &mut Status) {
        st.updated_utc = now_utc();
        let _ = write_status(st, self.status);
    }

    fn parse(
        &self,
        p: &mut Parse,
        st: &mut Status,
        log: &mut Log,
    ) -> Result<(), (ParseState, String)> {
        let not_run = |e: String| (ParseState::NotRun, e);
        if let Some(by) = stop::asked() {
            return Err(not_run(format!("stopped by {by}")));
        }
        let parser = find().map_err(not_run)?;
        p.parser = Some(parser.to_string_lossy().into_owned());
        p.sha256 = sha256_file(&parser).ok();
        let version = version(&parser).map_err(not_run)?;
        log.after_seal(
            "INFO",
            &format!(
                "parser {} version {version} sha256 {}",
                parser.display(),
                p.sha256.as_deref().unwrap_or("unreadable")
            ),
        );
        if version != VERSION {
            log.after_seal(
                "WARN",
                &format!("the parser is version {version} and pounce is {VERSION}"),
            );
        }
        p.version = Some(version);
        let mut reserve = Reserve::new(self.out.parent().unwrap_or(self.out), self.keep);
        // what it unpacks; its results come on top, and nobody knows how
        // large they will be
        reserve
            .room(unpacked(self.files))
            .map_err(|e| not_run(format!("too little room to unpack the collection: {e}")))?;

        let io = |e: std::io::Error| (ParseState::Failed, format!("cannot start the parser: {e}"));
        // not a file: when the disk is full, this is what says so
        let (from, to) = std::io::pipe().map_err(io)?;
        let mut c = Command::new(&parser);
        c.arg("timeline")
            .arg(self.collection)
            .arg("--out")
            .arg(self.out)
            .stdout(to.try_clone().map_err(io)?)
            .stderr(to);
        if !self.priority {
            c.args(["--workers", "1"]);
        }
        // written before it is there, so that cleanup knows whose it is
        p.output = Some(self.out.to_string_lossy().into_owned());
        p.state = ParseState::Running;
        p.started_utc = Some(now_utc());
        st.parse = Some(p.clone());
        self.write(st);
        private::dir(self.out).map_err(io)?;
        let (mut child, with_us) = start(c, !self.priority).map_err(|e| (ParseState::Failed, e))?;
        let said = std::thread::spawn(move || last_lines(from));
        if let Err(e) = &with_us {
            log.after_seal(
                "WARN",
                &format!("the parser would go on if pounce were killed: {e}"),
            );
        }
        p.pid = Some(child.id());
        p.pid_start = os::pid_start(child.id());
        st.parse = Some(p.clone());
        self.write(st);
        log.after_seal(
            "INFO",
            &format!(
                "parser started (pid {}), its results go to {}",
                child.id(),
                self.out.display()
            ),
        );

        let started = Instant::now();
        let (mut looked, mut told) = (started, started);
        let ended = loop {
            match child.try_wait() {
                Ok(Some(s)) => break Ok(s),
                Ok(None) => {}
                Err(e) => break Err((ParseState::Failed, e.to_string())),
            }
            if let Some(by) = stop::asked() {
                break Err((ParseState::Interrupted, format!("stopped by {by}")));
            }
            // often: a fast disk takes gigabytes in a second
            if looked.elapsed() >= Duration::from_millis(100) {
                looked = Instant::now();
                if let Err(e) = reserve.check() {
                    break Err((ParseState::Failed, format!("the parser was stopped: {e}")));
                }
            }
            if told.elapsed() >= Duration::from_secs(10) {
                told = Instant::now();
                self.write(st);
            }
            std::thread::sleep(Duration::from_millis(50));
        };
        if ended.is_err() {
            kill(&mut child);
        }
        let lines = said.join().unwrap_or_default();
        for l in &lines {
            log.after_seal("INFO", &format!("parser: {l}"));
        }
        p.said = lines.last().cloned();
        let ended = ended?;
        // Ctrl-C and the like reach the parser as well, and it is the faster
        if let Some(by) = stop::asked() {
            if !ended.success() {
                return Err((ParseState::Interrupted, format!("stopped by {by}")));
            }
        }
        p.exit_code = ended.code();
        p.state = match ended.code() {
            Some(0) => ParseState::Complete,
            Some(3) => ParseState::CompleteWithProblems,
            _ => {
                return Err((
                    ParseState::Failed,
                    format!(
                        "the parser failed ({ended}){}",
                        // the reason, and what it says last: not to use the output
                        match &lines[lines.len().saturating_sub(2)..] {
                            [] => String::new(),
                            v => format!(": {}", v.join("; ")),
                        }
                    ),
                ));
            }
        };
        whole(self.out).map_err(|e| (ParseState::Failed, e))?;
        p.finished_utc = Some(now_utc());
        log.after_seal(
            "INFO",
            &format!(
                "timeline finished in {} s: {}",
                started.elapsed().as_secs(),
                self.out.display()
            ),
        );
        Ok(())
    }
}

/// The room the collection takes when it is unpacked: files stored once are
/// there once, and the parser leaves what is under 12_Memory packed.
fn unpacked(files: &[FileRecord]) -> u64 {
    files
        .iter()
        .filter(|f| f.same_as.is_none() && !f.path.starts_with("12_Memory/"))
        .filter_map(|f| f.size)
        .sum()
}

/// Whether the parser had all of the collection before it. It counts a file
/// that it could not unpack, for want of room or because a virus scanner
/// took it, as a problem of the input: here that means that the timeline is
/// not the one another machine would make.
fn whole(out: &Path) -> Result<(), String> {
    let name = |f: &str, e: String| format!("the parser's {f}: {e}");
    let m = std::fs::read(out.join("manifest.json"))
        .map_err(|e| name("manifest.json", e.to_string()))?;
    let m: serde_json::Value =
        serde_json::from_slice(&m).map_err(|e| name("manifest.json", e.to_string()))?;
    if m["status"] != "complete" || m["input"]["verify"]["intact"] != true {
        return Err("the parser did not read the collection as a whole one".into());
    }
    let f =
        File::open(out.join("errors.jsonl")).map_err(|e| name("errors.jsonl", e.to_string()))?;
    let (mut n, mut first) = (0u64, None);
    for l in BufReader::new(f).split(b'\n') {
        let l = l.map_err(|e| name("errors.jsonl", e.to_string()))?;
        let Ok(l) = std::str::from_utf8(&l) else {
            continue;
        };
        if !l.contains("collection.unpack_failed") {
            continue;
        }
        let v: serde_json::Value = serde_json::from_str(l).unwrap_or_default();
        if v["code"] == "collection.unpack_failed" {
            n += 1;
            first.get_or_insert_with(|| v["message"].as_str().unwrap_or_default().to_string());
        }
    }
    match first {
        None => Ok(()),
        Some(m) => Err(format!(
            "{n} file(s) of the collection could not be unpacked here, so the timeline would lack them: {m}"
        )),
    }
}

/// The last lines of what the parser says, once it has ended.
fn last_lines(mut from: impl Read) -> Vec<String> {
    const MOST: usize = 8 << 10;
    let (mut said, mut b) = (Vec::new(), [0; 1024]);
    while let Ok(n @ 1..) = from.read(&mut b) {
        said.extend_from_slice(&b[..n]);
        said.drain(..said.len().saturating_sub(MOST));
    }
    let all: Vec<String> = String::from_utf8_lossy(&said)
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect();
    all[all.len().saturating_sub(10)..].to_vec()
}

fn remove(dir: &Path) -> std::io::Result<()> {
    let mut last = Ok(());
    // on Windows a file can stay open for a moment after its program ended
    for _ in 0..20 {
        last = match std::fs::remove_dir_all(dir) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            r => r,
        };
        if last.is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    last
}

fn kill(c: &mut Child) {
    let _ = c.kill();
    let _ = c.wait();
}

/// What ends the parser when pounce ends, for as long as it is held.
#[cfg(windows)]
type Leash = crate::windows::host::Job;
#[cfg(not(windows))]
type Leash = ();

/// Start the parser: no input, no window, and an end with pounce's own. Low
/// priority is handed down on Linux and has to be asked for on Windows.
fn start(mut c: Command, low: bool) -> Result<(Child, Result<Leash, String>), String> {
    c.stdin(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const IDLE_PRIORITY_CLASS: u32 = 0x0000_0040;
        c.creation_flags(CREATE_NO_WINDOW | if low { IDLE_PRIORITY_CLASS } else { 0 });
        let child = c.spawn().map_err(|e| e.to_string())?;
        let job = crate::windows::host::Job::of(&child);
        Ok((child, job))
    }
    #[cfg(not(windows))]
    {
        let _ = low;
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::process::CommandExt;
            // SAFETY: prctl is a plain system call, which a new process may make
            unsafe {
                c.pre_exec(
                    || match libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) {
                        0 => Ok(()),
                        _ => Err(std::io::Error::last_os_error()),
                    },
                );
            }
        }
        Ok((c.spawn().map_err(|e| e.to_string())?, Ok(())))
    }
}

/// Why this run cannot parse what it will collect, known before it starts.
pub fn refused(encrypted: bool) -> Option<String> {
    if encrypted {
        return Some(
            "--parse and --encrypt-to exclude each other: only the private key opens the collection, and it is not on this host. Parse it where the key is: forensicat timeline <collection> --identity <key file> --out <folder>".into(),
        );
    }
    find().and_then(|p| version(&p)).err()
}

/// What a run that did not finish its collection says of its parser.
pub fn never(st: &mut Status) {
    let why = match st.state {
        State::Interrupted => "the run was stopped before the collection was finished",
        _ => "the collection was not finished, or does not verify",
    };
    gone(st, why);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(path: &str, size: u64, same_as: Option<&str>) -> FileRecord {
        FileRecord {
            path: path.into(),
            size: Some(size),
            same_as: same_as.map(str::to_string),
            ..Default::default()
        }
    }

    #[test]
    fn what_unpacking_takes() {
        let f = [
            file("a", 10, None),
            file("b", 10, Some("a")),
            file("12_Memory/image", 1 << 40, None),
            FileRecord::default(),
        ];
        assert_eq!(unpacked(&f), 10);
    }

    #[test]
    fn a_timeline_that_lacks_files_does_not_count() {
        let d = std::env::temp_dir().join(format!("pounce-whole-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let put = |f: &str, t: &str| std::fs::write(d.join(f), t).unwrap();
        assert!(whole(&d).is_err());
        put(
            "manifest.json",
            r#"{"status":"complete","input":{"verify":{"intact":true}}}"#,
        );
        assert!(whole(&d).unwrap_err().contains("errors.jsonl"));
        // the words in a message are not the code
        put(
            "errors.jsonl",
            "{\"code\":\"x\",\"message\":\"collection.unpack_failed\"}\n",
        );
        assert_eq!(whole(&d), Ok(()));
        put(
            "errors.jsonl",
            "{\"code\":\"collection.unpack_failed\",\"message\":\"no space\"}\n",
        );
        let e = whole(&d).unwrap_err();
        assert!(e.starts_with("1 file(s)") && e.ends_with("no space"), "{e}");
        put("errors.jsonl", "");
        put(
            "manifest.json",
            r#"{"status":"complete","input":{"verify":{"intact":false}}}"#,
        );
        assert!(whole(&d).is_err());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn what_is_kept_of_what_it_says() {
        let long: String = (0..5000).map(|i| format!("line {i}\r\n\n")).collect();
        let v = last_lines(long.as_bytes());
        assert_eq!((v.len(), v[0].as_str()), (10, "line 4990"));
        assert_eq!(v[9], "line 4999");
        assert!(last_lines(&b"\n"[..]).is_empty());
    }

    #[test]
    fn a_run_that_ended_takes_its_parser_with_it() {
        for (was, is) in [
            (ParseState::Waiting, ParseState::NotRun),
            (ParseState::Running, ParseState::Interrupted),
            (ParseState::Complete, ParseState::Complete),
            (ParseState::Failed, ParseState::Failed),
        ] {
            let mut st = Status {
                parse: Some(Parse {
                    state: was,
                    ..Default::default()
                }),
                ..Default::default()
            };
            gone(&mut st, "why");
            assert_eq!(st.parse.unwrap().state, is);
        }
    }
}
