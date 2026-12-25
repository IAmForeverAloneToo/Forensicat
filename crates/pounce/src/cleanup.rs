//! What a run left behind: whether it still goes on, and `pounce cleanup`,
//! which takes away what a killed run could not.
//!
//! It removes only what is known to be a run's own: the snapshot whose ID
//! the run wrote down, its driver's service and file, its work folder. What
//! only might be is listed.

use std::path::{Path, PathBuf};
use std::time::Duration;

use forensicat_core::layout::Layout;
use forensicat_core::status::{tmp_path, Made, MadeKind, MadeState, State, Status};

use crate::engine::write_status;
use crate::log::{now_utc, Log};
use crate::upload::{self, SESSIONS};
use crate::windows::ShadowInfo;
use crate::{config, exe_dir, memory, os, parse_opts, results_dir, usage_err, Opts};

/// What a status file means now.
#[derive(Debug, PartialEq, Eq)]
pub enum Now {
    Running,
    /// Its process cannot be asked after.
    Unknown,
    /// It ended without saying so, and how that shows.
    Gone(String),
    /// The collection is finished, but the run ended before its upload or
    /// its parser did.
    Unfinished(String),
    Finished,
}

/// How long a launched collector may take to report before it counts as
/// not started.
const START: Duration = Duration::from_secs(120);

fn age(utc: &str) -> Option<Duration> {
    let t: jiff::Timestamp = utc.parse().ok()?;
    Duration::try_from(jiff::Timestamp::now().duration_since(t)).ok()
}

pub fn now(st: &Status) -> Now {
    let collected = !matches!(st.state, State::Starting | State::Running);
    let sending = st.upload.as_ref().filter(|u| u.state.pending());
    if collected && sending.is_none() && !st.parse.as_ref().is_some_and(|p| p.state.pending()) {
        return Now::Finished;
    }
    // `pounce send` is a process of its own
    let (pid, start) = match sending {
        Some(u) if u.pid.is_some() => (u.pid, &u.pid_start),
        _ => (st.pid, &st.pid_start),
    };
    let Some(pid) = pid else {
        return match age(&st.updated_utc) {
            Some(a) if a > START => Now::Gone("the collector never started".into()),
            _ => Now::Running,
        };
    };
    let at = st.phase.as_deref().unwrap_or("start");
    let gone = |how: &str| {
        if collected {
            // the parser ends with the run; should it not have, it still writes
            let parser = st.parse.as_ref().and_then(|p| Some((p.pid?, &p.pid_start)));
            return match parser {
                Some((p, start))
                    if start.is_some()
                        && os::pid_alive(p) != Some(false)
                        && os::pid_start(p) == *start =>
                {
                    Now::Running
                }
                _ => Now::Unfinished(format!(
                    "pounce (pid {pid}) {how} before the {} was done",
                    if sending.is_some() {
                        "upload"
                    } else {
                        "parser"
                    }
                )),
            };
        }
        Now::Gone(format!(
            "the collector (pid {pid}) {how} in the phase {at:?} and the run did not finish"
        ))
    };
    match os::pid_alive(pid) {
        Some(false) => gone("ended"),
        // another process can have its number by now
        Some(true) => match (start, os::pid_start(pid)) {
            (Some(a), Some(b)) if *a != b => gone("ended"),
            _ => Now::Running,
        },
        None => Now::Unknown,
    }
}

/// One run's files, all beside its status file and named after it: what the
/// status file says of paths is not believed.
struct Run {
    status: PathBuf,
    dir: PathBuf,
    name: String,
}

const STATUS: &str = ".status.json";
/// What the parser writes, with --parse.
pub const TIMELINE: &str = ".timeline";

impl Run {
    fn of(status: &Path) -> Option<Run> {
        let name = status.file_name()?.to_str()?.strip_suffix(STATUS)?;
        Some(Run {
            status: status.into(),
            dir: match status.parent() {
                Some(p) if !p.as_os_str().is_empty() => p.into(),
                _ => PathBuf::from("."),
            },
            name: name.into(),
        })
        .filter(|r| !r.name.is_empty())
    }
    fn file(&self, ext: &str) -> PathBuf {
        self.dir.join(format!("{}{ext}", self.name))
    }
    /// The files of its collection: one, or its parts.
    fn collection(&self) -> Vec<PathBuf> {
        [".tar.zst", ".tar.xz"]
            .into_iter()
            .filter_map(|e| Layout::of(&self.file(e)))
            .flat_map(|l| l.files())
            .map(|(_, p)| p)
            .collect()
    }
}

fn there(p: &Path) -> bool {
    std::fs::symlink_metadata(p).is_ok()
}

/// Whether the run left something for cleanup to remove.
pub fn leaves(status: &Path, st: &Status) -> bool {
    st.made.iter().any(|m| m.state != MadeState::Removed)
        || Run::of(status).is_some_and(|r| {
            there(&r.file(".work"))
                || there(&tmp_path(&r.status))
                || (there(&r.file(SESSIONS)) && !upload::resumable(st))
                || (half_parsed(st) && there(&r.file(TIMELINE)))
        })
}

/// Whether the folder of the parser's results holds only a part of them. One
/// that the run knows to be gone, and that is there all the same, is not its.
fn half_parsed(st: &Status) -> bool {
    st.parse
        .as_ref()
        .is_some_and(|p| p.output.is_some() && !p.state.good())
}

/// The host's part, so that the rules can be tested without one.
trait Host {
    fn shadows(&self) -> Result<Vec<ShadowInfo>, String>;
    /// The volume's own name of a drive.
    fn volume_name(&self, drive: &str) -> Option<String>;
    fn delete_shadow(&self, id: &str) -> Result<(), String>;
    fn remove_driver(&self, service: &str, file: &Path) -> Result<(), String>;
}

struct This;

#[cfg(windows)]
impl Host for This {
    fn shadows(&self) -> Result<Vec<ShadowInfo>, String> {
        crate::windows::api::shadows()
    }
    fn volume_name(&self, drive: &str) -> Option<String> {
        crate::windows::host::volume_name(drive)
    }
    fn delete_shadow(&self, id: &str) -> Result<(), String> {
        crate::windows::api::delete_shadow(id)
    }
    fn remove_driver(&self, service: &str, file: &Path) -> Result<(), String> {
        crate::windows::memory::remove_left(service, file)
    }
}

#[cfg(not(windows))]
impl Host for This {
    fn shadows(&self) -> Result<Vec<ShadowInfo>, String> {
        Err("snapshots are on Windows only; run cleanup on the host the run was on".into())
    }
    fn volume_name(&self, _: &str) -> Option<String> {
        None
    }
    fn delete_shadow(&self, _: &str) -> Result<(), String> {
        Err("snapshots are on Windows only".into())
    }
    fn remove_driver(&self, _: &str, _: &Path) -> Result<(), String> {
        Err("the driver is on Windows only; run cleanup on the host the run was on".into())
    }
}

/// What cleanup says goes to the screen and to the run's log.
struct Say(Option<Log>);

impl Say {
    fn info(&mut self, m: &str) {
        println!("{m}");
        if let Some(l) = &mut self.0 {
            l.info(&format!("cleanup: {m}"));
        }
    }
    fn warn(&mut self, m: &str) {
        println!("{m}");
        if let Some(l) = &mut self.0 {
            l.warn(&format!("cleanup: {m}"));
        }
    }
}

/// How long a snapshot may take to appear after the run asked for it.
const STILL_COMING: Duration = Duration::from_secs(120);

/// How long after the run asked for it a snapshot can have been made.
const MAKING: Duration = Duration::from_secs(15 * 60);

/// Whether a snapshot can be the one this run asked for: on its volume, of
/// its kind, not there before, and made when it asked.
fn could_be(s: &ShadowInfo, m: &Made, volume: Option<&str>) -> bool {
    let at = |t: &str| t.parse::<jiff::Timestamp>().ok();
    let in_time = match (s.created_utc.as_deref().and_then(at), at(&m.since_utc)) {
        // a second of slack: the list has whole seconds in places
        (Some(c), Some(a)) => {
            let d = c.duration_since(a).as_secs();
            (-1..=MAKING.as_secs() as i64).contains(&d)
        }
        _ => true,
    };
    in_time
        && s.client_accessible != Some(false)
        && volume.is_none_or(|v| s.volume.is_empty() || v.eq_ignore_ascii_case(&s.volume))
        && !m.before.iter().any(|b| b.eq_ignore_ascii_case(&s.id))
}

/// Deal with one snapshot. False when something may be left.
fn snapshot(
    m: &mut Made,
    asked: Option<&str>,
    host: &dyn Host,
    status: &Path,
    say: &mut Say,
) -> bool {
    let list = match host.shadows() {
        Ok(l) => l,
        Err(e) => {
            say.warn(&format!("NOT checked for the run's snapshot: {e}"));
            return false;
        }
    };
    let volume = m.volume.as_deref().and_then(|v| host.volume_name(v));
    let delete = |id: &str, m: &mut Made, say: &mut Say| match host.delete_shadow(id) {
        Ok(()) => {
            say.info(&format!("snapshot {id} removed"));
            m.state = MadeState::Removed;
            true
        }
        Err(e) => {
            say.warn(&format!("snapshot {id} NOT removed: {e}"));
            false
        }
    };
    if let Some(id) = m.id.clone() {
        let Some(s) = list.iter().find(|s| s.id.eq_ignore_ascii_case(&id)) else {
            say.info(&format!("snapshot {id} is gone already"));
            m.state = MadeState::Removed;
            return true;
        };
        if could_be(s, m, volume.as_deref()) || asked.is_some_and(|a| a.eq_ignore_ascii_case(&id)) {
            return delete(&id, m, say);
        }
        say.warn(&format!(
            "snapshot {id} is what the status file names, but it was not made when this run made its own; NOT removed (--snapshot {id} removes it all the same)"
        ));
        return false;
    }
    // killed while it was being made: its ID was never known. Windows makes
    // it all the same, after the run is gone
    let mut list = list;
    let mut told = false;
    while !list.iter().any(|s| could_be(s, m, volume.as_deref()))
        && age(&m.since_utc).is_some_and(|a| a < STILL_COMING)
    {
        if !told {
            say.info("the run was killed while its snapshot was being made; waiting for Windows to finish it (up to two minutes)");
            told = true;
        }
        std::thread::sleep(Duration::from_secs(2));
        if let Ok(l) = host.shadows() {
            list = l;
        }
    }
    let maybe: Vec<&ShadowInfo> = list
        .iter()
        .filter(|s| could_be(s, m, volume.as_deref()))
        .collect();
    if maybe.is_empty() {
        say.info("the snapshot the run was making is not there");
        m.state = MadeState::Removed;
        return true;
    }
    if let Some(a) = asked {
        if let Some(s) = maybe.iter().find(|s| s.id.eq_ignore_ascii_case(a)) {
            return delete(&s.id, m, say);
        }
        say.warn(&format!(
            "snapshot {a} is not one this run can have made; NOT removed"
        ));
        return false;
    }
    for s in maybe {
        say.warn(&format!(
            "uncertain: the run was killed while its snapshot was being made, and snapshot {} was made at that time ({}). If nothing else on this host made it: pounce cleanup \"{}\" --snapshot {}",
            s.id,
            s.created_utc.as_deref().unwrap_or("time unknown"),
            status.display(),
            s.id
        ));
    }
    false
}

fn driver(m: &mut Made, host: &dyn Host, say: &mut Say) -> bool {
    const START: &str = "pounce_pmem_";
    let service = m.service.clone().unwrap_or_default();
    let file = m.file.clone().unwrap_or_default();
    let ours = service
        .strip_prefix(START)
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        && file
            .rsplit(['\\', '/'])
            .next()
            .is_some_and(|n| n == format!("{service}.sys"));
    if !ours {
        say.warn(&format!(
            "the status file names a driver that is not pounce's ({service}, {file}); not touched"
        ));
        return false;
    }
    match host.remove_driver(&service, Path::new(&file)) {
        Ok(()) => {
            say.info(&format!(
                "driver {service} removed, with its service and its file {file}"
            ));
            m.state = MadeState::Removed;
            true
        }
        Err(e) => {
            say.warn(&e);
            false
        }
    }
}

fn delete(p: &Path, say: &mut Say) -> bool {
    let Ok(md) = std::fs::symlink_metadata(p) else {
        return true;
    };
    // a link is removed, never followed
    let r = if md.is_dir() {
        std::fs::remove_dir_all(p)
    } else {
        std::fs::remove_file(p)
    };
    match r {
        Ok(()) => {
            say.info(&format!("{} removed", p.display()));
            true
        }
        Err(e) => {
            say.warn(&format!("{} NOT removed: {e}", p.display()));
            false
        }
    }
}

const NOTHING_LEFT: i32 = 0;
const SOMETHING_LEFT: i32 = 3;
const STILL_RUNNING: i32 = 5;

/// An error over something left, over a run still going, over nothing left.
fn worse(a: i32, b: i32) -> i32 {
    let rank = |c: i32| {
        [NOTHING_LEFT, STILL_RUNNING, SOMETHING_LEFT, 1]
            .iter()
            .position(|x| *x == c)
    };
    if rank(b) > rank(a) {
        b
    } else {
        a
    }
}

/// Clean up after one run.
fn one(run: &Run, o: &Opts, host: &dyn Host) -> i32 {
    println!("{}", run.name);
    let shown = run.status.display();
    let mut st = match Status::read(&run.status) {
        Ok(s) => s,
        Err(e) => {
            println!("{shown}: {e}");
            return 1;
        }
    };
    let state = now(&st);
    let pid = st.pid.unwrap_or_default();
    match &state {
        Now::Running => {
            println!("the run is still going (pid {pid}); nothing was touched");
            return STILL_RUNNING;
        }
        Now::Unknown => {
            println!("whether the run (pid {pid}) is still going cannot be told from this account; nothing was touched");
            return STILL_RUNNING;
        }
        Now::Gone(_) | Now::Unfinished(_) | Now::Finished => {}
    }
    let mut say = Say(match Log::append(&run.file(".log")) {
        Ok(l) => Some(l),
        Err(e) => {
            println!("{}: {e}; not logged", run.file(".log").display());
            None
        }
    });
    if let Now::Gone(why) = &state {
        say.info(&format!("interrupted: {why}"));
        st.state = State::Interrupted;
        st.error = Some(why.clone());
    }
    if let Now::Unfinished(why) = &state {
        say.info(&format!(
            "what it does with the collection was not finished: {why}"
        ));
    }
    if let Now::Gone(why) | Now::Unfinished(why) = &state {
        crate::parse::gone(&mut st, why);
        upload::gone(&mut st, why);
        st.updated_utc = now_utc();
        // from here on it counts as ended, whoever gets its process ID
        let _ = write_status(&st, &run.status);
    }
    let mut clean = true;
    let mut made = std::mem::take(&mut st.made);
    for m in made.iter_mut().filter(|m| m.state != MadeState::Removed) {
        clean &= match m.kind {
            MadeKind::Snapshot => snapshot(m, o.snapshot.as_deref(), host, &run.status, &mut say),
            MadeKind::Driver => driver(m, host, &mut say),
        };
    }
    st.made = made;
    for p in [run.file(".work"), tmp_path(&run.status)] {
        clean &= delete(&p, &mut say);
    }
    // the addresses of started uploads, unless pounce send can use them
    if !upload::resumable(&st) {
        clean &= delete(&run.file(SESSIONS), &mut say);
    }
    if half_parsed(&st) {
        let gone = delete(&run.file(TIMELINE), &mut say);
        clean &= gone;
        if let (true, Some(p)) = (gone, &mut st.parse) {
            p.output = None;
        }
    }
    st.updated_utc = now_utc();
    if let Err(e) = write_status(&st, &run.status) {
        say.warn(&format!("{shown} not updated: {e}"));
        clean = false;
    }
    if o.output {
        clean &= output(run, &st, o.force, clean, say);
    } else if let (State::Interrupted, Some(c)) = (st.state, run.collection().first()) {
        say.info(&format!(
            "what was collected is kept: {} ({} finished segment(s); pounce verify checks them)",
            c.display(),
            st.segments.len()
        ));
    }
    if clean {
        println!(
            "nothing of the run is left but {}",
            if o.output { "this line" } else { "its output" }
        );
        NOTHING_LEFT
    } else {
        SOMETHING_LEFT
    }
}

/// Delete what the run was for. True when it is gone.
fn output(run: &Run, st: &Status, force: bool, clean: bool, mut say: Say) -> bool {
    let parsed = st.parse.as_ref().is_some_and(|p| p.output.is_some());
    if !clean {
        say.warn("the output is kept until the rest is gone: its status file says what to remove");
        return false;
    }
    let c = run.collection();
    if !force {
        if upload::missing(st) {
            say.warn("not all of the collection was uploaded, so it is kept (pounce send goes on with the upload; --force deletes it all the same)");
            return false;
        }
        // an encrypted one cannot be opened here: then it has to be as it was
        // when it was written
        let ok = c.first().is_some_and(|c| {
            let r = forensicat_core::verify::verify(c, None);
            r.intact() || r.as_written()
        });
        if !ok {
            say.warn("the collection does not verify, so it is kept (pounce verify says why; --force deletes it all the same)");
            return false;
        }
    }
    let mut gone = true;
    let manifests = [run.file(".manifest.json"), run.file(".manifest.json.age")];
    let timeline = parsed.then(|| run.file(TIMELINE));
    let sessions = Some(run.file(SESSIONS));
    for p in timeline
        .into_iter()
        .chain(sessions)
        .chain(c)
        .chain(manifests)
    {
        gone &= delete(&p, &mut say);
    }
    // the log last but one, and nothing is written to it any more
    let mut say = Say(None);
    if gone {
        gone &= delete(&run.file(".log"), &mut say) && delete(&run.status, &mut say);
    }
    gone
}

fn runs_in(dir: &Path) -> std::io::Result<Vec<Run>> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(dir)?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_file())
        .collect();
    v.sort();
    Ok(v.iter().filter_map(|p| Run::of(p)).collect())
}

/// The first status of a run that was killed while writing it: there is no
/// status file beside it, and nothing else of the run yet.
fn lone_tmp(dir: &Path) -> Vec<PathBuf> {
    let Ok(l) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    l.flatten()
        .map(|e| e.path())
        .filter(|p| {
            let status = p.with_extension("");
            p.extension().is_some_and(|e| e == "tmp")
                && Run::of(&status).is_some()
                && !there(&status)
                && os::trusted(p).is_ok()
                && match Status::read(p) {
                    Ok(s) => matches!(now(&s), Now::Gone(_)),
                    // half a file: the time tells whether it is being written
                    Err(_) => std::fs::metadata(p)
                        .and_then(|m| m.modified())
                        .is_ok_and(|t| t.elapsed().is_ok_and(|a| a > START)),
                }
        })
        .collect()
}

/// The run an argument names: its status file or its collection.
fn named(p: &Path) -> Option<Run> {
    Run::of(p).or_else(|| Run::of(&forensicat_core::status::status_path(p)?))
}

/// The status file of the run that `p` is a file of.
pub fn status_of(p: &Path) -> Option<PathBuf> {
    named(p).map(|r| r.status)
}

pub fn cmd_cleanup(args: &[String]) -> i32 {
    let o = match parse_opts(args).and_then(|o| {
        o.only("cleanup", &["output", "force", "tools", "snapshot"])
            .map(|()| o)
    }) {
        Ok(o) => o,
        Err(e) => return usage_err(&e),
    };
    if o.positional.len() > 1 {
        return usage_err("cleanup takes one folder, status file or collection");
    }
    let at = o.positional.first().map(PathBuf::from);
    let whole = at.as_ref().is_none_or(|p| p.is_dir());
    if o.force && !o.output {
        return usage_err("--force goes with --output");
    }
    if whole && (o.output || o.snapshot.is_some()) {
        return usage_err("--output and --snapshot need the run they are for: name its status file or its collection");
    }
    let mut code = NOTHING_LEFT;
    if whole {
        let dir = at.unwrap_or_else(results_dir);
        let runs = match runs_in(&dir) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("pounce: {}: {e}", dir.display());
                return 1;
            }
        };
        let mut any = false;
        for p in lone_tmp(&dir) {
            any = true;
            if !delete(&p, &mut Say(None)) {
                code = worse(code, SOMETHING_LEFT);
            }
        }
        for r in runs {
            // someone else's status file could name someone else's snapshot
            if let Err(e) = os::trusted(&r.status) {
                println!(
                    "{}: not used, {e}; name it to use it all the same",
                    r.status.display()
                );
                code = worse(code, SOMETHING_LEFT);
                continue;
            }
            match Status::read(&r.status) {
                Ok(s) if now(&s) == Now::Finished && !leaves(&r.status, &s) => {}
                _ => {
                    any = true;
                    code = worse(code, one(&r, &o, &This));
                }
            }
        }
        if !any {
            println!("no run in {} left anything", dir.display());
        }
    } else if let Some(p) = &at {
        let Some(r) = named(p).filter(|r| r.status.is_file()) else {
            return usage_err(&format!(
                "{}: not a run's status file, nor a collection with its status file beside it",
                p.display()
            ));
        };
        code = worse(code, one(&r, &o, &This));
    }
    if o.tools {
        if code == NOTHING_LEFT {
            // what the settings file names beside pounce was given to it too
            let mut with = config::apply(&[], Opts::default(), &exe_dir()).unwrap_or_default();
            upload::note_files(&mut with);
            with.parse = true;
            if !tools(&with, None) {
                code = worse(code, SOMETHING_LEFT);
            }
        } else {
            println!("pounce is kept until the rest is done");
        }
    }
    code
}

/// Delete pounce and what was put beside it for it: its settings file, the
/// memory tool, the target list, the file with the upload link and, if it was to parse, the parser. True when all of it is gone, or will be
/// at the next start of Windows.
pub fn tools(o: &Opts, log: Option<Log>) -> bool {
    let mut say = Say(log);
    let dir = exe_dir();
    let others = runs_in(&dir).unwrap_or_default().into_iter().any(|r| {
        Status::read(&r.status).is_ok_and(|s| {
            s.pid != Some(std::process::id()) && matches!(now(&s), Now::Running | Now::Unknown)
        })
    });
    if others {
        say.warn("pounce is kept: another run of it is still going");
        return false;
    }
    let same = |p: &Path| {
        let of = |p: &Path| std::fs::canonicalize(p.parent()?).ok();
        of(p).is_some() && of(p) == std::fs::canonicalize(&dir).ok()
    };
    let mut list: Vec<PathBuf> = vec![dir.join(config::NAME)];
    list.extend(
        std::fs::read_dir(&dir)
            .into_iter()
            .flatten()
            .flatten()
            .filter(|e| memory::is_winpmem(&e.file_name().to_string_lossy()))
            .map(|e| e.path()),
    );
    list.extend(
        [&o.memory.tool, &o.targets]
            .into_iter()
            .flatten()
            .chain(&o.upload_files)
            .filter(|p| same(p))
            .cloned(),
    );
    list.extend(o.parse.then(|| dir.join(crate::parse::NAME)));
    list.sort();
    list.dedup();
    let mut gone = true;
    for p in list.iter().filter(|p| there(p)) {
        match os::trusted(p) {
            Ok(()) => gone &= delete(p, &mut say),
            Err(e) => say.warn(&format!("{} is kept: {e}", p.display())),
        }
    }
    let exe = match std::env::current_exe() {
        Ok(e) => e,
        Err(e) => {
            say.warn(&format!("pounce is kept: its own path is unknown: {e}"));
            return false;
        }
    };
    #[cfg(windows)]
    match crate::windows::host::delete_at_reboot(&exe) {
        Ok(()) => say.info(&format!(
            "{} cannot delete itself while it runs: Windows deletes it when it next starts, or delete it by hand now",
            exe.display()
        )),
        Err(e) => {
            say.warn(&format!(
                "{} NOT set to be deleted at the next start: {e}; delete it by hand",
                exe.display()
            ));
            gone = false;
        }
    }
    #[cfg(not(windows))]
    {
        gone &= delete(&exe, &mut say);
    }
    gone
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    #[derive(Default)]
    struct Fake {
        list: Vec<ShadowInfo>,
        deleted: RefCell<Vec<String>>,
        refuse: bool,
    }
    impl Host for Fake {
        fn shadows(&self) -> Result<Vec<ShadowInfo>, String> {
            Ok(self.list.clone())
        }
        fn volume_name(&self, d: &str) -> Option<String> {
            Some(format!("vol-{d}"))
        }
        fn delete_shadow(&self, id: &str) -> Result<(), String> {
            if self.refuse {
                return Err("access denied".into());
            }
            self.deleted.borrow_mut().push(id.into());
            Ok(())
        }
        fn remove_driver(&self, s: &str, f: &Path) -> Result<(), String> {
            self.deleted
                .borrow_mut()
                .push(format!("{s} {}", f.display()));
            Ok(())
        }
    }

    fn shadow(id: &str, volume: &str, at: &str) -> ShadowInfo {
        ShadowInfo {
            id: id.into(),
            volume: volume.into(),
            created_utc: Some(format!("2026-12-01T10:{at}.000000Z")),
            client_accessible: Some(true),
        }
    }

    fn made(id: Option<&str>) -> Made {
        Made {
            kind: MadeKind::Snapshot,
            state: if id.is_some() {
                MadeState::Present
            } else {
                MadeState::Making
            },
            since_utc: "2026-12-01T10:00:00.5000000Z".into(),
            id: id.map(str::to_string),
            volume: Some("C:".into()),
            service: None,
            file: None,
            before: vec!["{OLD}".into()],
        }
    }

    fn run(m: &mut Made, asked: Option<&str>, h: &Fake) -> bool {
        snapshot(m, asked, h, Path::new("x.status.json"), &mut Say(None))
    }

    #[test]
    fn only_the_run_s_own_snapshot_goes() {
        let mut h = Fake {
            list: vec![
                shadow("{OLD}", "vol-C:", "00:01"),
                shadow("{MINE}", "vol-C:", "00:00"),
                shadow("{BACKUP}", "vol-C:", "00:04"),
                shadow("{D}", "vol-D:", "00:04"),
                shadow("{LATE}", "vol-C:", "40:00"),
            ],
            ..Default::default()
        };
        // the one it wrote down, whatever the case of its letters
        let mut m = made(Some("{mine}"));
        assert!(run(&mut m, None, &h));
        assert_eq!(m.state, MadeState::Removed);
        assert_eq!(h.deleted.take(), ["{mine}"]);
        // a status file that names one made at another time, or before it
        for id in ["{LATE}", "{OLD}", "{D}"] {
            let mut m = made(Some(id));
            assert!(!run(&mut m, None, &h), "{id}");
            assert_eq!(m.state, MadeState::Present);
            assert!(h.deleted.take().is_empty());
        }
        // gone already
        let mut m = made(Some("{GONE}"));
        assert!(run(&mut m, None, &h) && m.state == MadeState::Removed);
        // killed while making it: two could be it, so neither goes
        let mut m = made(None);
        assert!(!run(&mut m, None, &h));
        assert!(h.deleted.take().is_empty());
        // unless the person says which, and it can be
        assert!(!run(&mut m, Some("{LATE}"), &h));
        assert!(run(&mut m, Some("{BACKUP}"), &h));
        assert_eq!(h.deleted.take(), ["{BACKUP}"]);
        h.list.truncate(1);
        let mut m = made(None);
        assert!(run(&mut m, None, &h) && m.state == MadeState::Removed);
        h.refuse = true;
        h.list.push(shadow("{MINE}", "vol-C:", "00:00"));
        let mut m = made(Some("{MINE}"));
        assert!(!run(&mut m, None, &h));
        assert_eq!(m.state, MadeState::Present);
    }

    #[test]
    fn only_pounce_s_own_driver_goes() {
        let h = Fake::default();
        let go = |s: &str, f: &str| {
            let mut m = Made {
                kind: MadeKind::Driver,
                service: Some(s.into()),
                file: Some(f.into()),
                ..made(None)
            };
            let r = driver(&mut m, &h, &mut Say(None));
            (r, h.deleted.take().len())
        };
        assert_eq!(
            go("pounce_pmem_12", r"C:\Windows\pounce_pmem_12.sys"),
            (true, 1)
        );
        for (s, f) in [
            ("disk", r"C:\Windows\System32\drivers\disk.sys"),
            ("pounce_pmem_12", r"C:\Windows\System32\drivers\disk.sys"),
            ("pounce_pmem_", r"C:\Windows\pounce_pmem_.sys"),
            ("pounce_pmem_1x", r"C:\Windows\pounce_pmem_1x.sys"),
        ] {
            assert_eq!(go(s, f), (false, 0), "{s}");
        }
    }

    #[test]
    fn what_a_status_file_means_now() {
        let me = std::process::id();
        let mut st = Status {
            state: State::Running,
            pid: Some(me),
            pid_start: os::pid_start(me),
            phase: Some("registry".into()),
            ..Default::default()
        };
        assert_eq!(now(&st), Now::Running);
        // the same number, another process
        st.pid_start = Some("another".into());
        assert!(matches!(now(&st), Now::Gone(w) if w.contains("registry")));
        st.state = State::Complete;
        assert_eq!(now(&st), Now::Finished);
        // launched and never heard of
        st.state = State::Starting;
        st.pid = None;
        st.updated_utc = now_utc();
        assert_eq!(now(&st), Now::Running);
        st.updated_utc = "2026-01-01T00:00:00.0000000Z".into();
        assert!(matches!(now(&st), Now::Gone(w) if w.contains("never started")));
    }
}
