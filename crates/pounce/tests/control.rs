//! Run control: the settings file, the pace, the free-space reserve, a run
//! that is killed or stopped, and `pounce cleanup`. Each test runs a copy of
//! pounce in a folder of its own, as it is used.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, Instant};

use forensicat_core::manifest::{Manifest, TargetStatus};
use forensicat_core::status::{State, Status};

struct Kit {
    dir: PathBuf,
    exe: PathBuf,
}

impl Kit {
    /// A folder with pounce in it, and a small Windows tree in `src`.
    fn new(name: &str) -> Kit {
        let dir = std::env::temp_dir().join(format!("pounce-ctl-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let exe = dir.join(if cfg!(windows) {
            "pounce.exe"
        } else {
            "pounce"
        });
        fs::copy(env!("CARGO_BIN_EXE_pounce"), &exe).unwrap();
        // Another test may be starting a program just now: until that has
        // begun, it holds the copy open for writing, and Linux refuses to run it.
        while let Err(e) = Command::new(&exe).arg("help").output() {
            assert_eq!(e.kind(), std::io::ErrorKind::ExecutableFileBusy, "{e}");
            std::thread::sleep(Duration::from_millis(5));
        }
        let k = Kit { dir, exe };
        k.put("src/Windows/System32/drivers/etc/hosts", b"127.0.0.1 x\n");
        k.put("src/Windows/System32/config/SYSTEM", b"regf");
        k.put("src/Users/bob/NTUSER.DAT", b"regf bob");
        k.put(
            "src/Windows.old/Windows/System32/config/SYSTEM",
            b"regf old",
        );
        k
    }
    fn put(&self, rel: &str, data: &[u8]) {
        let p = self.dir.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, data).unwrap();
    }
    fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(&self.exe);
        c.args(args).current_dir(&self.dir);
        c
    }
    fn run(&self, args: &[&str]) -> (i32, String) {
        said(&self.cmd(args).output().unwrap())
    }
    /// Collect `src` in the foreground.
    fn collect(&self, more: &[&str]) -> (i32, String) {
        let mut a = vec!["collect", "--source", "src", "--foreground"];
        a.extend(more);
        self.run(&a)
    }
    fn with(&self, ext: &str) -> Vec<PathBuf> {
        let mut v: Vec<PathBuf> = fs::read_dir(&self.dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.to_string_lossy().ends_with(ext))
            .collect();
        v.sort();
        v
    }
    fn manifest(&self) -> Manifest {
        let v = self.with(".manifest.json");
        assert_eq!(v.len(), 1, "{v:?}");
        serde_json::from_slice(&fs::read(&v[0]).unwrap()).unwrap()
    }
    fn status(&self) -> (PathBuf, Status) {
        let v = self.with(".status.json");
        assert_eq!(v.len(), 1, "{v:?}");
        (v[0].clone(), Status::read(&v[0]).unwrap())
    }
    fn names(&self) -> Vec<String> {
        let mut v: Vec<String> = fs::read_dir(&self.dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        v.sort();
        v
    }
}

impl Drop for Kit {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }
}

fn said(o: &Output) -> (i32, String) {
    (
        o.status.code().unwrap_or(-1),
        format!(
            "{}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        ),
    )
}

#[test]
fn a_settings_file_is_used_and_an_option_wins_over_it() {
    let k = Kit::new("settings");
    k.put(
        "pounce.toml",
        b"case = \"IR-7\"\ncompression = \"xz\"\nprofile = \"full\"\nout = \"results\"\n\
          min_free_space = \"3MiB\"\nmemory = \"none\"\ntime_server = \"192.0.2.1\"\n",
    );
    let (c, t) = k.collect(&["--profile", "quick"]);
    assert_eq!(c, 0, "{t}");
    // the folder is the settings file's own, wherever pounce is started from
    let out = k.dir.join("results");
    let m: Manifest = serde_json::from_slice(
        &fs::read_dir(&out)
            .unwrap()
            .map(|e| e.unwrap().path())
            .find(|p| p.to_string_lossy().ends_with(".manifest.json"))
            .map(|p| fs::read(p).unwrap())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(m.case.as_deref(), Some("IR-7"));
    let of = |k: &str| {
        let s = &m.settings[k];
        (s.value.to_string(), s.source.clone())
    };
    let is = |k: &str, v: &str, from: &str| assert_eq!(of(k), (v.to_string(), from.to_string()));
    is("profile", "\"quick\"", "flag");
    is("compression", "\"xz\"", "pounce.toml");
    is("min_free_space", "3145728", "pounce.toml");
    is("pace", "\"priority\"", "profile");
    is("skip", "[]", "default");
    assert_eq!(of("config").1, "detected");
    assert!(m.settings["config"].value["sha256"].is_string());
    // what does not fit this run is named, not dropped in silence
    let log = fs::read_dir(&out)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.extension().is_some_and(|e| e == "log"))
        .unwrap();
    let log = fs::read_to_string(log).unwrap();
    assert!(
        log.contains("not used from") && log.contains("memory, time_server"),
        "{log}"
    );
    // status and cleanup look where the runs went
    let (c, t) = k.run(&["status"]);
    assert!(c == 0 && t.contains("\"complete\""), "{t}");
    let (c, t) = k.run(&["cleanup"]);
    assert!(c == 0 && t.contains("results"), "{t}");
    // ignored when asked, and then the defaults hold
    let (c, _) = k.collect(&["--no-config"]);
    assert_eq!(c, 0);
    let m = k.manifest();
    assert_eq!(m.settings["profile"].source, "default");
    assert_eq!(m.settings["pace"].value, "low-impact");
    assert_eq!(m.compression.threads, 1);
}

#[test]
fn a_wrong_settings_file_stops_the_run() {
    let k = Kit::new("wrong");
    let before = k.names().len() + 1;
    for (file, says) in [
        ("profil = \"quick\"\n", "no key \"profil\""),
        ("profile = \"fast\"\n", "fast"),
        ("time-server = \"x\"\n", "write time_server"),
        ("source = \"x\"\n", "command line only"),
        ("lsass = 1\n", "true or false"),
        (
            "include = [\"nonsense\"]\n",
            "in pounce.toml: include nonsense",
        ),
        ("case = \"a\"\ncase", "line 2"),
    ] {
        k.put("pounce.toml", file.as_bytes());
        let (c, t) = k.collect(&[]);
        assert_eq!(c, 64, "{file}: {t}");
        assert!(t.contains(says) && t.contains("pounce.toml"), "{file}: {t}");
    }
    let (c, t) = k.collect(&["--config", "missing.toml"]);
    assert_eq!(c, 64, "{t}");
    assert!(t.contains("missing.toml"), "{t}");
    assert_eq!(k.names().len(), before, "nothing was started");
}

/// A file anyone could have put there is not obeyed, for pounce runs as root.
#[cfg(unix)]
#[test]
fn a_settings_file_others_can_write_is_refused() {
    use std::os::unix::fs::PermissionsExt;
    let k = Kit::new("others");
    k.put("pounce.toml", b"profile = \"quick\"\n");
    fs::set_permissions(k.dir.join("pounce.toml"), PermissionsExt::from_mode(0o666)).unwrap();
    let (c, t) = k.collect(&[]);
    assert_eq!(c, 64, "{t}");
    assert!(t.contains("--config") && t.contains("--no-config"), "{t}");
    // named, it is the person's own choice
    let (c, t) = k.collect(&["--config", "pounce.toml"]);
    assert_eq!(c, 0, "{t}");
    assert_eq!(k.manifest().settings["config"].source, "flag");
}

#[test]
fn priority_leaves_slow_targets_out_unless_they_are_asked_for() {
    let k = Kit::new("pace");
    let old = |m: &Manifest| {
        m.targets
            .iter()
            .find(|t| t.id == "registry.windows_old_hives" || t.id.contains("windows_old"))
            .map(|t| (t.status, t.notes.join("; ")))
            .unwrap()
    };
    assert_eq!(k.collect(&["--priority"]).0, 0);
    let m = k.manifest();
    let (st, note) = old(&m);
    assert_eq!(st, TargetStatus::Skipped, "{note}");
    assert!(note.contains("--include windows_old"), "{note}");
    assert_eq!(m.settings["pace"].source, "flag");
    let cores = std::thread::available_parallelism().unwrap().get();
    assert_eq!(m.compression.threads as usize, cores.min(8));
    assert!(!m.files.iter().any(|f| f.path.contains("windows_old")));
    // a run in the same second would have the same name
    for e in ["json", ".tar.zst", ".log"] {
        for p in k.with(e) {
            fs::remove_file(p).unwrap();
        }
    }
    let (c, t) = k.collect(&["--priority", "--include", "windows_old"]);
    assert_eq!(c, 0, "{t}");
    let m = k.manifest();
    assert!(
        m.targets
            .iter()
            .any(|t| t.id.contains("windows_old") && t.status == TargetStatus::Collected),
        "{:?}",
        m.targets
    );
    let (c, t) = k.collect(&["--priority", "--low-impact"]);
    assert_eq!(c, 64, "{t}");
}

#[test]
fn too_little_free_space_starts_nothing() {
    let k = Kit::new("space");
    let before = k.names();
    for more in [&["--foreground"][..], &[]] {
        let mut a = vec![
            "collect",
            "--source",
            "src",
            "--out",
            "new",
            "--min-free-space",
            "9000000GiB",
        ];
        a.extend(more);
        let (c, t) = k.run(&a);
        assert_eq!(c, 1, "{t}");
        assert!(t.contains("must stay free"), "{t}");
        assert_eq!(k.names(), before);
    }
    let (c, t) = k.collect(&["--min-free-space", "lots"]);
    assert_eq!(c, 64, "{t}");
}

/// Start a collection that takes many seconds in one large file, and wait
/// until it is reading that.
fn slow_run(k: &Kit) -> std::process::Child {
    let big = k.dir.join("src/Windows/System32/winevt/Logs/Big.evtx");
    fs::create_dir_all(big.parent().unwrap()).unwrap();
    fs::File::create(&big).unwrap().set_len(3 << 30).unwrap();
    let mut child = k
        .cmd(&[
            "collect",
            "--source",
            "src",
            "--foreground",
            "--compression",
            "xz",
        ])
        .spawn()
        .unwrap();
    let t = Instant::now();
    loop {
        std::thread::sleep(Duration::from_millis(20));
        assert!(child.try_wait().unwrap().is_none(), "it ended early");
        assert!(t.elapsed() < Duration::from_secs(60), "never got there");
        let v = k.with(".status.json");
        let Some(Ok(s)) = v.first().map(|p| Status::read(p)) else {
            continue;
        };
        if s.file.is_some_and(|f| f.contains("Big.evtx")) {
            return child;
        }
    }
}

#[test]
fn a_killed_run_says_so_and_cleanup_takes_the_rest_away() {
    let k = Kit::new("killed");
    let mut child = slow_run(&k);
    let (path, _) = k.status();
    let p = path.to_str().unwrap();
    // while it runs, nobody touches it
    let (c, t) = k.run(&["status"]);
    assert_eq!(c, 5, "{t}");
    let (c, t) = k.run(&["cleanup"]);
    assert_eq!(c, 5, "{t}");
    assert!(t.contains("still going"), "{t}");
    assert_eq!(k.with(".work").len(), 1);

    child.kill().unwrap();
    child.wait().unwrap();
    assert_eq!(k.status().1.state, State::Running, "it could not say so");
    let (c, t) = k.run(&["status"]);
    assert_eq!(c, 1, "{t}");
    assert!(
        t.contains("\"state\": \"interrupted\"") && t.contains("pounce cleanup"),
        "{t}"
    );
    // what it finished is whole, and the collection does not pass for one
    let coll = k.with(".tar.xz").remove(0);
    let coll_s = coll.to_str().unwrap();
    let (c, t) = k.run(&["verify", coll_s]);
    assert_eq!(c, 2, "{t}");
    assert!(t.contains("collection.unfinished"), "{t}");
    assert!(
        !t.contains("segment.") && k.status().1.segments.len() > 1,
        "{t}"
    );

    let (c, t) = k.run(&["cleanup"]);
    assert_eq!(c, 0, "{t}");
    assert!(k.with(".work").is_empty() && k.with(".tmp").is_empty());
    assert!(coll.exists(), "what was collected is kept");
    assert_eq!(k.status().1.state, State::Interrupted);
    let log = fs::read_to_string(&k.with(".log")[0]).unwrap();
    assert!(log.contains("cleanup: interrupted"), "{log}");
    let (c, t) = k.run(&["cleanup"]);
    assert_eq!((c, t.contains("no run in")), (0, true), "{t}");

    // the output goes only when that is meant
    let (c, t) = k.run(&["cleanup", p, "--output"]);
    assert_eq!(c, 3, "{t}");
    assert!(coll.exists());
    let (c, t) = k.run(&["cleanup", coll_s, "--output", "--force"]);
    assert_eq!(c, 0, "{t}");
    let exe = k.exe.file_name().unwrap().to_string_lossy().into_owned();
    assert_eq!(k.names(), [exe, "src".to_string()]);
}

#[test]
fn cleanup_deletes_the_output_of_a_finished_run_once_it_verifies() {
    let k = Kit::new("finished");
    assert_eq!(k.collect(&[]).0, 0);
    let coll = k.with(".tar.zst").remove(0);
    let good = fs::read(&coll).unwrap();
    let mut bad = good.clone();
    bad[20] ^= 1;
    fs::write(&coll, &bad).unwrap();
    let c = coll.to_str().unwrap();
    let (code, t) = k.run(&["cleanup", c, "--output"]);
    assert_eq!(code, 3, "{t}");
    fs::write(&coll, &good).unwrap();
    // options that would do nothing, or too much, are refused
    for a in [
        &["cleanup", "--output"][..],
        &["cleanup", c, "--force"],
        &["cleanup", c, "--profile", "quick"],
        &["collect", "--output"],
        &["cleanup", "src/none.status.json"],
    ] {
        assert_eq!(k.run(a).0, 64, "{a:?}");
    }
    assert!(coll.exists());
    let (code, t) = k.run(&["cleanup", c, "--output"]);
    assert_eq!(code, 0, "{t}");
    assert_eq!(k.names().len(), 2, "{:?}", k.names());
}

#[cfg(target_os = "linux")]
#[test]
fn a_stopped_run_ends_in_order() {
    let k = Kit::new("stopped");
    let mut child = slow_run(&k);
    let t = Instant::now();
    let ok = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .unwrap();
    assert!(ok.success());
    let code = child.wait().unwrap().code();
    assert_eq!(code, Some(1));
    assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
    let (_, s) = k.status();
    assert_eq!(s.state, State::Interrupted);
    assert_eq!(s.error.as_deref(), Some("stopped by SIGTERM"));
    assert!(k.with(".work").is_empty());
    // all of what it lists is there and right
    let (c, t) = k.run(&["verify", k.with(".tar.xz")[0].to_str().unwrap()]);
    assert_eq!(c, 2, "{t}");
    assert!(t.contains("unfinished") && !t.contains("segment."), "{t}");
    assert!(!s.segments.is_empty());
    let (c, t) = k.run(&["cleanup"]);
    assert_eq!((c, t.contains("no run in")), (0, true), "{t}");
}

/// Not on Windows, which would note the deletion for its next start.
#[cfg(target_os = "linux")]
#[test]
fn a_run_takes_its_tools_away_when_asked() {
    use std::os::unix::fs::PermissionsExt;
    let k = Kit::new("tools");
    k.put(
        "pounce.toml",
        b"cleanup = true\ntargets = \"mine.yaml\"\nprofile = \"quick\"\n",
    );
    k.put(
        "mine.yaml",
        b"targets:\n  - id: extra.hosts\n    description: x\n    phase: network\n    kind: file\n    scope: system\n    path: Windows/System32/drivers/etc/hosts\n    dest: extra/hosts\n    upstream: none\n    profiles: [quick]\n",
    );
    k.put("go-winpmem_amd64.exe", b"MZ");
    k.put("notes.txt", b"not pounce's");
    // a run that fails keeps them
    fs::create_dir(k.dir.join("full")).unwrap();
    let (c, t) = k.collect(&["--source", "missing"]);
    assert_eq!(c, 64, "{t}");
    assert!(k.exe.exists());
    let (c, t) = k.collect(&["--out", "full"]);
    assert_eq!(c, 0, "{t}");
    assert_eq!(k.names(), ["full", "notes.txt", "src"], "{t}");
    assert_eq!(fs::read_dir(k.dir.join("full")).unwrap().count(), 4);
    let mode = fs::metadata(k.dir.join("full"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o002, 0);
}

/// A status file that points elsewhere cannot make cleanup go there.
#[test]
fn cleanup_does_not_follow_a_status_file_elsewhere() {
    let k = Kit::new("elsewhere");
    k.put("keep/file", b"x");
    let keep = k.dir.join("keep");
    let st = Status {
        state: State::Running,
        pid: Some(4_000_000),
        pid_start: Some("x".into()),
        collection: "../keep".into(),
        collection_file: keep.join("file").to_string_lossy().into_owned(),
        log_file: keep.join("log").to_string_lossy().into_owned(),
        ..Default::default()
    };
    k.put("a.work/x", b"spool");
    k.put("a.status.json", &serde_json::to_vec(&st).unwrap());
    let (c, t) = k.run(&["cleanup"]);
    assert_eq!(c, 0, "{t}");
    assert!(!k.dir.join("a.work").exists());
    assert_eq!(fs::read_dir(&keep).unwrap().count(), 1);
    assert!(Path::new(&k.dir.join("a.log")).exists());
}
