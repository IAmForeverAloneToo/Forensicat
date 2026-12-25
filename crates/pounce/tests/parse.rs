//! `--parse`: what a run makes of the parser beside it. Here shell scripts
//! stand in for the parser, so that each way it can end is tried;
//! tools/collection/parse.py does the same with the real one.

use std::fs;

#[cfg(unix)]
use forensicat_core::status::{ParseState, State};

mod kit;
use kit::Kit;

const NAME: &str = if cfg!(windows) {
    "forensicat.exe"
} else {
    "forensicat"
};

#[test]
fn what_cannot_work_starts_nothing() {
    let k = Kit::new("parse-refused");
    let before = k.names();
    // in the foreground, and detached
    for how in [&["--foreground"][..], &[]] {
        let run = |more: &[&str], says: &str| {
            let mut a = vec!["--source", "src", "--parse"];
            a.extend(how);
            a.extend(more);
            let (c, t) = k.run(&a);
            assert!(c == 64 && t.contains(says), "{c} {t}");
        };
        run(&[], "is not there");
        let key = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p";
        run(&["--encrypt-to", key], "exclude each other");
    }
    assert_eq!(k.names(), before);
    // another program under that name
    fs::copy(&k.exe, k.dir.join(NAME)).unwrap();
    let (c, t) = k.collect(&["--parse"]);
    assert!(c == 64 && t.contains("pounce 0."), "{c} {t}");
    fs::write(k.dir.join(NAME), "no program").unwrap();
    let (c, t) = k.collect(&["--parse"]);
    assert!(c == 64 && t.contains("does not run"), "{c} {t}");
    fs::remove_file(k.dir.join(NAME)).unwrap();
    assert_eq!(k.names(), before);
}

#[cfg(unix)]
mod stand_in {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;

    /// A program in the parser's place that says its version and then does
    /// `then`, with the output folder in `$o`.
    fn parser(k: &Kit, then: &str) {
        let p = k.dir.join(NAME);
        let v = env!("CARGO_PKG_VERSION");
        let text = format!(
            "#!/bin/sh\n[ \"$1\" = --version ] && {{ echo 'forensicat {v} (stand-in)'; exit; }}\n\
             o=$4; echo \"$@\" > args\n{then}\n"
        );
        fs::write(&p, text).unwrap();
        fs::set_permissions(&p, PermissionsExt::from_mode(0o755)).unwrap();
        // see Kit::new
        while let Err(e) = Command::new(&p).arg("--version").output() {
            assert_eq!(e.kind(), std::io::ErrorKind::ExecutableFileBusy, "{e}");
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    const GOOD: &str = r#"mkdir "$o"; : > "$o/errors.jsonl"
echo '{"status":"complete","input":{"verify":{"intact":true}}}' > "$o/manifest.json"
echo "forensicat: complete: all of it" >&2"#;

    #[test]
    fn a_timeline_beside_the_collection() {
        let k = Kit::new("parse-good");
        parser(&k, &format!("{GOOD}\nexit 3"));
        k.put("pounce.toml", b"parse = true\npart_size = \"1MiB\"\n");
        let (c, t) = k.collect(&[]);
        // the parser's 3 is about files it could not read, not about the run
        assert_eq!(c, 0, "{t}");
        assert!(t.contains("complete: all of it"), "{t}");
        assert_eq!(k.manifest().settings["parse"].source, "pounce.toml");
        let (path, st) = k.status();
        let p = st.parse.unwrap();
        assert_eq!(st.state, State::Complete);
        assert_eq!(
            (p.state, p.exit_code),
            (ParseState::CompleteWithProblems, Some(3))
        );
        assert_eq!(p.version.as_deref(), Some(env!("CARGO_PKG_VERSION")));
        assert!(p.sha256.is_some() && p.error.is_none() && p.pid.is_some());
        let made = k.with(".timeline").remove(0);
        assert_eq!(p.output.as_deref(), made.to_str());
        assert!(k.with(".work").is_empty());
        // a low-impact run gives it one core, and any part names the collection
        let args = fs::read_to_string(k.dir.join("args")).unwrap();
        assert!(
            args.contains(".tar.zst.0001 --out ") && args.ends_with("--workers 1\n"),
            "{args}"
        );
        assert_eq!(k.run(&["status"]).0, 0);
        assert_eq!(k.run(&["cleanup"]).0, 0);
        assert!(made.exists());
        let (c, t) = k.run(&["cleanup", path.to_str().unwrap(), "--output"]);
        assert_eq!(c, 0, "{t}");
        assert_eq!(
            k.names(),
            ["args", "forensicat", "pounce", "pounce.toml", "src"]
        );
    }

    #[test]
    fn a_parser_that_fails_leaves_the_collection_good() {
        let lacks = GOOD.replace(
            ": >",
            r#"echo '{"code":"collection.unpack_failed","message":"no space"}' >"#,
        );
        for (name, then, says) in [
            (
                "two",
                format!("{GOOD}\necho went wrong; exit 2"),
                "went wrong",
            ),
            ("signal", format!("{GOOD}\nkill -9 $$"), "signal"),
            ("nothing", "exit 0".into(), "manifest.json"),
            ("lacks", lacks, "no space"),
        ] {
            let k = Kit::new(&format!("parse-{name}"));
            parser(&k, &then);
            let (c, t) = k.collect(&["--parse", "--priority"]);
            assert_eq!(c, 6, "{name}: {t}");
            assert!(t.contains("NOT made") && t.contains(says), "{name}: {t}");
            let (_, st) = k.status();
            assert_eq!((st.state, st.exit_code), (State::Complete, Some(0)));
            assert_eq!(st.error, None);
            let p = st.parse.unwrap();
            assert_eq!((p.state, p.output), (ParseState::Failed, None));
            assert!(k.with(".work").is_empty() && k.with(".timeline").is_empty());
            let coll = k.with(".tar.zst").remove(0);
            assert_eq!(k.run(&["verify", coll.to_str().unwrap()]).0, 0);
            let (c, t) = k.run(&["status"]);
            assert!(c == 6 && t.contains("the collection is finished"), "{t}");
            assert!(!fs::read_to_string(k.dir.join("args"))
                .unwrap()
                .contains("--workers"));
            // made by hand since, in the obvious place: not pounce's to delete
            let own = coll.to_str().unwrap().replace(".tar.zst", ".timeline");
            fs::create_dir(&own).unwrap();
            assert_eq!(k.run(&["cleanup"]).0, 0);
            assert!(fs::metadata(&own).is_ok());
        }
    }

    #[test]
    fn too_little_room_to_unpack_is_said_before_the_parser_starts() {
        const BIG: u64 = 1 << 30;
        let free = |k: &Kit| -> u64 {
            let o = Command::new("df")
                .args(["--output=avail", "-B1", k.dir.to_str().unwrap()])
                .output()
                .unwrap();
            let said = String::from_utf8_lossy(&o.stdout).into_owned();
            said.lines().nth(1).unwrap().trim().parse().unwrap()
        };
        let mut tries = 0;
        let (k, t) = loop {
            tries += 1;
            let k = Kit::new(&format!("parse-room-{tries}"));
            parser(&k, GOOD);
            // sparse: it takes no room here, and would, unpacked
            let big = k.dir.join("src/Windows/System32/winevt/Logs/Big.evtx");
            fs::create_dir_all(big.parent().unwrap()).unwrap();
            fs::File::create(&big).unwrap().set_len(BIG).unwrap();
            let keep = free(&k) - (700 << 20);
            let (c, t) = k.collect(&["--parse", "--min-free-space", &keep.to_string()]);
            // The disk is not this test's alone. Where something else gave so much
            // room back that the file fits, there was not too little: once more.
            let now = free(&k);
            if c == 0 && now >= keep + BIG && tries < 5 {
                eprintln!("{} bytes were freed meanwhile", now - keep - (700 << 20));
                continue;
            }
            assert_eq!(c, 6, "{now} bytes free, {keep} to keep: {t}");
            break (k, t);
        };
        let (_, st) = k.status();
        let p = st.parse.unwrap();
        assert_eq!((st.state, p.state), (State::Complete, ParseState::NotRun));
        assert!(p.error.unwrap().contains("too little room"), "{t}");
        assert!(!k.dir.join("args").exists());
    }

    #[test]
    fn a_parser_others_can_write_is_not_run() {
        let k = Kit::new("parse-others");
        parser(&k, GOOD);
        fs::set_permissions(k.dir.join(NAME), PermissionsExt::from_mode(0o777)).unwrap();
        let (c, t) = k.collect(&["--parse"]);
        assert!(c == 64 && t.contains("other users can write"), "{t}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_parser_goes_with_the_tools() {
        let k = Kit::new("parse-tools");
        parser(&k, GOOD);
        let (c, t) = k.collect(&["--cleanup", "--out", "one"]);
        assert_eq!(c, 0, "{t}");
        assert!(k.dir.join(NAME).exists(), "it was not asked for");
        let k = Kit::new("parse-tools-2");
        parser(&k, GOOD);
        let (c, t) = k.collect(&["--cleanup", "--parse", "--out", "two"]);
        assert_eq!(c, 0, "{t}");
        assert_eq!(k.names(), ["args", "src", "two"]);
        assert_eq!(fs::read_dir(k.dir.join("two")).unwrap().count(), 5);
    }
}
