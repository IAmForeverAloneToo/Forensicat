//! A copy of pounce in a folder of its own, as it is used, beside a small
//! Windows tree to collect.
#![allow(dead_code)] // each test file uses its own part of it

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::time::Duration;

use forensicat_core::manifest::Manifest;
use forensicat_core::status::Status;

pub struct Kit {
    pub dir: PathBuf,
    pub exe: PathBuf,
}

impl Kit {
    /// A folder with pounce in it, and a small Windows tree in `src`.
    pub fn new(name: &str) -> Kit {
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
    pub fn put(&self, rel: &str, data: &[u8]) {
        let p = self.dir.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, data).unwrap();
    }
    pub fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(&self.exe);
        c.args(args).current_dir(&self.dir);
        c
    }
    pub fn run(&self, args: &[&str]) -> (i32, String) {
        said(&self.cmd(args).output().unwrap())
    }
    /// Collect `src` in the foreground.
    pub fn collect(&self, more: &[&str]) -> (i32, String) {
        let mut a = vec!["collect", "--source", "src", "--foreground"];
        a.extend(more);
        self.run(&a)
    }
    pub fn with(&self, ext: &str) -> Vec<PathBuf> {
        let mut v: Vec<PathBuf> = fs::read_dir(&self.dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.to_string_lossy().ends_with(ext))
            .collect();
        v.sort();
        v
    }
    pub fn manifest(&self) -> Manifest {
        let v = self.with(".manifest.json");
        assert_eq!(v.len(), 1, "{v:?}");
        serde_json::from_slice(&fs::read(&v[0]).unwrap()).unwrap()
    }
    pub fn status(&self) -> (PathBuf, Status) {
        let v = self.with(".status.json");
        assert_eq!(v.len(), 1, "{v:?}");
        (v[0].clone(), Status::read(&v[0]).unwrap())
    }
    pub fn names(&self) -> Vec<String> {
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

pub fn said(o: &Output) -> (i32, String) {
    (
        o.status.code().unwrap_or(-1),
        format!(
            "{}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        ),
    )
}
