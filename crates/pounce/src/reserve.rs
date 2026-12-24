//! The free space a run leaves on the disk its collection goes to. A full
//! system disk can take a host down, and a collection that hits it is lost.

use std::path::{Path, PathBuf};

pub const DEFAULT: u64 = 1 << 30;

/// How many bytes may be read between two looks at the disk. What is written
/// is at most a little more than what is read.
const EVERY: u64 = 8 << 20;

pub fn size(n: u64) -> String {
    if n >= 10 << 30 {
        format!("{} GiB", n >> 30)
    } else if n == 0 || n >= 1 << 20 {
        format!("{} MiB", n >> 20)
    } else {
        format!("{n} bytes")
    }
}

#[derive(Debug, Clone)]
pub struct Reserve {
    dir: PathBuf,
    keep: u64,
    since: u64,
    /// Set by the last look: there is less than `keep`.
    low: bool,
}

impl Reserve {
    pub fn new(dir: &Path, keep: u64) -> Reserve {
        Reserve {
            dir: dir.into(),
            keep,
            since: 0,
            low: false,
        }
    }

    /// Look at the disk. A system that does not say how much is free cannot
    /// be held to anything.
    pub fn check(&mut self) -> Result<(), String> {
        self.since = 0;
        self.low = false;
        if self.keep == 0 {
            return Ok(());
        }
        match crate::os::free_space(&self.dir) {
            Some(free) if free < self.keep => {
                self.low = true;
                Err(format!(
                    "{} free where the collection goes, and {} must stay free (--min-free-space)",
                    size(free),
                    size(self.keep)
                ))
            }
            _ => Ok(()),
        }
    }

    /// Count bytes that were read, and look again when it is time.
    pub fn read(&mut self, n: u64) -> Result<(), String> {
        self.since += n;
        if self.since < EVERY {
            return Ok(());
        }
        self.check()
    }

    /// Before a file is started: look only if the last look was bad.
    pub fn go_on(&mut self) -> Result<(), String> {
        if self.low {
            self.check()
        } else {
            Ok(())
        }
    }

    /// Refuse what might not fit: a file can turn out not to compress.
    pub fn room(&self, n: u64) -> Result<(), String> {
        match crate::os::free_space(&self.dir) {
            Some(free) if free < n.saturating_add(self.keep) => Err(format!(
                "{} free where the collection goes; this could take {} and must leave {} (--min-free-space)",
                size(free),
                size(n),
                size(self.keep)
            )),
            _ => Ok(()),
        }
    }
}

#[cfg(all(test, any(windows, target_os = "linux")))]
mod tests {
    use super::*;

    #[test]
    fn looks_every_few_megabytes_and_again_once_low() {
        let d = std::env::temp_dir();
        let mut r = Reserve::new(&d, u64::MAX);
        assert_eq!(r.read(EVERY - 1), Ok(()));
        assert_eq!(r.go_on(), Ok(()));
        let e = r.read(1).unwrap_err();
        assert!(e.contains("must stay free"), "{e}");
        assert!(r.go_on().is_err());
        assert!(r.room(1).is_err());
        let mut none = Reserve::new(&d, 0);
        assert_eq!(none.read(EVERY * 9), Ok(()));
        assert!(none.room(1).is_ok() && none.room(u64::MAX).is_err());
        let mut unknown = Reserve::new(&d.join("not there"), u64::MAX);
        assert_eq!(unknown.check(), Ok(()));
        assert_eq!(
            (size(3 << 20), size(12 << 30), size(5)),
            ("3 MiB".into(), "12 GiB".into(), "5 bytes".into())
        );
    }
}
