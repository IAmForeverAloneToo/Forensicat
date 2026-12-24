//! The names a collection's files have, and finding them from any one.
//!
//! | what | name |
//! |---|---|
//! | one file | `X.tar.zst` |
//! | one file, encrypted | `X.tar.zst.age` |
//! | parts | `X.tar.zst.0001`, `X.tar.zst.0002`, ... |
//! | parts, encrypted | `X.tar.zst.0001.age`, ... |
//! | the manifest | `X.manifest.json`, encrypted `X.manifest.json.age` |
//! | the status file, the log | `X.status.json`, `X.log` |
//!
//! (`.tar.xz` for xz.) The numbers have four digits, always, so that the
//! names sort in order and `cat X.tar.zst.*` joins the parts.

use std::path::{Path, PathBuf};

/// The highest number a part can have. That part is never split further.
pub const MOST_PARTS: u32 = 9999;
/// What an encrypted file's name ends in, as age's own examples have it.
pub const AGE: &str = ".age";

/// A collection's name and folder. Says nothing about what is there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Layout {
    pub dir: PathBuf,
    /// `X.tar.zst`: the file once it is decrypted and joined.
    pub base: String,
}

/// What a file's name says about it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Kind {
    /// The part's number; none for a collection in one file.
    pub part: Option<u32>,
    pub encrypted: bool,
}

/// `X.tar.zst.0002.age` is part 2 of `X.tar.zst`, encrypted.
fn split_name(name: &str) -> Option<(&str, Kind)> {
    let (name, encrypted) = match name.strip_suffix(AGE) {
        Some(n) => (n, true),
        None => (name, false),
    };
    let (name, part) = match name.rsplit_once('.') {
        Some((n, d)) if d.len() == 4 && d.bytes().all(|b| b.is_ascii_digit()) => {
            (n, Some(d.parse().ok().filter(|&d| d > 0)?))
        }
        _ => (name, None),
    };
    stem_of(name)?;
    Some((name, Kind { part, encrypted }))
}

fn stem_of(base: &str) -> Option<&str> {
    base.strip_suffix(".tar.zst")
        .or_else(|| base.strip_suffix(".tar.xz"))
        .filter(|s| !s.is_empty())
}

impl Layout {
    /// The collection a file belongs to, going by its name.
    pub fn of(path: &Path) -> Option<Layout> {
        let (base, _) = split_name(path.file_name()?.to_str()?)?;
        Some(Layout {
            dir: path.parent().unwrap_or(Path::new("")).to_path_buf(),
            base: base.to_string(),
        })
    }

    pub fn kind_of(path: &Path) -> Option<Kind> {
        Some(split_name(path.file_name()?.to_str()?)?.1)
    }

    /// `X`.
    pub fn stem(&self) -> &str {
        stem_of(&self.base).expect("checked when it was made")
    }

    pub fn name(&self, k: Kind) -> String {
        let mut s = self.base.clone();
        if let Some(n) = k.part {
            s.push_str(&format!(".{n:04}"));
        }
        if k.encrypted {
            s.push_str(AGE);
        }
        s
    }

    pub fn path(&self, k: Kind) -> PathBuf {
        self.dir.join(self.name(k))
    }

    pub fn manifest(&self, encrypted: bool) -> PathBuf {
        let end = if encrypted { AGE } else { "" };
        self.dir.join(format!("{}.manifest.json{end}", self.stem()))
    }

    pub fn status(&self) -> PathBuf {
        self.dir.join(format!("{}.status.json", self.stem()))
    }

    /// The files of this collection that are there, single ones first and
    /// then by number.
    pub fn files(&self) -> Vec<(Kind, PathBuf)> {
        let dir = if self.dir.as_os_str().is_empty() {
            Path::new(".")
        } else {
            &self.dir
        };
        let mut v: Vec<(Kind, PathBuf)> = std::fs::read_dir(dir)
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| {
                let name = e.file_name();
                let (base, kind) = split_name(name.to_str()?)?;
                (base == self.base && e.path().is_file()).then(|| (kind, self.dir.join(&name)))
            })
            .collect();
        v.sort();
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn any_file_names_the_collection() {
        let d = Path::new("d");
        let k = |part, encrypted| Kind { part, encrypted };
        for (n, base, kind) in [
            ("X.tar.zst", "X.tar.zst", k(None, false)),
            ("X.tar.xz.age", "X.tar.xz", k(None, true)),
            ("X.y.tar.zst.0012", "X.y.tar.zst", k(Some(12), false)),
            ("X.tar.zst.9999.age", "X.tar.zst", k(Some(9999), true)),
        ] {
            let l = Layout::of(&d.join(n)).unwrap();
            assert_eq!((l.base.as_str(), l.dir.as_path()), (base, d));
            assert_eq!(Layout::kind_of(&d.join(n)), Some(kind));
            assert_eq!(l.path(kind), d.join(n));
        }
        for n in [
            "X.tar",
            ".tar.zst",
            "X.tar.zst.1",
            "X.tar.zst.0000",
            "X.tar.zst.00001",
            "X.tar.zst.+001",
            "X.tar.zst.0001.0002",
            "X.tar.zst.age.0001",
            "X.manifest.json",
            "X.zip.0001",
        ] {
            assert_eq!(Layout::of(&d.join(n)), None, "{n}");
        }
        let l = Layout::of(Path::new("X.tar.zst.0002.age")).unwrap();
        assert_eq!(l.manifest(true), Path::new("X.manifest.json.age"));
        assert_eq!(l.status(), Path::new("X.status.json"));
    }
}
