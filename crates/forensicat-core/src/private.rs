//! The files and folders a run makes for itself. What is in them (password
//! hashes among it) is for whoever collects, so they are readable to no other
//! account, and what already lies under one of their names, a link most of
//! all, is an error and is not written through.
//!
//! Windows would let the folder they are in say who can read them, and in one
//! made below `C:\` that is everybody; there pounce registers a way to make
//! them with an access list of their own.

use std::fs::{self, File};
use std::io;
use std::path::Path;
use std::sync::OnceLock;

/// How this system makes them.
pub struct Maker {
    /// A new file for writing; with `true`, for writing at its end.
    pub file: fn(&Path, bool) -> io::Result<File>,
    pub dir: fn(&Path) -> io::Result<()>,
}

static MAKER: OnceLock<Maker> = OnceLock::new();

/// Make them this way from now on. Only the first call counts.
pub fn set(m: Maker) {
    let _ = MAKER.set(m);
}

fn plain(path: &Path, append: bool) -> io::Result<File> {
    let mut o = File::options();
    o.create_new(true);
    if append {
        o.append(true)
    } else {
        o.write(true)
    };
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    o.open(path)
}

fn plain_dir(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    return std::os::unix::fs::DirBuilderExt::mode(&mut fs::DirBuilder::new(), 0o700).create(path);
    #[cfg(not(unix))]
    fs::create_dir(path)
}

/// A new file.
pub fn file(path: &Path) -> io::Result<File> {
    MAKER.get().map_or(plain as fn(_, _) -> _, |m| m.file)(path, false)
}

/// A new file that is only written at its end.
pub fn log(path: &Path) -> io::Result<File> {
    MAKER.get().map_or(plain as fn(_, _) -> _, |m| m.file)(path, true)
}

/// A new file in the place of the one that is there.
pub fn again(path: &Path) -> io::Result<File> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => file(path),
    }
}

/// A new folder. The one it is in is there.
pub fn dir(path: &Path) -> io::Result<()> {
    MAKER.get().map_or(plain_dir as fn(_) -> _, |m| m.dir)(path)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn nothing_is_written_through_a_link() {
        let d = std::env::temp_dir().join(format!("core-private-{}", std::process::id()));
        fs::create_dir_all(&d).unwrap();
        let (link, to) = (d.join("link"), d.join("to"));
        std::os::unix::fs::symlink(&to, &link).unwrap();
        assert!(file(&link).is_err() && log(&link).is_err() && dir(&link).is_err());
        assert!(!to.exists());
        again(&link).unwrap();
        let m = fs::symlink_metadata(&link).unwrap();
        assert!(!to.exists() && m.is_file());
        dir(&to).unwrap();
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(m.permissions().mode() & 0o7777, 0o600);
        assert_eq!(
            fs::metadata(&to).unwrap().permissions().mode() & 0o7777,
            0o700
        );
        fs::remove_dir_all(&d).unwrap();
    }
}
