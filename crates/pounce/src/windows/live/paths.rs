//! Path and text rules that need no Windows to run: device names to drive
//! letters, the program inside a service's command line, WMI times.

use std::path::PathBuf;

/// Kernel device names and what they are called in Win32 paths
/// (`\Device\HarddiskVolume3` is `C:`).
#[derive(Debug, Clone, Default)]
pub struct DeviceMap {
    /// Longest device name first.
    pub drives: Vec<(String, String)>,
    /// `C:\Windows`
    pub windir: String,
}

fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let head = s.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| &s[prefix.len()..])
}

impl DeviceMap {
    pub fn new(mut drives: Vec<(String, String)>, windir: String) -> Self {
        drives.sort_by_key(|(d, _)| std::cmp::Reverse(d.len()));
        DeviceMap { drives, windir }
    }

    /// A path as the kernel writes it, in the form a user would. One on a
    /// volume with no drive letter keeps its device name after
    /// `\\?\GLOBALROOT`, which the file API can open.
    pub fn win32(&self, nt: &str) -> String {
        if let Some(r) = strip_prefix_ci(nt, r"\SystemRoot\") {
            return format!(r"{}\{r}", self.windir);
        }
        for p in [r"\??\UNC\", r"\Device\Mup\", r"\Device\LanmanRedirector\"] {
            if let Some(r) = strip_prefix_ci(nt, p) {
                return format!(r"\\{r}");
            }
        }
        for p in [r"\??\", r"\\?\"] {
            if let Some(r) = strip_prefix_ci(nt, p) {
                if r.as_bytes().get(1) == Some(&b':') {
                    return r.to_string();
                }
            }
        }
        for (dev, drive) in &self.drives {
            if let Some(r) = strip_prefix_ci(nt, dev) {
                if r.is_empty() || r.starts_with('\\') {
                    return format!("{drive}{r}");
                }
            }
        }
        if strip_prefix_ci(nt, r"\Device\").is_some() {
            return format!(r"\\?\GLOBALROOT{nt}");
        }
        nt.to_string()
    }

    /// The file a driver service loads. Windows accepts a path relative to
    /// the Windows folder, and `System32\drivers\<name>.sys` when none is
    /// registered.
    pub fn driver(&self, name: &str, image: &str) -> String {
        let image = image.trim().trim_matches('"');
        if image.is_empty() {
            return format!(r"{}\System32\drivers\{name}.sys", self.windir);
        }
        let p = self.win32(image);
        let b = p.as_bytes();
        if p.starts_with('\\') || b.get(1) == Some(&b':') {
            p
        } else {
            format!(r"{}\{p}", self.windir)
        }
    }
}

/// The path to open, exactly as named: no working directory, no trimming of
/// trailing dots and spaces, no 260-character limit. `/`, doubled `\` and
/// `..` are worked out first, as Windows does, because the prefix that turns
/// off the rest turns that off too.
pub fn verbatim(path: &str) -> PathBuf {
    if path.starts_with(r"\\?\") || path.starts_with(r"\\.\") {
        PathBuf::from(path)
    } else {
        let mut parts: Vec<&str> = Vec::new();
        for p in path.split(['/', '\\']) {
            match p {
                "" | "." => {}
                // never above the drive
                ".." if parts.len() > 1 => {
                    parts.pop();
                }
                ".." => {}
                p => parts.push(p),
            }
        }
        PathBuf::from(match parts.as_slice() {
            [drive] => format!(r"\\?\{drive}\"),
            p => format!(r"\\?\{}", p.join("\\")),
        })
    }
}

/// Why `path` is not read, if it must not be. Opening a file on a server
/// sends this account's sign-in to it, and the server may be the intruder's.
/// `is_remote_drive` says whether a drive (`Z:\`) is a network drive.
pub fn not_local(path: &str, is_remote_drive: impl Fn(&str) -> bool) -> Option<String> {
    let b = path.as_bytes();
    if b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\' {
        let root = &path[..3];
        return is_remote_drive(root).then(|| format!("on the network drive {root}; not read"));
    }
    if let Some(r) = strip_prefix_ci(path, r"\\?\GLOBALROOT\Device\") {
        return if ["HarddiskVolume", "Harddisk"]
            .iter()
            .any(|p| strip_prefix_ci(r, p).is_some())
        {
            None
        } else {
            Some("not on a local disk; not read".into())
        };
    }
    if path.starts_with(r"\\") {
        return Some("on a network share; not read".into());
    }
    Some("not a full path; not read".into())
}

/// The program a command line starts, by CreateProcess's rule: what is in
/// the quotes, or else the shortest run of words that names a file, with
/// `.exe` added when it has no extension.
pub fn program_of(command: &str, is_file: impl Fn(&str) -> bool) -> Option<String> {
    let c = command.trim_start();
    if let Some(r) = c.strip_prefix('"') {
        let p = r.split('"').next().unwrap_or(r);
        return (!p.is_empty()).then(|| p.to_string());
    }
    if c.trim().is_empty() {
        return None;
    }
    let ends = c
        .char_indices()
        .filter(|(_, ch)| *ch == ' ' || *ch == '\t')
        .map(|(i, _)| i)
        .chain(Some(c.len()));
    for e in ends {
        let p = c[..e].trim_end();
        if p.is_empty() {
            continue;
        }
        let leaf = p.rsplit(['\\', '/']).next().unwrap_or(p);
        if !leaf.contains('.') {
            let with = format!("{p}.exe");
            if is_file(&with) {
                return Some(with);
            }
        }
        if is_file(p) {
            return Some(p.to_string());
        }
    }
    // nothing there now: the first word is what the registration names
    c.split([' ', '\t']).next().map(str::to_string)
}

/// A WMI time (`20261223175500.123456+060`, the offset in minutes) in UTC.
/// `None` when it is not one, or leaves parts open with `*`.
pub fn cim_datetime_utc(s: &str) -> Option<String> {
    if s.len() != 25 || !s.is_ascii() || s.as_bytes()[14] != b'.' {
        return None;
    }
    let n = |a: usize, b: usize| -> Option<i64> {
        let t = &s[a..b];
        t.bytes()
            .all(|c| c.is_ascii_digit())
            .then(|| t.parse().ok())
            .flatten()
    };
    let sign = match s.as_bytes()[21] {
        b'+' => 1,
        b'-' => -1,
        _ => return None,
    };
    let local = jiff::civil::DateTime::new(
        n(0, 4)? as i16,
        n(4, 6)? as i8,
        n(6, 8)? as i8,
        n(8, 10)? as i8,
        n(10, 12)? as i8,
        n(12, 14)? as i8,
        0,
    )
    .ok()?;
    let micros = n(15, 21)?;
    let ts = local
        .to_zoned(jiff::tz::TimeZone::UTC)
        .ok()?
        .timestamp()
        .checked_sub(jiff::SignedDuration::from_mins(sign * n(22, 25)?))
        .ok()?;
    Some(format!("{}.{micros:06}Z", ts.strftime("%Y-%m-%dT%H:%M:%S")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map() -> DeviceMap {
        DeviceMap::new(
            vec![
                (r"\Device\HarddiskVolume1".into(), "D:".into()),
                (r"\Device\HarddiskVolume12".into(), "C:".into()),
            ],
            r"C:\Windows".into(),
        )
    }

    #[test]
    fn kernel_paths() {
        let m = map();
        for (nt, want) in [
            (r"\Device\HarddiskVolume12\a\b.exe", r"C:\a\b.exe"),
            (r"\device\harddiskvolume1\b.exe", r"D:\b.exe"),
            (
                r"\Device\HarddiskVolume5\b.exe",
                r"\\?\GLOBALROOT\Device\HarddiskVolume5\b.exe",
            ),
            (r"\Device\Mup\srv\share\b.exe", r"\\srv\share\b.exe"),
            (r"\??\C:\x\y.sys", r"C:\x\y.sys"),
            (r"\??\UNC\srv\s\y.sys", r"\\srv\s\y.sys"),
            (r"\\?\C:\x\y.exe", r"C:\x\y.exe"),
            (
                r"\SystemRoot\system32\ntoskrnl.exe",
                r"C:\Windows\system32\ntoskrnl.exe",
            ),
            ("Registry", "Registry"),
        ] {
            assert_eq!(m.win32(nt), want);
        }
    }

    #[test]
    fn driver_paths() {
        let m = map();
        assert_eq!(m.driver("abc", ""), r"C:\Windows\System32\drivers\abc.sys");
        assert_eq!(
            m.driver("abc", r"System32\drivers\x.sys"),
            r"C:\Windows\System32\drivers\x.sys"
        );
        assert_eq!(m.driver("abc", r"\??\D:\x.sys"), r"D:\x.sys");
        assert_eq!(m.driver("abc", r"C:\x y.sys"), r"C:\x y.sys");
    }

    #[test]
    fn only_local_files_are_read() {
        let remote = |r: &str| r.eq_ignore_ascii_case(r"Z:\");
        assert_eq!(not_local(r"C:\a.exe", remote), None);
        assert_eq!(
            not_local(r"\\?\GLOBALROOT\Device\HarddiskVolume5\b.exe", remote),
            None
        );
        for p in [
            r"Z:\a.exe",
            r"\\srv\share\a.exe",
            r"\\?\UNC\srv\share\a.exe",
            r"\\?\GLOBALROOT\Device\Mup\srv\a.exe",
            r"\\.\pipe\x",
            "a.exe",
            r"C:a.exe",
            "",
        ] {
            assert!(not_local(p, remote).is_some(), "{p}");
        }
    }

    #[test]
    fn opened_as_named() {
        for (p, want) in [
            (r"\\?\C:\a ", r"\\?\C:\a "),
            (r"C:\a. ", r"\\?\C:\a. "),
            (r"C:/w/a.exe", r"\\?\C:\w\a.exe"),
            (r"C:\w\\a//b.exe", r"\\?\C:\w\a\b.exe"),
            (r"C:\w\x\..\.\a.exe", r"\\?\C:\w\a.exe"),
            (r"C:\..\..\a.exe", r"\\?\C:\a.exe"),
            (r"C:\", r"\\?\C:\"),
        ] {
            assert_eq!(verbatim(p).to_str(), Some(want));
        }
    }

    #[test]
    fn programs() {
        let there = |p: &str| [r"C:\Program Files\A B\svc.exe", r"C:\w\svchost.exe"].contains(&p);
        let p = |c: &str| program_of(c, there);
        assert_eq!(
            p(r#""C:\Program Files\A B\svc.exe" -k x"#).unwrap(),
            r"C:\Program Files\A B\svc.exe"
        );
        assert_eq!(
            p(r"C:\Program Files\A B\svc.exe -k x").unwrap(),
            r"C:\Program Files\A B\svc.exe"
        );
        assert_eq!(p(r"C:\w\svchost -k n").unwrap(), r"C:\w\svchost.exe");
        assert_eq!(p(r"C:\gone\x.exe -a b").unwrap(), r"C:\gone\x.exe");
        assert_eq!(p("  "), None);
        assert_eq!(p("\"\""), None);
        // an unquoted path another program can sit in front of
        let planted = |p: &str| p == r"C:\Program.exe" || there(p);
        assert_eq!(
            program_of(r"C:\Program Files\A B\svc.exe", planted).unwrap(),
            r"C:\Program.exe"
        );
    }

    #[test]
    fn wmi_times() {
        assert_eq!(
            cim_datetime_utc("20261223175500.123456+060").as_deref(),
            Some("2026-12-23T16:55:00.123456Z")
        );
        assert_eq!(
            cim_datetime_utc("20260101000000.000000-300").as_deref(),
            Some("2026-01-01T05:00:00.000000Z")
        );
        for s in [
            "",
            "20261323175500.123456+060",
            "2026122317****.******+***",
            "20261223175500.123456 060",
            "é0261223175500.12345+060",
        ] {
            assert_eq!(cim_datetime_utc(s), None, "{s}");
        }
    }
}
