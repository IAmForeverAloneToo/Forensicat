//! Which program a text names: one key for the same file, however a source
//! writes its path. The rules are in docs/programs.md.

use crate::registry::artifacts::simple::known_folder;

/// What a key is. The order is the order of the rows.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Path,
    Package,
    AppId,
    Name,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Path => "path",
            Kind::Package => "package",
            Kind::AppId => "app_id",
            Kind::Name => "name",
        }
    }
}

/// What text without a path or package is.
#[derive(Clone, Copy)]
pub enum Plain {
    Name,
    AppId,
}

/// Prefetch keeps 30 UTF-16 units of a name, the last one zero.
const PREFETCH_NAME: usize = 29;
const PROGRAM_ENDINGS: [&str; 6] = [".exe", ".com", ".scr", ".bat", ".cmd", ".pif"];
const FOLDERS: [(&str, &str); 10] = [
    // ShimCache's name for the system volume
    ("sysvol", ""),
    (r"\systemroot", r"\windows"),
    ("%systemroot%", r"\windows"),
    ("%windir%", r"\windows"),
    ("%systemdrive%", ""),
    ("%programfiles%", r"\program files"),
    ("%programfiles(x86)%", r"\program files (x86)"),
    ("%programdata%", r"\programdata"),
    ("%allusersprofile%", r"\programdata"),
    ("%public%", r"\users\public"),
];
const PROFILE_FOLDERS: [(&str, &str); 3] = [
    ("%userprofile%", ""),
    ("%appdata%", r"\appdata\roaming"),
    ("%localappdata%", r"\appdata\local"),
];

/// The last part of a path.
pub fn base(p: &str) -> &str {
    p.rsplit(['\\', '/']).next().unwrap_or(p)
}

/// A file name as Prefetch keeps it.
pub fn prefetch_name(name: &str) -> String {
    let u: Vec<u16> = name.to_uppercase().encode_utf16().collect();
    String::from_utf16_lossy(&u[..u.len().min(PREFETCH_NAME)])
}

/// `name_publisher` of a package's full name,
/// `name_version_architecture_resource_publisher`, in lower case.
fn family_of(full: &str) -> Option<String> {
    let mut parts = full.split('_');
    let (name, publisher) = (parts.next()?, parts.next_back()?);
    (parts.count() >= 3 && !name.is_empty() && !publisher.is_empty())
        .then(|| format!("{name}_{publisher}"))
}

fn is_family(s: &str) -> bool {
    s.split_once('_').is_some_and(|(name, publisher)| {
        !name.is_empty()
            && publisher.len() == 13
            && publisher.bytes().all(|b| b.is_ascii_alphanumeric())
    })
}

/// The package family a path key is in.
pub fn package_of(key: &str) -> Option<&str> {
    for parent in [r"\windowsapps\", r"\windows\systemapps\"] {
        if let Some((_, rest)) = key.split_once(parent) {
            let folder = rest.split_once('\\')?.0;
            return is_family(folder).then_some(folder);
        }
    }
    None
}

/// `text` with a leading `from` that ends at a backslash replaced.
fn replaced(text: &str, from: &str, to: &str) -> Option<String> {
    let rest = text.strip_prefix(from)?;
    rest.starts_with('\\').then(|| format!("{to}{rest}"))
}

/// The program `text` names. `profile` is the `\users\<name>` folder the
/// user's variables stand for.
pub fn identify(text: &str, profile: Option<&str>, plain: Plain) -> Option<(Kind, String)> {
    let t = text.trim_matches(|c: char| c == '"' || c.is_whitespace());
    if t.is_empty() || t == "-" {
        return None;
    }
    if t.starts_with('/') {
        let t = t.strip_suffix(" (deleted)").unwrap_or(t);
        return (!base(t).is_empty()).then(|| (Kind::Path, t.into()));
    }
    let mut t = t.to_lowercase();
    if let Some(rest) = t.strip_prefix(r"\\?\unc\") {
        t = format!(r"\\{rest}");
    } else if let Some(rest) = t.strip_prefix(r"\\?\").or_else(|| t.strip_prefix(r"\??\")) {
        t = rest.into();
    }
    if let Some((p, _, _)) = known_folder(&t).filter(|k| !k.2.is_empty()) {
        t = p.to_lowercase();
    }
    if let Some(r) = FOLDERS.iter().find_map(|(a, b)| replaced(&t, a, b)) {
        t = r;
    } else if let Some(user) = profile {
        if let Some(r) = PROFILE_FOLDERS
            .iter()
            .find_map(|(a, b)| replaced(&t, a, &format!("{user}{b}")))
        {
            t = r;
        }
    }
    let b = t.as_bytes();
    if b.len() > 2 && b[0].is_ascii_lowercase() && b[1] == b':' && matches!(b[2], b'\\' | b'/') {
        t = t[2..].replace('/', r"\");
    } else if t.starts_with(r"\volume{") || t.starts_with(r"\device\harddiskvolume") {
        let skip = if t.starts_with(r"\volume{") {
            1
        } else {
            r"\device\".len()
        };
        let rest = t[skip..].find('\\')?;
        t = t[skip + rest..].into();
    }
    if t.contains('\\') {
        if base(&t).is_empty() {
            return None;
        }
        const APPS: &str = r"\windowsapps\";
        if let Some(i) = t.find(APPS) {
            let from = i + APPS.len();
            if let Some(n) = t[from..].find('\\') {
                if let Some(f) = family_of(&t[from..from + n]) {
                    t.replace_range(from..from + n, &f);
                }
            }
        }
        return Some((Kind::Path, t));
    }
    let head = t.split('!').next().unwrap_or("");
    if let Some(f) = family_of(head) {
        return Some((Kind::Package, f));
    }
    if is_family(head) {
        return Some((Kind::Package, head.into()));
    }
    // Timeline names a program by its process ID when it has nothing else
    if t.starts_with("*pid") {
        return None;
    }
    let kind = match plain {
        Plain::AppId if !PROGRAM_ENDINGS.iter().any(|e| t.ends_with(e)) => Kind::AppId,
        _ => Kind::Name,
    };
    Some((kind, t))
}

/// The first word of a command line, without its quotes.
pub fn first_word(command: &str) -> &str {
    let c = command.trim_start();
    match c.strip_prefix('"') {
        Some(rest) => rest.split('"').next().unwrap_or(""),
        None => c.split([' ', '\t']).next().unwrap_or(""),
    }
}

/// A full Linux path that a shell takes as it is written.
pub fn plain_linux_path(word: &str) -> bool {
    word.starts_with('/')
        && word
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/._+-@:,%=~".contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(t: &str) -> String {
        match identify(t, Some(r"\users\ann"), Plain::AppId) {
            Some((k, s)) => format!("{} {s}", k.as_str()),
            None => "none".into(),
        }
    }

    #[test]
    fn one_file_has_one_key() {
        for t in [
            r"C:\Windows\System32\cmd.exe",
            r#""c:\windows\system32\CMD.EXE""#,
            r"C:/Windows/System32/cmd.exe",
            r"\\?\D:\Windows\System32\cmd.exe",
            r"\??\C:\WINDOWS\system32\cmd.exe",
            r"\Device\HarddiskVolume3\Windows\System32\cmd.exe",
            r"\VOLUME{01d9aa}\WINDOWS\SYSTEM32\CMD.EXE",
            r"\SystemRoot\System32\cmd.exe",
            r"%SystemRoot%\system32\cmd.exe",
            r"%windir%\system32\cmd.exe",
            r"{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\cmd.exe",
        ] {
            assert_eq!(id(t), r"path \windows\system32\cmd.exe", "{t}");
        }
        assert_eq!(
            id(r"%APPDATA%\x\a.exe"),
            r"path \users\ann\appdata\roaming\x\a.exe"
        );
        assert_eq!(id(r"%TEMP%\a.exe"), r"path %temp%\a.exe");
        assert_eq!(id(r"\\srv\share\a.exe"), r"path \\srv\share\a.exe");
        assert_eq!(id(r"\\?\UNC\srv\share\a.exe"), r"path \\srv\share\a.exe");
        assert_eq!(
            id(r"\Device\CdRom0\setup.exe"),
            r"path \device\cdrom0\setup.exe"
        );
        assert_eq!(id("/usr/bin/Xorg (deleted)"), "path /usr/bin/Xorg");
        assert_eq!(id("%windir%x.exe"), "name %windir%x.exe");
        assert_eq!(id(r"SYSVOL\Windows\a.exe"), r"path \windows\a.exe");
    }

    #[test]
    fn packages_names_and_ids() {
        assert_eq!(
            id(r"C:\Program Files\WindowsApps\Micro.Calc_10.1.0.0_x64__8wekyb3d8bbwe\Calc.exe"),
            r"path \program files\windowsapps\micro.calc_8wekyb3d8bbwe\calc.exe"
        );
        assert_eq!(
            id("Micro.Calc_10.1.0.0_x64__8wekyb3d8bbwe"),
            "package micro.calc_8wekyb3d8bbwe"
        );
        assert_eq!(
            id("Micro.Calc_8wekyb3d8bbwe!App"),
            "package micro.calc_8wekyb3d8bbwe"
        );
        assert_eq!(
            id("Microsoft.Office.EXCEL.EXE.15"),
            "app_id microsoft.office.excel.exe.15"
        );
        assert_eq!(id("cmd.exe"), "name cmd.exe");
        assert_eq!(id("Chrome"), "app_id chrome");
        for t in [
            "",
            " ",
            "-",
            "*PID000010ec",
            r"C:\",
            r"C:\Windows\",
            r"\Device\HarddiskVolume2",
            "/",
        ] {
            assert_eq!(id(t), "none", "{t}");
        }
        assert_eq!(
            package_of(r"\windows\systemapps\micro.search_cw5n1h2txyewy\searchapp.exe"),
            Some("micro.search_cw5n1h2txyewy")
        );
        assert_eq!(package_of(r"\program files\windowsapps\x\a.exe"), None);
    }

    #[test]
    fn words() {
        assert_eq!(first_word(r#" "C:\a b\c.exe" -x"#), r"C:\a b\c.exe");
        assert_eq!(first_word("/bin/ls\t-l"), "/bin/ls");
        assert!(plain_linux_path("/usr/lib/a+b-1.2/x@y"));
        for w in ["ls", "/bin/$X", "/bin/a;b", "/a/(b", "~/x", "/bin/é"] {
            assert!(!plain_linux_path(w), "{w}");
        }
        assert_eq!(
            prefetch_name("a_name_longer_than_29_characters.exe").len(),
            29
        );
    }
}
