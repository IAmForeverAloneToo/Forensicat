//! `pounce.toml`: the options a team wants on every run, read from beside
//! pounce. A key is an option's name with underscores. Each becomes the
//! option it stands for, so both are checked by the same code, and an option
//! on the command line wins over the file.

use std::path::{Path, PathBuf};

use forensicat_core::writer::sha256_bytes;
use toml::Value;

use crate::{parse_opts, Opts, Os};

pub const NAME: &str = "pounce.toml";

enum Shape {
    /// Text.
    Text,
    /// Text naming a file or folder, relative to the settings file's own.
    Path,
    /// Text or a whole number.
    Size,
    /// One text, or a list of them.
    List,
    /// The same of upload links and of files that hold them, which are
    /// relative to the settings file's own folder.
    Links,
    /// `true` is the option; `false` is the default.
    Switch,
}

/// Every key, what it takes, and whether it is for collecting a running
/// Windows host only, or a running host of either kind.
const KEYS: &[(&str, Shape, For)] = &[
    ("profile", Shape::Text, For::Any),
    ("out", Shape::Path, For::Any),
    ("pace", Shape::Text, For::Any),
    ("memory", Shape::Text, For::Live),
    ("memory_tool", Shape::Path, For::LiveWindows),
    ("memory_tool_args", Shape::Text, For::LiveWindows),
    ("memory_tool_sha256", Shape::Text, For::LiveWindows),
    ("lsass", Shape::Switch, For::LiveWindows),
    ("sensitive", Shape::Text, For::Any),
    ("compression", Shape::Text, For::Any),
    ("part_size", Shape::Size, For::Any),
    ("encrypt_to", Shape::List, For::Any),
    ("case", Shape::Text, For::Any),
    ("operator", Shape::Text, For::Any),
    ("include", Shape::List, For::Any),
    ("skip", Shape::List, For::Any),
    ("targets", Shape::Path, For::Any),
    ("no_vss", Shape::Switch, For::LiveWindows),
    ("foreground", Shape::Switch, For::Any),
    ("time_server", Shape::Text, For::Live),
    ("min_free_space", Shape::Size, For::Any),
    ("cleanup", Shape::Switch, For::Any),
    ("parse", Shape::Switch, For::Any),
    ("upload", Shape::Links, For::Any),
    ("bandwidth", Shape::Size, For::Any),
    ("proxy", Shape::Text, For::Any),
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum For {
    Any,
    Live,
    LiveWindows,
}

/// The settings file a run used.
#[derive(Debug, Clone)]
pub struct Used {
    pub path: PathBuf,
    pub sha256: String,
}

/// One key as the options it stands for.
type Item = (&'static str, For, Vec<String>);

fn option(key: &str) -> String {
    format!("--{}", key.replace('_', "-"))
}

pub fn text(b: &[u8]) -> Result<&str, String> {
    if b.starts_with(&[0xff, 0xfe]) || b.starts_with(&[0xfe, 0xff]) {
        return Err(
            "it is UTF-16 text (Windows PowerShell's > writes that); save it as UTF-8".into(),
        );
    }
    let b = b.strip_prefix(b"\xef\xbb\xbf").unwrap_or(b);
    std::str::from_utf8(b).map_err(|e| format!("it is not UTF-8 text: {e}"))
}

fn items(b: &[u8], dir: &Path) -> Result<Vec<Item>, String> {
    let table: toml::Table =
        toml::from_str(text(b)?).map_err(|e| e.to_string().trim().to_string())?;
    let mut out = Vec::new();
    for (k, v) in &table {
        let Some((key, shape, scope)) = KEYS.iter().find(|x| x.0 == k) else {
            let mut m = format!("it has no key {k:?}");
            if k.contains('-') && KEYS.iter().any(|x| x.0 == k.replace('-', "_")) {
                m.push_str(&format!(" (write {})", k.replace('-', "_")));
            } else if matches!(
                k.as_str(),
                "source" | "os" | "volume" | "source_volume" | "config"
            ) {
                m.push_str(&format!(
                    ": {} belongs to one run, so it is for the command line only",
                    option(k)
                ));
            }
            return Err(format!(
                "{m}; the keys are {}",
                KEYS.iter().map(|x| x.0).collect::<Vec<_>>().join(", ")
            ));
        };
        let wrong = |what: &str| Err(format!("{key} must be {what}"));
        let o = option(key);
        let place = |s: &str| {
            if crate::upload::link::is_link(s) {
                s.to_string()
            } else {
                dir.join(s).to_string_lossy().into_owned()
            }
        };
        let args = match (shape, v) {
            (Shape::Text, Value::String(s)) if *key == "pace" => match s.as_str() {
                "priority" | "low-impact" => vec![format!("--{s}")],
                _ => return wrong("\"priority\" or \"low-impact\""),
            },
            (Shape::Text | Shape::Size, Value::String(s)) => vec![o, s.clone()],
            (Shape::Path, Value::String(s)) if s.is_empty() => return wrong("a path"),
            (Shape::Path, Value::String(s)) => {
                vec![o, dir.join(s).to_string_lossy().into_owned()]
            }
            (Shape::Size, Value::Integer(n)) if *n >= 0 => vec![o, n.to_string()],
            (Shape::Switch, Value::Boolean(true)) => vec![o],
            (Shape::Switch, Value::Boolean(false)) => Vec::new(),
            (Shape::Links, Value::String(s)) if s == "-" => {
                return wrong("a link or the path of a file with one")
            }
            (Shape::Links, Value::String(s)) => vec![o, place(s)],
            (Shape::List, Value::String(s)) => vec![o, s.clone()],
            (Shape::List | Shape::Links, Value::Array(a)) => {
                let mut v = Vec::new();
                for x in a {
                    let Some(s) = x.as_str() else {
                        return wrong("a name or a list of names");
                    };
                    let s = match shape {
                        Shape::Links => place(s),
                        _ => s.to_string(),
                    };
                    v.extend([o.clone(), s]);
                }
                v
            }
            (Shape::Text, _) => return wrong("text in quotes"),
            (Shape::Path, _) => return wrong("a path in quotes"),
            (Shape::Size, _) => return wrong("a size, such as \"2GiB\", or a number of bytes"),
            (Shape::Switch, _) => return wrong("true or false"),
            (Shape::List, _) => return wrong("a name or a list of names"),
            (Shape::Links, _) => return wrong("a link or the path of a file with one"),
        };
        // a size that is none would count as something else
        if !parse_opts(&args)?.positional.is_empty() {
            return wrong("a size, such as \"2GiB\", or a number of bytes");
        }
        out.push((*key, *scope, args));
    }
    Ok(out)
}

/// The options in effect: those of the command line, `flags`, over those of
/// the settings file, if there is one. `args` is the command line.
pub fn apply(args: &[String], flags: Opts, own_dir: &Path) -> Result<Opts, String> {
    let path = match (&flags.config, flags.no_config) {
        (Some(_), true) => return Err("--config and --no-config exclude each other".into()),
        (Some(p), false) => p.clone(),
        (None, true) => return Ok(flags),
        (None, false) => {
            let p = own_dir.join(NAME);
            match std::fs::symlink_metadata(&p) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(flags),
                _ => {}
            }
            // nobody asked for this file by name, so it must not be someone
            // else's
            crate::os::trusted(&p).map_err(|e| {
                format!(
                    "{} is beside pounce, but {e}. Name it with --config if it is yours, or ignore it with --no-config",
                    p.display()
                )
            })?;
            p
        }
    };
    let named = |e: String| format!("{}: {e}", path.display());
    let bytes = std::fs::read(&path).map_err(|e| named(e.to_string()))?;
    let dir = std::path::absolute(&path)
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .unwrap_or_default();
    let used = Used {
        path: path.clone(),
        sha256: sha256_bytes(&bytes),
    };
    merge(args, flags, items(&bytes, &dir).map_err(named)?, used)
}

fn merge(args: &[String], flags: Opts, file: Vec<Item>, used: Used) -> Result<Opts, String> {
    let live = flags.source.is_none();
    let windows = crate::os_of(&flags) == Os::Windows;
    let mut notes = Vec::new();
    let mut unused = Vec::new();
    let mut keys = Vec::new();
    let mut all = Vec::new();
    for (key, scope, a) in file {
        let applies = match scope {
            For::Any => true,
            For::Live => live,
            For::LiveWindows => live && windows,
        };
        if !applies {
            unused.push(key);
            continue;
        }
        let tool = key.starts_with("memory_tool");
        // an option that settles the memory question settles all of it
        let overruled = flags.given.contains(key)
            || (flags.given.contains("memory_tool") && (tool || key == "memory"))
            || (tool
                && flags
                    .memory
                    .level
                    .is_some_and(|l| l < crate::memory::Level::Full));
        if overruled {
            notes.push(format!(
                "{key} in {} is overruled by an option",
                used.path.display()
            ));
            continue;
        }
        if !a.is_empty() {
            keys.push(key);
            all.extend(a);
        }
    }
    if !unused.is_empty() {
        notes.push(format!(
            "not used from {} on this run: {}",
            used.path.display(),
            unused.join(", ")
        ));
    }
    all.extend(args.iter().cloned());
    let mut o = parse_opts(&all)
        .map_err(|e| format!("{} with the options given: {e}", used.path.display()))?;
    o.given = flags.given;
    o.from_file = keys.into_iter().collect();
    o.notes = notes;
    o.used = Some(used);
    Ok(o)
}

/// What `fuzz.rs` gives random bytes to.
#[cfg(fuzzing)]
pub fn fuzz(b: &[u8]) {
    let _ = items(b, Path::new("/x"));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }

    fn with(file: &str, a: &[&str]) -> Result<Opts, String> {
        let a = args(a);
        let used = Used {
            path: "pounce.toml".into(),
            sha256: String::new(),
        };
        merge(
            &a,
            parse_opts(&a)?,
            items(file.as_bytes(), Path::new("/kit"))?,
            used,
        )
    }

    #[test]
    fn every_key_is_an_option() {
        // a value for each, so that none can be misspelt here
        let all = r#"
            profile = "quick"
            out = "here"
            pace = "low-impact"
            memory = "full"
            memory_tool = "go-winpmem_x.exe"
            memory_tool_args = "{out}"
            memory_tool_sha256 = "00"
            lsass = true
            sensitive = "include"
            compression = "xz"
            part_size = "2GiB"
            encrypt_to = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"
            case = "IR-1"
            operator = "a b"
            include = ["pagefile", "hiberfil"]
            skip = "windows_old"
            targets = "more.yaml"
            no_vss = true
            foreground = true
            time_server = "ntp.example"
            min_free_space = "2GiB"
            cleanup = true
            parse = true
            upload = ["https://store.example/up/", "links.txt"]
            bandwidth = "5MiB"
            proxy = "proxy.example:8080"
        "#;
        let got = items(all.as_bytes(), Path::new("/kit")).unwrap();
        assert_eq!(got.len(), KEYS.len());
        let o = with(all, &["--os", "windows"]).unwrap();
        assert_eq!(o.from_file.len(), KEYS.len());
        assert_eq!(o.out.as_deref(), Some(Path::new("/kit/here")));
        assert_eq!(o.includes.len(), 2);
        assert_eq!(o.min_free_space, Some(2 << 30));
        assert_eq!(o.part_size, Some(2 << 30));
        assert_eq!(o.encrypt_to.len(), 1);
        assert_eq!(o.upload[0], "https://store.example/up/");
        assert_eq!(Path::new(&o.upload[1]), Path::new("/kit/links.txt"));
        assert_eq!(o.bandwidth, Some(5 << 20));
        assert!(o.cleanup && o.parse && o.no_vss && o.foreground && o.memory.lsass);
        assert!(o.notes.is_empty(), "{:?}", o.notes);
    }

    #[test]
    fn a_flag_wins_over_the_file() {
        let o = with(
            "profile = \"quick\"\ninclude = [\"pagefile\"]\npace = \"priority\"\ncase = \"A\"",
            &["--profile", "full", "--include", "hiberfil", "--low-impact"],
        )
        .unwrap();
        assert_eq!(o.profile.as_deref(), Some("full"));
        assert_eq!(o.includes.iter().collect::<Vec<_>>(), ["hiberfil"]);
        assert_eq!(o.priority, Some(false));
        assert_eq!(o.case.as_deref(), Some("A"));
        assert_eq!(o.from_file.iter().copied().collect::<Vec<_>>(), ["case"]);
        // a tool named by an option replaces the file's tool and its switches
        let f = "memory = \"none\"\nmemory_tool = \"a.exe\"\nmemory_tool_args = \"{out}\"\nmemory_tool_sha256 = \"00\"";
        let o = with(f, &["--os", "windows", "--memory-tool", "go-winpmem_1.exe"]).unwrap();
        assert!(o.memory.level.is_none() && o.memory.args.is_none() && o.memory.sha256.is_none());
        let o = with(f, &["--os", "windows", "--memory", "targeted"]).unwrap();
        assert!(o.memory.tool.is_none() && o.memory.args.is_none());
    }

    #[test]
    fn keys_for_another_kind_of_run_are_left_out_and_said() {
        let f = "memory = \"full\"\nlsass = true\ntime_server = \"x\"\nprofile = \"quick\"";
        let o = with(f, &["--os", "linux"]).unwrap();
        assert!(o.memory.level.is_some() && !o.memory.lsass && o.time_server.is_some());
        assert!(o.notes[0].contains("lsass"), "{:?}", o.notes);
        let o = with(f, &["--source", "/nowhere"]).unwrap();
        assert!(o.memory.level.is_none() && o.time_server.is_none());
        assert_eq!(o.profile.as_deref(), Some("quick"));
    }

    #[test]
    fn mistakes_stop_the_run_with_a_reason() {
        for (f, want) in [
            (
                "profle = \"quick\"",
                "no key \"profle\"; the keys are profile, out",
            ),
            ("no-vss = true", "write no_vss"),
            ("source = \"/x\"", "command line only"),
            (
                "[memory]\nlevel = \"full\"",
                "memory must be text in quotes",
            ),
            ("profile = \"fast\"", "use quick, standard or full"),
            ("pace = \"fast\"", "\"priority\" or \"low-impact\""),
            ("lsass = \"yes\"", "lsass must be true or false"),
            ("include = [1]", "a name or a list of names"),
            ("min_free_space = -1", "a size"),
            ("min_free_space = \"lots\"", "not a size"),
            ("part_size = \"big\"", "part_size must be a size"),
            ("part_size = \"100KiB\"", "at least 1 MiB"),
            ("encrypt_to = \"age1x\"", "not an age public key"),
            ("out = \"\"", "out must be a path"),
            ("profile = quick", "line 1"),
            ("upload = \"-\"", "upload must be a link"),
            ("bandwidth = \"fast\"", "--bandwidth fast: not a size"),
            ("proxy = \"http://a:b@c\"", "HTTPS_PROXY"),
            ("profile = \"quick\"\nprofile = \"full\"", "duplicate"),
        ] {
            let e = with(f, &[]).unwrap_err();
            assert!(e.contains(want), "{f}: {e}");
        }
        assert!(text(b"\xff\xfep\0").unwrap_err().contains("UTF-16"));
        assert!(text(b"\xc3\x28").is_err());
        assert_eq!(text(b"\xef\xbb\xbfcase = 1").unwrap(), "case = 1");
    }
}
