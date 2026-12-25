//! Which files a target list picks: the one place that decides it, for the
//! collector (`pounce`), which copies them off a system, and for the parser
//! (`forensicat`), which reads them out of a disk image.
//!
//! The list itself, its patterns and the walk over folders are in
//! [`crate::targets`]. This is what lies between the list and the walk: which
//! targets run, which folders their scopes stand for, and what a target takes
//! of the things its patterns match.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io;

use crate::targets::{
    expand_with, fill, glob_match, tree, Cached, Entry, Kind, ListFailure, Lister, Match, Meta,
    Scope, Sidecars, Target,
};

/// The NTFS metadata streams an `ntfs_metadata` target takes: the name each
/// is stored under, its path, and its stream.
pub const NTFS_METADATA: &[(&str, &[&str], Option<&str>)] = &[
    ("$MFT", &["$MFT"], None),
    ("$Boot", &["$Boot"], None),
    ("$LogFile", &["$LogFile"], None),
    ("$UsnJrnl", &["$Extend", "$UsnJrnl"], Some("$J")),
    ("$UsnJrnl_$Max", &["$Extend", "$UsnJrnl"], Some("$Max")),
];

// ------------------------------------------------------------ which targets

/// What a run was asked for.
#[derive(Debug, Clone, Copy)]
pub struct Choice<'a> {
    pub profile: &'a str,
    pub includes: &'a BTreeSet<String>,
    pub skips: &'a BTreeSet<String>,
    /// Take secrets with their contents.
    pub sensitive: bool,
    /// Done sooner rather than unnoticed.
    pub priority: bool,
}

pub enum Decision {
    Run,
    /// A sensitive target: take what holds no secret, and record the rest
    /// without its contents.
    Record,
    Skip(String),
}

pub fn decide(t: &Target, c: &Choice<'_>) -> Decision {
    let in_profile = t.profiles.iter().any(|p| p == c.profile);
    let asked = |g: &Option<String>| g.as_ref().is_some_and(|g| c.includes.contains(g));
    // naming the group of a slow target asks for it, whatever leaves it out
    let wanted = t.slow && t.group().is_some_and(|g| c.includes.contains(g));
    let opted = asked(&t.opt_in) || wanted;
    if !in_profile && !opted {
        return Decision::Skip(match &t.opt_in {
            Some(o) => format!("not in the {} profile; --include {o} adds it", c.profile),
            None => format!(
                "not in the {} profile (runs in {})",
                c.profile,
                t.profiles.join(", ")
            ),
        });
    }
    if let Some(u) = &t.unless_included {
        if c.includes.contains(u) || c.profile == "full" {
            return Decision::Skip(format!("replaced by the {u} target, which is included"));
        }
    }
    if let Some(s) = t.skip_option.iter().find(|s| c.skips.contains(*s)) {
        return Decision::Skip(format!("--skip {s}"));
    }
    if t.slow && c.priority && !wanted {
        return Decision::Skip(match t.group() {
            Some(g) => format!("slow, and left out in priority mode; --include {g} adds it"),
            None => "slow, and left out in priority mode".into(),
        });
    }
    if t.sensitive && !c.sensitive {
        return Decision::Record;
    }
    Decision::Run
}

// ------------------------------------------------------------ which folders

/// A user profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct User {
    /// Name inside a collection (the folder name, or `<name>_<SID>` when two
    /// profiles share a folder name).
    pub name: String,
    /// The profile folder, relative to the source root.
    pub rel: String,
    pub sid: Option<String>,
}

/// The profile folders in `dir`: all but those Windows keeps for itself.
pub fn folder_users(src: &dyn Lister, dir: &str) -> Vec<User> {
    let own = ["Public", "Default", "Default User", "All Users"];
    let Ok(list) = src.list(dir) else {
        return Vec::new();
    };
    list.iter()
        .filter(|e| e.is_dir && !own.iter().any(|x| x.eq_ignore_ascii_case(&e.name)))
        .map(|e| User {
            name: e.name.clone(),
            rel: join(dir, &e.name),
            sid: None,
        })
        .collect()
}

fn join(dir: &str, name: &str) -> String {
    if dir.is_empty() {
        name.to_string()
    } else {
        format!("{dir}/{name}")
    }
}

/// What the scopes and placeholders of a list stand for on one system.
pub struct Place<'a> {
    pub src: &'a Cached<'a>,
    pub users: &'a [User],
    /// The profiles under `Windows.old/Users`.
    pub old_users: &'a [User],
    pub web_roots: &'a [String],
    pub docker_roots: &'a [String],
    /// The placeholders every target knows (`windir`, `volume`).
    pub vars: BTreeMap<&'static str, String>,
}

impl Place<'_> {
    /// The scope's base folders, each with its user (if any).
    pub fn bases(&self, scope: Scope) -> Vec<(String, Option<User>)> {
        let of = |users: &[User]| {
            users
                .iter()
                .map(|u| (u.rel.clone(), Some(u.clone())))
                .collect()
        };
        let roots = |r: &[String]| r.iter().map(|r| (r.clone(), None)).collect();
        match scope {
            Scope::System | Scope::OtherVolume | Scope::Host => vec![(String::new(), None)],
            Scope::User => of(self.users),
            Scope::WindowsOld => {
                if self.dir_exists("Windows.old") {
                    vec![("Windows.old".into(), None)]
                } else {
                    Vec::new()
                }
            }
            Scope::WindowsOldUser => of(self.old_users),
            Scope::WebRoot => roots(self.web_roots),
            Scope::DockerRoot => roots(self.docker_roots),
        }
    }

    pub fn dir_exists(&self, rel: &str) -> bool {
        let (parent, leaf) = split(rel);
        self.src.list(parent).is_ok_and(|l| {
            l.iter()
                .any(|e| e.is_dir && e.name.eq_ignore_ascii_case(leaf))
        })
    }

    /// `{userfolder:X}`: X under the profile, and under each OneDrive*
    /// folder of the profile, the ones that exist. With the label each
    /// gets when there is more than one.
    fn userfolders(&self, base: &str, folder: &str) -> Vec<(String, String)> {
        let mut found = Vec::new();
        if self.dir_exists(&join(base, folder)) {
            found.push((folder.to_string(), format!("{}_{folder}", split(base).1)));
        }
        if let Ok(list) = self.src.list(base) {
            for e in list
                .iter()
                .filter(|e| e.is_dir && glob_match("OneDrive*", &e.name))
            {
                let rel = format!("{}/{folder}", e.name);
                if self.dir_exists(&join(base, &rel)) {
                    found.push((rel, format!("{}_{folder}", e.name)));
                }
            }
        }
        if found.len() > 1 {
            found
                .into_iter()
                .map(|(p, l)| (p, format!("/{l}")))
                .collect()
        } else {
            found.into_iter().map(|(p, _)| (p, String::new())).collect()
        }
    }

    /// Every (pattern, vars) a file, dir, listing or recycle_bin target
    /// expands to for one base.
    pub fn patterns(
        &self,
        t: &Target,
        base: &str,
        user: Option<&User>,
    ) -> Vec<(String, BTreeMap<&'static str, String>)> {
        let mut out = Vec::new();
        let mut v = self.vars.clone();
        if let Some(u) = user {
            v.insert("user", u.name.clone());
            if let Some(s) = &u.sid {
                v.insert("sid", s.clone());
            }
        }
        let roots: Vec<(String, String)> = if t.roots.is_empty() {
            vec![(String::new(), String::new())]
        } else {
            t.roots.clone()
        };
        let items: Vec<String> = if t.items.is_empty() {
            vec![String::new()]
        } else {
            t.items.clone()
        };
        let path = t.path.clone().unwrap_or_default();
        for (rname, rpath) in &roots {
            for item in &items {
                let mut v = v.clone();
                if !t.roots.is_empty() {
                    v.insert("root", rpath.clone());
                    v.insert("root_name", rname.clone());
                    v.insert("root_leaf", split(rpath).1.to_string());
                }
                if !t.items.is_empty() {
                    let item = fill(item, &v);
                    v.insert("item", item);
                }
                let p = fill(&path, &v);
                if let Some(a) = p.find("{userfolder:") {
                    let rest = &p[a + 12..];
                    let Some(b) = rest.find('}') else { continue };
                    let folder = &rest[..b];
                    for (rel, label) in self.userfolders(base, folder) {
                        let mut v = v.clone();
                        v.insert("userfolder_label", label);
                        out.push((format!("{}{}{}", &p[..a], rel, &rest[b + 1..]), v));
                    }
                } else {
                    v.insert("userfolder_label", String::new());
                    out.push((p, v));
                }
            }
        }
        out
    }
}

/// A path's folder and its last component.
fn split(path: &str) -> (&str, &str) {
    path.rsplit_once('/').unwrap_or(("", path))
}

// ---------------------------------------------------- what a match brings in

/// A file that belongs to one that a pattern matched.
pub struct Sidecar {
    pub path: String,
    /// What its name adds to the matched file's, as the source spells it.
    pub suffix: String,
    pub size: u64,
    pub meta: Meta,
    /// Larger than sidecars are taken.
    pub too_big: bool,
}

/// The sidecars the target takes with `m` that are there.
pub fn sidecars(src: &Cached<'_>, t: &Target, m: &Match) -> Vec<Sidecar> {
    let (suffixes, cap): (&[&str], Option<u64>) = match t.sidecars {
        Sidecars::None => return Vec::new(),
        Sidecars::HiveLogs => (&[".LOG", ".LOG1", ".LOG2"], None),
        Sidecars::Sqlite => (&["-wal", "-shm", "-journal"], Some(512 << 20)),
    };
    let (parent, leaf) = split(&m.path);
    let Ok(list) = src.list(parent) else {
        return Vec::new();
    };
    suffixes
        .iter()
        .filter_map(|suf| {
            let want = format!("{leaf}{suf}");
            list.iter()
                .find(|e| !e.is_dir && e.name.eq_ignore_ascii_case(&want))
        })
        .map(|e| Sidecar {
            path: join(parent, &e.name),
            suffix: e.name[leaf.len()..].to_string(),
            size: e.size,
            meta: e.meta.clone(),
            too_big: cap.is_some_and(|c| e.size > c),
        })
        .collect()
}

/// The files of a folder that a `dir` target takes, their paths below it.
pub struct Folder {
    pub files: Vec<Match>,
    pub fails: Vec<ListFailure>,
    /// The folder holds no file at all.
    pub empty: bool,
    /// What the target's cap left out.
    pub capped: Option<String>,
}

pub fn folder(src: &Cached<'_>, t: &Target, dir: &str) -> Folder {
    let (mut files, fails) = tree(src, dir, &t.exclude, None, false);
    Folder {
        empty: files.is_empty(),
        capped: t.cap_bytes.and_then(|cap| newest(&mut files, cap)),
        files,
        fails,
    }
}

/// Leave the newest of `files` that fit in `cap` bytes, and say what that
/// left out. The order stays.
fn newest(files: &mut Vec<Match>, cap: u64) -> Option<String> {
    let total: u64 = files.iter().map(|f| f.size).sum();
    if total <= cap {
        return None;
    }
    let mut by_time: Vec<usize> = (0..files.len()).collect();
    by_time.sort_by_key(|&i| std::cmp::Reverse(files[i].meta.mtime_unix));
    let mut left = cap;
    let mut keep = HashSet::new();
    let mut out = None;
    for i in by_time {
        match left.checked_sub(files[i].size) {
            Some(l) => {
                left = l;
                keep.insert(files[i].path.clone());
            }
            None => {
                out.get_or_insert(i);
            }
        }
    }
    let when = out
        .and_then(|i| files[i].meta.modified_utc.clone())
        .unwrap_or_else(|| "an unknown time".into());
    let n = files.len();
    files.retain(|f| keep.contains(&f.path));
    Some(format!(
        "{total} bytes, over the {cap}-byte limit: {} of {n} files taken, newest first; the newest left out was last written {when}",
        files.len()
    ))
}

/// A Recycle Bin.
pub struct Bin {
    /// Everything in it, the paths below it.
    pub all: Vec<Match>,
    pub fails: Vec<ListFailure>,
    pub bytes: u64,
    /// Within the target's cap, so taken whole; else its `$I` records only.
    pub whole: bool,
}

pub fn bin(src: &Cached<'_>, t: &Target, dir: &str) -> Bin {
    let (all, fails) = tree(src, dir, &[], None, false);
    let bytes = all.iter().map(|e| e.size).sum();
    Bin {
        all,
        fails,
        bytes,
        whole: t.cap_bytes.is_none_or(|c| bytes <= c),
    }
}

impl Bin {
    pub fn taken(&self) -> impl Iterator<Item = &Match> {
        self.all
            .iter()
            .filter(|e| self.whole || glob_match("$I*", split(&e.path).1))
    }
}

impl Target {
    /// Whether a file of this size is over the target's limit for one file.
    pub fn too_big(&self, size: u64) -> bool {
        self.max_file_bytes.is_some_and(|max| size > max)
    }
}

// --------------------------------------------------------------- all of them

/// The files that `t` takes at `place`, by path. Nothing for the kinds that
/// ask the running system, and for the NTFS metadata, which is not in the
/// folders: see [`NTFS_METADATA`].
pub fn files(place: &Place<'_>, t: &Target) -> Vec<String> {
    let want_dir = match t.kind {
        Kind::File => false,
        Kind::Dir | Kind::RecycleBin => true,
        _ => return Vec::new(),
    };
    let mut out = Vec::new();
    for (base, user) in place.bases(t.scope) {
        for (pattern, _) in place.patterns(t, &base, user.as_ref()) {
            for m in expand_with(place.src, &base, &pattern, want_dir, t.ignore_case).0 {
                match t.kind {
                    Kind::File if t.too_big(m.size) => {}
                    Kind::File => {
                        let beside = sidecars(place.src, t, &m);
                        out.extend(beside.into_iter().filter(|s| !s.too_big).map(|s| s.path));
                        out.push(m.path);
                    }
                    Kind::Dir => {
                        let all = folder(place.src, t, &m.path).files;
                        let fits = all.iter().filter(|e| !t.too_big(e.size));
                        out.extend(fits.map(|e| join(&m.path, &e.path)));
                    }
                    _ => {
                        let all = bin(place.src, t, &m.path);
                        out.extend(all.taken().map(|e| join(&m.path, &e.path)));
                    }
                }
            }
        }
    }
    out
}

// ------------------------------------------------------------------- volumes

/// The folders of a volume that is known by the paths of its files. Names
/// match whatever their case.
#[derive(Default)]
pub struct Tree {
    /// Lowercase folder path: its entries.
    dirs: HashMap<String, Vec<Entry>>,
}

impl Tree {
    pub fn new() -> Self {
        let mut t = Tree::default();
        t.dirs.entry(String::new()).or_default();
        t
    }

    /// Add the folders above `path` that are not there yet.
    pub fn folders_above(&mut self, path: &[String]) {
        let Some((_, above)) = path.split_last() else {
            return;
        };
        // most files lie in a folder that is known already
        let mut missing = above.len();
        while missing > 0 && !self.dirs.contains_key(&key(&above[..missing])) {
            missing -= 1;
        }
        for depth in missing..above.len() {
            self.dirs
                .entry(key(&above[..depth]))
                .or_default()
                .push(Entry {
                    name: above[depth].clone(),
                    is_dir: true,
                    size: 0,
                    meta: Meta::default(),
                });
            self.dirs.entry(key(&above[..=depth])).or_default();
        }
    }

    /// Add a file, and the folders above it.
    pub fn file(&mut self, path: &[String], size: u64, meta: Meta) {
        let Some((name, above)) = path.split_last() else {
            return;
        };
        self.folders_above(path);
        self.dirs.entry(key(above)).or_default().push(Entry {
            name: name.clone(),
            is_dir: false,
            size,
            meta,
        });
    }

    /// Sort the entries of every folder by name.
    pub fn sort(&mut self) {
        for v in self.dirs.values_mut() {
            v.sort_by(|a, b| a.name.cmp(&b.name));
        }
    }
}

/// How [`Tree`] knows a path.
pub fn key(path: &[String]) -> String {
    path.join("/").to_lowercase()
}

impl Lister for Tree {
    fn list(&self, dir: &str) -> io::Result<Vec<Entry>> {
        self.dirs
            .get(&dir.to_lowercase())
            .cloned()
            .ok_or_else(|| io::ErrorKind::NotFound.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree_of(files: &[(&str, u64, i64)]) -> Tree {
        let mut t = Tree::new();
        for (path, size, mtime) in files {
            let path: Vec<String> = path.split('/').map(String::from).collect();
            let meta = Meta {
                mtime_unix: Some(*mtime),
                ..Meta::default()
            };
            t.file(&path, *size, meta);
        }
        t.sort();
        t
    }

    /// What one target takes, for the profiles in `Users`.
    fn takes(target: &str, files_there: &[(&str, u64, i64)]) -> Vec<String> {
        let text = format!(
            "targets:\n  - {{id: t, description: d, phase: userdata, dest: \"x/{{rel}}\", {target}}}"
        );
        let list = crate::targets::parse(&text).unwrap();
        let tree = tree_of(files_there);
        let cache = Cached::new(&tree);
        let users = folder_users(&tree, "Users");
        let place = Place {
            src: &cache,
            users: &users,
            old_users: &[],
            web_roots: &[],
            docker_roots: &[],
            vars: BTreeMap::from([("windir", "Windows".to_string())]),
        };
        files(&place, &list[0])
    }

    #[test]
    fn a_capped_folder_gives_its_newest_files() {
        let there = [
            ("logs/a", 40, 1),
            ("logs/sub/b", 40, 3),
            ("logs/c", 40, 2),
            ("logs/big", 101, 9),
        ];
        let t = |more: &str| {
            takes(
                &format!("scope: system, kind: dir, path: logs{more}"),
                &there,
            )
        };
        assert_eq!(t(", cap_bytes: 100"), ["logs/c", "logs/sub/b"]);
        assert_eq!(
            t(", max_file_bytes: 100"),
            ["logs/a", "logs/c", "logs/sub/b"]
        );
        assert_eq!(t("").len(), 4);
    }

    #[test]
    fn a_large_bin_gives_its_records_only() {
        let there = [
            ("$Recycle.Bin/S-1/$IAAAAAA.txt", 5, 0),
            ("$Recycle.Bin/S-1/$RAAAAAA.txt", 50, 0),
        ];
        let t = |cap: u64| {
            takes(
                &format!(
                    "scope: system, kind: recycle_bin, path: $Recycle.Bin, \
                     listing_dest: l.csv, cap_bytes: {cap}"
                ),
                &there,
            )
        };
        assert_eq!(t(55).len(), 2);
        assert_eq!(t(54), ["$Recycle.Bin/S-1/$IAAAAAA.txt"]);
    }

    #[test]
    fn users_their_moved_folders_and_sidecars_whatever_the_case() {
        let there = [
            ("Users/alice/desktop/a.db", 1, 0),
            ("Users/alice/desktop/a.DB-WAL", 1, 0),
            ("Users/alice/desktop/a.db-shm", (512 << 20) + 1, 0),
            ("Users/alice/OneDrive - Example/Desktop/b.db", 1, 0),
            ("Users/Public/Desktop/c.db", 1, 0),
        ];
        let mut got = takes(
            "scope: user, kind: file, sidecars: sqlite, path: \"{userfolder:Desktop}/*.db\"",
            &there,
        );
        got.sort();
        assert_eq!(
            got,
            [
                "Users/alice/OneDrive - Example/Desktop/b.db",
                "Users/alice/desktop/a.DB-WAL",
                "Users/alice/desktop/a.db",
            ]
        );
    }
}
