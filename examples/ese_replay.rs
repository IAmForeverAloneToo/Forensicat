//! Compares Forensicat's replay of ESE transaction logs with a recovery by
//! Windows itself (tools/ese-log-eval).
//!
//!     ese_replay FOLDER...
//!
//! Each folder holds `dirty/`, a database that was in use and its logs, and
//! `recovered/`, the same database after `esentutl /r`. Every table must have
//! the same rows in both, every column compared. With `--write` the result of
//! the replay is written to `replayed/`, for `esentutl /k` to check. Prints a
//! line for each folder; exit code 1 when a row differs.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use forensicat::ese_log::{is_log_name, plan, Applied, Sidecar};

type Rows = BTreeMap<String, Vec<String>>;

fn files(dir: &Path) -> Vec<PathBuf> {
    let read = std::fs::read_dir(dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display()));
    let mut all: Vec<PathBuf> = read.map(|f| f.unwrap().path()).collect();
    all.sort();
    all
}

fn name(p: &Path) -> String {
    p.file_name().unwrap().to_string_lossy().into_owned()
}

/// The databases of a folder: files that start as ESE databases do. Not
/// ESE's temporary one, which has no logs and is made new at every start.
fn databases(dir: &Path) -> Vec<PathBuf> {
    let is = |p: &PathBuf| {
        if name(p).eq_ignore_ascii_case("tmp.edb") {
            return false;
        }
        let b = std::fs::read(p).unwrap_or_default();
        let database = b.get(4..8) == Some(&[0xef, 0xcd, 0xab, 0x89]);
        database && b.get(12..16) == Some(&[0; 4])
    };
    files(dir).into_iter().filter(is).collect()
}

/// Every row of every table, in the order of the table, and what is wrong.
fn rows(db: &[u8]) -> (Rows, Vec<String>) {
    let db = match ese::Database::open(db) {
        Ok(db) => db,
        Err(e) => return (Rows::new(), vec![e.to_string()]),
    };
    let mut problems = db.problems.clone();
    let mut out = Rows::new();
    for t in &db.tables {
        let mut all = vec![format!("{t:?}")];
        match db.rows(&t.name) {
            Ok(mut rows) => {
                all.extend(rows.by_ref().map(|r| format!("{:?}", r.values)));
                let found = rows.problems().iter();
                problems.extend(found.map(|p| format!("{}: {p}", t.name)));
            }
            Err(e) => problems.push(format!("{}: {e}", t.name)),
        }
        out.insert(t.name.clone(), all);
    }
    (out, problems)
}

fn replay(db: &Path, logs: &[Sidecar]) -> Result<(Vec<u8>, Applied), String> {
    let bytes = std::fs::read(db).map_err(|e| e.to_string())?;
    let mut uses = BTreeMap::new();
    plan(&bytes, logs, &mut uses)?.apply(bytes, 1 << 32, &mut uses)
}

/// Compare one database; whether it is the same.
fn compare(db: &Path, logs: &[Sidecar], recovered: &Path, write: Option<&Path>) -> bool {
    let file = name(db);
    let clean = {
        let b = std::fs::read(db).unwrap();
        b.get(52..56) == Some(&3u32.to_le_bytes())
    };
    let (before, _) = rows(&std::fs::read(db).unwrap());
    let made = if clean {
        println!("  {file}: was shut down cleanly");
        std::fs::read(db).unwrap()
    } else {
        match replay(db, logs) {
            Ok((made, a)) => {
                println!(
                    "  {file}: logs {} to {}, {} changes on {} pages, {} undone of {} unfinished transactions{}",
                    a.first, a.last, a.done.changes, a.done.pages, a.done.undone, a.done.open_transactions,
                    a.incomplete.map_or(String::new(), |why| format!(", incomplete: {why}")),
                );
                made
            }
            Err(why) => {
                println!("  {file}: NOT REPLAYED: {why}");
                return false;
            }
        }
    };
    if let Some(dir) = write {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join(&file), &made).unwrap();
    }
    let (ours, our_problems) = rows(&made);
    let (theirs, their_problems) = rows(&std::fs::read(recovered.join(&file)).unwrap());
    let mut same = our_problems == their_problems && ours.keys().eq(theirs.keys());
    for p in our_problems.iter().take(5) {
        println!("    problem in ours: {p}");
    }
    for p in their_problems.iter().take(5) {
        println!("    problem in Windows' own: {p}");
    }
    let (mut all, mut old) = (0, 0);
    let none = Vec::new();
    for t in ours
        .keys()
        .chain(theirs.keys().filter(|k| !ours.contains_key(*k)))
    {
        let (a, b) = (ours.get(t).unwrap_or(&none), theirs.get(t).unwrap_or(&none));
        all += b.len();
        let was = before.get(t).unwrap_or(&none);
        if was != b {
            old += 1;
        }
        if a != b {
            same = false;
            let at = a
                .iter()
                .zip(b)
                .position(|(a, b)| a != b)
                .unwrap_or(a.len().min(b.len()));
            // from a little before the first character that differs
            let empty = String::new();
            let (x, y) = (a.get(at).unwrap_or(&empty), b.get(at).unwrap_or(&empty));
            let from = x.chars().zip(y.chars()).take_while(|(x, y)| x == y).count();
            let show = |v: &[String]| {
                v.get(at).map(|s| {
                    s.chars()
                        .skip(from.saturating_sub(100))
                        .take(300)
                        .collect::<String>()
                })
            };
            println!("    DIFFERENT {t}: {} and {} rows, first at {at}, character {from}:\n      ours    {:?}\n      Windows {:?}", a.len(), b.len(), show(a), show(b));
        }
    }
    println!(
        "    {} tables, {all} rows; {old} tables differed before; {}",
        theirs.len(),
        if same { "same" } else { "NOT THE SAME" }
    );
    same
}

fn main() {
    let (mut write, mut ok, mut n) = (false, true, 0);
    for arg in std::env::args().skip(1) {
        if arg == "--write" {
            write = true;
            continue;
        }
        let dir = PathBuf::from(arg);
        println!("{}", dir.display());
        let dirty = dir.join("dirty");
        if !dirty.is_dir() {
            println!("  no database was left here");
            ok = false;
            continue;
        }
        let logs: Vec<Sidecar> = files(&dirty)
            .into_iter()
            .filter(|p| is_log_name(&name(p)))
            .map(|abs| Sidecar {
                rel: name(&abs),
                abs,
            })
            .collect();
        let to = write.then(|| dir.join("replayed"));
        for db in databases(&dirty) {
            n += 1;
            ok &= compare(&db, &logs, &dir.join("recovered"), to.as_deref());
        }
    }
    println!("{n} databases");
    std::process::exit(i32::from(!ok || n == 0));
}
