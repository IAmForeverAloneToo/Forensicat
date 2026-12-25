//! ESE log replay (`src/ese_log`) on two public BITS databases that came with
//! the log of their whole life (tests/fixtures/task-bits-samples.lock).
//!
//! The databases were shut down cleanly, so they are the right answer: what
//! the log makes of an older database must hold the same entries. The older
//! databases are made here, from the log itself: as they were after each block
//! of the log, and with every page taken from another moment, as a crash
//! leaves them. Windows' own `esentutl` checks the same in
//! tools/ese-log-eval.
//!
//! `#[ignore]`d so a plain `cargo test` reports them as ignored, never as
//! passed. CI fetches the samples and runs them with `--include-ignored`.

mod common;
use common::*;
use forensicat::ese_log::{plan, Applied, Sidecar};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

const PAGE: usize = 16384;
const BLOCK: usize = 4096;
const DATABASES: [&str; 2] = ["server2019", "server2025"];

fn folder(name: &str) -> PathBuf {
    let tree = std::env::var_os("FORENSICAT_TASK_BITS_SAMPLES")
        .map(PathBuf::from)
        .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join(".samples-task-bits"));
    let p = tree.join(name).join("Downloader");
    assert!(
        p.join("edb.log").is_file(),
        "{} is missing: run scripts/fetch-samples.sh .samples-task-bits tests/fixtures/task-bits-samples.lock",
        p.display()
    );
    p
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}

fn put(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

/// Write the checksum of a header page of a database.
fn sign(header: &mut [u8]) {
    let sum = header[4..]
        .chunks_exact(4)
        .fold(0x89ab_cdef, |sum, w| sum ^ u32_at(w, 0));
    put(header, 0, sum);
}

/// The two header pages of `db`, saying that it is in use and needs the logs
/// `first` to `last`.
fn dirty(db: &[u8], first: u32, last: u32) -> Vec<u8> {
    let mut b = db[..2 * PAGE].to_vec();
    for h in b.chunks_exact_mut(PAGE) {
        put(h, 52, 2);
        put(h, 296, first);
        put(h, 300, last);
        put(h, 416, last);
        sign(h);
    }
    b
}

/// Write the checksum of block `n` of a log (its first eight bytes).
fn sign_block(b: &mut [u8], n: u32) {
    let (mut xor, mut place, mut odd) = (0, 0u32, false);
    for (i, w) in b.chunks_exact(4).enumerate().skip(2) {
        let w = u32_at(w, 0);
        xor ^= w;
        if w.count_ones() % 2 == 1 {
            place ^= i as u32 * 32;
            odd = !odd;
        }
    }
    for bit in (0..32).filter(|bit| xor >> bit & 1 == 1) {
        place ^= bit;
    }
    let mask = BLOCK as u32 * 8 - 1;
    let low = place & mask;
    let high = if odd { !place & mask } else { low };
    put(b, 0, xor ^ n);
    put(b, 4, high << 16 | low);
}

fn replay(db: Vec<u8>, logs: &[PathBuf]) -> Result<(Vec<u8>, Applied), String> {
    let files: Vec<Sidecar> = logs
        .iter()
        .map(|p| Sidecar {
            rel: p.file_name().unwrap().to_str().unwrap().into(),
            abs: p.clone(),
        })
        .collect();
    let mut uses = BTreeMap::new();
    plan(&db, &files, &mut uses)?.apply(db, 1 << 30, &mut uses)
}

/// Every row of every table, the catalog included, and what the reader had to
/// say about them.
fn rows(db: &[u8]) -> BTreeMap<String, Vec<String>> {
    let db = ese::Database::open(db).unwrap();
    assert_eq!(db.problems, Vec::<String>::new());
    let mut out = BTreeMap::new();
    for t in &db.tables {
        let mut rows = db.rows(&t.name).unwrap();
        let mut all: Vec<String> = rows.by_ref().map(|r| format!("{r:?}")).collect();
        assert_eq!(rows.problems(), &[] as &[String], "{}", t.name);
        all.push(format!("{t:?}"));
        out.insert(t.name.clone(), all);
    }
    out
}

/// The database as its log makes it, with the log cut at each block. Every
/// one must be whole, also when a transaction under way is taken back; the
/// moments with none are returned.
fn moments(db: &[u8], log: &[u8], dir: &Path) -> Vec<Vec<u8>> {
    let path = dir.join("edb.log");
    let mut out = Vec::new();
    for end in 2..=written(log) {
        let mut part = log.to_vec();
        part[end * BLOCK..].fill(0);
        fs::write(&path, part).unwrap();
        let (state, applied) = replay(dirty(db, 1, 1), std::slice::from_ref(&path))
            .unwrap_or_else(|e| panic!("up to block {end}: {e}"));
        // the first transactions make the catalog
        if end > 9 {
            rows(&state);
        }
        if applied.done.open_transactions == 0 {
            out.push(state);
        }
    }
    out
}

fn written(log: &[u8]) -> usize {
    log.chunks_exact(BLOCK)
        .rposition(|b| b.iter().any(|x| *x != 0))
        .unwrap()
}

struct Random(u64);

impl Random {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n as u64) as usize
    }
}

/// A database whose pages were last written at different moments.
fn mixed(header: Vec<u8>, moments: &[Vec<u8>], random: &mut Random) -> Vec<u8> {
    let pages = moments.last().unwrap().len() / PAGE;
    let mut db = header;
    for n in 2..pages {
        let from = &moments[random.below(moments.len())];
        match from.get(n * PAGE..(n + 1) * PAGE) {
            Some(page) => db.extend_from_slice(page),
            None => db.extend_from_slice(&[0; PAGE]),
        }
    }
    db
}

#[test]
#[ignore = "needs the samples (scripts/fetch-samples.sh .samples-task-bits tests/fixtures/task-bits-samples.lock)"]
fn a_log_makes_the_whole_database_again() {
    for name in DATABASES {
        let dir = folder(name);
        let db = fs::read(dir.join("qmgr.db")).unwrap();
        let (made, applied) = replay(dirty(&db, 1, 1), &[dir.join("edb.log")]).unwrap();
        assert!(applied.done.changes > 800, "{applied:?}");
        assert_eq!(applied.incomplete, None);
        assert_eq!(rows(&made), rows(&db), "{name}");
    }
}

#[test]
#[ignore = "needs the samples (scripts/fetch-samples.sh .samples-task-bits tests/fixtures/task-bits-samples.lock)"]
fn pages_of_different_moments_are_brought_to_the_same_one() {
    let base = tmp("ese-moments");
    fs::create_dir_all(&base).unwrap();
    for (i, name) in DATABASES.into_iter().enumerate() {
        let dir = folder(name);
        let db = fs::read(dir.join("qmgr.db")).unwrap();
        let log = fs::read(dir.join("edb.log")).unwrap();
        let moments = moments(&db, &log, &base);
        assert!(moments.len() > 10, "{name}: {}", moments.len());
        let want = rows(&db);
        let mut random = Random(0x5eed + i as u64);
        for round in 0..200 {
            let from = random.below(moments.len());
            let old = mixed(dirty(&db, 1, 1), &moments[from..], &mut random);
            let (made, applied) = replay(old, &[dir.join("edb.log")])
                .unwrap_or_else(|e| panic!("{name}, round {round}: {e}"));
            assert_eq!(applied.incomplete, None);
            assert_eq!(rows(&made), want, "{name}, round {round}");
        }
    }
    fs::remove_dir_all(&base).unwrap();
}

#[test]
#[ignore = "needs the samples (scripts/fetch-samples.sh .samples-task-bits tests/fixtures/task-bits-samples.lock)"]
fn damaged_logs_are_noticed() {
    let base = tmp("ese-damaged");
    fs::create_dir_all(&base).unwrap();
    let path = base.join("edb.log");
    let mut refused = BTreeMap::new();
    for (i, name) in DATABASES.into_iter().enumerate() {
        let dir = folder(name);
        let db = fs::read(dir.join("qmgr.db")).unwrap();
        let log = fs::read(dir.join("edb.log")).unwrap();
        let end = written(&log);
        let want = rows(&db);
        let mut random = Random(0xbad + i as u64);

        // bytes changed without a new checksum: never taken for a change
        for _ in 0..60 {
            let mut bad = log.clone();
            let at = random.below(end * BLOCK);
            bad[at] ^= 1 << random.below(8);
            fs::write(&path, &bad).unwrap();
            match replay(dirty(&db, 1, 1), std::slice::from_ref(&path)) {
                // a block is written a second time behind the last one
                Ok((made, a)) => assert!(
                    a.incomplete.is_some() || rows(&made) == want || at / BLOCK + 1 >= end,
                    "{name}: byte {at}"
                ),
                Err(e) => *refused.entry(e.contains("damaged")).or_insert(0) += 1,
            }
        }
        // changed bytes with a matching checksum, as somebody could make
        // them: any answer, but always one
        for _ in 0..1500 {
            let mut bad = log.clone();
            let n = 1 + random.below(end - 1);
            let block = &mut bad[n * BLOCK..(n + 1) * BLOCK];
            for _ in 0..1 + random.below(3) {
                let at = 40 + random.below(BLOCK - 40);
                block[at] = random.below(256) as u8;
            }
            sign_block(block, n as u32);
            fs::write(&path, &bad).unwrap();
            let _ = replay(dirty(&db, 1, 1), std::slice::from_ref(&path));
        }
        // cut off
        for len in [0, 100, BLOCK, BLOCK + 1, end * BLOCK / 2, log.len() - 1] {
            fs::write(&path, &log[..len]).unwrap();
            let e = replay(dirty(&db, 1, 1), std::slice::from_ref(&path)).unwrap_err();
            assert!(e.contains("cut off") || e.contains("shorter"), "{len}: {e}");
        }
        // damaged pages of the database: made again from the log
        fs::write(&path, &log).unwrap();
        let whole = replay(dirty(&db, 1, 1), std::slice::from_ref(&path))
            .unwrap()
            .0;
        let mut old = dirty(&db, 1, 1);
        old.extend_from_slice(&whole[2 * PAGE..]);
        for _ in 0..60 {
            let at = 2 * PAGE + random.below(old.len() - 2 * PAGE);
            old[at] ^= 0x55;
        }
        let (made, _) = replay(old, std::slice::from_ref(&path)).unwrap();
        assert_eq!(rows(&made), want);
    }
    assert!(refused[&true] > 60, "{refused:?}");
    fs::remove_dir_all(&base).unwrap();
}

/// The events with what makes them comparable, and their views.
fn events(out: &Path) -> Vec<(Value, String)> {
    let mut all: Vec<(Value, String)> = lines(&out.join("timeline.jsonl"))
        .into_iter()
        .map(|mut e| {
            let view = e["bits"].as_object_mut().unwrap().remove("ese_view");
            let e = serde_json::json!([e["time"], e["bits"], e["notes"]]);
            (
                e,
                view.map_or(String::new(), |v| v.as_str().unwrap().into()),
            )
        })
        .collect();
    all.sort_by_key(|(e, _)| e.to_string());
    all
}

fn entry<'a>(m: &'a Value, rel: &str) -> &'a Value {
    let files = m["files"].as_array().unwrap();
    files.iter().find(|f| f["relative_path"] == rel).unwrap()
}

#[test]
#[ignore = "needs the samples (scripts/fetch-samples.sh .samples-task-bits tests/fixtures/task-bits-samples.lock)"]
fn events_say_whether_the_file_or_its_logs_hold_them() {
    let base = tmp("ese-views");
    let input = base.join("in/Downloader");
    fs::create_dir_all(&input).unwrap();
    let (db_path, log_path) = (input.join("qmgr.db"), input.join("edb.log"));
    let dir = folder("server2025");
    let db = fs::read(dir.join("qmgr.db")).unwrap();
    let log = fs::read(dir.join("edb.log")).unwrap();
    let go = |name: &str| {
        let out = base.join(name);
        let before = snapshot(&base.join("in"));
        let o = run(&base.join("in"), &out, &[]);
        assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
        assert_eq!(snapshot(&base.join("in")), before, "inputs changed");
        let m = manifest(&out);
        let errors = lines(&out.join("errors.jsonl"));
        (events(&out), m, errors)
    };

    // as collected: shut down cleanly, so the log is not needed
    fs::write(&db_path, &db).unwrap();
    fs::write(&log_path, &log).unwrap();
    let (clean, m, errors) = go("clean");
    assert!(errors.is_empty(), "{errors:?}");
    assert!(clean.iter().all(|(_, view)| view.is_empty()));
    let bits = &entry(&m, "Downloader/qmgr.db")["details"]["bits"];
    assert_eq!(bits["log_replay"]["state"], "not_needed");
    let e = entry(&m, "Downloader/edb.log");
    assert_eq!(e["disposition"], "unsupported");
    assert!(e["reason"].as_str().unwrap().contains("shut down cleanly"));

    // as it was at other moments, with the log: the same events
    let scratch = base.join("scratch");
    fs::create_dir_all(&scratch).unwrap();
    let moments = moments(&db, &log, &scratch);
    let mut views: BTreeMap<String, usize> = BTreeMap::new();
    for (n, moment) in moments.iter().enumerate() {
        let mut old = dirty(&db, 1, 1);
        old.extend_from_slice(&moment[2 * PAGE..]);
        fs::write(&db_path, &old).unwrap();
        let (got, m, errors) = go(&format!("moment{n}"));
        assert!(errors.is_empty(), "{errors:?}");
        // what is left of deleted jobs in unused space is not a change
        let kept = |e: &Value| e[1]["recovered"] == false;
        let whole: Vec<&Value> = got
            .iter()
            .filter(|(e, view)| view != "file_superseded_by_logs" && kept(e))
            .map(|(e, _)| e)
            .collect();
        let want: Vec<&Value> = clean.iter().map(|(e, _)| e).filter(|e| kept(e)).collect();
        let odd = |a: &[&Value], b: &[&Value]| -> Vec<String> {
            let of = |e: &&&Value| !b.contains(e);
            a.iter().filter(of).map(|e| e.to_string()).collect()
        };
        let (more, less) = (odd(&whole, &want), odd(&want, &whole));
        assert_eq!((more, less), Default::default(), "moment {n}");
        assert_eq!(whole.len(), want.len(), "moment {n}");
        let bits = &entry(&m, "Downloader/qmgr.db")["details"]["bits"];
        assert_eq!(bits["log_replay"]["state"], "applied");
        assert_eq!(bits["ese"]["state"], "DirtyShutdown");
        let e = entry(&m, "Downloader/edb.log");
        assert_eq!(e["disposition"], "parsed_no_events");
        assert_eq!(e["artifact"], "ese_log");
        for (_, view) in got {
            *views.entry(view).or_default() += 1;
        }
    }
    println!("{views:?}");

    // a log of another database, and none at all: as collected, with a warning
    for other in [true, false] {
        if other {
            fs::copy(folder("server2019").join("edb.log"), &log_path).unwrap();
        } else {
            fs::remove_file(&log_path).unwrap();
        }
        let (got, m, errors) = go(&format!("other-{other}"));
        assert!(got.iter().all(|(_, view)| view.is_empty()));
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0]["code"], "bits.dirty_database");
        let why = errors[0]["message"].as_str().unwrap();
        let bits = &entry(&m, "Downloader/qmgr.db")["details"]["bits"];
        assert_eq!(bits["log_replay"]["state"], "not_applied");
        if other {
            assert!(why.contains("belongs to another series of logs"), "{why}");
            let e = entry(&m, "Downloader/edb.log");
            assert_eq!(e["disposition"], "unsupported");
            assert!(e["reason"].as_str().unwrap().contains("another series"));
        } else {
            assert!(
                why.contains("no ESE transaction log was collected"),
                "{why}"
            );
        }
    }
    fs::remove_dir_all(&base).unwrap();
}
