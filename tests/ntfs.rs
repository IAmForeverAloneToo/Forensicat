//! Folder indexes (`$I30`), `$LogFile` and names left in `$MFT` records on
//! made-up input: what must be found, what damage must say, and that the
//! output is the same however it is read. Public samples:
//! tests/ntfs_samples.rs.

mod common;
use common::zipw;
use common::*;
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};

/// 2024-09-05T08:53:20Z, and a second in 100 ns steps
const T: u64 = 133_700_000_000_000_000;
const S: u64 = 10_000_000;
const PAGE: usize = 4096;

fn put(root: &Path, rel: &str, data: &[u8]) -> PathBuf {
    let p = root.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(&p, data).unwrap();
    p
}

fn set(b: &mut [u8], at: usize, v: &[u8]) {
    b[at..at + v.len()].copy_from_slice(v);
}

/// Move the ends of the sectors to the update sequence array, as on disk.
fn protect(page: &mut [u8], array: usize) {
    let n = page.len() / 512;
    set(page, 4, &(array as u16).to_le_bytes());
    set(page, 6, &(n as u16 + 1).to_le_bytes());
    set(page, array, &[7, 0]);
    for i in 1..=n {
        let end = [page[i * 512 - 2], page[i * 512 - 1]];
        set(page, array + 2 * i, &end);
        set(page, i * 512 - 2, &[7, 0]);
    }
}

fn reference(entry: u64, sequence: u16) -> u64 {
    entry | u64::from(sequence) << 48
}

/// A `$FILE_NAME` value: created, modified, changed and accessed one second
/// apart from `time`.
fn file_name(folder: u64, name: &str, time: u64) -> Vec<u8> {
    let text: Vec<u16> = name.encode_utf16().collect();
    let mut b = folder.to_le_bytes().to_vec();
    for i in 0..4 {
        b.extend((time + i * S).to_le_bytes());
    }
    b.extend(8u64.to_le_bytes());
    b.extend(5u64.to_le_bytes());
    b.extend(0x20u32.to_le_bytes());
    b.extend([0; 4]);
    b.extend([text.len() as u8, 1]);
    b.extend(text.iter().flat_map(|c| c.to_le_bytes()));
    b
}

/// A folder index entry.
fn entry(file: u64, key: &[u8]) -> Vec<u8> {
    let len = (16 + key.len()).next_multiple_of(8);
    let mut b = file.to_le_bytes().to_vec();
    b.extend((len as u16).to_le_bytes());
    b.extend((key.len() as u16).to_le_bytes());
    b.extend([0; 4]);
    b.extend(key);
    b.resize(len, 0);
    b
}

/// An index block: entries in use, and what follows them.
fn block(vcn: u64, used: &[Vec<u8>], left: &[u8]) -> Vec<u8> {
    let mut b = vec![0; PAGE];
    set(&mut b, 0, b"INDX");
    set(&mut b, 0x10, &vcn.to_le_bytes());
    let mut at = 0x40;
    for e in used {
        set(&mut b, at, e);
        at += e.len();
    }
    set(&mut b, at + 8, &[16, 0, 0, 0, 2]); // the entry that ends the list
    at += 16;
    set(&mut b, 0x18, &0x28u32.to_le_bytes());
    set(&mut b, 0x1C, &(at as u32 - 0x18).to_le_bytes());
    set(&mut b, 0x20, &(PAGE as u32 - 0x18).to_le_bytes());
    set(&mut b, at, left);
    protect(&mut b, 0x28);
    b
}

fn index() -> Vec<u8> {
    let folder = reference(40, 3);
    let e = |n: u64, name: &str| entry(reference(n, 1), &file_name(folder, name, T + n * 100 * S));
    // a whole entry, one whose start is overwritten and one that repeats a
    // name in use, and something that is none
    let mut left = e(52, "gone.txt");
    left.extend(&e(53, "half gone.txt")[16..]);
    left.resize(left.len().next_multiple_of(8), 0);
    left.extend(e(50, "a.txt"));
    left.extend([0x55; 200]);
    let mut b = block(0, &[e(50, "a.txt"), e(51, "b.txt")], &left);
    b.extend(block(1, &[e(54, "c.txt")], &e(55, "Übersicht 日本.txt")));
    b
}

fn events(out: &Path, artifact: &str) -> Vec<Value> {
    lines(&out.join("timeline.jsonl"))
        .into_iter()
        .filter(|e| e["source"]["artifact"] == artifact)
        .collect()
}

fn file<'a>(m: &'a Value, rel: &str) -> &'a Value {
    m["files"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["relative_path"] == rel)
        .unwrap_or_else(|| panic!("{rel} is not in the manifest"))
}

fn codes(out: &Path, rel: &str) -> Vec<String> {
    lines(&out.join("errors.jsonl"))
        .iter()
        .filter(|e| e["source"]["relative_path"] == rel)
        .map(|e| e["code"].as_str().unwrap().to_string())
        .collect()
}

#[test]
fn names_left_in_a_folder_index_are_found() {
    let base = tmp("ntfs-index");
    let inp = base.join("in");
    put(&inp, "C/docs/$I30", &index());
    let before = snapshot(&inp);
    let out = base.join("out");
    let o = run(&inp, &out, &[]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(before, snapshot(&inp), "inputs unchanged");

    let m = manifest(&out);
    let f = file(&m, "C/docs/$I30");
    assert_eq!(f["disposition"], "parsed_with_events");
    let d = &f["details"]["ntfs"];
    assert_eq!(
        (
            &d["names_listed"],
            &d["names_recovered"],
            &d["repeats_left_out"]
        ),
        (&json!(3), &json!(3), &json!(1)),
        "{d}"
    );
    // each time is its own event
    let of = |name: &str| -> Vec<Value> {
        events(&out, "ntfs_index")
            .into_iter()
            .filter(|e| e["ntfs_index"]["name"] == name)
            .collect()
    };
    for (name, n, place, known) in [
        ("a.txt", 50, "index", true),
        ("b.txt", 51, "index", true),
        ("c.txt", 54, "index", true),
        ("gone.txt", 52, "slack", true),
        ("half gone.txt", 53, "slack", false),
        ("Übersicht 日本.txt", 55, "slack", true),
    ] {
        let ev = of(name);
        assert_eq!(ev.len(), 4, "{name}");
        for (i, (e, letter)) in ev.iter().zip(["...B", "M...", "..C.", ".A.."]).enumerate() {
            let x = &e["ntfs_index"];
            assert_eq!(
                e["time"]["filetime"],
                T + (n * 100 + i as u64) * S,
                "{name}"
            );
            assert_eq!(x["macb"], letter);
            assert_eq!(x["found_in"], place, "{name}");
            assert_eq!(x["parent"], json!({"entry": 40, "sequence": 3}));
            assert_eq!(x["logical_size"], 5);
            if known {
                assert_eq!(x["file"], json!({"entry": n, "sequence": 1}));
            } else {
                assert!(x.get("file").is_none(), "{x}");
            }
        }
    }
    fs::remove_dir_all(&base).unwrap();
}

/// A record of a made-up `$MFT`: `flags` 1 is in use, 2 a folder.
fn mft_record(sequence: u16, flags: u8, attributes: &[Vec<u8>]) -> Vec<u8> {
    let mut b = file_record(sequence, attributes);
    b[0x16] = flags;
    b.resize(1024, 0);
    protect(&mut b, 0x30);
    b
}

/// The `$INDEX_ROOT` of a folder with index blocks.
fn index_top(entries: &[Vec<u8>]) -> Vec<u8> {
    let mut end = vec![0; 24];
    set(&mut end, 8, &[24, 0, 0, 0, 3]);
    let list = [entries.concat(), end].concat();
    let n = (16 + list.len()) as u32;
    let mut v = [0x30u32, 1, 4096, 1, 16, n, n, 1]
        .iter()
        .flat_map(|x| x.to_le_bytes())
        .collect::<Vec<u8>>();
    v.extend(list);
    // the attribute is named, so its value starts eight bytes later
    let mut b = attribute(0x90, &[&[0; 8], &v[..]].concat());
    b[9] = 4;
    set(&mut b, 0x0A, &0x18u16.to_le_bytes());
    set(&mut b, 0x10, &(v.len() as u32).to_le_bytes());
    set(&mut b, 0x14, &0x20u16.to_le_bytes());
    set(&mut b, 0x18, b"$\0I\x003\x000\0");
    b
}

/// The names at the top of a large index are in the folder's `$MFT` record,
/// not in a block: with the `$MFT`, a left-over copy of one is no deleted
/// name, and without it nothing is said about them.
#[test]
fn the_top_of_an_index_is_read_from_the_mft() {
    let base = tmp("ntfs-index-top");
    let (root, folder) = (reference(5, 5), reference(40, 3));
    let mut standard = times(T);
    standard.extend([0; 16]);
    let standard = attribute(0x10, &standard);
    let name = |of, n: &str| attribute(0x30, &file_name(of, n, T));
    let top = index_top(&[
        entry(
            reference(60, 1),
            &file_name(folder, "gone.txt", T + 9000 * S),
        ),
        entry(
            reference(53, 1),
            &file_name(folder, "half gone.txt", T + 5300 * S),
        ),
    ]);
    let mft: Vec<u8> = (0..64)
        .flat_map(|i| match i {
            0 => mft_record(1, 1, &[standard.clone(), name(root, "$MFT")]),
            5 => mft_record(5, 3, &[standard.clone(), name(root, ".")]),
            40 => mft_record(3, 3, &[standard.clone(), name(root, "docs"), top.clone()]),
            _ => mft_record(1, 0, &[]),
        })
        .collect();
    let state = |with: bool| {
        let inp = base.join(format!("in-{with}"));
        put(&inp, "C/docs/$I30", &index());
        if with {
            put(&inp, "C/$MFT", &mft);
        }
        let out = base.join(format!("out-{with}"));
        let o = run(&inp, &out, &[]);
        assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
        let mut got: Vec<(String, Value, Value)> = events(&out, "ntfs_index")
            .into_iter()
            .map(|e| e["ntfs_index"].clone())
            .filter(|x| x["found_in"] == "slack")
            .map(|x| {
                let name = x["name"].as_str().unwrap().to_string();
                (name, x["path"].clone(), x["name_still_listed"].clone())
            })
            .collect();
        got.dedup();
        got
    };
    let is = |n: &str, path: &str, listed: Value| (n.to_string(), json!(path), listed);
    assert_eq!(
        state(true),
        [
            is("gone.txt", "\\docs\\gone.txt", json!(true)),
            is(
                "Übersicht 日本.txt",
                "\\docs\\Übersicht 日本.txt",
                json!(false)
            ),
        ]
    );
    let unknown = |n: &str| is(n, &format!("<unresolved:40-3>\\{n}"), Value::Null);
    assert_eq!(
        state(false),
        ["gone.txt", "half gone.txt", "Übersicht 日本.txt"].map(unknown)
    );
    fs::remove_dir_all(&base).unwrap();
}

/// One log record: operation, undo operation, and their data.
struct Rec<'a> {
    transaction: u32,
    redo: u16,
    undo: u16,
    redo_data: &'a [u8],
    undo_data: &'a [u8],
    /// Offset of the attribute in its record, and of the change in it.
    at: (u16, u16),
    /// The file record changed (1024 bytes each, clusters of 4096).
    record: u64,
}

/// `ForgetTransaction`: the number is free for another transaction.
const FORGET: u16 = 0x1B;
const PAGES: usize = 64;
const DATA: usize = 0x40;

/// The page of the first record: behind the buffer pages of every version.
const FIRST: usize = 40;

/// A log of 64 pages as Windows 7 lays it out: two restart pages, two buffer
/// pages, and the others for records.
fn log_file(recs: &[Rec]) -> Vec<u8> {
    let size = PAGES * PAGE;
    let position_bits = size.trailing_zeros() + 1 - 3;
    let lsn = |at: usize| 5u64 << position_bits | (at / 8) as u64;
    let mut b = vec![0u8; size];
    let (mut at, mut last) = (FIRST * PAGE + DATA, 0);
    let mut previous = std::collections::BTreeMap::new();
    for r in recs {
        let list = 0x28;
        let redo_at = list;
        let undo_at = (redo_at + r.redo_data.len()).next_multiple_of(8);
        let len = (undo_at + r.undo_data.len()).next_multiple_of(8);
        if at % PAGE + 0x30 + len > PAGE {
            at = at.next_multiple_of(PAGE) + DATA;
        }
        let me = lsn(at);
        set(&mut b, at, &me.to_le_bytes());
        let before: u64 = previous.insert(r.transaction, me).unwrap_or(0);
        if r.redo == FORGET {
            previous.remove(&r.transaction);
        }
        set(&mut b, at + 8, &before.to_le_bytes());
        set(&mut b, at + 0x10, &before.to_le_bytes());
        set(&mut b, at + 0x18, &(len as u32).to_le_bytes());
        set(&mut b, at + 0x20, &1u32.to_le_bytes());
        set(&mut b, at + 0x24, &r.transaction.to_le_bytes());
        let c = at + 0x30;
        let short = [
            r.redo,
            r.undo,
            redo_at as u16,
            r.redo_data.len() as u16,
            undo_at as u16,
            r.undo_data.len() as u16,
            0x18,
            1,
            r.at.0,
            r.at.1,
            (r.record % 4) as u16 * 2,
            2,
        ];
        for (i, v) in short.iter().enumerate() {
            set(&mut b, c + 2 * i, &v.to_le_bytes());
        }
        set(&mut b, c + 0x18, &(r.record / 4).to_le_bytes());
        set(&mut b, c + 0x20, &(1000 + r.record / 4).to_le_bytes());
        set(&mut b, c + redo_at, r.redo_data);
        set(&mut b, c + undo_at, r.undo_data);
        let page = at - at % PAGE;
        set(&mut b, page, b"RCRD");
        set(&mut b, page + 8, &me.to_le_bytes());
        set(&mut b, page + 0x10, &[1, 0, 0, 0, 1, 0, 1, 0]);
        set(
            &mut b,
            page + 0x18,
            &((c + len - page) as u16).to_le_bytes(),
        );
        set(&mut b, page + 0x20, &me.to_le_bytes());
        last = me;
        at = c + len;
    }
    for i in 0..PAGES {
        let p = &mut b[i * PAGE..(i + 1) * PAGE];
        match i {
            0 | 1 => {
                set(p, 0, b"RSTR");
                set(p, 0x10, &(PAGE as u32).to_le_bytes());
                set(p, 0x14, &(PAGE as u32).to_le_bytes());
                set(p, 0x18, &0x30u16.to_le_bytes());
                set(p, 0x1A, &[1, 0, 1, 0]);
                let a = 0x30;
                set(p, a, &last.to_le_bytes());
                set(p, a + 8, &[1, 0, 0xFF, 0xFF, 0, 0, 2, 0]);
                set(p, a + 0x10, &(64 - position_bits).to_le_bytes());
                set(p, a + 0x14, &0xE0u16.to_le_bytes());
                set(p, a + 0x16, &0x40u16.to_le_bytes());
                set(p, a + 0x18, &(size as u64).to_le_bytes());
                set(p, a + 0x24, &[0x30, 0, DATA as u8, 0]);
                let c = a + 0x40;
                set(p, c, &lsn(FIRST * PAGE + DATA).to_le_bytes());
                set(p, c + 0x10, &[0xFF; 4]);
                set(p, c + 0x1C, &8u32.to_le_bytes());
                set(p, c + 0x20, b"N\0T\0F\0S\0");
                protect(p, 0x1E);
            }
            _ if p.starts_with(b"RCRD") => protect(p, 0x28),
            _ => p.fill(0xFF),
        }
    }
    b
}

/// A resident attribute.
fn attribute(kind: u32, value: &[u8]) -> Vec<u8> {
    let len = (0x18 + value.len()).next_multiple_of(8);
    let mut b = vec![0; len];
    set(&mut b, 0, &kind.to_le_bytes());
    set(&mut b, 4, &(len as u32).to_le_bytes());
    set(&mut b, 0x10, &(value.len() as u32).to_le_bytes());
    set(&mut b, 0x14, &0x18u16.to_le_bytes());
    set(&mut b, 0x18, value);
    b
}

/// A new file record as the log holds it.
fn file_record(sequence: u16, attributes: &[Vec<u8>]) -> Vec<u8> {
    let mut b = vec![0; 0x38];
    set(&mut b, 0, b"FILE");
    set(&mut b, 4, &[0x30, 0, 3, 0]);
    set(&mut b, 0x10, &sequence.to_le_bytes());
    set(&mut b, 0x12, &[1, 0, 0x38, 0, 1, 0]);
    set(&mut b, 0x1C, &1024u32.to_le_bytes());
    b.extend(attributes.concat());
    b.extend([0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0]);
    let used = b.len() as u32;
    set(&mut b, 0x18, &used.to_le_bytes());
    b
}

fn times(at: u64) -> Vec<u8> {
    (0..4).flat_map(|i| (at + i * S).to_le_bytes()).collect()
}

const OTHERS: usize = 8;

/// Create some files, and one more; rename that one, set its times and delete it.
fn log() -> Vec<u8> {
    let (file, folder) = (reference(64, 2), reference(5, 5));
    let (old, new) = (
        file_name(folder, "draft.txt", T),
        file_name(folder, "final.txt", T),
    );
    let mut standard = times(T);
    standard.extend([0; 16]);
    let created = file_record(2, &[attribute(0x10, &standard), attribute(0x30, &old)]);
    let (old_entry, new_entry) = (entry(file, &old), entry(file, &new));
    let (old_name, new_name) = (attribute(0x30, &old), attribute(0x30, &new));
    let later = times(T + 60 * S);
    let r = |transaction, redo, undo, redo_data, undo_data, at, record| Rec {
        transaction,
        redo,
        undo,
        redo_data,
        undo_data,
        at,
        record,
    };
    let name_at = 0x38 + 0x18 + 0x30;
    let none: &[u8] = &[];
    // other files first, so that the log takes two pages
    let others: Vec<_> = (0..OTHERS)
        .map(|n| {
            let name = file_name(folder, &format!("other {n}.txt"), T - 100 * S);
            file_record(1, &[attribute(0x10, &standard), attribute(0x30, &name)])
        })
        .collect();
    let mut all = Vec::new();
    for (n, record) in others.iter().enumerate() {
        all.push(r(0x18, 0x02, 0x03, record, none, (0, 0), 80 + n as u64));
        all.push(r(0x18, FORGET, 0x01, none, none, (0, 0), 0));
    }
    all.extend([
        r(0x18, 0x02, 0x03, &created, none, (0, 0), 64),
        r(0x18, 0x0E, 0x0F, &old_entry, none, (0x40, 0), 0),
        r(0x18, FORGET, 0x01, none, none, (0, 0), 0),
        r(0x40, 0x0F, 0x0E, none, &old_entry, (0x40, 0), 0),
        r(0x40, 0x06, 0x05, none, &old_name, (name_at, 0), 64),
        r(0x40, 0x05, 0x06, &new_name, none, (name_at, 0), 64),
        r(0x40, 0x0E, 0x0F, &new_entry, none, (0x40, 0), 0),
        r(0x40, FORGET, 0x01, none, none, (0, 0), 0),
        // NTFS leaves out the leading bytes that stay the same: one here
        r(
            0x18,
            0x07,
            0x07,
            &later[1..],
            &standard[1..32],
            (0x38, 0x19),
            64,
        ),
        r(0x18, FORGET, 0x01, none, none, (0, 0), 0),
        r(0x40, 0x0F, 0x0E, none, &new_entry, (0x40, 0), 0),
        r(0x40, 0x03, 0x02, none, none, (0, 0), 64),
        r(0x40, FORGET, 0x01, none, none, (0, 0), 0),
    ]);
    log_file(&all)
}

#[test]
fn changes_are_read_from_the_log() {
    let base = tmp("ntfs-log");
    let inp = base.join("in");
    put(&inp, "C/$LogFile", &log());
    let before = snapshot(&inp);
    let out = base.join("out");
    let o = run(&inp, &out, &[]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(before, snapshot(&inp), "inputs unchanged");
    let m = manifest(&out);
    let f = file(&m, "C/$LogFile");
    assert_eq!(f["disposition"], "parsed_with_events");
    assert_eq!(codes(&out, "C/$LogFile"), Vec::<String>::new());
    let d = &f["details"]["ntfs"];
    assert_eq!(d["transactions"], 4 + OTHERS, "{d}");
    assert_eq!(d["transactions_incomplete"], 0, "{d}");

    let mut ev = events(&out, "ntfs_log");
    ev.sort_by_key(|e| e["locator"]["lsn"].as_u64());
    assert!(ev
        .drain(..OTHERS)
        .all(|e| e["ntfs_log"]["operation"] == "file_created"));
    let got: Vec<_> = ev
        .iter()
        .map(|e| {
            let x = &e["ntfs_log"];
            let s = |v: &Value| v.as_str().unwrap_or("").to_string();
            assert_eq!(x["file"], json!({"entry": 64, "sequence": 2}), "{x}");
            (
                s(&x["operation"]),
                s(&x["name"]),
                s(&x["old_name"]),
                e["time"]["status"] == "valid",
            )
        })
        .collect();
    let want = [
        ("file_created", "draft.txt", "", true),
        // no USN record and no new times say when
        ("file_renamed", "final.txt", "draft.txt", false),
        ("times_changed", "final.txt", "", true),
        ("file_deleted", "final.txt", "", false),
    ];
    assert_eq!(
        got,
        want.map(|(a, b, c, d)| (a.into(), b.into(), c.into(), d))
    );
    let t = &ev[2]["ntfs_log"];
    assert_eq!(ev[2]["time"]["filetime"], T + 62 * S);
    assert_ne!(t["times"]["created"], t["old_times"]["created"]);
    assert!(
        ev[2]["notes"].to_string().contains("lowest 1 byte"),
        "{}",
        ev[2]
    );
    // a change without a time says between which ones it was made
    let between = ev[1]["ntfs_log"]["between"].as_array().unwrap();
    assert_eq!(between.len(), 2);
    assert!(between.iter().all(Value::is_string), "{between:?}");
    fs::remove_dir_all(&base).unwrap();
}

/// When a full index block is split, one entry moves up in the index: that
/// changes no file. Taking back the creation of a file deletes none.
#[test]
fn work_inside_ntfs_is_not_taken_for_a_change() {
    let base = tmp("ntfs-log-inside");
    let inp = base.join("in");
    let folder = reference(5, 5);
    let key = |n: &str| file_name(folder, n, T);
    let mut standard = times(T);
    standard.extend([0; 16]);
    let created = file_record(
        1,
        &[attribute(0x10, &standard), attribute(0x30, &key("new.txt"))],
    );
    let added = entry(reference(65, 1), &key("new.txt"));
    // with the number of the block below it
    let mut moved = entry(reference(64, 2), &key("old.txt"));
    moved.extend(3u64.to_le_bytes());
    let len = moved.len() as u8;
    moved[8] = len;
    moved[12] = 1;
    let r = |redo, undo, redo_data, at, record| Rec {
        transaction: 0x18,
        redo,
        undo,
        redo_data,
        undo_data: &[],
        at,
        record,
    };
    let none: &[u8] = &[];
    put(
        &inp,
        "C/$LogFile",
        &log_file(&[
            r(0x00, 0x03, none, (0, 0), 65),
            r(0x0E, 0x0F, &added, (0x40, 0), 0),
            r(0x0E, 0x0F, &moved, (0x40, 0), 0),
            r(0x02, 0x00, &created, (0, 0), 65),
            r(FORGET, 0x01, none, (0, 0), 0),
            r(0x00, 0x03, none, (0, 0), 66),
            r(0x03, 0x01, none, (0, 0), 66),
            r(FORGET, 0x01, none, (0, 0), 0),
        ]),
    );
    let out = base.join("out");
    let o = run(&inp, &out, &[]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    let got: Vec<_> = events(&out, "ntfs_log")
        .iter()
        .map(|e| {
            let x = &e["ntfs_log"];
            (x["operation"].clone(), x["name"].clone())
        })
        .collect();
    assert_eq!(
        got,
        [
            (json!("file_created"), json!("new.txt")),
            (json!("index_entry_moved"), json!("old.txt")),
        ]
    );
    fs::remove_dir_all(&base).unwrap();
}

/// Cut off, empty, overwritten and half-written files say so, and do not
/// keep the healthy ones from being read.
#[test]
fn damage_is_said_where_it_is() {
    let base = tmp("ntfs-damage");
    let inp = base.join("in");
    let (i, l) = (index(), log());
    put(&inp, "ok/$I30", &i);
    put(&inp, "ok/$LogFile", &l);
    put(&inp, "empty/$I30", b"");
    put(&inp, "empty/$LogFile", b"");
    put(&inp, "zeros/$I30", &[0; 8192]);
    put(&inp, "zeros/$LogFile", &vec![0; 65536]);
    put(&inp, "cut/$I30", &i[..PAGE + 700]);
    put(&inp, "cut/$LogFile", &l[..(FIRST + 1) * PAGE + 900]);
    // the last sector of the first block is from another write
    let mut b = i.clone();
    set(&mut b, PAGE - 2, &[9, 9]);
    put(&inp, "torn/$I30", &b);
    let mut b = l.clone();
    set(&mut b, (FIRST + 2) * PAGE - 2, &[9, 9]);
    put(&inp, "torn/$LogFile", &b);
    // both restart pages gone
    let mut b = l.clone();
    b[..2 * PAGE].fill(0);
    put(&inp, "restart/$LogFile", &b);
    let mut b = i.clone();
    b[..64].fill(0xAA);
    put(&inp, "head/$I30", &b);
    let out = base.join("out");
    let o = run(&inp, &out, &[]);
    assert_eq!(code(&o), 3, "{}", String::from_utf8_lossy(&o.stderr));
    let m = manifest(&out);
    assert_eq!(m["verification"]["readback"], "passed");
    let got: Vec<_> = m["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            let rel = f["relative_path"].as_str().unwrap();
            format!(
                "{rel} {} {} {:?}",
                f["disposition"].as_str().unwrap(),
                f["events"],
                codes(&out, rel)
            )
        })
        .collect();
    let want = [
        r#"cut/$I30 partial 24 ["i30.partial_block"]"#,
        r#"cut/$LogFile partial 9 ["logfile.partial_page"]"#,
        r#"empty/$I30 failed 0 ["i30.not_an_index"]"#,
        r#"empty/$LogFile failed 0 ["logfile.not_a_log"]"#,
        r#"head/$I30 partial 28 ["i30.block_unreadable"]"#,
        r#"ok/$I30 parsed_with_events 24 []"#,
        r#"ok/$LogFile parsed_with_events 12 []"#,
        r#"restart/$LogFile partial 12 ["logfile.no_restart_page", "logfile.restart_page_unreadable"]"#,
        r#"torn/$I30 parsed_with_events 24 ["i30.block_torn"]"#,
        r#"torn/$LogFile partial 9 ["logfile.page_torn"]"#,
        r#"zeros/$I30 failed 0 ["i30.not_an_index"]"#,
        r#"zeros/$LogFile failed 0 ["logfile.not_a_log", "logfile.no_restart_page", "logfile.restart_page_unreadable"]"#,
    ];
    assert_eq!(got, want);
    fs::remove_dir_all(&base).unwrap();
}

/// Random damage is never a crash and never stops the run.
#[test]
fn random_damage_never_panics() {
    let base = tmp("ntfs-fuzz");
    let inp = base.join("in");
    let mut x: u64 = 0x2545_F491_4F6C_DD1D;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    for (name, good) in [("$I30", index()), ("$LogFile", log())] {
        // the bytes that hold something
        let used: Vec<usize> = (0..good.len())
            .filter(|&i| !matches!(good[i], 0 | 0xFF))
            .collect();
        for i in 0..60 {
            let mut b = good.clone();
            for _ in 0..1 + i {
                let at = used[(next() % used.len() as u64) as usize];
                b[at] = next() as u8;
            }
            if i % 5 == 0 {
                b.truncate((next() % b.len() as u64) as usize);
            }
            put(&inp, &format!("{i:02}/{name}"), &b);
        }
    }
    let out = base.join("out");
    let o = run(&inp, &out, &[]);
    assert!(
        [0, 3].contains(&code(&o)),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let m = manifest(&out);
    assert_eq!(m["verification"]["readback"], "passed");
    let errs = fs::read_to_string(out.join("errors.jsonl")).unwrap();
    assert!(!errs.contains("panic"), "{errs}");
    // the damage is small: something is still read from most of them
    let read = m["files"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["events"].as_u64() > Some(0))
        .count();
    assert!(read > 90, "{read} of 120");
    fs::remove_dir_all(&base).unwrap();
}

/// The same output from a folder and a ZIP file, with one worker and eight.
#[test]
fn the_output_does_not_depend_on_how_it_is_read() {
    let base = tmp("ntfs-same");
    let inp = base.join("in");
    let mft = fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/mft/synth.MFT"))
        .unwrap();
    let all = [
        ("C/$MFT", mft),
        ("C/$LogFile", log()),
        ("C/docs/$I30", index()),
    ];
    let mut entries = Vec::new();
    for (rel, data) in &all {
        put(&inp, rel, data);
        entries.push(zipw::Entry::new(rel, data));
    }
    let zip = base.join("in.zip");
    fs::write(&zip, zipw::build(&entries)).unwrap();
    let mut outs = Vec::new();
    for (n, (from, workers)) in [(&inp, "1"), (&inp, "8"), (&zip, "1"), (&zip, "8")]
        .into_iter()
        .enumerate()
    {
        let out = base.join(format!("out{n}"));
        let o = run(
            from,
            &out,
            &["--workers", workers, "--evidence-instance", "same"],
        );
        assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
        outs.push(fs::read_to_string(out.join("timeline.jsonl")).unwrap());
    }
    assert!(outs[0].contains("\"ntfs_log\"") && outs[0].contains("\"ntfs_index\""));
    assert_eq!(outs[0], outs[1]);
    assert_eq!(outs[2], outs[3]);
    assert_eq!(outs[0], outs[2]);
    fs::remove_dir_all(&base).unwrap();
}
