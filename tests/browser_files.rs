//! The other files of a browser profile (docs/browser-profile.md) on made-up
//! input: saved logins, session files, Preferences and the caches, whole, cut
//! short and with bytes changed. Public samples: tests/browser_files_samples.rs;
//! real profiles and other programs: tools/browser-eval.

mod common;
use common::*;
use rusqlite::Connection;
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};

const CHROME: &str = "06_Browser/ann/Chrome/Default";
const FIREFOX: &str = "06_Browser/ann/Firefox/x.default";
/// 2024-09-05T08:53:20Z, in microseconds since 1601 and milliseconds since 1970
const T: i64 = 13_370_000_000_000_000;
const MS: i64 = 1_725_526_400_000;
const TIME: &str = "2024-09-05T08:53:20.0000000Z";

fn put(root: &Path, rel: &str, data: impl AsRef<[u8]>) {
    let p = root.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, data).unwrap();
}

fn read(name: &str, make: impl Fn(&Path)) -> (PathBuf, i32) {
    let t = tmp(name);
    let input = t.join("in");
    fs::create_dir_all(&input).unwrap();
    make(&input);
    let before = snapshot(&input);
    let out = t.join("out");
    let o = run(&input, &out, &["--bodyfile"]);
    assert_eq!(snapshot(&input), before, "inputs changed");
    (out, code(&o))
}

fn events(out: &Path) -> Vec<Value> {
    lines(&out.join("timeline.jsonl"))
}

fn codes(out: &Path) -> Vec<(String, String)> {
    let mut v: Vec<_> = lines(&out.join("errors.jsonl"))
        .iter()
        .map(|e| {
            let s = |v: &Value| v.as_str().unwrap().rsplit('/').next().unwrap().to_string();
            (s(&e["source"]["relative_path"]), s(&e["code"]))
        })
        .collect();
    v.sort();
    v
}

/// `base::Pickle`: every value at a 4-byte boundary, the length first.
#[derive(Default)]
struct Pickle(Vec<u8>);

impl Pickle {
    fn raw(mut self, b: &[u8]) -> Self {
        self.0.extend(b);
        self.0.resize(self.0.len().next_multiple_of(4), 0);
        self
    }
    fn int(self, v: u32) -> Self {
        self.raw(&v.to_le_bytes())
    }
    fn time(self, v: i64) -> Self {
        self.raw(&v.to_le_bytes())
    }
    fn text(self, s: &str) -> Self {
        self.int(s.len() as u32).raw(s.as_bytes())
    }
    fn text16(self, s: &str) -> Self {
        let u: Vec<u8> = s.encode_utf16().flat_map(u16::to_le_bytes).collect();
        self.int(u.len() as u32 / 2).raw(&u)
    }
    fn done(self) -> Vec<u8> {
        [&(self.0.len() as u32).to_le_bytes()[..], &self.0].concat()
    }
}

fn command(id: u8, body: &[u8]) -> Vec<u8> {
    let mut v = (body.len() as u16 + 1).to_le_bytes().to_vec();
    v.push(id);
    v.extend(body);
    v
}

fn session() -> Vec<u8> {
    let page = |index, url, title, t| {
        Pickle::default()
            .int(5)
            .int(index)
            .text(url)
            .text16(title)
            .text("")
            .int(1)
            .int(0)
            .text("https://from.example/")
            .int(0)
            .text(url)
            .int(0)
            .time(t)
            .text16("")
            .int(200)
            .done()
    };
    let mut closed = 5u32.to_le_bytes().to_vec();
    closed.extend([0; 4]);
    closed.extend((T + 2_000_000).to_le_bytes());
    [
        b"SNSS\x03\0\0\0".to_vec(),
        command(6, &page(0, "https://a.example/", "Eins \u{e4}", T)),
        command(6, &page(1, "https://b.example/", "Two", T + 1_000_000)),
        command(7, &[5, 0, 0, 0, 1, 0, 0, 0]),
        command(16, &closed),
    ]
    .concat()
}

fn response(status: &str) -> Vec<u8> {
    Pickle::default()
        .int(3)
        .time(T - 10)
        .time(T)
        .text(&format!("{status}\0content-type:text/html\0\0"))
        .done()
}

/// A simple cache's `<hash>_0`: header, key, body, end, response, end.
fn simple(url: &str, body: &[u8]) -> Vec<u8> {
    let head = response("HTTP/1.1 200 OK");
    let end = |size: usize| {
        let mut v = 0xf4fa_6f45_970d_41d8_u64.to_le_bytes().to_vec();
        v.extend([0; 8]);
        v.extend((size as u32).to_le_bytes());
        v.extend([0; 4]);
        v
    };
    let mut v = 0xfcfb_6d1b_a772_5c30_u64.to_le_bytes().to_vec();
    v.extend(5u32.to_le_bytes());
    v.extend((url.len() as u32).to_le_bytes());
    v.extend([0; 8]);
    [
        v,
        url.as_bytes().to_vec(),
        body.to_vec(),
        end(body.len()),
        head.clone(),
        end(head.len()),
    ]
    .concat()
}

/// A cache2 entry: body, hashes, header, key, elements, the body's length.
fn cache2(url: &str, body: &[u8]) -> Vec<u8> {
    let key = format!(":{url}");
    let seconds = (MS / 1000) as u32;
    let mut v = body.to_vec();
    v.extend([0; 6]);
    for n in [3, 2, seconds, seconds, 0, u32::MAX, key.len() as u32, 0] {
        v.extend(n.to_be_bytes());
    }
    v.extend(key.as_bytes());
    v.push(0);
    v.extend(b"request-method\0GET\0response-head\0HTTP/1.1 200 OK\r\nServer: x\r\n\0");
    v.extend((body.len() as u32).to_be_bytes());
    v
}

/// One entry in `data_1`, its rankings node in `data_0`.
fn block_cache(root: &Path, dir: &str) {
    let mut index = vec![0; 368 + 4 * 4];
    index[..4].copy_from_slice(&0xc103_cac3_u32.to_le_bytes());
    index[4..8].copy_from_slice(&0x30000_u32.to_le_bytes());
    index[8..12].copy_from_slice(&1u32.to_le_bytes());
    index[28..32].copy_from_slice(&4u32.to_le_bytes());
    index[372..376].copy_from_slice(&0xa001_0002_u32.to_le_bytes());
    put(root, &format!("{dir}/index"), index);
    let block = |size: usize, at: usize, body: &[u8]| {
        let mut v = vec![0; 8192 + size * 4];
        v[..4].copy_from_slice(&0xc104_cac3_u32.to_le_bytes());
        v[8192 + at * size..][..body.len()].copy_from_slice(body);
        v
    };
    let (head, url) = (response("HTTP/1.1 404 Not Found"), "https://c.example/");
    let mut entry = vec![0; 256];
    let mut word = |at: usize, v: u32| entry[at..at + 4].copy_from_slice(&v.to_le_bytes());
    word(8, 0x9000_0001);
    word(24, T as u32);
    word(28, (T >> 32) as u32);
    word(32, url.len() as u32);
    word(40, head.len() as u32);
    word(56, 0xa001_0003);
    entry[96..96 + url.len()].copy_from_slice(url.as_bytes());
    let mut data_1 = block(256, 2, &entry);
    data_1[8192 + 3 * 256..][..head.len()].copy_from_slice(&head);
    put(root, &format!("{dir}/data_1"), data_1);
    put(
        root,
        &format!("{dir}/data_0"),
        block(36, 1, &(T + 5_000_000).to_le_bytes()),
    );
}

fn preferences() -> Vec<u8> {
    json!({
        "profile": {"creation_time": T.to_string(), "name": "Ann",
            "content_settings": {"exceptions": {"notifications": {"https://a.example:443,*":
                {"last_modified": (T + 1).to_string(), "setting": 1}}}}},
        "extensions": {"settings": {"abcdefghijklmnopabcdefghijklmnop": {
            "first_install_time": T.to_string(), "last_update_time": T.to_string(),
            "location": 4, "path": "C:\\x", "manifest": {"name": "Fcat", "version": "1.2"}}}},
    })
    .to_string()
    .into_bytes()
}

/// Every file whole.
fn all(root: &Path) {
    put(root, &format!("{CHROME}/Preferences"), preferences());
    put(root, &format!("{CHROME}/Sessions/Session_1"), session());
    put(
        root,
        &format!("{CHROME}/Cache/Cache_Data/00aa11bb22cc33dd_0"),
        simple("https://s.example/", b"the body"),
    );
    block_cache(root, "06_Browser/ann/Edge/Default/Cache/Cache_Data");
    put(
        root,
        &format!("{FIREFOX}/cache2/entries/{}", "A1".repeat(20)),
        cache2("https://f.example/", b"the body"),
    );
}

#[test]
fn every_kind_of_file() {
    let (out, c) = read("browser-files", all);
    assert_eq!((c, codes(&out)), (0, vec![]));
    let mut got: Vec<_> = events(&out)
        .iter()
        .map(|e| {
            let a = e["source"]["artifact"].as_str().unwrap();
            let b = &e[a];
            assert_eq!(b["profile"]["user"], "ann");
            let what = ["url", "id", "site", "profile_name"]
                .iter()
                .find_map(|k| b[*k].as_str())
                .unwrap_or("");
            format!(
                "{} {a} {} {what} {}",
                e["time"]["value"].as_str().unwrap(),
                b["kind"].as_str().unwrap(),
                b["status"]
            )
        })
        .collect();
    got.sort();
    let want = [
        "2024-09-05T08:53:20.0000000Z chromium_cache cache_entry_created https://c.example/ 404",
        "2024-09-05T08:53:20.0000000Z chromium_cache cache_response https://c.example/ 404",
        "2024-09-05T08:53:20.0000000Z chromium_cache cache_response https://s.example/ 200",
        "2024-09-05T08:53:20.0000000Z chromium_preferences extension_installed  null",
        "2024-09-05T08:53:20.0000000Z chromium_preferences extension_updated  null",
        "2024-09-05T08:53:20.0000000Z chromium_preferences profile_created Ann null",
        "2024-09-05T08:53:20.0000000Z chromium_sessions page_opened https://a.example/ 200",
        "2024-09-05T08:53:20.0000000Z firefox_cache cache_entry_fetched https://f.example/ 200",
        "2024-09-05T08:53:20.0000000Z firefox_cache cache_entry_modified https://f.example/ 200",
        "2024-09-05T08:53:20.0000010Z chromium_preferences site_permission_set https://a.example:443 null",
        "2024-09-05T08:53:21.0000000Z chromium_sessions page_opened https://b.example/ 200",
        "2024-09-05T08:53:22.0000000Z chromium_sessions tab_closed https://b.example/ null",
        "2024-09-05T08:53:25.0000000Z chromium_cache cache_entry_used https://c.example/ 404",
    ];
    assert_eq!(got, want);
}

#[test]
fn a_saved_password_stays_out_of_every_output() {
    let (out, c) = read("browser-logins", |root| {
        let p = root.join(format!("{CHROME}/Login Data"));
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        let c = Connection::open(&p).unwrap();
        c.execute_batch(&format!(
            "CREATE TABLE logins(id INTEGER PRIMARY KEY, origin_url TEXT, username_value TEXT, password_value BLOB,
               signon_realm TEXT, date_created INTEGER, date_last_used INTEGER, date_password_modified INTEGER);
             INSERT INTO logins VALUES(1,'https://a.example/','ann',CAST('SECRET-ONE' AS BLOB),'https://a.example/',{T},0,{T});"
        ))
        .unwrap();
        c.close().unwrap();
        put(
            root,
            &format!("{FIREFOX}/logins.json"),
            json!({"nextId": 2, "logins": [{"id": 1, "hostname": "https://b.example", "httpRealm": null,
                "formSubmitURL": "", "usernameField": "", "passwordField": "", "encryptedUsername": "SECRET-TWO",
                "encryptedPassword": "SECRET-THREE", "guid": "{x}", "encType": 1, "timeCreated": MS,
                "timeLastUsed": MS, "timePasswordChanged": MS, "timesUsed": 3}]})
            .to_string(),
        );
    });
    assert_eq!((c, codes(&out)), (0, vec![]));
    let e = events(&out);
    assert_eq!(e.len(), 5);
    assert!(e.iter().all(|e| e["time"]["value"] == TIME));
    let mut files = 0;
    for p in fs::read_dir(&out).unwrap().map(|p| p.unwrap().path()) {
        if p.is_file() {
            let data = String::from_utf8_lossy(&fs::read(&p).unwrap()).into_owned();
            assert!(!data.contains("SECRET-"), "{}", p.display());
            files += 1;
        }
    }
    assert!(files >= 5);
}

#[test]
fn files_cut_short_say_so() {
    let cut = |b: Vec<u8>, n: usize| b[..b.len() - n].to_vec();
    let entries = format!("{FIREFOX}/cache2/entries");
    let edge = "06_Browser/ann/Edge/Default/Cache/Cache_Data";
    let (out, c) = read("browser-files-cut", |root| {
        put(
            root,
            &format!("{CHROME}/Preferences"),
            cut(preferences(), 9),
        );
        put(
            root,
            &format!("{CHROME}/Sessions/Session_1"),
            cut(session(), 3),
        );
        let mut old = session();
        old[4] = 9;
        put(root, &format!("{CHROME}/Sessions/Session_2"), old);
        let d = format!("{CHROME}/Cache/Cache_Data");
        put(
            root,
            &format!("{d}/00aa11bb22cc33dd_0"),
            cut(simple("https://s.example/", b"x"), 5),
        );
        put(
            root,
            &format!("{d}/00aa11bb22cc33de_0"),
            &simple("https://s.example/", b"x")[..30],
        );
        block_cache(root, edge);
        put(root, &format!("{edge}/data_1"), "nothing of the kind");
        put(
            root,
            &format!("{entries}/{}", "B2".repeat(20)),
            cut(cache2("https://f.example/", b""), 4),
        );
        put(
            root,
            &format!("{FIREFOX}/sessionstore.jsonlz4"),
            b"mozLz40\0\x40\0\0\0\xf0",
        );
    });
    assert_eq!(c, 3);
    let got = codes(&out);
    let got: Vec<_> = got.iter().map(|(f, c)| (f.as_str(), c.as_str())).collect();
    let want = [
        ("00aa11bb22cc33dd_0", "cache.entry_incomplete"),
        ("00aa11bb22cc33de_0", "cache.entry_unreadable"),
        ("Preferences", "browser.json"),
        ("Session_1", "browser.session_truncated"),
        ("Session_2", "browser.session_version"),
        ("index", "cache.data_file"),
        ("index", "cache.entry_count"),
        ("index", "cache.entry_unreadable"),
        ("sessionstore.jsonlz4", "browser.json"),
    ];
    assert_eq!(got, want);
    let m = manifest(&out);
    for (rel, want) in [
        (format!("{CHROME}/Preferences"), "failed"),
        (format!("{CHROME}/Sessions/Session_1"), "parsed_with_events"),
        (format!("{edge}/index"), "failed"),
        (format!("{edge}/data_0"), "parsed_no_events"),
        (format!("{edge}/data_1"), "unsupported"),
        (format!("{entries}/{}", "B2".repeat(20)), "unsupported"),
    ] {
        assert_eq!(disposition_of(&m, &rel), want, "{rel}");
    }
}

/// Any byte may be wrong: the run ends in order, every file has a verdict and
/// the outputs are read back.
#[test]
fn changed_bytes_never_stop_a_run() {
    let (out, c) = read("browser-files-changed", |root| {
        let whole = root.join("whole");
        all(&whole);
        let files: Vec<_> = snapshot(&whole).into_keys().collect();
        let mut n = 0x2545_f491_4f6c_dd1d_u64;
        let mut random = |below: usize| {
            n ^= n << 13;
            n ^= n >> 7;
            n ^= n << 17;
            (n % below as u64) as usize
        };
        for round in 0..60 {
            for rel in &files {
                let mut b = fs::read(whole.join(rel)).unwrap();
                for _ in 0..1 + round % 4 {
                    // the block files are mostly empty: change what is there
                    let mut at = random(b.len());
                    while b[at] == 0 && random(20) != 0 {
                        at = random(b.len());
                    }
                    b[at] = random(256) as u8;
                }
                if round % 3 == 0 {
                    b.truncate(random(b.len()));
                }
                put(root, &format!("r{round}/{rel}"), b);
            }
        }
    });
    assert!(c == 0 || c == 3, "{c}");
    let m = manifest(&out);
    assert_eq!(m["status"], "complete");
    assert_eq!(m["verification"]["readback"], "passed");
    assert_eq!(m["totals"]["by_disposition"]["not_run"], 0);
}
