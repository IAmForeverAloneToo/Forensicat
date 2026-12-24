//! Linux login records and text logs on small inputs written here: whose
//! time zone and year a log gets, times that stay unknown, damage, files
//! that only have the name, rotated and compressed logs, the two databases
//! and the exports. The comparisons with the programs that own the formats
//! are tools/linux-eval.

mod common;
use common::*;
use forensicat_core::manifest::{FORMAT, FORMAT_VERSION};
use forensicat_core::verify;
use forensicat_core::writer::{Codec, CollectionWriter};
use rusqlite::Connection;
use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

const BERLIN: &[u8] = include_bytes!("fixtures/linux/Europe_Berlin.tzif");

fn put(root: &Path, rel: &str, data: impl AsRef<[u8]>) {
    let p = root.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, data).unwrap();
}

/// gzip with the time the file it was made from was last written.
fn gz(data: &[u8], mtime: u32) -> Vec<u8> {
    let mut w = flate2::GzBuilder::new()
        .mtime(mtime)
        .write(Vec::new(), flate2::Compression::default());
    w.write_all(data).unwrap();
    w.finish().unwrap()
}

/// A 384-byte utmp record as glibc writes it on x86-64.
fn utmp(ty: i16, pid: i32, line: &str, user: &str, host: &str, sec: u32) -> Vec<u8> {
    let mut b = vec![0u8; 384];
    b[..2].copy_from_slice(&ty.to_le_bytes());
    b[4..8].copy_from_slice(&pid.to_le_bytes());
    b[8..8 + line.len()].copy_from_slice(line.as_bytes());
    b[44..44 + user.len()].copy_from_slice(user.as_bytes());
    b[76..76 + host.len()].copy_from_slice(host.as_bytes());
    b[340..344].copy_from_slice(&sec.to_le_bytes());
    b
}

fn events(out: &Path, rel: &str) -> Vec<Value> {
    let mut v: Vec<Value> = lines(&out.join("timeline.jsonl"))
        .into_iter()
        .filter(|e| e["source"]["relative_path"] == rel)
        .collect();
    v.sort_by_key(|e| e["locator"]["item"].as_u64());
    v
}

fn file<'a>(m: &'a Value, rel: &str) -> &'a Value {
    m["files"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["relative_path"] == rel)
        .unwrap_or_else(|| panic!("{rel} not in manifest"))
}

fn times(e: &[Value]) -> Vec<String> {
    e.iter()
        .map(|e| match e["time"]["value"].as_str() {
            Some(v) => v[..19].to_string(),
            None => format!(
                "{} {}",
                e["time"]["status"].as_str().unwrap(),
                e["time"]["local"]["wall_clock"].as_str().unwrap_or("-")
            ),
        })
        .collect()
}

#[test]
fn each_systems_logs_get_its_own_zone_and_only_evidence_gives_a_year() {
    let root = tmp("linux-zones");
    let inp = root.join("in");
    let log = "Dec 31 23:59:58 a sshd[7]: Accepted password for al from 10.0.0.5 port 4022 ssh2\n\
               Jan  1 00:00:01 a CRON[8]: (root) CMD (/bin/true)\n\
               Jul  1 12:00:00 a app: caf\u{e9}\n";
    // written 2024-07-01T10:00:00Z: the last line is of 2024, the first of 2023
    put(
        &inp,
        "berlin/var/log/auth.log.1.gz",
        gz(log.as_bytes(), 1_719_828_000),
    );
    put(&inp, "berlin/etc/localtime", BERLIN);
    put(&inp, "berlin/var/log/syslog", log);
    put(&inp, "tokyo/etc/timezone", "Asia/Tokyo\n");
    put(&inp, "tokyo/var/log/syslog-20240701", log);
    put(&inp, "elsewhere/syslog-20240701", log);
    let out = root.join("out");
    let before = snapshot(&inp);
    let o = run(&inp, &out, &[]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(snapshot(&inp), before, "inputs changed");

    let a = events(&out, "berlin/var/log/auth.log.1.gz");
    assert_eq!(
        times(&a),
        [
            "2023-12-31T22:59:58",
            "2023-12-31T23:00:01",
            "2024-07-01T10:00:00"
        ]
    );
    assert_eq!(a[0]["linux_syslog"]["kind"], "ssh_login_accepted");
    assert_eq!(a[0]["linux_syslog"]["parsed"]["source_ip"], "10.0.0.5");
    assert_eq!(a[1]["linux_syslog"]["parsed"]["command"], "/bin/true");
    // the offset is into what the gzip file holds
    assert_eq!(a[1]["locator"]["decompressed_offset"], 81);
    assert!(a[0]["notes"][0]
        .as_str()
        .unwrap()
        .contains("2023 comes from the time in the file's gzip header"));

    // no evidence of the year: neither the folder's file time nor today
    assert_eq!(
        times(&events(&out, "berlin/var/log/syslog")),
        [
            "local --12-31T23:59:58",
            "local --01-01T00:00:01",
            "local --07-01T12:00:00"
        ]
    );
    assert_eq!(
        times(&events(&out, "tokyo/var/log/syslog-20240701")),
        [
            "2023-12-31T14:59:58",
            "2023-12-31T15:00:01",
            "2024-07-01T03:00:00"
        ]
    );
    // a year and no zone: the local time stands, not converted
    let e = events(&out, "elsewhere/syslog-20240701");
    assert_eq!(times(&e)[0], "local 2023-12-31T23:59:58.0000000");
    assert!(e[0]["time"]["reason"]
        .as_str()
        .unwrap()
        .contains("no time zone file"));

    let m = manifest(&out);
    let s = m["linux_systems"].as_array().unwrap();
    assert_eq!(s.len(), 2);
    assert_eq!(s[1]["time_zone"], "Asia/Tokyo");
    let r = fs::read_to_string(out.join("report.md")).unwrap();
    assert!(r.contains("## Linux systems"), "{r}");
    assert!(r.contains("Asia/Tokyo, from `tokyo/etc/timezone`"), "{r}");
    // a time that is not UTC is in no export row that says it is
    let l2t = fs::read_to_string(out.join("timeline.l2t.csv")).unwrap();
    assert_eq!(
        l2t.lines()
            .filter(|l| l.contains("berlin/var/log/syslog,"))
            .count(),
        0
    );
}

#[test]
fn sessions_failed_logins_and_blanked_records() {
    let root = tmp("linux-utmp");
    let inp = root.join("in");
    let t = 1_700_000_000;
    let mut w = Vec::new();
    w.extend(utmp(2, 0, "~", "reboot", "6.8.0", t));
    w.extend(utmp(7, 300, "pts/0", "al", "10.0.0.5", t + 10));
    w.extend(vec![0; 384]);
    w.extend(utmp(7, 301, "pts/1", "bo", "", t + 20));
    w.extend(utmp(8, 300, "pts/0", "", "", t + 30));
    w.extend(utmp(1, 0, "~", "shutdown", "6.8.0", t + 40));
    put(&inp, "var/log/wtmp", &w);
    put(&inp, "var/log/wtmp.1", &w[..384 * 2 + 100]);
    put(
        &inp,
        "var/log/btmp",
        utmp(6, 9, "ssh:notty", "admin", "10.0.0.6", t),
    );
    put(
        &inp,
        "copied-under-another-name.bin",
        utmp(7, 1, "pts/0", "al", "", t),
    );
    put(&inp, "blanked/wtmp", vec![0; 384 * 3]);
    let out = root.join("out");
    let o = run(&inp, &out, &[]);
    // the cut wtmp.1
    assert_eq!(code(&o), 3, "{}", String::from_utf8_lossy(&o.stderr));
    let e = events(&out, "var/log/wtmp");
    let kinds: Vec<_> = e
        .iter()
        .map(|e| e["linux_login_records"]["kind"].as_str().unwrap())
        .collect();
    assert_eq!(kinds, ["boot", "login", "login", "logout", "shutdown"]);
    let end = |i: usize| &e[i]["linux_login_records"]["session_end"];
    assert_eq!(end(1)["how"], "logout");
    assert_eq!(end(1)["time"], "2023-11-14T22:13:50.0000000Z");
    assert_eq!(end(1)["record"], 4);
    assert_eq!(end(2)["how"], "shutdown");
    // a record's number and place count the blanked one
    assert_eq!(e[2]["locator"]["record"], 3);
    assert_eq!(e[2]["locator"]["file_offset"], 384 * 3);
    let m = manifest(&out);
    assert_eq!(file(&m, "var/log/wtmp")["warnings"], 1);
    assert_eq!(disposition_of(&m, "var/log/wtmp.1"), "partial");
    assert_eq!(events(&out, "var/log/wtmp.1").len(), 2);
    let b = events(&out, "var/log/btmp");
    assert_eq!(b[0]["linux_login_records"]["kind"], "failed_login");
    assert_eq!(events(&out, "copied-under-another-name.bin").len(), 1);
    // a wtmp that is nothing but zeros is reported, not passed over
    assert_eq!(disposition_of(&m, "blanked/wtmp"), "parsed_no_events");
    let blanked = file(&m, "blanked/wtmp");
    assert_eq!(
        (&blanked["events"], &blanked["warnings"]),
        (&0.into(), &1.into())
    );
    let codes: Vec<_> = lines(&out.join("errors.jsonl"))
        .iter()
        .map(|e| e["code"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        codes.iter().filter(|c| *c == "utmp.zeroed_records").count(),
        2
    );
    assert_eq!(
        codes.iter().filter(|c| *c == "utmp.partial_record").count(),
        1
    );
}

#[test]
fn damage_and_files_that_only_have_the_name() {
    let root = tmp("linux-damage");
    let inp = root.join("in");
    let line = |i: u32| {
        format!(
            "2024-05-01T10:{:02}:{:02}+02:00 h app[1]: n{i}\n",
            i / 60 % 60,
            i % 60
        )
    };
    let text: String = (0..3000).map(line).collect();
    let whole = gz(text.as_bytes(), 1);
    put(&inp, "cut.log.gz", &whole[..whole.len() / 2]);
    let mut flipped = whole.clone();
    let at = flipped.len() / 2;
    flipped[at] ^= 0xFF;
    put(&inp, "flipped/syslog.2.gz", flipped);
    put(
        &inp,
        "var/log/wtmp",
        b"not a login record at all, only words\n",
    );
    put(&inp, "var/log/lastlog", vec![0xFF; 292 * 3]);
    put(&inp, "var/log/btmp", b"");
    put(&inp, "var/log/syslog", b"");
    put(&inp, "var/log/messages.3.bz2", b"BZh91AY&SY");
    put(&inp, "notes.txt", b"Jan is a month\nand this is prose\n");
    // bytes that are not UTF-8, zero bytes and a very long line
    let mut odd =
        b"2024-05-01T10:00:00Z h app: caf\xE9\n\0\0\0\0\n2024-05-01T10:00:01Z h app: ".to_vec();
    odd.extend(vec![b'x'; 5 << 20]);
    odd.extend(b"\n2024-05-01T10:00:02Z h app: after\n");
    put(&inp, "odd/syslog", odd);
    let out = root.join("out");
    let o = run(&inp, &out, &[]);
    assert_eq!(code(&o), 3, "{}", String::from_utf8_lossy(&o.stderr));
    let m = manifest(&out);
    // what was read before the damage stands, and the file is not "fine"
    for rel in ["cut.log.gz", "flipped/syslog.2.gz"] {
        assert_eq!(disposition_of(&m, rel), "partial", "{rel}");
        let e = events(&out, rel);
        assert!(!e.is_empty() && e.len() < 3000, "{rel}: {}", e.len());
        for (i, e) in e.iter().enumerate().take(1000) {
            assert_eq!(e["linux_syslog"]["message"], format!("n{i}"));
        }
    }
    // gzip only shows a changed byte at its end: the report says so
    let r = fs::read_to_string(out.join("errors.jsonl")).unwrap();
    assert!(
        r.contains("lines already read from it can be wrong too"),
        "{r}"
    );
    for rel in [
        "var/log/wtmp",
        "var/log/lastlog",
        "var/log/messages.3.bz2",
        "notes.txt",
    ] {
        assert_eq!(disposition_of(&m, rel), "unsupported", "{rel}");
        assert!(events(&out, rel).is_empty());
    }
    for rel in ["var/log/btmp", "var/log/syslog"] {
        assert_eq!(disposition_of(&m, rel), "parsed_no_events", "{rel}");
        assert_eq!(file(&m, rel)["reason"], "the file is empty");
    }
    let e = events(&out, "odd/syslog");
    assert_eq!(e.len(), 3);
    assert_eq!(e[0]["linux_syslog"]["message"], "caf\u{fffd}");
    assert!(e[1]["linux_syslog"]["message"].as_str().unwrap().len() <= 4 << 20);
    assert!(
        e[1]["notes"][0]
            .as_str()
            .unwrap()
            .contains("longer than is read"),
        "{}",
        e[1]["notes"]
    );
    assert_eq!(e[2]["linux_syslog"]["message"], "after");
}

#[test]
fn package_logs_and_histories() {
    let root = tmp("linux-packages");
    let inp = root.join("in");
    put(&inp, "etc/localtime", BERLIN);
    put(
        &inp,
        "etc/passwd",
        "root:x:0:0::/root:/bin/sh\nal:x:1000:1000::/srv/al:/bin/sh\n",
    );
    put(
        &inp,
        "var/log/dpkg.log",
        "2024-07-01 12:00:00 upgrade a:amd64 1 2\n",
    );
    put(
        &inp,
        "var/log/yum.log-20240701",
        "Dec 31 23:00:00 Installed: a-1.x86_64\nJul 01 12:00:00 Erased: b\n",
    );
    put(
        &inp,
        "var/log/dnf.rpm.log",
        "2024-07-01T12:00:00+0200 SUBDEBUG Installed: nmap-7.92-1.x86_64\n",
    );
    put(&inp, "var/log/pacman.log", "[2024-07-01T12:00:00+0200] [ALPM] removed nmap (7.95-1)\n[2012-01-05 10:11] installed a (1.0-1)\n");
    put(
        &inp,
        "var/log/zypp/history",
        "# made up\n2024-07-01 12:00:00|install|nmap|7.92-1|x86_64|root@h|repo|ab|\n",
    );
    put(&inp, "srv/al/.bash_history", "ls\nid\n");
    put(&inp, "root/.zsh_history", ": 1719828000:3;echo a\\\nb\n");
    let out = root.join("out");
    let o = run(&inp, &out, &[]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    let noon = "2024-07-01T10:00:00";
    for (rel, i, kind, package) in [
        ("var/log/dpkg.log", 0, "package_upgraded", "a"),
        ("var/log/yum.log-20240701", 1, "package_removed", "b"),
        (
            "var/log/dnf.rpm.log",
            0,
            "package_installed",
            "nmap-7.92-1.x86_64",
        ),
        ("var/log/pacman.log", 0, "package_removed", "nmap"),
        ("var/log/zypp/history", 0, "package_installed", "nmap"),
    ] {
        let e = &events(&out, rel)[i];
        assert_eq!(&e["time"]["value"].as_str().unwrap()[..19], noon, "{rel}");
        assert_eq!(e["package_log"]["kind"], kind, "{rel}");
        assert_eq!(e["package_log"]["package"], package, "{rel}");
    }
    assert_eq!(
        times(&events(&out, "var/log/yum.log-20240701"))[0],
        "2023-12-31T22:00:00"
    );
    assert_eq!(
        times(&events(&out, "var/log/pacman.log"))[1],
        "2012-01-05T09:11:00"
    );
    let b = events(&out, "srv/al/.bash_history");
    assert_eq!(b.len(), 2);
    // whose it is comes from etc/passwd's home folders
    assert_eq!(b[1]["shell_history"]["user"], "al");
    assert_eq!(b[1]["time"]["status"], "missing");
    let z = events(&out, "root/.zsh_history");
    assert_eq!(z[0]["shell_history"]["command"], "echo a\nb");
    assert_eq!(times(&z), [noon]);
}

#[test]
fn the_databases_that_replace_wtmp_and_lastlog() {
    let root = tmp("linux-databases");
    let inp = root.join("in");
    fs::create_dir_all(&inp).unwrap();
    let c = Connection::open(inp.join("lastlog2.db")).unwrap();
    // the CREATE statements of liblastlog2 and libwtmpdb
    c.execute_batch(
        "CREATE TABLE Lastlog2(Name TEXT PRIMARY KEY, Time INTEGER, TTY TEXT, RemoteHost TEXT, Service TEXT) STRICT;
         INSERT INTO Lastlog2 VALUES('al',1700000000,'pts/0','10.0.0.5','sshd');",
    )
    .unwrap();
    drop(c);
    let c = Connection::open(inp.join("wtmp.db")).unwrap();
    c.execute_batch(
        "CREATE TABLE wtmp(ID INTEGER PRIMARY KEY, Type INTEGER, User TEXT NOT NULL, Login INTEGER, Logout INTEGER, TTY TEXT, RemoteHost TEXT, Service TEXT) STRICT;
         INSERT INTO wtmp VALUES(1,1,'reboot',1700000000000001,1700000100000000,'~','6.8.0',NULL);
         INSERT INTO wtmp VALUES(2,3,'al',1700000010000000,NULL,'pts/0','10.0.0.5','sshd');",
    )
    .unwrap();
    drop(c);
    let out = root.join("out");
    let o = run(&inp, &out, &[]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    let l = events(&out, "lastlog2.db");
    assert_eq!(times(&l), ["2023-11-14T22:13:20"]);
    assert_eq!(l[0]["linux_login_database"]["service"], "sshd");
    let w = events(&out, "wtmp.db");
    let got: Vec<_> = w
        .iter()
        .map(|e| {
            (
                e["linux_login_database"]["kind"].as_str().unwrap(),
                e["time"]["value"].as_str().unwrap_or("none"),
            )
        })
        .collect();
    assert_eq!(
        got,
        [
            ("boot", "2023-11-14T22:13:20.0000010Z"),
            ("shutdown", "2023-11-14T22:15:00.0000000Z"),
            ("login", "2023-11-14T22:13:30.0000000Z"),
        ]
    );
}

#[test]
fn two_runs_give_the_same_bytes() {
    let root = tmp("linux-twice");
    let inp = root.join("in");
    put(&inp, "etc/localtime", BERLIN);
    let log: String = (0..500)
        .map(|i| format!("Jul  1 12:{:02}:{:02} h sshd[{i}]: Failed password for root from 10.0.0.{} port 5 ssh2\n", i / 60, i % 60, i % 250))
        .collect();
    put(
        &inp,
        "var/log/auth.log.1.gz",
        gz(log.as_bytes(), 1_719_900_000),
    );
    put(
        &inp,
        "var/log/wtmp",
        utmp(7, 1, "pts/0", "al", "", 1_700_000_000),
    );
    let (a, b) = (root.join("a"), root.join("b"));
    for (out, threads) in [(&a, "1"), (&b, "4")] {
        let o = forensicat()
            .args([
                "timeline",
                inp.to_str().unwrap(),
                "--out",
                out.to_str().unwrap(),
            ])
            .args(["--workers", threads])
            .output()
            .unwrap();
        assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    }
    assert_eq!(comparable_outputs(&a), comparable_outputs(&b));
    assert_eq!(events(&a, "var/log/auth.log.1.gz").len(), 500);
}

/// `dir/pounce_h_….tar.zst` with these files (their record's extra fields
/// after them) and `links`, its manifest beside it.
fn collection(dir: &Path, files: &[(&str, &[u8], Value)], links: Value) -> PathBuf {
    let path = dir.join("pounce_h_20261214T010101Z.tar.zst");
    let mut w = CollectionWriter::create(&path, Codec::Zstd { level: 3 }, 1 << 20).unwrap();
    let mut recs = Vec::new();
    for (rel, data, extra) in files {
        let (s, _) = w
            .add(rel, data.len() as u64, 1_765_000_000, &mut &data[..])
            .unwrap();
        let mut r = json!({"path": rel, "source": format!("/{rel}"), "method": "api", "origin": "live",
            "target": "test", "status": "complete", "size": s.size, "bytes_read": s.bytes_read,
            "sha256": s.sha256, "segment": s.segment});
        for (k, v) in extra.as_object().unwrap() {
            r[k] = v.clone();
        }
        recs.push(r);
    }
    let name = path.file_name().unwrap().to_str().unwrap();
    let bytes = w
        .finish(b"2026-12-14T01:01:01Z INFO made here\n", |s| {
            let m = json!({"format": FORMAT, "format_version": FORMAT_VERSION,
                "collection": "pounce_h_20261214T010101Z",
                "collector": {"name": "pounce", "version": "0.0.0-test"},
                "host": {"name_reported": "h", "name_sanitised": "h", "source": "live", "system_volume": "/"},
                "started_utc": "2026-12-14T01:01:01Z", "finished_utc": "2026-12-14T01:02:01Z",
                "settings": {},
                "compression": {"method": Codec::Zstd { level: 3 }.method(), "level": 3, "extreme": false,
                    "threads": 1, "segment_target_bytes": 1 << 20},
                "file_name": name, "segments": s.segments, "parts": s.parts,
                "final_segment_offset": s.final_segment_offset,
                "files": recs, "targets": [], "phases": [], "snapshots": [], "free_space": {"path": ""},
                "warnings": [], "links": links});
            serde_json::to_vec(&m).unwrap()
        })
        .unwrap()
        .manifest;
    fs::write(verify::manifest_path(&path).unwrap(), bytes).unwrap();
    path
}

/// A collection says when each file was last written and where a link leads,
/// so a plain log gets its year and `etc/localtime` its zone. In a ZIP and in
/// a folder the log's own year is unknown: a copy's file time is no evidence.
#[test]
fn a_collection_gives_the_year_and_the_zone_links_name() {
    let root = tmp("linux-collection");
    let log = b"Dec 31 23:59:58 a sshd[7]: Accepted publickey for al from 10.0.0.5 port 1 ssh2: ED25519 SHA256:x\nJan  1 09:00:00 a app: b\n";
    // a lastlog with directory accounts, stored as its data only: blocks of
    // 4096 bytes, so a record can begin in a hole
    let used = [(0u64, 1_700_000_000u32), (2_000_000_000, 1_700_000_100)];
    let mut lastlog = Vec::new();
    let mut extents = Vec::new();
    for (uid, sec) in used {
        let at = uid * 292;
        let block = at / 4096 * 4096;
        let mut b = vec![0u8; 8192];
        let i = usize::try_from(at - block).unwrap();
        b[i..i + 4].copy_from_slice(&sec.to_le_bytes());
        b[i + 4..i + 9].copy_from_slice(b"pts/3");
        lastlog.extend(b);
        extents.push(json!([block, 8192]));
    }
    let coll = collection(
        &root,
        &[
            (
                "rootfs/var/log/lastlog",
                &lastlog,
                json!({"sparse": {"logical_size": 292 * 2_000_000_100u64, "extents": extents}}),
            ),
            (
                "rootfs/var/log/auth.log",
                log,
                json!({"modified_utc": "2024-01-01T00:00:00Z"}),
            ),
            (
                "rootfs/etc/passwd",
                b"root:x:0:0::/root:/bin/sh\n",
                json!({}),
            ),
        ],
        json!([{"source": "/etc/localtime", "link_target": "../usr/share/zoneinfo/Asia/Tokyo", "target": "etc"}]),
    );
    let out = root.join("out");
    let o = run(&coll, &out, &[]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    let e = events(&out, "rootfs/var/log/auth.log");
    assert_eq!(times(&e), ["2023-12-31T14:59:58", "2024-01-01T00:00:00"]);
    assert!(e[0]["notes"][0]
        .as_str()
        .unwrap()
        .contains("modification time in the collection"));
    assert_eq!(
        manifest(&out)["linux_systems"][0]["time_zone"],
        "Asia/Tokyo"
    );

    let z = root.join("in.zip");
    let mut w = zip::ZipWriter::new(fs::File::create(&z).unwrap());
    for (rel, data) in [
        ("h/var/log/auth.log", &log[..]),
        ("h/etc/localtime", BERLIN),
        (
            "h/var/log/wtmp",
            &utmp(7, 1, "pts/0", "al", "", 1_700_000_000),
        ),
    ] {
        w.start_file(rel, zip::write::SimpleFileOptions::default())
            .unwrap();
        w.write_all(data).unwrap();
    }
    w.finish().unwrap();
    let out = root.join("out-zip");
    let o = run(&z, &out, &[]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(
        times(&events(&out, "h/var/log/auth.log")),
        ["local --12-31T23:59:58", "local --01-01T09:00:00"]
    );
    assert_eq!(
        times(&events(&out, "h/var/log/wtmp")),
        ["2023-11-14T22:13:20"]
    );
    let m = manifest(&out);
    assert_eq!(m["linux_systems"][0]["root"], "h");
    // a zone file copied to etc/localtime does not hold its own name
    assert_eq!(
        m["linux_systems"][0]["time_zone"],
        "unnamed zone (CET-1CEST,M3.5.0,M10.5.0/3)"
    );
}
