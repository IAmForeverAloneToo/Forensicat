//! File names outside ASCII. Every name Forensicat looks for is tried with a
//! character of two, three and four UTF-8 bytes put before, after and in place
//! of each of its characters. A name check that cuts a name at a fixed byte
//! ends the run on such a name; a run over a Japanese or Turkish machine must
//! not depend on where a letter falls.

mod common;
use common::*;
use std::collections::BTreeSet;
use std::fs;

/// Folder and name, one or more for each rule that looks at a name.
const KNOWN: [(&str, &str); 44] = [
    ("", "$MFT"),
    ("Extend", "$J"),
    ("Logs", "System.evtx"),
    ("Logs", "trace.etl"),
    ("config", "SYSTEM"),
    ("config", "SOFTWARE.LOG1"),
    ("u", "NTUSER.DAT"),
    ("u", "UsrClass.dat.LOG2"),
    ("u", "Amcache.hve"),
    ("Prefetch", "A.EXE-0123ABCD.pf"),
    ("Recent", "a.lnk"),
    ("Recent", "0123456789abcdef.automaticDestinations-ms"),
    (
        "Recent/CustomDestinations",
        "0123456789abcdef.customDestinations-ms",
    ),
    ("Recent/CustomDestinations", "ABCD.temp"),
    ("Recycler", "INFO2"),
    ("$Recycle.Bin/S-1-5-21-1", "$IABCDEF.txt"),
    ("pca", "PcaAppLaunchDic.txt"),
    ("pca", "PcaGeneralDb0.txt"),
    ("inf", "setupapi.dev.log"),
    ("Firewall", "pfirewall.log.old"),
    ("ps", "PowerShell_transcript.H.abc.20250101.txt"),
    ("User Data/Default", "History"),
    ("User Data/Default", "Cookies-journal"),
    ("Profiles/x", "places.sqlite-wal"),
    ("sru", "SRUDB.dat"),
    ("sru", "SRU00001.log"),
    ("sru", "SRUres00001.jrs"),
    ("sru", "SRUDB.jfm"),
    ("WebCache", "WebCacheV01.dat"),
    ("WebCache", "WebCacheV01.jfm"),
    ("WebCache", "V01.log"),
    ("WebCache", "V0100001.log"),
    ("WebCache", "V01res00001.jrs"),
    ("ConnectedDevicesPlatform/L.a", "ActivitiesCache.db-wal"),
    ("Notifications", "wpndatabase.db"),
    ("mail", "a.pst"),
    ("mail", "a.ost"),
    ("Windows/System32/Tasks", "Updater"),
    ("Windows/Tasks", "At1.job"),
    ("Network/Downloader", "qmgr.db"),
    ("Network/Downloader", "qmgr0.dat"),
    ("Network/Downloader", "edb00001.log"),
    ("Network/Downloader", "edbres00001.jrs"),
    ("logs", "collection.log"),
];

fn variants(name: &str) -> BTreeSet<String> {
    let chars: Vec<char> = name.chars().collect();
    let mut out = BTreeSet::new();
    for c in ['\u{e9}', '\u{6642}', '\u{1f408}'] {
        for i in 0..=chars.len() {
            let (a, b) = chars.split_at(i);
            let head: String = a.iter().collect();
            out.insert(format!("{head}{c}{}", b.iter().collect::<String>()));
            if i < chars.len() {
                out.insert(format!("{head}{c}{}", b[1..].iter().collect::<String>()));
            }
        }
    }
    out
}

#[test]
fn a_name_outside_ascii_never_stops_a_run() {
    let base = tmp("file-names");
    let input = base.join("in");
    let mut n = 0;
    for (dir, name) in KNOWN {
        fs::create_dir_all(input.join(dir)).unwrap();
        for v in variants(name) {
            let p = input.join(dir).join(&v);
            // `a.pst` and `a.ost` give the same name with that letter replaced
            n += u32::from(!p.exists());
            fs::write(p, format!("not evidence {n}")).unwrap();
        }
    }
    // the same characters in a folder's name
    for (i, v) in variants("Tasks").into_iter().enumerate() {
        let d = input.join("Windows/System32").join(v);
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join("a"), format!("not evidence, folder {i}")).unwrap();
        n += 1;
    }
    let out = base.join("out");
    let o = run(&input, &out, &[]);
    assert!(
        code(&o) == 0 || code(&o) == 3,
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let m = manifest(&out);
    assert_eq!(m["status"], "complete");
    assert_eq!(m["totals"]["files_discovered"], n);
    assert!(lines(&out.join("errors.jsonl"))
        .iter()
        .all(|e| e["code"] != "forensicat.decoder_panic"));
    fs::remove_dir_all(&base).unwrap();
}
