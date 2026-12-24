//! Output options from the command line: identical files stored once,
//! `--part-size` and `--encrypt-to`, alone and together, and what verify,
//! status and cleanup make of them. The format itself is tested in
//! forensicat-core (tests/output.rs), there with the real age, zstd, xz and tar.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use age::secrecy::ExposeSecret;
use forensicat_core::crypt::Identities;
use forensicat_core::manifest::Manifest;
use forensicat_core::status::{State, Status};
use forensicat_core::writer::sha256_bytes;
use serde_json::Value;

mod kit;
use kit::Kit;

const MB: usize = 1 << 20;

/// Bytes no compressor makes smaller, the same for a seed.
fn noise(seed: u64, n: usize) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    let mut v = Vec::with_capacity(n + 8);
    while v.len() < n {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        v.extend_from_slice(&x.to_le_bytes());
    }
    v.truncate(n);
    v
}

/// A key pair in the kit's folder: the public key, and the private one's file.
fn key_pair(k: &Kit, name: &str) -> (String, String) {
    let id = age::pq::Identity::generate();
    k.put(name, id.to_string().expose_secret().as_bytes());
    (id.to_public().to_string(), name.to_string())
}

/// Two profiles with the same 3 MB file and the same small one.
fn with_copies(name: &str) -> Kit {
    let k = Kit::new(name);
    let big = noise(1, 3 * MB);
    let hist = "AppData/Local/Google/Chrome/User Data/Default/History";
    for user in ["bob", "eve"] {
        k.put(&format!("src/Users/{user}/NTUSER.DAT"), b"regf the same");
        k.put(&format!("src/Users/{user}/{hist}"), &big);
    }
    k
}

/// The report `pounce verify` prints before its last line.
fn report(said: &str) -> Value {
    let end = said.rfind("\n}").expect("a report") + 2;
    serde_json::from_str(&said[..end]).unwrap_or_else(|e| panic!("{e}: {said}"))
}

fn affected(v: &Value) -> BTreeSet<String> {
    v["files_affected"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap().to_string())
        .collect()
}

fn links(m: &Manifest) -> Vec<(String, String)> {
    m.files
        .iter()
        .filter_map(|f| Some((f.path.clone(), f.same_as.clone()?)))
        .collect()
}

fn collection(k: &Kit) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = fs::read_dir(&k.dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.to_string_lossy().contains(".tar."))
        .collect();
    v.sort();
    v
}

#[test]
fn identical_files_are_stored_once() {
    let k = with_copies("once");
    let (c, t) = k.collect(&[]);
    assert_eq!(c, 0, "{t}");
    let m = k.manifest();
    let l = links(&m);
    assert!(
        l.iter()
            .any(|(p, s)| p.ends_with("/History") && s.ends_with("/History")),
        "{l:?}"
    );
    assert!(l.iter().any(|(p, _)| p.ends_with("NTUSER.DAT")), "{l:?}");
    for (path, same) in &l {
        let of = |p: &str| m.files.iter().find(|f| f.path == *p).unwrap();
        assert_eq!(of(path).sha256, of(same).sha256);
        assert_eq!(of(path).size, of(same).size);
    }
    let v = collection(&k);
    assert_eq!(v.len(), 1, "one file unless parts are asked for: {v:?}");
    let size = fs::metadata(&v[0]).unwrap().len() as usize;
    assert!((3 * MB..4 * MB).contains(&size), "{size}");
    let (c, t) = k.run(&["verify", v[0].to_str().unwrap()]);
    assert_eq!(c, 0, "{t}");
}

#[test]
fn a_collection_in_parts() {
    let k = with_copies("parts");
    let (c, t) = k.collect(&["--part-size", "1MiB"]);
    assert_eq!(c, 0, "{t}");
    let m = k.manifest();
    let v = collection(&k);
    assert!(v.len() >= 4 && v.len() == m.parts.len(), "{v:?}");
    let (_, st) = k.status();
    assert_eq!(st.parts.len(), v.len());
    for (i, (p, part)) in v.iter().zip(&m.parts).enumerate() {
        let name = p.file_name().unwrap().to_str().unwrap();
        assert!(name.ends_with(&format!(".tar.zst.{:04}", i + 1)), "{name}");
        assert_eq!(name, part.file_name);
        let b = fs::read(p).unwrap();
        assert!(b.len() <= MB, "{name}: {}", b.len());
        // the last part holds the manifest, which cannot hold its hash
        assert_eq!(part.sha256.is_none(), i + 1 == v.len(), "{name}");
        assert_eq!(st.parts[i].sha256, Some(sha256_bytes(&b)), "{name}");
    }
    assert_eq!(m.settings["part_size"].value, MB as u64);
    let any = v[2].to_str().unwrap();
    let (c, t) = k.run(&["verify", any]);
    assert_eq!(c, 0, "{t}");

    // one part away: the files in it are named, and no other
    let gone = fs::read(&v[1]).unwrap();
    fs::remove_file(&v[1]).unwrap();
    let (c, t) = k.run(&["verify", any]);
    assert_eq!(c, 2, "{t}");
    let r = report(&t);
    let named = affected(&r);
    assert!(named.iter().all(|f| f.ends_with("/History")), "{named:?}");
    assert_eq!(named.len(), 2, "the file, and its copy: {named:?}");
    // and a damaged collection is not deleted
    let (c, t) = k.run(&["cleanup", any, "--output"]);
    assert_eq!(c, 3, "{t}");
    assert_eq!(collection(&k).len(), v.len() - 1);
    fs::write(&v[1], gone).unwrap();
    let (c, t) = k.run(&["cleanup", any, "--output"]);
    assert_eq!(c, 0, "{t}");
    assert_eq!(k.names().len(), 2, "{:?}", k.names());
}

#[test]
fn an_encrypted_collection_opens_with_its_key_only() {
    for part in [None, Some("1MiB")] {
        let k = with_copies(&format!("locked-{}", part.is_some()));
        let (public, private) = key_pair(&k, "right.key");
        let (second, private2) = key_pair(&k, "second.key");
        let (_, wrong) = key_pair(&k, "wrong.key");
        let mut a = vec!["--encrypt-to", &public, "--encrypt-to", &second];
        a.extend(part.iter().flat_map(|p| ["--part-size", p]));
        let (c, t) = k.collect(&a);
        assert_eq!(c, 0, "{t}");
        let v = collection(&k);
        assert_eq!(v.len() > 1, part.is_some());
        assert!(
            k.with(".manifest.json").is_empty(),
            "only the encrypted one"
        );
        let beside = k.with(".manifest.json.age").remove(0);
        for p in v.iter().chain([&beside]) {
            assert!(p.to_string_lossy().ends_with(".age"), "{p:?}");
            let b = fs::read(p).unwrap();
            assert!(b.starts_with(b"age-encryption.org/v1\n"));
        }
        // what stays readable names no collected file
        let (_, st) = k.status();
        assert_eq!(st.state, State::Complete);
        for p in k.with(".status.json").iter().chain(&k.with(".log")) {
            let text = fs::read_to_string(p).unwrap();
            assert!(!text.contains("AGE-SECRET"), "{text}");
        }

        let any = v[0].to_str().unwrap();
        for key in [&private, &private2] {
            let (c, t) = k.run(&["verify", any, "--identity", key]);
            assert_eq!(c, 0, "{t}");
            assert!(affected(&report(&t)).is_empty());
        }
        let ids = Identities::read(&k.dir.join(&private)).unwrap();
        let plain = ids.decrypt(&fs::read(&beside).unwrap()).unwrap();
        let m: Manifest = serde_json::from_slice(&plain).unwrap();
        assert_eq!(
            st.manifest_sha256.as_deref(),
            Some(&sha256_bytes(&plain)[..])
        );
        assert_eq!(
            m.encryption.as_ref().unwrap().recipients,
            [&*public, &second]
        );
        assert!(links(&m).len() >= 2);

        // with no key the files are compared with the status file's hashes,
        // which is not the same as intact
        let (c, t) = k.run(&["verify", any]);
        assert_eq!(c, 4, "{t}");
        let (c, t) = k.run(&["verify", any, "--identity", &wrong]);
        assert_eq!(c, 2, "{t}");
        let good = fs::read(&v[0]).unwrap();
        let mut bad = good.clone();
        let at = bad.len() / 2;
        bad[at] ^= 1;
        fs::write(&v[0], &bad).unwrap();
        for a in [
            &["verify", any][..],
            &["verify", any, "--identity", &private],
        ] {
            let (c, t) = k.run(a);
            assert_eq!(c, 2, "{t}");
        }
        let (c, t) = k.run(&["cleanup", any, "--output"]);
        assert_eq!(c, 3, "{t}");
        fs::write(&v[0], &good).unwrap();
        // the host has no key, so cleanup goes by those hashes
        let (c, t) = k.run(&["cleanup", any, "--output"]);
        assert_eq!(c, 0, "{t}");
        assert_eq!(k.names().len(), 5, "{:?}", k.names());
    }
}

#[test]
fn a_settings_file_can_ask_for_both() {
    let k = with_copies("settings");
    let (public, private) = key_pair(&k, "a.key");
    k.put(
        "pounce.toml",
        format!("part_size = \"2MiB\"\nencrypt_to = [\"{public}\"]\n").as_bytes(),
    );
    let (c, t) = k.collect(&[]);
    assert_eq!(c, 0, "{t}");
    let v = collection(&k);
    assert!(
        v.len() >= 2 && v[0].to_string_lossy().ends_with(".0001.age"),
        "{v:?}"
    );
    let (c, t) = k.run(&["verify", v[0].to_str().unwrap(), "--identity", &private]);
    assert_eq!(c, 0, "{t}");
}

#[test]
fn wrong_output_options_start_nothing() {
    let k = Kit::new("wrong");
    let (public, private) = key_pair(&k, "a.key");
    let secret = fs::read_to_string(k.dir.join(&private)).unwrap();
    let before = k.names();
    for a in [
        &["--part-size", "1000"][..],
        &["--part-size", "5M"],
        &["--encrypt-to", "age1nothing"],
        &["--encrypt-to", &secret],
        &["--encrypt-to"],
        &["--identity", &private],
    ] {
        let (c, t) = k.collect(a);
        assert_eq!(c, 64, "{a:?}: {t}");
        assert!(!t.contains("AGE-SECRET"), "a private key is never repeated");
    }
    for a in [
        &["verify", "x.tar.zst", "--identity", "none.key"][..],
        &["verify", "x.tar.zst", "--encrypt-to", &public],
        &["verify", "x.tar.zst", "--part-size", "1MiB"],
    ] {
        assert_eq!(k.run(a).0, 64, "{a:?}");
    }
    assert_eq!(k.names(), before);
}

/// Killed in the middle of a large file: the parts that were finished open
/// with the key, and say so.
#[test]
fn parts_of_a_killed_run_are_readable() {
    let k = Kit::new("killed-parts");
    let (public, private) = key_pair(&k, "a.key");
    k.put("src/Windows/System32/config/SOFTWARE", &noise(2, 5 * MB));
    let big = k.dir.join("src/Windows/System32/winevt/Logs/Big.evtx");
    fs::create_dir_all(big.parent().unwrap()).unwrap();
    fs::File::create(&big).unwrap().set_len(3 << 30).unwrap();
    let mut child = k
        .cmd(&[
            "collect",
            "--source",
            "src",
            "--foreground",
            "--compression",
            "xz",
        ])
        .args(["--part-size", "1MiB", "--encrypt-to", &public])
        .spawn()
        .unwrap();
    let t = Instant::now();
    let in_big =
        |p: &Path| Status::read(p).is_ok_and(|s| s.file.is_some_and(|f| f.contains("Big.evtx")));
    while !k.with(".status.json").first().is_some_and(|p| in_big(p)) {
        assert!(child.try_wait().unwrap().is_none(), "it ended early");
        assert!(t.elapsed() < Duration::from_secs(60), "never got there");
        std::thread::sleep(Duration::from_millis(20));
    }
    child.kill().unwrap();
    child.wait().unwrap();
    let (_, st) = k.status();
    assert!(st.parts.len() >= 4, "{:?}", st.parts);
    let v = collection(&k);
    for (i, p) in st.parts.iter().enumerate() {
        let b = fs::read(k.dir.join(&p.file_name)).unwrap();
        match &p.sha256 {
            Some(h) => assert_eq!(sha256_bytes(&b), *h),
            None => assert_eq!(i + 1, st.parts.len(), "only the open one has none"),
        }
    }
    let (c, t) = k.run(&["verify", v[0].to_str().unwrap(), "--identity", &private]);
    assert_eq!(c, 2, "{t}");
    assert!(t.contains("collection.unfinished"), "{t}");
    assert!(!t.contains("\"segment.") && !t.contains("\"part."), "{t}");
    let r = report(&t);
    assert_eq!(r["segments_checked"], r["finished_segments_intact"], "{t}");
    assert!(r["bytes_checked"].as_u64() > Some(5 * MB as u64), "{t}");

    let (c, t) = k.run(&["cleanup"]);
    assert_eq!(c, 0, "{t}");
    assert_eq!(collection(&k), v, "what was collected is kept");
    let (c, t) = k.run(&["cleanup", v[0].to_str().unwrap(), "--output", "--force"]);
    assert_eq!(c, 0, "{t}");
    assert_eq!(k.names().len(), 3, "{:?}", k.names());
}
