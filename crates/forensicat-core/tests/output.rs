//! Collections in parts, encrypted ones and links to identical files: they
//! verify, open with the ordinary tools, and damage is put down to the files
//! it is in.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::Command;

use age::secrecy::ExposeSecret;
use forensicat_core::crypt::{Identities, Recipients};
use forensicat_core::layout::Layout;
use forensicat_core::manifest::*;
use forensicat_core::status::{status_path, Status};
use forensicat_core::verify::{self, verify, verify_visit, PartState, Report, Visit};
use forensicat_core::writer::{sha256_bytes, Codec, CollectionWriter, Finished, Output};

const ZSTD: Codec = Codec::Zstd { level: 3 };
const XZ: Codec = Codec::Xz {
    preset: 0,
    extreme: false,
};
const PART: u64 = 1 << 20;

fn tmpdir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("fcat-output-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

/// Bytes no compressor makes smaller, the same for a seed.
fn noise(seed: u64, n: usize) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    let mut v = Vec::with_capacity(n + 8);
    while v.len() < n {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        v.extend_from_slice(&x.wrapping_mul(0x2545_F491_4F6C_DD1D).to_le_bytes());
    }
    v.truncate(n);
    v
}

/// Names and contents.
type Files = Vec<(String, Vec<u8>)>;

/// What is collected, and which of it is a link to what.
fn inputs() -> (Files, BTreeMap<String, String>) {
    let mut v: Vec<(String, Vec<u8>)> = Vec::new();
    let big = noise(1, 2_500_000);
    let mut other = big.clone();
    *other.last_mut().unwrap() ^= 1;
    let long = format!(
        "06_Browser/{}/History",
        "Long Profile Name ".repeat(9).trim()
    );
    v.push(("a/big".into(), big.clone()));
    for i in 0..30 {
        v.push((format!("b/f{i:02}"), noise(100 + i, 90_000 + i as usize)));
    }
    v.push((long.clone(), b"sqlite".to_vec()));
    v.push(("c/copy of f03".into(), noise(103, 90_003)));
    v.push(("c/empty".into(), Vec::new()));
    v.push(("c/empty too".into(), Vec::new()));
    v.push(("c/other end".into(), other.clone()));
    v.push(("c/big again".into(), big.clone()));
    v.push(("c/other again".into(), other));
    v.push((format!("{long} 2"), b"sqlite".to_vec()));
    v.push(("12_Memory/a.dmp".into(), big.clone()));
    v.push(("12_Memory/b.dmp".into(), noise(103, 90_003)));
    v.push(("d/third".into(), big));
    let links = [
        ("c/copy of f03".to_string(), "b/f03".to_string()),
        ("c/big again".into(), "a/big".into()),
        ("c/other again".into(), "c/other end".into()),
        (format!("{long} 2"), long),
        ("d/third".into(), "a/big".into()),
    ];
    (v, links.into())
}

fn record(name: &str) -> FileRecord {
    FileRecord {
        path: name.into(),
        source: name.into(),
        method: "api".into(),
        origin: "directory".into(),
        target: "t".into(),
        status: FileStatus::Complete,
        ..FileRecord::default()
    }
}

/// Store as the collector does: a file that may be a copy is read twice.
fn store(w: &mut CollectionWriter, name: &str, data: &[u8]) -> FileRecord {
    let n = data.len() as u64;
    let s = match w.add_or_again(name, n, 1_700_000_000, &mut &data[..]) {
        Ok(Some((s, _))) => s,
        Ok(None) => w.add(name, n, 1_700_000_000, &mut &data[..]).unwrap().0,
        Err(e) => panic!("{e}"),
    };
    assert_eq!((s.size, s.bytes_read, &s.source_error), (n, n, &None));
    assert_eq!(s.sha256, sha256_bytes(data));
    FileRecord {
        size: Some(n),
        bytes_read: Some(n),
        sha256: Some(s.sha256),
        segment: Some(s.segment),
        same_as: s.same_as,
        ..record(name)
    }
}

fn manifest(base: &str, codec: Codec, files: Vec<FileRecord>, to: Option<Vec<String>>) -> Manifest {
    let m = serde_json::json!({
        "format": FORMAT, "format_version": FORMAT_VERSION, "collection": "c",
        "collector": {"name": "test", "version": "0"},
        "host": {"name_reported": "H", "name_sanitised": "H", "source": "directory", "system_volume": "x"},
        "started_utc": "2026-12-24T00:00:00Z", "finished_utc": "2026-12-24T00:00:01Z", "settings": {},
        "compression": {"method": codec.method(), "level": 3, "extreme": false, "threads": 1,
            "segment_target_bytes": 0},
        "file_name": base, "segments": [], "final_segment_offset": 0, "files": files,
        "encryption": to.map(|r| serde_json::json!({"format": "age-encryption.org/v1", "recipients": r})),
        "targets": [], "phases": [], "snapshots": [], "free_space": {"path": ""}, "warnings": [],
    });
    serde_json::from_value(m).unwrap()
}

fn seal(w: CollectionWriter, m: &Manifest) -> Finished {
    w.finish(b"log line\n", |s| {
        let mut m = m.clone();
        m.segments = s.segments.to_vec();
        m.parts = s.parts.to_vec();
        m.final_segment_offset = s.final_segment_offset;
        m.to_bytes()
    })
    .unwrap()
}

/// A key pair: the public key, and the private one in a file.
#[derive(Clone)]
struct Key {
    public: String,
    file: PathBuf,
}

fn classic(dir: &Path) -> Key {
    #[allow(deprecated)]
    let id = age::x25519::Identity::generate();
    let file = dir.join("classic.key");
    fs::write(&file, id.to_string().expose_secret()).unwrap();
    Key {
        public: id.to_public().to_string(),
        file,
    }
}

fn quantum(dir: &Path) -> Key {
    let id = age::pq::Identity::generate();
    let file = dir.join("pq.key");
    fs::write(
        &file,
        format!("# a comment\n{}\n", id.to_string().expose_secret()),
    )
    .unwrap();
    Key {
        public: id.to_public().to_string(),
        file,
    }
}

struct Made {
    /// Any file of it.
    path: PathBuf,
    layout: Layout,
    manifest: Manifest,
    status: Status,
    files: Vec<(String, Vec<u8>)>,
    ids: Option<Identities>,
}

fn output(part: Option<u64>, key: Option<&Key>) -> Output {
    Output {
        part_size: part,
        recipients: key.map(|k| Recipients::parse(&[&k.public]).unwrap()),
        finished: None,
    }
}

/// Write the inputs as a collection in `dir`, with its status file.
fn make(dir: &Path, codec: Codec, part: Option<u64>, key: Option<&Key>) -> Made {
    let base = format!("c{}", codec.extension());
    let out = output(part, key);
    let mut w = CollectionWriter::create_as(&dir.join(&base), codec, 700_000, out).unwrap();
    let (files, links) = inputs();
    let mut recs = Vec::new();
    for (i, (name, data)) in files.iter().enumerate() {
        let r = store(&mut w, name, data);
        assert_eq!(r.same_as, links.get(name).cloned(), "{name}");
        recs.push(r);
        if i % 7 == 6 {
            w.sync().unwrap();
        }
    }
    let m = manifest(&base, codec, recs, key.map(|k| vec![k.public.clone()]));
    let done = seal(w, &m);
    let layout = Layout::of(&dir.join(&base)).unwrap();
    let locked = key.map(|k| Recipients::parse(&[&k.public]).unwrap());
    let bytes = match &locked {
        Some(r) => r.encrypt(&done.manifest).unwrap(),
        None => done.manifest.clone(),
    };
    fs::write(layout.manifest(key.is_some()), &bytes).unwrap();
    let status = Status {
        manifest_sha256: Some(sha256_bytes(&done.manifest)),
        manifest_file_sha256: key.map(|_| sha256_bytes(&bytes)),
        segments: done.segments.clone(),
        parts: done.parts.clone(),
        ..Status::default()
    };
    status.write(&layout.status()).unwrap();
    Made {
        path: dir.join(&done.parts[0].file_name),
        layout,
        manifest: serde_json::from_slice(&done.manifest).unwrap(),
        status,
        files,
        ids: key.map(|k| Identities::read(&k.file).unwrap()),
    }
}

/// Keeps what verify hands out.
#[derive(Default)]
struct Keep(BTreeMap<String, Vec<u8>>);
impl Visit for Keep {
    fn file(&mut self, name: &str, size: u64, data: &mut dyn Read) -> io::Result<()> {
        let mut v = Vec::new();
        data.read_to_end(&mut v)?;
        assert_eq!(v.len() as u64, size);
        assert!(self.0.insert(name.into(), v).is_none(), "{name} twice");
        Ok(())
    }
    fn link(&mut self, name: &str, target: &str) -> io::Result<()> {
        let v = self.0[target].clone();
        assert!(self.0.insert(name.into(), v).is_none(), "{name} twice");
        Ok(())
    }
}

fn codes(r: &Report) -> Vec<&'static str> {
    r.problems.iter().map(|x| x.code).collect()
}

/// Whether a command line tool is there. FCAT_REQUIRE_CLI=1, set in CI, makes
/// a missing one a failure; FCAT_REQUIRE_AGE=1 does it for age.
fn have(tool: &str) -> bool {
    let there = Command::new(tool).arg("--version").output().is_ok();
    let var = if tool == "age" {
        "FCAT_REQUIRE_AGE"
    } else {
        "FCAT_REQUIRE_CLI"
    };
    assert!(
        there || std::env::var_os(var).is_none(),
        "{tool} is not installed"
    );
    there
}

/// age reads post-quantum keys from 1.3 on.
fn age_reads(key: &Key) -> bool {
    if !have("age") {
        return false;
    }
    let ok = Command::new("age-keygen")
        .args(["-y".as_ref(), key.file.as_os_str()])
        .output()
        .is_ok_and(|o| o.status.success());
    assert!(
        ok || std::env::var_os("FCAT_REQUIRE_AGE").is_none(),
        "this age does not read the key"
    );
    ok
}

/// Unpack with nothing but a shell, age, zstd or xz, and tar, and compare.
fn check_with_tools(m: &Made, codec: Codec, key: Option<&Key>, dir: &Path) {
    let tool = codec.method();
    if !cfg!(unix) || !have(tool) || key.is_some_and(|k| !age_reads(k)) {
        return;
    }
    let to = dir.join("unpacked");
    fs::create_dir_all(&to).unwrap();
    // the commands docs/collection-format.md gives
    let base = &m.layout.base;
    let script = match (key, m.path.ends_with(format!("{base}.0001.age"))) {
        (None, _) if m.path.ends_with(base) => format!("{tool} -dc {base} | tar -xf - -C unpacked"),
        (None, _) => format!("cat {base}.* | {tool} -dc | tar -xf - -C unpacked"),
        (Some(k), false) => format!(
            "age -d -i '{}' {base}.age | {tool} -dc | tar -xf - -C unpacked",
            k.file.display()
        ),
        (Some(k), true) => format!(
            "for f in {base}.*.age; do age -d -i '{}' \"$f\"; done | {tool} -dc | tar -xf - -C unpacked",
            k.file.display()
        ),
    };
    let o = Command::new("bash")
        .args(["-o", "pipefail", "-c", &script])
        .current_dir(&m.layout.dir)
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&o.stderr);
    // age has something to say about classic keys from 1.4 on
    let wrong = said
        .lines()
        .any(|l| !l.starts_with("age: warning: the encrypted file could"));
    assert!(o.status.success() && !wrong, "{script}: {said}");
    for (name, data) in &m.files {
        assert!(fs::read(to.join(name)).unwrap() == *data, "{name}");
    }
    assert_eq!(fs::read(to.join(LOG_ENTRY)).unwrap(), b"log line\n");
    let got: Manifest =
        serde_json::from_slice(&fs::read(to.join(MANIFEST_ENTRY)).unwrap()).unwrap();
    assert!(got == m.manifest);
}

/// One way to write a collection: it verifies, gives back every file, and
/// opens with the ordinary tools.
fn whole(tag: &str, codec: Codec, part: Option<u64>, key: Option<fn(&Path) -> Key>) {
    let d = tmpdir(tag);
    let key = key.map(|k| k(&d));
    let m = make(&d, codec, part, key.as_ref());
    let mut kept = Keep::default();
    let sha = m.status.manifest_sha256.clone();
    let r = verify_visit(&m.path, sha.as_deref(), m.ids.as_ref(), &mut kept);
    assert!(r.intact(), "{:#?}", r.problems);
    assert_eq!(r.exit_code(), 0);
    assert_eq!(r.files_affected, Vec::<String>::new());
    assert!(r.parts.iter().all(|p| p.state == PartState::Good));
    for (name, data) in &m.files {
        assert!(kept.0[name] == *data, "{name}");
    }
    assert_eq!(kept.0.len(), m.files.len() + 2, "and the log and manifest");
    // any of its files names it, and so does the name it has when joined
    for p in &m.status.parts {
        let path = d.join(&p.file_name);
        assert!(verify::looks_like_collection(&path), "{path:?}");
        assert!(verify_visit(&path, None, m.ids.as_ref(), &mut Keep::default()).intact());
    }
    assert!(verify::looks_like_collection(&d.join(&m.layout.base)));
    assert!(verify_visit(
        &d.join(&m.layout.base),
        None,
        m.ids.as_ref(),
        &mut Keep::default()
    )
    .intact());
    // the parts: listed as they are, and none larger than asked for
    let on_disk = m.layout.files();
    assert_eq!(on_disk.len(), m.status.parts.len());
    for (p, (_, path)) in m.status.parts.iter().zip(&on_disk) {
        let b = fs::read(path).unwrap();
        assert_eq!(p.file_name, path.file_name().unwrap().to_str().unwrap());
        assert_eq!(p.size, Some(b.len() as u64));
        assert_eq!(p.sha256, Some(sha256_bytes(&b)));
        assert!(part.is_none_or(|n| b.len() as u64 <= n), "{p:?}");
    }
    match part {
        None => assert_eq!(on_disk.len(), 1),
        Some(_) => assert!(on_disk.len() > 8, "{}", on_disk.len()),
    }
    let last = m.manifest.parts.len() - 1;
    assert_eq!(m.manifest.parts[..last], m.status.parts[..last]);
    assert_eq!(m.manifest.parts[last].sha256, None);
    // a segment is in one part unless it is larger than one
    for s in m.manifest.segments.iter().filter(|_| part.is_some()) {
        let held =
            m.status.parts.iter().filter(|p| {
                p.offset < s.offset + s.length && p.offset + p.length.unwrap() > s.offset
            });
        assert!(
            s.entries == 1 && s.length > 750_000 || held.count() == 1,
            "{s:?}"
        );
    }
    check_with_tools(&m, codec, key.as_ref(), &d);
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn zstd_in_one_file() {
    whole("zstd", ZSTD, None, None);
}
#[test]
fn zstd_in_parts() {
    whole("zstd-parts", ZSTD, Some(PART), None);
}
#[test]
fn zstd_encrypted() {
    whole("zstd-age", ZSTD, None, Some(classic));
}
#[test]
fn zstd_in_parts_encrypted() {
    whole("zstd-parts-age", ZSTD, Some(PART), Some(classic));
}
#[test]
fn zstd_in_parts_encrypted_to_a_post_quantum_key() {
    whole("zstd-parts-pq", ZSTD, Some(PART), Some(quantum));
}
#[test]
fn xz_in_one_file() {
    whole("xz", XZ, None, None);
}
#[test]
fn xz_in_parts() {
    whole("xz-parts", XZ, Some(PART + 333), None);
}
#[test]
fn xz_encrypted() {
    whole("xz-age", XZ, None, Some(quantum));
}
#[test]
fn xz_in_parts_encrypted() {
    whole("xz-parts-age", XZ, Some(PART + 333), Some(classic));
}

/// The files with content in a segment that has bytes in `part`, and the
/// links to them: none but these may be lost with it.
fn at_risk(m: &Made, part: &Part) -> BTreeSet<String> {
    let end = part.offset + part.length.unwrap();
    let hit: BTreeSet<u32> = m
        .manifest
        .segments
        .iter()
        .filter(|s| s.offset < end && s.offset + s.length > part.offset)
        .map(|s| s.index)
        .collect();
    let mut lost: BTreeSet<String> = BTreeSet::new();
    for f in &m.manifest.files {
        let gone = |t: &String| lost.contains(t);
        if hit.contains(&f.segment.unwrap()) || f.same_as.as_ref().is_some_and(gone) {
            lost.insert(f.path.clone());
        }
    }
    lost
}

/// Each part in turn is taken away, and has a byte changed.
fn damaged(tag: &str, key: Option<fn(&Path) -> Key>) {
    let d = tmpdir(tag);
    let key = key.map(|k| k(&d));
    let m = make(&d, ZSTD, Some(PART), key.as_ref());
    let last = m.status.parts.len() - 1;
    for (i, p) in m.status.parts.iter().enumerate() {
        let path = d.join(&p.file_name);
        let good = fs::read(&path).unwrap();
        let risk = at_risk(&m, p);
        for missing in [true, false] {
            if missing {
                fs::remove_file(&path).unwrap();
            } else {
                let mut b = good.clone();
                let at = b.len() / 3;
                b[at] ^= 1;
                fs::write(&path, b).unwrap();
            }
            let mut kept = Keep::default();
            let any = d.join(&m.layout.base);
            let r = verify_visit(&any, None, m.ids.as_ref(), &mut kept);
            let what = format!("part {i} missing={missing}: {:#?}", r.problems);
            assert_eq!(r.exit_code(), 2, "{what}");
            let code = if missing {
                "part.missing"
            } else {
                "part.hash_mismatch"
            };
            let named: Vec<_> = r.problems.iter().filter(|x| x.code == code).collect();
            assert_eq!(named.len(), 1, "{what}");
            assert_eq!(named[0].path.as_deref(), Some(p.file_name.as_str()));
            for (j, q) in r.parts.iter().enumerate() {
                let want = match (i == j, missing) {
                    (true, true) => PartState::Missing,
                    (true, false) => PartState::Damaged,
                    // a segment can reach into a good part
                    (false, _) if q.state == PartState::AsWritten => PartState::AsWritten,
                    (false, _) => PartState::Good,
                };
                assert_eq!(q.state, want, "part {j}; {what}");
            }
            // exactly the files that did not come out whole
            let affected: BTreeSet<String> = r.files_affected.iter().cloned().collect();
            for (name, data) in &m.files {
                let whole = kept.0.get(name) == Some(data);
                assert_eq!(whole, !affected.contains(name), "{name}; {what}");
            }
            assert!(affected.is_subset(&risk), "{what}");
            assert!(!affected.is_empty() || i == last, "{what}");
        }
        fs::write(&path, good).unwrap();
    }
    assert!(verify_visit(&m.path, None, m.ids.as_ref(), &mut Keep::default()).intact());
    // a part too many
    let extra = d.join(m.status.parts[0].file_name.replace("0001", "0099"));
    fs::copy(&m.path, &extra).unwrap();
    let r = verify_visit(&m.path, None, m.ids.as_ref(), &mut Keep::default());
    assert_eq!(codes(&r), ["part.unexpected"]);
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn a_damaged_or_missing_part_names_its_files() {
    damaged("damage", None);
}
#[test]
fn a_damaged_or_missing_encrypted_part_names_its_files() {
    damaged("damage-age", Some(classic));
}

#[test]
fn without_the_right_key_nothing_passes_for_checked() {
    let d = tmpdir("keys");
    let m = make(&d, ZSTD, Some(PART), Some(&classic(&d)));
    // as written, and no more than that is said
    let r = verify(&m.path, m.status.manifest_sha256.as_deref());
    assert_eq!((codes(&r), r.exit_code()), (vec![], 4));
    assert!(!r.intact() && !r.contents_checked && r.encrypted);
    assert!(r.parts.iter().all(|p| p.state == PartState::AsWritten));
    assert_eq!(verify(&m.path, Some("00")).exit_code(), 2);
    // damage shows without a key too
    let second = d.join(&m.status.parts[1].file_name);
    let good = fs::read(&second).unwrap();
    let mut b = good.clone();
    b[70_000] ^= 1;
    fs::write(&second, &b).unwrap();
    let r = verify(&m.path, None);
    assert_eq!((codes(&r), r.exit_code()), (vec!["part.hash_mismatch"], 2));
    fs::remove_file(&second).unwrap();
    assert_eq!(codes(&verify(&m.path, None)), ["part.missing"]);
    fs::write(&second, &good).unwrap();
    let locked = m.layout.manifest(true);
    let good = fs::read(&locked).unwrap();
    fs::write(&locked, &good[..good.len() - 1]).unwrap();
    let r = verify(&m.path, None);
    assert_eq!(codes(&r), ["manifest.file_hash_mismatch"]);
    fs::write(&locked, &good).unwrap();
    // someone else's key
    let e = tmpdir("keys-other");
    let other = Identities::read(&quantum(&e).file).unwrap();
    let r = verify_visit(&m.path, None, Some(&other), &mut Keep::default());
    assert_eq!(codes(&r), ["manifest.undecryptable"]);
    assert!(r.problems[0].message.contains("none of the given"), "{r:?}");
    // with nothing to compare with
    fs::remove_file(m.layout.status()).unwrap();
    let r = verify(&m.path, None);
    assert_eq!((codes(&r), r.exit_code()), (vec![], 4));
    assert!(r.parts.iter().all(|p| p.state == PartState::Unchecked));
    assert_eq!(r.parts.len(), m.status.parts.len());
    // and it still opens with the key
    assert!(verify_visit(&m.path, None, m.ids.as_ref(), &mut Keep::default()).intact());
    for x in [d, e] {
        let _ = fs::remove_dir_all(x);
    }
}

#[test]
fn parts_can_be_decrypted_and_joined_by_hand() {
    let d = tmpdir("joined");
    let m = make(&d, ZSTD, Some(PART), Some(&classic(&d)));
    let ids = m.ids.as_ref().unwrap();
    // decrypted, still in parts, the manifest too
    let e = tmpdir("joined-parts");
    let mut all = Vec::new();
    for p in &m.status.parts {
        let b = ids.decrypt(&fs::read(d.join(&p.file_name)).unwrap());
        let b = b.unwrap();
        assert_eq!(p.length, Some(b.len() as u64));
        fs::write(e.join(p.file_name.trim_end_matches(".age")), &b).unwrap();
        all.extend(b);
    }
    let plain = ids.decrypt(&fs::read(m.layout.manifest(true)).unwrap());
    let plain = plain.unwrap();
    fs::write(e.join("c.manifest.json"), &plain).unwrap();
    fs::copy(m.layout.status(), e.join("c.status.json")).unwrap();
    let r = verify(&e.join("c.tar.zst.0002"), None);
    // the recorded sizes are of the encrypted files
    assert!(!codes(&r).contains(&"segment.hash_mismatch"), "{r:#?}");
    assert_eq!(r.files_affected, Vec::<String>::new());
    assert_eq!(r.exit_code(), 0, "{:#?}", r.problems);
    // joined
    let j = tmpdir("joined-one");
    fs::write(j.join("c.tar.zst"), &all).unwrap();
    fs::write(j.join("c.manifest.json"), &plain).unwrap();
    let r = verify(&j.join("c.tar.zst"), None);
    assert_eq!(r.exit_code(), 0, "{:#?}", r.problems);
    for x in [d, e, j] {
        let _ = fs::remove_dir_all(x);
    }
}

/// What a run that was killed leaves, in parts and encrypted: every segment
/// that was finished can still be read, up to the last byte of it.
#[test]
fn finished_segments_outlive_a_killed_run() {
    for (codec, part, encrypted) in [
        (ZSTD, None, true),
        (XZ, None, true),
        (ZSTD, Some(PART), false),
        (ZSTD, Some(PART), true),
        (XZ, Some(PART), true),
    ] {
        let tag = format!("killed-{}-{}-{encrypted}", codec.method(), part.is_some());
        let d = tmpdir(&tag);
        let key = encrypted.then(|| classic(&d));
        let ids = key.as_ref().map(|k| Identities::read(&k.file).unwrap());
        let base = d.join(format!("c{}", codec.extension()));
        let mut w =
            CollectionWriter::create_as(&base, codec, 1 << 30, output(part, key.as_ref())).unwrap();
        let names: Vec<_> = (0..4)
            .map(|i| (i, [70_000, 1, 1_400_000, 300][i as usize]))
            .collect();
        for (i, n) in names {
            store(&mut w, &format!("f{i}"), &noise(i, n));
            w.sync().unwrap();
            let st = Status {
                segments: w.segments().to_vec(),
                parts: w.parts(),
                ..Status::default()
            };
            // what is on the disk now is what a kill would leave
            let k = tmpdir(&format!("{tag}-{i}"));
            for (_, p) in w_files(&base) {
                fs::copy(&p, k.join(p.file_name().unwrap())).unwrap();
            }
            let any = k.join(base.file_name().unwrap());
            let r = verify_visit(&any, None, ids.as_ref(), &mut Keep::default());
            assert_eq!(codes(&r), ["manifest.missing"], "no status file");
            st.write(&status_path(&any).unwrap()).unwrap();
            let r = verify_visit(&any, None, ids.as_ref(), &mut Keep::default());
            assert_eq!(
                codes(&r),
                ["manifest.missing", "collection.unfinished"],
                "{r:#?}"
            );
            assert_eq!(r.finished_segments_intact, Some(i as usize + 1));
            assert_eq!(r.exit_code(), 2);
            if encrypted {
                let r = verify(&any, None);
                assert_eq!(codes(&r), ["manifest.missing", "collection.unfinished"]);
                assert_eq!(r.finished_segments_intact, None);
                assert!(!r.contents_checked);
            }
            let _ = fs::remove_dir_all(k);
        }
        // a run that fails in the middle of a large file cuts it off
        let before: u64 = w.bytes_written();
        let mut endless = io::repeat(7).take(1 << 40);
        struct Stops<'a>(u64, &'a mut dyn Read);
        impl Read for Stops<'_> {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                if self.0 == 0 {
                    return Err(forensicat_core::writer::stopped("stop".into()));
                }
                let n = self.1.read(buf)?;
                self.0 = self.0.saturating_sub(n as u64);
                Ok(n)
            }
        }
        let noisy = noise(9, 3_000_000);
        let mut src = (&noisy[..]).chain(&mut endless);
        w.add("large", 1 << 40, 0, &mut Stops(4_000_000, &mut src))
            .unwrap_err();
        assert!(w.sync().is_ok() && w.segments().len() == 4);
        assert!(w.add("after", 1, 0, &mut &b"x"[..]).is_err());
        assert!(w.cut());
        let on_disk: u64 = w_files(&base)
            .iter()
            .map(|(_, p)| fs::metadata(p).unwrap().len())
            .sum();
        assert!(on_disk <= before, "{on_disk} {before}");
        let st = Status {
            segments: w.segments().to_vec(),
            parts: w.parts(),
            ..Status::default()
        };
        st.write(&status_path(&base).unwrap()).unwrap();
        let r = verify_visit(&base, None, ids.as_ref(), &mut Keep::default());
        assert_eq!(
            codes(&r),
            ["manifest.missing", "collection.unfinished"],
            "{r:#?}"
        );
        assert_eq!(r.finished_segments_intact, Some(4));
        let _ = fs::remove_dir_all(&d);
    }
}

fn w_files(base: &Path) -> Vec<(forensicat_core::layout::Kind, PathBuf)> {
    Layout::of(base).unwrap().files()
}

/// The manifest does not fit into what is left of a part, so the final
/// segment gets a part of its own. In an encrypted one, the bytes put after
/// the last segment by then become its end.
#[test]
fn the_final_segment_moves_to_a_part_of_its_own() {
    for (codec, encrypted) in [(ZSTD, false), (ZSTD, true), (XZ, true)] {
        let d = tmpdir(&format!("final-{}-{encrypted}", codec.method()));
        let key = encrypted.then(|| classic(&d));
        let base = format!("c{}", codec.extension());
        let out = output(Some(PART), key.as_ref());
        let mut w = CollectionWriter::create_as(&d.join(&base), codec, 1 << 30, out).unwrap();
        let mut recs = vec![store(&mut w, "a", &noise(1, 200_000))];
        w.sync().unwrap();
        // empty files take little room, and their records a lot
        for i in 0..6000 {
            recs.push(store(&mut w, &format!("e/{i}"), b""));
        }
        let m = manifest(
            &base,
            codec,
            recs,
            key.as_ref().map(|k| vec![k.public.clone()]),
        );
        let done = seal(w, &m);
        assert!(done.manifest.len() as u64 > PART);
        let last = done.parts.len() - 1;
        assert!(last > 0);
        let layout = Layout::of(&d.join(&base)).unwrap();
        fs::write(layout.manifest(false), &done.manifest).unwrap();
        let ids = key.as_ref().map(|k| Identities::read(&k.file).unwrap());
        let r = verify_visit(&d.join(&base), None, ids.as_ref(), &mut Keep::default());
        assert!(r.intact(), "{:#?}", r.problems);
        let got: Manifest = serde_json::from_slice(&done.manifest).unwrap();
        assert_eq!(got.final_segment_offset, done.parts[last].offset);
        assert_eq!(got.segments, done.segments);
        if encrypted {
            let n = done.parts[last - 1].length.unwrap() % (64 << 10);
            assert_eq!(n, if codec == XZ { 32 } else { 8 });
        }
        // losing it loses no file
        fs::remove_file(d.join(&done.parts[last].file_name)).unwrap();
        let r = verify_visit(&d.join(&base), None, ids.as_ref(), &mut Keep::default());
        assert_eq!(r.exit_code(), 2);
        assert_eq!(r.files_affected, Vec::<String>::new());
        let _ = fs::remove_dir_all(&d);
    }
}

/// A source that changes or fails between the two readings.
#[test]
fn only_what_was_read_twice_the_same_is_a_link() {
    let d = tmpdir("again");
    let mut w = CollectionWriter::create(&d.join("c.tar.zst"), ZSTD, 1 << 30).unwrap();
    let data = noise(5, 1_500_000);
    let n = data.len() as u64;
    store(&mut w, "a", &data);
    let written = w.bytes_written();
    // the same start, then something else: nothing is stored yet
    let mut other = data.clone();
    other[1_400_000] ^= 1;
    assert!(w
        .add_or_again("b", n, 0, &mut &other[..])
        .unwrap()
        .is_none());
    // it ends early, fails, or has more to give
    let short = &data[..1_200_000];
    assert!(w
        .add_or_again("b", n, 0, &mut &short[..])
        .unwrap()
        .is_none());
    struct Fails;
    impl Read for Fails {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("disk said no"))
        }
    }
    let mut fails = short.chain(Fails);
    assert!(w.add_or_again("b", n, 0, &mut fails).unwrap().is_none());
    let mut more = data.chain(&b"x"[..]);
    assert!(w.add_or_again("b", n, 0, &mut more).unwrap().is_none());
    assert_eq!(w.bytes_written(), written);
    let (s, _) = w.add("b", n, 0, &mut &other[..]).unwrap();
    assert_eq!((s.same_as, s.sha256), (None, sha256_bytes(&other)));
    // a small one that has more to give is no copy, and says so
    store(&mut w, "s", b"12345");
    let (s, _) = w.add("t", 5, 0, &mut &b"123456"[..]).unwrap();
    assert_eq!(s.same_as, None);
    assert!(s.source_error.unwrap().contains("more than the 5 bytes"));
    // a file stored in part is nothing to link to
    let (s, _) = w.add("p", 9, 0, &mut &b"abc"[..]).unwrap();
    assert!(s.source_error.is_some());
    let (s, _) = w.add("q", 9, 0, &mut &b"abc\0\0\0\0\0\0"[..]).unwrap();
    assert_eq!((s.same_as, s.source_error), (None, None));
    let _ = fs::remove_dir_all(&d);
}

/// A collection an earlier pounce wrote.
#[test]
fn version_1_is_still_read() {
    let d = tmpdir("v1");
    let path = d.join("c.tar.zst");
    let mut w = CollectionWriter::create(&path, ZSTD, 4096).unwrap();
    let recs: Vec<_> = (0..9)
        .map(|i| store(&mut w, &format!("f{i}"), &noise(i + 1, 3000)))
        .collect();
    let m = manifest("c.tar.zst", ZSTD, recs, None);
    let done = w
        .finish(b"log\n", |s| {
            let mut v = serde_json::to_value(&m).unwrap();
            v["format_version"] = 1.into();
            v["segments"] = serde_json::to_value(s.segments).unwrap();
            v["final_segment_offset"] = s.final_segment_offset.into();
            assert!(v.as_object_mut().unwrap().remove("parts").is_some());
            serde_json::to_vec(&v).unwrap()
        })
        .unwrap();
    let write = |b: &[u8]| fs::write(verify::manifest_path(&path).unwrap(), b).unwrap();
    write(&done.manifest);
    let r = verify(&path, None);
    assert!(r.intact() && r.segments_checked > 3, "{r:#?}");
    // a later one is not guessed at
    let v = String::from_utf8(done.manifest).unwrap();
    write(
        v.replace("\"format_version\":1", "\"format_version\":3")
            .as_bytes(),
    );
    let r = verify(&path, None);
    assert_eq!(codes(&r), ["manifest.unsupported_format"]);
    write(br#"{"format": "forensicat.collection", "format_version": 9, "files": 7}"#);
    let r = verify(&path, None);
    assert_eq!(codes(&r), ["manifest.unsupported_format"]);
    let _ = fs::remove_dir_all(&d);
}
