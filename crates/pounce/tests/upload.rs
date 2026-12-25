//! `--upload` and `pounce send` against stand-ins of the four kinds of
//! service, written here from their documentation, which can be told to cut
//! the connection, to refuse, or to lose an answer. tools/collection/upload.py
//! does the same against programs that others wrote.

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::prelude::{Engine, BASE64_STANDARD};
use forensicat_core::status::{State, UploadState};
use md5::{Digest, Md5};

mod kit;
use kit::Kit;

/// In every link; it must turn up nowhere.
const SECRET: &str = "S3cretS1gnature";

#[derive(Default)]
struct Store {
    /// Whole objects by their address without the query.
    objects: BTreeMap<String, Vec<u8>>,
    /// Azure: blocks by address and ID.
    blocks: BTreeMap<(String, String), Vec<u8>>,
    /// Google: started uploads, by number, and what each has.
    started: Vec<(String, Vec<u8>)>,
    /// What to do wrong, once each, at the requests that carry a body.
    wrong: Vec<Wrong>,
    /// Every request: its method, address and length.
    log: Vec<(String, String, u64)>,
    /// Bytes taken in.
    taken: u64,
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Wrong {
    /// Nothing: this request goes well.
    Fine,
    /// Close the connection after half of the body.
    Cut,
    /// Take the request, and close the connection instead of answering.
    LoseAnswer,
    /// Answer with this status.
    Say(u16),
    /// Read a form up to its file, answer with this status, and close the
    /// connection on what is still coming.
    RefuseForm(u16),
    /// Take nothing and say nothing for this many seconds.
    Stall(u64),
}

#[derive(Clone)]
struct Server {
    port: u16,
    store: Arc<Mutex<Store>>,
}

impl Server {
    fn new(wrong: &[Wrong]) -> Server {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let s = Server {
            port: l.local_addr().unwrap().port(),
            store: Arc::default(),
        };
        s.store.lock().unwrap().wrong = wrong.to_vec();
        let (store, port) = (s.store.clone(), s.port);
        std::thread::spawn(move || {
            for c in l.incoming().flatten() {
                let store = store.clone();
                std::thread::spawn(move || while serve(&c, &store, port).is_some() {});
            }
        });
        s
    }
    fn url(&self, rest: &str) -> String {
        format!("http://127.0.0.1:{}{rest}", self.port)
    }
    fn azure(&self) -> String {
        self.url(&format!(
            "/account/box?sv=2024-11-04&sr=c&sp=cw&se=2099-01-01T00:00:00Z&sig={SECRET}%3D"
        ))
    }
    fn objects(&self) -> BTreeMap<String, Vec<u8>> {
        self.store.lock().unwrap().objects.clone()
    }
    fn requests(&self, method: &str) -> usize {
        let s = self.store.lock().unwrap();
        s.log.iter().filter(|r| r.0 == method).count()
    }
}

fn answer(mut c: &TcpStream, status: u16, headers: &str, body: &str) -> Option<()> {
    let t = format!(
        "HTTP/1.1 {status} X\r\nDate: Mon, 04 Jan 2027 10:00:00 GMT\r\nContent-Length: {}\r\n{headers}\r\n{body}",
        body.len()
    );
    c.write_all(t.as_bytes()).ok()
}

/// One request. None ends the connection.
fn serve(c: &TcpStream, store: &Mutex<Store>, port: u16) -> Option<()> {
    let mut r = BufReader::new(c);
    let mut first = String::new();
    r.read_line(&mut first).ok().filter(|n| *n > 0)?;
    let mut w = first.split_whitespace();
    let (method, target) = (w.next()?.to_string(), w.next()?.to_string());
    let mut h = BTreeMap::new();
    loop {
        let mut l = String::new();
        r.read_line(&mut l).ok().filter(|n| *n > 0)?;
        match l.trim_end().split_once(':') {
            Some((k, v)) => h.insert(k.to_ascii_lowercase(), v.trim().to_string()),
            None => break,
        };
    }
    let get = |k: &str| h.get(k).map(String::as_str).unwrap_or_default();
    let length: u64 = get("content-length").parse().unwrap_or(0);
    let (path, query) = target.split_once('?').unwrap_or((&target, ""));
    let q: BTreeMap<&str, &str> = query.split('&').filter_map(|p| p.split_once('=')).collect();
    let wrong = {
        let mut s = store.lock().unwrap();
        s.log.push((method.clone(), target.clone(), length));
        (length > 0 && !s.wrong.is_empty()).then(|| s.wrong.remove(0))
    };
    match wrong {
        Some(Wrong::Say(s)) => {
            let more = if s == 307 {
                "Location: http://127.0.0.1:1/x\r\n"
            } else {
                ""
            };
            let body = format!("<Error><Code>Refused</Code><Message>Not {SECRET} today</Message><Detail>{target}</Detail></Error>");
            answer(c, s, &format!("{more}Connection: close\r\n"), &body);
            // what it did not read would otherwise make the answer be lost
            let _ = c.set_read_timeout(Some(Duration::from_millis(300)));
            let _ = std::io::copy(&mut r, &mut std::io::sink());
            return None;
        }
        Some(Wrong::Stall(s)) => {
            std::thread::sleep(Duration::from_secs(s));
            return None;
        }
        _ => {}
    }
    if get("expect") == "100-continue" {
        let mut c = c;
        c.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").ok()?;
    }
    if let Some(Wrong::RefuseForm(status)) = wrong {
        let mut read = String::new();
        while !read.contains("name=\"file\"") {
            r.read_line(&mut read).ok().filter(|n| *n > 0)?;
        }
        answer(
            c,
            status,
            "Connection: close\r\n",
            "<Error><Code>LateRefusal</Code></Error>",
        );
        return None;
    }
    let read = if wrong == Some(Wrong::Cut) {
        length / 2
    } else {
        length
    };
    let mut body = Vec::new();
    r.by_ref().take(read).read_to_end(&mut body).ok()?;
    let mut s = store.lock().unwrap();
    s.taken += body.len() as u64;
    let google = q.get("upload_id").and_then(|n| n.strip_prefix(SECRET));
    if (body.len() as u64) < length {
        // cut here, or by a pounce that was killed. Google keeps what it had, in whole pieces of 256 KiB
        if let Some(n) = google {
            let n: usize = n.parse().unwrap();
            body.truncate(body.len() >> 18 << 18);
            s.started[n].1.extend(body);
        }
        return None;
    }
    let lose = wrong == Some(Wrong::LoseAnswer);
    let say = |status: u16, headers: &str, body: &str| {
        if lose {
            return None;
        }
        answer(c, status, headers, body)
    };
    let tag = |b: &[u8]| -> String { Md5::digest(b).iter().map(|x| format!("{x:02x}")).collect() };
    if method == "HEAD" {
        return say(400, "", "");
    }
    // ------------------------------------------------------------- Azure
    if q.contains_key("sig") {
        return match q.get("comp") {
            Some(&"block") => {
                if get("content-md5") != BASE64_STANDARD.encode(Md5::digest(&body)) {
                    return say(400, "", "<Error><Code>Md5Mismatch</Code></Error>");
                }
                s.blocks.insert(
                    (
                        path.into(),
                        q["blockid"]
                            .replace("%2B", "+")
                            .replace("%2F", "/")
                            .replace("%3D", "="),
                    ),
                    body,
                );
                say(201, "", "")
            }
            Some(&"blocklist") => {
                if s.objects.contains_key(path) && get("if-none-match") == "*" {
                    return say(409, "", "<Error><Code>BlobAlreadyExists</Code></Error>");
                }
                let list = String::from_utf8(body).unwrap();
                let mut whole = Vec::new();
                for id in list.split("<Uncommitted>").skip(1) {
                    let id = id.split('<').next().unwrap();
                    match s.blocks.get(&(path.to_string(), id.to_string())) {
                        Some(b) => whole.extend(b),
                        None => {
                            return say(400, "", "<Error><Code>InvalidBlockList</Code></Error>")
                        }
                    }
                }
                s.objects.insert(path.into(), whole);
                say(201, "", "")
            }
            _ => say(400, "", ""),
        };
    }
    // ------------------------------------------------------------ Google
    if let Some(n) = google {
        let n: usize = n.parse().unwrap();
        let Some((to, have)) = s.started.get_mut(n).filter(|x| !x.0.is_empty()) else {
            return say(410, "", "");
        };
        let range = get("content-range")
            .strip_prefix("bytes ")
            .unwrap()
            .to_string();
        let (at, size) = range.split_once('/').unwrap();
        let size: usize = size.parse().unwrap();
        if let Some((a, b)) = at.split_once('-') {
            let (a, b): (usize, usize) = (a.parse().unwrap(), b.parse().unwrap());
            assert_eq!(b + 1 - a, body.len());
            assert!(a <= have.len(), "a gap");
            assert!((b + 1) % (256 << 10) == 0 || b + 1 == size, "an odd piece");
            body.drain(..have.len() - a);
            have.extend(body);
        }
        if have.len() < size {
            let r = match have.len() {
                0 => String::new(),
                n => format!("Range: bytes=0-{}\r\n", n - 1),
            };
            return say(308, &r, "");
        }
        let sum = BASE64_STANDARD.encode(Md5::digest(&*have));
        let (to, have) = (to.clone(), have.clone());
        s.objects.insert(to, have);
        return say(
            200,
            &format!("x-goog-hash: crc32c=AAAAAA==\r\nx-goog-hash: md5={sum}\r\n"),
            "",
        );
    }
    if method == "POST" && get("x-goog-resumable") == "start" {
        let n = s.started.len();
        s.started.push((path.into(), Vec::new()));
        return say(
            201,
            &format!("Location: http://127.0.0.1:{port}{path}?upload_id={SECRET}{n}\r\n"),
            "",
        );
    }
    // ------------------------------------------------- Amazon, and any
    if method == "POST" {
        let line = get("content-type")
            .split_once("boundary=")
            .unwrap()
            .1
            .to_string();
        let mark = format!("--{line}\r\n").into_bytes();
        let mut fields = BTreeMap::new();
        let mut rest = &body[..];
        loop {
            rest = rest.strip_prefix(&mark[..]).unwrap();
            let e = rest.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
            let head = String::from_utf8(rest[..e].to_vec()).unwrap();
            let name = head
                .split("name=\"")
                .nth(1)
                .unwrap()
                .split('"')
                .next()
                .unwrap();
            rest = &rest[e + 4..];
            if name == "file" {
                let tail = format!("\r\n--{line}--\r\n");
                let file = rest.strip_suffix(tail.as_bytes()).unwrap().to_vec();
                let key: &String = &fields["key"];
                let t = tag(&file);
                s.objects.insert(format!("{path}{key}"), file);
                return say(204, &format!("ETag: \"{t}\"\r\n"), "");
            }
            let e = rest
                .windows(mark.len() + 2)
                .position(|w| w[2..] == mark[..])
                .unwrap();
            fields.insert(
                name.to_string(),
                String::from_utf8(rest[..e].to_vec()).unwrap(),
            );
            rest = &rest[e + 2..];
        }
    }
    if method == "PUT" {
        let t = tag(&body);
        s.objects.insert(path.into(), body);
        return say(200, &format!("ETag: \"{t}\"\r\n"), "");
    }
    say(405, "", "")
}

/// A collection whose files are some MiB, which do not compress.
fn kit(name: &str, mib: usize) -> Kit {
    let k = Kit::new(name);
    let mut x = 1u64;
    let data: Vec<u8> = (0..mib << 17)
        .flat_map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x.to_le_bytes()
        })
        .collect();
    for (i, c) in data.chunks(1 << 20).enumerate() {
        k.put(&format!("src/Windows/System32/winevt/Logs/m{i}.evtx"), c);
    }
    k
}

/// Every file of the collection is at the server as it is here, and what it
/// has verifies; and nothing that was written or said has the secret in it.
fn there(k: &Kit, s: &Server, at: &str, said: &str) {
    let copy = k.dir.join("copy");
    let _ = fs::remove_dir_all(&copy);
    fs::create_dir_all(&copy).unwrap();
    let got = s.objects();
    let (_, st) = k.status();
    let mut names: Vec<String> = st.parts.iter().map(|p| p.file_name.clone()).collect();
    names.push(format!("{}.manifest.json", st.collection));
    assert_eq!(got.len(), names.len(), "{:?}", got.keys());
    for n in &names {
        let b = got
            .get(&format!("{at}{n}"))
            .unwrap_or_else(|| panic!("{n}: {:?}", got.keys()));
        assert!(*b == fs::read(k.dir.join(n)).unwrap(), "{n} differs");
        fs::write(copy.join(n), b).unwrap();
    }
    let (c, t) = k.run(&["verify", copy.join(&names[0]).to_str().unwrap()]);
    assert_eq!(c, 0, "{t}");
    fs::remove_dir_all(&copy).unwrap();
    let up = st.upload.unwrap();
    assert_eq!(up.state, UploadState::Complete, "{up:?}");
    assert!(
        up.files.iter().all(|f| f.complete && f.sent == f.size),
        "{up:?}"
    );
    assert!(up
        .files
        .last()
        .unwrap()
        .file_name
        .ends_with(".manifest.json"));
    quiet(k, said);
}

fn quiet(k: &Kit, said: &str) {
    assert!(!said.contains(SECRET), "{said}");
    for n in k.names() {
        let p = k.dir.join(&n);
        if n == "link" || !p.is_file() || p == k.exe {
            continue;
        }
        let b = fs::read(&p).unwrap();
        let t = String::from_utf8_lossy(&b);
        assert!(!t.contains(SECRET), "{n}: {t}");
        assert!(!n.ends_with(".upload"), "{n} is left");
    }
}

fn form(s: &Server, key: &str) -> String {
    serde_json::json!({"url": s.url("/box/"), "fields": {
        "key": key, "x-amz-algorithm": "AWS4-HMAC-SHA256", "x-amz-signature": SECRET,
        "policy": BASE64_STANDARD.encode("{\"expiration\": \"2099-01-01T00:00:00Z\", \"conditions\": [[\"content-length-range\", 1, 90000000]]}")
    }})
    .to_string()
}

#[test]
fn every_service_gets_every_part_whatever_goes_wrong_on_the_way() {
    use Wrong::*;
    // one goes well in between, so that a slow machine does not use up the patience
    let all = [Cut, LoseAnswer, Say(503), Fine, Cut, LoseAnswer, Say(429)];
    let start = format!("?X-Goog-SignedHeaders=host%3Bx-goog-resumable&X-Goog-Signature={SECRET}");
    for (name, wrong) in [
        ("azure", &all[..]),
        ("form", &all),
        ("folder", &all),
        ("google", &all),
    ] {
        let k = kit(&format!("up-{name}"), 5);
        let s = Server::new(wrong);
        let (link, at) = match name {
            "azure" => (s.azure(), "/account/box/"),
            "form" => (form(&s, "case/${filename}"), "/box/case/"),
            "folder" => (s.url(&format!("/in/?token={SECRET}")), "/in/"),
            // one link for each file, the manifest's first
            _ => {
                let l: Vec<_> = (0..12).map(|i| s.url(&format!("/b/{i}{start}"))).collect();
                (l.join("\n"), "")
            }
        };
        k.put("link", link.as_bytes());
        let (c, t) = k.collect(&[
            "--part-size",
            "1MiB",
            "--upload",
            "link",
            "--upload-patience",
            "20",
        ]);
        assert_eq!(c, 0, "{name}: {t}\n{:?}", k.status().1.upload);
        if name == "google" {
            let (_, st) = k.status();
            let got = s.objects();
            for (i, f) in st.upload.unwrap().files.iter().enumerate() {
                let last = f.file_name.ends_with(".manifest.json");
                let n = if last { 0 } else { i + 1 };
                assert!(got[&format!("/b/{n}")] == fs::read(k.dir.join(&f.file_name)).unwrap());
                assert_eq!(f.confirmed_by.as_deref(), Some("md5"));
            }
            quiet(&k, &t);
        } else {
            there(&k, &s, at, &t);
        }
        assert!(s.store.lock().unwrap().wrong.is_empty(), "{name}");
        let m = k.manifest();
        assert_eq!(m.settings["upload"].source, "flag");
        assert!(
            m.settings["upload"].value["service"].is_string(),
            "{:?}",
            m.settings["upload"]
        );
    }
}

#[test]
fn a_cut_upload_goes_on_where_it_was() {
    // one file of 20 MiB in pieces of 8: the second is cut in its middle
    for name in ["azure", "google"] {
        let k = kit(&format!("on-{name}"), 20);
        let s = Server::new(&[]);
        let link = match name {
            "azure" => s.azure(),
            _ => s.url(&format!(
                "/b/one?X-Goog-SignedHeaders=host;x-goog-resumable&X-Goog-Signature={SECRET}"
            )),
        };
        k.put("link", link.as_bytes());
        // slow enough to be killed on its way
        let mut c = k
            .cmd(&[
                "collect",
                "--source",
                "src",
                "--foreground",
                "--upload",
                "link",
                "--bandwidth",
                "8MiB/s",
            ])
            .spawn()
            .unwrap();
        let t = Instant::now();
        loop {
            assert!(t.elapsed() < Duration::from_secs(60));
            std::thread::sleep(Duration::from_millis(50));
            let v = k.with(".status.json");
            let Some(st) = v
                .first()
                .and_then(|p| forensicat_core::status::Status::read(p).ok())
            else {
                continue;
            };
            if st
                .upload
                .is_some_and(|u| u.files.first().is_some_and(|f| f.sent >= 8 << 20))
            {
                break;
            }
        }
        // the collection is finished while it is still being sent
        assert_eq!(k.status().1.state, State::Complete);
        assert_eq!(k.run(&["status"]).0, 5);
        c.kill().unwrap();
        c.wait().unwrap();
        let (code, t) = k.run(&["status"]);
        assert!(code == 7 && t.contains("pounce send"), "{code} {t}");
        // neither cleanup throws away what the rest needs
        let status = k.status().0;
        let status = status.to_str().unwrap();
        assert_eq!(k.run(&["cleanup", status]).0, 0);
        let (code, t) = k.run(&["cleanup", status, "--output"]);
        assert!(
            code == 3 && t.contains("not all of the collection was uploaded"),
            "{t}"
        );
        assert_eq!(k.with(".upload").len(), usize::from(name == "google"));

        let before = s.store.lock().unwrap().taken;
        let link2 = link.clone();
        let (code, t) = if name == "google" {
            // Google's one link is for the collection alone
            k.run(&["send", status, "--foreground", "--upload", "link"])
        } else {
            k.put("link", link2.as_bytes());
            k.run(&[
                "send",
                k.with(".tar.zst")[0].to_str().unwrap(),
                "--foreground",
                "--upload",
                "link",
            ])
        };
        assert_eq!(code, 0, "{t}\n{:?}", k.status().1.upload);
        let size = fs::metadata(&k.with(".tar.zst")[0]).unwrap().len();
        let again = s.store.lock().unwrap().taken - before;
        assert!(
            again <= size - (8 << 20) + (1 << 20),
            "{again} of {size} were sent again"
        );
        if name == "azure" {
            there(&k, &s, "/account/box/", &t);
        } else {
            assert!(s.objects()["/b/one"] == fs::read(&k.with(".tar.zst")[0]).unwrap());
            quiet(&k, &t);
        }
        assert_eq!(k.run(&["status"]).0, 0);
        // and once more there is nothing left to do
        let puts = s.requests("PUT");
        assert_eq!(
            k.run(&["send", status, "--foreground", "--upload", "link"])
                .0,
            0
        );
        assert_eq!(s.requests("PUT"), puts);
        assert_eq!(k.run(&["cleanup", status, "--output"]).0, 0);
    }
}

#[test]
fn a_detached_run_gets_the_link_without_showing_it() {
    let k = kit("up-detached", 3);
    let s = Server::new(&[]);
    k.put("link", s.azure().as_bytes());
    let (c, t) = k.run(&[
        "collect",
        "--source",
        "src",
        "--upload",
        "link",
        "--bandwidth",
        "2MiB",
    ]);
    assert_eq!(c, 0, "{t}");
    #[cfg(target_os = "linux")]
    {
        let pid = t
            .lines()
            .find_map(|l| l.strip_prefix("pid "))
            .unwrap()
            .trim();
        for f in ["cmdline", "environ"] {
            let b = fs::read(format!("/proc/{pid}/{f}")).unwrap_or_default();
            assert!(!String::from_utf8_lossy(&b).contains(SECRET), "{f}");
        }
    }
    let t0 = Instant::now();
    while k.run(&["status"]).0 == 5 {
        assert!(t0.elapsed() < Duration::from_secs(60));
        std::thread::sleep(Duration::from_millis(100));
    }
    there(&k, &s, "/account/box/", &t);
    // detached as well: the same collection to another place
    let s = Server::new(&[Wrong::Cut]);
    k.put("link", s.azure().as_bytes());
    let status = k.status().0;
    let (c, t) = k.run(&["send", status.to_str().unwrap(), "--upload", "link"]);
    assert_eq!(c, 0, "{t}");
    let t0 = Instant::now();
    while k.run(&["status"]).0 == 5 {
        assert!(t0.elapsed() < Duration::from_secs(60));
        std::thread::sleep(Duration::from_millis(100));
    }
    there(&k, &s, "/account/box/", &t);
    // one that cannot start is not taken for the one before it, which went well
    let log = status.with_file_name(format!("{}.log", k.status().1.collection));
    fs::remove_file(&log).unwrap();
    fs::create_dir(&log).unwrap();
    let (c, t) = k.run(&["send", status.to_str().unwrap(), "--upload", "link"]);
    assert_eq!(c, 1, "{t}");
    assert!(t.contains("did not start"), "{t}");
}

#[test]
fn what_cannot_be_sent_is_kept_and_said() {
    // Where a connection of our own comes from nobody listens, and as long as it
    // is open no server of the tests beside this one is given that port.
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let held = TcpStream::connect(l.local_addr().unwrap()).unwrap();
    let nobody = held.local_addr().unwrap().port();
    // refused, sent elsewhere, never an answer, nobody there
    for (i, (wrong, says)) in [
        (&[Wrong::Say(403)][..], "403 Refused"),
        (&[Wrong::Say(307)], "sends the upload elsewhere"),
        (&[Wrong::Stall(30); 9], "without progress"),
        (&[], "without progress"),
        (&[Wrong::RefuseForm(403); 9], "403 LateRefusal"),
    ]
    .into_iter()
    .enumerate()
    {
        let k = kit(&format!("no-{i}"), if i == 4 { 20 } else { 1 });
        let s = Server::new(wrong);
        let link = if i == 3 {
            s.azure().replace(&s.port.to_string(), &nobody.to_string())
        } else if i == 4 {
            form(&s, "case/")
        } else {
            s.azure()
        };
        k.put("link", link.as_bytes());
        let (c, t) = k.collect(&["--upload", "link", "--upload-patience", "2", "--cleanup"]);
        assert_eq!(c, 7, "{t}");
        assert!(
            t.contains("NOT complete") && t.contains(says),
            "{says}: {t}"
        );
        let (_, st) = k.status();
        assert_eq!(st.state, State::Complete);
        assert_eq!(st.exit_code, Some(0), "the collection's own");
        assert_eq!(st.upload.unwrap().state, UploadState::Failed);
        assert!(s.objects().is_empty());
        // --cleanup leaves what pounce send needs
        assert!(k.exe.exists() && k.dir.join("link").exists());
        assert_eq!(
            k.run(&["verify", k.with(".tar.zst")[0].to_str().unwrap()])
                .0,
            0
        );
        quiet(&k, &t);
    }
}

#[test]
fn links_that_will_not_do_are_refused_before_anything_is_collected() {
    let k = Kit::new("up-bad");
    let before = k.names().len() + 1;
    let q = format!("sig={SECRET}&sv=2024-11-04");
    for (link, says) in [
        ("ftp://a.example/x".into(), "https://"),
        (format!("http://a.example/x?{q}&sr=c&sp=c"), "https://"),
        (format!("https://u:{SECRET}@a.example/x"), "user name"),
        (format!("https://a.example/box?{q}&sr=c&sp=rl"), "not to create"),
        (format!("https://a.example/box?{q}&sr=b&sp=w"), "names no container"),
        (format!("https://a.example/b/x?X-Amz-Signature={SECRET}&uploadId=1&partNumber=1"), "multipart"),
        (format!("https://a.example/b/x?X-Amz-Signature={SECRET}&X-Amz-SignedHeaders=content-type;host"), "content-type"),
        (format!("https://a.example/up/\nhttps://a.example/x?t={SECRET}"), "not both"),
        (format!("{{\"url\": \"https://a.example\", \"fields\": {{\"key\": \"a\", \"x\": \"{SECRET}\"}}}}"), "no x-amz-signature"),
        (format!("{{\"url\": \"https://a.example\", \"fields\": {SECRET}"), "JSON"),
        ("# nothing".into(), "no link in it"),
    ] {
        k.put("link", link.as_bytes());
        let (c, t) = k.collect(&["--upload", "link"]);
        assert_eq!(c, 64, "{link}: {t}");
        assert!(t.contains(says), "{link}: {t}");
        assert!(!t.contains(SECRET), "{t}");
    }
    k.put(
        "link",
        format!("https://a.example/one?t={SECRET}").as_bytes(),
    );
    let (c, t) = k.collect(&["--upload", "link", "--part-size"]);
    assert!(c == 64 && t.contains("one link for one object"), "{t}");
    // mistakes on the command line and in the settings file
    let link = format!("https://a.example/one?t={SECRET}");
    for a in [
        &["--uplod", &link][..],
        &[&link],
        &[&format!("--upload={link}")],
        &["--bandwidth", "1MiB"],
    ] {
        let (c, t) = k.collect(a);
        assert_eq!(c, 64, "{t}");
        assert!(!t.contains(SECRET), "{t}");
    }
    k.put("pounce.toml", format!("upload = {link}\n").as_bytes());
    let (c, t) = k.collect(&[]);
    assert_eq!(c, 64, "{t}");
    assert!(!t.contains(SECRET), "{t}");
    fs::remove_file(k.dir.join("pounce.toml")).unwrap();
    assert_eq!(k.names().len(), before, "nothing was started");
}

#[test]
fn the_settings_file_can_say_where_to_and_the_speed_is_kept() {
    let k = kit("up-toml", 4);
    let s = Server::new(&[]);
    k.put("pounce.toml", b"upload = \"link\"\nbandwidth = \"2MiB\"\n");
    k.put("link", s.azure().as_bytes());
    let t0 = Instant::now();
    let (c, t) = k.collect(&["--cleanup"]);
    assert_eq!(c, 0, "{t}");
    let took = t0.elapsed().as_secs_f64();
    assert!((1.9..30.0).contains(&took), "{took}");
    let m = k.manifest();
    assert_eq!(m.settings["upload"].source, "pounce.toml");
    assert_eq!(m.settings["bandwidth"].value, 2 << 20);
    // the link goes with the rest of what pounce was given
    assert!(!k.dir.join("link").exists() && !k.dir.join("pounce.toml").exists());
    assert_eq!(k.exe.exists(), cfg!(windows));
    quiet(&k, &t);
}
