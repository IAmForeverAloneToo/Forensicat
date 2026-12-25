//! Sending one file, in the way its service takes it. Every way can be tried
//! again after a failure; two of them go on where they were.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use base64::prelude::{Engine, BASE64_STANDARD};
use md5::Md5;
use sha2::{Digest, Sha256};
use ureq::http::Method;

use super::http::{Answer, Client, Fail};
use super::link::{Object, Way};

const MIB: u64 = 1 << 20;

/// How much is sent in one request where a file goes in pieces: what is
/// sent again at most when the connection is lost. More would be faster on a
/// good line, and on one that breaks often would never arrive. Google wants
/// multiples of 256 KiB, and Azure at most 4000 MiB.
const PIECE: u64 = 4 * MIB;
/// https://learn.microsoft.com/rest/api/storageservices/put-block-list
const MOST_BLOCKS: u64 = 50_000;
/// The first version of Azure's service that takes blocks from a link that
/// only allows to create.
const AZURE_CREATE: &str = "2026-04-06";

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// A file to send, and the hashes of as much of it as was read.
pub struct Source {
    path: PathBuf,
    pub name: String,
    pub size: u64,
    pub sha256: String,
    at: u64,
    sha: Sha256,
    md5: Md5,
}

impl Source {
    pub fn new(path: &Path, name: &str, size: u64, sha256: &str) -> Source {
        Source {
            path: path.into(),
            name: name.into(),
            size,
            sha256: sha256.into(),
            at: 0,
            sha: Sha256::new(),
            md5: Md5::new(),
        }
    }

    fn unreadable(&self, e: std::io::Error) -> Fail {
        Fail::Never(format!("{}: {e}", self.path.display()))
    }

    fn open(&self) -> Result<File, Fail> {
        let f = File::open(&self.path).map_err(|e| self.unreadable(e))?;
        let n = f.metadata().map_err(|e| self.unreadable(e))?.len();
        if n != self.size {
            return Err(self.changed());
        }
        Ok(f)
    }

    fn changed(&self) -> Fail {
        Fail::Never(format!(
            "{} is not as it was written: its size or SHA-256 is another",
            self.path.display()
        ))
    }

    fn hash(&mut self, b: &[u8]) {
        self.sha.update(b);
        self.md5.update(b);
        self.at += b.len() as u64;
    }

    /// The bytes from `from` on, at most `len`. What lies before them is read
    /// for the hashes if it was not yet.
    fn piece(&mut self, from: u64, len: u64) -> Result<Vec<u8>, Fail> {
        let mut f = self.open()?;
        let end = (from + len).min(self.size);
        let mut b = Vec::new();
        while self.at < from {
            crate::stop::check().map_err(|e| Fail::Stopped(e.to_string()))?;
            let n = (from - self.at).min(MIB);
            self.read(&mut f, self.at, n, &mut b)?;
            self.hash(&b);
        }
        self.read(&mut f, from, end - from, &mut b)?;
        if self.at < end {
            let new = (self.at - from) as usize;
            self.hash(&b[new..]);
        }
        Ok(b)
    }

    fn read(&self, f: &mut File, at: u64, n: u64, b: &mut Vec<u8>) -> Result<(), Fail> {
        b.clear();
        f.seek(SeekFrom::Start(at))
            .and_then(|_| f.take(n).read_to_end(b))
            .map_err(|e| self.unreadable(e))?;
        if b.len() as u64 != n {
            return Err(self.changed());
        }
        Ok(())
    }

    /// Whether what was read is what was written, once all of it was.
    fn check(&self) -> Result<(), Fail> {
        if self.at == self.size && hex(&self.sha.clone().finalize()) != self.sha256 {
            return Err(self.changed());
        }
        Ok(())
    }

    /// The MD5 of the file, once all of it was read.
    fn md5(&self) -> Option<[u8; 16]> {
        (self.at == self.size).then(|| self.md5.clone().finalize().into())
    }
}

/// The whole file as a request's body, hashed on its way.
struct Whole<'a> {
    src: &'a mut Source,
    file: File,
}

impl Read for Whole<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.file.read(buf)?;
        self.src.hash(&buf[..n]);
        Ok(n)
    }
}

/// The addresses of the resumable uploads that were started, so that they
/// can be gone on with after pounce was killed. Whoever has one can finish
/// that one file, so it lies in a file of its own, which only the owner of
/// the collection reads.
pub struct Sessions {
    path: PathBuf,
    of: BTreeMap<String, String>,
}

impl Sessions {
    pub fn read(path: &Path) -> Sessions {
        let of = std::fs::read(path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        Sessions {
            path: path.into(),
            of,
        }
    }

    fn set(&mut self, id: &str, to: Option<String>) {
        match to {
            Some(t) => self.of.insert(id.into(), t),
            None => self.of.remove(id),
        };
        if self.of.is_empty() {
            let _ = std::fs::remove_file(&self.path);
            return;
        }
        // that it cannot be written costs a restart of the file, at worst
        let mut o = File::options();
        o.create(true).write(true).truncate(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
        if let Ok(f) = o.open(&self.path) {
            let _ = serde_json::to_writer(f, &self.of);
        }
    }
}

/// What a file's sending knows from one try to the next.
pub struct Going {
    /// How much the service has confirmed.
    pub sent: u64,
    /// The list of the blocks was sent, and maybe taken.
    committed: bool,
    /// How often a file was begun again because the service lost its start.
    restarts: u32,
}

impl Going {
    /// On from where an earlier pounce was. When it had sent all of the
    /// file, it may have finished it as well.
    pub fn from(sent: u64, size: u64) -> Going {
        Going {
            sent,
            committed: sent == size,
            restarts: 0,
        }
    }
}

/// What the service confirmed the content with, if with anything.
type Done = Option<String>;

pub struct Sender<'a> {
    pub client: &'a mut Client,
    pub sessions: &'a mut Sessions,
    /// Told of every byte that is confirmed.
    pub told: &'a dyn Fn(u64),
}

impl Sender<'_> {
    /// Try once to send what is left of a file.
    pub fn once(&mut self, src: &mut Source, to: &Object, g: &mut Going) -> Result<Done, Fail> {
        match &to.way {
            Way::Blocks { newest } => self.blocks(src, &to.url, *newest, g),
            Way::Start | Way::Session => self.resumable(src, to, g),
            Way::Put => self.put(src, &to.url),
            Way::Form(fields) => self.form(src, &to.url, fields),
        }
    }

    fn at(&self, g: &mut Going, sent: u64) {
        g.sent = sent;
        (self.told)(sent);
    }

    /// Begin the file again, but not for ever.
    fn restart(&self, g: &mut Going, why: String) -> Fail {
        g.restarts += 1;
        g.committed = false;
        self.at(g, 0);
        if g.restarts > 3 {
            return Fail::Never(format!("{why}, again and again"));
        }
        Fail::Again(format!("{why}; the file is sent from its start"), None)
    }

    /// https://learn.microsoft.com/rest/api/storageservices/put-block
    fn blocks(
        &mut self,
        src: &mut Source,
        url: &str,
        newest: bool,
        g: &mut Going,
    ) -> Result<Done, Fail> {
        let version = [("x-ms-version", AZURE_CREATE)];
        let version = if newest { &version[..] } else { &[] };
        let block = block_size(src.size);
        let id = |i: u64| {
            // the same after a restart, and never that of another content
            let s = format!("{:.16}-{:05}-{i:07}", src.sha256, block / MIB);
            BASE64_STANDARD.encode(s)
        };
        let ids: Vec<String> = (0..src.size.div_ceil(block)).map(id).collect();
        let mut at = g.sent - g.sent % block;
        while at < src.size && g.sent < src.size {
            let b = src.piece(at, block)?;
            let sum = BASE64_STANDARD.encode(Md5::digest(&b));
            let i = &ids[(at / block) as usize];
            let to = format!("{url}&comp=block&blockid={}", encode(i));
            let mut h = vec![("content-md5", sum.as_str())];
            h.extend(version);
            let a = self
                .client
                .send(Method::PUT, &to, &h, &mut &b[..], b.len() as u64)?;
            if a.status != 201 {
                return Err(a.fail());
            }
            at += b.len() as u64;
            self.at(g, at);
        }
        // reads what an earlier pounce has sent, for the hashes
        src.piece(src.size, 0)?;
        src.check()?;
        let sum = BASE64_STANDARD.encode(src.md5().expect("all of it was read"));
        let list: String = ids
            .iter()
            .map(|i| format!("<Uncommitted>{i}</Uncommitted>"))
            .collect();
        let list =
            format!("<?xml version=\"1.0\" encoding=\"utf-8\"?><BlockList>{list}</BlockList>");
        let mut h = vec![
            ("if-none-match", "*"),
            ("x-ms-blob-content-type", "application/octet-stream"),
            ("x-ms-blob-content-md5", sum.as_str()),
            ("x-ms-meta-sha256", src.sha256.as_str()),
        ];
        h.extend(version);
        let before = std::mem::replace(&mut g.committed, true);
        let to = format!("{url}&comp=blocklist");
        let a = self.client.send(
            Method::PUT,
            &to,
            &h,
            &mut list.as_bytes(),
            list.len() as u64,
        )?;
        match (a.status, a.code()) {
            (201, _) => Ok(Some("md5 of each block".into())),
            // the answer to the one before was lost
            (409 | 412, Some("BlobAlreadyExists" | "ConditionNotMet")) if before => Ok(None),
            (409 | 412, Some("BlobAlreadyExists" | "ConditionNotMet")) => Err(Fail::Never(
                format!("{} is there already, and is not overwritten", src.name),
            )),
            (400, Some("InvalidBlockList")) => {
                Err(self.restart(g, "the service no longer has the blocks sent before".into()))
            }
            _ => Err(a.fail()),
        }
    }

    /// https://docs.cloud.google.com/storage/docs/performing-resumable-uploads
    fn resumable(&mut self, src: &mut Source, to: &Object, g: &mut Going) -> Result<Done, Fail> {
        let own = to.way == Way::Start;
        let mut fresh = false;
        let session = match self.sessions.of.get(&to.id) {
            _ if !own => to.url.clone(),
            Some(s) => {
                let s = s.clone();
                self.client.secrets.add_url(&s, false);
                s
            }
            None => {
                let h = [("x-goog-resumable", "start")];
                let a = self
                    .client
                    .send(Method::POST, &to.url, &h, &mut std::io::empty(), 0)?;
                let s = a.header("location").map(str::to_string);
                let Some(s) = s.filter(|_| matches!(a.status, 200 | 201)) else {
                    return Err(match a.status {
                        200..=299 => {
                            Fail::Never(format!("{}, but gave no address to send to", a.said()))
                        }
                        _ => a.fail(),
                    });
                };
                self.client.secrets.add_url(&s, false);
                // it is as secret as the link: no less protected on its way
                if to.url.starts_with("https:") && !s.starts_with("https:") {
                    return Err(Fail::Never(
                        "the service names an address without https to send to".into(),
                    ));
                }
                self.sessions.set(&to.id, Some(s.clone()));
                self.at(g, 0);
                fresh = true;
                s
            }
        };
        let size = src.size;
        if !fresh {
            // where it stands is asked, never assumed
            let range = format!("bytes */{size}");
            let h = [("content-range", range.as_str())];
            let a = self
                .client
                .send(Method::PUT, &session, &h, &mut std::io::empty(), 0)?;
            if let Some(done) = self.took(&a, src, to, g)? {
                return Ok(done);
            }
        }
        loop {
            let from = g.sent;
            let b = src.piece(from, PIECE)?;
            src.check()?;
            let range = match b.len() as u64 {
                0 => format!("bytes */{size}"),
                n => format!("bytes {from}-{}/{size}", from + n - 1),
            };
            let h = [("content-range", range.as_str())];
            let a = self
                .client
                .send(Method::PUT, &session, &h, &mut &b[..], b.len() as u64)?;
            if let Some(done) = self.took(&a, src, to, g)? {
                return Ok(done);
            }
            if g.sent <= from {
                return Err(Fail::Again(
                    "the service has kept nothing of what was sent".into(),
                    None,
                ));
            }
        }
    }

    /// What an answer of a resumable upload says of the file: whole, or how
    /// far it is.
    fn took(
        &mut self,
        a: &Answer,
        src: &mut Source,
        to: &Object,
        g: &mut Going,
    ) -> Result<Option<Done>, Fail> {
        match a.status {
            200 | 201 => {
                src.piece(src.size, 0)?;
                src.check()?;
                self.sessions.set(&to.id, None);
                self.at(g, src.size);
                confirmed(a, src).map(Some)
            }
            308 => {
                // `bytes=0-N`; none when it has nothing
                let n = match a.header("range") {
                    None => 0,
                    Some(r) => r
                        .rsplit_once('-')
                        .and_then(|(_, n)| n.trim().parse::<u64>().ok())
                        .map(|n| n + 1)
                        .filter(|n| *n <= src.size)
                        .ok_or_else(|| {
                            Fail::Never(
                                "the service says it has more of the file than there is".into(),
                            )
                        })?,
                };
                self.at(g, n);
                Ok(None)
            }
            404 | 410 if to.way == Way::Start => {
                self.sessions.set(&to.id, None);
                Err(self.restart(
                    g,
                    "the service has dropped the upload that was started".into(),
                ))
            }
            _ => Err(a.fail()),
        }
    }

    fn whole<'s>(&self, src: &'s mut Source) -> Result<Whole<'s>, Fail> {
        let file = src.open()?;
        src.at = 0;
        src.sha = Sha256::new();
        src.md5 = Md5::new();
        Ok(Whole { src, file })
    }

    fn put(&mut self, src: &mut Source, url: &str) -> Result<Done, Fail> {
        let size = src.size;
        let mut w = self.whole(src)?;
        let a = self.client.send(Method::PUT, url, &[], &mut w, size)?;
        self.sent_whole(a, src)
    }

    /// https://docs.aws.amazon.com/AmazonS3/latest/API/RESTObjectPOST.html
    fn form(
        &mut self,
        src: &mut Source,
        url: &str,
        fields: &[(String, String)],
    ) -> Result<Done, Fail> {
        let line = format!("pounce-{:.40}", src.sha256);
        let mut head = String::new();
        for (k, v) in fields {
            head.push_str(&format!(
                "--{line}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n"
            ));
        }
        // the file goes last: what follows it is not read
        head.push_str(&format!(
            "--{line}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{}\"\r\nContent-Type: application/octet-stream\r\n\r\n",
            src.name
        ));
        let tail = format!("\r\n--{line}--\r\n");
        let length = head.len() as u64 + src.size + tail.len() as u64;
        let kind = format!("multipart/form-data; boundary={line}");
        let w = self.whole(src)?;
        let mut body = head.as_bytes().chain(w).chain(tail.as_bytes());
        let h = [("content-type", kind.as_str())];
        let a = self.client.send(Method::POST, url, &h, &mut body, length)?;
        drop(body);
        self.sent_whole(a, src)
    }

    fn sent_whole(&mut self, a: Answer, src: &mut Source) -> Result<Done, Fail> {
        if !(200..300).contains(&a.status) {
            return Err(a.fail());
        }
        if src.at != src.size {
            // it said yes to something it has not had
            return Err(Fail::Never(format!(
                "{} before it had the whole file",
                a.said()
            )));
        }
        src.check()?;
        (self.told)(src.size);
        confirmed(&a, src)
    }
}

/// Compare the content's MD5 with what the service says it has, where it
/// says so.
fn confirmed(a: &Answer, src: &Source) -> Result<Done, Fail> {
    let Some(ours) = src.md5() else {
        return Ok(None);
    };
    // Google: `crc32c=...,md5=...`, in one header or two
    let google = a
        .headers("x-goog-hash")
        .flat_map(|v| v.split(','))
        .find_map(|p| p.trim().strip_prefix("md5="));
    if let Some(m) = google {
        if BASE64_STANDARD.decode(m).ok().as_deref() != Some(&ours[..]) {
            return Err(Fail::Never(
                "the service has another content than was sent: its MD5 differs".into(),
            ));
        }
        return Ok(Some("md5".into()));
    }
    // Amazon S3: the MD5 for most objects, and something else for the
    // encrypted ones, so only its being the same says anything
    let tag = a.header("etag").map(|e| e.trim_matches('"'));
    Ok((tag == Some(&hex(&ours)[..])).then(|| "md5".into()))
}

/// Large enough that the number of blocks is allowed.
fn block_size(size: u64) -> u64 {
    PIECE.max(size.div_ceil(MOST_BLOCKS).next_multiple_of(MIB))
}

/// Base64 in a query.
fn encode(s: &str) -> String {
    s.replace('+', "%2B")
        .replace('/', "%2F")
        .replace('=', "%3D")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_large_file_fits_into_the_blocks_there_are() {
        assert_eq!(block_size(1), PIECE);
        assert_eq!(block_size(PIECE * MOST_BLOCKS), PIECE);
        for size in [PIECE * MOST_BLOCKS + 1, 5 << 40] {
            let b = block_size(size);
            assert!(b > PIECE && b.is_multiple_of(MIB) && size.div_ceil(b) <= MOST_BLOCKS);
        }
    }

    #[test]
    fn a_piece_is_hashed_once_whatever_is_read_again() {
        let dir = std::env::temp_dir().join(format!("pounce-piece-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("f");
        let data: Vec<u8> = (0..3_000_000u32).map(|i| (i * 7 % 251) as u8).collect();
        std::fs::write(&p, &data).unwrap();
        let sha = hex(&Sha256::digest(&data));
        let mut s = Source::new(&p, "f", data.len() as u64, &sha);
        // on from the middle, as after a restart; then back, then the rest
        assert_eq!(
            s.piece(1_500_000, 100_000).unwrap(),
            &data[1_500_000..1_600_000]
        );
        assert!(s.md5().is_none());
        assert_eq!(
            s.piece(1_550_000, 100_000).unwrap(),
            &data[1_550_000..1_650_000]
        );
        assert_eq!(s.piece(0, 10).unwrap(), &data[..10]);
        assert_eq!(
            s.piece(1_650_000, u64::MAX >> 1).unwrap(),
            &data[1_650_000..]
        );
        s.check().unwrap();
        assert_eq!(s.md5().unwrap()[..], Md5::digest(&data)[..]);
        // another content of the same size, and another size
        std::fs::write(&p, vec![0u8; data.len()]).unwrap();
        let mut s = Source::new(&p, "f", data.len() as u64, &sha);
        s.piece(s.size, 0).unwrap();
        assert!(matches!(s.check(), Err(Fail::Never(_))));
        std::fs::write(&p, b"x").unwrap();
        assert!(matches!(s.piece(0, 1), Err(Fail::Never(_))));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
