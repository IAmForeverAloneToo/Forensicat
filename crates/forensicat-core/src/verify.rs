//! `verify`: prove a collection is whole before anyone spends hours parsing
//! it, and read it back.
//!
//! Checks, each reported on its own:
//! 1. The manifest beside the collection parses, names this file and a
//!    format version this reads, and (when an expected SHA-256 is given, from
//!    the status file or the case notes) hashes to it.
//! 2. Every file of the collection is there and as long as recorded.
//! 3. Every data segment's bytes hash to the manifest's SHA-256, decompress
//!    on their own, and hold exactly the entries the manifest places there,
//!    with the manifest's sizes and SHA-256s.
//! 4. The final segment starts where the last data segment ends, holds the
//!    collection log and a byte-identical manifest, then the end-of-archive
//!    marker, and nothing follows it.
//! 5. Every file the manifest says was stored is found exactly once; files
//!    it records as failed are not; no entry is unaccounted for.
//!
//! Damage does not end it: it goes on with what can still be read, and names
//! every file whose content it could not find whole.
//!
//! An encrypted collection needs a private key for all of this. Without one,
//! its files can only be compared with the hashes in the status file.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::File;
use std::io::{self, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::crypt::{is_age, Identities};
use crate::layout::{Kind, Layout};
use crate::manifest::{
    FileStatus, Manifest, Part, TargetStatus, FORMAT, FORMAT_VERSION, LOG_ENTRY, MANIFEST_ENTRY,
    OLDEST_VERSION,
};
use crate::status::Status;
use crate::tar::{Item, Reader};
use crate::writer::{hex, sha256_file};

/// Which codec a collection file starts with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Detected {
    Zstd,
    Xz,
}

/// The codec of a file that starts like a zstd frame or an .xz stream.
pub fn sniff(path: &Path) -> io::Result<Option<Detected>> {
    let m = first_bytes(path, 6)?;
    Ok(if m.starts_with(&[0x28, 0xB5, 0x2F, 0xFD]) {
        Some(Detected::Zstd)
    } else if m == [0xFD, b'7', b'z', b'X', b'Z', 0x00] {
        Some(Detected::Xz)
    } else {
        None
    })
}

fn first_bytes(path: &Path, n: u64) -> io::Result<Vec<u8>> {
    let mut v = Vec::new();
    File::open(path)?.take(n).read_to_end(&mut v)?;
    Ok(v)
}

fn starts_like_age(path: &Path) -> bool {
    first_bytes(path, 32).is_ok_and(|b| is_age(&b))
}

/// The manifest beside a collection, given any file of it: the readable one
/// if it is there, and else the encrypted one if that is.
pub fn manifest_path(collection: &Path) -> Option<PathBuf> {
    let l = Layout::of(collection)?;
    let (plain, age) = (l.manifest(false), l.manifest(true));
    Some(if !plain.is_file() && age.is_file() {
        age
    } else {
        plain
    })
}

/// A file of a collection, going by its name and first bytes, or the name
/// (`X.tar.zst`) of one that is there in parts. Its manifest is not required
/// here: a collection whose manifest is missing is still a collection, and
/// verify reports it as not intact.
pub fn looks_like_collection(path: &Path) -> bool {
    let (Some(l), Some(k)) = (Layout::of(path), Layout::kind_of(path)) else {
        return false;
    };
    if !path.is_file() {
        return !path.exists() && k.part.is_none() && !l.files().is_empty();
    }
    // only the first part starts like something
    k.part.is_some_and(|n| n > 1 && !k.encrypted)
        || if k.encrypted {
            starts_like_age(path)
        } else {
            matches!(sniff(path), Ok(Some(_)))
        }
}

/// Whether a collection, or the manifest beside it, needs a private key.
pub fn is_locked(path: &Path) -> bool {
    Layout::of(path).is_some_and(|l| pick(&l, path).iter().any(|(k, _)| k.encrypted))
        || manifest_path(path).is_some_and(|p| starts_like_age(&p))
}

/// Every file `path`'s collection consists of, itself included.
pub fn collection_files(path: &Path) -> Vec<PathBuf> {
    match Layout::of(path) {
        Some(l) => pick(&l, path).into_iter().map(|(_, p)| p).collect(),
        None => vec![path.to_path_buf()],
    }
}

/// Which of the files that are there to read: the one `path` names when it
/// is the whole collection, and else the parts, encrypted only if there are
/// no others.
fn pick(l: &Layout, path: &Path) -> Vec<(Kind, PathBuf)> {
    let all = l.files();
    let of = |single: bool, encrypted: bool| -> Vec<(Kind, PathBuf)> {
        all.iter()
            .filter(|(k, _)| k.part.is_none() == single && k.encrypted == encrypted)
            .cloned()
            .collect()
    };
    let named = Layout::kind_of(path).filter(|_| path.is_file());
    if let Some(k) = named {
        return of(k.part.is_none(), k.encrypted);
    }
    [(true, false), (false, false), (true, true), (false, true)]
        .into_iter()
        .map(|(s, e)| of(s, e))
        .find(|v| !v.is_empty())
        .unwrap_or_default()
}

#[derive(Debug, Clone, Serialize)]
pub struct Problem {
    pub code: &'static str,
    pub path: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub collection: String,
    pub manifest_file: Option<String>,
    pub manifest_sha256: Option<String>,
    pub expected_manifest_sha256: Option<String>,
    pub codec: Option<Detected>,
    /// The bytes in the collection's files.
    pub size: u64,
    pub encrypted: bool,
    /// False when nothing could be decrypted, for want of a private key: the
    /// files were at most compared with the hashes taken as they were
    /// written.
    pub contents_checked: bool,
    /// The files it should consist of, and how each one is.
    pub parts: Vec<PartReport>,
    pub segments_checked: usize,
    pub entries_checked: u64,
    pub bytes_checked: u64,
    /// For a run that did not finish: how many of the segments its status
    /// file lists are whole.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub finished_segments_intact: Option<usize>,
    pub files_complete: u64,
    pub files_partial: u64,
    pub files_failed: u64,
    /// Targets the manifest records as partial or failed. One can be that
    /// with no file to show for it, such as a folder that could not be read.
    pub targets_incomplete: u64,
    /// Files the manifest records as partial or failed, with the reason.
    pub recorded_problems: Vec<Problem>,
    /// Anything that makes the collection untrustworthy as a whole.
    pub problems: Vec<Problem>,
    /// The collected files (their paths in the collection) whose content was
    /// not found whole, as far as the manifest could be read. A file that is
    /// a link is among them when its own entry or the one it links to is
    /// lost.
    pub files_affected: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PartState {
    /// There, and what was read of it is right.
    Good,
    /// There, and it has the hash it had when it was written; what is in it
    /// was not looked at.
    AsWritten,
    /// There, with nothing to check it against.
    Unchecked,
    Missing,
    Damaged,
}

#[derive(Debug, Clone, Serialize)]
pub struct PartReport {
    pub index: u32,
    pub file_name: String,
    pub state: PartState,
}

impl Report {
    /// The collection matches its manifest byte for byte.
    pub fn intact(&self) -> bool {
        self.problems.is_empty() && self.contents_checked
    }
    /// 0: intact and every file complete; 3: intact, but the manifest
    /// records partial or failed files; 2: not intact; 4: nothing wrong was
    /// found, but it is encrypted and its contents were not checked.
    pub fn exit_code(&self) -> i32 {
        if !self.problems.is_empty() {
            2
        } else if !self.contents_checked {
            4
        } else if self.files_partial + self.files_failed + self.targets_incomplete > 0 {
            3
        } else {
            0
        }
    }
}

impl Report {
    /// It is encrypted and was not opened, and every file of it is as it was
    /// written.
    pub fn as_written(&self) -> bool {
        !self.contents_checked
            && self.problems.is_empty()
            && !self.parts.is_empty()
            && self.parts.iter().all(|p| p.state == PartState::AsWritten)
    }

    /// What to say when the contents were not checked.
    pub fn unchecked_note(&self) -> String {
        let how = if !self.problems.is_empty() {
            "and something is wrong with its files (see problems)"
        } else if self.as_written() {
            "its files have the hashes they had when they were written"
        } else {
            "and no status file beside it has the hashes of all its files"
        };
        format!("the collection is encrypted: its contents were not checked, {how}. --identity <key file> opens it")
    }
}

fn problem(code: &'static str, path: Option<&str>, message: impl Into<String>) -> Problem {
    Problem {
        code,
        path: path.map(str::to_string),
        message: message.into(),
    }
}

/// Decompress `r` as one or more concatenated streams of `codec`.
pub fn decoder<'a, R: Read + 'a>(codec: Detected, r: R) -> io::Result<Box<dyn Read + 'a>> {
    Ok(match codec {
        Detected::Zstd => Box::new(zstd::stream::read::Decoder::new(r)?),
        Detected::Xz => Box::new(liblzma::read::XzDecoder::new_multi_decoder(r)),
    })
}

/// Hashes everything read through it.
struct HashRead<R> {
    r: R,
    h: Sha256,
    n: u64,
}

impl<R: Read> Read for HashRead<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.r.read(buf)?;
        self.h.update(&buf[..n]);
        self.n += n as u64;
        Ok(n)
    }
}

/// Writes nothing, hashes everything.
struct HashSink {
    h: Sha256,
    n: u64,
}

impl Write for HashSink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.h.update(buf);
        self.n += buf.len() as u64;
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// What to do with each stored file while verifying.
pub trait Visit {
    /// Called for each data entry, then for the collection log and the
    /// manifest in the final segment, in archive order; a data entry's
    /// `data` must be read to its end or not at all (verify hashes whatever
    /// is left).
    fn file(&mut self, name: &str, size: u64, data: &mut dyn Read) -> io::Result<()>;
    /// Called for an entry that is a link: `name` has the content of
    /// `target`, which `file` was called for before.
    fn link(&mut self, name: &str, target: &str) -> io::Result<()>;
}

struct NoVisit;
impl Visit for NoVisit {
    fn file(&mut self, _: &str, _: u64, _: &mut dyn Read) -> io::Result<()> {
        Ok(())
    }
    fn link(&mut self, _: &str, _: &str) -> io::Result<()> {
        Ok(())
    }
}

/// Verify `collection` against the manifest beside it.
pub fn verify(collection: &Path, expected_manifest_sha256: Option<&str>) -> Report {
    verify_visit(collection, expected_manifest_sha256, None, &mut NoVisit)
}

/// The same with the private keys that open it, if it is encrypted.
pub fn verify_with(
    collection: &Path,
    expected_manifest_sha256: Option<&str>,
    ids: Option<&Identities>,
) -> Report {
    verify_visit(collection, expected_manifest_sha256, ids, &mut NoVisit)
}

/// One file of the collection, as it should be.
struct Piece {
    part: Part,
    path: PathBuf,
    encrypted: bool,
    /// How long it is, if it is there.
    found: Option<u64>,
}

/// The collection's files as the one stream they hold.
struct Stream<'a> {
    pieces: Vec<Piece>,
    ids: Option<&'a Identities>,
}

impl Stream<'_> {
    /// Reads `len` bytes from `offset` (or to the end), hashing them.
    fn range(&self, offset: u64, len: Option<u64>) -> HashRead<Range<'_>> {
        HashRead {
            r: Range {
                s: self,
                pos: offset,
                left: len.unwrap_or(u64::MAX),
                next: None,
                open: None,
                failed: None,
            },
            h: Sha256::new(),
            n: 0,
        }
    }

    /// The pieces that hold some of these bytes.
    fn holding(&self, offset: u64, len: Option<u64>) -> impl Iterator<Item = usize> + '_ {
        let end = len.map_or(u64::MAX, |n| offset.saturating_add(n));
        self.pieces
            .iter()
            .enumerate()
            .filter(move |(_, p)| {
                let stop = p
                    .part
                    .length
                    .map_or(u64::MAX, |n| p.part.offset.saturating_add(n));
                p.part.offset < end && stop > offset
            })
            .map(|(i, _)| i)
    }
}

/// Reads on from one piece to the next.
struct Range<'a> {
    s: &'a Stream<'a>,
    pos: u64,
    left: u64,
    /// The piece after the open one.
    next: Option<usize>,
    /// The open piece, and how much of it is still to come, if that is known.
    open: Option<(Box<dyn Read + 'a>, Option<u64>)>,
    /// An error ends it: reading on would leave a hole.
    failed: Option<(io::ErrorKind, String)>,
}

impl Range<'_> {
    fn open_at(&mut self, i: usize) -> io::Result<()> {
        let p = &self.s.pieces[i];
        let skip = self
            .pos
            .checked_sub(p.part.offset)
            .ok_or_else(|| io::Error::other("the parts do not follow each other"))?;
        let named = |e: io::Error| io::Error::new(e.kind(), format!("{}: {e}", p.part.file_name));
        let mut f = File::open(&p.path).map_err(named)?;
        let r: Box<dyn Read> = if p.encrypted {
            let ids = self
                .s
                .ids
                .ok_or_else(|| io::Error::other("no private key was given"))?;
            Box::new(ids.open_at(f, skip).map_err(named)?)
        } else {
            f.seek(SeekFrom::Start(skip))?;
            Box::new(BufReader::with_capacity(1 << 20, f))
        };
        self.open = Some((r, p.part.length.map(|n| n.saturating_sub(skip))));
        self.next = Some(i + 1);
        Ok(())
    }
}

impl Read for Range<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if let Some((k, why)) = &self.failed {
            return Err(io::Error::new(*k, why.clone()));
        }
        let r = self.read_on(buf);
        if let Err(e) = &r {
            if e.kind() != io::ErrorKind::Interrupted {
                self.failed = Some((e.kind(), e.to_string()));
            }
        }
        r
    }
}

impl Range<'_> {
    fn read_on(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let ended = |what: String| Err(io::Error::new(io::ErrorKind::UnexpectedEof, what));
        loop {
            let want = self.left.min(buf.len() as u64);
            if want == 0 {
                return Ok(0);
            }
            if let Some((r, left)) = &mut self.open {
                let want = left.map_or(want, |n| n.min(want));
                if want > 0 {
                    let n = r.read(&mut buf[..want as usize])? as u64;
                    if n == 0 {
                        let Some(n) = left else {
                            // the last piece: nothing comes after it
                            return Ok(0);
                        };
                        let name = &self.s.pieces[self.next.unwrap_or(1) - 1].part.file_name;
                        return ended(format!("{name} ends {n} bytes early"));
                    }
                    self.pos += n;
                    self.left -= n;
                    if let Some(l) = left {
                        *l -= n;
                    }
                    return Ok(n as usize);
                }
                self.open = None;
            }
            let i = match self.next {
                Some(i) => i,
                None => match self.s.holding(self.pos, Some(1)).next() {
                    Some(i) => i,
                    None => return Ok(0),
                },
            };
            match self.s.pieces.get(i) {
                Some(p) if p.found.is_none() => {
                    return ended(format!("{} is missing", p.part.file_name));
                }
                Some(_) => self.open_at(i)?,
                None => return Ok(0),
            }
        }
    }
}

/// Verify, handing every stored file's bytes to `visit` as they are read
/// (extraction rides on this, so nothing is extracted that was not checked
/// in the same pass). `ids` opens an encrypted collection.
pub fn verify_visit(
    collection: &Path,
    expected_manifest_sha256: Option<&str>,
    ids: Option<&Identities>,
    visit: &mut dyn Visit,
) -> Report {
    let mut rep = Report {
        collection: collection.to_string_lossy().into_owned(),
        manifest_file: None,
        manifest_sha256: None,
        expected_manifest_sha256: expected_manifest_sha256.map(str::to_ascii_lowercase),
        codec: None,
        size: 0,
        encrypted: false,
        contents_checked: true,
        parts: Vec::new(),
        segments_checked: 0,
        entries_checked: 0,
        bytes_checked: 0,
        finished_segments_intact: None,
        files_complete: 0,
        files_partial: 0,
        files_failed: 0,
        targets_incomplete: 0,
        recorded_problems: Vec::new(),
        problems: Vec::new(),
        files_affected: Vec::new(),
    };
    let Some(layout) = Layout::of(collection) else {
        rep.problems.push(match std::fs::metadata(collection) {
            Err(e) => problem("collection.unreadable", None, e.to_string()),
            Ok(_) if !matches!(sniff(collection), Ok(Some(_))) => problem(
                "collection.not_a_collection",
                None,
                "the file starts like neither a zstd frame nor an .xz stream",
            ),
            Ok(_) => problem(
                "manifest.missing",
                None,
                "the collection's name does not end in .tar.zst or .tar.xz (with a part's number and .age after it, if it has them), so its manifest cannot be found beside it",
            ),
        });
        return rep;
    };
    let there = pick(&layout, collection);
    let Some((first, first_path)) = there.first().cloned() else {
        let why = match std::fs::metadata(collection) {
            Err(e) => e.to_string(),
            Ok(_) => "not a file".into(),
        };
        rep.problems
            .push(problem("collection.unreadable", None, why));
        return rep;
    };
    let sizes: BTreeMap<Kind, u64> = there
        .iter()
        .filter_map(|(k, p)| Some((*k, std::fs::metadata(p).ok()?.len())))
        .collect();
    let size: u64 = sizes.values().sum();
    rep.size = size;
    rep.encrypted = first.encrypted;
    let by_name = if layout.base.ends_with(".xz") {
        Detected::Xz
    } else {
        Detected::Zstd
    };
    // what a part other than the first starts like says nothing
    let codec = if first.encrypted || first.part.is_some_and(|n| n > 1) {
        by_name
    } else {
        match sniff(&first_path) {
            Ok(Some(c)) => c,
            Ok(None) => {
                rep.problems.push(problem(
                    "collection.not_a_collection",
                    None,
                    if size == 0 {
                        "the file is empty"
                    } else {
                        "the file starts like neither a zstd frame nor an .xz stream"
                    },
                ));
                // a run killed before the first segment was written leaves
                // an empty file; of damaged parts, the others may be good
                if size == 0 {
                    unfinished(&layout, first, by_name, &sizes, ids, &mut rep);
                    return rep;
                }
                if first.part.is_none() {
                    return rep;
                }
                by_name
            }
            Err(e) => {
                rep.problems
                    .push(problem("collection.unreadable", None, e.to_string()));
                return rep;
            }
        }
    };
    rep.codec = Some(codec);
    let mpath = manifest_path(collection).expect("it has a layout");
    rep.manifest_file = Some(mpath.to_string_lossy().into_owned());
    let mbytes = match std::fs::read(&mpath) {
        Ok(b) => b,
        Err(e) => {
            rep.problems.push(problem(
                "manifest.missing",
                None,
                format!(
                    "cannot read {}: {e}; a collection without its manifest did not finish, or the manifest was not copied with it",
                    mpath.display()
                ),
            ));
            unfinished(&layout, first, codec, &sizes, ids, &mut rep);
            return rep;
        }
    };
    let locked = mpath == layout.manifest(true);
    if ids.is_none() && (locked || first.encrypted) {
        as_written(&layout, first, &sizes, locked.then_some(&mbytes), &mut rep);
        return rep;
    }
    let mbytes = match ids.filter(|_| locked) {
        None => mbytes,
        Some(ids) => match ids.decrypt(&mbytes) {
            Ok(b) => b,
            Err(e) => {
                rep.problems.push(problem(
                    "manifest.undecryptable",
                    None,
                    format!("{}: {e}", mpath.display()),
                ));
                return rep;
            }
        },
    };
    let msha = hex(&Sha256::digest(&mbytes));
    rep.manifest_sha256 = Some(msha.clone());
    if let Some(exp) = &rep.expected_manifest_sha256 {
        if *exp != msha {
            rep.problems.push(problem(
                "manifest.hash_mismatch",
                None,
                format!("the manifest hashes to {msha}, not the expected {exp}"),
            ));
        }
    }
    let manifest: Manifest = match serde_json::from_slice(&mbytes) {
        Ok(m) => m,
        Err(e) => {
            // a later version may well hold what this one cannot parse
            let v: Option<serde_json::Value> = serde_json::from_slice(&mbytes).ok();
            let v = v.as_ref().and_then(|v| v.get("format_version")?.as_u64());
            rep.problems.push(match v {
                Some(v) if v > u64::from(FORMAT_VERSION) => unsupported(FORMAT, v),
                _ => problem("manifest.unreadable", None, e.to_string()),
            });
            return rep;
        }
    };
    if manifest.format != FORMAT
        || !(OLDEST_VERSION..=FORMAT_VERSION).contains(&manifest.format_version)
    {
        rep.problems.push(unsupported(
            &manifest.format,
            u64::from(manifest.format_version),
        ));
        return rep;
    }
    if manifest.file_name != layout.base {
        rep.problems.push(problem(
            "manifest.file_name_mismatch",
            None,
            format!(
                "the manifest describes {}, this is {}",
                manifest.file_name, layout.base
            ),
        ));
    }
    let expected_codec = match manifest.compression.method.as_str() {
        "zstd" => Some(Detected::Zstd),
        "xz" => Some(Detected::Xz),
        _ => None,
    };
    if expected_codec != Some(codec) {
        rep.problems.push(problem(
            "manifest.codec_mismatch",
            None,
            format!(
                "the manifest says {}, the file starts like {codec:?}",
                manifest.compression.method
            ),
        ));
        return rep;
    }

    // its files: those the manifest lists, unless they were joined
    let single = vec![Part {
        index: 1,
        ..Part::default()
    }];
    let mut parts = if first.part.is_none() || manifest.parts.is_empty() {
        if first.part.is_some() {
            rep.problems.push(problem(
                "manifest.inconsistent",
                None,
                "the collection is in parts, and its manifest does not list them",
            ));
        }
        single
    } else {
        manifest.parts.clone()
    };
    let joined = parts.len() == 1 && manifest.parts.len() > 1;
    // the last part's hash is in the status file only
    let status = Status::read(&layout.status())
        .ok()
        .filter(|s| s.manifest_sha256.as_deref() == Some(&msha));
    if let (Some(s), Some(last), false) = (&status, parts.last_mut(), joined) {
        if let Some(p) = s.parts.iter().find(|p| p.index == last.index) {
            if same_kind(p, first) {
                (last.size, last.sha256) = (p.size, p.sha256.clone());
            }
        }
    }
    for p in &mut parts {
        // decrypted since, but not joined: all of it is content
        if !joined && !p.file_name.is_empty() && !same_kind(p, first) {
            (p.size, p.sha256) = (p.length, None);
        }
    }
    let stream = Stream {
        pieces: pieces(&layout, first, &parts, &sizes, true, &mut rep),
        ids,
    };

    // what each segment should hold
    let mut by_segment: BTreeMap<u32, BTreeMap<&str, Want>> = BTreeMap::new();
    let mut stored_paths = BTreeSet::new();
    for t in &manifest.targets {
        if matches!(t.status, TargetStatus::Partial | TargetStatus::Failed) {
            rep.targets_incomplete += 1;
            rep.recorded_problems.push(problem(
                "target.incomplete",
                None,
                format!("{} ({:?}): {}", t.id, t.status, t.notes.join("; ")),
            ));
        }
    }
    for f in &manifest.files {
        match f.status {
            FileStatus::Complete => rep.files_complete += 1,
            FileStatus::Partial => {
                rep.files_partial += 1;
                rep.recorded_problems.push(problem(
                    "file.partial",
                    Some(&f.path),
                    f.error.clone().unwrap_or_default(),
                ));
            }
            FileStatus::Failed => {
                rep.files_failed += 1;
                rep.recorded_problems.push(problem(
                    "file.failed",
                    Some(&f.path),
                    f.error.clone().unwrap_or_default(),
                ));
            }
        }
        if f.status == FileStatus::Failed {
            if f.segment.is_some() || f.sha256.is_some() {
                rep.problems.push(problem(
                    "manifest.inconsistent",
                    Some(&f.path),
                    "recorded as failed but given a segment or a hash",
                ));
            }
            continue;
        }
        let (Some(seg), Some(size), Some(sha)) = (f.segment, f.size, f.sha256.as_deref()) else {
            rep.problems.push(problem(
                "manifest.inconsistent",
                Some(&f.path),
                "recorded as stored but without a segment, size or hash",
            ));
            continue;
        };
        if !stored_paths.insert(f.path.as_str()) {
            rep.problems.push(problem(
                "manifest.duplicate_path",
                Some(&f.path),
                "the manifest lists this path twice",
            ));
            continue;
        }
        by_segment.entry(seg).or_default().insert(
            f.path.as_str(),
            Want {
                size,
                sha,
                same_as: f.same_as.as_deref(),
            },
        );
    }

    let mut ck = Checker {
        stream: &stream,
        codec,
        rep: &mut rep,
        visit,
        good: HashMap::new(),
        bad: Vec::new(),
    };
    let mut expected_offset = 0u64;
    for (i, seg) in manifest.segments.iter().enumerate() {
        if seg.index as usize != i {
            ck.rep.problems.push(problem(
                "segment.order",
                None,
                format!("segment {i} is numbered {}", seg.index),
            ));
        }
        if seg.offset != expected_offset {
            ck.rep.problems.push(problem(
                "segment.gap",
                None,
                format!(
                    "segment {} starts at {}, the previous one ends at {expected_offset}",
                    seg.index, seg.offset
                ),
            ));
        }
        expected_offset = seg.offset.saturating_add(seg.length);
        let mut want = by_segment.remove(&seg.index).unwrap_or_default();
        if !ck.segment(seg, Some(&mut want)) {
            continue;
        }
        for (p, _) in want {
            ck.rep.problems.push(problem(
                "file.missing",
                Some(p),
                format!(
                    "the manifest places it in segment {}, which does not hold it",
                    seg.index
                ),
            ));
        }
    }
    for (seg, files) in by_segment {
        for (p, _) in files {
            ck.rep.problems.push(problem(
                "file.missing",
                Some(p),
                format!(
                    "the manifest places it in segment {seg}, which the manifest does not list"
                ),
            ));
        }
    }
    if manifest.final_segment_offset != expected_offset {
        ck.rep.problems.push(problem(
            "segment.gap",
            None,
            format!(
                "the final segment is recorded at {}, the last data segment ends at {expected_offset}",
                manifest.final_segment_offset
            ),
        ));
    }
    ck.last(manifest.final_segment_offset, &mbytes);
    let Checker { good, bad, .. } = ck;
    rep.files_affected = manifest
        .files
        .iter()
        .filter(|f| f.status != FileStatus::Failed && !good.contains_key(f.path.as_str()))
        .map(|f| f.path.clone())
        .collect();
    judge(&stream, &bad, &mut rep);
    rep
}

fn unsupported(format: &str, version: u64) -> Problem {
    problem(
        "manifest.unsupported_format",
        None,
        format!(
            "format {format} version {version}; this verifier reads {FORMAT} versions {OLDEST_VERSION} to {FORMAT_VERSION}"
        ),
    )
}

/// Whether a recorded part is of the files that are being read, and not of
/// what they were before someone decrypted or joined them.
fn same_kind(p: &Part, first: Kind) -> bool {
    Layout::kind_of(Path::new(&p.file_name))
        .is_some_and(|k| k.encrypted == first.encrypted && k.part.is_some() == first.part.is_some())
}

/// Look for each part. What is missing, of another length than recorded or
/// (with `all`) not recorded at all is reported.
fn pieces(
    layout: &Layout,
    first: Kind,
    parts: &[Part],
    sizes: &BTreeMap<Kind, u64>,
    all: bool,
    rep: &mut Report,
) -> Vec<Piece> {
    let mut extra: BTreeSet<Kind> = sizes.keys().copied().collect();
    let mut v = Vec::new();
    let mut end = Some(0);
    for (i, p) in parts.iter().enumerate() {
        if p.index as usize != i + 1 || end != Some(p.offset) {
            rep.problems.push(problem(
                "manifest.inconsistent",
                None,
                format!("part {} does not follow the one before it", p.index),
            ));
        }
        end = p.length.and_then(|n| p.offset.checked_add(n));
        // the name is made here, so that no record can lead elsewhere
        let kind = Kind {
            part: first.part.map(|_| p.index),
            encrypted: first.encrypted,
        };
        extra.remove(&kind);
        let part = Part {
            file_name: layout.name(kind),
            ..p.clone()
        };
        let found = sizes.get(&kind).copied();
        match (found, part.size) {
            (None, _) => rep.problems.push(problem(
                "part.missing",
                Some(&part.file_name),
                "this part of the collection is not there",
            )),
            (Some(n), Some(size)) if n != size => rep.problems.push(problem(
                "part.size_mismatch",
                Some(&part.file_name),
                format!("it is {n} bytes long, not the recorded {size}"),
            )),
            _ => {}
        }
        v.push(Piece {
            path: layout.path(kind),
            encrypted: kind.encrypted,
            found,
            part,
        });
    }
    if all {
        for k in extra {
            rep.problems.push(problem(
                "part.unexpected",
                Some(&layout.name(k)),
                "the collection has no such part",
            ));
        }
    }
    v
}

/// Compare a part with its recorded hash.
fn compare(p: &Piece, rep: &mut Report) -> PartState {
    let Some(sha) = &p.part.sha256 else {
        return if p.found.is_some() {
            PartState::Unchecked
        } else {
            PartState::Missing
        };
    };
    if p.found.is_none() {
        return PartState::Missing;
    }
    match sha256_file(&p.path) {
        Ok(got) if got == *sha => PartState::AsWritten,
        Ok(got) => {
            rep.problems.push(problem(
                "part.hash_mismatch",
                Some(&p.part.file_name),
                format!("it hashes to {got}, not to the recorded {sha}"),
            ));
            PartState::Damaged
        }
        Err(e) => {
            rep.problems.push(problem(
                "part.unreadable",
                Some(&p.part.file_name),
                e.to_string(),
            ));
            PartState::Damaged
        }
    }
}

/// Say how each part is, once the segments were read. A part is hashed only
/// when a segment in it was bad, to find out which part is at fault.
fn judge(stream: &Stream, bad: &[(u64, Option<u64>)], rep: &mut Report) {
    let mut states: Vec<Option<PartState>> = vec![None; stream.pieces.len()];
    for &(offset, len) in bad {
        let held: Vec<usize> = stream.holding(offset, len).collect();
        for &i in &held {
            if states[i].is_none() {
                states[i] = Some(compare(&stream.pieces[i], rep));
            }
        }
        // with no hash for one of them, it is that one if the others are good
        let open = |s: Option<PartState>| s == Some(PartState::Unchecked);
        let mut unknown = held.iter().filter(|&&i| open(states[i]));
        if let (Some(&i), None) = (unknown.next(), unknown.next()) {
            let others = held.iter().filter(|&&j| j != i);
            if others
                .clone()
                .all(|&j| states[j] == Some(PartState::AsWritten))
            {
                states[i] = Some(PartState::Damaged);
            }
        }
    }
    for (p, s) in stream.pieces.iter().zip(states) {
        let wrong_size = matches!((p.found, p.part.size), (Some(a), Some(b)) if a != b);
        rep.parts.push(PartReport {
            index: p.part.index,
            file_name: p.part.file_name.clone(),
            state: match s {
                _ if p.found.is_none() => PartState::Missing,
                _ if wrong_size => PartState::Damaged,
                Some(s) => s,
                None => PartState::Good,
            },
        });
    }
}

/// An encrypted collection and no key: compare its files with the hashes the
/// status file has of them.
fn as_written(
    layout: &Layout,
    first: Kind,
    sizes: &BTreeMap<Kind, u64>,
    manifest: Option<&Vec<u8>>,
    rep: &mut Report,
) {
    rep.contents_checked = false;
    let Ok(st) = Status::read(&layout.status()) else {
        rep.parts = sizes
            .keys()
            .map(|&k| PartReport {
                index: k.part.unwrap_or(1),
                file_name: layout.name(k),
                state: PartState::Unchecked,
            })
            .collect();
        return;
    };
    let parts: Vec<Part> = st
        .parts
        .into_iter()
        .filter(|p| same_kind(p, first))
        .collect();
    for p in pieces(layout, first, &parts, sizes, true, rep) {
        let state = compare(&p, rep);
        rep.parts.push(PartReport {
            index: p.part.index,
            file_name: p.part.file_name,
            state,
        });
    }
    if let (Some(b), Some(sha)) = (manifest, &st.manifest_file_sha256) {
        let got = hex(&Sha256::digest(b));
        if got != *sha {
            rep.problems.push(problem(
                "manifest.file_hash_mismatch",
                None,
                format!("the encrypted manifest hashes to {got}, not to the recorded {sha}"),
            ));
        }
    }
    if let (Some(exp), Some(sha)) = (&rep.expected_manifest_sha256, &st.manifest_sha256) {
        if exp != sha {
            rep.problems.push(problem(
                "manifest.hash_mismatch",
                None,
                format!(
                    "the status file gives the manifest's hash as {sha}, not the expected {exp}"
                ),
            ));
        }
    }
}

/// A run that was killed leaves a status file but no manifest. The status
/// file lists the segments that were finished, so those can still be
/// checked. The collection is not intact whatever this finds.
fn unfinished(
    layout: &Layout,
    first: Kind,
    codec: Detected,
    sizes: &BTreeMap<Kind, u64>,
    ids: Option<&Identities>,
    rep: &mut Report,
) {
    let Some(st) = Status::read(&layout.status())
        .ok()
        .filter(|s| s.manifest_sha256.is_none())
    else {
        rep.contents_checked = !first.encrypted;
        return;
    };
    let mut parts = st.parts;
    if parts.is_empty() {
        parts.push(Part {
            index: 1,
            ..Part::default()
        });
    }
    // the part that comes next is listed, and need not be there yet
    let kind = |p: &Part| Kind {
        part: first.part.map(|_| p.index),
        encrypted: first.encrypted,
    };
    parts.retain(|p| p.sha256.is_some() || sizes.contains_key(&kind(p)));
    let stream = Stream {
        pieces: pieces(layout, first, &parts, sizes, false, rep),
        ids,
    };
    let listed = st.segments.len();
    if first.encrypted && ids.is_none() {
        rep.contents_checked = false;
        for p in &stream.pieces {
            let state = compare(p, rep);
            rep.parts.push(PartReport {
                index: p.part.index,
                file_name: p.part.file_name.clone(),
                state,
            });
        }
        rep.problems.push(problem(
            "collection.unfinished",
            None,
            format!(
                "the run did not finish; its status file lists {listed} finished segment(s), which can be checked with the private key only"
            ),
        ));
        return;
    }
    let mut nobody = NoVisit;
    let mut ck = Checker {
        stream: &stream,
        codec,
        rep: &mut *rep,
        visit: &mut nobody,
        good: HashMap::new(),
        bad: Vec::new(),
    };
    let (mut end, mut good) = (0u64, 0);
    for seg in &st.segments {
        if seg.offset != end {
            ck.rep.problems.push(problem(
                "segment.gap",
                None,
                format!(
                    "segment {} is recorded at {}, and the one before it ends at {end}",
                    seg.index, seg.offset
                ),
            ));
            break;
        }
        end = seg.offset.saturating_add(seg.length);
        if ck.segment(seg, None) {
            good += 1;
        }
    }
    let bad = ck.bad;
    judge(&stream, &bad, rep);
    rep.finished_segments_intact = Some(good);
    rep.problems.push(problem(
        "collection.unfinished",
        None,
        format!(
            "the run did not finish: {good} of the {listed} finished segment(s) its status file lists are intact, up to byte {end}; its files hold {} bytes",
            rep.size
        ),
    ));
}

/// What the manifest says of an entry.
struct Want<'m> {
    size: u64,
    sha: &'m str,
    same_as: Option<&'m str>,
}

struct Checker<'a, 'm> {
    stream: &'a Stream<'a>,
    codec: Detected,
    rep: &'a mut Report,
    visit: &'a mut dyn Visit,
    /// The files that were found whole, with their hashes.
    good: HashMap<&'m str, &'m str>,
    /// Where the segments are that were not.
    bad: Vec<(u64, Option<u64>)>,
}

impl<'m> Checker<'_, 'm> {
    /// Check a data segment and what is in it: whether it has what it
    /// `want`s, when that is known. What is found is removed from there.
    /// Returns whether nothing is wrong with the segment itself.
    fn segment(
        &mut self,
        seg: &crate::manifest::Segment,
        mut want: Option<&mut BTreeMap<&'m str, Want<'m>>>,
    ) -> bool {
        let index = seg.index;
        self.rep.segments_checked += 1;
        let mut raw = self.stream.range(seg.offset, Some(seg.length));
        let mut found = Vec::new();
        let seen = self.entries(index, &mut raw, &mut want, &mut found);
        if let (Ok(n), true) = (&seen, found.is_empty()) {
            if *n != seg.entries {
                found.push(problem(
                    "segment.entry_count",
                    None,
                    format!(
                        "segment {index} holds {n} entries, not the recorded {}",
                        seg.entries
                    ),
                ));
            }
        }
        // the hash is of all of it, also of what the decoder did not need
        let rest = io::copy(&mut raw, &mut io::sink());
        let (n, got) = (raw.n, hex(&raw.h.finalize()));
        let (code, what) = if let Err(e) = rest {
            let code = if e.kind() == io::ErrorKind::UnexpectedEof {
                "segment.missing"
            } else {
                "segment.unreadable"
            };
            (code, e.to_string())
        } else if n < seg.length {
            (
                "segment.missing",
                format!(
                    "{n} of its {} bytes are there: the collection is truncated",
                    seg.length
                ),
            )
        } else if got != seg.sha256 {
            (
                "segment.hash_mismatch",
                format!(
                    "its {n} bytes hash to {got}, not to the recorded {}",
                    seg.sha256
                ),
            )
        } else {
            if let Err((n, e)) = seen {
                found.push(problem(
                    "segment.undecodable",
                    None,
                    format!("segment {index}, after {n} entries: {e}"),
                ));
            }
            let ok = found.is_empty();
            if !ok {
                self.bad.push((seg.offset, Some(seg.length)));
            }
            self.rep.problems.append(&mut found);
            return ok;
        };
        // one thing is wrong with it, and what follows from that is said by
        // the list of files
        self.rep
            .problems
            .push(problem(code, None, format!("segment {index}: {what}")));
        self.bad.push((seg.offset, Some(seg.length)));
        false
    }

    /// Read the entries of a data segment. Returns how many there are, or
    /// how many there were before the error.
    fn entries(
        &mut self,
        index: u32,
        raw: &mut dyn Read,
        want: &mut Option<&mut BTreeMap<&'m str, Want<'m>>>,
        found: &mut Vec<Problem>,
    ) -> Result<u64, (u64, String)> {
        let mut seen = 0u64;
        let dec = decoder(self.codec, raw).map_err(|e| (0, e.to_string()))?;
        let mut tr = Reader::new(dec);
        loop {
            let item = match tr.next_item() {
                Ok(None) => return Ok(seen),
                Ok(Some(i)) => i,
                Err(e) => return Err((seen, e.to_string())),
            };
            let (name, size, got) = match item {
                Item::End => {
                    found.push(problem(
                        "segment.early_end",
                        None,
                        format!("data segment {index} holds an end-of-archive marker"),
                    ));
                    return Ok(seen);
                }
                Item::Link { name, target } => {
                    seen += 1;
                    self.rep.entries_checked += 1;
                    if let Some(want) = want.as_deref_mut() {
                        self.linked(index, &name, &target, want, found);
                    }
                    continue;
                }
                Item::File { name, size } => {
                    let mut sink = HashSink {
                        h: Sha256::new(),
                        n: 0,
                    };
                    let mut tee = TeeRead {
                        r: &mut tr,
                        h: &mut sink,
                    };
                    let done = self.visit.file(&name, size, &mut tee);
                    // hash whatever the visitor left unread
                    tr.copy_data(&mut sink).map_err(|e| (seen, e.to_string()))?;
                    if let Err(e) = done {
                        self.rep
                            .problems
                            .push(problem("visit.failed", Some(&name), e.to_string()));
                    }
                    seen += 1;
                    self.rep.entries_checked += 1;
                    self.rep.bytes_checked += sink.n;
                    (name, size, hex(&sink.h.finalize()))
                }
            };
            let Some(want) = want.as_deref_mut() else {
                continue;
            };
            match want.remove_entry(name.as_str()) {
                Some((_, w)) if w.same_as.is_some() => found.push(problem(
                    "link.mismatch",
                    Some(&name),
                    "the manifest says it is a link to an identical file; it is stored in full",
                )),
                Some((path, w)) if w.size == size && w.sha == got => {
                    self.good.insert(path, w.sha);
                }
                Some((_, w)) => found.push(problem(
                    "file.hash_mismatch",
                    Some(&name),
                    format!(
                        "stored {size} bytes hashing to {got}; the manifest says {} bytes, {}",
                        w.size, w.sha
                    ),
                )),
                None => found.push(unlisted(index, &name)),
            }
        }
    }

    fn linked(
        &mut self,
        index: u32,
        name: &str,
        target: &str,
        want: &mut BTreeMap<&'m str, Want<'m>>,
        found: &mut Vec<Problem>,
    ) {
        let Some((path, w)) = want.remove_entry(name) else {
            found.push(unlisted(index, name));
            return;
        };
        if w.same_as != Some(target) {
            found.push(problem(
                "link.mismatch",
                Some(name),
                format!(
                    "it is a link to {target}; the manifest says {}",
                    w.same_as.unwrap_or("it is stored in full")
                ),
            ));
            return;
        }
        match self.good.get(target) {
            Some(sha) if *sha == w.sha => {
                self.good.insert(path, w.sha);
                if let Err(e) = self.visit.link(name, target) {
                    self.rep
                        .problems
                        .push(problem("visit.failed", Some(name), e.to_string()));
                }
            }
            Some(sha) => found.push(problem(
                "link.mismatch",
                Some(name),
                format!(
                    "it links to {target}, which hashes to {sha}; the manifest says {}",
                    w.sha
                ),
            )),
            // the file it links to is lost, and this one with it
            None => {}
        }
    }

    /// Check the final segment, which runs to the end of the collection.
    fn last(&mut self, offset: u64, manifest: &[u8]) {
        let before = self.rep.problems.len();
        let mut raw = self.stream.range(offset, None);
        match decoder(self.codec, &mut raw) {
            Ok(d) => check_final(d, manifest, self.rep, self.visit),
            Err(e) => self
                .rep
                .problems
                .push(problem("final.undecodable", None, e.to_string())),
        }
        // an encrypted file proves that nothing was cut off only at its end
        if let Err(e) = io::copy(&mut raw, &mut io::sink()) {
            if self.rep.problems.len() == before {
                self.rep
                    .problems
                    .push(problem("final.undecodable", None, e.to_string()));
            }
        }
        if self.rep.problems.len() > before {
            self.bad.push((offset, None));
        }
    }
}

fn unlisted(index: u32, name: &str) -> Problem {
    problem(
        "file.unlisted",
        Some(name),
        format!("segment {index} holds it; the manifest does not place it there"),
    )
}

struct TeeRead<'a, R: Read> {
    r: &'a mut Reader<R>,
    h: &'a mut HashSink,
}

impl<R: Read> Read for TeeRead<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.r.read_some(buf)?;
        self.h.write_all(&buf[..n])?;
        Ok(n)
    }
}

fn check_final(dec: Box<dyn Read + '_>, manifest: &[u8], rep: &mut Report, visit: &mut dyn Visit) {
    let mut tr = Reader::new(dec);
    let mut names = Vec::new();
    let mut ended = false;
    loop {
        match tr.next_item() {
            Ok(None) => break,
            Ok(Some(Item::End)) => {
                ended = true;
                // after the marker, only zero blocks may follow (tar writers pad)
                let mut rest = Vec::new();
                if let Err(e) = tr_rest(&mut tr, &mut rest) {
                    rep.problems
                        .push(problem("final.undecodable", None, e.to_string()));
                } else if rest.iter().any(|&b| b != 0) {
                    rep.problems.push(problem(
                        "final.trailing_data",
                        None,
                        "data follows the end-of-archive marker",
                    ));
                }
                break;
            }
            Ok(Some(Item::File { name, size })) => {
                if name == MANIFEST_ENTRY || name == LOG_ENTRY {
                    let mut v = Vec::with_capacity(size.min(64 << 20) as usize);
                    if let Err(e) = tr.copy_data(&mut v) {
                        rep.problems
                            .push(problem("final.undecodable", None, e.to_string()));
                        break;
                    }
                    if name == MANIFEST_ENTRY && v != manifest {
                        rep.problems.push(problem(
                            "manifest.copy_mismatch",
                            None,
                            "the manifest inside the collection differs from the one beside it",
                        ));
                    }
                    if let Err(e) = visit.file(&name, size, &mut &v[..]) {
                        rep.problems
                            .push(problem("visit.failed", Some(&name), e.to_string()));
                    }
                }
                names.push(name);
            }
            Ok(Some(Item::Link { name, .. })) => names.push(name),
            Err(e) => {
                rep.problems
                    .push(problem("final.undecodable", None, e.to_string()));
                break;
            }
        }
    }
    if names != [LOG_ENTRY, MANIFEST_ENTRY] {
        rep.problems.push(problem(
            "final.unexpected_entries",
            None,
            format!("the final segment holds {names:?}, not [{LOG_ENTRY:?}, {MANIFEST_ENTRY:?}]"),
        ));
    }
    if !ended {
        rep.problems.push(problem(
            "final.no_end_marker",
            None,
            "the final segment does not end the archive: the collection is truncated",
        ));
    }
}

fn tr_rest<R: Read>(tr: &mut Reader<R>, out: &mut Vec<u8>) -> io::Result<()> {
    let mut buf = [0u8; 8192];
    loop {
        let n = tr.read_raw(&mut buf)?;
        if n == 0 {
            return Ok(());
        }
        if out.len() < 1 << 20 {
            out.extend_from_slice(&buf[..n]);
        }
    }
}
