//! Writes a collection: tar entries in a sequence of stand-alone compressed
//! segments, then a final segment holding the collection log, the manifest
//! and the end-of-archive marker.
//!
//! Concatenated zstd frames and concatenated .xz streams each decompress as
//! one stream (RFC 8878 section 3: "Zstandard compressed data is made of one
//! or more frames"; xz(1): concatenated files decompress "as if they were a
//! single .xz file"), and only the final segment ends the tar archive, so
//! `zstd -dc c.tar.zst | tar -x` (or `xz -dc`) unpacks a finished collection
//! with no Forensicat tool at all. In parts, that is `cat c.tar.zst.* | zstd
//! -dc | tar -x`; encrypted, each part is an age file of its own.
//!
//! A file with the content of one stored before is a hard link entry to it.
//!
//! Output errors (a full disk, a write refused) end the collection: every
//! method returns them. Errors reading a source are not output errors: the
//! entry is padded with zeros to its declared size and reported partial.

use std::collections::HashMap;
use std::fs::File;
use std::io::{self, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::Arc;

use sha2::{Digest, Sha256};

use crate::crypt::{Recipients, StreamWriter, CHUNK, CHUNK_STORED};
use crate::layout::{Kind, Layout, MOST_PARTS};
use crate::manifest::{Part, Segment};
use crate::tar;

/// A segment is closed once it holds this many uncompressed tar bytes.
pub const DEFAULT_SEGMENT_TARGET: u64 = 256 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Codec {
    /// zstd at this level (the default is 3).
    Zstd { level: i32 },
    /// xz at this preset, with or without `-e`.
    Xz { preset: u32, extreme: bool },
}

impl Codec {
    pub fn method(&self) -> &'static str {
        match self {
            Codec::Zstd { .. } => "zstd",
            Codec::Xz { .. } => "xz",
        }
    }
    /// The file extension of a collection written with it.
    pub fn extension(&self) -> &'static str {
        match self {
            Codec::Zstd { .. } => ".tar.zst",
            Codec::Xz { .. } => ".tar.xz",
        }
    }

    /// `n` bytes or a little more (at most a chunk more), after a frame or
    /// stream, that decompress to nothing: a skippable frame (RFC 8878
    /// section 3.1.2), whose own header is eight bytes, or the padding an
    /// .xz file may have after a stream, a multiple of four zero bytes (the
    /// .xz file format, section 2.2), which `n` is.
    fn nothing(&self, n: u64) -> Vec<u8> {
        match self {
            _ if n == 0 => Vec::new(),
            Codec::Zstd { .. } => {
                let n = if n < 8 { n + CHUNK } else { n };
                let mut v = vec![0u8; n as usize];
                v[..4].copy_from_slice(&0x184D_2A50u32.to_le_bytes());
                v[4..8].copy_from_slice(&((n - 8) as u32).to_le_bytes());
                v
            }
            Codec::Xz { .. } => vec![0u8; n as usize],
        }
    }

    /// The same, before a frame or stream: here .xz allows no padding, but
    /// an empty stream does it.
    fn nothing_between(&self) -> Vec<u8> {
        match self {
            Codec::Zstd { .. } => self.nothing(8),
            Codec::Xz { .. } => EMPTY_XZ.to_vec(),
        }
    }
}

/// `xz -c /dev/null`: a stream header, an index of no records and a footer.
const EMPTY_XZ: [u8; 32] = [
    0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00, 0x00, 0x04, 0xE6, 0xD6, 0xB4, 0x46, 0x00, 0x00, 0x00, 0x00,
    0x1C, 0xDF, 0x44, 0x21, 0x1F, 0xB6, 0xF3, 0x7D, 0x01, 0x00, 0x00, 0x00, 0x00, 0x04, 0x59, 0x5A,
];

/// Where a collection goes, besides its name.
#[derive(Default)]
pub struct Output {
    /// Cut it into numbered files of at most this many bytes.
    pub part_size: Option<u64>,
    /// Encrypt each file to these public keys.
    pub recipients: Option<Recipients>,
    /// Told of each file but the last as soon as it is finished and on the
    /// disk, while the rest is still to come. Nothing changes it any more.
    pub finished: Option<OnFinished>,
}

pub type OnFinished = Box<dyn FnMut(&Part) + Send>;

/// The smallest part size: every part has to hold whole segments.
pub const LEAST_PART: u64 = 1 << 20;
/// What `--part-size` means with no size of its own.
pub const DEFAULT_PART: u64 = 1 << 30;

/// A file being written, counting and hashing what goes into it. `n` is
/// shared, because age's writer does not give its own back while it is open.
struct Hashed {
    f: BufWriter<File>,
    n: Arc<AtomicU64>,
    hasher: Sha256,
}

impl Write for Hashed {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.f.write(buf)?;
        self.n.fetch_add(n as u64, Relaxed);
        self.hasher.update(&buf[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.f.flush()
    }
}

enum PartEnc {
    Plain(Hashed),
    Age(Box<StreamWriter<Hashed>>),
}

/// The part being written.
struct OpenPart {
    enc: PartEnc,
    /// The same file, to have the system write it to its disk.
    file: File,
    n: Arc<AtomicU64>,
    /// How long the age header is.
    head: u64,
    index: u32,
    offset: u64,
}

/// The collection's compressed stream, cut into the files it goes to.
struct Sink {
    layout: Layout,
    codec: Codec,
    out: Output,
    cur: Option<OpenPart>,
    done: Vec<Part>,
    done_bytes: u64,
    /// Where the stream is, joined and decrypted.
    pos: u64,
    /// Where the segment that is open, or the next one, starts, and the hash
    /// of what is written of it.
    start: u64,
    hasher: Sha256,
}

impl Sink {
    fn kind(&self, index: u32) -> Kind {
        Kind {
            part: self.out.part_size.map(|_| index),
            encrypted: self.out.recipients.is_some(),
        }
    }

    fn open_part(&mut self) -> io::Result<&mut OpenPart> {
        let index = self.done.len() as u32 + 1;
        let path = self.layout.path(self.kind(index));
        let file = File::options().write(true).create_new(true).open(path)?;
        let n = Arc::new(AtomicU64::new(0));
        let h = Hashed {
            f: BufWriter::with_capacity(1 << 20, file.try_clone()?),
            n: n.clone(),
            hasher: Sha256::new(),
        };
        let enc = match &self.out.recipients {
            None => PartEnc::Plain(h),
            Some(r) => PartEnc::Age(Box::new(r.start(h)?)),
        };
        let head = n.load(Relaxed);
        Ok(self.cur.insert(OpenPart {
            enc,
            file,
            n,
            head,
            index,
            offset: self.pos,
        }))
    }

    /// How much more of the stream the open part takes.
    fn room(&self) -> u64 {
        let (Some(size), Some(c)) = (self.out.part_size, &self.cur) else {
            return u64::MAX;
        };
        if c.index >= MOST_PARTS {
            return u64::MAX;
        }
        let holds = if self.out.recipients.is_some() {
            let left = size.saturating_sub(c.head);
            let n = left / CHUNK_STORED * CHUNK + (left % CHUNK_STORED).saturating_sub(16);
            // a cut at a multiple of four keeps the padding of .xz streams,
            // which is counted from the start of a part, a multiple of four
            n & !3
        } else {
            size
        };
        holds.saturating_sub(self.pos - c.offset)
    }

    fn close_part(&mut self) -> io::Result<()> {
        let Some(c) = self.cur.take() else {
            return Ok(());
        };
        let mut h = match c.enc {
            PartEnc::Plain(h) => h,
            PartEnc::Age(a) => a.finish()?,
        };
        h.flush()?;
        c.file.sync_all()?;
        let size = h.n.load(Relaxed);
        self.done_bytes += size;
        self.done.push(Part {
            index: c.index,
            file_name: self.layout.name(self.kind(c.index)),
            offset: c.offset,
            length: Some(self.pos - c.offset),
            size: Some(size),
            sha256: Some(hex(&h.hasher.finalize())),
        });
        Ok(())
    }

    /// End a part when another follows it.
    fn next_part(&mut self) -> io::Result<()> {
        self.close_part()?;
        if let (Some(f), Some(p)) = (&mut self.out.finished, self.done.last()) {
            f(p);
        }
        Ok(())
    }

    /// The parts that are finished, and the one that is open or comes next.
    fn parts(&self) -> Vec<Part> {
        let mut v = self.done.clone();
        let index = v.len() as u32 + 1;
        v.push(Part {
            index,
            file_name: self.layout.name(self.kind(index)),
            offset: self.cur.as_ref().map_or(self.pos, |c| c.offset),
            ..Part::default()
        });
        v
    }

    fn bytes(&self) -> u64 {
        self.done_bytes + self.cur.as_ref().map_or(0, |c| c.n.load(Relaxed))
    }

    /// End a segment, so that a run killed after this still has all of it.
    /// Returns its length and its hash.
    ///
    /// When the next segment might not fit into this part, the part ends
    /// here too. Otherwise, in an encrypted part, the segment has to be
    /// filled up to the end of a chunk: age keeps a chunk back until it is
    /// full and something follows it. What follows is eight bytes (32 for
    /// xz) that decompress to nothing, and those belong to the next segment.
    fn end_segment(&mut self, next: u64) -> io::Result<(u64, Sha256)> {
        let ends = self.out.part_size.is_some() && self.room() < next;
        let chunks = !ends && self.out.recipients.is_some();
        if let (true, Some(c)) = (chunks, &self.cur) {
            let gap = (CHUNK - (self.pos - c.offset) % CHUNK) % CHUNK;
            self.write_all(&self.codec.nothing(gap))?;
        }
        let hash = self.hasher.clone();
        let length = self.pos - self.start;
        self.hasher = Sha256::new();
        self.start = self.pos;
        if chunks {
            self.write_all(&self.codec.nothing_between())?;
        }
        if ends {
            self.next_part()?;
        }
        self.flush()?;
        Ok((length, hash))
    }
}

impl Write for Sink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.cur.is_some() && self.room() == 0 {
            self.next_part()?;
        }
        if self.cur.is_none() {
            self.open_part()?;
        }
        let n = self.room().min(buf.len() as u64) as usize;
        match &mut self.cur.as_mut().expect("just opened").enc {
            PartEnc::Plain(h) => h.write_all(&buf[..n])?,
            PartEnc::Age(a) => a.write_all(&buf[..n])?,
        }
        self.pos += n as u64;
        self.hasher.update(&buf[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        match self.cur.as_mut().map(|c| &mut c.enc) {
            Some(PartEnc::Plain(h)) => h.flush(),
            Some(PartEnc::Age(a)) => a.flush(),
            None => Ok(()),
        }
    }
}

enum Enc {
    Zstd(Box<zstd::stream::write::Encoder<'static, Sink>>),
    Xz(Box<liblzma::write::XzEncoder<Sink>>),
}

impl Enc {
    fn new(codec: Codec, threads: u32, sink: Sink) -> io::Result<Enc> {
        Ok(match codec {
            Codec::Zstd { level } => {
                let mut e = zstd::stream::write::Encoder::new(sink, level)?;
                e.include_checksum(true)?;
                if threads > 1 {
                    e.multithread(threads)?;
                }
                Enc::Zstd(Box::new(e))
            }
            Codec::Xz { preset, extreme } => {
                let p = if extreme {
                    preset | liblzma::stream::PRESET_EXTREME
                } else {
                    preset
                };
                let stream =
                    liblzma::stream::Stream::new_easy_encoder(p, liblzma::stream::Check::Crc64)
                        .map_err(io::Error::other)?;
                Enc::Xz(Box::new(liblzma::write::XzEncoder::new_stream(
                    sink, stream,
                )))
            }
        })
    }
    fn finish(self) -> io::Result<Sink> {
        match self {
            Enc::Zstd(e) => e.finish(),
            Enc::Xz(e) => e.finish(),
        }
    }
    fn sink(&self) -> &Sink {
        match self {
            Enc::Zstd(e) => e.get_ref(),
            Enc::Xz(e) => e.get_ref(),
        }
    }
}

impl Write for Enc {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Enc::Zstd(e) => e.write(buf),
            Enc::Xz(e) => e.write(buf),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        match self {
            Enc::Zstd(e) => e.flush(),
            Enc::Xz(e) => e.flush(),
        }
    }
}

struct Open {
    enc: Enc,
    index: u32,
    entries: u64,
    tar_bytes: u64,
    /// How much the part had room for when the segment was opened.
    room: u64,
}

/// Where a stored entry went and what it holds.
#[derive(Debug, Clone)]
pub struct Stored {
    /// Bytes stored (always the declared size).
    pub size: u64,
    /// Bytes the source gave before it ended or failed.
    pub bytes_read: u64,
    /// SHA-256 of the stored bytes.
    pub sha256: String,
    pub segment: u32,
    /// Why fewer than `size` bytes were read, or why the source had more.
    pub source_error: Option<String>,
    /// The entry with the same content that was there already: nothing but
    /// a link to it was stored.
    pub same_as: Option<String>,
}

/// What [`CollectionWriter::finish`] knows when the manifest is written.
pub struct Sealed<'a> {
    pub segments: &'a [Segment],
    pub parts: &'a [Part],
    pub final_segment_offset: u64,
}

pub struct Finished {
    /// The manifest as it was stored.
    pub manifest: Vec<u8>,
    /// Every part, the last one too, with its size and hash.
    pub parts: Vec<Part>,
    pub segments: Vec<Segment>,
}

/// The whole run is to stop, not just this file.
#[derive(Debug)]
struct Stopped(String);
impl std::fmt::Display for Stopped {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for Stopped {}

/// The error a source gives when the run was asked to stop. A small file is
/// then filled up with zeros and reported partial, as after any read error;
/// a large one, whose zeros would take long to write, is given up with the
/// segment it is in, and [`CollectionWriter::add`] returns this error.
pub fn stopped(why: String) -> io::Error {
    io::Error::other(Stopped(why))
}

pub fn is_stopped(e: &io::Error) -> bool {
    e.get_ref().is_some_and(|x| x.is::<Stopped>())
}

/// More zeros than this are not worth waiting for.
const FILL_WHEN_STOPPED: u64 = 256 << 20;

/// A file is compared with those stored before by its size and the hash of
/// this much of its start. Only when both are the same is it read to its end
/// before anything is stored.
const HEAD: u64 = 1 << 20;

/// An entry that a later identical file can link to.
struct Known {
    head: [u8; 32],
    sha256: [u8; 32],
    name: String,
}

/// Memory images and dumps are stored whole, whatever else is there: they
/// can be read apart from the rest, and no two are the same.
pub fn never_linked(name: &str) -> bool {
    name.starts_with("12_Memory/")
}

pub struct CollectionWriter {
    codec: Codec,
    threads: u32,
    segment_target: u64,
    layout: Layout,
    sink: Option<Sink>,
    open: Option<Open>,
    segments: Vec<Segment>,
    next_index: u32,
    /// By size.
    known: HashMap<u64, Vec<Known>>,
    /// The last segment's hash before it was finished.
    tail: Option<Sha256>,
    /// The parts as they were when the last segment ended.
    parts: Vec<Part>,
    /// The file the last segment ends in, and how much of it that takes.
    whole: (PathBuf, u64),
}

/// What came of storing a file.
enum Added {
    Stored(Stored, Option<Segment>),
    /// It started like one that is there, but is another. The source was
    /// read and has to be read again.
    Again,
}

impl CollectionWriter {
    /// Create the collection file; it must not exist yet.
    pub fn create(path: &Path, codec: Codec, segment_target: u64) -> io::Result<Self> {
        Self::create_as(path, codec, segment_target, Output::default())
    }

    /// Create the collection `path` names (`X.tar.zst`), in parts or
    /// encrypted as `out` says. None of its files may exist yet.
    pub fn create_as(
        path: &Path,
        codec: Codec,
        segment_target: u64,
        out: Output,
    ) -> io::Result<Self> {
        let layout = Layout::of(path)
            .filter(|l| l.base.ends_with(codec.extension()))
            .ok_or_else(|| {
                io::Error::other(format!("its name must end in {}", codec.extension()))
            })?;
        if out.part_size.is_some_and(|n| n < LEAST_PART) {
            return Err(io::Error::other("a part is at least 1 MiB"));
        }
        // several segments to a part, so that little of it stays empty
        let most = out.part_size.map_or(u64::MAX, |n| n / 4);
        let mut sink = Sink {
            layout: layout.clone(),
            codec,
            out,
            cur: None,
            done: Vec::new(),
            done_bytes: 0,
            pos: 0,
            start: 0,
            hasher: Sha256::new(),
        };
        sink.open_part()?;
        if sink.out.part_size.is_some_and(|n| sink.room() < n / 2) {
            return Err(io::Error::other(
                "too many public keys for parts of this size",
            ));
        }
        let first = layout.path(sink.kind(1));
        Ok(CollectionWriter {
            codec,
            threads: 1,
            segment_target: segment_target.clamp(1, most),
            layout,
            parts: sink.parts(),
            sink: Some(sink),
            open: None,
            segments: Vec::new(),
            next_index: 0,
            known: HashMap::new(),
            tail: None,
            whole: (first, 0),
        })
    }

    /// Data segments closed so far.
    pub fn segments(&self) -> &[Segment] {
        &self.segments
    }

    /// The size a segment is closed at, which parts can make smaller.
    pub fn segment_target(&self) -> u64 {
        self.segment_target
    }

    fn the_sink(&self) -> Option<&Sink> {
        self.sink
            .as_ref()
            .or_else(|| self.open.as_ref().map(|o| o.enc.sink()))
    }

    /// The files begun so far; those that are finished with their hashes.
    pub fn parts(&self) -> Vec<Part> {
        self.the_sink()
            .map_or_else(|| self.parts.clone(), Sink::parts)
    }

    /// Bytes written to the collection's files so far.
    pub fn bytes_written(&self) -> u64 {
        self.the_sink().map_or(0, Sink::bytes)
    }

    fn open_segment(&mut self) -> io::Result<&mut Open> {
        if self.open.is_none() {
            let mut sink = self
                .sink
                .take()
                .ok_or_else(|| io::Error::other("the collection was given up before"))?;
            if sink.cur.is_none() {
                sink.open_part()?;
            }
            let room = sink.room();
            let enc = Enc::new(self.codec, self.threads, sink)?;
            self.open = Some(Open {
                enc,
                index: self.next_index,
                entries: 0,
                tar_bytes: 0,
                room,
            });
            self.next_index += 1;
        }
        Ok(self.open.as_mut().expect("just opened"))
    }

    /// Close the open data segment, if any. Returns it.
    pub fn close_segment(&mut self) -> io::Result<Option<Segment>> {
        let Some(open) = self.open.take() else {
            return Ok(None);
        };
        let mut sink = open.enc.finish()?;
        let offset = sink.start;
        let (length, hash) = sink.end_segment(self.segment_target)?;
        let seg = Segment {
            index: open.index,
            offset,
            length,
            sha256: hex(&hash.clone().finalize()),
            entries: open.entries,
            tar_bytes: open.tar_bytes,
        };
        self.tail = Some(hash);
        self.parts = sink.parts();
        self.whole = match (&sink.cur, sink.done.last()) {
            (None, Some(p)) => (sink.layout.dir.join(&p.file_name), p.size.unwrap_or(0)),
            (Some(c), _) => {
                let n = sink.start - c.offset;
                let n = match c.enc {
                    PartEnc::Plain(_) => n,
                    PartEnc::Age(_) => c.head + n / CHUNK * CHUNK_STORED,
                };
                (sink.layout.path(sink.kind(c.index)), n)
            }
            (None, None) => unreachable!("a segment is in some part"),
        };
        self.sink = Some(sink);
        self.segments.push(seg.clone());
        Ok(Some(seg))
    }

    /// Give up everything after the last segment that was closed: cut it off
    /// and delete the parts after it, to make room. Nothing can be stored
    /// afterwards. Returns whether anything could be cut.
    pub fn cut(&mut self) -> bool {
        self.open = None;
        self.sink = None;
        let (end, len) = &self.whole;
        let last = Layout::kind_of(end).expect("a name the layout made");
        let mut done = false;
        for (kind, path) in self.layout.files() {
            if kind == last {
                let f = File::options().write(true).open(&path);
                done |= f.and_then(|f| f.set_len(*len)).is_ok();
            } else if kind > last {
                done |= std::fs::remove_file(&path).is_ok();
            }
        }
        done
    }

    /// Compress with this many threads from the next segment on. xz always
    /// uses one. The result is the same format either way.
    pub fn set_threads(&mut self, n: u32) {
        self.threads = match self.codec {
            Codec::Zstd { .. } => n.max(1),
            Codec::Xz { .. } => 1,
        };
    }

    pub fn threads(&self) -> u32 {
        self.threads
    }

    pub fn codec(&self) -> Codec {
        self.codec
    }

    /// Compress what follows with `codec`, in segments of its own. It must
    /// be of the same method: the file has one format.
    pub fn set_codec(&mut self, codec: Codec) -> io::Result<()> {
        if codec == self.codec {
            return Ok(());
        }
        if codec.method() != self.codec.method() {
            return Err(io::Error::other(
                "one collection holds one compression method",
            ));
        }
        self.close_segment()?;
        self.codec = codec;
        if let Some(s) = &mut self.sink {
            s.codec = codec;
        }
        Ok(())
    }

    /// Close the open segment and have the system write the file to its
    /// disk, so that what is stored so far outlives a crash of the host.
    pub fn sync(&mut self) -> io::Result<()> {
        self.close_segment()?;
        if let Some(c) = self.sink.as_ref().and_then(|s| s.cur.as_ref()) {
            c.file.sync_all()?;
        }
        Ok(())
    }

    /// Store one file of `size` bytes read from `src`. Returns the closed
    /// segment too, when adding this entry closed one first. A small file
    /// that is there already, byte for byte, is stored as a link to that one.
    pub fn add(
        &mut self,
        name: &str,
        size: u64,
        mtime: u64,
        src: &mut dyn Read,
    ) -> io::Result<(Stored, Option<Segment>)> {
        match self.add_inner(name, size, mtime, src, false)? {
            Added::Stored(s, c) => Ok((s, c)),
            Added::Again => unreachable!("not asked for"),
        }
    }

    /// The same for a source that can be read a second time, where a large
    /// file can be a link too. None: read it again from its start and give
    /// it to [`CollectionWriter::add`]. Nothing was stored yet.
    pub fn add_or_again(
        &mut self,
        name: &str,
        size: u64,
        mtime: u64,
        src: &mut dyn Read,
    ) -> io::Result<Option<(Stored, Option<Segment>)>> {
        Ok(match self.add_inner(name, size, mtime, src, true)? {
            Added::Stored(s, c) => Some((s, c)),
            Added::Again => None,
        })
    }

    fn add_inner(
        &mut self,
        name: &str,
        size: u64,
        mtime: u64,
        src: &mut dyn Read,
        again: bool,
    ) -> io::Result<Added> {
        let mut src = Replay::fill(src, size.min(HEAD));
        let linkable = size > 0 && !never_linked(name) && src.whole(size.min(HEAD));
        let head: [u8; 32] = if linkable {
            Sha256::digest(&src.head).into()
        } else {
            [0; 32]
        };
        let like = |k: &&Known| k.head == head;
        let known = self.known.get(&size).filter(|_| linkable);
        if let Some(k) = known.and_then(|v| v.iter().find(like)) {
            if size <= HEAD {
                if !src.has_more() {
                    let (sha, to) = (k.sha256, k.name.clone());
                    return self.link(name, size, mtime, sha, to);
                }
            } else if again {
                let sha = match hash_whole(&mut src, size) {
                    Ok(Some(h)) => h,
                    Err(e) if is_stopped(&e) => return Err(e),
                    _ => return Ok(Added::Again),
                };
                let same = known.and_then(|v| v.iter().find(|k| k.sha256 == sha));
                let Some(to) = same.map(|k| k.name.clone()) else {
                    return Ok(Added::Again);
                };
                return self.link(name, size, mtime, sha, to);
            }
        }
        let (stored, sha, closed) = self.store(name, size, mtime, &mut src)?;
        if linkable && stored.source_error.is_none() {
            let v = self.known.entry(size).or_default();
            if !v.iter().any(|k| k.sha256 == sha) {
                v.push(Known {
                    head,
                    sha256: sha,
                    name: name.to_string(),
                });
            }
        }
        Ok(Added::Stored(stored, closed))
    }

    /// Close the open segment when it holds enough, or when the part might
    /// not hold `size` more bytes of it: only a file larger than the part
    /// has room for is cut in two.
    fn make_room(&mut self, size: u64) -> io::Result<Option<Segment>> {
        let Some(o) = &self.open else {
            return Ok(None);
        };
        // data that does not compress grows a little, and an encrypted
        // segment is filled up to the end of a chunk
        let most = o.tar_bytes.saturating_add(size);
        let most = most.saturating_add(most / 256 + 2 * CHUNK);
        if o.entries > 0 && (o.tar_bytes >= self.segment_target || most > o.room) {
            return self.close_segment();
        }
        Ok(None)
    }

    fn link(
        &mut self,
        name: &str,
        size: u64,
        mtime: u64,
        sha256: [u8; 32],
        to: String,
    ) -> io::Result<Added> {
        let closed = self.make_room(0)?;
        let open = self.open_segment()?;
        open.tar_bytes += tar::write_link(&mut open.enc, name, &to, mtime)?;
        open.entries += 1;
        let stored = Stored {
            size,
            bytes_read: size,
            sha256: hex(&sha256),
            segment: open.index,
            source_error: None,
            same_as: Some(to),
        };
        Ok(Added::Stored(stored, closed))
    }

    fn store(
        &mut self,
        name: &str,
        size: u64,
        mtime: u64,
        src: &mut dyn Read,
    ) -> io::Result<(Stored, [u8; 32], Option<Segment>)> {
        let closed = self.make_room(size)?;
        let open = self.open_segment()?;
        let hdr = tar::write_file_header(&mut open.enc, name, size, mtime)?;
        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; 1 << 16];
        let mut read = 0u64;
        let mut source_error = None;
        while read < size {
            let want = (size - read).min(buf.len() as u64) as usize;
            match src.read(&mut buf[..want]) {
                Ok(0) => {
                    source_error = Some(format!("the source ended after {read} of {size} bytes"));
                    break;
                }
                Ok(n) => {
                    open.enc.write_all(&buf[..n])?;
                    hasher.update(&buf[..n]);
                    read += n as u64;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) if is_stopped(&e) && size - read > FILL_WHEN_STOPPED => {
                    self.open = None;
                    return Err(e);
                }
                Err(e) => {
                    source_error = Some(format!("read failed after {read} of {size} bytes: {e}"));
                    break;
                }
            }
        }
        // pad what could not be read, so the entry keeps its declared size
        let zeros = vec![0u8; 1 << 16];
        let mut left = size - read;
        while left > 0 {
            let n = left.min(zeros.len() as u64) as usize;
            open.enc.write_all(&zeros[..n])?;
            hasher.update(&zeros[..n]);
            left -= n as u64;
        }
        if source_error.is_none() {
            // a live file can grow while it is read: say so rather than
            // store a silently truncated copy
            let mut probe = [0u8; 1];
            match src.read(&mut probe) {
                Ok(0) => {}
                Ok(_) => {
                    source_error = Some(format!(
                        "the source holds more than the {size} bytes it declared when the read began; the first {size} were stored"
                    ))
                }
                Err(_) => {}
            }
        }
        let pad = tar::padding(size);
        open.enc.write_all(&[0u8; tar::BLOCK][..pad])?;
        open.entries += 1;
        open.tar_bytes += hdr + size + pad as u64;
        let sha: [u8; 32] = hasher.finalize().into();
        let stored = Stored {
            size,
            bytes_read: read,
            sha256: hex(&sha),
            segment: open.index,
            source_error,
            same_as: None,
        };
        Ok((stored, sha, closed))
    }

    /// Close the last data segment, then write the final segment: the
    /// collection log, the manifest `build` returns for what it is told of
    /// the closed segments and the parts, and the end-of-archive marker. The
    /// final segment is never cut in two: a last part can be a little larger
    /// than the others. `build` can be called twice.
    pub fn finish(
        mut self,
        log: &[u8],
        build: impl Fn(&Sealed) -> Vec<u8>,
    ) -> io::Result<Finished> {
        self.close_segment()?;
        let mut sink = self
            .sink
            .take()
            .ok_or_else(|| io::Error::other("the collection was given up before"))?;
        let make = |sink: &Sink, segments: &[Segment]| {
            build(&Sealed {
                segments,
                parts: &sink.parts(),
                final_segment_offset: sink.start,
            })
        };
        let mut manifest = make(&sink, &self.segments);
        let need = (log.len() + manifest.len() + 16 * tar::BLOCK) as u64;
        if sink.cur.is_some() && sink.room() < need && !self.segments.is_empty() {
            // what was put between the segments stays behind, and becomes
            // the end of the last one
            if let Some(last) = self.segments.last_mut().filter(|_| sink.pos > sink.start) {
                let between = self.codec.nothing_between();
                debug_assert_eq!(between.len() as u64, sink.pos - sink.start);
                last.length = sink.pos - last.offset;
                last.sha256 = hex(&self
                    .tail
                    .take()
                    .expect("kept")
                    .chain_update(between)
                    .finalize());
            }
            sink.close_part()?;
            sink.start = sink.pos;
            sink.hasher = Sha256::new();
            manifest = make(&sink, &self.segments);
        }
        // from here on nothing starts a new part
        sink.out.part_size = sink.out.part_size.map(|_| u64::MAX);
        self.sink = Some(sink);
        let open = self.open_segment()?;
        let now = 0;
        tar::write_file_header(
            &mut open.enc,
            crate::manifest::LOG_ENTRY,
            log.len() as u64,
            now,
        )?;
        open.enc.write_all(log)?;
        open.enc
            .write_all(&[0u8; tar::BLOCK][..tar::padding(log.len() as u64)])?;
        tar::write_file_header(
            &mut open.enc,
            crate::manifest::MANIFEST_ENTRY,
            manifest.len() as u64,
            now,
        )?;
        open.enc.write_all(&manifest)?;
        open.enc
            .write_all(&[0u8; tar::BLOCK][..tar::padding(manifest.len() as u64)])?;
        tar::write_end(&mut open.enc)?;
        let open = self.open.take().expect("final segment open");
        let mut sink = open.enc.finish()?;
        sink.close_part()?;
        Ok(Finished {
            manifest,
            parts: sink.done,
            segments: self.segments,
        })
    }
}

/// Gives the start of a source, which was read already, and then the rest.
struct Replay<'a> {
    head: Vec<u8>,
    given: usize,
    /// What ended the reading of the start.
    err: Option<io::Error>,
    src: &'a mut dyn Read,
}

impl<'a> Replay<'a> {
    fn fill(src: &'a mut dyn Read, n: u64) -> Replay<'a> {
        let mut head = vec![0u8; n as usize];
        let (mut got, mut err) = (0, None);
        while got < head.len() {
            match src.read(&mut head[got..]) {
                Ok(0) => break,
                Ok(k) => got += k,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => {
                    err = Some(e);
                    break;
                }
            }
        }
        head.truncate(got);
        Replay {
            head,
            given: 0,
            err,
            src,
        }
    }

    fn whole(&self, n: u64) -> bool {
        self.err.is_none() && self.head.len() as u64 == n
    }

    /// Whether the source goes on after what was read of it.
    fn has_more(&mut self) -> bool {
        let mut b = [0u8; 1];
        let more = matches!(self.src.read(&mut b), Ok(1));
        if more {
            self.head.push(b[0]);
        }
        more
    }
}

impl Read for Replay<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = &self.head[self.given..];
        if !left.is_empty() {
            let n = left.len().min(buf.len());
            buf[..n].copy_from_slice(&left[..n]);
            self.given += n;
            return Ok(n);
        }
        match self.err.take() {
            Some(e) => Err(e),
            None => self.src.read(buf),
        }
    }
}

/// The hash of `src`, if it holds `size` bytes and no more.
fn hash_whole(src: &mut dyn Read, size: u64) -> io::Result<Option<[u8; 32]>> {
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    let mut n = 0u64;
    loop {
        match src.read(&mut buf) {
            Ok(0) => return Ok((n == size).then(|| h.finalize().into())),
            Ok(k) => {
                n += k as u64;
                if n > size {
                    return Ok(None);
                }
                h.update(&buf[..k]);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
}

pub fn hex(b: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for &x in b {
        s.push(H[(x >> 4) as usize] as char);
        s.push(H[(x & 15) as usize] as char);
    }
    s
}

pub fn sha256_bytes(b: &[u8]) -> String {
    hex(&Sha256::digest(b))
}

/// SHA-256 of a file's content.
pub fn sha256_file(path: &Path) -> io::Result<String> {
    let mut f = File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex(&h.finalize()))
}
