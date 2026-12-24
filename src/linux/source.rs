//! Opening a log file for reading, compressed or not. Rotated logs are
//! usually compressed: gzip (`.gz`), xz (`.xz`) and zstd (`.zst`) are
//! decompressed while they are read, so nothing is held whole in memory and
//! nothing is written to disk.

use std::fs::File;
use std::io::{self, BufRead, BufReader, Read};
use std::path::{Path, PathBuf};

use serde_json::Value;

/// More decompressed data than this is not read from one file: a log that
/// size is not plausible, and a file made to exhaust the reader is.
pub const MAX_DECOMPRESSED: u64 = 64 << 30;
/// The longest line read whole. The rest of a longer line is skipped, and
/// the line says so.
pub const MAX_LINE: usize = 4 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Compression {
    None,
    Gzip,
    Xz,
    Zstd,
}

impl Compression {
    pub fn name(self) -> Option<&'static str> {
        match self {
            Compression::None => None,
            Compression::Gzip => Some("gzip"),
            Compression::Xz => Some("xz"),
            Compression::Zstd => Some("zstd"),
        }
    }

    fn of(head: &[u8]) -> Compression {
        if head.starts_with(&[0x1f, 0x8b, 0x08]) {
            Compression::Gzip
        } else if head.starts_with(&[0xfd, b'7', b'z', b'X', b'Z', 0]) {
            Compression::Xz
        } else if head.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
            Compression::Zstd
        } else {
            Compression::None
        }
    }
}

/// A file and how its bytes are to be read.
#[derive(Debug, Clone)]
pub struct Source {
    pub path: PathBuf,
    pub compression: Compression,
    /// The modification time in a gzip header (seconds since 1970, UTC), when
    /// it is set: the time of the file that was compressed.
    pub gzip_mtime: Option<u32>,
    /// Set when a collection holds only the data of a sparse file.
    pub sparse: Option<Sparse>,
}

/// How a collection stored a sparse file: its data extents one after
/// another. Everything outside them is zeros.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sparse {
    pub logical_size: u64,
    /// Offset in the file and length of each extent, in order.
    pub extents: Vec<(u64, u64)>,
}

impl Sparse {
    /// A manifest record's `sparse`; None when it does not make sense.
    pub fn from_json(v: &Value) -> Option<Sparse> {
        let logical_size = v["logical_size"].as_u64()?;
        let mut extents = Vec::new();
        let mut end = 0;
        for e in v["extents"].as_array()? {
            let (at, len) = (e[0].as_u64()?, e[1].as_u64()?);
            if at < end || len == 0 {
                return None;
            }
            end = at.checked_add(len)?;
            extents.push((at, len));
        }
        (end <= logical_size).then_some(Sparse {
            logical_size,
            extents,
        })
    }

    fn stored(&self) -> u64 {
        self.extents.iter().map(|e| e.1).sum()
    }
}

/// The records of a file of fixed-size records, one by one. In a sparse
/// file's stored data, those that lie wholly in a hole are passed over.
pub struct Records {
    r: Box<dyn BufRead>,
    sparse: Option<Sparse>,
    size: usize,
    next: u64,
    /// The first extent not yet read to its end, and the bytes of all before.
    extent: usize,
    before: u64,
}

/// One record: its number, its place in the file as it was on the host and
/// as it is stored, and how many of its bytes there are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Place {
    pub index: u64,
    pub original: u64,
    pub stored: u64,
    pub len: usize,
}

impl Records {
    /// Fill `buf` (of the record size) with the next record; None at the end.
    pub fn next(&mut self, buf: &mut [u8]) -> io::Result<Option<Place>> {
        let size = self.size as u64;
        let start = self.next * size;
        let Some(sp) = &self.sparse else {
            let len = fill(&mut self.r, buf)?;
            self.next += 1;
            return Ok((len > 0).then_some(Place {
                index: self.next - 1,
                original: start,
                stored: start,
                len,
            }));
        };
        while let Some(&(at, len)) = sp.extents.get(self.extent) {
            if at + len > start {
                break;
            }
            self.before += len;
            self.extent += 1;
        }
        let Some(&(at, _)) = sp.extents.get(self.extent) else {
            return Ok(None);
        };
        let index = self.next.max(at / size);
        let start = index * size;
        let end = (start + size).min(sp.logical_size);
        buf.fill(0);
        let mut stored = None;
        let mut before = self.before;
        for &(at, len) in &sp.extents[self.extent..] {
            let (a, b) = (at.max(start), (at + len).min(end));
            if at >= end {
                break;
            }
            let part = &mut buf[(a - start) as usize..(b - start) as usize];
            if fill(&mut self.r, part)? < part.len() {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "the file is shorter than the collection's map of it says",
                ));
            }
            stored.get_or_insert(before + (a - at));
            before += len;
        }
        self.next = index + 1;
        Ok(Some(Place {
            index,
            original: start,
            stored: stored.unwrap_or(before),
            len: (end - start) as usize,
        }))
    }
}

/// Read until `buf` is full or the data ends.
pub fn fill(r: &mut dyn Read, buf: &mut [u8]) -> io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match r.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(n)
}

impl Source {
    pub fn new(path: &Path) -> io::Result<Source> {
        let head = crate::registry::format::read_head(path, 16)?;
        let compression = Compression::of(&head);
        // RFC 1952 2.3.1: MTIME is the 4 bytes at offset 4, 0 when not known.
        let gzip_mtime = (compression == Compression::Gzip && head.len() >= 8)
            .then(|| u32::from_le_bytes([head[4], head[5], head[6], head[7]]))
            .filter(|t| *t != 0);
        Ok(Source {
            path: path.to_path_buf(),
            compression,
            gzip_mtime,
            sparse: None,
        })
    }

    /// The same file, with a collection's map of it when the map fits.
    pub fn with_sparse(mut self, map: Option<&Sparse>) -> io::Result<Source> {
        let size = std::fs::metadata(&self.path)?.len();
        self.sparse = map.filter(|m| m.stored() == size).cloned();
        Ok(self)
    }

    pub fn records(&self, size: usize) -> io::Result<Records> {
        Ok(Records {
            r: match &self.sparse {
                Some(_) => Box::new(BufReader::with_capacity(1 << 18, File::open(&self.path)?)),
                None => self.open()?,
            },
            sparse: self.sparse.clone(),
            size,
            next: 0,
            extent: 0,
            before: 0,
        })
    }

    pub fn open(&self) -> io::Result<Box<dyn BufRead>> {
        let f = File::open(&self.path)?;
        Ok(match self.compression {
            Compression::None => Box::new(BufReader::with_capacity(1 << 18, f)),
            Compression::Gzip => limited(flate2::bufread::MultiGzDecoder::new(BufReader::new(f))),
            Compression::Xz => limited(liblzma::bufread::XzDecoder::new_multi_decoder(
                BufReader::new(f),
            )),
            Compression::Zstd => limited(zstd::stream::read::Decoder::new(f)?),
        })
    }

    /// The first `n` bytes of the (decompressed) data: as many as can be read.
    pub fn head(&self, n: usize) -> Vec<u8> {
        let mut out = Vec::new();
        if let Ok(mut r) = self.open() {
            let mut buf = [0u8; 8192];
            while out.len() < n {
                let want = buf.len().min(n - out.len());
                match r.read(&mut buf[..want]) {
                    Ok(0) | Err(_) => break,
                    Ok(k) => out.extend_from_slice(&buf[..k]),
                }
            }
        }
        out
    }

    /// The locator key for a position: `file_offset` in a file read as it is,
    /// `decompressed_offset` where the position is in the decompressed data.
    pub fn offset_key(&self) -> &'static str {
        match self.compression {
            Compression::None => "file_offset",
            _ => "decompressed_offset",
        }
    }
}

fn limited(r: impl Read + 'static) -> Box<dyn BufRead> {
    Box::new(BufReader::with_capacity(
        1 << 18,
        Limited {
            r,
            left: MAX_DECOMPRESSED,
        },
    ))
}

struct Limited<R> {
    r: R,
    left: u64,
}

impl<R: Read> Read for Limited<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.left == 0 {
            return Err(io::Error::other(format!(
                "more than {MAX_DECOMPRESSED} bytes when decompressed; the rest is not read"
            )));
        }
        let n = usize::try_from(self.left)
            .unwrap_or(usize::MAX)
            .min(buf.len());
        let k = self.r.read(&mut buf[..n])?;
        self.left -= k as u64;
        Ok(k)
    }
}

/// One line as it is in the file, without its line ending.
pub struct RawLine<'a> {
    /// 1-based.
    pub number: u64,
    /// Offset of its first byte in the (decompressed) data.
    pub offset: u64,
    pub bytes: &'a [u8],
    /// Bytes left out because the line is longer than [`MAX_LINE`].
    pub cut: u64,
}

/// Reads lines without decoding or holding more than one.
pub struct Lines {
    r: Box<dyn BufRead>,
    buf: Vec<u8>,
    number: u64,
    offset: u64,
}

impl Lines {
    pub fn new(r: Box<dyn BufRead>) -> Lines {
        Lines {
            r,
            buf: Vec::new(),
            number: 0,
            offset: 0,
        }
    }

    pub fn next_line(&mut self) -> io::Result<Option<RawLine<'_>>> {
        self.buf.clear();
        let start = self.offset;
        let mut cut = 0u64;
        let mut any = false;
        loop {
            let chunk = match self.r.fill_buf() {
                Ok(c) => c,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            };
            if chunk.is_empty() {
                break;
            }
            any = true;
            let nl = chunk.iter().position(|&b| b == b'\n');
            let take = nl.map_or(chunk.len(), |p| p + 1);
            let text = nl.unwrap_or(take);
            let room = MAX_LINE.saturating_sub(self.buf.len()).min(text);
            self.buf.extend_from_slice(&chunk[..room]);
            cut += (text - room) as u64;
            self.offset += take as u64;
            self.r.consume(take);
            if nl.is_some() {
                break;
            }
        }
        if !any {
            return Ok(None);
        }
        self.number += 1;
        if self.buf.last() == Some(&b'\r') {
            self.buf.pop();
        }
        Ok(Some(RawLine {
            number: self.number,
            offset: start,
            bytes: &self.buf,
            cut,
        }))
    }
}

/// Lines of a byte slice (for detection), without line endings.
pub fn head_lines(head: &[u8], max: usize) -> Vec<&[u8]> {
    head.split(|&b| b == b'\n')
        .take(max)
        .map(|l| l.strip_suffix(b"\r").unwrap_or(l))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Cursor, Write};

    #[test]
    fn lines_and_offsets() {
        let mut l = Lines::new(Box::new(Cursor::new(b"ab\r\n\ncd".to_vec())));
        let mut got = Vec::new();
        while let Some(x) = l.next_line().unwrap() {
            got.push((x.number, x.offset, x.bytes.to_vec(), x.cut));
        }
        assert_eq!(
            got,
            vec![
                (1, 0, b"ab".to_vec(), 0),
                (2, 4, b"".to_vec(), 0),
                (3, 5, b"cd".to_vec(), 0)
            ]
        );
    }

    #[test]
    fn a_long_line_is_cut_and_the_next_is_whole() {
        let mut d = vec![b'x'; MAX_LINE + 10];
        d.extend_from_slice(b"\nnext\n");
        let mut l = Lines::new(Box::new(Cursor::new(d)));
        let a = l.next_line().unwrap().unwrap();
        assert_eq!((a.bytes.len(), a.cut), (MAX_LINE, 10));
        let b = l.next_line().unwrap().unwrap();
        assert_eq!(b.bytes, b"next");
        assert_eq!(b.offset, MAX_LINE as u64 + 11);
        assert!(l.next_line().unwrap().is_none());
    }

    #[test]
    fn compressed_members_are_read_through() {
        let dir = std::env::temp_dir().join(format!("fcat-src-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let gz = |t: &[u8]| {
            let mut e = flate2::GzBuilder::new()
                .mtime(1_700_000_000)
                .write(Vec::new(), flate2::Compression::default());
            e.write_all(t).unwrap();
            e.finish().unwrap()
        };
        // two gzip members one after the other, as `cat a.gz b.gz` makes
        let p = dir.join("a.gz");
        std::fs::write(&p, [gz(b"one\n"), gz(b"two\n")].concat()).unwrap();
        let s = Source::new(&p).unwrap();
        assert_eq!(s.compression, Compression::Gzip);
        assert_eq!(s.gzip_mtime, Some(1_700_000_000));
        assert_eq!(s.head(100), b"one\ntwo\n");
        assert_eq!(s.offset_key(), "decompressed_offset");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Records of 10 bytes from stored extents: one across a hole's edge,
    /// two extents in one record, holes passed over, a short last one.
    #[test]
    fn records_of_a_sparse_file() {
        let map = |size: u64, e: Value| {
            Sparse::from_json(&serde_json::json!({"logical_size": size, "extents": e}))
        };
        let m = map(
            1_000_003,
            serde_json::json!([[5, 7], [18, 1], [1_000_000, 3]]),
        )
        .unwrap();
        let p = std::env::temp_dir().join(format!("fcat-sparse-{}", std::process::id()));
        std::fs::write(&p, b"abcdefgHxyz").unwrap();
        let s = Source::new(&p).unwrap().with_sparse(Some(&m)).unwrap();
        let mut r = s.records(10).unwrap();
        let mut buf = [0u8; 10];
        let mut got = Vec::new();
        while let Some(p) = r.next(&mut buf).unwrap() {
            got.push((p.index, p.original, p.stored, p.len, buf.to_vec()));
        }
        assert_eq!(
            got,
            [
                (0, 0, 0, 10, b"\0\0\0\0\0abcde".to_vec()),
                (1, 10, 5, 10, b"fg\0\0\0\0\0\0H\0".to_vec()),
                (100_000, 1_000_000, 8, 3, b"xyz\0\0\0\0\0\0\0".to_vec()),
            ]
        );
        // a map of another size is not used, and one out of order is none
        let other = map(100, serde_json::json!([[0, 5]])).unwrap();
        let s = Source::new(&p).unwrap().with_sparse(Some(&other)).unwrap();
        assert_eq!(s.sparse, None);
        std::fs::remove_file(&p).unwrap();
        for bad in [
            serde_json::json!([[5, 7], [6, 1]]),
            serde_json::json!([[0, 0]]),
            serde_json::json!([[0, u64::MAX], [u64::MAX, 2]]),
            serde_json::json!([[90, 20]]),
        ] {
            assert_eq!(map(100, bad), None);
        }
    }
}
