//! DATA object payloads: plain, or compressed with XZ, LZ4 or Zstandard.
//!
//! systemd compresses a payload (`NAME=value`) as a whole when that makes it
//! smaller (src/basic/compress.c): an `.xz` stream, one Zstandard frame, or a
//! little-endian 64-bit size followed by one raw LZ4 block.

use std::io::{self, Read};

/// `DATA_SIZE_MAX` in systemd's journal-def.h: no journal writes a larger
/// field (the size of a core dump).
pub const DATA_SIZE_MAX: u64 = 768 << 20;
/// A payload up to this size is held whole, so its hash is checked. A larger
/// one is streamed: its start, size and SHA-256 are kept.
pub const HOLD_MAX: usize = 64 << 20;
/// Decoder memory: systemd's XZ preset needs about 9 MiB and its Zstandard
/// level far less; a file asking for more is not one journald wrote.
const XZ_MEMORY: u64 = 256 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Codec {
    Plain,
    Xz,
    Lz4,
    Zstd,
}

impl Codec {
    /// The object flags byte (`OBJECT_COMPRESSED_*`); `None` for a value
    /// systemd does not define.
    pub fn from_flags(flags: u8) -> Option<Codec> {
        match flags {
            0 => Some(Codec::Plain),
            1 => Some(Codec::Xz),
            2 => Some(Codec::Lz4),
            4 => Some(Codec::Zstd),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Codec::Plain => "none",
            Codec::Xz => "xz",
            Codec::Lz4 => "lz4",
            Codec::Zstd => "zstd",
        }
    }
}

/// A reader of the decompressed payload. Plain payloads are not read
/// through it.
pub fn reader<'a>(codec: Codec, stored: &'a [u8]) -> io::Result<Box<dyn Read + 'a>> {
    Ok(match codec {
        Codec::Plain => Box::new(stored),
        Codec::Xz => {
            let s = liblzma::stream::Stream::new_stream_decoder(XZ_MEMORY, 0)
                .map_err(io::Error::other)?;
            Box::new(liblzma::bufread::XzDecoder::new_stream(stored, s))
        }
        Codec::Zstd => Box::new(zstd::stream::read::Decoder::with_buffer(stored)?.single_frame()),
        Codec::Lz4 => {
            let (size, block) = stored
                .split_first_chunk::<8>()
                .ok_or_else(|| bad("no decompressed size before the LZ4 block"))?;
            Box::new(Lz4Block::new(block, u64::from_le_bytes(*size))?)
        }
    })
}

fn bad(why: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, why.to_string())
}

/// One raw LZ4 block (lz4_Block_format.md), decoded with a bounded window:
/// a match reaches back at most 65,535 bytes.
pub(crate) struct Lz4Block<'a> {
    src: &'a [u8],
    at: usize,
    /// Bytes still to come, from the size written before the block.
    left: u64,
    window: Vec<u8>,
    /// Bytes of `window` already handed out.
    given: usize,
    done: bool,
}

const LZ4_WINDOW: usize = 65_535;
const LZ4_FLUSH: usize = 1 << 20;

impl<'a> Lz4Block<'a> {
    pub(crate) fn new(src: &'a [u8], size: u64) -> io::Result<Self> {
        // a sequence byte makes at most 255 bytes of output
        if size > (src.len() as u64).saturating_mul(255) {
            return Err(bad("the LZ4 block is too short for its decompressed size"));
        }
        Ok(Lz4Block {
            src,
            at: 0,
            left: size,
            window: Vec::new(),
            given: 0,
            done: false,
        })
    }

    fn byte(&mut self) -> io::Result<u8> {
        let b = *self
            .src
            .get(self.at)
            .ok_or_else(|| bad("the LZ4 block ends inside a sequence"))?;
        self.at += 1;
        Ok(b)
    }

    fn length(&mut self, nibble: u8) -> io::Result<u64> {
        let mut n = u64::from(nibble);
        if nibble == 15 {
            loop {
                let b = self.byte()?;
                n += u64::from(b);
                if b != 255 {
                    break;
                }
            }
        }
        Ok(n)
    }

    fn take(&mut self, n: u64) -> io::Result<usize> {
        self.left = self
            .left
            .checked_sub(n)
            .ok_or_else(|| bad("the LZ4 block decodes to more than its recorded size"))?;
        Ok(n as usize)
    }

    /// Decode one sequence into the window.
    fn sequence(&mut self) -> io::Result<()> {
        let token = self.byte()?;
        let n = self.length(token >> 4)?;
        let n = self.take(n)?;
        let lit = self
            .src
            .get(self.at..)
            .and_then(|r| r.get(..n))
            .ok_or_else(|| bad("LZ4 literals run past the end of the block"))?;
        self.window.extend_from_slice(lit);
        self.at += n;
        if self.at == self.src.len() {
            // the last sequence has literals only
            if self.left != 0 {
                return Err(bad("the LZ4 block decodes to less than its recorded size"));
            }
            self.done = true;
            return Ok(());
        }
        let offset = usize::from(u16::from_le_bytes([self.byte()?, self.byte()?]));
        if offset == 0 || offset > self.window.len() {
            return Err(bad("an LZ4 match points before the start of the data"));
        }
        let n = self.length(token & 15)? + 4;
        let n = self.take(n)?;
        let from = self.window.len() - offset;
        if offset >= n {
            self.window.extend_from_within(from..from + n);
        } else {
            self.window.reserve(n);
            for k in 0..n {
                self.window.push(self.window[from + k]);
            }
        }
        Ok(())
    }
}

impl Read for Lz4Block<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        while self.given == self.window.len() && !self.done {
            if self.window.len() > LZ4_FLUSH {
                let drop = self.window.len() - LZ4_WINDOW;
                self.window.drain(..drop);
                self.given = self.window.len();
            }
            self.sequence()?;
        }
        let n = (self.window.len() - self.given).min(out.len());
        out[..n].copy_from_slice(&self.window[self.given..self.given + n]);
        self.given += n;
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lz4(size: u64, block: &[u8]) -> io::Result<Vec<u8>> {
        let mut b = size.to_le_bytes().to_vec();
        b.extend_from_slice(block);
        let mut out = Vec::new();
        reader(Codec::Lz4, &b)?.read_to_end(&mut out)?;
        Ok(out)
    }

    #[test]
    fn lz4_blocks() {
        // literals only
        assert_eq!(lz4(3, b"\x30abc").unwrap(), b"abc");
        // "ab", then a match of 9 at offset 2 (overlapping), then "cde"
        assert_eq!(
            lz4(14, b"\x25ab\x02\x00\x30cde").unwrap(),
            b"abababababacde"
        );
        // a run long enough to need extra length bytes and window flushes
        let n = 3_000_000u64;
        let mut b = b"\x1fx\x01\x00".to_vec();
        let mut left = n - 1 - 5 - 19;
        while left >= 255 {
            b.push(255);
            left -= 255;
        }
        b.push(left as u8);
        b.extend_from_slice(b"\x50yyyyy");
        let out = lz4(n, &b).unwrap();
        assert_eq!(out.len() as u64, n);
        assert!(out[..out.len() - 5].iter().all(|c| *c == b'x'));
        assert_eq!(&out[out.len() - 5..], b"yyyyy");
    }

    #[test]
    fn damaged_lz4_is_an_error() {
        for (size, b) in [
            (4u64, &b"\x30abc"[..]),        // shorter than recorded
            (2, b"\x30abc"),                // longer than recorded
            (9, b"\x30ab"),                 // literals cut off
            (14, b"\x25ab\x09\x00\x30cde"), // match before the start
            (14, b"\x25ab\x00\x00\x30cde"), // offset 0
            (14, b"\x25ab\x02"),            // offset cut off
            (1, b""),
            (u64::MAX, b"\x30abc"),
        ] {
            assert!(lz4(size, b).is_err(), "{size} {b:?}");
        }
        assert!(reader(Codec::Lz4, b"\x01\0\0").is_err());
    }
}
