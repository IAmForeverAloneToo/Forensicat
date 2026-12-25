//! ESE transaction log files (`*.log`), from Windows 8 on: the file header,
//! the 4096-byte blocks, and the records in them.
//!
//! The layouts are those of `log.hxx`, `_logstream.hxx` and `logapi.hxx` in
//! Microsoft's published source of ESE. Logs of Windows 7 and before have
//! another block format, and are not read.

use super::page::{block_checksum, header_checksum, u16_at, u32_at, u64_at};

/// The one block size of the format read here.
pub const BLOCK: usize = 4096;
/// The major version of the logs read here, and of Windows 7's.
const MAJOR: u32 = 8;
const MAJOR_WINDOWS_7: u32 = 7;
const FILE_TYPE_LOG: u32 = 3;
const ATTACHMENTS: usize = 671;
const BLOCK_HEADER: usize = 40;
/// The first format that has a checksum of the log before.
const WITH_PREVIOUS_CHECKSUM: u32 = 13;
/// Bytes of a log signature.
pub const SIGNATURE: usize = 28;

/// What a log file says about itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub generation: i32,
    /// Blocks before the first with records, and blocks of the whole file.
    first_block: usize,
    blocks: usize,
    pub signature: [u8; SIGNATURE],
    /// When it was made, and the log before it.
    pub created: [u8; 8],
    pub previous_created: [u8; 8],
    /// The checksums of all blocks of the log before it, added up by XOR.
    /// Written since Windows 10.
    previous_checksum: Option<u64>,
    /// The number and the signature of each database it covers.
    pub databases: Vec<(u8, [u8; SIGNATURE])>,
}

impl Header {
    pub fn parse(b: &[u8]) -> Result<Header, String> {
        let b = b
            .get(..BLOCK)
            .ok_or("shorter than the header of an ESE log")?;
        if u32_at(b, 667) != Some(FILE_TYPE_LOG) {
            return Err("not an ESE transaction log".into());
        }
        if u32_at(b, 0) != Some(header_checksum(b)) {
            return Err("its header is damaged (checksum)".into());
        }
        let major = u32_at(b, 32).unwrap_or_default();
        if major == MAJOR_WINDOWS_7 {
            return Err("in the log format of Windows 7 and before, which is not replayed".into());
        }
        let block = u16_at(b, 8).unwrap_or_default();
        if major != MAJOR || usize::from(block) != BLOCK {
            return Err(format!(
                "in an ESE log format that is not known (version {major}, blocks of {block} bytes)"
            ));
        }
        let minor = u32_at(b, 648).unwrap_or_default();
        let sum = u64_at(b, 653).filter(|s| *s != 0 && minor >= WITH_PREVIOUS_CHECKSUM);
        let mut databases = Vec::new();
        let mut at = ATTACHMENTS;
        while let Some(&number) = b.get(at).filter(|n| **n != 0) {
            let (Some(names), Some(sign)) = (u16_at(b, at + 2), b.get(at + 36..at + 64)) else {
                break;
            };
            databases.push((number, sign.try_into().expect("28 bytes")));
            at += 64 + usize::from(names);
        }
        Ok(Header {
            generation: u32_at(b, 4).unwrap_or_default() as i32,
            first_block: usize::from(u16_at(b, 10).unwrap_or_default()).max(1),
            blocks: usize::from(u16_at(b, 12).unwrap_or_default()),
            signature: b[44..72].try_into().expect("28 bytes"),
            created: b[16..24].try_into().expect("8 bytes"),
            previous_created: b[24..32].try_into().expect("8 bytes"),
            previous_checksum: sum,
            databases,
        })
    }
}

/// How the records of one log file end.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum End {
    /// At the end of the written part.
    Written,
    /// At a damaged block, or where the file was cut off.
    Damaged(String),
}

/// Puts records that were split over blocks together.
#[derive(Default)]
pub struct Joiner {
    pending: Option<(usize, Vec<u8>)>,
}

/// The block at `n`, checked: its own bytes, or the copy ESE writes behind it
/// before it writes it again.
fn block(file: &[u8], n: usize, generation: i32) -> Option<&[u8]> {
    let whole = |at: usize| {
        let b = file.get(at * BLOCK..(at + 1) * BLOCK)?;
        (u64_at(b, 0) == Some(block_checksum(b, 8, n as u32))
            && u16_at(b, 10) == Some(n as u16)
            && u32_at(b, 12) == Some(generation as u32))
        .then_some(b)
    };
    whole(n).or_else(|| whole(n + 1))
}

/// Call `f` with each record of the log file, in order. `next` is the log
/// after it. The blocks at its end can be empty all the same, when the next
/// record did not fit in, so its checksum tells whether they are all there.
pub fn records(
    file: &[u8],
    header: &Header,
    next: Option<&Header>,
    joiner: &mut Joiner,
    f: &mut dyn FnMut(&[u8]) -> Result<(), String>,
) -> Result<End, String> {
    let blocks = header.blocks.min(file.len() / BLOCK);
    let cut = || {
        let (len, whole) = (file.len(), header.blocks * BLOCK);
        End::Damaged(format!("cut off: {len} of {whole} bytes"))
    };
    let mut sum = 0;
    let expected = next.and_then(|n| n.previous_checksum);
    let written = |blocks: usize, sum: u64| {
        match expected.filter(|e| *e != sum) {
        Some(_) => End::Damaged(format!(
            "the records of generation {} stop at block {blocks} of {}, and by the checksum in the log after it there were more",
            header.generation, header.blocks
        )),
        None => End::Written,
    }
    };
    for n in header.first_block..blocks {
        let Some(b) = block(file, n, header.generation) else {
            let later = (n + 1..blocks).find(|&m| block(file, m, header.generation).is_some());
            return Ok(match later {
                Some(m) => End::Damaged(format!(
                    "block {n} of generation {} is damaged and block {m} is not",
                    header.generation
                )),
                None if blocks < header.blocks => cut(),
                None => written(n, sum),
            });
        };
        sum ^= u64_at(b, 0).unwrap_or_default();
        let mut at = BLOCK_HEADER;
        while at < BLOCK {
            let rest = &b[at..];
            if rest[0] == NOP {
                at += 1;
                continue;
            }
            let size = record_size(rest)
                .filter(|&s| s <= rest.len())
                .ok_or_else(|| {
                    format!(
                        "generation {}, block {n}: a record of type {} that does not fit at {at}",
                        header.generation, rest[0]
                    )
                })?;
            let record = &rest[..size];
            at += size;
            match record[0] {
                FRAGMENT_BEGIN => {
                    // a record cut off by a crash is followed by another start
                    let total = u32_at(record, 1).unwrap_or_default() as usize;
                    if total > MAX_RECORD {
                        return Err(format!("a record of {total} bytes"));
                    }
                    joiner.pending = Some((total, record[7..].to_vec()));
                }
                FRAGMENT => {
                    let Some((_, bytes)) = &mut joiner.pending else {
                        return Err("the middle of a record with no start".into());
                    };
                    bytes.extend_from_slice(&record[3..]);
                }
                _ => {
                    joiner.pending = None;
                    f(record)?;
                    continue;
                }
            }
            if let Some((total, bytes)) = joiner.pending.take_if(|(t, b)| b.len() >= *t) {
                if bytes.len() != total || record_size(&bytes) != Some(total) {
                    return Err("a record put together from its parts has another length".into());
                }
                f(&bytes)?;
            }
        }
    }
    Ok(if blocks < header.blocks {
        cut()
    } else {
        written(blocks, sum)
    })
}

/// Longer than any record: two page images and some keys.
const MAX_RECORD: usize = 1 << 18;

pub const NOP: u8 = 0;
pub const INIT: u8 = 1;
pub const TERM: u8 = 2;
pub const BEGIN: u8 = 5;
pub const COMMIT: u8 = 6;
pub const ROLLBACK: u8 = 7;
pub const BEGIN0: u8 = 8;
pub const COMMIT0: u8 = 9;
pub const REFRESH: u8 = 10;
pub const MACRO_BEGIN: u8 = 11;
pub const MACRO_COMMIT: u8 = 12;
pub const MACRO_ABORT: u8 = 13;
pub const CREATE_DB: u8 = 14;
pub const ATTACH_DB: u8 = 15;
pub const DETACH_DB: u8 = 16;
pub const RECOVERY_QUIT: u8 = 18;
pub const CREATE_MULTIPLE_EXTENT_FDP: u8 = 24;
pub const CREATE_SINGLE_EXTENT_FDP: u8 = 25;
pub const CONVERT_FDP: u8 = 26;
pub const SPLIT: u8 = 27;
pub const MERGE: u8 = 28;
pub const INSERT: u8 = 29;
pub const FLAG_INSERT: u8 = 30;
pub const FLAG_INSERT_AND_REPLACE: u8 = 31;
pub const FLAG_DELETE: u8 = 32;
pub const REPLACE: u8 = 33;
pub const REPLACE_DIFF: u8 = 34;
pub const DELETE: u8 = 35;
pub const UNDO_INFO: u8 = 36;
pub const DELTA: u8 = 37;
pub const SET_EXTERNAL_HEADER: u8 = 38;
pub const UNDO: u8 = 39;
pub const EMPTY_TREE: u8 = 48;
pub const INIT2: u8 = 49;
pub const TERM2: u8 = 50;
pub const RECOVERY_QUIT2: u8 = 52;
pub const BEGIN_DT: u8 = 53;
pub const CONVERT_FDP2: u8 = 58;
pub const SPLIT2: u8 = 62;
pub const MERGE2: u8 = 63;
pub const SCRUB: u8 = 64;
pub const PAGE_MOVE: u8 = 65;
pub const FRAGMENT_BEGIN: u8 = 76;
pub const FRAGMENT: u8 = 77;
pub const SHRINK_DB: u8 = 78;
pub const RECOVERY_QUIT_KEEP: u8 = 80;
pub const TRIM_DB: u8 = 81;
pub const DELTA64: u8 = 93;
pub const SHRINK_DB2: u8 = 94;
pub const NEW_PAGE: u8 = 95;
pub const ROOT_PAGE_MOVE: u8 = 96;
pub const SHRINK_DB3: u8 = 99;
pub const EXTENT_FREED: u8 = 100;
pub const EXTENT_FREED2: u8 = 101;

/// The bytes of the record at the start of `r`; `None` when it is of no known
/// type or its sizes are cut off. (`CbLGSizeOfRec` in logread.cxx.)
fn record_size(r: &[u8]) -> Option<usize> {
    let w = |at: usize| u16_at(r, at).map(usize::from);
    let d = |at: usize| u32_at(r, at).map(|v| v as usize);
    Some(match *r.first()? {
        INIT => 568,
        TERM | RECOVERY_QUIT => 18,
        3 => 9,
        4 | 17 | 23 => 1,
        BEGIN | COMMIT | ROLLBACK | 21 => 4,
        BEGIN0 | COMMIT0 | BEGIN_DT => 8,
        REFRESH => 7,
        MACRO_BEGIN | MACRO_COMMIT | MACRO_ABORT => 11,
        CREATE_DB => 43 + w(40)? + if r.get(42)? & 4 != 0 { 4 } else { 0 },
        ATTACH_DB => 75 + w(72)?,
        DETACH_DB => 7 + w(4)?,
        19 | 20 | 45 | 59 => 3 + w(1)?,
        22 | 61 => 5 + w(3)?,
        CREATE_MULTIPLE_EXTENT_FDP => 56,
        CREATE_SINGLE_EXTENT_FDP => 48,
        CONVERT_FDP => 60,
        SPLIT => 102 + w(96)? + w(98)? + w(100)?,
        MERGE => 88 + w(86)?,
        INSERT => 50 + w(44)? + w(46)? + w(48)?,
        FLAG_INSERT => 48 + w(44)? + w(46)?,
        FLAG_INSERT_AND_REPLACE => 52 + w(44)? + w(46)?,
        FLAG_DELETE | DELETE => 44,
        REPLACE | REPLACE_DIFF => 50 + (w(44)? & 0x7fff),
        UNDO_INFO => 56 + w(44)? + w(46)? + w(54)?,
        DELTA => 54 + w(44)? + w(46)?,
        SET_EXTERNAL_HEADER | EMPTY_TREE => 46 + w(44)?,
        UNDO => 51 + w(44)? + w(46)?,
        46 => 5 + w(3)?,
        INIT2 => 576,
        TERM2 | RECOVERY_QUIT2 | RECOVERY_QUIT_KEEP => 26,
        51 => 9,
        54 => 7 + d(3)?,
        55 | 57 => 3,
        CONVERT_FDP2 => 68,
        60 => 31 + w(29)?,
        SPLIT2 => 110usize
            .checked_add(w(96)? + w(98)? + w(100)?)?
            .checked_add(d(106)?)?,
        MERGE2 => 96usize.checked_add(w(86)?)?.checked_add(d(92)?)?,
        SCRUB => 54 + w(52)?,
        PAGE_MOVE => 96usize.checked_add(d(88)?)?.checked_add(d(92)?)?,
        66 => 46,
        // records older versions of ESE may step over
        67..=75 | 82..=91 => 5usize.checked_add(d(1)?)?,
        FRAGMENT_BEGIN => 7 + w(5)?,
        FRAGMENT => 3 + w(1)?,
        SHRINK_DB | SHRINK_DB2 | TRIM_DB => 10,
        79 => 4,
        92 => 14,
        DELTA64 => 58 + w(44)? + w(46)?,
        NEW_PAGE => 20,
        ROOT_PAGE_MOVE => 16,
        97 => 2,
        98 => 27,
        SHRINK_DB3 => 18,
        EXTENT_FREED => 11,
        EXTENT_FREED2 => 19,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A block with no records in it, and its checksum.
    fn written_block(n: usize, generation: u32) -> (Vec<u8>, u64) {
        let mut b = vec![0; BLOCK];
        b[10..12].copy_from_slice(&(n as u16).to_le_bytes());
        b[12..16].copy_from_slice(&generation.to_le_bytes());
        let sum = block_checksum(&b, 8, n as u32);
        b[..8].copy_from_slice(&sum.to_le_bytes());
        (b, sum)
    }

    #[test]
    fn a_log_that_ends_early_is_whole_when_the_next_one_says_so() {
        let header = Header {
            generation: 7,
            first_block: 2,
            blocks: 8,
            signature: [0; SIGNATURE],
            created: [0; 8],
            previous_created: [0; 8],
            previous_checksum: None,
            databases: Vec::new(),
        };
        let mut file = vec![0; 8 * BLOCK];
        let mut sum = 0;
        for n in 2..6 {
            let (b, s) = written_block(n, 7);
            file[n * BLOCK..(n + 1) * BLOCK].copy_from_slice(&b);
            sum ^= s;
        }
        let end = |file: &[u8], sum: Option<u64>| {
            let next = Header {
                generation: 8,
                previous_checksum: sum,
                ..header.clone()
            };
            records(
                file,
                &header,
                Some(&next),
                &mut Joiner::default(),
                &mut |_| Ok(()),
            )
            .unwrap()
        };
        assert_eq!(end(&file, Some(sum)), End::Written);
        assert_eq!(end(&file, None), End::Written);
        file[5 * BLOCK..6 * BLOCK].fill(0);
        assert!(
            matches!(end(&file, Some(sum)), End::Damaged(why) if why.contains("stop at block 5 of 8"))
        );
    }
}
