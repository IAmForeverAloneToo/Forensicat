//! One page of an ESE database, taken apart so that the logged changes can be
//! made to it, and put together again with new checksums.
//!
//! The layout is that of `cpage.hxx` and `node.hxx` in Microsoft's published
//! source of ESE. A page is a header, the values, and at its end one 4-byte
//! tag per value. The first tag is the page's own value (the space header on a
//! root page, else the start that the keys on the page have in common), the
//! others are the entries ("lines"): a key and its data.

/// Page header sizes: 2, 4 and 8 KiB pages, and 16 and 32 KiB pages.
const HEADER: usize = 40;
const LARGE_HEADER: usize = 80;
const TAG: usize = 4;

const DBTIME: usize = 8;
const PREVIOUS: usize = 16;
const NEXT: usize = 20;
const OBJECT: usize = 24;
const FREE: usize = 28;
const UNCOMMITTED_FREE: usize = 30;
const FIRST_FREE: usize = 32;
const TAG_COUNT: usize = 34;
const FLAGS: usize = 36;
const LARGE_CHECKSUMS: [usize; 3] = [40, 48, 56];
const LARGE_PAGE_NUMBER: usize = 64;

/// The low twelve bits of the tag count field count the tags; three of the
/// others count the tags before the first line, from this format revision.
const RESERVED_TAGS_REVISION: u32 = 0x122;

pub const FLAG_ROOT: u32 = 0x1;
pub const FLAG_LEAF: u32 = 0x2;
pub const FLAG_PARENT_OF_LEAF: u32 = 0x4;
pub const FLAG_EMPTY: u32 = 0x8;
pub const FLAG_SPACE_TREE: u32 = 0x20;
const FLAG_NEW_CHECKSUM: u32 = 0x2000;
pub const FLAG_FDP_DELETE: u32 = 0x4_0000;

/// Line flags.
pub const LINE_DELETED: u16 = 0x2;
const LINE_COMPRESSED: u16 = 0x4;

/// A key's start is taken from the page only when more than this is shared.
const PREFIX_OVERHEAD: usize = 2;

const CHECKSUM_SEED: u32 = 0x89ab_cdef;

/// How a database lays out its pages.
#[derive(Debug, Clone, Copy)]
pub struct Shape {
    pub size: usize,
    pub revision: u32,
}

impl Shape {
    fn large(self) -> bool {
        self.size >= 16384
    }

    fn header(self) -> usize {
        if self.large() {
            LARGE_HEADER
        } else {
            HEADER
        }
    }
}

pub fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    b.get(at..at + 2).map(|s| u16::from_le_bytes([s[0], s[1]]))
}

pub fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    b.get(at..at + 4)
        .map(|s| u32::from_le_bytes(s.try_into().expect("four bytes")))
}

pub fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    b.get(at..at + 8)
        .map(|s| u64::from_le_bytes(s.try_into().expect("eight bytes")))
}

/// An entry of a page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    pub flags: u16,
    /// Bytes of the key that are the page's shared start.
    shared: usize,
    suffix: Vec<u8>,
    pub data: Vec<u8>,
}

/// An entry with its whole key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Node {
    pub flags: u16,
    pub key: Vec<u8>,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct Page {
    pub number: u32,
    shape: Shape,
    header: Vec<u8>,
    /// The tags before the first line: the page's own value, and any more the
    /// format reserves.
    own: Vec<(u16, Vec<u8>)>,
    pub lines: Vec<Line>,
}

impl Page {
    /// A new, empty page.
    pub fn new(shape: Shape, number: u32, object: u32, dbtime: u64, flags: u32) -> Page {
        let mut p = Page {
            number,
            shape,
            header: vec![0; shape.header()],
            own: vec![(0, Vec::new())],
            lines: Vec::new(),
        };
        p.put32(OBJECT, object);
        p.set_flags(flags);
        p.set_dbtime(dbtime);
        p
    }

    /// Take `bytes` apart. A page image from a log can be shorter than a page:
    /// its unused middle was left out.
    pub fn parse(shape: Shape, number: u32, bytes: &[u8]) -> Result<Page, String> {
        let head = shape.header();
        if bytes.len() < head || bytes.len() > shape.size {
            return Err(format!("page {number}: an image of {} bytes", bytes.len()));
        }
        let raw = u16_at(bytes, TAG_COUNT).unwrap_or_default();
        let new_count = shape.revision >= RESERVED_TAGS_REVISION;
        let count = usize::from(if new_count { raw & 0x0fff } else { raw });
        let reserved = if new_count {
            usize::from(raw >> 12 & 7).max(1)
        } else {
            1
        };
        let tags_at = bytes
            .len()
            .checked_sub(count * TAG)
            .filter(|&at| at >= head)
            .ok_or_else(|| format!("page {number}: {count} tags do not fit"))?;
        let mask = if shape.large() { 0x7fff } else { 0x1fff };
        let mut own = Vec::new();
        let mut lines = Vec::with_capacity(count);
        for index in 0..count {
            let at = bytes.len() - (index + 1) * TAG;
            let size = u16_at(bytes, at).unwrap_or_default();
            let offset = u16_at(bytes, at + 2).unwrap_or_default();
            let start = head + usize::from(offset & mask);
            let value = bytes
                .get(start..start + usize::from(size & mask))
                .filter(|v| start + v.len() <= tags_at)
                .ok_or_else(|| format!("page {number}: tag {index} points outside the values"))?;
            let tag_flags = if shape.large() { 0 } else { offset >> 13 };
            if index < reserved {
                own.push((tag_flags, value.to_vec()));
            } else {
                let line = Line::parse(shape, tag_flags, value)
                    .ok_or_else(|| format!("page {number}: line {} cut short", index - reserved))?;
                lines.push(line);
            }
        }
        if own.is_empty() {
            own.push((0, Vec::new()));
        }
        Ok(Page {
            number,
            shape,
            header: bytes[..head].to_vec(),
            own,
            lines,
        })
    }

    fn put16(&mut self, at: usize, v: u16) {
        self.header[at..at + 2].copy_from_slice(&v.to_le_bytes());
    }

    fn put32(&mut self, at: usize, v: u32) {
        self.header[at..at + 4].copy_from_slice(&v.to_le_bytes());
    }

    pub fn dbtime(&self) -> u64 {
        u64_at(&self.header, DBTIME).unwrap_or_default()
    }

    pub fn set_dbtime(&mut self, t: u64) {
        self.header[DBTIME..DBTIME + 8].copy_from_slice(&t.to_le_bytes());
    }

    pub fn flags(&self) -> u32 {
        u32_at(&self.header, FLAGS).unwrap_or_default()
    }

    pub fn set_flags(&mut self, flags: u32) {
        self.put32(FLAGS, flags);
    }

    pub fn has(&self, flag: u32) -> bool {
        self.flags() & flag != 0
    }

    pub fn set_previous(&mut self, page: u32) {
        self.put32(PREVIOUS, page);
    }

    pub fn set_next(&mut self, page: u32) {
        self.put32(NEXT, page);
    }

    /// The page moved to a new place, with everything on it.
    pub fn renumbered(mut self, number: u32) -> Page {
        self.number = number;
        self
    }

    /// The start of the keys of this page.
    fn shared_start(&self) -> &[u8] {
        if self.has(FLAG_ROOT) {
            &[]
        } else {
            &self.own[0].1
        }
    }

    pub fn set_own_value(&mut self, value: &[u8]) {
        self.own[0] = (0, value.to_vec());
    }

    /// Store the space header of a first page: its own value, or a part of it
    /// where the first byte says which parts there are.
    pub fn set_space_header(&mut self, header: &[u8; 16]) {
        let value = &mut self.own[0].1;
        match value.len() {
            0 | 16 => *value = header.to_vec(),
            _ if value[0] & 1 != 0 && value.len() > 16 => value[1..17].copy_from_slice(header),
            _ => {
                value[0] |= 1;
                value.splice(1..1, *header);
            }
        }
    }

    pub fn key(&self, line: &Line) -> Result<Vec<u8>, String> {
        let start = self.shared_start().get(..line.shared).ok_or_else(|| {
            format!(
                "page {}: a line shares {} key bytes, the page has {}",
                self.number,
                line.shared,
                self.shared_start().len()
            )
        })?;
        Ok([start, &line.suffix].concat())
    }

    pub fn node(&self, index: usize) -> Result<Node, String> {
        let line = self.line(index)?;
        Ok(Node {
            flags: line.flags,
            key: self.key(line)?,
            data: line.data.clone(),
        })
    }

    pub fn nodes(&self) -> Result<Vec<Node>, String> {
        (0..self.lines.len()).map(|i| self.node(i)).collect()
    }

    fn missing(&self, index: usize) -> String {
        format!(
            "page {}: a change to line {index}, and the page has {}",
            self.number,
            self.lines.len()
        )
    }

    pub fn line(&self, index: usize) -> Result<&Line, String> {
        self.lines.get(index).ok_or_else(|| self.missing(index))
    }

    pub fn line_mut(&mut self, index: usize) -> Result<&mut Line, String> {
        let why = self.missing(index);
        self.lines.get_mut(index).ok_or(why)
    }

    /// Put an entry at line `index`; its key shares as much of the page's
    /// start as ESE would let it.
    pub fn insert(&mut self, index: usize, node: &Node) -> Result<(), String> {
        let line = self.line_for(node);
        self.insert_line(index, line)
    }

    /// Put an entry at line `index` whose key was logged as `shared` bytes of
    /// the page's start and a rest.
    pub fn insert_shared(
        &mut self,
        index: usize,
        shared: usize,
        key: &[u8],
        data: &[u8],
    ) -> Result<(), String> {
        if shared > key.len() || self.shared_start().get(..shared) != Some(&key[..shared]) {
            return Err(format!(
                "page {}: an inserted key does not start as the page's keys do",
                self.number
            ));
        }
        let line = Line {
            flags: 0,
            shared,
            suffix: key[shared..].to_vec(),
            data: data.to_vec(),
        };
        self.insert_line(index, line)
    }

    fn insert_line(&mut self, index: usize, line: Line) -> Result<(), String> {
        if index > self.lines.len() {
            return Err(self.missing(index));
        }
        self.lines.insert(index, line);
        Ok(())
    }

    fn line_for(&self, node: &Node) -> Line {
        let common = self
            .shared_start()
            .iter()
            .zip(&node.key)
            .take_while(|(a, b)| a == b)
            .count();
        let shared = if common > PREFIX_OVERHEAD { common } else { 0 };
        Line {
            flags: node.flags & !LINE_COMPRESSED,
            shared,
            suffix: node.key[shared..].to_vec(),
            data: node.data.clone(),
        }
    }

    pub fn delete(&mut self, index: usize) -> Result<(), String> {
        self.line(index)?;
        self.lines.remove(index);
        Ok(())
    }

    /// Give the page another shared key start, and these entries.
    pub fn refill(&mut self, start: &[u8], nodes: &[Node]) {
        if !self.has(FLAG_ROOT) {
            self.own[0] = (0, start.to_vec());
        }
        self.lines = nodes.iter().map(|n| self.line_for(n)).collect();
    }

    /// The page is no longer in use.
    pub fn empty(&mut self) {
        self.lines.clear();
        if !self.has(FLAG_ROOT) {
            self.own[0].1.clear();
        }
        self.set_flags(self.flags() | FLAG_EMPTY);
    }

    /// The page as ESE stores it, with its checksums.
    pub fn bytes(&mut self) -> Result<Vec<u8>, String> {
        let shape = self.shape;
        let head = shape.header();
        let mask = if shape.large() { 0x7fff } else { 0x1fff };
        let tags = self.own.len() + self.lines.len();
        let mut out = Vec::with_capacity(shape.size);
        out.extend_from_slice(&self.header);
        let mut index = Vec::with_capacity(tags);
        for (flags, value) in &self.own {
            index.push((out.len() - head, value.len(), *flags));
            out.extend_from_slice(value);
        }
        for line in &self.lines {
            let at = out.len();
            let mut first = true;
            let mut size = |out: &mut Vec<u8>, v: usize| -> Option<()> {
                let mut v = u16::try_from(v).ok().filter(|v| *v <= 0x1fff)?;
                if first && shape.large() {
                    v |= line.stored_flags() << 13;
                }
                first = false;
                out.extend_from_slice(&v.to_le_bytes());
                Some(())
            };
            let too_long = || format!("page {}: a key too long to store", self.number);
            if line.shared > 0 {
                size(&mut out, line.shared).ok_or_else(too_long)?;
            }
            size(&mut out, line.suffix.len()).ok_or_else(too_long)?;
            out.extend_from_slice(&line.suffix);
            out.extend_from_slice(&line.data);
            let flags = if shape.large() {
                0
            } else {
                line.stored_flags()
            };
            index.push((at - head, out.len() - at, flags));
        }
        let used = out.len() - head;
        let free = shape
            .size
            .checked_sub(out.len() + tags * TAG)
            .ok_or_else(|| format!("page {}: more than a page after a change", self.number))?;
        out.resize(shape.size, 0);
        for (n, (offset, size, flags)) in index.into_iter().enumerate() {
            let at = shape.size - (n + 1) * TAG;
            let offset = offset as u16 & mask | flags << 13;
            out[at..at + 2].copy_from_slice(&(size as u16).to_le_bytes());
            out[at + 2..at + 4].copy_from_slice(&offset.to_le_bytes());
        }
        let raw = u16_at(&self.header, TAG_COUNT).unwrap_or_default();
        let kept = if shape.revision >= RESERVED_TAGS_REVISION {
            raw & 0xf000
        } else {
            0
        };
        let uncommitted = u16_at(&self.header, UNCOMMITTED_FREE).unwrap_or_default();
        self.put16(FREE, free as u16);
        self.put16(UNCOMMITTED_FREE, uncommitted.min(free as u16));
        self.put16(FIRST_FREE, used as u16);
        self.put16(TAG_COUNT, tags as u16 | kept);
        self.set_flags(self.flags() | FLAG_NEW_CHECKSUM);
        out[..head].copy_from_slice(&self.header);
        store_checksums(&mut out, self.number);
        Ok(out)
    }
}

impl Line {
    fn parse(shape: Shape, tag_flags: u16, value: &[u8]) -> Option<Line> {
        let first = u16_at(value, 0)?;
        let (flags, first) = if shape.large() {
            (first >> 13, first & 0x1fff)
        } else {
            (tag_flags, first)
        };
        let (shared, size, at) = if flags & LINE_COMPRESSED != 0 {
            (first, u16_at(value, 2)?, 4)
        } else {
            (0, first, 2)
        };
        let suffix = value.get(at..at + usize::from(size))?;
        Some(Line {
            flags: flags & !LINE_COMPRESSED,
            shared: usize::from(shared),
            suffix: suffix.to_vec(),
            data: value[at + usize::from(size)..].to_vec(),
        })
    }

    fn stored_flags(&self) -> u16 {
        if self.shared > 0 {
            self.flags | LINE_COMPRESSED
        } else {
            self.flags
        }
    }
}

// ------------------------------------------------------------ checksums --

/// The checksum of a file header: every word but the first.
pub fn header_checksum(block: &[u8]) -> u32 {
    words(block.get(4..).unwrap_or_default()).fold(CHECKSUM_SEED, |x, w| x ^ w)
}

/// The two checksums of a block, seeded with its number, its first `skip`
/// bytes left out.
pub fn block_checksum(block: &[u8], skip: usize, seed: u32) -> u64 {
    let (mut xor, mut place, mut odd) = (seed, 0u32, false);
    for (index, word) in words(block).enumerate().skip(skip / 4) {
        xor ^= word;
        if word.count_ones() % 2 == 1 {
            place ^= index as u32 * 32;
            odd = !odd;
        }
    }
    let columns = xor ^ seed;
    for bit in (0..32).filter(|b| columns >> b & 1 == 1) {
        place ^= bit;
    }
    let mask = (block.len() as u32 * 8).wrapping_sub(1);
    let low = place & mask;
    let high = if odd { !place & mask } else { low };
    u64::from(high << 16 | low) << 32 | u64::from(xor)
}

fn words(b: &[u8]) -> impl Iterator<Item = u32> + '_ {
    b.chunks_exact(4)
        .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
}

fn store_checksums(page: &mut [u8], number: u32) {
    if page.len() >= 16384 {
        page[LARGE_PAGE_NUMBER..LARGE_PAGE_NUMBER + 8]
            .copy_from_slice(&u64::from(number).to_le_bytes());
        let quarter = page.len() / 4;
        for (n, at) in LARGE_CHECKSUMS.into_iter().enumerate() {
            let start = (n + 1) * quarter;
            let sum = block_checksum(&page[start..start + quarter], 0, number);
            page[at..at + 8].copy_from_slice(&sum.to_le_bytes());
        }
        let sum = block_checksum(&page[..quarter], 8, number);
        page[..8].copy_from_slice(&sum.to_le_bytes());
    } else {
        let sum = block_checksum(page, 8, number);
        page[..8].copy_from_slice(&sum.to_le_bytes());
    }
}

/// Whether the checksums a stored page carries are right.
pub fn checksums_match(page: &[u8], number: u32) -> bool {
    if u32_at(page, FLAGS).unwrap_or_default() & FLAG_NEW_CHECKSUM == 0 {
        return u32_at(page, 0) == Some(header_checksum(page)) && u32_at(page, 4) == Some(number);
    }
    if page.len() < 16384 {
        return u64_at(page, 0) == Some(block_checksum(page, 8, number));
    }
    let quarter = page.len() / 4;
    u64_at(page, LARGE_PAGE_NUMBER) == Some(u64::from(number))
        && u64_at(page, 0) == Some(block_checksum(&page[..quarter], 8, number))
        && LARGE_CHECKSUMS.iter().enumerate().all(|(n, &at)| {
            let start = (n + 1) * quarter;
            u64_at(page, at) == Some(block_checksum(&page[start..start + quarter], 0, number))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(key: &[u8], data: &[u8]) -> Node {
        Node {
            flags: 0,
            key: key.to_vec(),
            data: data.to_vec(),
        }
    }

    #[test]
    fn a_page_reads_back_as_written() {
        for (size, revision) in [(4096, 0x14), (8192, 0x6e), (16384, 0x12c), (32768, 0xc8)] {
            let shape = Shape { size, revision };
            let mut p = Page::new(shape, 7, 3, 99, FLAG_LEAF);
            let nodes = [
                node(b"abcdef1", b"x"),
                node(b"abcdef2", b""),
                node(b"b", b"yy"),
            ];
            p.refill(b"abcdef", &nodes);
            p.lines[1].flags = LINE_DELETED;
            let b = p.bytes().unwrap();
            assert_eq!(b.len(), size);
            assert!(checksums_match(&b, 7));
            assert!(!checksums_match(&b, 8));
            let back = Page::parse(shape, 7, &b).unwrap();
            assert_eq!(back.dbtime(), 99);
            assert_eq!(back.lines, p.lines);
            assert_eq!(
                back.lines[0].suffix, b"1",
                "the shared start is not stored twice"
            );
            assert_eq!(back.node(1).unwrap().key, b"abcdef2");
            assert_eq!(back.node(1).unwrap().flags, LINE_DELETED);
        }
    }

    #[test]
    fn a_page_cannot_hold_more_than_a_page() {
        let shape = Shape {
            size: 4096,
            revision: 0x14,
        };
        let mut p = Page::new(shape, 1, 3, 1, FLAG_LEAF);
        for i in 0..5u8 {
            p.insert(0, &node(&[i], &[0; 1000])).unwrap();
        }
        assert!(p.bytes().unwrap_err().contains("more than a page"));
    }

    #[test]
    fn changes_to_lines_that_are_not_there_are_errors() {
        let shape = Shape {
            size: 4096,
            revision: 0x14,
        };
        let mut p = Page::new(shape, 1, 3, 1, FLAG_LEAF);
        assert!(p.insert(1, &node(b"a", b"")).is_err());
        assert!(p.delete(0).is_err());
        assert!(p.line_mut(0).is_err());
        assert!(p.insert_shared(0, 1, b"a", b"").is_err());
        assert!(Page::parse(shape, 1, &[0; 20]).is_err());
        let mut b = p.bytes().unwrap();
        b[TAG_COUNT] = 0xff;
        b[TAG_COUNT + 1] = 0xff;
        assert!(Page::parse(shape, 1, &b).is_err());
    }
}
