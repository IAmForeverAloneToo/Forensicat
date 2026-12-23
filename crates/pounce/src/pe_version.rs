//! The version resource of a program file, read from the file itself.
//!
//! Windows' own functions answer for a system file with the resource of its
//! language file (`explorer.exe.mui`), whose version and original name are
//! the language file's. Layout: Microsoft's PE format, "The .rsrc Section",
//! and VS_VERSIONINFO, StringFileInfo, StringTable and String (winver.h).

use std::io::{Read, Seek, SeekFrom};

/// Strings are UTF-16 as stored, without the closing zero.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Version {
    /// `VS_FIXEDFILEINFO`'s file version.
    pub number: Option<String>,
    /// The value is `None` for one that is not stored as text.
    strings: Vec<(String, Option<Vec<u16>>)>,
}

impl Version {
    pub fn string(&self, key: &str) -> Option<Option<&[u16]>> {
        self.strings
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v.as_deref())
    }
}

/// More of anything than this is damage or a trap, not a version.
const MAX_SECTIONS: usize = 96;
const MAX_ENTRIES: usize = 4096;
const MAX_RESOURCE: usize = 1 << 20;
const RT_VERSION: u32 = 16;

/// `None` for a file that is no PE program or has no version resource. An
/// error is a file whose headers promise one that is not there.
pub fn read<F: Read + Seek>(f: &mut F) -> Result<Option<Version>, String> {
    let Some(dos) = at(f, 0, 64)? else {
        return Ok(None);
    };
    if &dos[..2] != b"MZ" {
        return Ok(None);
    }
    let pe = u64::from(u32le(&dos, 60));
    let Some(head) = at(f, pe, 24)? else {
        return Ok(None);
    };
    if &head[..4] != b"PE\0\0" {
        return Ok(None);
    }
    let sections = usize::from(u16le(&head, 6)).min(MAX_SECTIONS);
    let optional = usize::from(u16le(&head, 20));
    let Some(opt) = at(f, pe + 24, optional)? else {
        return Ok(None);
    };
    let directories = match opt.get(..2) {
        Some([0x0b, 0x01]) => 96,
        Some([0x0b, 0x02]) => 112,
        _ => return Ok(None),
    };
    // the third data directory; the count sits just before the first
    let entry = directories + 2 * 8;
    if opt.len() < entry + 8 || u32le(&opt, directories - 4) < 3 {
        return Ok(None);
    }
    let root = u32le(&opt, entry);
    if root == 0 || u32le(&opt, entry + 4) == 0 {
        return Ok(None);
    }
    let table = at(f, pe + 24 + optional as u64, sections * 40)?.ok_or("no section table")?;
    let offset = |rva: u32| -> Option<u64> {
        table.chunks_exact(40).find_map(|s| {
            let (start, len, raw) = (u32le(s, 12), u32le(s, 16), u32le(s, 20));
            let inside = rva.checked_sub(start)?;
            (inside < len).then(|| u64::from(raw) + u64::from(inside))
        })
    };
    let base = offset(root).ok_or("its resources are outside the file")?;
    let Some(names) = directory(f, base, |id| id == RT_VERSION)? else {
        return Ok(None);
    };
    let mut next = names;
    // the name, then the language: the first of each
    for _ in 0..2 {
        if next & 0x8000_0000 == 0 {
            break;
        }
        let at = base + u64::from(next & 0x7fff_ffff);
        next = directory(f, at, |_| true)?.ok_or("an empty resource folder")?;
    }
    if next & 0x8000_0000 != 0 {
        return Err("resource folders nested too deeply".into());
    }
    let leaf = at(f, base + u64::from(next), 16)?.ok_or("a resource outside the file")?;
    let size = u32le(&leaf, 4) as usize;
    if size > MAX_RESOURCE {
        return Err(format!("a version resource of {size} bytes"));
    }
    let data = offset(u32le(&leaf, 0)).ok_or("a version resource outside the file")?;
    let data = at(f, data, size)?.ok_or("a version resource outside the file")?;
    parse(&data).map(Some)
}

/// The first entry of a resource folder whose number `want` accepts. An entry
/// with a name has a number with the top bit set.
fn directory<F: Read + Seek>(
    f: &mut F,
    offset: u64,
    want: impl Fn(u32) -> bool,
) -> Result<Option<u32>, String> {
    let head = at(f, offset, 16)?.ok_or("a resource folder outside the file")?;
    let n = (usize::from(u16le(&head, 12)) + usize::from(u16le(&head, 14))).min(MAX_ENTRIES);
    let list = at(f, offset + 16, n * 8)?.ok_or("a resource folder outside the file")?;
    Ok(list
        .chunks_exact(8)
        .find(|e| want(u32le(e, 0)))
        .map(|e| u32le(e, 4)))
}

/// `len` bytes at `offset`; `None` when the file ends before.
fn at<F: Read + Seek>(f: &mut F, offset: u64, len: usize) -> Result<Option<Vec<u8>>, String> {
    let mut b = vec![0u8; len];
    f.seek(SeekFrom::Start(offset)).map_err(|e| e.to_string())?;
    match f.read_exact(&mut b) {
        Ok(()) => Ok(Some(b)),
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(None),
        Err(e) => Err(e.to_string()),
    }
}

/// One block of the resource: a key, a value and more blocks.
struct Block<'a> {
    key: String,
    text: bool,
    value: &'a [u8],
    children: &'a [u8],
}

fn parse(data: &[u8]) -> Result<Version, String> {
    let (root, _) = block(data).ok_or("a damaged version resource")?;
    if root.key != "VS_VERSION_INFO" {
        return Err("a damaged version resource".into());
    }
    let mut v = Version::default();
    if root.value.len() >= 16 && u32le(root.value, 0) == 0xfeef_04bd {
        let (hi, lo) = (u32le(root.value, 8), u32le(root.value, 12));
        v.number = Some(format!(
            "{}.{}.{}.{}",
            hi >> 16,
            hi & 0xffff,
            lo >> 16,
            lo & 0xffff
        ));
    }
    let (mut tables, mut language) = (Vec::new(), None);
    for b in blocks(root.children) {
        if b.key == "StringFileInfo" {
            tables.extend(blocks(b.children));
        } else if b.key == "VarFileInfo" {
            language = language.or_else(|| {
                blocks(b.children)
                    .find(|t| t.key == "Translation" && t.value.len() >= 4)
                    .map(|t| format!("{:04x}{:04x}", u16le(t.value, 0), u16le(t.value, 2)))
            });
        }
    }
    // the language the file says it is in, or else the first there is
    let table = tables
        .iter()
        .find(|t| language.as_deref() == Some(&*t.key.to_lowercase()))
        .or(tables.first());
    if let Some(t) = table {
        v.strings = blocks(t.children)
            .map(|s| {
                let u: Vec<u16> = s.value.chunks_exact(2).map(|c| u16le(c, 0)).collect();
                let end = u.iter().position(|&c| c == 0).unwrap_or(u.len());
                (s.key, s.text.then(|| u[..end].to_vec()))
            })
            .collect();
    }
    Ok(v)
}

fn blocks(mut rest: &[u8]) -> impl Iterator<Item = Block<'_>> {
    std::iter::from_fn(move || {
        let (b, used) = block(rest)?;
        rest = rest.get(used.next_multiple_of(4)..).unwrap_or_default();
        Some(b)
    })
}

/// The block at the start of `b`, which is on a 4-byte boundary, and its
/// length.
fn block(b: &[u8]) -> Option<(Block<'_>, usize)> {
    if b.len() < 6 {
        return None;
    }
    let len = usize::from(u16le(b, 0));
    let text = u16le(b, 4) == 1;
    let b = b.get(..len.min(b.len()))?;
    let key: Vec<u16> = b
        .get(6..)?
        .chunks_exact(2)
        .map(|c| u16le(c, 0))
        .take_while(|&c| c != 0)
        .collect();
    let start = (6 + key.len() * 2 + 2).next_multiple_of(4).min(b.len());
    // a text's length is in characters, though some tools write bytes
    let size = usize::from(u16le(b, 2)) * if text { 2 } else { 1 };
    let end = (start + size).min(b.len());
    Some((
        Block {
            key: String::from_utf16_lossy(&key),
            text,
            value: &b[start..end],
            children: &b[end.next_multiple_of(4).min(b.len())..],
        },
        len,
    ))
}

fn u16le(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}

fn u32le(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn wide(s: &str) -> Vec<u8> {
        s.encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect()
    }

    fn pad(b: &mut Vec<u8>) {
        b.resize(b.len().next_multiple_of(4), 0);
    }

    fn node(key: &str, value: &[u8], value_len: u16, text: bool, children: &[Vec<u8>]) -> Vec<u8> {
        let mut b = vec![0, 0];
        b.extend(value_len.to_le_bytes());
        b.extend(u16::from(text).to_le_bytes());
        b.extend(wide(key));
        pad(&mut b);
        b.extend(value);
        for c in children {
            pad(&mut b);
            b.extend(c);
        }
        let n = b.len() as u16;
        b[..2].copy_from_slice(&n.to_le_bytes());
        b
    }

    fn text(key: &str, value: &str) -> Vec<u8> {
        node(
            key,
            &wide(value),
            value.encode_utf16().count() as u16 + 1,
            true,
            &[],
        )
    }

    fn resource() -> Vec<u8> {
        let mut fixed = vec![0u8; 52];
        fixed[..4].copy_from_slice(&0xfeef_04bdu32.to_le_bytes());
        fixed[8..12].copy_from_slice(&0x000a_0000u32.to_le_bytes());
        fixed[12..16].copy_from_slice(&0x3039_02a6u32.to_le_bytes());
        let tables = [
            node("040704b0", &[], 0, true, &[text("CompanyName", "falsch")]),
            node(
                "040904B0",
                &[],
                0,
                true,
                &[
                    text("CompanyName", "Exämple"),
                    text("FileVersion", "1.2 (build)"),
                    text("OriginalFilename", "tool.exe"),
                    node("LegalCopyright", &[0, 0, 255, 0], 4, false, &[]),
                ],
            ),
        ];
        let language = [9, 4, 0xb0, 4];
        node(
            "VS_VERSION_INFO",
            &fixed,
            52,
            false,
            &[
                node("StringFileInfo", &[], 0, true, &tables),
                node(
                    "VarFileInfo",
                    &[],
                    0,
                    true,
                    &[node("Translation", &language, 4, false, &[])],
                ),
            ],
        )
    }

    /// The smallest 64-bit PE with `res` as its version resource.
    fn program(res: &[u8]) -> Vec<u8> {
        const RVA: u32 = 0x1000;
        const RAW: usize = 0x200;
        let mut b = vec![0u8; RAW];
        b[..2].copy_from_slice(b"MZ");
        b[60] = 64;
        b[64..68].copy_from_slice(b"PE\0\0");
        b[70] = 1; // sections
        b[84] = 136; // optional header
        b[88..90].copy_from_slice(&[0x0b, 2]);
        b[88 + 108] = 3;
        b[88 + 128..88 + 132].copy_from_slice(&RVA.to_le_bytes());
        b[88 + 132] = 1;
        let s = 88 + 136;
        b[s + 12..s + 16].copy_from_slice(&RVA.to_le_bytes());
        b[s + 16..s + 20].copy_from_slice(&0x1000u32.to_le_bytes());
        b[s + 20..s + 24].copy_from_slice(&(RAW as u32).to_le_bytes());
        for (id, next) in [(16u32, 0x8000_0018u32), (1, 0x8000_0030), (0x409, 0x48)] {
            let mut d = vec![0u8; 24];
            d[14] = 1;
            d[16..20].copy_from_slice(&id.to_le_bytes());
            d[20..24].copy_from_slice(&next.to_le_bytes());
            b.extend(d);
        }
        b.extend((RVA + 0x58).to_le_bytes());
        b.extend((res.len() as u32).to_le_bytes());
        b.extend([0; 8]);
        b.extend(res);
        b
    }

    fn get(v: &Version, k: &str) -> Option<String> {
        v.string(k)?.map(String::from_utf16_lossy)
    }

    #[test]
    fn the_files_own_language() {
        let v = read(&mut Cursor::new(program(&resource())))
            .unwrap()
            .unwrap();
        assert_eq!(v.number.as_deref(), Some("10.0.12345.678"));
        assert_eq!(get(&v, "CompanyName").as_deref(), Some("Exämple"));
        assert_eq!(get(&v, "FileVersion").as_deref(), Some("1.2 (build)"));
        assert_eq!(get(&v, "OriginalFilename").as_deref(), Some("tool.exe"));
        assert_eq!(v.string("ProductName"), None);
        assert_eq!(v.string("LegalCopyright"), Some(None));
    }

    #[test]
    fn no_program_or_no_version() {
        for b in [&b""[..], b"MZ", b"#!/bin/sh\n", &[0; 5000]] {
            assert_eq!(read(&mut Cursor::new(b)), Ok(None));
        }
        let mut b = program(&resource());
        b[0x200 + 16] = 3; // icons only
        assert_eq!(read(&mut Cursor::new(b)), Ok(None));
    }

    /// Cut off or changed anywhere, it neither panics nor runs on.
    #[test]
    fn damage() {
        let good = program(&resource());
        for n in 0..good.len() {
            let _ = read(&mut Cursor::new(&good[..n]));
        }
        assert!(read(&mut Cursor::new(&good[..good.len() - 1])).is_err());
        for i in 0..good.len() {
            for x in [0x00, 0x01, 0x7f, 0x80, 0xff] {
                let mut b = good.clone();
                b[i] = x;
                let _ = read(&mut Cursor::new(b));
            }
        }
    }
}
