//! The journal file layout (<https://systemd.io/JOURNAL_FILE_FORMAT/> and
//! systemd's src/libsystemd/sd-journal/journal-def.h): the header, the object
//! header and the size every object type allows. All integers are little
//! endian and objects start on 8-byte boundaries.

use std::fmt;

/// `HEADER_SIGNATURE`.
pub const SIGNATURE: &[u8; 8] = b"LPKSHHRH";
/// `OBJECT_ENTRY`.
pub const ENTRY_TYPE: u8 = 3;
/// The header up to `tail_entry_monotonic`, its size before systemd 187; no
/// journal has a smaller one.
pub const HEADER_MIN: u64 = 208;

pub const COMPATIBLE_SEALED: u32 = 1 << 0;
pub const COMPATIBLE_BOOTTIME: u32 = 1 << 3;
pub const INCOMPATIBLE_KEYED_HASH: u32 = 1 << 2;
pub const INCOMPATIBLE_COMPACT: u32 = 1 << 4;
const COMPATIBLE: [(u32, &str); 4] = [
    (COMPATIBLE_SEALED, "sealed"),
    (1 << 1, "tail_entry_boot_id"),
    (1 << 2, "sealed_continuous"),
    (COMPATIBLE_BOOTTIME, "boottime"),
];
const INCOMPATIBLE: [(u32, &str); 5] = [
    (1 << 0, "compressed_xz"),
    (1 << 1, "compressed_lz4"),
    (INCOMPATIBLE_KEYED_HASH, "keyed_hash"),
    (1 << 3, "compressed_zstd"),
    (INCOMPATIBLE_COMPACT, "compact"),
];

pub fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        b.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}

pub fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        b.get(at..at.checked_add(8)?)?.try_into().ok()?,
    ))
}

pub fn id_at(b: &[u8], at: usize) -> Option<[u8; 16]> {
    b.get(at..at.checked_add(16)?)?.try_into().ok()
}

#[derive(Debug, Clone)]
pub struct Header {
    pub compatible: u32,
    pub incompatible: u32,
    pub state: u8,
    pub file_id: [u8; 16],
    pub machine_id: [u8; 16],
    pub seqnum_id: [u8; 16],
    pub header_size: u64,
    pub arena_size: u64,
    pub n_entries: u64,
    pub entry_array_offset: u64,
}

impl Header {
    /// The header of a file that starts with [`SIGNATURE`], or why it cannot
    /// be read.
    pub fn parse(b: &[u8]) -> Result<Header, String> {
        let short = || format!("the file ends inside its header ({} bytes)", b.len());
        let header_size = u64_at(b, 88).ok_or_else(short)?;
        if header_size < HEADER_MIN {
            return Err(format!(
                "the header gives its own size as {header_size} bytes; the smallest one is {HEADER_MIN}"
            ));
        }
        if header_size > b.len() as u64 {
            return Err(format!("{}; it says it has {header_size}", short()));
        }
        let q = |at| u64_at(b, at).unwrap_or_default();
        let id = |at| id_at(b, at).unwrap_or_default();
        Ok(Header {
            compatible: u32_at(b, 8).unwrap_or_default(),
            incompatible: u32_at(b, 12).unwrap_or_default(),
            state: b[16],
            file_id: id(24),
            machine_id: id(40),
            seqnum_id: id(72),
            header_size,
            arena_size: q(96),
            n_entries: q(152),
            entry_array_offset: q(176),
        })
    }

    pub fn compact(&self) -> bool {
        self.incompatible & INCOMPATIBLE_COMPACT != 0
    }

    pub fn keyed(&self) -> bool {
        self.incompatible & INCOMPATIBLE_KEYED_HASH != 0
    }

    pub fn boottime(&self) -> bool {
        self.compatible & COMPATIBLE_BOOTTIME != 0
    }

    pub fn state_name(&self) -> String {
        match self.state {
            0 => "offline".into(),
            1 => "online".into(),
            2 => "archived".into(),
            n => format!("unknown ({n})"),
        }
    }

    /// The flags by name; one systemd does not define as `bit N`.
    pub fn flag_names(&self) -> Vec<String> {
        let mut v = Vec::new();
        for (flags, known, kind) in [
            (self.compatible, &COMPATIBLE[..], "compatible"),
            (self.incompatible, &INCOMPATIBLE[..], "incompatible"),
        ] {
            for bit in 0..32 {
                if flags & (1 << bit) == 0 {
                    continue;
                }
                match known.iter().find(|(f, _)| *f == 1 << bit) {
                    Some((_, n)) => v.push((*n).to_string()),
                    None => v.push(format!("{kind} bit {bit}")),
                }
            }
        }
        v
    }

    pub fn unknown_incompatible(&self) -> u32 {
        self.incompatible & !INCOMPATIBLE.iter().fold(0, |a, (f, _)| a | f)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Data = 1,
    Field = 2,
    Entry = 3,
    DataHashTable = 4,
    FieldHashTable = 5,
    EntryArray = 6,
    Tag = 7,
}

impl Kind {
    fn from_byte(b: u8) -> Option<Kind> {
        Some(match b {
            1 => Kind::Data,
            2 => Kind::Field,
            ENTRY_TYPE => Kind::Entry,
            4 => Kind::DataHashTable,
            5 => Kind::FieldHashTable,
            6 => Kind::EntryArray,
            7 => Kind::Tag,
            _ => return None,
        })
    }

    fn article(self) -> String {
        let an = if self.name().starts_with('E') {
            "an"
        } else {
            "a"
        };
        format!("{an} {}", self.name())
    }

    pub fn name(self) -> &'static str {
        match self {
            Kind::Data => "DATA",
            Kind::Field => "FIELD",
            Kind::Entry => "ENTRY",
            Kind::DataHashTable => "DATA_HASH_TABLE",
            Kind::FieldHashTable => "FIELD_HASH_TABLE",
            Kind::EntryArray => "ENTRY_ARRAY",
            Kind::Tag => "TAG",
        }
    }
}

/// Why there is no readable object at an offset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Damage {
    Misplaced,
    PastEnd,
    Unused,
    Type(u8),
    Size(Kind, u64),
    CutOff(Kind, u64),
    Other(Kind),
}

impl fmt::Display for Damage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Damage::Misplaced => {
                f.write_str("the offset is inside the file header or not a multiple of 8")
            }
            Damage::PastEnd => f.write_str("the offset is past the end of the file"),
            Damage::Unused => f.write_str("the space is unused (object type 0)"),
            Damage::Type(t) => write!(f, "object type {t} does not exist"),
            Damage::Size(k, n) => write!(f, "{} object cannot be {n} bytes long", k.article()),
            Damage::CutOff(k, n) => write!(
                f,
                "{} object of {n} bytes runs past the end of the file",
                k.article()
            ),
            Damage::Other(k) => write!(f, "there is {} object there instead", k.article()),
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Object<'a> {
    pub kind: Kind,
    pub flags: u8,
    /// The object, its 16-byte header included.
    pub bytes: &'a [u8],
}

/// The file's bytes and the two facts needed to read an object.
#[derive(Debug, Clone, Copy)]
pub struct File<'a> {
    pub data: &'a [u8],
    pub first: u64,
    pub compact: bool,
    pub boottime: bool,
}

impl<'a> File<'a> {
    /// Offset of the items in an ENTRY object, and one item's size.
    pub const ENTRY_ITEMS: usize = 64;
    pub fn entry_item(self) -> usize {
        if self.compact {
            4
        } else {
            16
        }
    }
    /// Offset of the items in an ENTRY_ARRAY object, and one item's size.
    pub const ARRAY_ITEMS: usize = 24;
    pub fn array_item(self) -> usize {
        if self.compact {
            4
        } else {
            8
        }
    }
    /// Offset of the payload in a DATA object.
    pub fn payload(self) -> usize {
        if self.compact {
            72
        } else {
            64
        }
    }

    /// The offset held in an entry item or entry array item.
    pub fn item_offset(self, item: &[u8]) -> u64 {
        if self.compact {
            u32_at(item, 0).map(u64::from).unwrap_or_default()
        } else {
            u64_at(item, 0).unwrap_or_default()
        }
    }

    /// The object at `offset`, its size checked against its type and the file.
    pub fn object(self, offset: u64) -> Result<Object<'a>, Damage> {
        if offset < self.first || !offset.is_multiple_of(8) {
            return Err(Damage::Misplaced);
        }
        let start = usize::try_from(offset).map_err(|_| Damage::PastEnd)?;
        let rest = self.data.get(start..).ok_or(Damage::PastEnd)?;
        let head = rest.get(..16).ok_or(Damage::PastEnd)?;
        let kind = match head[0] {
            0 => return Err(Damage::Unused),
            t => Kind::from_byte(t).ok_or(Damage::Type(t))?,
        };
        let size = u64_at(head, 8).unwrap_or_default();
        let (fixed, item) = match kind {
            Kind::Data => (self.payload(), 1),
            Kind::Field => (40, 1),
            Kind::Entry => (Self::ENTRY_ITEMS, self.entry_item()),
            Kind::DataHashTable | Kind::FieldHashTable => (16, 16),
            Kind::EntryArray => (Self::ARRAY_ITEMS, self.array_item()),
            Kind::Tag => (64, 1),
        };
        let extra = size
            .checked_sub(fixed as u64)
            .ok_or(Damage::Size(kind, size))?;
        // systemd: a DATA or FIELD object has a payload, an entry an item
        // (journal_file_check_object)
        let empty = extra == 0 && matches!(kind, Kind::Data | Kind::Field | Kind::Entry);
        if extra % item as u64 != 0 || empty || (kind == Kind::Tag && extra != 0) {
            return Err(Damage::Size(kind, size));
        }
        if size > rest.len() as u64 {
            return Err(Damage::CutOff(kind, size));
        }
        Ok(Object {
            kind,
            flags: head[1],
            bytes: &rest[..size as usize],
        })
    }

    pub fn expect(self, offset: u64, kind: Kind) -> Result<Object<'a>, Damage> {
        let o = self.object(offset)?;
        if o.kind == kind {
            Ok(o)
        } else {
            Err(Damage::Other(o.kind))
        }
    }

    /// Whether the bytes at `offset` can start an object after a damaged
    /// stretch: stricter than [`File::object`], because any 8-byte boundary
    /// is tried. Flags must be ones systemd writes and reserved bytes zero
    /// (an entry's hold its boot time offset in files with that flag).
    pub fn plausible(self, offset: u64) -> bool {
        let Ok(o) = self.object(offset) else {
            return false;
        };
        let flags_ok = match o.kind {
            Kind::Data => matches!(o.flags, 0 | 1 | 2 | 4),
            _ => o.flags == 0,
        };
        let reserved_ok =
            (o.kind == Kind::Entry && self.boottime) || o.bytes[2..8].iter().all(|b| *b == 0);
        flags_ok && reserved_ok
    }
}

/// The offset after an object: its end, rounded up to 8.
pub fn after(offset: u64, o: &Object) -> u64 {
    (offset + o.bytes.len() as u64).next_multiple_of(8)
}

/// Why the links of a DATA object to other objects cannot be right, by the
/// rules of systemd's `check_object` (journal-file.c), or `None`. sd-journal
/// treats such an object as unreadable, though its payload may be whole.
pub fn bad_links(offset: u64, o: &Object) -> Option<&'static str> {
    let at = |i| u64_at(o.bytes, i).unwrap_or_default();
    let (next_hash, next_field, entry, array, n) = (at(24), at(32), at(40), at(48), at(56));
    if (entry == 0) != (n == 0) {
        Some("its number of entries and its first entry do not agree")
    } else if [next_hash, next_field, entry, array]
        .iter()
        .any(|x| !x.is_multiple_of(8))
    {
        Some("an offset in it is not a multiple of 8")
    } else if next_hash > 0 && next_hash <= offset {
        Some("its hash chain leads backwards")
    } else if next_field >= offset {
        Some("its field chain leads forwards")
    } else {
        None
    }
}

/// CLOCK_BOOTTIME minus CLOCK_MONOTONIC in microseconds, from an ENTRY
/// object's header (`boottime_offset_hi`, `boottime_offset_lo`): a signed
/// 48-bit integer, `None` for the value that means "not known".
pub fn boottime_offset(o: &Object) -> Option<i64> {
    let hi = u64::from(u16::from_le_bytes([o.bytes[2], o.bytes[3]]));
    let lo = u64::from(u32_at(o.bytes, 4)?);
    let v = (((hi << 32) | lo) << 16) as i64 >> 16;
    (v != -(1i64 << 47)).then_some(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn object(kind: u8, size: u64, len: usize) -> Vec<u8> {
        let mut b = vec![0u8; 8 + len];
        b[8] = kind;
        b[16..24].copy_from_slice(&size.to_le_bytes());
        b
    }

    fn at8(b: &[u8], compact: bool) -> Result<Kind, Damage> {
        File {
            data: b,
            first: 8,
            compact,
            boottime: false,
        }
        .object(8)
        .map(|o| o.kind)
    }

    #[test]
    fn object_sizes() {
        assert_eq!(at8(&object(1, 70, 72), false), Ok(Kind::Data));
        assert_eq!(
            at8(&object(1, 70, 72), true),
            Err(Damage::Size(Kind::Data, 70))
        );
        assert_eq!(
            at8(&object(1, 64, 72), false),
            Err(Damage::Size(Kind::Data, 64))
        );
        assert_eq!(
            at8(&object(1, 80, 72), false),
            Err(Damage::CutOff(Kind::Data, 80))
        );
        assert_eq!(at8(&object(3, 80, 80), false), Ok(Kind::Entry));
        assert_eq!(
            at8(&object(3, 72, 80), false),
            Err(Damage::Size(Kind::Entry, 72))
        );
        assert_eq!(at8(&object(3, 72, 80), true), Ok(Kind::Entry));
        assert_eq!(at8(&object(7, 64, 64), false), Ok(Kind::Tag));
        assert_eq!(
            at8(&object(7, 72, 72), false),
            Err(Damage::Size(Kind::Tag, 72))
        );
        assert_eq!(
            at8(&object(6, u64::MAX, 72), false),
            Err(Damage::Size(Kind::EntryArray, u64::MAX))
        );
        assert_eq!(at8(&object(0, 0, 72), false), Err(Damage::Unused));
        assert_eq!(at8(&object(9, 0, 72), false), Err(Damage::Type(9)));
        let b = object(1, 70, 72);
        let f = File {
            data: &b,
            first: 8,
            compact: false,
            boottime: false,
        };
        assert_eq!(f.object(0).unwrap_err(), Damage::Misplaced);
        assert_eq!(f.object(12).unwrap_err(), Damage::Misplaced);
        assert_eq!(f.object(80).unwrap_err(), Damage::PastEnd);
        assert_eq!(f.object(u64::MAX - 7).unwrap_err(), Damage::PastEnd);
    }

    #[test]
    fn boottime_is_signed_48_bit() {
        let mut b = object(3, 80, 80);
        let with = |b: &mut Vec<u8>, v: i64| {
            let u = (v as u64) & 0xffff_ffff_ffff;
            b[10..12].copy_from_slice(&((u >> 32) as u16).to_le_bytes());
            b[12..16].copy_from_slice(&(u as u32).to_le_bytes());
            let o = Object {
                kind: Kind::Entry,
                flags: 0,
                bytes: &b[8..],
            };
            boottime_offset(&o)
        };
        assert_eq!(with(&mut b, 0), Some(0));
        assert_eq!(with(&mut b, 5_000_000_000), Some(5_000_000_000));
        assert_eq!(with(&mut b, -7), Some(-7));
        assert_eq!(with(&mut b, -(1 << 47)), None);
    }
}
