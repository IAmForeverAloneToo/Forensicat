//! Names in the unused end of `$MFT` records.
//!
//! The index of a small folder is kept inside the folder's record, and NTFS
//! moves the rest of a record together when a name goes, so the names of
//! deleted and renamed files stay behind the record's used part, together
//! with former `$FILE_NAME` attributes of the file itself.

use std::collections::HashSet;
use std::io;

use mft::attribute::header::ResidentialHeader;
use mft::attribute::MftAttributeType;
use mft::{MftEntry, MftParser};

use super::index::{self, Entry};
use super::{name_state, FileRef, NameState};

/// The attribute name these events carry.
pub const FIELD: &str = "$FILE_NAME (slack)";

/// A name left in a record.
pub(crate) struct Left {
    pub entry: Entry,
    /// It is a former index entry, or a former attribute of the record's own
    /// file; `None` when its start was overwritten.
    pub form: Option<&'static str>,
    pub state: NameState,
    /// The folder whose record this is still lists a file under this name,
    /// when its whole index is in the record.
    pub still_listed: Option<bool>,
}

/// The names behind the used part of record `i`, and how many more only
/// repeat what the record still holds.
pub(crate) fn read<R: io::Read + io::Seek>(
    p: &mut MftParser<R>,
    entry: &MftEntry,
    i: u64,
) -> (Vec<Left>, u64) {
    let from = (entry.header.used_entry_size as usize).next_multiple_of(8);
    let slack = match entry.data.get(from..) {
        // the four times and the shortest name of a key take more than this
        Some(s) if from >= 0x30 && s.len() >= 0x40 && s.iter().any(|&b| b != 0) => s,
        _ => return (Vec::new(), 0),
    };
    let found = index::carve(slack, from, Some(i));
    if found.is_empty() {
        return (Vec::new(), 0);
    }
    let mut seen: HashSet<u128> = HashSet::new();
    let mut listed: Option<HashSet<Vec<u8>>> = None;
    let mut blocks = !entry.header.is_base_record();
    for (h, rec) in entry
        .iter_attribute_records_matching(Some(vec![
            MftAttributeType::FileName,
            MftAttributeType::IndexRoot,
            MftAttributeType::IndexAllocation,
            MftAttributeType::AttributeList,
        ]))
        .filter_map(Result::ok)
    {
        if matches!(
            h.type_code,
            MftAttributeType::IndexAllocation | MftAttributeType::AttributeList
        ) {
            blocks = true;
            continue;
        }
        let ResidentialHeader::Resident(r) = &h.residential_header else {
            continue;
        };
        let Ok(value) = r.value(rec) else { continue };
        if h.type_code == MftAttributeType::FileName {
            seen.extend(index::key(value).map(|e| e.identity()));
        } else {
            let entries = index::root_entries(value);
            seen.extend(entries.iter().map(Entry::identity));
            listed
                .get_or_insert_default()
                .extend(entries.into_iter().map(|e| e.raw_name));
        }
    }
    let listed = listed.filter(|_| !blocks && entry.is_allocated());
    let mut repeats = 0;
    let mut out = Vec::new();
    for e in found {
        if !seen.insert(e.identity()) {
            repeats += 1;
            continue;
        }
        let form = match e.file {
            Some(_) => Some("index_entry"),
            None => attribute_head(&entry.data, &e).then_some("attribute"),
        };
        // an attribute named the record's own file, though not
        // necessarily the one that has the record now
        let state = match (e.file, e.parent) {
            (Some(f), Some(parent)) => name_state(p, f, parent, &e.name().0),
            _ => NameState::Unknown,
        };
        let still_listed = match form {
            Some("attribute") => None,
            _ => listed.as_ref().map(|l| l.contains(&e.raw_name)),
        };
        out.push(Left {
            entry: e,
            form,
            still_listed,
            state,
        });
    }
    (out, repeats)
}

/// The bytes before the name are the header of a resident `$FILE_NAME`
/// attribute whose value it is.
fn attribute_head(record: &[u8], e: &Entry) -> bool {
    const HEAD: usize = 0x18;
    let Some(h) = e.offset.checked_sub(HEAD).and_then(|o| record.get(o..)) else {
        return false;
    };
    let u32_at = |o: usize| u32::from_le_bytes(h[o..o + 4].try_into().expect("4 bytes"));
    u32_at(0) == 0x30
        && h[8] == 0
        && u32_at(0x10) as usize == e.key_len()
        && usize::from(u16::from_le_bytes([h[0x14], h[0x15]])) == HEAD
}

/// The folder a name was in: its own reference, or for one whose reference
/// is overwritten the folder whose record it was found in.
pub(crate) fn folder(e: &Entry, record: FileRef, is_folder: bool) -> Option<FileRef> {
    e.parent.or(is_folder.then_some(record))
}
