//! What NTFS keeps about names and changes besides the `$MFT` and the change
//! journal: folder indexes (`$I30`, [`index`]) with the deleted names left in
//! them, the same names in the unused end of `$MFT` records
//! ([`record_slack`]), and the transaction log (`$LogFile`, [`log`]).
//!
//! Both name folders by file reference, so both are paired with the `$MFT` of
//! the same volume, chosen as for a USN journal
//! ([`crate::usn_source::choose_mft`]), for full paths.

pub mod index;
pub mod log;
pub mod record_slack;

use std::io;

use mft::attribute::header::ResidentialHeader;
use mft::attribute::MftAttributeType;
use mft::{MftParser, MftReference};
use serde_json::{json, Map, Value};

use crate::artifacts::Emitter;
use crate::evtx_source::Sink;
use crate::mft_source::{self, Resolved};
use crate::model::Severity;
use crate::usn_source::{status_str, MftChoice, MftPaths};

/// A folder index: an exported `$I30`, or every folder index of a volume.
pub const ARTIFACT_INDEX: &str = "ntfs_index";
/// The transaction log, `$LogFile`.
pub const ARTIFACT_LOG: &str = "ntfs_log";
pub const ARTIFACTS: [&str; 2] = [ARTIFACT_INDEX, ARTIFACT_LOG];

pub const INDEX_DECODER: &str = "forensicat (src/ntfs/index.rs)";
pub const LOG_DECODER: &str = "sootmark-ntfslog 0.1.0";
pub const LOG_DECODER_SOURCE: &str =
    "registry+https://crates.io sootmark-ntfslog =0.1.0 (sootmark-common 0.3.7)";

/// A file reference: an `$MFT` record number and its sequence number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FileRef {
    pub entry: u64,
    pub sequence: u16,
}

impl FileRef {
    pub fn from_raw(raw: u64) -> FileRef {
        FileRef {
            entry: raw & 0x0000_FFFF_FFFF_FFFF,
            sequence: (raw >> 48) as u16,
        }
    }

    pub fn json(self) -> Value {
        json!({"entry": self.entry, "sequence": self.sequence})
    }
}

/// The last component of a collected file's path, lower-cased, with the
/// `%24` and `%3A` some collectors write for `$` and `:` decoded.
pub(crate) fn decoded_name(rel: &str) -> String {
    rel.rsplit('/')
        .next()
        .unwrap_or(rel)
        .to_ascii_lowercase()
        .replace("%3a", ":")
        .replace("%24", "$")
}

/// The `$MFT` of the same volume, or why there is none.
pub(crate) struct Volume {
    paths: Option<Box<MftPaths>>,
    /// `path_status` of an event when there is no `$MFT` to resolve with.
    missing: &'static str,
}

/// What the `$MFT` says today about a name found somewhere else.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NameState {
    /// The file is in use and has this name in this folder.
    Present,
    /// The file is in use under other names only: renamed or moved, or this
    /// link was deleted.
    OtherName,
    /// The file's record is free and was last used by this file.
    Deleted,
    /// The record holds another file now.
    RecordReused,
    /// No `$MFT`, no reference to look up, or a record that cannot be read.
    Unknown,
}

impl NameState {
    pub fn as_str(self) -> &'static str {
        match self {
            NameState::Present => "present",
            NameState::OtherName => "other_name",
            NameState::Deleted => "deleted",
            NameState::RecordReused => "record_reused",
            NameState::Unknown => "unknown",
        }
    }
}

/// What the `$MFT` holds for `file` now, compared with a name it had in the
/// folder `parent`.
pub(crate) fn name_state<R: io::Read + io::Seek>(
    p: &mut MftParser<R>,
    file: FileRef,
    parent: FileRef,
    name: &str,
) -> NameState {
    let Ok(e) = p.get_entry(file.entry) else {
        return NameState::Unknown;
    };
    if !e.header.is_valid() {
        return NameState::Unknown;
    }
    if !e.is_allocated() {
        return if mft_source::referenced(file.sequence, e.header.sequence, false) {
            NameState::Deleted
        } else {
            NameState::RecordReused
        };
    }
    if e.header.sequence != file.sequence {
        return NameState::RecordReused;
    }
    let has = |names: Vec<mft_source::Name>| {
        names
            .iter()
            .any(|n| n.parent.entry == parent.entry && n.text == name)
    };
    if has(mft_source::record_names(&e))
        || p.get_extension_entries(&e)
            .iter()
            .any(|x| has(mft_source::record_names(x)))
    {
        NameState::Present
    } else {
        NameState::OtherName
    }
}

impl Volume {
    /// Open the chosen `$MFT`. The pairing goes into the returned JSON (for
    /// the manifest), a problem with it into the error export under `codes`
    /// (ambiguous, unreadable).
    pub fn pair<S: Sink>(
        mft: &MftChoice,
        identity: &Option<(String, String)>,
        codes: [&'static str; 2],
        em: &mut Emitter<'_, S>,
    ) -> io::Result<(Volume, Value)> {
        let none = |missing| Volume {
            paths: None,
            missing,
        };
        match mft {
            MftChoice::None => Ok((none("no_mft"), json!({"status": "none"}))),
            MftChoice::Ambiguous(c) => {
                em.error(
                    Severity::Warning,
                    "decode",
                    codes[0],
                    format!(
                        "{} $MFT files are equally close to this file ({}); paths are not resolved",
                        c.len(),
                        c.join(", ")
                    ),
                    None,
                )?;
                Ok((
                    none("mft_ambiguous"),
                    json!({"status": "ambiguous", "candidates": c}),
                ))
            }
            MftChoice::Unreadable { rel, why } => Self::unusable(rel, why, codes[1], em),
            MftChoice::One { rel, abs } => match (MftPaths::open(abs), identity) {
                (Ok(p), Some((sid, sha))) => Ok((
                    Volume {
                        paths: Some(Box::new(p)),
                        missing: "",
                    },
                    json!({"status": "paired", "relative_path": rel, "source_id": sid, "sha256": sha}),
                )),
                (Err(why), _) => Self::unusable(rel, &why, codes[1], em),
                (Ok(_), None) => Self::unusable(rel, "the $MFT could not be hashed", codes[1], em),
            },
        }
    }

    fn unusable<S: Sink>(
        rel: &str,
        why: &str,
        code: &'static str,
        em: &mut Emitter<'_, S>,
    ) -> io::Result<(Volume, Value)> {
        em.error(
            Severity::Warning,
            "decode",
            code,
            format!("paired $MFT {rel} cannot be used for paths: {why}"),
            None,
        )?;
        Ok((
            Volume {
                paths: None,
                missing: "mft_unreadable",
            },
            json!({"status": "unreadable", "relative_path": rel, "detail": why}),
        ))
    }

    /// The path of `name` in the folder `parent` refers to, and its status.
    /// `None` without a usable `$MFT`.
    pub fn path(&mut self, parent: FileRef, name: &str) -> (Option<Resolved>, &'static str) {
        let Some(p) = &mut self.paths else {
            return (None, self.missing);
        };
        let r = p.resolver.file_path(
            &mut p.parser,
            MftReference {
                entry: parent.entry,
                sequence: parent.sequence,
            },
            name,
        );
        let s = status_str(r.status);
        (Some(r), s)
    }

    /// What the `$MFT` holds for `file` now, compared with a name it had.
    pub fn state(&mut self, file: Option<FileRef>, parent: FileRef, name: &str) -> NameState {
        match (&mut self.paths, file) {
            (Some(p), Some(file)) => name_state(&mut p.parser, file, parent, name),
            _ => NameState::Unknown,
        }
    }

    /// The sequence number record `entry` was last used with.
    pub fn sequence(&mut self, entry: u64) -> Option<u16> {
        let e = self.paths.as_mut()?.parser.get_entry(entry).ok()?;
        if !e.header.is_valid() {
            return None;
        }
        // a freed record's number is already the next one
        Some(match (e.is_allocated(), e.header.sequence) {
            (true, s) => s,
            (false, 1) => u16::MAX,
            (false, s) => s.wrapping_sub(1),
        })
    }

    /// The folder and best name `file` has in the `$MFT`, when its record
    /// still is this file's.
    pub fn name(&mut self, file: FileRef) -> Option<(FileRef, String)> {
        let p = self.paths.as_mut()?;
        let e = p.parser.get_entry(file.entry).ok()?;
        if !e.header.is_valid()
            || !mft_source::referenced(file.sequence, e.header.sequence, e.is_allocated())
        {
            return None;
        }
        let n = mft_source::best_of(mft_source::record_names(&e))?;
        let parent = FileRef {
            entry: n.parent.entry,
            sequence: n.parent.sequence,
        };
        Some((parent, n.text))
    }

    /// Which blocks of the folder's index are in use: its resident
    /// `$BITMAP:$I30`. `None` when the `$MFT` does not say.
    pub fn index_bitmap(&mut self, folder: FileRef) -> Option<Vec<u8>> {
        let p = self.paths.as_mut()?;
        let e = p.parser.get_entry(folder.entry).ok()?;
        if !e.header.is_valid() || !e.is_allocated() || !e.is_dir() {
            return None;
        }
        let mut found = None;
        for (h, rec) in e
            .iter_attribute_records_matching(Some(vec![MftAttributeType::BITMAP]))
            .filter_map(Result::ok)
        {
            if h.name != "$I30" {
                continue;
            }
            if let ResidentialHeader::Resident(r) = &h.residential_header {
                found = r.value(rec).ok().map(<[u8]>::to_vec);
            }
        }
        found
    }

    /// The entries of the folder's index that are in its `$MFT` record: the
    /// small index, or the top of a large one, whose names are in no block.
    /// `None` when the `$MFT` does not say.
    pub fn index_root(&mut self, folder: FileRef) -> Option<Vec<index::Entry>> {
        let p = self.paths.as_mut()?;
        let e = p.parser.get_entry(folder.entry).ok()?;
        if !e.header.is_valid() || !e.is_allocated() || !e.is_dir() {
            return None;
        }
        let root = |e: &mft::MftEntry| {
            e.iter_attribute_records_matching(Some(vec![MftAttributeType::IndexRoot]))
                .filter_map(Result::ok)
                .find_map(|(h, rec)| match &h.residential_header {
                    ResidentialHeader::Resident(r) if h.name == "$I30" => {
                        r.value(rec).ok().map(index::root_entries)
                    }
                    _ => None,
                })
        };
        root(&e).or_else(|| p.parser.get_extension_entries(&e).iter().find_map(root))
    }

    /// Bytes per record of the paired `$MFT`.
    pub fn record_size(&mut self) -> Option<u32> {
        let p = self.paths.as_mut()?;
        p.parser.get_entry(5).ok().map(|e| e.data.len() as u32)
    }
}

/// `path` and `path_status` of an event: the resolved path, or without an
/// `$MFT` the folder's reference and the name.
pub(crate) fn put_path(
    body: &mut Map<String, Value>,
    prefix: &str,
    parent: FileRef,
    name: &str,
    resolved: &(Option<Resolved>, &'static str),
) {
    let path = match &resolved.0 {
        Some(r) => r.path.clone(),
        None => format!("<unresolved:{}-{}>\\{name}", parent.entry, parent.sequence),
    };
    body.insert(format!("{prefix}path"), path.into());
    body.insert(format!("{prefix}path_status"), resolved.1.into());
}

/// Whether a resolved path lost characters that are not valid UTF-16.
pub(crate) fn path_note(resolved: &(Option<Resolved>, &'static str)) -> Option<String> {
    match &resolved.0 {
        Some(r) if r.lossy => Some(
            "a folder name in this path holds invalid UTF-16; unpaired surrogates are shown as U+FFFD"
                .into(),
        ),
        _ => None,
    }
}

/// Export rows: Plaso has no `$I30` slack or `$LogFile` parser, so the names
/// are Forensicat's own.
pub fn row(artifact: &str, v: &Value, row: &mut crate::export::row::Row) {
    match artifact {
        ARTIFACT_INDEX => index::row(v, row),
        _ => log::row(v, row),
    }
}
