//! The manifest: what a collection holds and how every byte of it got there.
//!
//! Written last, as the `manifest.json` entry of the collection's final
//! segment, and as the same bytes in `<name>.manifest.json` beside the
//! collection file. Its SHA-256 is printed, put in the status file and the
//! log beside the collection, for the case notes.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

pub const FORMAT: &str = "forensicat.collection";
pub const FORMAT_VERSION: u32 = 2;
/// The oldest version still read. Version 1 had no parts, no links to
/// identical files and no encryption; everything else is the same.
pub const OLDEST_VERSION: u32 = 1;
/// The entry holding the manifest, last in the final segment.
pub const MANIFEST_ENTRY: &str = "manifest.json";
/// The entry holding the collection log, first in the final segment.
pub const LOG_ENTRY: &str = "collection.log";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Manifest {
    pub format: String,
    pub format_version: u32,
    /// The collection's name: `pounce_<host>_<UTC yyyymmddThhmmssZ>`.
    pub collection: String,
    pub collector: Collector,
    pub case: Option<String>,
    pub operator: Option<String>,
    pub host: Host,
    pub started_utc: String,
    pub finished_utc: String,
    /// Every setting in effect, with where it came from.
    pub settings: BTreeMap<String, Setting>,
    pub compression: Compression,
    /// The collection file's name (no directory). A collection in parts is
    /// this file once its parts are decrypted and joined.
    pub file_name: String,
    /// The files it was written to, in order: one, unless it was split.
    /// Empty in a version 1 manifest, which always means one.
    #[serde(default)]
    pub parts: Vec<Part>,
    /// Set when every part and the manifest beside them are encrypted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encryption: Option<Encryption>,
    /// Data segments, in file order. Each is one stand-alone compressed
    /// stream holding whole tar entries and no end-of-archive marker.
    pub segments: Vec<Segment>,
    /// Where the final segment (collection log, this manifest, the
    /// end-of-archive marker) starts. It is not hashed here: this manifest
    /// is inside it; the manifest's own SHA-256 covers it.
    pub final_segment_offset: u64,
    pub files: Vec<FileRecord>,
    /// Every file holding secrets that a sensitive target matched, whether
    /// or not its contents were taken.
    #[serde(default)]
    pub sensitive_files: Vec<SensitiveFile>,
    /// Symbolic links met on the way (Linux runs only).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub links: Vec<LinkRecord>,
    pub targets: Vec<TargetResult>,
    pub phases: Vec<Phase>,
    pub snapshots: Vec<Snapshot>,
    pub free_space: FreeSpace,
    /// The host's clock (live runs only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clock: Option<Clock>,
    pub warnings: Vec<String>,
}

/// The host's clock when the run started. No time in a collection is ever
/// shifted by what this says.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct Clock {
    pub host_utc: String,
    /// The host's local time minus UTC, in minutes.
    pub utc_offset_minutes: Option<i64>,
    /// The time zone's name, as the system gives it.
    pub time_zone: Option<String>,
    pub boot_utc: Option<String>,
    /// How the system says it keeps its clock right, one line each.
    pub sources: Vec<String>,
    /// `--time-server` only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check: Option<ClockCheck>,
}

/// One SNTP question to a time server.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ClockCheck {
    pub server: String,
    pub address: Option<String>,
    /// The host's clock when it asked.
    pub asked_utc: Option<String>,
    /// The server's time minus the host's, in milliseconds: add it to a time
    /// the host recorded to get the server's. Positive when the host's clock
    /// is behind.
    pub offset_ms: Option<i64>,
    /// How long the answer took. The offset can be wrong by half of it.
    pub round_trip_ms: Option<i64>,
    pub stratum: Option<u8>,
    /// Why there is no offset.
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Collector {
    pub name: String,
    pub version: String,
    /// SHA-256 of the collector binary as it was read from disk at start.
    pub binary_sha256: Option<String>,
    pub binary_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Host {
    /// The computer name as the OS reported it (empty for a --source run).
    pub name_reported: String,
    /// The same name with every character outside `A-Za-z0-9._-` made `_`,
    /// as it appears in the collection's name.
    pub name_sanitised: String,
    pub os: Option<String>,
    /// `live` (this host), `directory` or `ntfs_image` (--source).
    pub source: String,
    /// The volume Windows is on (`C:`), `/` on Linux, or the --source path.
    pub system_volume: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Setting {
    pub value: serde_json::Value,
    /// `flag`, `pounce.toml`, `detected` (found beside pounce), `profile` or
    /// `default`.
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Compression {
    /// `zstd` or `xz`.
    pub method: String,
    /// zstd level, or the xz preset (0..9).
    pub level: i32,
    /// xz only: the extreme (`-e`) variant.
    pub extreme: bool,
    pub threads: u32,
    /// Uncompressed tar bytes after which a segment is closed (at an entry
    /// boundary, so one large file can make a segment larger).
    pub segment_target_bytes: u64,
}

/// One file of the collection. Joined in order, once each is decrypted if
/// it has to be, the parts are the compressed tar archive.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Part {
    /// 1 for the first.
    pub index: u32,
    /// Its name (no directory).
    pub file_name: String,
    /// Where its content starts in the joined, decrypted file.
    pub offset: u64,
    /// How many bytes of the joined, decrypted file it holds. This, `size`
    /// and `sha256` are not known in the manifest for the last part, which
    /// holds the manifest; the status file has them.
    pub length: Option<u64>,
    /// The size of the file itself.
    pub size: Option<u64>,
    /// SHA-256 of the file itself, encrypted or not.
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Encryption {
    /// The first line of an age file.
    pub format: String,
    /// The public keys any one of whose private keys opens it.
    pub recipients: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Segment {
    pub index: u32,
    /// Byte offset of the segment in the collection file (in the joined,
    /// decrypted one, for a collection in parts or an encrypted one).
    pub offset: u64,
    /// Compressed length.
    pub length: u64,
    /// SHA-256 of the compressed bytes `offset..offset+length`.
    pub sha256: String,
    /// Tar entries (files, not counting GNU long-name entries) it holds.
    pub entries: u64,
    /// Uncompressed tar bytes.
    pub tar_bytes: u64,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum FileStatus {
    /// Every byte of the source was read.
    Complete,
    /// Stored, but not every byte could be read (see `error`, `bytes_read`).
    Partial,
    /// Nothing stored.
    #[default]
    Failed,
}

/// What a Unix file system says about a file (Linux runs only).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct UnixMeta {
    pub uid: u32,
    /// The account with that ID in the host's `/etc/passwd`.
    pub user: Option<String>,
    pub gid: u32,
    /// The group with that ID in the host's `/etc/group`.
    pub group: Option<String>,
    /// Permission bits in octal (`0644`, `4755`).
    pub mode: String,
    pub inode: u64,
    /// `major:minor` of the device holding it.
    pub device: String,
    /// Last change of the inode (ctime).
    pub changed_utc: Option<String>,
}

/// How a sparse file was stored: its data only, one extent after another.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Sparse {
    /// The file's length on the host.
    pub logical_size: u64,
    /// `[offset, length]` of each data extent, in stored order. Everything
    /// outside them reads as zeros.
    pub extents: Vec<(u64, u64)>,
}

/// A symbolic link found while collecting (Linux runs only). The link is
/// recorded; what it points to is collected when a target covers it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LinkRecord {
    /// The link's path on the host.
    pub source: String,
    /// Where it points, as written in the link.
    pub link_target: String,
    /// The target that came across it.
    pub target: String,
    /// The link's own times and owner.
    pub modified_utc: Option<String>,
    pub unix: Option<UnixMeta>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct FileRecord {
    /// Path inside the collection (`/`-separated), unique.
    pub path: String,
    /// Where it came from: the host path (`C:\Windows\...`), a command line,
    /// or a description of what generated it.
    pub source: String,
    /// `api` (file API, from the snapshot when there is one), `raw_ntfs`
    /// (read from the volume by the NTFS reader), `command` (a program's
    /// output), `generated` (written by pounce, such as a listing).
    pub method: String,
    /// `snapshot`, `live`, `image` or `directory`.
    pub origin: String,
    pub target: String,
    pub status: FileStatus,
    /// Bytes stored in the collection (for a partial file, zero padding
    /// fills what could not be read).
    pub size: Option<u64>,
    /// Bytes actually read from the source.
    pub bytes_read: Option<u64>,
    /// SHA-256 of the stored bytes.
    pub sha256: Option<String>,
    /// Data segment holding its entry.
    pub segment: Option<u32>,
    /// Set when an identical file was stored already: that one's path in the
    /// collection. This file's entry is then a hard link to it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub same_as: Option<String>,
    pub error: Option<String>,
    /// The source's times when read, RFC 3339 UTC, where known.
    pub created_utc: Option<String>,
    pub modified_utc: Option<String>,
    pub accessed_utc: Option<String>,
    /// MFT record number and sequence, for a file read by the NTFS reader.
    pub mft_record: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unix: Option<UnixMeta>,
    /// Set when `source` is a symbolic link: where it points. The content
    /// and the times are those of the file it leads to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_target: Option<String>,
    /// Set when only the data of a sparse file was stored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sparse: Option<Sparse>,
    /// The file's size or times changed between opening it and the last
    /// read, so the copy can mix older and newer content. A log that grew
    /// is stored up to its length when it was opened.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed_while_read: Option<bool>,
}

/// A private key, token or credential file on the host. Its contents are in
/// the collection only when `stored_as` is set.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SensitiveFile {
    /// The host path.
    pub source: String,
    pub target: String,
    /// `snapshot`, `live`, `image` or `directory`.
    pub origin: String,
    /// Its path in the collection, when its contents were taken.
    pub stored_as: Option<String>,
    /// The owner in its security descriptor (Windows runs only).
    pub owner_sid: Option<String>,
    /// The owner's name: the profile folder's for a user with a profile on
    /// this host, the account's for the system, service and built-in SIDs.
    pub owner_name: Option<String>,
    pub size: Option<u64>,
    /// SHA-256 of the contents on the host.
    pub sha256: Option<String>,
    pub created_utc: Option<String>,
    pub modified_utc: Option<String>,
    pub accessed_utc: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unix: Option<UnixMeta>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_target: Option<String>,
    /// What could not be read of it.
    pub error: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TargetStatus {
    /// Everything it matched was stored whole.
    Collected,
    /// It matched files holding secrets, which are listed in
    /// `sensitive_files` without their contents. Any file it matched that
    /// holds no secret was stored (`files` counts those).
    Recorded,
    /// Something it matched was stored partly or failed.
    Partial,
    /// It matched nothing, and nothing failed while looking.
    Absent,
    /// It could not be read at all.
    Failed,
    /// Not run, with the reason in `note` (profile, option, platform).
    Skipped,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TargetResult {
    pub id: String,
    pub description: String,
    pub status: TargetStatus,
    pub files: u64,
    pub bytes: u64,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Phase {
    pub name: String,
    pub started_utc: String,
    pub finished_utc: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Snapshot {
    pub volume: String,
    pub id: Option<String>,
    pub device: Option<String>,
    pub created_utc: Option<String>,
    /// `removed`, `still present`, `unknown` or `not created`.
    pub state: String,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct FreeSpace {
    /// The volume or directory measured (the output's).
    pub path: String,
    pub before_bytes: Option<u64>,
    pub after_bytes: Option<u64>,
}

impl Manifest {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = serde_json::to_vec_pretty(self).expect("manifest serialises");
        v.push(b'\n');
        v
    }
}
