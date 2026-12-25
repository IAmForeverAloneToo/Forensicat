//! The status file a detached run keeps up to date beside its collection,
//! so whoever started it (over RTR, typically) can poll with `pounce status`
//! or simply read the JSON.
//!
//! It is replaced whole on every update (written to `<name>.tmp`, then
//! renamed over the old one), so a reader never sees half a file.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::manifest::{Part, Segment};

pub const STATUS_FORMAT: &str = "forensicat.status/1";

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum State {
    /// The launcher wrote it; the detached collector has not started yet.
    #[default]
    Starting,
    Running,
    /// Done, every target collected or absent.
    Complete,
    /// Done and verified, but some targets were partial or failed.
    CompleteWithProblems,
    /// The collector stopped on an error it could not continue past (see
    /// `error`); the collection is not usable as a whole.
    Failed,
    /// The collector was stopped or killed before it was done. A killed
    /// collector cannot write this itself: `pounce status` says it, and
    /// `pounce cleanup` writes it.
    Interrupted,
}

/// Something on the host that a run makes and has to take away again.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MadeKind {
    /// A volume shadow copy.
    Snapshot,
    /// A memory driver, with its service and its file.
    Driver,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MadeState {
    /// Asked for; whether it is there is not known yet.
    Making,
    Present,
    Removed,
}

/// One such thing. Written before it is made and after every change, so
/// that `pounce cleanup` knows what a killed run left.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Made {
    pub kind: MadeKind,
    pub state: MadeState,
    /// When the run asked for it.
    pub since_utc: String,
    /// A snapshot's ID, once it is known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume: Option<String>,
    /// A driver's service and file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    /// The snapshots that were there already, which are not this run's.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub before: Vec<String>,
}

/// How the parser that a run starts after itself (`--parse`) is doing. What
/// becomes of it changes nothing about the collection, whose `state` is
/// final before the parser starts.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum ParseState {
    /// The collection is not finished yet.
    #[default]
    Waiting,
    Running,
    /// Every file was read without an error.
    Complete,
    /// The timeline is whole, but some files could not be read, or only in
    /// part. Most collections of a running host have one.
    CompleteWithProblems,
    /// There is no timeline: see `error`.
    Failed,
    /// It was stopped, or ended with the run.
    Interrupted,
    /// It was never started: see `error`.
    NotRun,
}

impl ParseState {
    /// Whether there is a timeline to use.
    pub fn good(self) -> bool {
        matches!(
            self,
            ParseState::Complete | ParseState::CompleteWithProblems
        )
    }
    /// Whether it is still to come to an end.
    pub fn pending(self) -> bool {
        matches!(self, ParseState::Waiting | ParseState::Running)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Parse {
    pub state: ParseState,
    /// The program, its version and its SHA-256.
    pub parser: Option<String>,
    pub version: Option<String>,
    pub sha256: Option<String>,
    pub pid: Option<u32>,
    pub pid_start: Option<String>,
    pub started_utc: Option<String>,
    pub finished_utc: Option<String>,
    /// The folder it writes to, for as long as the run knows it to be there.
    pub output: Option<String>,
    /// The parser's own exit code.
    pub exit_code: Option<i32>,
    /// The parser's last line.
    pub said: Option<String>,
    pub error: Option<String>,
}

/// How sending the collection (`--upload`) is doing. The local copy stays
/// as it is, whatever becomes of this.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum UploadState {
    /// Nothing of it can be sent yet.
    #[default]
    Waiting,
    Running,
    /// The service has said of every file that it has it.
    Complete,
    /// Not all of it is there: see `error`. `pounce send` goes on.
    Failed,
    /// It was stopped, or ended with the run. `pounce send` goes on.
    Interrupted,
    /// It was never started: see `error`.
    NotRun,
}

impl UploadState {
    /// Whether it is still to come to an end.
    pub fn pending(self) -> bool {
        matches!(self, UploadState::Waiting | UploadState::Running)
    }
}

/// One file of an upload.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Sent {
    pub file_name: String,
    pub size: u64,
    pub sha256: String,
    /// How much of it the service has confirmed.
    pub sent: u64,
    /// The service has said that it has the whole file.
    pub complete: bool,
    /// The checksum with which the service confirmed the content, if it
    /// gave one: `md5` or `md5 of each block`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmed_by: Option<String>,
    /// Which object it went to: the SHA-256 of its address without what is
    /// secret in it, so that a later `pounce send` knows it again.
    pub object: String,
    pub finished_utc: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Upload {
    pub state: UploadState,
    pub service: String,
    /// Where it goes, without what is secret in the link.
    pub to: String,
    /// The collection's files in the order they are sent; the manifest is
    /// the last, so where it is, the rest is too.
    pub files: Vec<Sent>,
    /// The process that sends, when it is not the collector itself.
    pub pid: Option<u32>,
    pub pid_start: Option<String>,
    pub started_utc: Option<String>,
    pub finished_utc: Option<String>,
    /// What went wrong last, while it is still being tried again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trouble: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Status {
    pub format: String,
    pub collection: String,
    pub state: State,
    /// Process ID of the collector doing the work.
    pub pid: Option<u32>,
    /// When that process started, as the system counts it: with the ID,
    /// which process it is, since IDs are used again.
    #[serde(default)]
    pub pid_start: Option<String>,
    pub phase: Option<String>,
    pub target: Option<String>,
    /// The file being read now, by its path in the collection, while a
    /// large one is in progress (`bytes_read` advances with it).
    #[serde(default)]
    pub file: Option<String>,
    pub started_utc: String,
    pub updated_utc: String,
    pub finished_utc: Option<String>,
    pub files_stored: u64,
    pub files_partial: u64,
    pub files_failed: u64,
    pub bytes_read: u64,
    pub bytes_written: u64,
    pub warnings: u64,
    pub collection_file: String,
    pub manifest_file: String,
    pub log_file: String,
    pub manifest_sha256: Option<String>,
    /// SHA-256 of the manifest file as it was written, when it is encrypted.
    /// `manifest_sha256` is of what it holds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_file_sha256: Option<String>,
    /// The collector's own verify of the finished collection.
    pub verify: Option<String>,
    pub exit_code: Option<i32>,
    pub error: Option<String>,
    /// Data segments closed so far, so the part of an interrupted run that
    /// was written can still be checked.
    pub segments: Vec<Segment>,
    /// The files written so far, each with its SHA-256 once it is finished:
    /// what a copy of an encrypted collection can be checked against
    /// without the private key.
    #[serde(default)]
    pub parts: Vec<Part>,
    #[serde(default)]
    pub made: Vec<Made>,
    /// With `--parse` only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parse: Option<Parse>,
    /// With `--upload`, or after `pounce send`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upload: Option<Upload>,
    pub notes: Vec<String>,
}

impl Status {
    /// Write atomically: a temporary file beside it, then a rename over it.
    pub fn write(&self, path: &Path) -> io::Result<()> {
        let tmp = tmp_path(path);
        let mut v = serde_json::to_vec_pretty(self).map_err(io::Error::other)?;
        v.push(b'\n');
        let r = crate::private::again(&tmp)
            .and_then(|mut f| {
                f.write_all(&v)?;
                f.sync_all()
            })
            .and_then(|()| fs::rename(&tmp, path));
        if r.is_err() {
            // a full disk leaves the old status in place, and no half file
            let _ = fs::remove_file(&tmp);
        }
        r
    }

    pub fn read(path: &Path) -> io::Result<Status> {
        let b = fs::read(path)?;
        serde_json::from_slice(&b).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }
}

/// The status file beside a collection, given any file of it.
pub fn status_path(collection: &Path) -> Option<PathBuf> {
    Some(crate::layout::Layout::of(collection)?.status())
}

/// Where a status file is written before it takes the place of `path`.
pub fn tmp_path(path: &Path) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(".tmp");
    PathBuf::from(s)
}
