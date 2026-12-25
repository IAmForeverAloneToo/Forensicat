//! Forensicat: builds one forensic timeline, structured errors and
//! a coverage report from a directory of already-collected Windows artifacts.
//! It reads copies only; see `guard` for the locations it refuses.

pub mod applogs;
pub mod artifacts;
pub mod bits;
pub mod browser;
pub mod collection_input;
pub mod collector;
pub mod discover;
pub mod ese_log;
pub mod etl;
pub mod evtx_source;
pub mod export;
pub mod guard;
pub mod image;
pub mod journal;
pub mod lines;
pub mod linux;
pub mod live;
pub mod localtime;
pub mod mft_source;
pub mod model;
pub mod ntfs;
pub mod output;
pub mod pivots;
pub mod programs;
pub mod pst;
pub mod registry;
pub mod render;
pub mod report;
pub mod run;
pub mod sigma;
pub mod sorter;
pub mod srum;
pub mod timefmt;
pub mod ual;
pub mod usn_source;
pub mod webcache;
pub mod zip_input;
