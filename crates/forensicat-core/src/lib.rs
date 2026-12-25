//! The Forensicat collection format, shared by the collector (`pounce`) and
//! the parser (`forensicat`).
//!
//! A collection is one file, `<name>.tar.zst` (or `.tar.xz`), or that file
//! cut into numbered parts, with `<name>.manifest.json` beside it. It is a
//! tar archive written as a sequence of stand-alone compressed segments; the
//! manifest lists every segment and every file with its SHA-256. Each part
//! and the manifest can be encrypted with age. See docs/collection-format.md.

pub mod crypt;
pub mod layout;
pub mod live;
pub mod manifest;
pub mod ntfs;
pub mod pick;
pub mod private;
pub mod status;
pub mod tar;
pub mod targets;
pub mod unread;
pub mod verify;
pub mod writer;
