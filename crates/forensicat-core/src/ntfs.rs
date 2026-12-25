//! The names of a file on an NTFS volume.

use std::collections::HashMap;
use std::io::{self, Read, Seek};

use sootmark_disk::{FileEntry, Namespace, NtfsVolume};

/// An entry for every further name of the files in `files`: a file with hard
/// links has several, and the volume's listing has one of them. Windows links
/// many of the files it brings along, and a live run finds each name.
pub fn hard_links<R: Read + Seek>(
    vol: &NtfsVolume,
    disk: &mut R,
    files: &[FileEntry],
) -> io::Result<Vec<FileEntry>> {
    let mft = vol.mft(disk)?;
    let mut linked = HashMap::new();
    let mut folders = HashMap::new();
    for f in mft.files.iter().filter(|f| f.in_use) {
        if f.is_directory {
            folders.insert(f.record, f);
        } else if long_names(f).nth(1).is_some() {
            linked.insert(f.record, f);
        }
    }
    let mut out = Vec::new();
    for e in files {
        let Some(f) = linked.get(&e.record) else {
            continue;
        };
        for name in long_names(f) {
            // a name whose folder is gone leads nowhere
            let Some(folder) = folders
                .get(&name.parent)
                .filter(|d| d.sequence == name.parent_sequence && !d.is_orphan())
            else {
                continue;
            };
            let mut path = folder.path.clone();
            path.push(name.name.clone());
            if path != e.path {
                out.push(FileEntry { path, ..e.clone() });
            }
        }
    }
    Ok(out)
}

/// All names but the short ones that Windows makes for old programs.
fn long_names(f: &sootmark_disk::MftFile) -> impl Iterator<Item = &sootmark_disk::FileName> {
    f.names.iter().filter(|n| n.namespace != Namespace::Dos)
}
