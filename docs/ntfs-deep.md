# Deleted names and past changes: `$I30`, `$LogFile` and `$MFT` slack

NTFS keeps more about files than the records of the `$MFT`. `forensicat timeline` also reads:

| Where | What it gives | Artifact |
|---|---|---|
| a folder's index, `$I30` | names the folder no longer lists, left in the unused end of its blocks | `ntfs_index` |
| the unused end of an `$MFT` record | names of files a small folder held before, and names the record's file had before | `mft`, with `event.attribute` `$FILE_NAME (slack)` |
| the transaction log, `$LogFile` | what the last transactions did: files created, deleted and renamed, names added and removed, times changed | `ntfs_log` |

From a [disk image](disk-images.md) all three are read by themselves. In a folder or an archive,
Forensicat decodes the files a collector exported. `pounce` collects `$LogFile` with the `$MFT`
but not the folder indexes, since those are one small file for each folder of a volume.

Decoders: `$LogFile` with [`sootmark-ntfslog`](https://crates.io/crates/sootmark-ntfslog) 0.1.0
exactly (MIT OR Apache-2.0) for the pages and records, on which `src/ntfs/log.rs` works out what
each transaction did; `$I30` and record slack with Forensicat's own readers (`src/ntfs/index.rs`,
`src/ntfs/record_slack.rs`).

## Read this first: what a left-over name says

An index block is a sorted list. When an entry is deleted, the ones behind it move forward and the
last bytes stay where they were. So what is left in the unused end is **a copy of an entry as it
was at some time**, and there are three reasons for it:

- the file was deleted;
- the file was renamed, moved, or changed in size or time, and the copy is older;
- nothing happened to the file; its entry only moved, for example to another block.

Copies that are the same as an entry still in use are left out and counted (`repeats_left_out`).
For the others two fields say what is known. They describe the volume at the time of collection:

| Field | Value | Meaning |
|---|---|---|
| `mft_state` | `present` | the file is there, in this folder, under this name |
| | `other_name` | the file is there, but was renamed or moved |
| | `deleted` | the file's record is free and still the one it had |
| | `record_reused` | the file is gone, and another file has its record |
| | `unknown` | the entry's reference to the file is lost, or there is no `$MFT` |
| `name_still_listed` | `true` | the folder lists a file of this name (not necessarily the same one) |

The four times and two sizes are those of the name, not of the file: NTFS copies them to the folder
index when the file is closed, so they can be older than the ones in `$STANDARD_INFORMATION`.

## Folder indexes (`$I30`)

A file is taken for a folder index when its name says so (`$I30`, `%24I30`, or ending in `$I30`,
as `docs$I30` or `$INDEX_ALLOCATION` exports are named) and it holds an `INDX` block, an exported
`$INDEX_ROOT` value or at least one index entry. If it does not, it is `failed` with
`i30.not_an_index`.

From a disk image, the indexes of all folders in use are read as one file, `<volume>/$I30`, so a
volume with 100,000 folders does not add 100,000 lines to the report. The locator is then
`folder_entry` (the folder's record number) and `index_offset` (the byte in that folder's
`$INDEX_ALLOCATION`). Names still listed are not written again: they are the files the `$MFT`
gives. For a single exported index they are written, with `found_in` `index`.

```json
{"time":{"status":"valid","value":"2026-12-25T03:52:51.3668929Z","field":"$FILE_NAME in a folder index"},
 "source":{"relative_path":"p1/$I30","artifact":"ntfs_index"},
 "locator":{"folder_entry":43,"index_offset":6688,"item":1},
 "ntfs_index":{"found_in":"slack","mft_state":"other_name","name_still_listed":false,
   "path":"\\medium renamed\\report 0024.docx","path_status":"resolved","name":"report 0024.docx",
   "namespace":"POSIX","file":{"entry":70,"sequence":1},"parent":{"entry":43,"sequence":2},
   "file_attributes":32,"logical_size":609,"allocated_size":616,
   "macb":"MACB","timestamps":["modified","accessed","entry_modified","created"]}}
```

`found_in` is `slack` (the unused end of a block), `unused_block` (a block the folder's `$BITMAP`
marks as free), `damaged_block` or `index`. `copies` counts equal copies when there is more than
one. As for the `$MFT`, there is one event per distinct time.

**How a left-over entry is recognised.** Every eighth byte of the unused part is tried. An entry
must have a name NTFS could have written, times from 1980 to 2100, sizes and lengths that fit each
other and the block, and the folder it was found in. The start of an entry is often overwritten by
the marker that ends the list; then the name, times and sizes are still read, `file` is missing and
a note says so. A reference with the sequence number 0, or beyond the 2^32 - 1 files a volume can
hold, is taken as overwritten too.

## Names in the unused end of an `$MFT` record

A small folder keeps its index in its own record, and a record keeps the end of what it held
before. These names are events of the `$MFT` file ([mft.md](mft.md)) with `event.attribute`
`$FILE_NAME (slack)` and `locator.record_offset`. `left_from` says whether the bytes before the
name are those of an `index_entry` or of a `$FILE_NAME` `attribute`. In the exports, the row's file
reference is the named file's, and "left in record N" is where it was found.

## The transaction log (`$LogFile`)

NTFS writes every change of its own structures to the log before it makes it. Forensicat puts the
records of one transaction together and says what they did to files:

| `operation` | From |
|---|---|
| `file_created` | a new file record with a name |
| `file_deleted` | a file record freed; the name is the one removed from the folder |
| `file_renamed` | one name removed and another added (`old_name`, `old_path`), in the same folder or another |
| `name_added`, `name_removed` | a hard link, or a short name |
| `times_changed` | an update of the times in `$STANDARD_INFORMATION`, with the times before and after (`old_times`, `times`) |
| `index_entry_added`, `index_entry_removed` | only the folder's side of a change is left in the log |
| `index_entry_moved` | NTFS moved an entry up in an index, for example to split a full block; the file did not change |
| `usn_record` | a change journal record in the log that the collected `$J` does not have (any more) |

- **Time.** Log records have none. The time is that of the change journal record written in the same
  transaction, or else the one the transaction itself wrote (the new file's times, or the new
  "entry modified" time); `time.field` says which. If there is neither, the time is `missing` and
  `between` gives the nearest times before and after the event in the same stretch of the log.
- **Which file.** A log record names the file record it changes, not its sequence number.
  `file_from` says where that is from: the `change`, another place in the `log`, or the `mft`.
- **Paths** come from the names in the log first, for the time of the change
  (`resolved_with_log`), and from the collected `$MFT`.
- **Cut times.** NTFS logs only the bytes that change. The lowest one or two bytes of the first time
  can be missing; the event then has a note with how far it may be off (at most 6.6 milliseconds).
- **Transactions.** `lsns` lists the numbers of the records behind the event. `rolled_back` marks a
  transaction NTFS undid; a creation that was undone is not reported as a deletion. A note marks a
  transaction whose start is no longer in the log.
- **How far back.** The log is a ring of a fixed size (18 MB on the `C:` of the server among the samples),
  so it holds the volume's most recent changes only: the busier the volume, the shorter the time.

The decoder reads both layouts of the log: 1.1 (up to Windows 7) and 2.0 (from Windows 8). ntfs-3g, the
NTFS driver of many Linux systems, writes no log.

## Errors and warnings

| Code | Severity | When |
|---|---|---|
| `i30.not_an_index` | error | the file holds no index block and no entry |
| `i30.partial_block` | error | the file ends inside a block |
| `i30.block_unreadable` | error | blocks without a readable header; they are searched for names |
| `i30.entries_unreadable` | error | the list of entries cannot be followed to its end; the rest is searched |
| `i30.block_torn` | warning | a sector was not written with the rest of its block |
| `i30.folder_unreadable`, `i30.volume_file_damaged` | error | an image's folder index could not be read to its end |
| `i30.mft_ambiguous`, `i30.mft_unreadable` | warning | no single usable `$MFT` for paths and states |
| `i30.open_failed`, `logfile.open_failed` | error | the file cannot be opened or read |
| `logfile.not_a_log`, `logfile.no_records` | error | not a log, or none of its records can be read |
| `logfile.no_restart_page`, `logfile.page_unreadable`, `logfile.page_damaged`, `logfile.page_torn`, `logfile.partial_page` | error | damaged pages: one line for each kind, with how many and where the first is; the records of all other pages are read |
| `logfile.restart_page_unreadable`, `logfile.record_cut_short` | warning | one of the two restart pages is damaged; records whose rest was overwritten |
| `logfile.journal_unreadable` | warning | the collected `$J` could not be compared |
| `logfile.mft_ambiguous`, `logfile.mft_unreadable` | warning | as for `$I30` |

A `$LogFile` that was never used is `parsed_no_events`.

## Not read

- The index blocks of deleted folders, and unallocated space. What a deleted folder's own `$MFT`
  record still holds is read.
- Index entries inside the copies of whole index blocks that are in the log.
- `$TxfLog` and the journal of Transactional NTFS.
- The content of files: the log holds none, except data stored inside file records, which is not
  shown.

## Verification

`.github/workflows/ntfs.yml` runs these on every change of the readers (`tools/ntfs-eval`):

1. **Against `dfir_ntfs` 1.1.20** (GPL-3.0; a reference in the tests, never part of Forensicat), on
   17 public samples pinned by hash ([samples.md](samples.md)). Every name in the unused end of
   index blocks and records is compared with its folder, attributes, sizes and four times
   (`names_check.py`), and every change with its file, names, times and record numbers
   (`logfile_check.py`):

   | Sample | Names | Changes in the log |
   |---|---:|---:|
   | Stolen Szechuan Sauce, `C:` | 6,131 | 38,584 |
   | NIST hacking case `$MFT` | 531 | |
   | `dfir_ntfs` `$MFT` slack tests | 5 | |
   | `dfir_ntfs` logs of Windows 7 and 10 (4) | | 122 |
   | MFTECmd's `$I30` | 1 | |
   | images `test.ntfs.dd`, `ntfs_index.raw`, `ntfs3_attrlist.raw` | 19 | 208 |

   All agree but for one listed difference: 15 names of the NIST sample have a time from before 1997,
   which `dfir_ntfs` does not accept.
   `dfir_ntfs` stops at a record of which almost nothing is left because the next page was
   overwritten; the comparison passes over such a record and goes on. On 2026-12-25 the log of the
   Windows volume below was also compared 150 times with 12 random pages wiped: no difference.
2. **Against The Sleuth Kit.** Every deleted name `fls -rd` gives for the images must be on the
   timeline. The file made of a volume's folder indexes is built again from `fls`, `istat` and
   `icat`, and must be the same byte for byte (`tools/disk-image/folder_indexes.py`).
3. **Against what was really done.** `volume_truth.py` makes 1,294 known changes on a new volume,
   on Linux with ntfs-3g and on Windows Server with Windows' own driver, and checks the result: no
   name may be made up and no file in use called deleted. On the Windows volume every change that
   is still in the log must be there, in order and at its time, and nothing else but changes that
   NTFS itself took back and made again (`rolled_back`). In the run of
   2026-12-25, 786 of the 1,294 changes were still in the 2.7 MB log, and all were found. Of 298
   deleted files, the names of 222 (74 %) were found on the Windows volume and of 226 (76 %) on the
   Linux one, where a file's name in a free `$MFT` record counts as found; the others' names were
   overwritten.
4. **The same from an image and from extracted files** (`same_events.py`), and on Windows and Linux.

`tests/ntfs.rs` has made-up indexes and logs with known content: cut off, empty, overwritten and
torn ones, and 60 randomly damaged copies. `tests/ntfs_samples.rs` pins the counts above.
`tools/verify_output.py` reads every event back from the input at its locator.
