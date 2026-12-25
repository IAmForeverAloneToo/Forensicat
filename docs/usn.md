# The change journal: `$UsnJrnl`

What it tells you, with an example: [artifacts/usn.md](artifacts/usn.md). This page says which files are read, which fields an event has and how
paths are found. Why the decoder is `sootmark-usn`: [usn-decoder-evaluation.md](usn-decoder-evaluation.md). What was
checked: [verification.md](verification.md).

## Which files are read

A file is read as a USN journal when its name is `$J`, a bare `$UsnJrnl` (how some collectors
name a raw copy of the `$J` stream), or `$UsnJrnl` or `UsnJrnl` followed by `:`, `_`, `.` or `-`
and `$J` or `J` (also with `%3A` and `%24` as collection tools write them; case is ignored). The
`$Max` stream under the same spellings (`$UsnJrnl_$Max`, `$UsnJrnl:$Max`, `$Max`) holds the
journal's ID and size limits and no records, so it is reported as `unsupported` by name. The leading sparse zeros are skipped and counted. V2 and V3 records become
events; V4 range records become events with their extents and no time. Damage is reported with
its offset (`usn.unreadable_bytes`, `usn.truncated_record`) and the records around it are still
decoded.

## Events

Each event's `usn` object holds `record_version`, `usn`, `reasons` (names) and `reason_flags`,
`source_info`, `file_name`, `file_reference` and `parent_reference` (`entry`, `sequence` and
`raw`), `file_attributes`, `security_id` and `path`. `notes` says when a journal's USNs are not
equal to the file offsets (a collector trimmed the sparse start; the difference is constant).

## Paths

A journal is paired with the one `$MFT` (by name: `$MFT` or `%24MFT`, or `MFT` or `*.mft` with a `FILE` record header in its first 64 KiB, the same rule as [$MFT detection](mft.md#which-files-are-decoded)) in the
nearest directory at or above it, skipping a final `$Extend`, within the same input. Each
record's parent reference is followed through that `$MFT` to the volume root, and
`path.full_path` is the parent's path joined with the record's name, such as
`\Windows\WindowsUpdate.log`. `path.status` says how far that went:

| Status | Meaning |
|---|---|
| `resolved` | Every directory up to the root matched the reference, sequence number included. |
| `parent_reused` | A directory's MFT record now holds something else (sequence number differs). |
| `parent_unreadable` | A directory's MFT record is missing, zeroed or damaged. |
| `parent_not_directory` | A reference points at a record that is not a directory. |
| `parent_name_unavailable` | A directory has no usable file name. |
| `loop`, `too_deep` | The parent chain loops or is deeper than 1,024 levels. |
| `no_mft` | No `$MFT` was collected with the journal. |
| `mft_ambiguous` | More than one `$MFT` is equally near; none is guessed (warning `usn.mft_ambiguous`). |
| `mft_unreadable` | The paired `$MFT` could not be read (warning `usn.mft_unreadable`). |
| `not_ntfs_reference` | A V3 reference too large for NTFS (for example ReFS); not looked up. |

An unresolved path keeps what is known: `<unresolved:ENTRY-SEQ>\rest`. A path is where the parent
directory was when the `$MFT` was collected, not necessarily when the record was written. Paths
come from the same resolver as the `$MFT`'s own events, so a directory has the same path in both.
The paired `$MFT` is also decoded as an artifact of its own.
