# The Forensicat collection format

pounce (the collector, `crates/pounce`) writes it; forensicat (the parser) and
`pounce verify` read it. The code is in `crates/forensicat-core`, which both
binaries link. Format name `forensicat.collection`, version 2.

Version 2 (December 2026) added [identical files stored once](#identical-files),
[parts](#parts) and [encryption](#encryption). Version 1 is still read; a
program that knows only version 1 refuses a version 2 collection by its number.

## Files

A run named `pounce_<host>_<yyyymmddThhmmssZ>` leaves four files in its
output folder:

| File | What it is |
|---|---|
| `<name>.tar.zst` (or `.tar.xz`) | The collection: a tar archive, compressed in segments |
| `<name>.manifest.json` | A copy of the manifest stored inside the collection |
| `<name>.status.json` | The run's status file, rewritten as it goes (`forensicat.status/1`) |
| `<name>.log` | The chain-of-custody log, appended line by line as it happens |

That is the default. With `--part-size` the collection is several files, and
with `--encrypt-to` it and the manifest are encrypted:

| | One file | In parts |
|---|---|---|
| Plain | `<name>.tar.zst` | `<name>.tar.zst.0001`, `<name>.tar.zst.0002` and so on |
| Encrypted | `<name>.tar.zst.age` | `<name>.tar.zst.0001.age`, `<name>.tar.zst.0002.age` and so on |

with `<name>.manifest.json`, or `<name>.manifest.json.age` when encrypted.
Every command that takes a collection takes any one of its parts.

While an upload to Google goes on, `<name>.upload` holds the address it goes on with. It is
secret, and gone when the file is sent.

With `--parse` there is a folder too, `<name>.timeline`, with what `forensicat
timeline` made of the collection. It is not part of the collection.

The collection, the manifest beside it and the manifest's SHA-256 (printed by
pounce, kept in the status file and at the end of the log) are what to keep.

## Inside the collection

The archive holds the collected files under the same folders the DFIR
collector script 1.34.0 used (`01_FileSystem` to `11_OtherVolumes`, no
top-level folder), or for a Linux host under `rootfs/` at their own paths with
pounce's listings in numbered folders
([pounce-linux.md](pounce-linux.md#where-files-go)), then `collection.log` and `manifest.json`.

It is written as a run of **segments**. Each is one stand-alone compressed
stream (a zstd frame, or an xz stream) holding whole tar entries. A segment
is closed at an entry boundary once it holds about 256 MiB of tar data, so a
large file makes a larger segment. Only the last segment, the **final
segment**, holds the tar end-of-archive marker (two zero blocks), after
`collection.log` and `manifest.json`.

Because concatenated streams decode as one, the whole file opens without
Forensicat:

```sh
zstd -dc pounce_HOST_20261214T101500Z.tar.zst | tar -xf -
xz -dc   pounce_HOST_20261214T101500Z.tar.xz  | tar -xf -
```

RFC 8878 section 3.1 says of zstd: "The decompressed content of multiple
concatenated frames is the concatenation of each frame's decompressed
content." The .xz format specification, section 2, says "A standalone .xz
files consist of one or more Streams". The tests check both with the real
`zstd`, `xz` and GNU `tar` (`crates/forensicat-core/tests/roundtrip.rs`).

Tar entries use GNU headers: a name over 100 bytes gets a GNU long-name
(`L`) entry before it, and a size of 8 GiB or more is written in base-256
(the size field's first byte `0x80`, then the size big-endian). The test
`gnu_tar_reads_base256_size_and_long_names` has GNU tar list such a header.
Only regular files and the hard links described next are stored: no
directories, symbolic links or devices.

A file that could not be read to its end is stored at its declared size,
padded with zeros, and recorded as `partial` with the reason and the number
of bytes actually read. A file that could not be opened is not stored and is
recorded as `failed`.

`$UsnJrnl:$J` is stored at its full logical size: its sparse ranges are
stored as zeros (they compress to almost nothing). Sparse tar entries are
not used. On Linux, a sparse file of 256 MiB or more that is less than half
allocated is stored as its data extents one after another, and the record's
`sparse` map says where each belongs.

`09_LiveData/live/` holds what the running system reported about itself, as
JSON Lines in a format of its own: [live-data-format.md](live-data-format.md).

`12_Memory/` holds what was taken of a Windows host's memory
([pounce.md](pounce.md#memory-windows)): `physical_memory.raw`, in which an
offset is a physical address, with `physical_memory.json`
(`forensicat.memory-image/1`: the tool and its SHA-256, the times, the memory
ranges, and the ranges that could not be read and are zeros in the image);
`processes/` and `lsass/` with minidumps; and `files/` with page, swap,
hibernation and crash files. Of a Linux host's memory
([pounce-linux.md](pounce-linux.md#memory)) it holds `physical_memory.lime`,
in the LiME format, with a `physical_memory.json` of the same format name that
also has the `source`, what was `refused`, and the ranges `not_in_source`;
`kernel/` with the kernel's types and symbols; and `processes/` with ELF core
files and memory maps.

### Identical files

A file whose content is stored already is stored as a hard link to the first
one: a GNU tar entry of type `1` that names it (`K` entries carry a target of
over 100 bytes). `tar` makes both names when it extracts; to print one with
`tar -xO`, ask for the first name, since a link has no content of its own. The manifest has a
full record for each path, with its own source, times and SHA-256; `same_as`
in the record of the second names the first.

Only the content decides, compared by size and SHA-256 at the moment of
reading: a file up to 1 MiB is held in memory until its hash is known, and a
larger one that starts like a stored one of the same size is read once to be
hashed and, if it turns out to be different after all, a second time to be
stored. Never links: an empty file, one that could not be read whole, and
anything under `12_Memory/`.

After extraction the two names share one file on the disk, as hard links do, so
changing one changes the other; `cp -r` makes a copy in which they are separate.

## Parts

`--part-size` cuts the compressed file into numbered parts of at most that
size. Joined in order they are, byte for byte, one file as described above:

```sh
cat pounce_HOST_20261214T101500Z.tar.zst.* | zstd -dc | tar -xf -
```

On Windows, `copy /b a.0001+a.0002 whole.tar.zst` joins them, and 7-Zip
(checked with 25.01) opens the `.0001` file and finds the rest.

Segments are not cut where that can be helped. A part is closed when the next
segment would not fit, and segments are kept to a quarter of the part size, so
most parts hold whole segments and open on their own with `zstd -dc`. Only a
file larger than a part makes a segment that runs through several.

The manifest's `parts` say for each part its `index`, `file_name`, the `offset`
in the joined file at which it starts, its `length` there, and the `size` and
`sha256` of the file itself. Each segment has an offset and a length, and each
file its segment, which together say what each part holds. The last part contains
the manifest, so its length, size and hash are only in the status file and the log.

**A missing or damaged part** costs the files in it and no others. verify names
the part, checks everything that is still there, and lists under
`files_affected` exactly the files that did not come out whole, including those
that are links to one of them.

## Encryption

`--encrypt-to <public key>` encrypts the collection and the manifest in the
[age format](https://age-encryption.org/v1) while they are written; no
unencrypted copy touches the disk. The key is the public half of a pair made
with [age](https://github.com/FiloSottile/age)'s `age-keygen`, either kind:
`age1...` (X25519) or `age1pq1...` (post-quantum). The option can be given
more than once, and any one of the private keys then opens the collection. The
private key is never needed on the host, and nothing on the host can open the
collection again.

Each part is an age file of its own, around the compressed bytes, so the
standard tools open them without Forensicat:

```sh
age -d -i key.txt pounce_HOST_20261214T101500Z.manifest.json.age
age -d -i key.txt pounce_HOST_20261214T101500Z.tar.zst.age | zstd -dc | tar -xf -

for p in pounce_HOST_20261214T101500Z.tar.zst.*.age; do age -d -i key.txt "$p"; done |
  zstd -dc | tar -xf -
```

Files decrypted that way, manifest included, verify like a collection that was
never encrypted.

age encrypts in chunks of 64 KiB. To get every finished segment onto the disk,
each is filled up to the end of a chunk with bytes the decompressors skip: a
zstd skippable frame (RFC 8878 section 3.1.2), or xz stream padding.

**What stays readable**: the status file and the log, because the host has to
show how the run went. They hold the host's name, the case, the targets, counts,
hashes, the path of the file being read at the moment, and the path of files
that gave an error. The name of the collection holds the host's name.

## Compression

zstd level 3 by default (`--compression zstd`), xz preset 9 extreme with
`--compression xz`. xz uses one thread; zstd uses one, or up to eight with
`--priority` (`compression.threads` in the manifest), which gives the same
format. zstd was chosen as the default
on 14 December 2026, with xz as the opt-in for the smallest file. The zstd
C library comes from the `zstd` crate (BSD-3-Clause, built from source); xz
from `liblzma` (built from its bundled source, statically).

## The manifest

`manifest.json` (UTF-8 JSON, the `Manifest` type in
`crates/forensicat-core/src/manifest.rs`) records:

- `collection`, `collector` (name, version, the SHA-256 of the collector
  binary as read at start, its path), `case`, `operator`;
- `host` (the computer name as reported and as used in file names, the OS
  (Windows 11 by its build number, because its registry says Windows 10),
  `source`: `live`, `directory` or `ntfs_image`, the system volume);
- `started_utc`, `finished_utc`, every `setting` in effect and where it came
  from: `flag`, `pounce.toml`, `profile`, `detected` (found beside pounce) or
  `default`;
- `clock` (a live run): `host_utc` at the start, `utc_offset_minutes` (local
  time minus UTC), `time_zone`, `boot_utc`, `sources` (how the host keeps its
  clock right) and, with `--time-server`, `check`: the `server`, its `address`,
  `asked_utc`, `offset_ms` (the server's time minus the host's: add it to a time
  the host recorded to get the server's), `round_trip_ms` (the offset can be
  wrong by half of it), `stratum`, or the `error`;
- `parts` ([Parts](#parts)) and `encryption` (the `format` and the public keys
  under `recipients`), when there are any. `file_name` is the name without part
  number and `.age`;
- `compression`, `file_name`, `segments` (index, byte offset, compressed
  length, SHA-256 of the compressed bytes, entries, tar bytes) and
  `final_segment_offset`;
- `files`: one record per stored or failed file: its path in the
  collection, its source (host path or command line), `method` (`api`,
  `raw_ntfs`, `command`, `reg_save`, `generated`, `winpmem`, `memory_tool`,
  `minidump`, `avml`, `proc_mem`), `origin` (`snapshot`,
  `live`, `directory`, `image`), the target, `status` (`complete`,
  `partial`, `failed`), size, bytes read, SHA-256 of the stored bytes, its
  segment, `same_as` ([Identical files](#identical-files)), the error, and the source's created, modified and accessed times
  and MFT record number where known;
- `sensitive_files`: one record per private key, token or credential file a
  sensitive target matched: its host path, target, `origin`, `stored_as` (its
  path in the collection, or null when its contents were left out), owner SID
  and name, size, SHA-256, times, and what could not be read of it;
- on Linux, more about each file: `unix` (owner and group with their names,
  mode, inode, device and `changed_utc`), `link_target` when the path is a
  symbolic link, `sparse` (`logical_size` and the `[offset, length]` of each
  stored extent; everything else reads as zeros), and `changed_while_read`
  when the file's size or times moved during the read. `created_utc` is the
  birth time, where the file system keeps one. `source` is the real path, with
  a byte that is not text as `\xFF`; `path` writes what Windows cannot store
  as `%5C` and so on;
- `links` (Linux): each symbolic link met in a folder that was taken whole,
  with where it points, its owner and its own modification time;
- `targets`: each target's outcome (`collected`, `recorded`, `partial`,
  `absent`, `failed`, `skipped`) with file and byte counts and notes.
  `recorded` means it matched secrets that are listed in `sensitive_files`
  without their contents;
- `phases` with their times, `snapshots` (volume, ID, device, created, and
  `removed`, `still present` or `not created`), free space on the output
  before and after, and `warnings`.

The final segment is not hashed in the manifest, because the manifest is
inside it. The manifest's own SHA-256 covers it: verify compares the copy
inside with the copy beside, and with a hash you give it.

## Verify

`pounce verify <collection>` and `forensicat verify <collection>` run the same
check (`forensicat_core::verify`), and pounce runs it at the end of every
collection. `--manifest-sha256 <hex>` also checks the manifest against the
hash recorded at collection time. `--identity <key file>` opens an encrypted
collection. Without it, verify compares the files with the hashes in the status
file, says that the contents were not checked, and exits 4. That is what pounce
does at the end of an encrypted run, since the host has no private key.

It reads the manifest beside the collection and then, segment by segment:
checks each segment's offset, length and SHA-256; decompresses it; reads its
tar entries; hashes every file and compares it with the manifest; and checks
that every stored file was found exactly once, that the final segment holds
exactly `collection.log` and `manifest.json`, that its manifest is
byte-identical to the one beside it, and that nothing follows the
end-of-archive marker.

Exit status: **0** intact and every file and target complete; **3** intact,
but the collector recorded partial or failed files or targets (listed under
`recorded_problems`); **2** not intact; **4** encrypted, no private key given:
every file is as it was written, and nothing more is known; **64** usage.

`parts` has the state of each part (`good`, `as_written`, `damaged`, `missing`), and
`files_affected` the files that are listed as stored and were not found whole.
A damaged segment is decompressed as far as it goes, and a file in it whose
hash is right is not affected.

Problem codes (any of them means not intact): `collection.unreadable`,
`collection.not_a_collection`, `collection.unfinished`, `manifest.missing`, `manifest.unreadable`,
`manifest.unsupported_format`, `manifest.file_name_mismatch`,
`manifest.codec_mismatch`, `manifest.hash_mismatch`, `manifest.inconsistent`,
`manifest.duplicate_path`, `manifest.copy_mismatch`, `segment.order`,
`segment.gap`, `segment.missing`, `segment.hash_mismatch`,
`segment.undecodable`, `segment.unreadable`, `segment.early_end`,
`segment.entry_count`, `part.missing`, `part.size_mismatch`,
`part.hash_mismatch`, `part.unreadable`, `part.unexpected`,
`manifest.undecryptable`, `manifest.file_hash_mismatch`, `link.mismatch`,
`file.hash_mismatch`, `file.unlisted`, `file.missing`, `final.undecodable`,
`final.unexpected_entries`, `final.no_end_marker`, `final.trailing_data`,
`visit.failed`. Recorded (not a fault of the file): `file.partial`,
`file.failed`, `target.incomplete`.

When the manifest is missing and the status file beside the collection says the
run never got to write one, verify checks the segments the status file lists
instead and reports `collection.unfinished` with how many are intact and up to
which byte (`finished_segments_intact`). The exit status is still 2.

The damage tests in `crates/forensicat-core/tests/roundtrip.rs` flip a byte,
truncate inside a data segment and inside the final segment, edit a hash in
the manifest and remove the manifest, and check each is caught.
`crates/forensicat-core/tests/output.rs` does it for parts and encryption: with
both codecs the real `age`, `zstd`, `xz` and `tar` give back every file, and
with each part removed and damaged in turn `files_affected` is exactly what did
not come out whole. `tools/collection/parts.py` works the same out on a real
collection without any Forensicat code, from what `age`, a zstd library and Python's
`tarfile` still give back, and compares.

## Reading a collection with forensicat

`forensicat timeline <name>.tar.zst --out <dir>` (any part will do, with
`--identity <key file>` when it is encrypted) verifies the collection while it
unpacks it into the output's work folder (`.forensicat-work/collection`), then
reads the unpacked folder as it would any collection folder, and removes it
at the end. Only entries verify has just hashed are written, in the same
pass, and that includes the collection log and the manifest from the final
segment, so the unpacked folder holds exactly what `tar -xf` gives, but for
what is under `12_Memory/`: images, dumps and page files are verified and not
unpacked, because nothing in forensicat reads them and they are as large as the
host's memory. The report counts them and `input.memory_not_read` in
`manifest.json` lists them. A
collection that does not verify, including one whose manifest is missing, is
not read at all: the run records `collection.not_intact` errors, lists no
sources and exits 3. Files the collector recorded as
partial or failed become `collection.file_partial` and
`collection.file_failed` warnings. The report gets a Collection section and
`manifest.json` an `input` entry of kind `forensicat_collection` with the
file's SHA-256 (or `parts`, with each one's), the manifest's SHA-256 and the
verify result. An encrypted collection without its key is refused before
anything is written (exit 64).

Every output is the same as for the folder the collection unpacks to, apart
from the manifest's `input` entry and the report's Collection section.
`tests/collection.rs` checks that for a zstd and an xz collection, for one in
parts, encrypted, and both, with identical files among them, and checks
the recorded partial and failed files, a flipped byte and a missing manifest.

## The status file

`<name>.status.json` (`forensicat.status/1`, the `Status` type) is written
atomically (a temporary file, then a rename) when the run starts, every two
seconds or so while it works, and at the end. It holds the state
(`starting`, `running`, `complete`, `complete_with_problems`, `failed`,
`interrupted`), the collector's process ID and when that process started
(`pid_start`: the system's own count, only good for comparing), the current phase and target, the file being read
during a long read, counts, the segments and `parts`
closed so far (so the part written before an interruption can still be
checked), and at the end the manifest's
SHA-256, the verify result and the exit code. `pounce status` reports a run
whose state is still `running` but whose process is gone as interrupted.

`parse` is there when the run was started with `--parse`. All of the above is
final before the parser starts, and is about the collection alone; `parse` says
what became of the timeline:

| Field | Meaning |
|---|---|
| `state` | `waiting` (the collection is not finished), `running`, `complete`, `complete_with_problems` (the parser's exit status 3), `failed`, `interrupted` or `not_run` |
| `parser`, `version`, `sha256` | The program that was run |
| `pid`, `pid_start` | Its process, as for the collector's own |
| `started_utc`, `finished_utc`, `exit_code` | When it ran, and its own exit status |
| `output` | The folder it writes to; absent when there is none, or none any more |
| `said` | The last line it printed; the log has the last ten |
| `error` | Why there is no timeline |

`upload` is there when the run was started with `--upload`, or `pounce send` was
used ([upload.md](upload.md)). It says nothing about whether the collection is good:

| Field | Meaning |
|---|---|
| `state` | `waiting`, `running`, `complete`, `failed`, `interrupted` or `not_run` |
| `service`, `to` | Where to, without what is secret in the link |
| `files` | Of each file: `file_name`, `size`, `sha256`, `sent` (the bytes the service has confirmed), `complete`, `confirmed_by`, `finished_utc`, and `object`, a hash of its address, by which `pounce send` knows whether a new link is for the same place |
| `pid`, `pid_start` | The process of `pounce send`, when that sends |
| `started_utc`, `finished_utc` | When it was sent |
| `trouble` | What the last try failed with, while it goes on trying |
| `error` | Why not everything was sent |

`made` lists what the run makes on the host and has to remove: a `snapshot`
(`volume`, `id`, and in `before` the IDs of those that were there already) or a
memory `driver` (`service`, `file`), each with `since_utc` and its `state`:
`making` (asked for, not known to be there), `present` or `removed`. It is
written before the thing is made and after every change, and `pounce cleanup`
goes by it.
