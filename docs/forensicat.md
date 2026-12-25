# forensicat: the parser

`forensicat` reads what was collected from a Windows or Linux computer and writes one timeline, a report and a list of
problems. It never collects evidence, never reads the logs, disks or shadow copies of the computer it runs on, never uses the network and changes nothing in
its input. It is one program, for Windows x64 and for Linux; which system it runs on makes no difference to the output.

New to it? Start with the quick start for [Windows](quick-start-windows.md) or [Linux](quick-start-linux.md). What each kind of
evidence says is in [artifacts](artifacts/README.md).

## Input

| Input | More |
|---|---|
| A pounce collection (`.tar.zst` or `.tar.xz`, in one file or in parts, encrypted or not) | It is checked against its manifest first; one that does not verify is not read. [collection-format.md](collection-format.md) |
| A folder of collected files | Any layout: files are recognised by content, some also by name |
| A ZIP of such a folder | Read in place, with the same output as for the folder. [zip-input.md](zip-input.md) |
| A disk image: E01, raw, split raw, VHD, VHDX, VMDK | Every NTFS, FAT and exFAT volume and its shadow copies, each as evidence of its own (`p2/...`, `p2-vss1/...`). By default only the files pounce would collect and those Forensicat decodes. [disk-images.md](disk-images.md) |

A file it does not know is reported as `unsupported`, so that nothing is left out silently.

## Usage

```text
forensicat timeline <input-directory | collection.zip | disk image | pounce collection> --out <output-directory> [options]

  --out <dir>                  output directory (required; must not exist yet or be empty)
  --workers <n>                threads that decode files, write the exports and
                               build the pivots (default: CPU count, max 16)
  --evidence-instance <label>  label stored on every event and error
                               (default: the input directory's name, or the ZIP's or
                               image's name without its extension)
  --sort-memory-mb <n>         memory for sorting before spilling to disk (default 256)
  --no-l2tcsv                  do not write timeline.l2t.csv
  --bodyfile                   also write timeline.body (TSK body file, UTC)
  --image-files <artifacts|all> from a disk image, read the files pounce would collect and
                               those Forensicat decodes (default), or every allocated file
  --identity <key-file>        the private key that opens an encrypted pounce collection (repeatable)
  --no-vss                     from a disk image, do not read Volume Shadow Copies
  --sigma <file-or-directory>  run the Sigma rules there over the event log records
                               (repeatable); writes sigma/hits.jsonl and sigma/rules.jsonl
  -h, --help / -V, --version
```

Forensicat refuses (exit 64, nothing written) when the output directory is inside the input or the
other way round, when the output directory is not empty, and when the input is a live system
location: the Windows directory (`%SystemRoot%`, which holds the live logs and hives), a drive
root, a shadow-copy or device path, or the user profile root. On Linux and macOS it refuses `/`,
`/proc`, `/sys` and `/dev`. A pounce collection is a copy and is read wherever it lies, but for a
shadow copy. Symbolic links and other special files are recorded as `excluded` and
never followed.

### Exit status

| Status | Meaning |
|---:|---|
| 0 | Complete. Every file was decoded or classified without errors. |
| 3 | Complete, and the outputs are valid, but at least one input file failed or was only partly decoded, a directory could not be read, or a ZIP input had members that could not be read or were refused (unsafe or duplicate names), or could not be read at all, or a `--sigma` rule document is not valid Sigma. See `errors.jsonl`, `report.md` and `sigma/rules.jsonl`. |
| 2 | Failed. The outputs are not usable; `manifest.json` says `"status": "failed"` when it could be written. |
| 64 | Usage error or refused location. Nothing was written. |

## Checking a collection

```text
forensicat verify <pounce collection> [--manifest-sha256 <hex>] [--identity <key-file>]
```

It compares every file of the collection with the manifest and prints the result as JSON, the same as `pounce verify`: exit
status 0 when it is intact, 3 when it is intact but the collector recorded files as partial or failed, 2 when it is not
intact, and 4 when it is encrypted and no key was given. `--manifest-sha256` also compares the manifest with a hash you wrote
down at the time of collection.

## Outputs

Every file is written to a temporary name, flushed to disk and then renamed, and
`manifest.json` is written last. Before the manifest is written, Forensicat reads `timeline.jsonl`,
`errors.jsonl` and the exports back from disk and reconciles every file's counts; a mismatch fails
the run.

- **`timeline.jsonl`**: one event per line (schema `forensicat.timeline.event/1`), sorted by time, with
  events whose time is missing or invalid last, then by file and record offset.
- **`errors.jsonl`**: one problem per line (schema `forensicat.error/1`), with `severity` `error` or
  `warning`, a stable `code` such as `evtx.chunk_unreadable`, a message, and where it happened.
- **`timeline.l2t.csv`** (default; `--no-l2tcsv` turns it off): the timeline in Plaso's 17-field
  `l2tcsv` CSV, in UTC, for CSV timeline viewers. **`timeline.body`** (with `--bodyfile`): a
  Sleuth Kit body file for `mactime`, in UTC seconds. Both are derived from `timeline.jsonl`, keep
  each event's source ID, relative path and locator, and hold whole seconds only (the full time is
  kept in each row). Events without a valid time are never written as dates. See
  [exports.md](exports.md) for the formats, what they force, and how they were checked
  against Plaso and `mactime`.
- **`report.md`**: coverage by disposition, every file with its counts and time range, every
  error, and the scope and limits of the run.
- **`manifest.json`**: tool and decoder versions, totals, and every input file with its source ID,
  size, SHA-256, disposition, counts and first and last event times (for registry files also the
  base block, dirty state and log replay). `time_zone` holds the evidence instance's time-zone
  settings derived from collected SYSTEM hives (`derived`, `conflicting`, `incomplete` or
  `not_found`), with the hive, control set and raw values each came from. Everything that changes from
  one run to another (start and finish time, worker count, arguments, working directory, host)
  is under the `run` key; the rest is identical across runs, machines, working directories and
  worker counts.

### Analyst pivots

Each run also writes `pivots/execution.jsonl`, `logon.jsonl`, `persistence.jsonl`,
`lateral_movement.jsonl`, `powershell.jsonl` and `network.jsonl`: filtered views of the timeline,
one row per matching event, each with the timeline line it came from (number and SHA-256), its
source ID, path and locator, the rules that matched and their chosen fields. `report.md` gets a
summary and `manifest.json` the counts per rule and source. The rows are leads for an analyst,
not detections. Every rule, its public sources and the evidence it was tested on are in
[pivots.md](pivots.md).

### Programs that ran

`programs/programs.jsonl` and `programs/programs.csv` have one row for each program that the input shows ran,
with every sign of it from every source: process creation events, Prefetch, UserAssist, BAM, SRUM, crash
reports, process lists, Linux audit, journal and more. A run that several sources recorded is counted once, and
so is a record that a snapshot or backup holds again. Each value refers to the timeline line it came from
([programs.md](programs.md)).

### Live data

A pounce collection holds lists of what was running: processes, sockets, services, loaded drivers, WMI
subscriptions and more. Every record is on the timeline, and `live/processes.jsonl` has a line for each
running process with the records that belong to it: its creation event and sign-in, its Prefetch file,
its SRUM rows and its Amcache entry, or on Linux its audit, journal and syslog lines. A process is its ID
and its start time, so what an earlier process with the same ID left behind is counted but not joined
([live-data.md](live-data.md)).

### Sigma rules

With `--sigma <rules>` (a rule file or directory, repeatable), Forensicat runs the user's Sigma rules over
the event log records of the timeline, offline. `sigma/hits.jsonl` has one row per rule and
matching event, with the timeline line it came from (number and SHA-256), its source and locator;
`sigma/rules.jsonl` lists every rule document as `evaluated`, `unsupported` (with the reason),
`invalid` or `not_applicable`, with its hits and candidate events. Log sources and field names
follow SigmaHQ's pySigma pipelines (Sysmon, and Security 4688 and 4689 for process rules). The
hits were compared with Zircolite, Chainsaw and Hayabusa on SigmaHQ's rules and 278 public attack
logs; every difference is explained in [sigma.md](sigma.md).

### Identity and location of every event and error

Every event and error carries `source.source_id`, `source.relative_path` (with `/` separators),
`source.evidence_instance` and `source.artifact` (`evtx`, `mft`, `usn`, `ntfs_index`, `ntfs_log`, `registry_hive`, `prefetch`, `lnk`, `jump_list`, `recycle_bin`, `pca`, `setupapi`, `firewall_log`, `powershell_transcript`, `defender_detection`, `systemd_journal`, `live_data` and the others named in [exports.md](exports.md)). The source ID is `forensicat-src-` followed by 16 hex
digits of SHA-256 over the relative path and the file's SHA-256, so it is stable across runs and
machines and changes when the content does. EVTX events carry `locator.chunk_number`,
`locator.file_offset` (the byte offset of the record in the file) and `locator.record_number`;
`$MFT` events carry `locator.file_offset`, `locator.mft_entry` and `locator.mft_sequence` (the
file's base record reference). USN events carry `locator.file_offset` and `locator.usn` (the
record's USN), `$LogFile` events `locator.file_offset` and `locator.lsn`, and folder index entries
`locator.file_offset`, or `folder_entry` and `index_offset` when read from a disk image. Registry events carry `locator.file_offset` and `cell_offset` of the key and
`image` (`primary`, or `recovered` after log replay). Prefetch, LNK, jump list and Recycle Bin
events carry `locator.item` (the event's position in its file) and, where the record has one,
`file_offset`, a DestList entry number or a custom jump list category and link index. The text logs
carry `locator.line` and the line's `file_offset`, Defender events the offset, set and value
number of the value the time came from, and systemd journal entries their `file_offset` and `seqnum`. Live data has the record's `line` and `item`. Errors carry whatever part of that is known.

### Times

For EVTX, `time` comes from `System/TimeCreated/@SystemTime` and `written_time` from the record
header. For `$MFT`, each event is one distinct time of a `$STANDARD_INFORMATION` or `$FILE_NAME`
attribute, with MACB flags ([mft.md](mft.md)).
Both keep the full 100 ns FILETIME precision, as text (`2019-03-08T20:26:17.2354058Z`, always
UTC) and as the raw FILETIME integer. `status` is `valid`, `missing` (no such field) or `invalid`
(present but not a usable time; a zero FILETIME counts as invalid, with `reason: "unset"`), so a
missing time is never shown as a real one. For USN records, `time` is the record's
TimeStamp, with the same statuses (V4 range records have no time and are `missing`); FILETIMEs
that are zero, negative or past the year 9999 are `invalid` and keep the raw value. A time a log
wrote in local time is converted to UTC with the collection's SYSTEM hive zone and keeps `raw` and
`local` (wall clock, UTC offset, daylight saving, zone name); with no zone to use it has status
`local` and is left out of the UTC exports ([text-logs.md](text-logs.md#local-times)).
The analysis host's time zone is never used.

### File dispositions

| Disposition | Meaning |
|---|---|
| `parsed_with_events` | Decoded without errors, events written. |
| `parsed_no_events` | Decoded without errors, no records in it (for `$MFT`: no `$SI` or `$FN` attribute; registry transaction logs add no events of their own). |
| `partial` | Decoded, events written, but some chunks or records could not be read (see errors). |
| `failed` | Recognised as one of the decoded artifact types, but nothing could be decoded (for a registry transaction log: its base block is invalid). In a ZIP input also a member that is encrypted, uses a compression method other than Stored, Deflate or Deflate64, or cannot be decompressed. |
| `unsupported` | Not an artifact type this version decodes; an old-format (Windows XP to 8.0) or orphan registry transaction log; or a file named like a Prefetch, jump list, Recycle Bin or PCA file whose content is not that format (the reason says which). |
| `excluded` | Symbolic link or special file; not read. Also a file whose name ends `.PARTIAL-DO-NOT-USE`, the mark a collector gives a copy that failed part-way: it is hashed but not decoded, because its signature may be intact while its contents are cut short, and a warning `input.partial_copy_excluded` in `errors.jsonl` names it. In a ZIP input also a member whose name is not a safe relative path (`..`, absolute, drive letter) or repeats another member's path. |
| `not_run` | Not processed because the run stopped early. |

### Event log fields

`event` holds the `System` fields (`provider`, `event_id`, `level`, `channel`, `computer`,
`event_record_id`, ...), `payload` (every `EventData`/`UserData` value in order, as
`{path, name, value}`, so repeated and unnamed values are kept), and `elements`, the whole event
XML as `[path, {attributes}, text]` triples. `notes` lists anything Forensicat noticed about the record,
such as a chunk checksum mismatch.

## Working with the timeline

`timeline.jsonl` is the full result: one JSON object per line. The pages in [artifacts](artifacts/README.md) have commands
for each kind of evidence, and [exports.md](exports.md) says how to open the CSV form in a timeline viewer.
