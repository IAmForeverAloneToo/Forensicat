# systemd journals

systemd's logging daemon, `systemd-journald`, writes binary journal files under
`/var/log/journal/<machine id>/` (kept) or `/run/log/journal/<machine id>/` (lost at reboot). On
distributions that install no syslog daemon by default, [Debian
12](https://www.debian.org/releases/bookworm/amd64/release-notes/ch-information.en.html#changes-to-system-logging)
and [Amazon Linux 2023](https://docs.aws.amazon.com/linux/al2023/ug/journald.html) among them,
they are the only system log. Forensicat reads every entry of a journal file into the timeline with every
field it carries, including files that were compressed, rotated, still open when they were copied,
abandoned after a crash (`*.journal~`), or damaged. The samples are listed in
[samples.md](samples.md#systemd-journal-samples); how the reader was checked is [below](#verification).

## The decoder

The reader is Forensicat's own (`src/journal/`), written from systemd's documentation of the format and
its source. The crates that exist were compared on 2026-12-23:

| Candidate | Verdict |
|---|---|
| [`sootmark-journal`](https://crates.io/crates/sootmark-journal) 0.1.0 (MIT OR Apache-2.0) | Reads every version of the format, but no XZ payloads, does not check the stored hashes, reports problems as text only, and keeps every decoded entry in memory with no overall limit. Used as a second reference in the tests (a development dependency, not in `forensicat.exe`) |
| [`systemd-journal-sdk`](https://crates.io/crates/systemd-journal-sdk) 0.11.0 | GPL-3.0-or-later. Forensicat had no license yet when this was decided, and the GPL would have settled it; under AGPL-3.0 it could be used. It checks the stored hashes in a separate pass over the file, which ends at the first one that does not match |
| [`qjournal`](https://crates.io/crates/qjournal) 0.3.1 | LGPL-2.1-or-later, set aside for the same reason, and usable now. It checks the hashes the same way, in a separate pass that ends at the first mismatch |
| [`sdjournal`](https://crates.io/crates/sdjournal) 0.1.27 | Needs Rust 1.100.1; this repository builds with 1.97.0 |
| [`systemd-journal-reader`](https://crates.io/crates/systemd-journal-reader) 0.1.1 | Zstandard payloads only |
| [`journald-binary`](https://crates.io/crates/journald-binary) 0.2.0, `journald-carver` | Skeletons, no entry decoding |
| Plaso 20261027 | Python; the reference this reader is compared with |

None of them says, while reading, which entries hold a changed field and goes on with the rest. The
format makes that possible and an investigation needs it. Compressed payloads are decompressed with `zstd` and `liblzma`, which Forensicat already ships for
collections, and an LZ4 block decoder of about fifty lines with every read and write checked.

## The format

Sources: [Journal File Format](https://systemd.io/JOURNAL_FILE_FORMAT/), and systemd's
[journal-def.h](https://github.com/systemd/systemd/blob/a5a28b920e9e90a463558b181ea090a183fe316d/src/libsystemd/sd-journal/journal-def.h),
[journal-file.c](https://github.com/systemd/systemd/blob/a5a28b920e9e90a463558b181ea090a183fe316d/src/libsystemd/sd-journal/journal-file.c),
[lookup3.c](https://github.com/systemd/systemd/blob/a5a28b920e9e90a463558b181ea090a183fe316d/src/libsystemd/sd-journal/lookup3.c)
and [compress.c](https://github.com/systemd/systemd/blob/a5a28b920e9e90a463558b181ea090a183fe316d/src/basic/compress.c).

- **Header.** Signature `LPKSHHRH`, compatible and incompatible flags, the state (offline, online,
  archived), file, machine and sequence number IDs, counts and offsets. Older systemd versions wrote
  a shorter one; everything after the first 208 bytes is read only if the header's own size covers it.
- **Objects.** After the header, everything is an object on an 8 byte boundary with its type, flags
  and size: DATA (one `NAME=value`, shared by every entry that carries it), FIELD, ENTRY, ENTRY_ARRAY,
  the two hash tables and the sealing TAG.
- **Entries.** An ENTRY holds the sequence number, the wall clock and monotonic times, the boot ID, a
  hash over its fields, and the offsets of its DATA objects. The compact form (systemd 252 and
  later) uses 32 bit offsets.
- **Order.** ENTRY_ARRAY objects form a chain that lists the entries in the order they were written.
- **Compression.** Each DATA payload is compressed on its own, with XZ, LZ4 or Zstandard, when that
  makes it smaller.

A file is read as a journal when it starts with the signature. A file that does not, but is named the
way journald names its files (`system.journal`, `user-1000@...journal~`, or any `*.journal` in a
folder named after a machine ID), is reported as `journal.not_a_journal`. Other programs use the
`.journal` ending for other things, and those files stay `unsupported`.

## What is read

Every entry becomes one event with `source.artifact` `systemd_journal`, at the wall clock time journald gave
it (journalctl's `__REALTIME_TIMESTAMP`, microseconds, UTC):

| Key | Content |
|---|---|
| `kind` | `entry` |
| `seqnum`, `realtime_us`, `monotonic_us`, `boot_id` | as stored |
| `boottime_us` | the time since boot including suspend, in the files that record it |
| `xor_hash` | the entry's own hash, as journalctl shows it at the end of `__CURSOR` |
| `linked` | `false` when the entry chain does not lead to the entry (see below) |
| `source_time` | `_SOURCE_REALTIME_TIMESTAMP` as UTC, the time the sender gave the message, when it has one |
| `parsed` | what the message says, for the programs [linux-logs.md](linux-logs.md) lists: a login, a `sudo` command, a cron job, an account or crontab change, a firewall packet. The same `action` and fields as for a syslog line |
| `fields` | every field by name, in the order stored; a name given more than once is a list |
| `undecoded` | fields that could not be read, with the reason and offset |

`parsed` goes by `SYSLOG_IDENTIFIER`, or `_COMM` without one, and by the first `MESSAGE`. Any user can
write a message under any identifier. The fields whose name starts with an underscore are the ones journald
adds itself and a sender [cannot alter](https://www.freedesktop.org/software/systemd/man/latest/systemd.journal-fields.html),
so the pivot rows for journal entries show `_UID` and `_EXE` (for firewall packets `_TRANSPORT`) beside the message: an
"Accepted publickey" from `_UID` 1000 did not come from the system's sshd.

`locator` gives the entry's `file_offset`, `seqnum` and position (`item`).

A value is a string. One that is not valid UTF-8 is `{"escaped": ..., "hex": ...}`, so no byte is lost.
A value over 64 KiB (the length at which journalctl also cuts by default) keeps its first 64 KiB,
with `truncated`, the full `size` and the `sha256` of the whole value. An event holds at most 16 MiB of
values; past that a value is given by its size and offset only.

`manifest.json` has, for each file, the machine, file and sequence number IDs, the state and flags, the
number of entries in the header and read, the objects by type, the fields by compression, how many
hashes were checked and how many did not match, and every boot with its first and last entry.
`report.md` has a table of the same.

## Unclosed, rotated and damaged files

- **Open files.** The state `online` means that journald had the file open when it was copied, or
  stopped without closing it. They are read like any other: every entry that is complete is kept.
- **Entries nothing points to.** After following the chain, Forensicat walks the whole file object by
  object. An entry found only that way is kept and marked `linked: false`, and the file gets one
  `journal.entries_recovered` warning. journalctl does not show such entries. When anything in the
  file is damaged, every offset is tried as well, because an object whose size was changed hides the
  ones behind it; there only an entry whose every field can be found counts.
- **A broken chain or a damaged object** costs only what it covers. The walk finds the next valid
  object and continues; each gap is a `journal.object_damaged` error with its offset.
- **Changed bytes.** journald stores a hash with every field and one over every entry's fields.
  Forensicat recomputes both. A field that no longer matches is reported as `journal.field_hash_mismatch`,
  an entry as `journal.entry_hash_mismatch`, with the offset. The event is kept.
- **Fields that journalctl hides.** Each field's object also holds links to other objects, which no hash
  covers. When one of them cannot be right, journalctl leaves the field out of the entry without a
  word. Forensicat keeps the value, notes it on the event and reports `journal.field_links_damaged`.
- **What the hashes do not cover.** An entry's sequence number, times and boot ID are in no hash, so
  a changed time cannot be detected from the entry alone. Forensicat checks the two parts that something
  else in the file repeats: the boot ID against the `_BOOT_ID` field, and the sequence number against
  its neighbours (`journal.entry_inconsistent`).
- **Seals.** A sealed file (Forward Secure Sealing) is read, and its flag is in the manifest, but the
  seals are not verified: that needs the verification key, which is not kept on the machine.
  `journalctl --verify --verify-key=...` does it.

| Code | Severity | Meaning |
|---|---|---|
| `journal.not_a_journal`, `journal.too_large` | error | not read: no usable header, or over 4 GiB |
| `journal.unknown_flags` | error | written by a newer version, read as far as possible |
| `journal.unknown_state` | warning | the header's state byte has no defined meaning |
| `journal.truncated` | error | the file ends before its header says it does |
| `journal.object_damaged`, `journal.entry_array_broken` | error | a stretch of the file, or the chain, is unusable from an offset on |
| `journal.entry_unreadable`, `journal.field_unreadable` | error | one entry or one field is lost |
| `journal.field_hash_mismatch`, `journal.entry_hash_mismatch`, `journal.entry_inconsistent` | error | changed after it was written |
| `journal.field_links_damaged` | warning | a field that journalctl leaves out because its object's links are damaged; kept here |
| `journal.entry_too_many_fields` | error | more than 16,384 fields in one entry; the rest are not read |
| `journal.entry_count` | error or warning | fewer entries than the header counts (error), or more (warning) |
| `journal.entries_recovered`, `journal.unreferenced_fields` | warning | entries outside the chain; field values that no entry points to |
| `journal.more_problems` | warning | how many further lines of a code were left out after 100 |

## Limits

- A file is at most 4 GiB, the most that systemd lets a compact file grow to. It is read into memory
  within the same budget as registry hives.
- One file may decompress to 2 GiB, or 32 times its size if that is more, so that a small hostile file
  cannot fill the memory. One value may be 768 MiB, systemd's own limit.
- Entries are not translated: message catalogue texts (`MESSAGE_ID`) are not looked up. What a message
  means is decoded for the programs [linux-logs.md](linux-logs.md) lists and no others.
- Journals exported as text (`journalctl -o export` or `-o json`) are not read.

## Verification

Run locally on Linux on 2026-12-23 and by `.github/workflows/journal.yml` on every change.

| Check | Result |
|---|---|
| 24 public journals against journalctl 255: every entry, field, value, time, ID and hash | 15,348 entries and 307,138 fields equal. journalctl refuses four damaged files that Forensicat reads in part |
| The same files against Plaso 20261027, one Plaso run per file | 15,359 entries, 10,898 source times and 471,100 attributes equal, none different. Only in Forensicat: 27 recovered entries, and 5 with a field that cannot be decoded |
| The same files against `sootmark-journal` (`tests/journal_samples.rs`) | every entry it reads is equal |
| 72 journals written by Debian 12 (sealed), Ubuntu 22.04, Amazon Linux 2023, Rocky Linux 8, CentOS 7 and Fedora in containers (`tools/journal-eval/make_journals.sh`): rotated, still open, and set aside after journald was killed | 2,314 entries and 46,910 fields equal to what each system's own journalctl exported. Plaso reads the same 2,314 entries, 2,256 source times and 76,836 attributes |
| 210 damaged copies of those: flipped bytes, zeroed blocks, cut ends, broken chains (`tools/journal-eval/damage.py`) | all 9,250 entries that the damage did not reach are read unchanged; all 1,341 with changed fields are flagged; 1,230 are lost. The same check on 14,280 further copies, each damaged at random in its own way, found nothing that was lost or changed without a word |
| 620 files of systemd's own fuzzing corpus | no crash, and every run ends within the limits |
| 400,000 entries in 6 files (202 MiB) | all 4,000,000 fields equal to journalctl's; the same output with 1 and 4 workers. On 4 cores the whole run, exports and pivots included, took 31 seconds and 603 MiB. One of the files (31,800 entries) took 3.1 seconds, and Plaso's `log2timeline` alone 32 seconds on the same file. The workflow does this with 100,000 entries |
| `tools/verify_output.py` | every event read again from its own offset in the file by separate code |

Of the damaged entries, 8 more had only a time, sequence number or boot ID changed, which the hashes
do not cover, as said above: 5 were flagged by the two cross-checks and 3 were not noticed.

The journals written in the containers contain only what the script logs. They are made again on each
run and are not kept.

**A Plaso problem to know about.** Plaso 20261027 remembers that it has read a compact file and does not
forget it (`_is_compact` in `plaso/parsers/systemd_journal.py`), so a regular journal read after a
compact one in the same run gives no events. `tools/journal-eval/run_plaso.sh` therefore starts Plaso once for each
file.
