# Verification of `forensicat timeline` (EVTX and `$MFT`)

The EVTX slice is first; [the `$MFT` input](#mft) follows.

The development runs and the numbered CI runs below predate the rename to Forensicat: the program
was then called `wlp`, and its files `wlp.exe` and `wlp-gnu.exe`.

Registry hives, transaction-log replay and the evidence time zone are verified in
[registry.md](registry.md#verification). The l2tcsv and body file exports are verified in
[exports.md](exports.md#verification).

The analyst pivots are verified in [pivots.md](pivots.md#verification) (method) and
[below](#pivots) (results).

This records what was checked, the commands, the results, and what is not verified. Everything
under "Run on Linux" was run on Linux x86_64 with Rust 1.97.0 during development. The CI workflow
(`.github/workflows/ci.yml`) repeats it on every pull request, and adds the native Windows run;
[how it is laid out](#ci-layout) is at the end.

## Run on Linux

| Check | Command | Result |
|---|---|---|
| Format, lint | `cargo fmt --check`, `cargo clippy --all-targets --release` | clean, no warnings (CI uses `-D warnings`) |
| Unit and CLI tests | `cargo test --release` | 20 unit, 7 CLI and 5 `$MFT` tests pass |
| Samples fetched and pinned | `scripts/fetch-samples.sh .samples` | 68 files (45 EVTX-related, 23 `$MFT`-related), every SHA-256 matches `tests/fixtures/samples.lock` |
| Sample tests | `FORENSICAT_SAMPLES=.samples cargo test --release -- --include-ignored` | 3 sample tests and 1 sample unit test pass |
| Full run | `forensicat timeline .samples --out out --evidence-instance public-samples` | exit 3; 68 files, 166,444 events (109,151 EVTX, 57,293 `$MFT`), 18 error lines, 18 warning lines (the 18th is the `$MFT` fixup warning below) |
| Independent output check | `python3 -I tools/verify_output.py out .samples` | ok, 0 problems |
| Record-by-record comparison with python-evtx | `python3 -I tools/decoder-eval/fixture_check.py .samples out refcache tests/fixtures/expected-differences.json` | 0 unexplained differences; counts equal the expected file |
| Comparison with Windows' own rendering | `python3 -I tools/decoder-eval/windows_check.py out .samples tests/fixtures/windows-rendering-expected.json` | 0 unexplained differences in 785 records |
| Bounded memory | `python3 -I tools/peak_rss.py 64 -- forensicat timeline big --out o --sort-memory-mb 8` | 186,093 events, 577 MB timeline, peak RSS 15.8 MiB; 184.7 MiB with the default 256 MiB budget; both outputs identical |
| Windows x64 cross-build | `cargo build --release --target x86_64-pc-windows-gnu` | 1.9 MB PE32+ console executable; imports only KERNEL32, ntdll, msvcrt, bcryptprimitives and api-ms-win-core-synch-l1-2-0; `tools/check_pe_imports.py` fails CI on any other DLL, for this binary and the native MSVC `forensicat.exe` |

### What the sample tests check

`tests/samples.rs`:

- **Mixed tree.** Three healthy logs, three damaged logs made from one of them (truncated in the
  middle of a chunk, a chunk magic overwritten, record bytes overwritten), the public
  `sample_with_a_bad_chunk_magic.evtx` and an unsupported text file, in one input tree. Every healthy file is `parsed_with_events` with its
  exact event count (2,261, 1,601 and 6,419), and its events are byte-identical to a run on that
  file alone. Every damaged file is `partial` or `failed` with located errors (chunk number and
  file offset). The unsupported file is `unsupported`. The input tree's hashes and modification
  times are unchanged afterwards.
- **Determinism.** Outputs are identical with 1, 3, 4 and 8 workers, with a 1 MiB sort budget
  (forcing many spill files and a multi-pass merge), from a different working directory, and
  with relative and absolute paths, except for the manifest's documented `run` key.
- **Write failure.** A file-size limit (`ulimit -f`) makes writing `timeline.jsonl` fail: the
  exit status is 2, stderr says FAILED and never "complete", and no `timeline.jsonl` appears.

`tests/cli.rs` covers unsupported, empty, garbage and wrong-magic inputs, an empty input
directory, refusing a non-empty output directory and overlapping input and output, an output path
under a regular file (exit 2), usage errors (exit 64, nothing written), symbolic links (excluded,
not followed), and a write failure of `errors.jsonl`.

### Reconciled counts against python-evtx

43 EVTX files (the other 2 pinned files are not EVTX and are `unsupported`).

| | Records |
|---|---:|
| python-evtx reference records (`--include-inactive`) | 107,497 |
| Forensicat events | 109,151 |
| Reference records matched by Forensicat | 107,497 |
| Reference records Forensicat does not have | 0 |
| Forensicat events python-evtx does not have | 1,654 |

The 1,654 Forensicat-only events:

- **1,488 records that python-evtx fails on**: its error output names each one. 1,454 of them
  are every record of 5 files it cannot read at all (`Archive-ForwardedEvents-test.evtx` 653, the
  two CAPI2 logs 459 and 340, `MSExchange_Management_wec.evtx` 1, `issue_201.evtx` 1; the Go
  decoder produced the same record counts). 28 are records of `types.evtx` with non-ASCII or
  unpaired-surrogate strings, which the Windows comparison covers instead. The other 6 are single
  records in `dns_log_malformed.evtx` (4), `issue_43.evtx` (1) and
  `Microsoft-Windows-LanguagePackSetup%4Operational.evtx` (1).
- **166 records python-evtx does not list at all**: 21 in
  `2-vss_0-...-TerminalServices-RemoteConnectionManager%4Operational.evtx`, 114 in
  `sample-with-zero-data-size-event.evtx` and 31 in `sample_with_a_bad_chunk_magic.evtx`. No
  second decoder confirms their content. `verify_output.py` confirms that each one's locator
  points at a whole record in the file (record magic, size copy, record number and header
  FILETIME equal the event's).

Every field difference in matched records is in a named category in
`tests/fixtures/expected-differences.json`, and every category is either the same value printed
differently or a python-evtx defect proven against the raw bytes or against Windows. The largest
are hex width (78,733 values), CRLF turned into LF by the reference's XML parser (7,182),
python-evtx's string-array rendering (3,585 records, every raw array found intact in Forensicat), BOOL
case (3,591), time printed at microsecond precision (1,794) and base64 versus hex (1,669). The
check fails on any change in these counts, in either direction.

### Errors and warnings in the full run

| Code | Severity | Files | Lines | Cause |
|---|---|---|---:|---|
| `evtx.chunk_unreadable` | error | `sysmon.evtx`, `sample_with_a_bad_chunk_magic.evtx` | 10 | 64 KiB chunk slots without a chunk header: 8 slots of non-chunk data at the end of `sysmon.evtx` (python-evtx also fails on them), and the 2 deliberately broken chunks |
| `evtx.record_unreadable` | error | 4 files | 8 | records whose BinXML the decoder rejects; each with chunk and record number |
| `evtx.chunk_checksum_mismatch` | warning | 8 files | 12 | records are still decoded and carry a note |
| `evtx.record_size_copy_mismatch` | warning | 3 files | 5 | the trailing size copy of a record is not its size (0 in these samples); the event carries a note |

## Not verified, or verified only in CI

- **Windows execution: verified in CI, not on a real incident machine.** CI run
  [48255410966](https://github.com/IAmForeverAloneToo/Forensicat/actions/runs/48255410966)
  ran natively on GitHub's `windows-2025` image (Rust 1.97.0, x86_64-pc-windows-msvc):
  - 14 unit, 5 CLI and 2 sample tests passed. The 3 Unix-only tests (symbolic links and the two
    `ulimit` write-failure tests) do not run on Windows. Write failures on Windows are now covered
    by the [disk-full test](#disk-full) on a real NTFS volume.
  - `forensicat.exe` (MSVC, static CRT) on all 45 samples: exit 3, 109,151 events, 18 error and 17
    warning lines; the independent output check and the Windows-rendering comparison passed.
  - Its `timeline.jsonl`, `errors.jsonl` and `report.md` are byte-identical to the Linux run's, and
    `manifest.json` is equal apart from the `run` key.
  - The Linux-cross-built `forensicat-gnu.exe` ran natively and produced byte-identical outputs.
  - `forensicat.exe timeline C:\Windows\System32\winevt\Logs` was refused with exit 64 and wrote nothing.
- **The 166 records no second decoder reads** are checked for location and header only.
- **Very large inputs.** Memory was measured on 3 × 30 MB logs. Sorting spills to disk, so
  memory should not grow with input size, but nothing over about 100 MB of input was run.
- **Long paths and non-Unicode names on Windows.** Discovery records non-Unicode names with
  replacement characters (`path_not_unicode` in the manifest); this was not exercised on Windows.
- **Windows 11 on x64.** No GitHub-hosted runner offers Windows 10 or 11 x64 for this repository.
  The release packages are smoke-tested on Windows Server 2025 and 2022 (x64) and on Windows 11 ARM64,
  where `forensicat.exe` and `pounce.exe` run under x64 emulation ([release.md](release.md#how-the-release-is-checked)).
  The 0.1.0 zip was also run by hand on a Windows 10 Pro 22H2 x64 PC, with matching output
  hashes ([release.md](release.md#checked-on-a-windows-10-pc)); Windows 11 on x64 hardware has not
  been run.
- **Private or customer evidence.** None was used, by design.

<a id="disk-full"></a>
## Disk full: write and finalization failures (Linux and native Windows)

`tests/disk_full.rs` runs Forensicat with its output directory on a dedicated small volume, a 64 MiB NTFS
VHDX attached with `diskpart` on Windows and a 64 MiB tmpfs on Linux (`FORENSICAT_SMALL_VOLUME`). A filler
file leaves a chosen number of bytes free, and Forensicat runs out of space for real (`ERROR_DISK_FULL`,
os error 112, or `ENOSPC`); nothing is injected. The test bisects the free space until it has a
run that fails in each write phase, in the order Forensicat writes:

| Phase | Input that reaches it |
|---|---|
| before any output (sort spill files while decoding, or the output directory itself) | any input with 0 bytes free; the attack samples with `--sort-memory-mb 1` |
| `timeline.jsonl` | synthetic `$MFT` |
| `errors.jsonl` | 4,000 damaged logs and no events |
| `timeline.l2t.csv`, `timeline.body` | synthetic `$MFT` (its export rows outweigh its timeline lines) |
| `pivots/*.jsonl` | the pinned attack samples and two synthetic `$MFT`s |
| `programs/programs.jsonl`, `programs/programs.csv`, and the work files they are made from | the same |
| `report.md`, `manifest.json` (finalization) | synthetic `$MFT` |
| complete | every input, with enough space |

Forensicat's disk use peaks while the sorted runs are merged into `timeline.jsonl` (both are on disk) and
drops when the runs are deleted, so a fixed free-space budget can only stop a later phase whose
output outgrows that peak; hence one input shaped for each phase. Small files are written from a
1 MiB buffer when they are finished, which is why the errors input needs 1.5 MB of error lines.

Every failed run must exit 2, print `forensicat: FAILED: <file>: <disk-full error>` and "must not be used
as a result", never print `complete`, write nothing to stdout, leave the file it failed on absent
under its final name, leave the earlier outputs complete and byte-identical to a complete run's,
leave no later output, and, where a `manifest.json` exists, give `"status": "failed"` with the same
failure text. Inputs are unchanged afterwards. A phase with no failing run fails the test, so it
cannot pass by skipping one.

Run on Linux during development (64 MiB tmpfs): 26 runs; every phase above reached, all checks
passed. Natively on Windows (GitHub `windows-2025`, 64 MiB NTFS VHDX, 4 KiB clusters), run
[48465072904](https://github.com/IAmForeverAloneToo/Forensicat/actions/runs/48465072904):
25 runs; every phase reached, each failure reported as `There is not enough space on the disk.
(os error 112)`, all checks passed. CI runs it in the `linux-tests` job (tmpfs) and in the `windows-tests` job
(NTFS volume `W:`).

Two NTFS behaviours the test has to allow for: a truncated file's clusters are not counted as free
while the file is still open, and freed space can be reported a moment after a delete. The test
waits until the free space it expects is reported before sizing the next run.

<a id="mft"></a>
## `$MFT` input

Design and output: [mft.md](mft.md). Everything below was run on Linux x86_64 (Rust 1.97.0)
during development, and CI repeats it.

| Check | Command | Result |
|---|---|---|
| `$MFT` tests | `cargo test --release --test mft` | 5 pass (below) |
| Path cache bound | unit tests `path_cache_bound_changes_nothing` (synthetic) and `..._on_public_sample` (`samples/MFT`) | byte-identical events and errors with a 1-entry or 16-entry cache |
| Attribute-by-attribute comparison with libfsntfs | `python -I tools/mft_check.py out .samples --dfxml omerbenamram-mft/samples/ntfs1-gen2.MFT=…/ntfs1-gen2.xml` | 21 `$MFT` files; **31,755 of 31,755** `$SI`/`$FN` attributes match on all four raw FILETIMEs and, for `$FN`, name, namespace and parent reference; 0 on either side unmatched; **57,293 of 57,293** paths and path statuses equal a rebuild from libfsntfs data; record sequence numbers and allocation agree; fiwalk DFXML 19 of 19 files (path and four `$SI` times) |
| Synthetic volume against libfsntfs and its generator | `forensicat timeline synth --out o` then `mft_check.py o synth --truth 'C/$MFT=tests/fixtures/mft/synth-truth.json'` | 810 of 810 attributes, 2,975 of 2,975 paths; ground truth 322 of 322 files (path, `$SI` created, modified and accessed to 100 ns), 121 of 121 hard-link paths, the deleted file found with its path |
| Independent output check, now with raw `$MFT` bytes | `python3 -I tools/verify_output.py out .samples` | ok. For every `$MFT` event it reads the record at the locator, applies the fixups itself, finds the attribute by type and instance and checks every FILETIME the event names (and that no other one has the event's value), the sequence number and the base reference |
| EVTX unchanged | `fixture_check.py` (python-evtx) and `windows_check.py` on the same full run | same results as before (see above) |
| Crafted directory cycle | `cargo test --release --test mft mft_directory_cycle_is_reported_and_bounded`; by hand, cycles of 2,000 and 4,000 directories added to the synthetic MFT | every event on the cycle is `loop`; 4,000: 14.5 s, against 73 s before parsed directory records were cached and the loop check became a set lookup, with byte-identical output; the 882 MB timeline is quadratic in the cycle length because paths are written in full ([mft.md](mft.md#paths)) |
| Bounded memory | `peak_rss.py 64 -- forensicat timeline bigmft --out o --sort-memory-mb 8 --workers 1` | a 128 MB `$MFT` (130,880 records, the public sample 10 times end to end), 589,840 events, 472 MB timeline: peak RSS 26.2 MiB; 178.3 MiB with the default budget and an identical timeline. 3 × 13 MB: 22.9 MiB |

libfsntfs (`libfsntfs-python` 20260827, built from its sdist, SHA-256
`1603c9c842157ea963e149312c93f4fe011f840a8edb3f7446f03ee5fef21eca`, LGPL-3.0) is Joachim Metz's NTFS
library, the one Plaso uses; it shares no code with the `mft` crate. It is a test reference only.
Two adjustments in the comparison, both in `tools/mft_check.py`:

- libfsntfs merges the attributes of extension records into their base record; Forensicat emits each
  from the record that holds it and attributes it to the base record. The comparison is per base
  record.
- libfsntfs will not open a file whose record 0 is not `$MFT`. The 8 single-record samples that
  libfsntfs refused are read behind a donor record 0 (record 0 of the synthetic MFT) and moved
  back to position 0. The other single-record samples open directly.

The path rebuild uses Forensicat's documented rules on libfsntfs's names and references, so it checks
the implementation of the rules, not the rules. The rules themselves are checked against ground
truth: the synthetic generator's paths, the DFXML paths (TSK-based), and the `mft` crate's own
resolver, whose sequence rule Forensicat adopts.

### What the `$MFT` tests check

`tests/mft.rs` (no downloaded samples needed):

- **Mixed tree.** The healthy synthetic `$MFT` next to: a copy truncated inside record 100; a torn
  write (a sector-end word changed in record 71); an attribute length of 0 (record 72); a `$FN`
  name length past its value (record 76); a record signature overwritten and another marked
  `BAAD`; a directory's record made unreadable; all-zero, random, empty and 100-byte files named
  `$MFT`; a text file starting with "FILE"; and a `$MFTMirr`. Exit 3. The healthy file is
  `parsed_with_events` with 2,975 events. Each damaged copy is `partial` (or `parsed_with_events`
  for the torn write, with a warning) with exactly one located error per damage (file offset and
  MFT entry), and the events of every record the damage did not touch are byte-identical to the
  healthy file's. The torn record's events carry a note; the damaged `$FN` leaves the record's
  `$SI` events in place; files under the unreadable directory keep their events with
  `<unresolved:66-1>\resident.txt` and `parent_unreadable`. Whole-file failures are `failed`;
  the look-alikes are `unsupported`. Inputs unchanged.
- **Ground truth.** All 322 files: path, `$SI` created, modified and accessed to 100 ns; the zero
  and `0x7FFFFFFFFFFFFFFF` times are `invalid` with their raw value, 1950 and 2500 are valid; 121
  hard-link paths; extension-record attributes attributed to the base record; the deleted file
  with `in_use: false` and its full path; the root's path `\`; reserved records `no_name`; invalid
  times after every valid one.
- **Determinism.** Identical outputs with 1, 3 and 8 workers, a 1 MiB sort budget, and from inside
  the input directory with a relative path (run metadata excepted). The sample determinism test
  now also includes the 13 MB public `samples/MFT` and `ntfs1-gen2.MFT`.
- **Random damage.** 24 copies with 300 random bytes each: no decoder panic, readback passes, the
  healthy copy is unaffected and every copy still yields over 2,000 events.
- **Write failure.** A file-size limit while writing `timeline.jsonl` of an `$MFT` run: exit 2,
  "FAILED", no timeline under its final name, manifest `failed` (Unix only).

### `$MFT` files in the full run

| File | Disposition | Records | Events | `$SI`+`$FN` | In use / not / extension | Never used or blank | Invalid times | Unresolved paths |
|---|---|---:|---:|---:|---|---:|---:|---:|
| `samples/MFT` | parsed_with_events | 13,088 | 58,984 | 31,570 | 11,837 / 1,227 / 4 | 20 | 4 | 1,155 |
| `samples/ntfs1-gen2.MFT` | parsed_with_events | 96 | 172 | 99 | 42 / 0 / 36 | 18 | 0 | 4 |
| `testdata/win11/system.MFT` | parsed_with_events | 34 | 57 | 48 | 26 / 0 / 0 | 8 | 0 | 4 |
| 16 single records (`entry_*`) | parsed_with_events | 1 each | 71 | 38 | | 0 | 0 | 71 |
| `samples/entry_77871_deleted_extension`, `samples/entry_data_run_at_offset` | parsed_no_events | 1 each | 0 | 0 | 0 / 0 / 1 each | 0 | 0 | 0 |

- The 4 invalid times in `samples/MFT` are the zero `$FN` times of record 9 (`$Secure`).
- The events include names left in the unused end of records ([ntfs-deep.md](ntfs-deep.md)): 1,964, 25 and 2
  in the first three files.
- Unresolved paths: in `samples/MFT`, 1,151 events of deleted files whose parent directory's
  record was reused (`parent_reused`), and the 4 `no_name` events of reserved records 12 to 15
  (also the 4 in each of the other two); every single record's parent is outside the file
  (`parent_unreadable`). libfsntfs data gives the same statuses.
- `ntfs1-gen2.MFT` records 86 and 87 hold only update sequence stamps and are counted as blank, not
  as errors; libfsntfs also reads them as empty.
- The one `$MFT` warning: `mft.fixup_mismatch` on `samples/entry_102130_fixup_issue` (a sample
  published for exactly that); its 4 events carry the note.

### `$MFT`: not verified

- **4 KiB records**: no public sample and no generator; untested.
- **Native Windows: verified in CI only.** CI run
  [48265249756](https://github.com/IAmForeverAloneToo/Forensicat/actions/runs/48265249756)
  on `windows-2025` passed 4 of the 5 `$MFT` tests (the `ulimit` write-failure test is Unix-only)
  and both sample tests. `forensicat.exe` on all 68 pinned files gave 166,444 events, and
  `verify_output.py` passed, reading the raw `$MFT` bytes. `timeline.jsonl`, `errors.jsonl`,
  `report.md` and `manifest.json` (run metadata excluded) were byte-identical to the Linux run.
  libfsntfs is not built on Windows, so the libfsntfs comparison runs on Linux only.
- **Large real MFTs**: the largest real input is 13 MB; the 128 MB one is that sample repeated,
  which exercises memory but not a real volume's directory structure.
- **Non-resident `$ATTRIBUTE_LIST`** with a primary name only in an extension record: the code path
  that uses the `mft` crate's whole-MFT extension index is not exercised by any sample.
## USN journals (`$UsnJrnl:$J`)

Run on Linux x86_64 with Rust 1.97.0 during development; CI repeats every step and adds the
native Windows run. Decoder choice: [usn-decoder-evaluation.md](usn-decoder-evaluation.md).
Samples: [samples.md](samples.md#usn-journal-samples).

| Check | Command | Result |
|---|---|---|
| Synthetic tests | `cargo test --release --test usn` | 5 pass (below) |
| Samples fetched and pinned | `scripts/fetch-samples.sh .usn-samples/fetched tests/fixtures/usn-samples.lock`, `scripts/prepare-usn-samples.sh .usn-samples/fetched .usn-samples/tree` | 7 files match the lock; the 6 files of the evidence tree match their fixed hashes |
| Sample tests | `FORENSICAT_USN_SAMPLES=.usn-samples/tree cargo test --release --test usn_samples -- --include-ignored` | 2 pass |
| Full run | `forensicat timeline .usn-samples/tree --out out --evidence-instance usn-samples` | exit 0; all 6 files `parsed_with_events`: 4 journals with 82,424 events and the 2 `$MFT` files (decoded as artifacts of their own, 105,840 events); 0 errors, 0 warnings; readback passed |
| Independent output check | `python3 -I tools/verify_output.py out .usn-samples/tree` | ok. For every USN event it re-reads the record at `locator.file_offset` and checks length, version, USN, both references, reasons, source info, security ID, attributes, name and the raw FILETIME |
| Record, field and path comparison with dissect.ntfs 3.16 (pinned with its dependencies by SHA-256 in `tools/requirements-usn-reference.txt`; the `fsntfsinfo` cross-check uses Ubuntu's libfsntfs-utils 20200921-2.1build1, pinned by .deb SHA-256 in `scripts/ci/apt.sh`) | `tools/usn_reference.py` then `tools/verify_usn.py` (exact commands in `scripts/ci/linux-checks.sh`) | 0 unexplained differences; below |
| Comparison with libfsntfs (`fsntfsinfo -U`, 20200921) | `tools/verify_usn.py --fsntfsinfo` | plaso journal: 19 of 19 records equal (USN, time, name, references, reasons) |
| Bounded memory | 8 copies of the 82,151-record journal with its 89 MB `$MFT`, `tools/peak_rss.py 64 -- forensicat timeline ... --sort-memory-mb 8` | 762,995 events (657,208 from the journals), peak RSS 23 MiB |
| EVTX and `$MFT` unchanged | all 68 pinned EVTX and `$MFT` samples, this branch against `main` | `timeline.jsonl` and `errors.jsonl` byte-identical; `report.md` differs only in the USN decoder line, the scope lines and the reason given for unsupported files |
| One path resolver | USN paths come from the `$MFT` decoder's resolver (`mft_source::PathResolver`) | all 82,424 USN events identical to those of the resolver this branch had before; `tests/usn.rs` checks that every directory a resolved USN record names is a path among the paired `$MFT`'s own events |
| Windows x64 cross-build | `cargo build --release --target x86_64-pc-windows-gnu` | builds; imports only KERNEL32, ntdll, msvcrt, bcryptprimitives and api-ms-win-core-synch-l1-2-0 |

### What the USN tests check

`tests/usn.rs` builds journals byte by byte (records never cross a 4 KiB page, USN equals the
offset):

- **V2, V3 and V4 after a sparse start.** 3 MiB of zeros, then V2 records padded to the page
  end, a V3 record on the next page and a V4 range record. 48 events; leading zeros counted, not
  reported as damage; 128-bit V3 references kept whole; the V4 event's time is `missing`.
- **Times.** Zero, `u64::MAX`, `0x7FFFFFFFFFFFFFFF`, a negative value and the year 10000 are
  `invalid` with the raw value and no time; FILETIME 1 is valid as
  `1601-01-01T00:00:00.0000001Z`, so the 100 ns precision is kept.
- **Damage.** Garbage in the middle of a page and a record cut off by the end of the file:
  `partial`, `usn.unreadable_bytes` and `usn.truncated_record` with file offsets, and every
  healthy record before and after still decoded. A file named like a journal that holds no
  record is `failed` with a located error. A file of zeros and an empty `$J` are
  `parsed_no_events`. The inputs' hashes and times are unchanged.
- **Paths.** Against a synthetic `$MFT` with a known truth file: resolved paths, a reused parent
  (`parent_reused`), a parent that is not a directory, a journal with two `$MFT` files at equal
  distance (`mft_ambiguous`, warning `usn.mft_ambiguous`), and an unreadable `$MFT`
  (`mft_unreadable`, warning `usn.mft_unreadable`). A journal without a `$MFT` gets `no_mft`.
- **Determinism.** Outputs identical with 1, 4 and 16 workers, a 1 MiB sort budget and another
  working directory.

`tests/usn_samples.rs`: every record of the four public journals is decoded (counts, path
statuses and USN-offset deltas pinned). A copy of the StolenSzechuan journal with 512 bytes
overwritten, one record length made absurd and the last record cut short is `partial`, every
error points into a damaged region, and every record whose bytes were not touched is identical
to the healthy run's.

### Reconciled against dissect.ntfs

| Journal | Records (Forensicat) | Matched field by field | Accepted differences | Paths compared |
|---|---:|---:|---|---|
| StolenSzechuan | 82,151 | 82,113 | 38 records dissect.ntfs does not list: it jumps to the next page after four zero bytes. Each one's USN equals its offset plus the journal's constant delta, and `verify_output.py` re-reads it. | 67,910 equal; 172 where dissect writes the root as `.`; 14,031 unresolved by both (Forensicat: 4,600 `parent_reused`, 9,431 `parent_unreadable`, because this `$MFT` keeps only directories) |
| plaso | 19 | 19 | none | 19, all with the root written as `.` by dissect |
| Narcos | 248 | 248 | none | none (no `$MFT`) |
| USN-Journal-Parser | 6 | 6 | none | none (no `$MFT`) |

Matched records are equal in every field: USN, time (FILETIME), reasons, source info, security
ID, attributes, name, file and parent reference. `verify_usn.py` fails on any other difference
and on any change in these counts.

### USN items not verified, or verified only in CI

- **Native Windows.** Not run during development. CI runs the USN sample tests, `forensicat.exe` and the
  cross-built `forensicat-gnu.exe` on the same evidence tree natively on Windows, the independent
  output check, and a byte comparison with the Linux outputs.
- **V3 and V4 records** are tested on synthetic journals only; no public journal with them was
  found, and dissect.ntfs reads V2 only.
- **Path resolution** used only `$MFT` files from the same public cases. Paths are where the
  parent directory was when the `$MFT` was collected, not when the USN record was written; a
  later rename or move shows the later location. A reused parent is reported as `parent_reused`
  rather than guessed.
- **A `$J` extracted with a shifted start** (not a multiple of 8 bytes from the original) is
  not supported: records are read at 8-byte alignment. The report shows the USN-offset delta so
  a reader can see when the start was trimmed.
- **Very large journals.** Memory was measured on 74 MB of journal (8 × 9.2 MB); memory for paths
  grows with the number of `$MFT` extension records, which are few in practice.

<a id="pivots"></a>
## Analyst pivots

Run on Linux x86_64 (Rust 1.97.0) during development; CI repeats every step on Linux and natively
on Windows x64. The method and every rule's evidence are in [pivots.md](pivots.md).

- `cargo test --release -- --include-ignored` with every sample set fetched: 90 tests passed, 0
  ignored, including 13 pivot tests (170 synthetic cases, 36 labelled attack samples, benign EVTX
  and `$MFT` samples, regipy hives, the USN sample tree, a pivot write failure, and tampering
  with rows, hashes and counts).
- `tools/verify_pivots.py` (independent Python reimplementation of the rules) recomputed every row
  and count with 0 problems on: all EVTX and `$MFT` samples (166,444 timeline lines; rows:
  execution 1,573, logon 20,519, persistence 188, lateral movement 8,135, PowerShell 6, network
  30,985), the 36 attack samples, all registry samples and the USN sample tree; and
  `--cases` agreed with the Rust rules on all 170 synthetic cases. It was also run on all 278
  files of EVTX-ATTACK-SAMPLES at the pinned commit (not only the 36 pinned) with 0 problems.
- Memory, with pivots built (peak RSS from `tools/peak_rss.py`, 8 MiB sort budget): 3 copies of
  security_big_sample.evtx 16.9 MiB; 10 copies of the `$MFT` sample 16.3 MiB; 8 copies of the
  SZECHUAN USN journal 25.1 MiB; 4 copies of the SOFTWARE hive with 4 workers 218.8 MiB (limit
  400, as before). All samples with the default 256 MiB budget: 190.7 MiB.
- Not verified: the rules on real incident evidence or private logs (none used, by design), and
  15 rules have no labelled public sample (listed in [pivots.md](pivots.md#verification)).

## Prefetch, LNK, jump lists and the Recycle Bin

The checks, their results on the 1,101 pinned samples and on 13,212 damaged copies, and every
difference from Plaso and from Eric Zimmerman's tools are in
[shell-artifacts.md](shell-artifacts.md#how-it-is-checked). Run locally on Linux: the unit, CLI
and synthetic artifact tests; the public-sample test (`tests/shell_samples.rs`); the independent
byte check (`tools/verify_output.py`, 0 problems on both trees); the export readbacks and Plaso's
bodyfile parser; and the Plaso l2tcsv comparison (every row in an explained category).

Not verified outside CI: Eric Zimmerman's tools ran only in the `ez-reference` CI job on Windows
(no compared field differs; 9 cases explained in `tests/fixtures/ez-expected.json`), and the native
Windows runs only in the Windows CI jobs. `tools/verify_output.py` counts but does
not re-read MAM-compressed Prefetch files (56 events) or the links inside automatic jump lists
(195 events); those rest on the Plaso and Eric Zimmerman comparisons.

## PCA, SetupAPI, firewall log, PowerShell transcripts and Defender detection history

The checks, their results on the 30 pinned samples and every difference from Plaso and from the
second reference (the sootmark crates) are in [text-logs.md](text-logs.md#how-it-is-checked). Run
locally on Linux: the synthetic tests (`tests/text_logs.rs`), the public-sample tests with and
without the SYSTEM hive (`tests/logs_samples.rs`), the second-reference comparison, the
independent re-read (`tools/verify_output.py`, 0 problems), the export readbacks with `mactime`
and Plaso's bodyfile parser, the pivot check (`tools/verify_pivots.py`), and the Plaso l2tcsv
comparison (618 rows equal, every other row in an explained category). Not verified outside CI:
the native Windows runs. What has no public sample is listed in
[text-logs.md](text-logs.md#not-verified).

## Browser databases

The checks, their results on the 24 pinned databases and on the synthetic write-ahead log and hot
journal tree, and every difference from Plaso and from Hindsight are in
[browser.md](browser.md#verification). Run locally on Linux: the synthetic tests
(`tests/browser.rs`), the public-sample test (`tests/browser_samples.rs`), the independent re-read
with Python's `sqlite3` (`tools/verify_output.py`, all 2,914 public and 44 synthetic events read
back), the synthetic tree's own ground truth (`make_synthetic.py check`, 44 of 44), the pivot
check, the Plaso comparisons (event by event, and l2tcsv) and the Hindsight comparison, each with
every difference in an explained category. Not verified outside CI: the native Windows runs.

## The other files of a browser profile

The checks and their results are in [browser-profile.md](browser-profile.md#verification). Run locally on
Linux: `tests/browser_files.rs`, the sample test (`tests/browser_files_samples.rs`), the independent output
check (`tools/verify_output.py`, all 994 events of the 38 pinned files and 71 made-up ones), the export check,
`tools/browser-eval/run_profile.sh` (Plaso, Hindsight, dissect.target and SQLECmd's queries, with every
difference in a counted category) and profiles made with Chrome 159 and Firefox 162
(`tools/browser-eval/live.sh`). Run in CI only: the tests on Windows, and profiles made there with Chrome,
Edge and Firefox. Not verified, above all Edge's collections against a real database:
[browser-profile.md](browser-profile.md#not-verified-and-not-read).

## SRUM

The checks and their results on the 9 pinned databases are in [srum.md](srum.md#verification). Run
locally on Linux: `tests/srum.rs`, the sample, ZIP and damage tests (`tests/srum_samples.rs`), the
independent output check (`tools/verify_output.py`, all 58,553 SRUM events), the pivot check, the
l2tcsv export check, the comparison with dissect.esedb (every value of 42,900 provider rows) and
with Plaso (all 27,433 Plaso events, every value), each difference in a counted category. Run in
CI only: the native Windows runs and the comparison with SrumECmd (all 41,239 of its rows, every
compared value equal), which needs Windows' ESE.

## Scheduled tasks and BITS

The checks and their results on the 220 pinned files are in
[tasks-bits.md](tasks-bits.md#verification). Run locally on Linux and in the `tasks-bits` workflow: the
synthetic tests (`tests/task_bits.rs`), the sample and damage tests (`tests/task_bits_samples.rs`), the
independent output check (`tools/verify_output.py`, all 854 events), the pivot and export checks, and
the comparisons with Python's XML parser (205 task files), Plaso (3 `.job` files), and BitsParser and
bits_parser (31 live and 342 carved jobs). Run by hand: the comparison with dissect.target. Run in CI
only: the native Windows run, and the comparison with Task Scheduler and BITS on tasks and transfers
made on the runner.

## Linux login records and text logs

The checks and their results are in [linux-logs.md](linux-logs.md#verification). Run locally on
Linux: `tests/linux.rs`, the sample test (`tests/linux_samples.rs`), the independent output check
(`tools/verify_output.py`, all 361 public events and all 5,026 of the made systems read back), the
export check (l2tcsv and body file), and `tools/linux-eval/run.sh`: `last`, `lastb`, `lastlog`,
`lastlog2`, `wtmpdb`, `utmpdump`, `ausearch`, bash, zsh, fish and Plaso, with every difference in a
counted category. Run in CI only: the tests on Windows. Not verified:
[linux-logs.md](linux-logs.md#not-verified).

## Defender support logs, remote access tools, PowerShell history and Intune logs

The checks and their results are in [app-logs.md](app-logs.md#verification). Run locally on Linux:
`tests/applogs.rs`, the sample test (`tests/applogs_samples.rs`), the independent output check
(`tools/verify_output.py`, all 7,279 public and all 68 made-up events read back), the export check
(l2tcsv and body file), and `tools/applog-eval/run.sh`: Plaso and dissect.target, with every difference
in a counted category. Run by hand: Intrinsec's mplog_parser. Run in CI only: the tests on Windows. Not
verified, above all ScreenConnect against real files: [app-logs.md](app-logs.md#not-verified).

## Server access logs, EventTranscript, app permissions, Recall, Notepad and error reports

The checks and their results are in [server-access-logs.md](server-access-logs.md#verification) and
[windows-app-activity.md](windows-app-activity.md#verification). Run locally on Linux: `tests/windb.rs`,
the sample test (`tests/windb_samples.rs`), the independent output check (`tools/verify_output.py`, all
9,436 events of the 89 pinned files), the export and pivot checks, and `tools/windb-eval/run.sh`: Plaso,
dissect.target and the published Recall queries, with every difference in a counted category. Run in CI
only: the tests on Windows. Not verified, above all Recall against a real database:
[windows-app-activity.md](windows-app-activity.md#not-verified-and-not-read).

## One row per program

The rules, the limits and the checks are in [programs.md](programs.md). Run locally on Linux:

- `tests/programs.rs`: the named cases, and random timelines (28 kinds of record, thousands of seeds during
  development, 80 in CI), each of which `tools/verify_programs.py` must turn into the same rows as the parser.
- `tools/verify_programs.py` on the output of every public sample set, damaged copies included: every field of every row made
  again from the timeline, 0 problems. The numbers of rows, runs and signs per source that each set must give are
  in `tests/fixtures/programs-expected.json`.
- The same files with 1 and 7 workers and with less sort memory.

Run in CI only: the same checks natively on Windows, and the live data of the runners. Not verified: Task Scheduler
events 129 and 200 and Recall on real records, of which there is no public sample.

## Windows Timeline, push notifications and WebCache

The checks and their results on the 28 pinned files are in
[windows-sqlite.md](windows-sqlite.md#verification) and [webcache.md](webcache.md#verification). Run
locally on Linux: the sample, ZIP and damage tests (`tests/winact_samples.rs`), the independent output
check (`tools/verify_output.py`, all 32,634 events: 1,501 Timeline, 1,076 notification and 30,057
WebCache events read back against their rows), the export and pivot checks, the synthetic tree
(`tools/winact-eval/make_synthetic.py check`: 30 of 30 SQLite events, and the damaged and cut WebCache
copies against the unchanged one), the comparison with dissect (every value of 13,013 WebCache rows
and 866 SQLite rows; one WebCache value dissect.esedb reads differently from Forensicat and libesedb, named
in the fixture) and with Plaso (every Plaso event joined with every value equal; each Forensicat-only event
in a named category), and the l2tcsv comparison with Plaso's own. Run in CI only: the native Windows
runs.

## systemd journals

The checks and their results are in [journal.md](journal.md#verification). They run in the
`journal` workflow: every field of 24 pinned public journals compared with journalctl and Plaso, the
same for journals that six distributions write during the run, damaged copies of those, systemd's
own fuzzing corpus, a 100,000 entry journal within a memory limit, and the tests and samples
natively on Windows. Not verified: the seals of sealed files, and big-endian machines (the format is
little endian everywhere, but no journal from such a machine was available).

## Live data

The checks and their results are in [live-data.md](live-data.md#verification). They run in `ci` (the
joins on public samples, on Linux and Windows), in the `live-data` workflow (processes started on a
Windows runner) and in the `linux-collector` workflow (the same on a Linux runner). Not verified: joins
with the audit log of a real Linux machine.

## ETL

The checks and their results on the 8 pinned ETL files are in [etl.md](etl.md#verification). Run
locally on Linux and in the `etl` workflow: the unit and synthetic damage tests (`tests/etl.rs`),
the sample test (`tests/etl_samples.rs`, exact counts, times and values per file), the independent
output check (`tools/verify_output.py`, all 204,410 ETL events re-read from their buffers), the
l2tcsv and bodyfile export check with mactime, the comparison with dissect.etl (all 204,402
records: raw time, exact FILETIME, ids, provider, header fields) and with etl-parser (every decoded
TraceLogging, Process and Image value both read: 531,667 values). Run in CI only: the native
Windows run and the comparison with Windows' own `tracerpt`, on the pinned samples and on three
traces recorded on the runner with logman (all 218,916 events matched; every compared value equal).

## Sigma rules

With `--sigma`, Forensicat's hits were compared with Zircolite (pySigma), Chainsaw and Hayabusa on
SigmaHQ's rules and all 278 EVTX-ATTACK-SAMPLES logs, all pinned. Zircolite agrees on every one
of 1,545 hits; every Chainsaw and Hayabusa difference is listed with its cause, and the
comparison fails on any other (CI job `sigma-reference`). Details, the unit and integration
tests, and what is not verified are in [sigma.md](sigma.md#verification).

## Outlook PST and OST

The checks and their results on the 10 pinned stores are in [pst.md](pst.md#verification). Run
locally on Linux: `tests/pst.rs` (header refusals with no sample), the sample and damage tests
(`tests/pst_samples.rs`), the independent output check (`tools/verify_output.py`, all 10,758
events), the l2tcsv export check, the comparison with libpff (every message, 42,938 values, no
difference) and with libpst's `lspst` (the subjects of every message of the four stores it can
list), and 202 damaged and edge-case copies (`tools/pst-eval/mutate.py`), 72 of them with valid
CRCs over the damage, with no panic in a release or a debug build. Run in CI only: the native
Windows runs (MSVC and MinGW builds, equal to Linux output).

## ZIP input and collector metadata

A collection read from its ZIP must give the outputs of the directory it extracts to. How that is
checked, the archive problems tested and what is not verified are in
[zip-input.md](zip-input.md#verification).

## Disk images and Volume Shadow Copies

A run on a disk image must give the outputs of a run on the same files copied out of it with The
Sleuth Kit, byte for byte, in every container form; every file it reads must match TSK, libvshadow
and Plaso's `image_export`; and on a VHDX and shadow copy made by Windows, every file must match the
hash Windows gave it. How each is checked, with the local results, and the known differences are in
[disk-images.md](disk-images.md#how-it-is-verified); the choice of readers is measured in
[eval/disk-image/README.md](../eval/disk-image/README.md). Run in CI only: the Windows-made VHDX
(it needs diskpart and the Volume Shadow Copy service).

<a id="ci-layout"></a>
## Speed

Once `timeline.jsonl` is written, the exports, the pivots, the Sigma hits, the table of programs, the
joins of running processes and the checks that read them back work on every core. The bytes written
are the same as when one core did it. Measured on a cloud machine with 4 cores (Intel Xeon, 2.1 GHz) with
public samples only, the program before this change (commit 3e81ab2) against the one after it:

| Input | Events | Before | After |
|---|---:|---:|---:|
| 24 copies of the largest `$MFT` sample and three of the EVTX samples, 550 MB (`tools/speed.py`) | 1,677,957 | 141 s | 46 s |
| the part of that after `timeline.jsonl` was written | | 128 s | 34 s |
| 13 sample sets in one input, 1,716 files, 1.1 GB | 1,891,491 | 158 s | 64 s |
| 3,769 SigmaHQ rule files over 278 attack logs, the whole run | 37,364 | 12.6 s | 3.8 s |

- **Same output.** `tools/compare_runs.py` found every file equal between the two versions, with 1,
  4 and 13 workers, on 20 sample sets (EVTX, `$MFT`, USN, registry, shell items, browsers, SRUM, text
  logs, ETL, PST, Timeline and WebCache, tasks and BITS, Linux logs, journals, support logs, attack
  logs and others), on the Sigma run above with 1 and 4 workers, and on the collections of
  `tools/live-eval/samples.sh` (1,201 processes).
- **Memory.** A 128 MB `$MFT` with `--sort-memory-mb 8`: 20.6 MiB with 1 worker, as before, 29.9 MiB
  with 4 and 73.7 MiB with 16 (20 MiB before). With the default sort budget the peak did not change.
- **Again.** `python3 -I tools/speed.py <old forensicat> <new forensicat> .samples <new directory>`
  makes the first input from the pinned samples, times both and compares what they wrote.
- `src/lines.rs` has the shared code and the tests of its order, its errors and its bound on memory.

## How CI is laid out

`.github/workflows/ci.yml` runs the checks of `forensicat`. Linux and Windows run at the same time,
and a short last job compares their outputs:

| Job | Waits for | What it does |
|---|---|---|
| `trees` | | builds the sample trees every other job reads: the USN volume, the synthetic browser and Timeline databases |
| `build`, `windows-build` | | the Linux build and the Windows cross-build; the MSVC build that is checked and released |
| `linux-tests` | `trees` | format, lint, every unit, CLI and sample test, the disk-full test |
| `linux-checks` (`files`, `hives`) | `trees`, `build` | `scripts/ci/linux-checks.sh`: Forensicat on every sample tree, checked independently and against python-evtx, libfsntfs, dissect, yarp, regipy, Plaso, libpff and the others |
| `sigma-reference` | `build` | Sigma hits against Zircolite, Chainsaw and Hayabusa |
| `windows-tests` | `trees` | every unit, CLI and sample test natively on Windows, the disk-full test |
| `windows-checks` | `trees`, `build`, `windows-build` | `scripts/ci/windows-checks.sh`: the MSVC build on every sample tree, the same independent checks, and the cross-built program giving the same output |
| `compare` | `linux-checks`, `windows-checks`, `sigma-reference` | `scripts/ci/compare-outputs.sh`: Windows output equals Linux output, byte for byte, for every sample tree |
| `package`, `release-smoke` | `windows-build`; `linux-checks` | the parser's release zip, and a run of the program in it on clean machines |
| `ez-reference` | `windows-build` | Eric Zimmerman's tools |

The collector, live data, memory capture, ETL, disk image, systemd journal, scheduled task and BITS,
Linux log, application log, Windows database and browser file checks have workflows of their own
(`collector.yml`, `linux-collector.yml`, `live-data.yml`, `memory.yml`, `etl.yml`, `disk-image.yml`, `journal.yml`, `tasks-bits.yml`,
`linux-logs.yml`, `app-logs.yml`, `windb.yml`, `browser-files.yml`).

`linux-vm.yml` boots ten Linux systems and tests `pounce` in each, and boots eight of them again with
Secure Boot for its memory capture ([pounce-linux.md](pounce-linux.md#virtual-machines)). It is the one workflow that names what it
reads: it runs when a change touches the Linux part of `pounce` or these tests, on `main` when any
crate changes, and every week. When a pull request does not run it, the `scope` table leaves it out.

`fuzz.yml` gives random input to every reader of both programs each night
([hostile-input.md](hostile-input.md)). It names what it reads too: a pull request runs it only when
it changes the fuzzing itself.

`docs.yml` runs every command of the documents on Linux and Windows and compares what it prints with
what they show ([building.md](building.md#documents)).

To add a check, write it as a shell function in the script of its artifact and start it with
`par "name" function` next to the others. `scripts/ci/par.sh` runs as many at once as the runner has
processors, prints each one's output and exit status, and fails the step when any of them failed,
was killed, or none was started. A new `tests/*.rs` file is picked up by itself.

Every job builds from the same commit, and the samples are fetched by hash each time. A newer
commit on a pull request stops the runs of the older one; a run on `main` is never stopped.

A pull request runs only the workflows whose `paths` list matches a file it changes. The lists name
what a workflow does **not** read, so anything new or unknown runs everything: only the collector's
own code, documents, the throwaway crates in `eval/`, one workflow's own file and one workflow's own
tools are skipped by the others. A skipped check is never shown as a pass: the `scope` workflow
(`scripts/ci/scope.py`) lists every check with "runs" or "skipped, not run" in its summary, and adds
each skipped one to the pull request's checks as "Skipped". It fails when a workflow that runs on
`main` names what it reads instead, or lets a newer merge replace its waiting run. On `main` every
check runs for every merge. A release (`release.yml`) waits until all of them have passed on its commit,
and publishes the programs they built and tested ([release.md](release.md#where-they-come-from)).

From its first job to its last, `ci.yml` takes 20 to 26 minutes when machines are free (25.5, 22.8,
19.8 and 22.9 in four full runs on 2026-12-23, the waiting time of each job left out); it took 1 hour
55 with Windows after Linux. GitHub ran about eight jobs of this repository at once, so several pull
requests at the same time wait for each other, for hours on that day. A commit broken on purpose, with
every USN time 100 ns late, failed all four jobs that check USN journals: `linux-tests`,
`windows-tests`, `linux-checks` (`files`) and `windows-checks`.
