# The transaction logs of ESE databases

SRUM, WebCache, the BITS queue and User Access Logging are ESE databases. ESE writes every change to
a transaction log first and to the database later, when it has time or runs out of memory. So a
database that was copied while Windows ran, or after a crash, is "dirty": its newest changes, often
the last minutes or hours, are in the logs beside it only.

`forensicat timeline` makes these changes itself, in memory, as Windows does when it opens such a
database. The collected files are never written.

## When the logs are applied

The database's header says whether it was shut down cleanly, and if not, which logs it needs: the
first and the last by number, and the signature of the series. Forensicat looks for them among the
files beside the database, whatever they are called, and applies them and every later log that
follows without a gap.

| What was collected | What happens |
|---|---|
| a database that was shut down cleanly | the logs hold nothing new and are not read; `log_replay` is `not_needed` |
| a dirty database and every log it needs | the logs are applied; `log_replay` is `applied` |
| the same, but a later log is missing or damaged | the logs before it are applied, with the warning `<artifact>.logs_incomplete` |
| a needed log is missing, damaged or of another series, or a change does not fit the page it is for | no change is made; the database is read as collected, with the warning `<artifact>.dirty_database` and the reason; `log_replay` is `not_applied` |

`<artifact>` is `srum`, `webcache`, `bits` or `ual`. Nothing is guessed: either all changes up to a
point are made or none. `files[].details` of the database has the counts under `log_replay`: the
logs used, changes made, pages changed, transactions that had not ended and the changes of theirs
that were taken back. `ese.state` stays the state the database was collected in.

Each log has its own entry in the manifest. One that was applied is `parsed_no_events` with the
artifact `ese_log`; the others are `unsupported` with the reason, for example that the database
already holds everything up to a later log. Checkpoints (`.chk`), reserved logs (`.jrs`) and flush
maps (`.jfm`) hold no changes and are not read.

## Which events come from the logs

When the logs changed anything, the database is read twice, as collected and with the logs, and each
event says in `ese_view` (and `locator.view`) where it is from:

| `ese_view` | Meaning |
|---|---|
| `file_and_logs` | in the database as collected, and still so after its logs |
| `logs` | only there with the logs: a record that was added, or a changed one as it was at the end |
| `file_superseded_by_logs` | in the database as collected, but changed or deleted according to the logs |

What is compared is the time and the content of an event, not its place. In the exports the view
is added to the description, `[ESE view: logs]`. A database without `ese_view` has one state only.
The locator of the first two is a place in the database with its logs applied, which is no file of
the collection; that of the third is a place in the collected file.

BITS jobs that were deleted are found in space the database no longer uses. Applying the logs clears
some of that space, so a job recovered from the collected file is often `file_superseded_by_logs`.

## How the logs are applied

`src/ese_log` follows Microsoft's published source of ESE
([microsoft/Extensible-Storage-Engine](https://github.com/microsoft/Extensible-Storage-Engine),
commit `7030fe74`, MIT), mainly `log.hxx`, `logapi.hxx`, `_logredo.hxx`, `logredo.cxx`, `cpage.cxx` and
`logdiff.cxx`:

- **Checked before use.** Each 4096-byte block of a log has a checksum over its content, position
  and log number. A bad one with good ones behind it and a file that is too short are damage. A log
  may end some blocks early when the next record does not fit; since Windows 10 the log after it holds
  the checksum of all its blocks, which tells whether some are missing. The last block written is there
  twice; if one copy is torn, the other is used.
- **Each change once.** A page has the number of its last change, and a logged change has its own
  number and the one before it. A change the page already has is skipped; one whose predecessor the
  page does not have is an error.
- **Changes to several pages.** Splits, merges, page moves and changes made together are made
  together. Where one page of them was written and another was not, the image of the page in the log is
  used, uncompressed or compressed with Xpress or LZ4 (Windows Server 2025).
- **Transactions that had not ended** are taken back at the end, in reverse order, as Windows does.
- **Free space** is not brought up to date. Reading a database does not need it. A page that goes from
  the free space to a table is made new by the log.

## Limits

- Logs of Windows 7 and before have another format and are not applied.
- A database that was restored from a backup or repaired (states other than `DirtyShutdown`) is read as
  collected.
- Page images compressed with Xpress10 are not read. Windows uses it only with special hardware or
  settings.
- Logs that the database no longer needs can hold older changes, such as rows that are deleted now.
  They are not searched.
- A log is used only with its database. One collected alone is `unsupported` with that reason.
- Other ESE databases, such as `Windows.edb` and `ntds.dit`, are not read, and neither are their logs.

## How it was checked

`.github/workflows/ese-logs.yml` compares with Windows' own recovery, `esentutl /r`, on Windows Server
2022 and 2025. Every row of every table must be the same, the catalog included:

- **Databases a crash left.** `tools/ese-log-eval/make_dirty.py` makes 120 of them on each version through
  Windows' `esent.dll`, with page sizes from 4 to 32 KiB: two sessions insert, change and delete records
  and long values, add to counters, take transactions back, make and delete tables, and defragment, until
  the process ends itself. In a run of 25 December 2026 all 240 were the same after the replay, and none
  was before it: 3,508 logs, 1.2 million changes, and 173 databases with transactions that had not ended.
  `esentutl /k` finds no wrong checksum in what the replay wrote.
- **Databases the machine has in use**, from a snapshot: BITS, SRUM, User Access Logging, WebCache and
  Windows Update. The rows are the same (those of 7 Windows Update tables were not before its logs), and so are
  the events of the first four.

The work is random and so is the moment at which ESE writes a page, so each run meets other cases.
Databases that differ are kept with the run for three days.

`tests/ese_logs.rs` uses two public databases (BITS on Windows Server 2019 and 2025, page size 16 KiB)
that came with the log of their whole life:

- each is built again from its log alone, and every row of every table, the catalog included, is the
  same as in the real file;
- 400 databases whose pages are each from another moment, as a crash leaves them, become the same
  database again;
- the events of every moment of one of them, read with the log, are those of the final database;
- 120 logs with a changed bit are refused, reported as incomplete, or give the right result; 3,000 logs
  with changed content and a matching checksum cause no crash; cut-off files are refused; damaged pages
  that the log makes again are repaired.

`tests/srum_samples.rs` has a Windows 11 collection whose dirty SRUM database needs one log. It is
found and applied; the service had already written its last changes, so the events stay the same.
