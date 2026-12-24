# Live data in the timeline

A pounce collection holds lists of what the running system reported: processes, sockets, services and
others ([live-data-format.md](live-data-format.md)). Forensicat puts every record of every list on the
timeline, and then ties each running process to what the same machine recorded about it: the event that
created it, its Prefetch file, its SRUM rows and its Amcache entry, or on Linux its audit, journal and
syslog lines.

## Events

A file is read as a list when its first line is a `forensicat.live/1` header, or when it is a `.jsonl`
file in a `09_LiveData/live` folder. Each record is one event or more, with `source.artifact` `live_data`:

| Key | Content |
|---|---|
| `kind` | what the event's time is (below) |
| `list`, `platform`, `host`, `taken_utc` | from the list's header: which list, of which machine, read when |
| `record` | the record as the collector wrote it, every field |

| List | Kind, and the field its time comes from |
|---|---|
| `process` | `process_started`: `start_utc`. The list also gives one `system_started` from the header's `boot_utc` |
| `socket` | `socket_opened`: `created_utc` |
| `service` | `service_key_modified`: `key_modified_utc`, the last write to the service's registry key |
| `software` | `software_key_modified`: `key_modified_utc` |
| `shadow_copy` | `shadow_copy_created`: `created_utc` |
| `file` | `file_created` and `file_modified`: `created_utc`, `modified_utc` |
| `defender` | `threat_detected`, `threat_status_changed`, `threat_remediated`: the detection's `InitialDetectionTime`, `LastThreatStatusChangeTime` and `RemediationTime` |
| any | `seen`: `taken_utc`. For a record that has none of these times, such as a named pipe or a stopped service |

`seen` means only that the record was there when the list was read. `locator` gives the record's `line` in
the file and its position (`item`). Times keep 100 ns; a finer Linux time is cut to that and kept whole
in `time.raw`.

The [analyst pivots](pivots.md) list the processes under execution, the open connections under network and
the WMI consumers under persistence.

Command lines are kept as the system gave them, and can hold passwords. Treat the timeline, its exports
and `live/processes.jsonl` as you treat the collection.

A damaged list never stops a run. What can be read is read, the file is `partial` or `failed` in
`manifest.json`, the exit status is 3, and `errors.jsonl` says what is missing:

| Code | Severity | Meaning |
|---|---|---|
| `live.unreadable` | error | no usable header, or a format version or list this release does not know; nothing was read |
| `live.bad_line` | error | a line that is not a valid record; the others are read |
| `live.incomplete` | error | the list has no end line, or not as many records as its end line says: it was cut off |
| `live.not_read` | warning | something the collector asked the system for and did not get, in the collector's words |

After 100 of one code in one file the rest are counted in one line.

## Running processes and their records

With a process list in the input, `live/processes.jsonl` has one line per process, in timeline order. The
line has the process's own timeline line, its main fields, and a part for each kind of record. `report.md`
has the totals and `manifest.json` (`live_processes`) the counts per list.

Every record is named by its timeline line, that line's SHA-256, its time, source, path and locator. After
writing, Forensicat reads the file back and compares each reference with the timeline
(`verification.live_readback`).

**A process is its ID and its start time.** Windows and Linux give a process ID out again when the process
that had it has ended, so the ID alone says nothing. A record that names the ID counts for the running
process only when it is from between its start and the moment the list was read. Earlier ones belong to a
process that has ended: they are counted in `not_joined.before_its_start`, and never joined.

Each part has a `status`:

| Status | Meaning |
|---|---|
| `joined` | at least one record belongs to the process |
| `no_match` | the input has such records, and none belongs to this process |
| `not_in_input` | the input has no such records at all, which says nothing about the process |
| `no_program_file` | the list names no program file (`System`, `Registry`, or one the collector could not ask) |
| `no_start_time` | the list has no start time, so records that name the ID cannot be told apart |
| `pid_not_unique` | the list names this ID more than once, as when it was reused while the list was read |

At most 20 records are shown per process and kind, and 200,000 in all; the counts always cover every one.

### Event log

`event_log.creation` is the process's creation event: Security
[4688](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4688)
or Sysmon 1, one from each. It has to name the same ID, the same program, and be from between 1 second
before and 5 seconds after the start time. `seconds_from_start` gives the difference.

`logon` is the sign-in (Security 4624) whose logon ID the process carries: the latest one before the
process started, since the last boot. Services run under IDs that are the same on every machine and every
day (`0x3e7`, `0x3e4`, `0x3e5`), so for those it only says who the account is.

`naming_it` has the other Security, Sysmon and WMI-Activity events that name the ID in a field whose name
ends in `ProcessId`, such as the processes it started. `written_by_it` counts the events the process itself
wrote, per channel. `not_joined` counts what names the ID from before its start
(`last_earlier_creation` is the last creation event among them, with its program) and after the list.

Events of another computer, as in a forwarded log, are left out and counted.

### Prefetch

A Prefetch file belongs to a program, not to a process. It is joined when its executable name is the
program's (the first [29 characters](https://github.com/libyal/libscca/blob/main/documentation/Windows%20Prefetch%20File%20(PF)%20format.asciidoc),
as Windows cuts it) and the files it loaded include the program at this path. When the file lists no path
for the program, it is joined by name with `path_confirmed` `false`. A file for a program of the same name
elsewhere is only counted, in `same_name_other_path`.

`this_start` is the run time within 1 second of the process's start. A Prefetch file keeps the last eight
run times (one before Windows 8), so a program started often since may have lost this one:
`all_kept_runs_are_later` says when that is so.

### SRUM

SRUM has no process ID. Its rows are per application and user for an hour or so
([srum.md](srum.md)). `since_its_start` has, for each table, the rows of the program and the process's user
from its start until the list was read, their number, and the totals of the byte counts.
`other_processes_of_program_and_user` is how many more processes in the list share those rows: when it is
not 0, the totals are for all of them together. A row covers the time before it, so the first can include
an earlier process of the same program. Rows are dated in whole minutes, so one from the process's first
minute can be dated before its start; it is then counted in `rows_before_its_start`.

A program is matched by its path, a service by its name (from the `service` list), and a packaged
application by its package family name, which does not change when it is updated. App Timeline rows that
hold only a file name (`!!name.exe!...`) are not joined, but counted in `rows_naming_only_the_file`.

### Amcache

An entry of `InventoryApplicationFile` or the older `File` key is joined when it has the program's path, or
the SHA-1 of the program's file from the `file` list. `path_matches` and `sha1_matches` say which: a match by
SHA-1 alone is the same program somewhere else or under another name, and a path with another SHA-1 is a
file that was replaced since Windows looked at it. Windows hashes only the
[first 31,457,280 bytes](https://blog.nviso.eu/2022/03/07/amcache-contains-sha-1-hash-it-depends/), so for
a larger file a difference means nothing and `sha1_matches` is `null`.

### Linux

`linux_logs` has the audit records with the process's ID, the journal entries whose `_PID` is the process,
and the syslog lines that give its ID, all from between its start and the list. `audit.executed` is the
record of the process becoming the program it runs. Linux counts a start time in clock ticks since the
boot, and the clock may have been set since then, so 2 seconds are allowed before it.

## Which records belong to the same machine

The part of the path before `09_LiveData` is the collection, and a process list is joined only with
records below that folder. Of several collections in one input, each is joined with its own. A single list
without such a folder is joined with the whole input. Files of an earlier installation (`Windows.old`) are
left out.

## Limits

- **Volumes are not compared.** Prefetch and SRUM name a volume by its serial number or device number, and
  the list by its drive letter; nothing in a collection ties them together. A program at the same path on
  two drives is taken for the same.
- **Names of forms Windows shortens or links** (`C:\PROGRA~1`, a folder junction) are not resolved.
- **An event log without process auditing has no creation event.** Windows does not record process
  creation by default.
- Records written after the list was read are never joined, though the event log is copied minutes later.
- At most 16 process lists per collection are joined, and 64 MiB of a list is kept for the joins; what is
  over is on the timeline, and `lists_not_joined` and `processes_not_kept` say so.

## Verification

- **A second program.** `tools/verify_live.py` makes every join again from this page and `timeline.jsonl`,
  sharing no code with Forensicat, and compares every field of every line.
- **Real records.** `tools/live-eval/samples.sh` puts process lists beside public samples: event logs with
  creation events, Prefetch files of Windows 7 to 10, two SRUM databases and two Amcache hives. The lists
  are made up from the records themselves, with the IDs and start times moved to the edges of each rule.
  Of 1,201 processes in three collections, 474 are joined with events, 65 with Prefetch files, 251 with
  SRUM and 286 with Amcache, and the two programs agree on every field. CI requires these numbers, the
  same output with 1 and 7 workers, and the same bytes on Windows and Linux.
- **Real processes.** The `live-data` workflow audits process creation while it starts programs on a Windows
  Server 2022 and a 2025 machine, one of them with a process ID that another program used before, collects
  the machine with pounce and joins. Each has to have its own creation event, start time and SRUM row, and
  the reused ID's earlier events must not be joined (`tools/live-eval/check_joins.py`). On both machines
  half of the creation events come less than 0.1 ms after the start time and 99% within 2 ms; the slowest,
  of a process that starts with Windows, came 2.5 s after it. These machines write no Prefetch files and
  no Amcache entry for the started programs, so there Prefetch is `not_in_input`, and Amcache is checked on the machine's own programs only.
- **Real processes on Linux.** The `linux-collector` workflow lets a process write a line to syslog and end,
  has the kernel give its ID to another one, which writes a line and stays, and collects the machine with
  pounce. Of the journal and of syslog only the second line may be joined (`tools/linux-collector/joins.py`),
  and `verify_live.py` has to agree on every process of the machine. These machines have no audit log, so
  joins with audit records are tested on made-up ones only.
- **Named cases** (`src/live/join.rs`): a reused process ID, the edges of each time window, two programs of
  one name, a cut Prefetch name, an updated package, a replaced file, a second collection, and others.
- **Damage** (`tests/live.rs`): empty, cut, garbled and unknown lists beside good ones, 400 lists with
  random damage, and the same result from a folder, a ZIP and a collection.
