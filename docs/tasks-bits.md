# Scheduled tasks and BITS jobs

Two places where Windows keeps work to be done later, and where intruders put theirs: the Task
Scheduler's task files and the job queue of the Background Intelligent Transfer Service (BITS).
Forensicat reads both from the files as collected and puts every task and every transfer job on the
timeline. The samples are listed in [samples.md](samples.md#scheduled-task-and-bits-samples); how the
output is checked is [below](#verification).

| Artifact | Files | Event body |
|---|---|---|
| `scheduled_task` | task XML files, `Windows\System32\Tasks\...` (Windows Vista and later, no extension) | `scheduled_task`, `format: "xml"` |
| `scheduled_task` | `Windows\Tasks\*.job`, the binary format of Windows XP and Server 2003 | `scheduled_task`, `format: "job"` |
| `bits` | `ProgramData\Microsoft\Network\Downloader\qmgr.db`, an ESE database (Windows 10 and later) | `bits` |
| `bits` | `qmgr0.dat` and `qmgr1.dat` in the same folder (before Windows 10) | `bits` |

The registry's own copy of the tasks (`Schedule\TaskCache` in the SOFTWARE hive) is not decoded into
tasks; its keys are on the timeline as registry keys.

## Scheduled tasks

### What is recognised

- **Task XML.** Any file whose start is XML text naming the task schema's namespace,
  `http://schemas.microsoft.com/windows/2004/02/mit/task`
  ([MS-TSCH] [2.5](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tsch/0d6383e4-de92-43e7-b0bb-a60cfa36379f)),
  whatever its name or folder. UTF-16 in both byte orders and UTF-8, with or without a byte order
  mark.
- **`.job`.** A file whose fixed section fits [MS-TSCH]
  [2.4.1](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tsch/b6425baf-7eb1-46c9-be5f-b13649004d0c):
  file version 1, the application name at offset 70 and a product version Windows has written. With
  the name `*.job` the product version may be any.
- A file in a `Tasks` folder that is neither is `unsupported`, and the manifest says so.

### Events and times

The first event of a file carries the whole task, so every task is on the timeline even when its file
records no time: `registered` for XML, at `RegistrationInfo/Date`, and `last_run` for a `.job` file.
Each trigger start and end the file records gives one more event (`trigger_start`, `trigger_end`)
with that trigger and a short description of the task.

| `kind` | Time | Source |
|---|---|---|
| `registered` | the date in [`RegistrationInfo`](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tsch/4b178ab9-afd9-46e1-88c6-fa3bda613121) | [Date](https://learn.microsoft.com/en-us/windows/win32/taskschd/taskschedulerschema-date-registrationinfotype-element) |
| `last_run` | the last run time of the fixed section | [MS-TSCH] 2.4.1 |
| `trigger_start` | `StartBoundary`, or a `.job` trigger's begin date and start time | [StartBoundary](https://learn.microsoft.com/en-us/windows/win32/taskschd/trigger-startboundary), [.job triggers](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tsch/ef6ea4dc-c984-4211-a942-afbbdc119a4e) |
| `trigger_end` | `EndBoundary`, or a `.job` trigger's end date when its flags say it has one | the same |

- **`registered` is what the file says, not proof of when the task was made.** Whoever writes the XML
  chooses the date. Windows' own tasks carry dates from Microsoft's build machines, or none: 180 of
  the 205 sample files have no date and give a `missing` time.
- **A trigger's start is not a run.** It is the first moment the trigger may fire, often years ahead
  or behind. The event log and Prefetch say when a task ran.
- **A `.job` file with no last run does not show that the task never ran.** On Windows Server 2025 a task
  made with `schtasks /V1` gets a `.job` file, but after it ran, Task Scheduler reported the run and the
  file still recorded none. The event is then `missing` with "the file records no run".
- **Local time.** A time without a zone is local time on the computer the task belongs to. It is
  converted with the time zone of the collection's own SYSTEM hive, as for the text logs
  ([text-logs.md](text-logs.md#local-times)), and the wall clock and offset stay on the event
  (`time.local`). With no SYSTEM hive the time stays `local` and has no UTC value. A time with `Z` or
  an offset is converted as written.
- A text that is not a time, such as the `$(Arg0)` placeholders of some Windows tasks, is `invalid`
  with the text kept in `time.raw`.

### The body

Short names a responder looks for first: `uri`, `author`, `commands` (one line per action: command and
arguments, or the COM handler's class id), `run_as` (SIDs or names), `enabled`, `hidden`,
`description`. Below them is the whole document: `registration_info`, `triggers`, `principals`,
`settings`, `actions` and `data`, every element and attribute under its own name (attributes with an
`@`). For `.job` files, the fields of [MS-TSCH] 2.4: application, parameters, working directory,
status, exit code, flags, priority, idle settings, and each trigger with its days, weeks and months
spelled out.

A document cut off or damaged part way gives what was read before the damage, a `scheduled_task.damaged` error
and the disposition `partial`; nothing of a file that cannot be read at all is guessed. A task XML over
32 MiB, 200,000 elements or 100 levels deep is not read past that.

## BITS jobs

BITS downloads and uploads files in the background, survives restarts, and can start a program when a
job ends ([SetNotifyCmdLine](https://learn.microsoft.com/en-us/windows/win32/api/bits1_5/nf-bits1_5-ibackgroundcopyjob2-setnotifycmdline)).
MITRE lists its abuse as [T1197](https://attack.mitre.org/techniques/T1197/).

### The files

Microsoft documents neither file. The layout was worked out by others and is read here by Forensicat's
own code (`src/bits.rs`), after ANSSI's
[bits_parser](https://github.com/ANSSI-FR/bits_parser) for the older files and FireEye's
[BitsParser](https://github.com/fireeye/BitsParser) and Fox-IT's
[dissect.target](https://github.com/fox-it/dissect.target/pull/1476) for the database.

- `qmgr.db` is an ESE database read with `sootmark-ese`, like SRUM ([srum.md](srum.md)). Its `Jobs`
  and `Files` tables have two columns, a GUID and a blob. A job's blob names its files by GUID.
- In `qmgr0.dat` and `qmgr1.dat` the files stand inside the job.
- A job starts and ends with a GUID that depends on the BITS version. Between them: type, priority,
  state, id, name, description, the program to run and its arguments, the owner's SID, notification
  flags, a security descriptor, the file list, error counters and times, the program that created the
  job and the HTTP method.
- For a database that was copied while BITS had it open, the transaction logs beside it (`edb.log`,
  `edbXXXXX.log`) are applied on a copy in memory, and `ese_view` says which events come from them
  ([ese-logs.md](ese-logs.md)). If a log is missing, the database is read as collected and gets one
  `bits.dirty_database` warning. The other files beside it (`edb.chk`, `qmgr.jfm`, ...) are listed as
  `unsupported` with the database they belong to.
- Byte-identical copies are read once, as for SRUM. The collector keeps two copies of this folder.

### Deleted jobs

BITS removes a job when its owner completes or cancels it, so the live queue of most machines is
short. The bytes stay until something overwrites them. Forensicat looks through the whole file for the GUIDs
that start a job or a file record, and keeps a hit only when every field it can check is sensible:
type, priority and state in range, an owner that is a SID, text with no control characters, a path that
is a path, times between 1980 and 2200. Such events carry `"recovered": true` and a locator with
`file_offset` instead of `table`, `row` and `page`.

- One job is often found in several versions, written as it moved from `queued` to `transferred`. Each
  version is on the timeline at its own modification time; a creation or completion time they share is
  written once. The manifest counts what was left out as `recovered_events_already_written`.
- A job shows the furthest version of each of its files: the live record, or the recovered one with the
  most bytes transferred. Earlier versions with no time of their own are counted as
  `undated_earlier_file_versions`.
- A recovered file record whose job is gone, and which records no time, is written with a `missing`
  time, so that the address and path are not lost.
- A recovered record may be older than the live queue by years, and its state is the last one written
  at that place in the file, not necessarily the job's last.

### Events and times

All times are FILETIMEs in UTC. The names are those of
[`BG_JOB_TIMES`](https://learn.microsoft.com/en-us/windows/win32/api/bits/ns-bits-bg_job_times).

| `event` | Time |
|---|---|
| `job_created` | when the job was created |
| `job_modified` | when the job was last changed or bytes were last transferred, as Windows reports it |
| `job_completed` | when the transfer finished; absent from a job that has not finished |
| `job_accessed` | when a program last read the job, a time the file keeps and Windows does not report (see below). Written only when it differs from the other three |
| `file_source_modified` | the last write time of the file at its source, as the server or share reported it. It says nothing about when the transfer took place |
| `job`, `file` | a job whose times could not be read, or a file with no time and no job: `missing` |

#### Two times after creation

A record holds four times: creation, two more, completion. BitsParser, bits_parser and dissect.target
call the first of the two in the middle the modification time. Windows does not: the second is what
`Get-BitsTransfer` gives as `ModificationTime`. Forensicat follows Windows, so for some jobs its
modification time differs from theirs, and `job_accessed` is the time they call modification. Two
things show it:

- On the Windows Server 2025 runner, `compare_windows.py` compares every job. Two of them had finished
  when `bitsadmin /list /verbose` and `Get-BitsTransfer` listed the queue, 3 seconds apart. In the file the
  first time is the moment of whichever listing came last, to within 0.2 seconds; both orders were tried.
  The second is the completion time, which is what Windows reports, before and after.
- BITS cancels a job after 90 days with no
  [transfer progress or property change](https://learn.microsoft.com/en-us/windows/win32/bits/group-policies).
  In the public samples the expiry date in the record is 90 days after the second time in 423 of 427
  job records. The other 4 are failed jobs and fit neither. Of the 77 records where the two times are
  clearly apart, none expires 90 days after the first.

No Microsoft page describes the first time. "Last read" is what the runner shows for those two programs;
other actions that leave a job unchanged may move it too. A list of all jobs moves it on every finished job, so
several jobs that share one such time say when somebody, or a tool, listed the queue.

### The body

A job: `job_id`, `name`, `description`, `type`, `priority`, `state`, `owner_sid`, `created_by` (the
program that made the job, since Windows 10), `http_method`, `notify_command`, `notify_arguments`,
`notify_flags`, the times above and `expires`, `error` (code, context, text), retry settings, `urls`,
`local_files` and `files`. A file: `local_file`, `remote_url`, `temp_file` (the `BITxxxx.tmp` name used
during the transfer), bytes done and total, and the volume's path, GUID path and serial number.

A field the record does not hold is null. A job read only in part says why in `notes`.

## Pivots

[pivots.md](pivots.md) has the rules and their sources.

| Rule | Rows |
|---|---|
| `persistence.scheduled_task_file` | one per task file: `registered` or `last_run` |
| `persistence.bits_notify_command` | every event of a job that runs a program when it ends |
| `network.bits_job` | every event of a job, with its URLs, local files, owner and creator |

## Exports

l2tcsv and body file rows are described in [exports.md](exports.md#l2tcsv). Plaso reads `.job` files, and
Forensicat's rows use its names; it has no parser for task XML or BITS.

## Verification

`.github/workflows/tasks-bits.yml` runs all of this on every pull request, except where it says
otherwise. The scripts are in `tools/task-bits-eval`.

| Check | Against | Result |
|---|---|---|
| `compare_task_xml.py` | Python's XML parser (expat): every element and attribute, every time | 205 files, 253 events, no difference |
| `compare_job_plaso.py` | Plaso 20261027's `winjob` parser | 3 files, 13 events, no difference |
| `compare_bits.py` | BitsParser and bits_parser: live records field by field, then every record their carvers find | 31 live jobs and 38 live files, 342 carved jobs and 310 carved files, no difference; 15 jobs and 19 files only Forensicat recovers |
| `compare_dissect.py` | dissect.target's scheduled task and BITS plugins, the latter from [pull request 1476](https://github.com/fox-it/dissect.target/pull/1476), not yet released. Run by hand, not in CI | 5 databases, 30 live jobs, 37 files; 208 tasks with 233 triggers and 208 actions; no difference |
| `compare_windows.py` | Task Scheduler, `Get-ScheduledTaskInfo`, `Get-BitsTransfer` and `bitsadmin` on a Windows Server 2025 runner | 218 tasks and 5 jobs of one run, no difference |
| `tools/verify_output.py` | the bytes of each file, re-read in Python | all 854 events |
| `tests/task_bits.rs` | files made by the test: encodings, line ends, every trigger type, misnamed, cut off and altered files, worker counts, ZIP | |
| `tests/task_bits_samples.rs` | exact counts for each sample, and 42 cut, altered and zeroed copies of three queues | |

The Linux and Windows output for the samples is compared byte for byte.

### Differences, explained

- **BitsParser's bundled ESE reader fails** on the Server 2019, Server 2025 and Velociraptor databases,
  so `compare_bits.py` reads the rows with dissect.esedb and hands them to BitsParser's own job and file
  parsers.
- **Job type.** BitsParser and bits_parser take the constant 0 that stands before the priority for the
  type, so an upload reads "download" there. dissect.target reads the same place as Forensicat.
- **Times of a job with an error.** BitsParser gives the error block one fixed length. It is not fixed,
  so for 8 of the 31 live jobs its times are wrong or absent. They are counted
  (`live_jobs_without_times`) and compared with dissect.target instead.
- **Short file records.** BitsParser skips records under 256 bytes, which are real; the script calls its
  file parser on them directly.
- 29 places where the reference carvers find a job or file have times or paths that make no sense
  (`carved_not_sensible`). Forensicat does not write them.
- **`.job` trigger ends.** Plaso writes a trigger's end date whether or not the trigger's flags say it
  has one. Forensicat follows the flag ([MS-TSCH] 2.4.2.11), as dissect does.
- **`.job` last run.** [MS-TSCH] does not say whether it is local time or UTC. Plaso takes it as UTC and
  the triggers as local time. Forensicat takes both as local, as Wine's Task Scheduler writes it
  ([`atsvc.c`](https://github.com/wine-mirror/wine/blob/master/dlls/schedsvc/atsvc.c) calls
  `GetLocalTime`). This could not be settled on Windows itself, because current Windows does not write the
  field (next point).
- **BITS modification time.** See [Two times after creation](#two-times-after-creation). The scripts
  compare each time with the one the other tool reads at the same place.
- **Author.** Windows' own tasks often keep the author as a reference to a text in a program file, such as
  `$(@%SystemRoot%\system32\defragsvc.dll,-801)`, and Task Scheduler shows the text. Forensicat keeps the
  reference: the program file is not part of the task.
- **BITS changes not saved yet.** BITS does not write every change to its file at once. Two suspended
  jobs had a description that Windows listed before BITS was stopped and no longer listed once it had
  started again, and their modification time went back by 2 to 4 ms. The file has what Windows lists after
  the restart, so `compare_windows.py` compares with that and prints what changed.
- **Tasks Windows is changing.** Windows moves the start of some of its own tasks at any time. In one run
  the service gave a start for `SvcRestartTask` 21 seconds later than its file did. The comparison reads
  the service before and after copying the files. If neither matches, Forensicat has to agree with the
  file as Python's XML parser reads it, and the task is printed and counted (`file_and_service_differ`).
- **Files of no task.** The runner's image has two files under `System32\Tasks` that no task in the
  registry belongs to, left from the accounts it was built with. Forensicat puts them on the timeline, and
  Windows does not list them. `compare_windows.py` prints them (`files_of_no_task`).
- **Precision.** `Get-BitsTransfer` gives milliseconds and the Task Scheduler service whole seconds for a
  time it converts from another zone. The files hold more, and Forensicat keeps it.
- **Once, at-startup, at-logon and when-idle triggers.** dissect.target yields none of these from a
  `.job` file; one sample has one.

## Not covered

- `Schedule\TaskCache` in the SOFTWARE hive is not decoded into tasks. A task whose
  file was deleted is therefore not found.
- The BITS peer cache (`Downloader\Cache`) is not read.
