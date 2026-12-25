# One row per program

`forensicat timeline` writes one row for each program that the input shows ran, with every sign of it from
every source in that row:

- `programs/programs.jsonl`: everything, with references to the timeline. Schema `forensicat.program/1`.
- `programs/programs.csv`: the same rows with the main columns, for a spreadsheet.

Both are made from `timeline.jsonl` after it is written. Nothing is read from the evidence again, so each
statement in a row can be checked against timeline lines, and `tools/verify_programs.py` does that for every
row, without sharing code with the parser.

The table covers the whole input. Give each computer a run of its own: when an input holds several, the
same program on two of them is one row, and `computers` names those whose records say where they are from.

## What counts as a sign

A sign is a record that only exists because the program was running. There are two classes:

- `start`: the time is when the process started. These make up the runs of a row.
- `seen`: it ran, and the time is something else: when the record was written, the end of a run, or an hour
  in which it was active. A record of the first class that has no valid time counts as `seen`.

| Source | Record | Class | Program | Process ID |
|---|---|---|---|---|
| `security_4688` | Security 4688 | start | `NewProcessName` | `NewProcessId` |
| `security_4688_parent` | the same record | seen | `ParentProcessName` | `ProcessId` |
| `security_event` | every other Security record with one of these fields; a sign for each | seen | `ProcessName`, `CallerProcessName`, `Application`, `TargetProcessName` | `ProcessId`, `CallerProcessId`, `ProcessId` or `ProcessID`, `TargetProcessId` |
| `sysmon_1` | Sysmon 1 | start | `Image` | `ProcessId` |
| `sysmon_1_parent` | the same record | seen | `ParentImage` | `ParentProcessId` |
| `sysmon_event` | every other Sysmon record with one of these fields; a sign for each | seen | `Image`, `SourceImage`, `TargetImage` | `ProcessId`, `SourceProcessId`, `TargetProcessId` |
| `application_error` | Application Error 1000, a crash | start, at the start time in the record; seen, at the record's time, when that is missing or later than the record | value 11 (path), or value 1 (name) without a path | value 9 |
| `task_scheduler_129` | TaskScheduler 129, task process created | start | `Path` | `ProcessID` |
| `task_scheduler_200` | TaskScheduler 200, action started | start | `ActionName` | |
| `task_job_last_run` | a `.job` file's last run | start | `application` | |
| `prefetch` | each run time in a Prefetch file | start | see below | |
| `userassist` | an entry with a run count above zero | start; seen without a time when it has none | `name_with_known_folder_path`, or `name` | |
| `bam` | BAM and DAM entries | seen | `path` | |
| `pca_app_launch` | `PcaAppLaunchDic.txt` | start | `path` | |
| `srum_app_resource_usage`, `srum_network_usage`, `srum_app_timeline` | the `recorded` event of each row with `app_id_type` 0 or 2 | seen | `app` | |
| `defender_scan_time` | MPLog, a process whose file use was scanned | seen | `process` (a name) | `pid` |
| `defender_behavior` | MPLog behavior telemetry | start, at `process_creation_time`; seen, at the event's time, without one | `image_path` | `pid` |
| `powershell_transcript` | `transcript_start` | seen | first word of `host_application` | `process_id` |
| `windows_timeline` | `activity_started` of type 5 (opened) and 6 (in focus) | seen | `application` | |
| `app_permission_registry` | a ConsentStore key's `app_permission_use` events with a time | seen | `path`, or `package_family_name` | |
| `app_permission_database` | `CapabilityAccessManager.db`, `permission_use_started` and `permission_use_stopped`, also of a refused use | seen | `path`, or `package_family_name` | |
| `app_interactivity` | EventTranscript, `Win32kTraceLogging.AppInteractivitySummary` | start, at the start time in `AppSessionId`; seen, at the event's time, without one | `file_name` (a name) or `package` of `application` | in `AppSessionId` |
| `error_report` | `Report.wer`, `error_report` | start, at the start time in `app_session_guid`; seen, at the event's time, without one | `app_path`; when that is no path, `file_name` (a name) or `package` of `target` | in `app_session_guid` |
| `recall_window` | Recall `window_event` with a program of its own | seen | `app_path` | |
| `recall_dwell_time` | Recall `app_dwell_time` | seen | `app_id` | |
| `etl_process_start` | kernel trace `Process/Start` | start | see below | `ProcessId` |
| `etl_process_seen` | `Process/DCStart`, `Process/DCEnd`, `Process/End` | seen | see below | `ProcessId` |
| `live_process` | a running process with a start time (`process_started`) | start | `image_path`, or `name` | `pid` |
| `live_process_seen` | a running process without one (`seen`) | seen | `image_path`, or `name` | `pid` |
| `audit_exec` | Linux audit `program_executed`, unless `success` is `no` | start | `exe` | `pid` |
| `audit_event` | every other audit event with `exe` and `pid` | seen | `exe` | `pid` |
| `audit_sudo`, `syslog_sudo`, `journal_sudo` | `sudo_command`, and in syslog and the journal `pkexec_command` | start | first word of the command | |
| `syslog_cron`, `journal_cron` | `cron_command` | start | first word of the command | |
| `journal_exe` | a systemd journal entry with `_EXE` | seen | `_EXE` | `_PID` |

- **Prefetch** names the program and not its folder. The path is that of the loaded file whose name, in upper
  case and cut to 29 characters, is the executable's; when there is none, or more than one, only the name is
  used. The timeline has the list of loaded files on the event of the file's latest run; the path goes for
  all its runs.
- **Kernel traces** give a name (`ImageFileName`) and a command line. The path is the command line's first
  word when that ends in the same name, and otherwise only the name is used. The idle process (ID 0) is no
  program.
- **First word** of a command line: up to the next quote when it starts with one, otherwise up to the first
  space or tab. A `sudo` or `cron` command counts only when that is a full path of plain characters (letters,
  digits and `/._+-@:,%=~`). A refused command never counts, and neither does a failed one in the audit log.
- **Task actions** count when they are a path or end in `.exe`. A COM handler is not a program file.
- **Application session IDs** have the form `00001ec8-0001-000a-87fc-cd0d4493d701`: the process ID, the session, the boot
  number, and the bytes of the process's start time, a FILETIME, in the order they are stored. A start time that is
  zero or later than the record's own time is not used. Several records of one process then give one run.
- **Hashes** of an EventTranscript or permission record are the program's. An error report's is that of its `target`, and
  is used when the target's name is that of the path, or when there is no path. The SHA-1 `11` and 38 zeros,
  which the public EventTranscript sample has for three different files, is left out.
- A Security, Sysmon or Task Scheduler field counts only when it holds a path (a task action also as a name).

### What does not count

- **Amcache and ShimCache** list files that were there. They do not prove a run
  ([registry-artifacts.md](registry-artifacts.md)), so they never make a row. A row that exists shows
  them under `files`, which gives a hash and the file's own time.
- **Typed commands** (shell histories, PSReadLine): typing is not running, and they rarely hold a path.
- **Shortcuts** (names that end in `.lnk`), which UserAssist and Timeline have many of: they say what was clicked, not what started. The program
  itself has an entry of its own.
- **Autostarts, services, scheduled task definitions, jump lists and shortcuts**: settings or documents.
- **Permission records** that a program was last observed or a prompt was shown, and Recall's window events that only
  other events tie to a program.
- `PcaGeneralDb` files, whose columns are not documented, and Application Hang (1002), for which there is no
  public sample to check a reader with.
- Syslog lines, which give the name a program chose for itself.

`not_used` in the manifest counts records of the sources above that name no program.

## Which records are the same program

A program is a file, so a row's `program` is its path, written so that the same file gets the same text from
every source:

1. Quotes and spaces around it are removed. A path that starts with `/` is a Linux path: a final ` (deleted)`
   is removed and nothing else changes.
2. Everything else is put in lower case. `\\?\UNC\` becomes `\\`; `\\?\` and `\??\` go.
3. A leading `{GUID}\` of a Windows known folder is replaced with its default path, from
   [the table](../src/registry/artifacts/folders.rs) made from Microsoft's list.
4. A leading `\systemroot`, `%systemroot%` or `%windir%` becomes `\windows`; `%systemdrive%` and ShimCache's `sysvol` go;
   `%programfiles%` becomes `\program files`; `%programfiles(x86)%` `\program files (x86)`;
   `%programdata%` and `%allusersprofile%` `\programdata`; `%public%` `\users\public`. In UserAssist,
   `%userprofile%`, `%appdata%` and `%localappdata%` become `\users\<name>`,
   `\users\<name>\appdata\roaming` and `\users\<name>\appdata\local` when the hive's own file name has
   `\users\<name>\` in it. Other variables stay.
5. After a drive letter, `/` becomes `\`. The drive letter, `\volume{...}` or `\device\harddiskvolume...` is
   removed: Prefetch and SRUM name a volume in a way nothing else ties to a letter. `paths` keeps every form
   that was seen.
6. SRUM ends some paths with service names in brackets: when a SRUM path ends in `]`, it is cut before the
   first ` [`.
7. The folder of a Store app holds its version, `\windowsapps\name_1.2.3.4_x64__publisher\`. It is cut to the
   package family, `name_publisher`, so an update does not make another program.

`kind` says what `program` is:

| `kind` | When | `program` |
|---|---|---|
| `path` | there is a path | the text above |
| `package` | a Store app's package name or application ID (`family!app`), and no file | the package family |
| `app_id` | another application ID of UserAssist, Timeline or Recall, such as `Microsoft.Office.OUTLOOK.EXE.15` | the ID in lower case |
| `name` | only a file name, or a process without a file such as `System` | the name in lower case |

SRUM's App Timeline writes `!!name!link time!size!` for a program outside a package: that is a name.
Text without a backslash is a package when, up to any `!`, it is a full package name (five parts joined by
`_`) or a family (a name, `_` and 13 letters or digits); a name when it ends in `.exe`, `.com`, `.scr`, `.bat`,
`.cmd` or `.pif`; and otherwise an application ID in UserAssist, BAM, Timeline and Recall and a name elsewhere. `*PID...`, which Timeline writes
when it knows only a process ID, names nothing.

**A record with only a name or a package goes to the row of a path when exactly one path in the input has that
name, or exactly one `.exe` path is in that package.** The paths looked at are those of all signs and of Amcache
and ShimCache. Each group in
`signs` says how it was tied: `matched_by` is `path`, `package` or `name` (or `app_id`). With several candidates
the record keeps a row of its own, and `same_name` lists them: choosing one would be a guess. A match by name is
also weaker than a path. The file could have been somewhere no artifact in the input shows.

## Counting evidence once

**Copies of a record.** A snapshot, a backup or a second collection can hold the same record again. It is
counted once, and `copies` says how many more there were. Records are the same when they have the same time and
the same values here (a missing value is the same as an empty one):

| Source | Values |
|---|---|
| event logs | source, computer, channel, event ID, record ID, process ID, program |
| `prefetch` | executable, Prefetch hash |
| `userassist` | the hive's own file name, GUID, entry name, run count |
| `bam` | account, path |
| `srum_...` | table, row ID, application, account |
| `windows_timeline` | activity ID |
| `app_permission_registry` | the hive's own file name, key, value name |
| `app_permission_database` | `kind`, account, permission, program |
| `app_interactivity` | account, session ID, program |
| `error_report` | report ID, `app_path` |
| `recall_window` | the event's number and name, program |
| `recall_dwell_time` | application ID |
| `live_process...` | host, process ID, name |
| `audit_...` | serial number, process ID, program |
| `journal_...` | boot ID, monotonic time, entry hash |
| `etl_...` | process key, process ID, name |
| `task_job_last_run` | application, parameters |
| `pca_app_launch` | path, **in another file** |
| `powershell_transcript` | host application, process ID, machine, **in another file** |
| `defender_scan_time` | process, process ID, text, **in another file** |
| `defender_behavior` | path, process ID, GUID, signature ID, creation time, **in another file** |
| `syslog_...` | host, process ID, message, **in another file** |

Records of the last five have no number of their own, so two equal ones in one file are two records.

**One run in several sources.** Signs of class `start` in one row are taken in time order. A sign belongs to a
run that began at most 5 seconds before it when

- neither process ID or computer contradicts the run's (computers are compared up to the first dot), and
- the process ID is the same, or the run has no sign from the same source yet.

When several runs fit, one with the same process ID is taken first, then the latest. Otherwise the sign
begins a new run. So a process in Security 4688, Sysmon 1, Prefetch and a process list is one run with four signs.

`runs.count` is therefore the number of different starts that are on record, not how often the program ran:
Prefetch keeps the last eight times and UserAssist one. Their own counters are in `reported_run_counts`, as
the artifact has them, and are never added up. Two starts within 5 seconds that two sources without process IDs each saw
half of are counted as one.

## A row

| Field | Meaning |
|---|---|
| `kind`, `program`, `name` | see above. `name` is the last part of a path |
| `paths`, `paths_total` | the forms it was written in |
| `first_sign`, `last_sign` | references to the earliest and latest sign with a time |
| `runs` | `count`, `first`, `last`, and in `shown` the first 10 and last 10 runs, with `not_shown` between them. Each has `time` (its earliest sign), `pid`, `computer`, `user`, `command_line`, `parent` and `signs` |
| `reported_run_counts` | the highest counter per Prefetch file or UserAssist entry: `source`, `of`, `run_count`, reference |
| `signs` | per source and `matched_by`: `class`, `count`, `without_time`, `copies`, `first`, `last` |
| `computers`, `users`, `command_lines`, `parents`, `hashes` | different values in timeline order, each with `..._total` |
| `files` | `amcache`: one reference per SHA-1; `shimcache`: one per file modification time |
| `same_name` | for a name or package row: paths it could belong to |

Lists hold at most 20 values; the totals are always complete. A reference has the timeline line's number and
SHA-256, the sign's time, the source ID, the file's path and the locator. `users` are as the source has them:
an account name, a SID (BAM, SRUM) or a profile folder (UserAssist). For 4688 it is the target account when the
record has one, for `sudo` the account the command ran as.

Rows are sorted by `kind` (path, package, app_id, name) and then `program`.

The CSV has one line per row: `kind, program, name, first_sign_utc, last_sign_utc, runs, first_run_utc,
last_run_utc, prefetch_run_count, userassist_run_count, signs, copies, sources, computers, users, sha1, sha256`.
The two run counts are the highest single counter. Values of a list are joined with `; `. A cell that starts with
`=`, `+`, `-`, `@`, a tab or a carriage return gets a `'` in front, so that a spreadsheet does not run it as a formula.

## Limits

- A path does not prove which file was there: a file can be replaced, and two drives can hold the same path.
- `C:\PROGRA~1\...`, a symbolic link, or `/bin/bash` where `/bin` is a link to `/usr/bin`, is a row of its own. The timeline does not say what it leads to.
- The path of a process in a Linux container is the path in there, so `/usr/bin/python3` can be two files.
- For a script the program is the interpreter. The command line shows the script.
- `%ProgramFiles%` and the known folders are taken at their default places.
- Timeline can hold activities synchronized from the user's other devices.
- BAM's time can be the end of a run, SRUM's is when the hour's row was written.
- No row does not mean that a program did not run. The manifest and report show which sources were there.

## Checks

`tools/verify_programs.py <out>` makes the table again from `timeline.jsonl`, by the rules on this page, and
compares every field of every row, the CSV, and the counts in the manifest. It runs in CI over the public
samples of every source, with the exact number of rows and runs each set must give, so that two programs that
both find nothing do not pass. The parser also reads both files back and compares the counts before it reports success.

## Sources

- 4688, 4689 and the other Security records: [Microsoft's event pages](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4688). Sysmon: [Microsoft](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon).
- Task Scheduler 129: [Microsoft](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-r2-and-2008/cc774964(v=ws.10)) for its meaning. No public sample has 129 or 200, so those two are only tested with made-up records.
- Application Error 1000: [Microsoft](https://learn.microsoft.com/en-us/troubleshoot/windows-server/performance/troubleshoot-application-service-crashing-behavior) shows the message with the process ID, start time and path; the order of the values is that of the public samples.
- SRUM as a record of what ran: [Magnet Forensics](https://www.magnetforensics.com/blog/srum-forensic-analysis-of-windows-system-resource-utilization-monitor/) and [SANS ISC](https://isc.sans.edu/diary/21927).
- BAM's two times: [Maxim Suhanov](https://dfir.ru/2020/04/08/bam-internals/).
- Application session IDs: [YAYA's page on Report.wer](https://yaya.lsv.jp/report_wer/) (Japanese) decodes the process ID and
  the start time. The public samples agree: in all 152 summaries of the EventTranscript sample the boot number is the event's own
  `bootId`, and the start lies within 4 seconds of the program's first activity as the summary counts it.
- MPLog: [CrowdStrike](https://www.crowdstrike.com/en-us/blog/how-to-use-microsoft-protection-logging-for-forensic-investigations/).
- Every other field is described, with its sources, on the page of its artifact:
  [shell-artifacts.md](shell-artifacts.md), [registry-artifacts.md](registry-artifacts.md),
  [text-logs.md](text-logs.md), [srum.md](srum.md), [app-logs.md](app-logs.md),
  [windows-sqlite.md](windows-sqlite.md), [windows-app-activity.md](windows-app-activity.md), [etl.md](etl.md), [linux-logs.md](linux-logs.md),
  [journal.md](journal.md), [live-data.md](live-data.md).
