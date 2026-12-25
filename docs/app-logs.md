# Defender support logs, remote access tools, PowerShell history and Intune logs

Forensicat reads the text logs that Microsoft Defender, AnyDesk, TeamViewer, PowerShell and the Intune
Management Extension keep, and the few files a ScreenConnect (ConnectWise Control) server and client
leave. [pounce](pounce.md) collects all of them. The samples are listed in
[samples.md](samples.md#application-log-samples).

A file is recognised by its content; only PowerShell's history needs its name, as it is plain
commands. A renamed copy is read. A file with the name of one of these logs and other content is
`unsupported`, with the reason. UTF-8, UTF-16 with or without a byte order mark, and either line end
are read.

## What is read, and whose clock it is

Most of these logs write a time without saying of which zone. Forensicat converts it only with what
the log itself states, or else with the collection's own time zone (from its SYSTEM hive, as for
[the other text logs](text-logs.md#local-times)). With neither, the time stays `local`.

| Artifact | Files | Time |
|---|---|---|
| `defender_log` | `MPLog-*.log` and `MPDetection-*.log` in `ProgramData\Microsoft\Windows Defender\Support` | lines: UTC (`Z`), or the offset they carry; without either, see below. Blocks: local, converted with the log's own header (below) |
| `defender_log` | `MpCmdRun.log`, one part per run of Defender's command line tool | local, nothing in the log says which zone |
| `anydesk_log` | `ad.trace`, `ad_svc.trace` and rotated copies; `connection_trace.txt`; `file_transfer_trace.txt` | UTC ([RULER](https://ruler-project.github.io/RULER/remote/AnyDesk/), [dissect.target](https://github.com/fox-it/dissect.target/blob/46c4a45c3548df9e6fa87cedf027a55222af6c2d/dissect/target/plugins/apps/remoteaccess/anydesk.py)). The two lists have whole minutes only |
| `teamviewer_log` | `TeamViewer*_Logfile*.log` | local; each start of the program writes the offset (`Start: ... (UTC-8:00)`), which converts the lines around it |
| `teamviewer_log` | `connections_incoming.txt`, `Connections.txt` | UTC ([Ben's IR Notes](https://benleeyr.wordpress.com/2020/05/19/teamviewer-forensics-tested-on-v15/), [RULER](https://ruler-project.github.io/RULER/remote/TeamViewer/)) |
| `screenconnect_config` | a server's `User.xml`; a client's `user.config` | as the XML writes it |
| `screenconnect_database` | a server's `Session.db` (SQLite), read like the [browser databases](browser.md), with a `-wal` or `-journal` beside it | .NET ticks, UTC |
| `powershell_history` | PSReadLine's `*_history.txt`, also under the name `PSReadLine_history.txt` some collectors give it | none: the file holds commands only ([History.cs](https://github.com/PowerShell/PSReadLine/blob/master/PSReadLine/History.cs)) |
| `cmtrace_log` | any log in the format Configuration Manager's CMTrace reads: Intune's `IntuneManagementExtension.log`, `AppWorkload.log`, `AgentExecutor.log` and others | local, sometimes with a number (below) |

### Defender's header

Microsoft does not document the format. Each start of the service writes the same moment twice, in
local time and in UTC:

```text
Started On 07-01-2024 08:00:00
Current time: 07/01/2024 06:00:00.123456700 UTC (22593 ms since boot)
```

The difference is the computer's offset for that run, and it converts the local times of the blocks
that follow (resource scans, threat actions, behavior telemetry, protection counters). On the public
samples this can be checked from the log alone: a telemetry block carries its process's creation time as a
FILETIME too, and that is 0 to 7 seconds before the converted time in every one.

The digits after the point are a count of nanoseconds without its leading zeros: `.61348100` is 61 ms, not
613 ms, as the timed lines right after such a header show.

Newer versions of Defender leave out the `Z`. Such a line is UTC or local, whichever of the header's two times the
first one goes on from. Without a header that settles it, it is read as UTC, and the event has a note that
says so. That is not documented either. The reasons: every line that does name a zone is in UTC, and
[DLEAPP's author](https://github.com/abrignoni/DLEAPP/pull/665) found three lines without `Z` 3 to 22 ms after
file writes recorded in UTC. The file's report entry has the count, `lines_without_a_zone_read_as_utc`.

A command line that Defender reports is written with its own line ends. It is one event, to the last line that
ends with `)` before the next entry, or to the next entry when Defender cut it.

A line with no time belongs to the timed line above it. It gets that time, and `time.field` is
`mplog.time_above`.

### CMTrace's number

`time="13:29:43.373-330"` carries a distance from UTC in minutes, and its sign depends on who wrote it:

- Configuration Manager writes Windows' bias, where
  [UTC = local time + bias](https://learn.microsoft.com/en-us/windows/win32/api/timezoneapi/ns-timezoneapi-time_zone_information).
- Scripts that copy the format take `Win32_TimeZone.Bias`, where
  [UTC = local time - bias](https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/win32-timezone),
  and which leaves out daylight saving. Many put a `+` in front of it whatever it is, so `+-300` is
  certainly a script's.

Where the collection's time zone has that distance, either way round, the zone decides. Otherwise a `+-`
number is read as a script's and any other as Windows' bias. `time.local.zone` says which was
done. A script that writes `-300` without the `+`
([one that does](https://www.powershellgallery.com/packages/PSCCMClient/0.1.6/Content/Public%5CWrite-CCMLogEntry.ps1))
looks like Windows' bias, so without a SYSTEM hive its UTC time can be wrong by twice the offset. The text as
written is in `time.raw`.

Intune's own logs write no number.

## Events

Every event has a `kind`, the line it starts at, `lines` where it has more than one, and `file_offset`.

| Artifact | `kind` | Body |
|---|---|---|
| `defender_log` | `scan_time`: how long Defender spent on the files a process opened | process, PID, times, count, the slowest file, estimated impact |
| | `behavior_telemetry` | image, PID, process creation time, operations, target file, threat level |
| | `detection`, `detection_added`, `detection_cleaned`, `threat_actions` | threat, resources (type and path), action, result |
| | `resource_scan`, `file_blocked`, `scan_unsuccessful`, `memory_scan`, `engine_result`, `signature_match`, `reputation_query`, `first_scan_on_volume`, `original_file_name` | path or resource, process, result |
| | `command_line_lowfi`, `command_line_threat` | the command line |
| | `exclusion`, `process_exclusion`, `protection_counters`, `tamper_protection`, `versions` | what was excluded, the counters, the versions |
| | `log_started`, `log_stopped`, `service_started`, `service_stopped`, `mpcmdrun_started`, `mpcmdrun_ended` | product, exit code, command line and output |
| `anydesk_log` | `incoming_session`, `outgoing_session`, `session_rejected`, `session_request`, `session_accepted`, `session_stopped`, `outgoing_connection` | the other side's ID, alias and name, and how it was accepted |
| | `remote_address`, `remote_client`, `own_address`, `own_id` | `Logged in from` is the other side's address. `External address` is this computer's own ([a correction](https://www.inversecos.com/2021/02/forensic-analysis-of-anydesk-logs.html) under the best known write-up) |
| | `transfer_started`, `transfer_finished`, `files_prepared`, `download_started`, `download_finished` | file, direction, progress ([NCC Group](https://nccgroup.com/us/research-blog/the-dark-side-how-threat-actors-leverage-anydesk-for-malicious-activities)) |
| `teamviewer_log` | `session_started`, `session_ended` | partner ID and name, account, kind of connection |
| | `program_started`, `incoming_session`, `authentication`, `partner_connected`, `participant_added` | the start block's versions and IDs, how the login was made, who took part |
| `screenconnect_config` | `account_created`, `account_last_login`, `account_password_changed`, `account_locked_out`, `account_last_active`, `account_date`, `account`, `settings` | the account's own fields; the settings |
| `screenconnect_database` | `session_created`, `connected`, `disconnected`, `command_queued`, `command_run`, `files_copied`, `files_run`, `tool_queued`, `session_ended`, `session_event` | the row, the session's name, and the [name of the event type](https://github.com/jacobeturpin/python-screenconnect/blob/master/screenconnect/enumerations.py) |
| `powershell_history` | `command` | command, number, user (from the path), host program |
| `cmtrace_log` | `message`, `warning`, `error` | text, component, thread, source file |

A line of a log that says nothing with a kind of its own is `message`, whole.

**What they prove.** Defender's `scan_time` lines "can show evidence of execution, file access and count
of file access" ([CrowdStrike](https://www.crowdstrike.com/en-us/blog/how-to-use-microsoft-protection-logging-for-forensic-investigations/)),
but the line is written later than the process ran, and a process that cost Defender no time is not in
it. PowerShell's history holds what was typed at a prompt, not what ran; PSReadLine
does not write a command it takes for sensitive, one with `password` or `token` in it for example
([History.cs](https://github.com/PowerShell/PSReadLine/blob/master/PSReadLine/History.cs)).

## What is left out

Values whose name contains `password`, `hash`, `salt`, `secret`, `token`, `privatekey` or `encryptionkey` in
ScreenConnect's files are not written to any output. The event lists their names in `left_out`.

Not read, and reported as `unsupported` where they are in the input:

- AnyDesk's `service.conf`, `system.conf` and `user.conf`, which hold its private key and password hash,
  and its chat files;
- ScreenConnect's `security.db`;
- pounce's `Defender\Detections.log` when it does not have the form of one of the logs above.

## Damage

A line that has none of its log's forms is an error with its place (`anydesk.line`, `teamviewer.line`,
`cmtrace.line`, `mplog.invalid_time`) and the file is `partial`; the rest is read. Of errors about single
lines, 50 of a kind are written, then their count. A block cut by the end of the file is an event with what
is there and a note. A date that does not exist is an event with an `invalid` time and the text. An empty
file with the name of one of these logs is `parsed_no_events`.

## Verification

`tools/applog-eval/run.sh` compares every event of the public samples with Plaso and dissect.target, and
`.github/workflows/app-logs.yml` runs it for every change. Every difference is in a counted category of
`tests/fixtures/applog-expected.json`; a new one fails.

| Reference | Compared | Result |
|---|---|---|
| Plaso 20261027 | 1,013 lines of TeamViewer's log, 4 connection times, 20 CMTrace entries | text and wall clock all the same. UTC differs for all 1,013, because Plaso does not use the offset the log states, and for 8 CMTrace entries, because Plaso subtracts Windows' bias |
| dissect.target 3.25.1 | 435 AnyDesk lines, 2 transfers, 1,015 TeamViewer lines, 2 connection times, and 646 Defender events of 14 kinds | all the same. Forensicat has 71 more events of these kinds, whose lines dissect's patterns do not match |
| Intrinsec's [mplog_parser](https://github.com/Intrinsec/mplog_parser) | 641 rows from the two real MPLogs | run by hand. Each is in Forensicat's output, among them the 12 telemetry blocks dissect leaves out, with the same values |

`tools/verify_output.py` finds every event's lines again with code of its own and compares the time, the text and
the main fields: all 7,279 events of the samples and all 68 of the made-up files.
`tests/applogs.rs` covers clocks, damage, renamed files, a ZIP, secrets and the exports;
`tests/applogs_samples.rs` has the exact counts.

## Not verified

- **ScreenConnect**: no public `User.xml`, `user.config` or `Session.db` was found, so the readers follow
  published names only ([KapeFiles](https://github.com/EricZimmerman/KapeFiles/blob/master/Targets/Apps/ScreenConnect.tkape),
  [Velociraptor](https://docs.velociraptor.app/exchange/artifacts/pages/screenconnect/), the enumeration above) and
  the tests use made-up files. Where a name is a guess, such as `User.xml`'s dates, the reader takes
  every value that is a date, under the file's own name for it.
- **AnyDesk's rejected sessions and outgoing connections, TeamViewer before version 15, and
  `MpCmdRun.log`**: made-up lines only, after published descriptions and excerpts.
- **Intune**: the public samples with Intune's names are themselves made up by the project they come from;
  the format is the one of Plaso's Configuration Manager sample.
- **Defender's lines without `Z`**: in no public sample, so the tests use made-up lines.
- **Defender in another language**: only English logs were seen.
