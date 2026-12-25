# Microsoft Defender's support logs: MPLog

<!-- covers: defender_log -->

Defender writes a log for Microsoft's support: `MPLog-*.log`, with `MPDetection-*.log` and `MpCmdRun.log` beside it.

## What it tells you

- Threats found and what was done about them.
- **Programs that ran**: `scan_time` lines name processes and how long Defender spent on the files they opened.
- Files and folders that were excluded from the scan.

Read with care:

- A `scan_time` line is written later than the process ran, and a process that cost no time is not in the log.
- A log says only in part which clock it uses. Where Forensicat had to choose, the event has a note.

## Where it comes from

<!-- targets: windows:live.defender_support_logs; windows:live.defender_mpcmdrun_log -->
| On the computer | In a pounce collection | Profiles |
|---|---|---|
| `C:\ProgramData\Microsoft\Windows Defender\Support` | `09_LiveData/Defender/Support` | quick, standard, full |
| `C:\Windows\Temp\MpCmdRun.log` | `09_LiveData/Defender/MpCmdRun.log` | quick, standard, full |
<!-- /targets -->

## On the timeline

`source.artifact` is `defender_log`.

| `kind` | What it is |
|---|---|
| `detection`, `detection_added`, `detection_cleaned`, `threat_actions`, `file_blocked`, `command_line_threat` | a threat, and what was done |
| `scan_time`, `behavior_telemetry`, `first_scan_on_volume`, `original_file_name` | a program and what it touched |
| `resource_scan`, `memory_scan`, `scan_unsuccessful`, `engine_result`, `signature_match`, `reputation_query`, `command_line_lowfi` | scans and their results |
| `exclusion`, `process_exclusion`, `tamper_protection`, `protection_counters`, `versions` | settings and state |
| `log_started`, `log_stopped`, `service_started`, `service_stopped`, `mpcmdrun_started`, `mpcmdrun_ended` | Defender itself |
| `message` | any other line |

## Example

<!-- example: applog -->
```sh
jq -r 'select(.defender_log.kind? == "detection")
  | [.time.value, .defender_log.threat, .defender_log.resources[0].path] | join("  ")
  ' out/timeline.jsonl | head -4
```

```text
2023-01-27T15:33:07.6980000Z  HackTool:MSIL/RndGen!MD5  C:\Users\user987\Documents\executable.exe
2023-10-18T02:50:46.9450000Z  Trojan:JS/SharpShooter.A  C:\Temp\APTSimulator-master\APTSimulator-master\download\cactus.js
2023-10-18T02:50:50.6650000Z  HackTool:JS/Jsprat  C:\Temp\APTSimulator-master\APTSimulator-master\toolset\b.jsp
2023-10-18T02:50:51.1170000Z  Backdoor:PowerShell/Powercat.A  C:\Temp\APTSimulator-master\APTSimulator-master\toolset\nc.ps1
```

More: [app-logs.md](../app-logs.md).
