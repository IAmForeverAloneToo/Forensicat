# Network and processor use by program: SRUM

<!-- covers: srum -->

The System Resource Usage Monitor writes down, about once an hour, what each program of each user
used: bytes sent and received, processor time, bytes read and written, energy.

## What it tells you

- Which program sent how much data, under which user: a first answer to "did data leave?".
- That a program was running in an hour, also when its file is gone.
- When the computer was connected to a network.

Read with care:

- **The time is when the row was written, not when the program ran.** A row covers the time before it.
- The bytes do not say where they went.

## Where it comes from

<!-- targets: windows:execution.srudb; windows:execution.sru_dir; windows:windows_old.srum -->
| On the computer | In a pounce collection | Profiles |
|---|---|---|
| `C:\Windows\System32\sru\SRUDB.dat` | `04_Execution/SRUDB.dat` | quick, standard, full |
| `C:\Windows\System32\sru` | `04_Execution/SRU_Dir` | quick, standard, full |
| `C:\Windows.old\Windows\System32\sru` | `10_WindowsOld/SRUM` | standard, full |
<!-- /targets -->

The database is in use while Windows runs. Its newest rows are in the transaction logs beside it, which
Forensicat applies on a copy ([ese-logs.md](../ese-logs.md)). User names come from the `SOFTWARE` hive of the
same input.

## On the timeline

`source.artifact` is `srum`.

| `kind` | What it is |
|---|---|
| `network_usage` | bytes sent and received |
| `network_connectivity` | a network connection: when it started, how long it lasted |
| `app_resource_usage` | processor time, bytes read and written |
| `app_timeline` | a program's activity up to `EndTime` |
| `push_notification` | notifications received |
| `energy_usage`, `energy_usage_long_term`, `energy_estimation` | battery and energy |
| `vfu` | records of the provider `vfuprov` |
| `other_provider` | a table Forensicat has no name for |

## Example

Programs that sent more than a million bytes in an hour. Columns: user, program, sent, received.

<!-- example: srum -->
```sh
jq -r 'select(.srum.kind? == "network_usage" and .srum.columns.BytesSent > 1000000 and .srum.app)
  | [.time.value, .srum.user_sid, (.srum.app | split("\\") | last),
     .srum.columns.BytesSent, .srum.columns.BytesRecvd] | join("  ")
  ' out/timeline.jsonl | head -6
```

```text
2022-05-28T03:28:00.0000000Z  S-1-5-18  wuauserv  3394272  1536932
2022-05-28T03:28:00.0000000Z  S-1-5-21-2209459975-2648094048-902850153-1001  DiagTrack  1478456  949102
2022-05-28T03:28:00.0000000Z  S-1-5-21-2209459975-2648094048-902850153-1001  DoSvc  6281024  161033088
2022-05-28T03:28:00.0000000Z  S-1-5-21-2209459975-2648094048-902850153-1001  wuauserv  1431172  1936118
2022-05-28T19:58:00.0000000Z  S-1-5-21-2209459975-2648094048-902850153-1001  msedge.exe  3134386  15073881
2022-07-03T02:06:00.0000000Z  S-1-5-21-2209459975-2648094048-902850153-1001  DoSvc  1266312  32016022
```

More: [srum.md](../srum.md).
