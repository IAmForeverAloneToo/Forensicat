# Programs that crashed or hung: error reports

<!-- covers: windows_error_report -->

Windows Error Reporting writes a `Report.wer` when a program crashes, hangs or reports a fault
itself.

## What it tells you

- That a program ran, where its file was, its SHA-1 (in `target_app_id`), and which modules it had loaded.
  The report stays when the program is gone.

## Where it comes from

<!-- targets: windows:execution.wer_system; windows:execution.wer_user -->
| On the computer | In a pounce collection | Profiles |
|---|---|---|
| `C:\ProgramData\Microsoft\Windows\WER\{ReportArchive,ReportQueue,Temp}` | `04_Execution/WER/<folder>` | standard, full |
| `C:\Users\<user>\AppData\Local\Microsoft\Windows\WER` | `04_Execution/WER/Users/<user>` | standard, full |
<!-- /targets -->

## On the timeline

`source.artifact` is `windows_error_report`.

| `kind` | When |
|---|---|
| `error_report` | the crash or fault |
| `error_report_sent` | the report was sent to Microsoft |

## Example

<!-- example: windb -->
```sh
jq -r 'select(.windows_error_report.kind? == "error_report")
  | [.time.value, .windows_error_report.event_type, .windows_error_report.app_path] | join("  ")
  ' out/timeline.jsonl
```

```text
2021-11-22T15:39:49.0207334Z  MpTelemetry  C:\Program Files\Windows Defender\MpCmdRun.exe
2022-02-06T04:09:49.5519640Z  WindowsWcpOtherFailure3  C:\Windows\WinSxS\amd64_microsoft-windows-servicingstack_31bf3856ad364e35_10.0.19041.1371_none_7e1bd7147c8285b0\TiWorker.exe
2022-02-08T20:53:12.0192218Z  WindowsWcpOtherFailure3  C:\Windows\WinSxS\amd64_microsoft-windows-servicingstack_31bf3856ad364e35_10.0.19041.1525_none_7e00daaa7c97a563\TiWorker.exe
2022-02-13T03:54:23.0133525Z  StoreAgentScanForUpdatesFailure0  C:\Windows\System32\svchost.exe
2022-02-13T03:54:23.6471489Z  StoreAgentScanForUpdatesFailure0  C:\Windows\System32\svchost.exe
2022-10-04T11:00:00.0000000Z  test_event_type  test_app_path
```

## Not read

The memory dumps and the other files beside a report.

More: [windows-app-activity.md](../windows-app-activity.md#error-reports).
