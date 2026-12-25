# Logs of Intune and Configuration Manager

<!-- covers: cmtrace_log -->

The Intune agent and Configuration Manager write logs in one form, which Microsoft's viewer CMTrace reads.

## What it tells you

- Which programs and scripts were sent to the computer and run by its management, and what came of it.

Read with care: the times are local. Some programs write the distance from UTC beside them, with a sign that
depends on the program. `time.local.zone` says how Forensicat read it.

## Where it comes from

<!-- targets: windows:execution.intune_logs; windows:execution.ccm_logs -->
| On the computer | In a pounce collection | Profiles |
|---|---|---|
| `C:\ProgramData\Microsoft\IntuneManagementExtension\Logs` | `04_Execution/IntuneManagementExtension_Logs` | standard, full |
| `C:\Windows\CCM\Logs` | `04_Execution/CCM_Logs` | standard, full |
<!-- /targets -->

## On the timeline

`source.artifact` is `cmtrace_log`, and `kind` is `message`, `warning` or `error`.

## Example

<!-- example: applog -->
```sh
jq -r 'select(.cmtrace_log)
  | [.time.value // .time.local.wall_clock, .cmtrace_log.kind, .cmtrace_log.component, .cmtrace_log.message]
  | join("  ") | .[:120]' out/timeline.jsonl | head -4
```

```text
2014-11-24T09:52:13.8270000Z  message  PeerDPAgent  Some stuff happened.
2014-11-26T03:20:47.5940000Z  message  setuppolicyevaluator  Applying policy Windows/SomeDevices/VI/VS
2014-11-28T14:03:19.7660000Z  message  AppEnforce  +++ Starting Install enforcement for App DT "Application Foo Version
2014-11-28T14:03:19.7660000Z  message  AppEnforce      A user is logged on to the system.
```

More: [app-logs.md](../app-logs.md).
