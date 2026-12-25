# Windows event logs

<!-- covers: evtx -->

Windows and its services write what happens into event logs: `.evtx` files, one for each channel. Security,
System and PowerShell are the ones looked at first.

## What it tells you

Which events there are depends on the audit policy of the computer. The ones responders ask for most:

| Channel | Event ID | What happened |
|---|---|---|
| Security | 4624, 4625 | a logon, a failed logon; `IpAddress` says from where |
| Security | 4688 | a process was started (only when this is audited) |
| Security | 4720 | an account was made |
| Security | 1102 | the Security log was cleared |
| System | 7045 | a service was installed |
| Microsoft-Windows-PowerShell/Operational | 4104 | the text of a PowerShell script |
| Microsoft-Windows-Sysmon/Operational | 1, 3 | a process, a network connection (where Sysmon is installed) |

Forensicat's [pivots](../pivots.md) take these and many others out of the logs, and with `--sigma` it runs your
[Sigma rules](../sigma.md) over them.

Read with care:

- By default Windows does not record process creation (4688).
- A log has a size limit, and old events make room for new ones.
- An event sent on from another computer has that computer's name in `event.computer`.

## Where it comes from

<!-- targets: windows:eventlogs.evtx; windows:windows_old.eventlogs -->
| On the computer | In a pounce collection | Profiles |
|---|---|---|
| `C:\Windows\System32\winevt\Logs\*.evtx` | `03_EventLogs/<name>` | quick, standard, full |
| `C:\Windows.old\Windows\System32\winevt\Logs` | `10_WindowsOld/EventLogs` | standard, full |
<!-- /targets -->

Forensicat recognises the files by their content or their name (`*.evtx`). The old `.evt` files of Windows XP
are not read.

## On the timeline

`source.artifact` is `evtx`, at the event's own time. `event` has `event_id`, `channel`, `provider`,
`computer` and `payload`, a list of every value by name.

## Example

Services that were installed (System, 7045):

<!-- example: evtx -->
```sh
jq -r 'select(.source.artifact == "evtx" and .event.event_id == "7045")
  | (.event.payload | map({(.name // ""): .value}) | add) as $data
  | [.time.value, .event.computer, $data.ServiceName, $data.ImagePath] | join("  ")
  ' out/timeline.jsonl | tail -4
```

```text
2018-08-08T06:31:55.8793521Z  DESKTOP-1N4R894  mnemosyne  C:\Users\mpowers\Desktop/Mnemosyne.sys
2019-07-24T13:05:50.4432661Z  DESKTOP-8BGEHIF  Microsoft Tunnel Miniport Adapter Driver  \SystemRoot\System32\drivers\tunnel.sys
2019-07-24T13:06:13.9814794Z  DESKTOP-8BGEHIF  Printer Extensions and Notifications  %SystemRoot%\system32\svchost.exe -k print
2019-09-05T17:23:39.4222250Z  W10-1507-LTSB  Command Execution Service  C:\CmdExecService\cmdexsvc.exe
```

More: [forensicat.md](../forensicat.md#event-log-fields).
