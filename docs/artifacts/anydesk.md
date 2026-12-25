# Remote control with AnyDesk

<!-- covers: anydesk_log -->

AnyDesk lets someone else see and control a computer. It is used by support staff and by intruders.

## What it tells you

- Who connected: the other side's AnyDesk ID, and its address (`remote_address`).
- When, how the session was allowed (`accepted_by`: a person or a password), and which files were copied.

Read with care:

- `External address` in the log is **this computer's own** address. Forensicat calls it `own_address`.
- `connection_trace.txt` and `file_transfer_trace.txt` have whole minutes only.

## Where it comes from

<!-- targets: windows:execution.anydesk_programdata; windows:execution.anydesk_systemprofile; windows:execution.anydesk_user -->
| On the computer | In a pounce collection | Profiles |
|---|---|---|
| `C:\ProgramData\AnyDesk\{*.trace,*.conf,connection_trace.txt,file_transfer_trace.txt}` | `04_Execution/RemoteAccess/AnyDesk/ProgramData/<name>` | standard, full |
| `C:\Windows\SysWOW64\config\systemprofile\AppData\Roaming\AnyDesk` | `04_Execution/RemoteAccess/AnyDesk/systemprofile` | standard, full |
| `C:\Users\<user>\AppData\Roaming\AnyDesk\{*.trace,*.conf,connection_trace.txt,file_transfer_trace.txt}` | `04_Execution/RemoteAccess/AnyDesk/<user>/<name>` | standard, full |
<!-- /targets -->

## On the timeline

`source.artifact` is `anydesk_log`. All times are UTC.

| `kind` | What it is |
|---|---|
| `incoming_session`, `outgoing_session`, `session_request`, `session_accepted`, `session_rejected`, `session_stopped` | sessions |
| `remote_address`, `remote_client` | the other side |
| `own_address`, `own_id` | this computer |
| `transfer_started`, `transfer_finished`, `files_prepared` | files that were copied |
| `program_started`, `version`, `message` | AnyDesk itself, and any other line |

## Example

<!-- example: applog -->
```sh
jq -r '.time.value as $time | .anydesk_log | objects
  | select(.kind == "incoming_session" or .kind == "remote_address" or .kind == "transfer_started")
  | [$time, .kind, .remote_id, .accepted_by, .remote_address, .file] | join("  ")
  ' out/timeline.jsonl
```

```text
2022-08-23T10:20:17.1250000Z  remote_address      12.xx.xx.21
2022-08-23T10:23:00.0000000Z  incoming_session  547911884  Passwd
2022-09-28T12:39:00.0000000Z  incoming_session  442226597  User
2022-09-28T12:39:26.8450000Z  remote_address      12.xx.xx.21
2025-01-01T13:37:00.0000000Z  transfer_started        malware.exe
```

More: [app-logs.md](../app-logs.md).
