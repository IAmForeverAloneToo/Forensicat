# Remote control with TeamViewer

<!-- covers: teamviewer_log -->

TeamViewer keeps a list of the sessions to a computer (`connections_incoming.txt`), one of those from it
(`Connections.txt`), and a detailed log.

## What it tells you

- Who connected: TeamViewer ID and name, under which Windows account, from when to when.

Read with care: the lists are in UTC. The detailed log is in local time; Forensicat converts it with the offset that
the log itself states at each start of the program.

## Where it comes from

<!-- targets: windows:execution.teamviewer_program_files; windows:execution.teamviewer_user -->
| On the computer | In a pounce collection | Profiles |
|---|---|---|
| `C:\Program Files*\TeamViewer\{connections*.txt,TeamViewer*_Logfile*}` | `04_Execution/RemoteAccess/TeamViewer/<folder>/<name>` | standard, full |
| `C:\Users\<user>\AppData\Roaming\TeamViewer\TeamViewer*_Logfile*` | `04_Execution/RemoteAccess/TeamViewer/<user>/<name>` | standard, full |
<!-- /targets -->

## On the timeline

`source.artifact` is `teamviewer_log`.

| `kind` | What it is |
|---|---|
| `session_started`, `session_ended` | a session, from the lists |
| `incoming_session`, `partner_connected`, `participant_added`, `authentication` | the same in the detailed log: who took part and how they signed in |
| `program_started`, `log_started`, `message` | TeamViewer itself, and any other line |

## Example

<!-- example: applog -->
```sh
jq -r '.time.value as $time | .teamviewer_log | objects
  | select(.partner_id and (.kind == "session_started" or .kind == "session_ended"))
  | [$time, .kind, .partner_id, .partner_name, .user, .connection_type] | join("  ")
  ' out/timeline.jsonl
```

```text
2024-02-16T14:16:32.0000000Z  session_started  1660360496  TestUserRedacted  IEUser  RemoteControl
2024-02-16T14:18:36.0000000Z  session_ended  1660360496  TestUserRedacted  IEUser  RemoteControl
2024-02-20T13:10:33.0000000Z  session_started  1660360496    IEUser  RemoteControl
2024-02-20T13:11:52.0000000Z  session_ended  1660360496    IEUser  RemoteControl
```

More: [app-logs.md](../app-logs.md).
