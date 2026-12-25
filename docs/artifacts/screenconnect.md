# Remote control with ScreenConnect

<!-- covers: screenconnect_config screenconnect_database -->

ScreenConnect (also ConnectWise Control) lets a server control many computers. The server has a list of its accounts
(`User.xml`) and a database of sessions (`Session.db`); each controlled computer has a `user.config`.

## What it tells you

- On the server: which computers were controlled, by whom, from which address, and which commands were run.
- The server's accounts, and when each signed in last.

Read with care:

- No public example of these files was found. The readers follow published descriptions and were tested on made-up
  files.
- Passwords, keys and tokens in these files are not written. `left_out` names them.

## Where it comes from

<!-- targets: windows:execution.screenconnect_server; windows:execution.screenconnect_client -->
| On the computer | In a pounce collection | Profiles |
|---|---|---|
| `C:\Program Files*\ScreenConnect\App_Data\{Session.db,User.xml}` | `04_Execution/RemoteAccess/ScreenConnect/<folder>/<name>` | standard, full |
| `C:\ProgramData\ScreenConnect Client*\user.config` | `04_Execution/RemoteAccess/ScreenConnect/<folder>/user.config` | standard, full |
<!-- /targets -->

## On the timeline

| `source.artifact` | `kind` | What it is |
|---|---|---|
| `screenconnect_database` | `session_created`, `connected`, `disconnected`, `session_ended` | a session, and who joined it |
| | `command_queued`, `command_run`, `files_copied`, `files_run`, `tool_queued`, `session_event` | what was done in it |
| `screenconnect_config` | `account_created`, `account_last_login`, `account`, `settings` | the server's accounts, a client's settings |

## Example

From made-up files:

<!-- example: madeapplog -->
```sh
jq -r '.time.value as $time | .screenconnect_database | objects
  | [$time, .kind, .session_name // .Name, .NetworkAddress, .Data] | join("  ")
  ' out/timeline.jsonl
```

```text
2024-07-01T06:05:00.0000000Z  session_created  WS-ANA
2024-07-01T06:05:01.0000000Z  connected  WS-ANA  203.0.113.5
2024-07-01T06:05:20.0000000Z  command_queued  WS-ANA    whoami
2024-07-01T06:05:21.0000000Z  command_run  WS-ANA    ana-ws\system
2024-07-01T06:05:22.0000000Z  session_event  WS-ANA
2024-07-01T06:06:39.0000000Z  disconnected  WS-ANA  203.0.113.5
  files_run  WS-ANA    setup.exe
```

More: [app-logs.md](../app-logs.md).
