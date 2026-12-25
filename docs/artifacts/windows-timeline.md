# What a user did, and in which program: the Windows Timeline

<!-- covers: windows_timeline -->

Windows 10 keeps the user's activities for its Timeline view in `ActivitiesCache.db`, one database for
each account. Windows 11 still has the file.

## What it tells you

- Which program or document was opened and used, with start and end.
- Text that was copied, when the clipboard history was synchronised (`clipboard_text`).
- With `activity_type_name`, what kind of activity it was: `ExecuteOpen` for something opened, `InFocus`
  for the time a window was in front, `CopyPaste` and `CloudClipboard` for the clipboard.

Read with care: the times are whole seconds.

## Where it comes from

<!-- targets: windows:userdata.windows_timeline -->
| On the computer | In a pounce collection | Profiles |
|---|---|---|
| `C:\Users\<user>\AppData\Local\ConnectedDevicesPlatform` | `05_UserData/<user>/WindowsTimeline` | standard, full |
<!-- /targets -->

Forensicat reads the database alone and with its write-ahead log. `sqlite_view` says which of the two a row is
from.

## On the timeline

`source.artifact` is `windows_timeline`.

| `kind` | When |
|---|---|
| `activity_started`, `activity_ended` | the activity's start and end |
| `activity_last_modified`, `activity_last_modified_on_client` | the last change of the entry |
| `activity_expires` | when Windows would remove the entry, a time ahead |

Entries that wait to be sent to the account have the same kinds with `operation_` in front.

## Example

<!-- example: winact -->
```sh
jq -r 'select(.windows_timeline.kind? == "activity_started")
  | select(.windows_timeline.activity_type_name == "ExecuteOpen")
  | [.time.value, .windows_timeline.application, .windows_timeline.payload_json.displayText]
  | join("  ")' out/timeline.jsonl | head -5
```

```text
2020-08-01T21:00:19.0000000Z  Microsoft.InternetExplorer.Default  Internet Explorer
2020-08-01T21:00:20.0000000Z  Microsoft.InternetExplorer.Default  MSN Россия | Новости, фото, погода, Skype и Outlook - Internet Explorer
2020-08-01T21:00:28.0000000Z  Microsoft.InternetExplorer.Default  Download Microsoft Edge Browser | Microsoft - Internet Explorer
2020-08-01T21:00:30.0000000Z  Microsoft.InternetExplorer.Default  chrome - Bing - Internet Explorer
2020-08-01T21:00:56.0000000Z  Microsoft.InternetExplorer.Default  Веб-браузер Google Chrome - Internet Explorer
```

More: [windows-sqlite.md](../windows-sqlite.md).
