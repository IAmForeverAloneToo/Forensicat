# Notifications a user got

<!-- covers: windows_push_notifications -->

The messages that programs show in a corner of the screen, and the texts on the tiles of the Start menu,
are in `wpndatabase.db`.

## What it tells you

- The text of messages: a chat message, a mail's subject, a security warning.
- Which programs were allowed to show them, and since when.

## Where it comes from

<!-- targets: windows:userdata.notifications -->
| On the computer | In a pounce collection | Profiles |
|---|---|---|
| `C:\Users\<user>\AppData\Local\Microsoft\Windows\Notifications\wpndatabase.db` | `05_UserData/<user>/wpndatabase.db` | standard, full |
<!-- /targets -->

## On the timeline

`source.artifact` is `windows_push_notifications`.

| `kind` | When |
|---|---|
| `notification_arrived` | the message came |
| `notification_expires` | when it is to be removed, a time ahead |
| `handler_created`, `handler_modified` | a program was registered to send messages, or its entry changed |

## Example

<!-- example: winact -->
```sh
jq -r 'select(.windows_push_notifications.kind? == "notification_arrived")
  | select(.windows_push_notifications.payload_texts)
  | [.time.value, (.windows_push_notifications.payload_texts | join(" / "))] | join("  ")
  | select(test("ms-resource") | not) | .[:110]
  ' out/timeline.jsonl | tail -3
```

```text
2022-02-07T05:21:09.8320055Z  More ways to play. Join us! / More ways to play. Join us! / More ways to play. J
2022-02-08T20:57:10.4883011Z  Washington, D.C. / 48° / Mostly Cloudy / 48° / 61° / 34° / Mostly Cloudy / 48° /
2022-02-08T20:57:10.5519071Z  Get Organized / Organize notes and ideas all in one place / Get Organized / Orga
```

More: [windows-sqlite.md](../windows-sqlite.md).
