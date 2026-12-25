# Outlook mail and calendar: PST and OST

<!-- covers: outlook_pst -->

Outlook keeps mail, appointments, contacts and tasks in a `.pst` file, or in an `.ost` file when they are a
copy of a mailbox on a server.

## What it tells you

- Which messages came and went, from whom, to whom, with what subject and which attachments, and when.
- When an item was changed, and what was in the folders for deleted items.

Forensicat **never** writes the text of a message or the content of an attachment.

Read with care: `submitted` and `delivered` come with the message, so the sender's clock can be in them.

## Where it comes from

<!-- targets: windows:userdata.outlook_mail -->
| On the computer | In a pounce collection | Profiles |
|---|---|---|
| `C:\Users\<user>\AppData\Local\Microsoft\Outlook\{*.pst,*.ost,*.nst}` | `05_UserData/<user>/Outlook/...` | full, or `--include outlook_mail` |
| `C:\Users\<user>\Documents\Outlook Files\{*.pst,*.ost}` | `05_UserData/<user>/Outlook/...` | full, or `--include outlook_mail` |
| `C:\Users\<user>\AppData\Local\Microsoft\Windows\INetCache\Content.Outlook\**\*` | `05_UserData/<user>/Outlook/...` | full, or `--include outlook_mail` |
<!-- /targets -->

Mail stores are large, so the `standard` profile only lists them.

## On the timeline

`source.artifact` is `outlook_pst`.

| `kind` | When |
|---|---|
| `submitted`, `delivered` | the message was sent, and received by the server |
| `created`, `modified` | the item in this store was made or changed |
| `appointment_start`, `appointment_end` | the times of an appointment |

An item with none of these times is written with the kind `no_time`.

## Example

An appointment in a mail store made for testing:

<!-- example: pst -->
```sh
jq -r 'select(.outlook_pst and .source.relative_path == "pe-test.ost")
  | [.time.value, .outlook_pst.kind, .outlook_pst.sender_name, .outlook_pst.subject] | join("  ")
  ' out/timeline.jsonl | head -4
```

```text
2012-01-01T07:00:00.0000000Z  appointment_start  Pst Extractor  New Year's Day
2012-01-02T07:00:00.0000000Z  appointment_end  Pst Extractor  New Year's Day
2012-02-02T07:00:00.0000000Z  appointment_start  Pst Extractor  Groundhog Day
2012-02-03T07:00:00.0000000Z  appointment_end  Pst Extractor  Groundhog Day
```

More: [pst.md](../pst.md).
