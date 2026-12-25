# What was on the screen: Windows Recall

<!-- covers: windows_recall -->

Recall takes pictures of the screen and keeps the text on them, on computers that have it and where the
user turned it on.

## What it tells you

- Which windows were open, their titles, the web pages and files in them, and the text that was read from the
  picture (`ocr_text`).

Read with care:

- **Forensicat can read the database only when it is not encrypted**, as in the preview versions of 2024.
  Since its release, Recall encrypts it with a key the computer's TPM protects. Such a database is reported as
  `unsupported`, with that reason.
- No public Recall database was found, so this reader was tested on made-up ones only.

## Where it comes from

<!-- targets: windows:userdata.recall_db -->
| On the computer | In a pounce collection | Profiles |
|---|---|---|
| `C:\Users\<user>\AppData\Local\CoreAIPlatform.00\UKP\*\ukg.db` | `05_UserData/<user>/Recall/<folder>/ukg.db` | standard, full |
<!-- /targets -->

## On the timeline

`source.artifact` is `windows_recall`.

| `kind` | What it is |
|---|---|
| `window_event` | a window was opened, changed its title, came to the front or was captured (`event`) |
| `app_dwell_time` | how long a program was used in an hour |
| `web_domain_dwell_time` | how long a web site was used in an hour |

## Example

From a made-up database:

<!-- example: madewindb -->
```sh
jq -r '.time.value as $time | .windows_recall | objects | select(.kind == "window_event" and .ocr_text)
  | [$time, .app_name, .window_title, (.ocr_text | @json)] | join("  ")' out/timeline.jsonl | head -1
```

```text
2024-06-06T14:00:05.1230000Z  Notepad  plan.txt - Notepad  "the plan\nmeet at nine"
```

More: [windows-app-activity.md](../windows-app-activity.md#recall).
