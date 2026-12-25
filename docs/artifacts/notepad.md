# Text in Notepad, also what was never saved

<!-- covers: windows_notepad -->

Windows 11's Notepad brings its tabs back after it was closed. For that it keeps their text in files of its
own, also the text of notes that were never saved.

## What it tells you

- The text of each open tab, and what was typed and deleted since (`removed_text`).
- Which files were open, with their path and SHA-256.

Read with care:

- Only a tab of a file has a time: the file's own time when Notepad last read or wrote it. The others have a
  `missing` time and stand at the end of the timeline.
- The format is not documented. Every block has a checksum, and `checksum_ok` is `false` where it does not
  match.

## Where it comes from

<!-- targets: windows:userdata.notepad -->
| On the computer | In a pounce collection | Profiles |
|---|---|---|
| `C:\Users\<user>\AppData\Local\Packages\Microsoft.WindowsNotepad_8wekyb3d8bbwe\LocalState\TabState\*` | `05_UserData/<user>/Notepad/<name>` | quick, standard, full |
| `C:\Users\<user>\AppData\Local\Packages\Microsoft.WindowsNotepad_8wekyb3d8bbwe\LocalState\WindowState\*` | `05_UserData/<user>/Notepad/<name>` | quick, standard, full |
| `C:\Users\<user>\AppData\Local\Packages\Microsoft.WindowsNotepad_8wekyb3d8bbwe\Settings\settings.dat*` | `05_UserData/<user>/Notepad/<name>` | quick, standard, full |
<!-- /targets -->

## On the timeline

`source.artifact` is `windows_notepad`.

| `kind` | What it is |
|---|---|
| `notepad_file_tab` | a tab of a file |
| `notepad_unsaved_tab` | a tab that was never saved |
| `notepad_tab_state` | a tab's selection and settings |
| `notepad_window` | a window with its tabs in order |

## Example

<!-- example: windb -->
```sh
jq -r '.windows_notepad | objects | select(.content != null and .content != "")
  | [.kind, .path, (.content | .[:60] | @json)] | join("  ")' out/timeline.jsonl | head -5
```

```text
notepad_file_tab  C:\Users\user\Desktop\Saved!.txt  "Saved!"
notepad_file_tab  C:\Users\user\Desktop\Saved.txt  "Closing application now. It's saved but now I'm adding unsav"
notepad_file_tab  C:\Users\Reversing\Desktop\Test Cases\EncodingUTF8.txt  "UTF8 Encoding"
notepad_file_tab  C:\Users\Reversing\Desktop\Test Cases\EncodingUTF16LE.txt  "UTF16 LE Encoding"
notepad_file_tab  C:\Users\Reversing\Desktop\Test Cases\EncodingUTF16BE.txt  "UTF16 BE Encoding"
```

More: [windows-app-activity.md](../windows-app-activity.md#notepad-tabs).
