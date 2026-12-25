# Files and folders a user opened: shortcuts

<!-- covers: lnk -->

Windows makes a shortcut (`.lnk`) in the user's `Recent` folder for a file that was opened. Users and
installers make others, on the desktop and in the Start menu.

## What it tells you

- That a file or folder was there and was opened, with its path, size and three times as they were then,
  also when it is gone or was on a USB drive or a network share.
- The drive's type and serial number, and the name of the computer the file was on (`tracker.machine_id`).
- In a Startup folder: a program that starts when the user signs in.

Read with care: the times in a shortcut are those **of the file it points to**. When the shortcut itself was made
is in the [`$MFT`](mft.md).

## Where it comes from

<!-- targets: windows:userdata.recent_items; windows:userdata.office_recent; windows:userdata.desktop_lnk; windows:persistence.startup_all_users; windows:persistence.startup_user -->
| On the computer | In a pounce collection | Profiles |
|---|---|---|
| `C:\Users\<user>\AppData\Roaming\Microsoft\Windows\Recent` | `05_UserData/<user>/RecentItems` | standard, full |
| `C:\Users\<user>\AppData\Roaming\Microsoft\Office\Recent` | `05_UserData/<user>/Office_Recent` | standard, full |
| `C:\Users\<user>\Desktop\*.lnk` | `05_UserData/<user>/Desktop_lnk/<name>` | standard, full |
| `C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup` | `07_Persistence/StartupFolders/ProgramData` | quick, standard, full |
| `C:\Users\<user>\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup` | `07_Persistence/StartupFolders/<user>` | quick, standard, full |
<!-- /targets -->

Forensicat recognises shortcuts by their content, whatever they are called.

## On the timeline

`source.artifact` is `lnk`.

| `kind` | When |
|---|---|
| `target_times` | the file's creation, last access and last change; `event.macb` says which |
| `shell_item_times` | the times of a folder on the way to the file, in steps of two seconds |
| `tracker_created` | a time in the identifier the file was given for link tracking |

## Example

<!-- example: lnk -->
```sh
jq -r 'select(.lnk.kind? == "target_times" and .lnk.drive_type and .time.value)
  | [.time.value, .lnk.tracker.machine_id, .lnk.local_path] | join("  ")
  ' out/timeline.jsonl | uniq | tail -4
```

```text
2016-02-06T03:26:49.5117967Z  sagerez  C:\Program Files\IDM Computer Solutions\UltraEdit\extras\welcome
2016-02-06T03:26:49.5419051Z  sagerez  C:\Program Files\IDM Computer Solutions\UltraEdit\extras\welcome
2016-02-06T04:00:00.0000000Z  sagerez  C:\Program Files\IDM Computer Solutions\UltraEdit\uedit64.exe
2016-02-06T13:53:11.6359002Z  sagerez  C:\Windows\Prefetch\ReadyBoot\ReadyBoot.etl
```

More: [shell-artifacts.md](../shell-artifacts.md).
