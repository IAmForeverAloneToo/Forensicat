# Files a user opened, by program: jump lists

<!-- covers: jump_list -->

A right click on a program in the task bar shows the files it opened last. Windows keeps such a list for each
program and user.

## What it tells you

- Which files and folders a user opened **with which program**, how often on newer versions of Windows, and
  when last.
- For Explorer the folders that were opened, for Remote Desktop the computers that were connected to.

Read with care: the name of a list is a number for its program. Where Forensicat knows the number, the
program is in `application_name`.

## Where it comes from

<!-- targets: windows:userdata.jumplists -->
| On the computer | In a pounce collection | Profiles |
|---|---|---|
| `C:\Users\<user>\AppData\Roaming\Microsoft\Windows\Recent\{AutomaticDestinations,CustomDestinations}` | `05_UserData/<user>/JumpLists/<folder>` | standard, full |
<!-- /targets -->

The same files are also in the copy of the `Recent` folder. Forensicat reads each once and lists the
other as `excluded`.

## On the timeline

`source.artifact` is `jump_list`.

| `kind` | When |
|---|---|
| `destlist_entry` | the file was last used |
| `target_times`, `shell_item_times`, `tracker_created` | as for a [shortcut](lnk.md): the list has one for each file |
| `destlist_tracker_created` | a time in the entry's identifier for link tracking |

## Example

Folders opened in Explorer, with the number of times:

<!-- example: jump -->
```sh
jq -r 'select(.jump_list.kind? == "destlist_entry")
  | [.time.value, .jump_list.hostname, .jump_list.access_count, .jump_list.path] | join("  ")
  ' out/timeline.jsonl | tail -5
```

```text
2015-11-24T18:31:14.4024294Z  desktop-annfp9d  3  knownfolder:{374DE290-123F-4565-9164-39C4925E467B}
2015-11-24T20:30:55.4932892Z  desktop-annfp9d  1  C:\
2015-11-24T20:31:34.4330221Z  desktop-annfp9d  1  C:\Temp\1
2015-11-24T20:31:34.4475253Z  desktop-annfp9d  2  C:\Temp
2015-11-24T23:09:54.2449868Z    2  ::{26EE0668-A00A-44D7-9371-BEB064C98683}\5\::{BB06C0E4-D293-4F75-8A90-CB05B6477EEE}
```

More: [shell-artifacts.md](../shell-artifacts.md).
