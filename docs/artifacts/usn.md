# Changes to files: the change journal `$UsnJrnl`

<!-- covers: usn -->

NTFS notes every change of a file in the change journal: created, written to, renamed, deleted. Old
records are dropped as new ones come, so it covers a stretch of time before the collection, shorter
on a busy volume.

## What it tells you

- That a file existed, when it was created, written, renamed and deleted, also when nothing else of
  it is left.
- Both names of a rename: one record with `RENAME_OLD_NAME` and one with `RENAME_NEW_NAME`.

Read with care:

- It names no program and no user.
- A path is where the folder was when the `$MFT` was collected, not necessarily when the change was
  made. `usn.path.status` says how far the path could be followed.
- `CLOSE` is written when the file is closed, together with all the reasons since it was opened. One
  action therefore gives several records.

## Where it comes from

<!-- targets: windows:filesystem.ntfs_metadata[=$UsnJrnl]; windows:other_volumes.ntfs_metadata[=$UsnJrnl] -->
| On the computer | In a pounce collection | Profiles |
|---|---|---|
| `C:\$Extend\$UsnJrnl:$J` | `01_FileSystem/$UsnJrnl` | quick, standard, full |
| `<drive>:\$Extend\$UsnJrnl:$J` | `11_OtherVolumes/<drive>/$UsnJrnl` | standard, full |
<!-- /targets -->

Forensicat recognises the file by its name, in the ways collection tools write it (`$J`,
`$UsnJrnl_$J`, `$UsnJrnl`). The paths come from the nearest [`$MFT`](mft.md) in the same input.

## On the timeline

`source.artifact` is `usn`. One event per record, at the record's own time, with the reasons, the file's
name and its path.

## Example

What happened to one program's files on a server:

<!-- example: szechuan -->
```sh
jq -r 'select(.source.artifact == "usn")
  | select(.usn.file_name | startswith("coreupdater"))
  | [.time.value, .usn.path.full_path, (.usn.reasons | join("+"))] | join("  ")
  ' out/timeline.jsonl | head -14
```

```text
2020-09-19T03:24:06.4395405Z  <unresolved:87050-1>\coreupdater[1].exe  FILE_CREATE
2020-09-19T03:24:06.4395405Z  <unresolved:87050-1>\coreupdater[1].exe  DATA_EXTEND+FILE_CREATE
2020-09-19T03:24:06.4534110Z  <unresolved:87050-1>\coreupdater[1].exe  DATA_EXTEND+FILE_CREATE+CLOSE
2020-09-19T03:24:12.0932532Z  \Users\Administrator\Downloads\coreupdater.exe  FILE_CREATE
2020-09-19T03:24:12.0932532Z  \Users\Administrator\Downloads\coreupdater.exe  FILE_CREATE+CLOSE
2020-09-19T03:24:12.0932532Z  \Users\Administrator\Downloads\coreupdater.exe  FILE_DELETE+CLOSE
2020-09-19T03:24:12.1573716Z  \Users\Administrator\Downloads\coreupdater.exe.2424urv.partial  FILE_CREATE
2020-09-19T03:24:12.1573716Z  \Users\Administrator\Downloads\coreupdater.exe.2424urv.partial  FILE_CREATE+CLOSE
2020-09-19T03:24:12.1573716Z  \Users\Administrator\Downloads\coreupdater.exe.2424urv.partial  DATA_TRUNCATION
2020-09-19T03:24:12.1573716Z  \Users\Administrator\Downloads\coreupdater.exe.2424urv.partial  DATA_TRUNCATION+CLOSE
2020-09-19T03:24:12.1573716Z  \Users\Administrator\Downloads\coreupdater.exe.2424urv.partial  DATA_EXTEND
2020-09-19T03:24:12.1573716Z  \Users\Administrator\Downloads\coreupdater.exe.2424urv.partial  DATA_OVERWRITE+DATA_EXTEND
2020-09-19T03:24:12.1573716Z  \Users\Administrator\Downloads\coreupdater.exe.2424urv.partial  DATA_OVERWRITE+DATA_EXTEND+BASIC_INFO_CHANGE
2020-09-19T03:24:12.1573716Z  \Users\Administrator\Downloads\coreupdater.exe.2424urv.partial  DATA_OVERWRITE+DATA_EXTEND+BASIC_INFO_CHANGE+CLOSE
```

More: [usn.md](../usn.md).
