# Deleted files: the Recycle Bin

<!-- covers: recycle_bin -->

A file that is deleted in Explorer moves to the Recycle Bin of its drive. A small file beside it (`$I...`)
keeps where it was and when it was deleted. Windows XP has one list for each drive, `INFO2`.

## What it tells you

- Which file was deleted, its full path, its size, and when.
- Whose it was: the folder is named after the user's SID.

Read with care: files deleted from the command prompt, by most programs, or with Shift held down do not
go through the Recycle Bin.

## Where it comes from

<!-- targets: windows:userdata.recycle_bin; windows:other_volumes.recycle_bin -->
| On the computer | In a pounce collection | Profiles |
|---|---|---|
| `C:\$Recycle.Bin` | `05_UserData/_RecycleBin` | standard, full |
| `<drive>:\$Recycle.Bin` | `11_OtherVolumes/<drive>/_RecycleBin` | standard, full |
<!-- /targets -->

pounce takes the deleted files themselves (`$R...`) too. Of a Recycle Bin over 2 GiB it takes only
the `$I` files and a list.

## On the timeline

`source.artifact` is `recycle_bin` and `kind` is `deleted`, at the time of the deletion.

## Example

<!-- example: rb -->
```sh
jq -r 'select(.recycle_bin) | [.time.value, .recycle_bin.file_size, .recycle_bin.original_path]
  | join("  ")' out/timeline.jsonl | tail -5
```

```text
2018-08-07T19:54:50.5220000Z  3276800  C:\vss
2018-08-07T19:54:58.7050000Z  14155310  C:\temp
```

More: [shell-artifacts.md](../shell-artifacts.md).
