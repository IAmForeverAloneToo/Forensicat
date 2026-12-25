# The last changes of a volume: `$LogFile`

<!-- covers: ntfs_log -->

NTFS writes each change of its own structures to this log before it makes it. Forensicat puts the
records of a transaction together and says what they did to files.

## What it tells you

- Files created, deleted and renamed, with the old and the new name.
- Times that were set, with the times before (`old_times`) and after (`times`): what a tool that
  changes a file's times leaves behind.

Read with care:

- The log has a fixed size and starts over, so it holds only the most recent changes. On a busy volume
  that is a short time.
- Its records have no time. Forensicat takes the time from the change journal record of the same
  transaction, or from the times the transaction wrote; `time.field` says which. With neither, the
  time is `missing`, and `between` has the nearest times before and after.
- `rolled_back` marks a change that NTFS undid.

## Where it comes from

<!-- targets: windows:filesystem.ntfs_metadata[=$LogFile]; windows:other_volumes.ntfs_metadata[=$LogFile] -->
| On the computer | In a pounce collection | Profiles |
|---|---|---|
| `C:\$LogFile` | `01_FileSystem/$LogFile` | quick, standard, full |
| `<drive>:\$LogFile` | `11_OtherVolumes/<drive>/$LogFile` | standard, full |
<!-- /targets -->

## On the timeline

`source.artifact` is `ntfs_log`.

| `operation` | Meaning |
|---|---|
| `file_created`, `file_deleted` | a file record made or freed |
| `file_renamed` | a name removed and another added, in the same folder or another one |
| `name_added`, `name_removed` | a further name (a hard link or a short name) |
| `times_changed` | the times in `$STANDARD_INFORMATION` were set |
| `index_entry_added`, `index_entry_removed` | only the folder's side of a change is left in the log |
| `index_entry_moved` | the entry only moved; the file did not change |
| `usn_record` | a change journal record that the collected journal does not have |

## Example

Renames in a log that was collected without its `$MFT`:

<!-- example: logfile10 -->
```sh
jq -r 'select(.ntfs_log.operation? == "file_renamed")
  | [.time.value // "(no time)", .ntfs_log.old_name, "->", .ntfs_log.name] | join("  ")
  ' out/timeline.jsonl | head -5
```

```text
2019-02-10T23:31:22.0007969Z  $Quota  ->  $Secure
(no time)  tracking.log.tmp  ->  tracking.log
(no time)  find_me.txt  ->  got_renamed.txt
```

More: [ntfs-deep.md](../ntfs-deep.md).
