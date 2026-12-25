# Files on an NTFS volume: `$MFT`

<!-- covers: mft -->

The Master File Table has a record for every file and folder of an NTFS volume, with its names, its
times and its size. The record of a deleted file stays until NTFS uses it again.

## What it tells you

- Which files and folders the volume had when it was collected, with their full paths.
- When each was created, changed and opened. A file has these times twice, in
  `$STANDARD_INFORMATION` and in `$FILE_NAME`, and both are on the timeline.
- Files that were deleted and whose record is still there (`event.in_use` is `false`).
- Older names of files, left in the unused end of a record (`event.attribute` is `$FILE_NAME (slack)`).

Read with care:

- A left-over name does not mean that the file was deleted. It can also be the copy of an entry from
  before a rename, or of one that only moved. `event.mft_state` says what became of the file, and
  `event.name_still_listed` whether the folder still has a file of that name.
- The sizes and times beside a `$FILE_NAME` are those of the last time NTFS updated the name.

## Where it comes from

<!-- targets: windows:filesystem.ntfs_metadata[=$MFT]; windows:other_volumes.ntfs_metadata[=$MFT] -->
| On the computer | In a pounce collection | Profiles |
|---|---|---|
| `C:\$MFT` | `01_FileSystem/$MFT` | quick, standard, full |
| `<drive>:\$MFT` | `11_OtherVolumes/<drive>/$MFT` | standard, full |
<!-- /targets -->

Forensicat recognises the file by its records or by its name (`$MFT`, `MFT`, `*.mft`), and reads it
from a disk image by itself. The `$MFT` also gives the paths for the
[change journal](usn.md), the [folder indexes](ntfs-index.md) and the [transaction log](logfile.md).

## On the timeline

`source.artifact` is `mft`. Each different time of an attribute is one event, and `event.macb` says
which of the four it is: modified, accessed, changed (the record) or born (created).

| `event.attribute` | What it holds |
|---|---|
| `$STANDARD_INFORMATION` | the times Windows shows |
| `$FILE_NAME` | the times beside a name, one set for each name |
| `$FILE_NAME (slack)` | the times beside a left-over name |

## Example

Files under two folders of a server, from a practice case about an attack:

<!-- example: szechuan -->
```sh
jq -r 'select(.source.artifact == "mft" and .time.status == "valid")
  | select(.time.value > "2020-09-18" and .time.value < "2020-09-20")
  | select(.event.path | test("^.FileShare.|^.Users.Administrator.*Recent"))
  | [.time.value, .event.macb, .event.attribute, .event.path] | join("  ")
  ' out/timeline.jsonl | tail -8
```

```text
2020-09-18T22:38:56.6646907Z  M.C.  $FILE_NAME (slack)  \FileShare\Secret\SZECHU~1.TXT
2020-09-19T03:32:39.0786009Z  MACB  $FILE_NAME (slack)  \FileShare\Secret.zip
2020-09-19T03:32:39.0786009Z  MACB  $FILE_NAME (slack)  \FileShare\Secret.zip~RF77179c.TMP
2020-09-19T03:32:39.0786009Z  MACB  $FILE_NAME (slack)  \FileShare\SECRET~1.TMP
2020-09-19T03:35:06.9236132Z  M.C.  $STANDARD_INFORMATION  \FileShare\Secret
2020-09-19T03:35:07.8446292Z  M.C.  $STANDARD_INFORMATION  \Users\Administrator\AppData\Roaming\Microsoft\Windows\Recent
2020-09-19T03:36:25.5804446Z  M.C.  $STANDARD_INFORMATION  \Users\Administrator\AppData\Roaming\Microsoft\Windows\Recent\AutomaticDestinations
2020-09-19T04:36:14.8740406Z  M.C.  $STANDARD_INFORMATION  \Users\Administrator\AppData\Roaming\Microsoft\Windows\Recent\CustomDestinations
```

## Not read

`$MFTMirr`, which has a copy of the first records only. The content of small files, which is in
the record itself, is not written to the timeline either.

More: [mft.md](../mft.md), and [ntfs-deep.md](../ntfs-deep.md) for the left-over names.
