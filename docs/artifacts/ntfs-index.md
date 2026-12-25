# Names a folder no longer lists: `$I30`

<!-- covers: ntfs_index -->

A folder on NTFS is a sorted list of names, with a copy of each file's times and size. When a name
goes, the end of the list is not cleared, so old names stay there until they are overwritten.

## What it tells you

- Names of files that were in a folder, with their times and sizes, also after the file's record in
  the `$MFT` was used for another file.

Read with care: a left-over name does not mean that the file was deleted. NTFS also moves
entries about, and leaves copies behind. `ntfs_index.mft_state` says what became of the file:

| `mft_state` | Meaning |
|---|---|
| `present` | the file is there, in this folder, under this name |
| `other_name` | the file is there, but was renamed or moved |
| `deleted` | the file is gone, and its record is free |
| `record_reused` | the file is gone, and another file has its record |
| `unknown` | the reference to the file is lost, or there is no `$MFT` |

## Where it comes from

pounce does not collect folder indexes, since there is one for each folder. Forensicat reads them
all from a [disk image](../disk-images.md), and reads single ones that another tool exported (a
file whose name ends in `$I30`).

## On the timeline

`source.artifact` is `ntfs_index`, and the times are those beside the name (`$FILE_NAME in a folder
index`). `ntfs_index.found_in` is `slack` or `unused_block` for left-over names. From a disk image only
those are written; from an exported index the names still listed are written too, with `index`.

## Example

The last names of an exported index. Two entries are of the same file: `slack` is where the list
ended before:

<!-- example: mftecmd -->
```sh
jq -r 'select(.source.artifact == "ntfs_index")
  | [.time.value, .ntfs_index.found_in, .ntfs_index.mft_state, .ntfs_index.name] | join("  ")
  ' out/timeline.jsonl | tail -6
```

```text
2026-10-15T23:39:55.8539726Z  index  unknown  Long file name number 25.txt
2026-10-15T23:39:55.8545369Z  index  unknown  Long file name number 26.txt
2026-10-15T23:39:55.8550553Z  index  unknown  Long file name number 27.txt
2026-10-15T23:39:55.8555704Z  index  unknown  Long file name number 28.txt
2026-10-15T23:39:55.8560446Z  index  unknown  Long file name number 29.txt
2026-10-15T23:39:55.8565266Z  index  unknown  Long file name number 30.txt
```

The state is `unknown` because this index was exported without an `$MFT`.

## Not read

Indexes of deleted folders.

More: [ntfs-deep.md](../ntfs-deep.md).
