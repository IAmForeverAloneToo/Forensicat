# Disk images and Volume Shadow Copies

`forensicat timeline` also takes an already acquired disk image. It finds the partitions, reads every NTFS,
FAT and exFAT volume in place, and decodes the same artifacts it decodes in a collected folder.
Each NTFS volume's Volume Shadow Copies are read too, each as a separate evidence instance.

```sh
forensicat timeline HOST.E01 --out from-e01                 # E01 (+ .E02 ...), found beside it
forensicat timeline HOST.vhdx --out from-vhdx --no-vss      # the live volumes only
forensicat timeline HOST.raw --out from-raw --image-files all
```

Forensicat never opens a live disk, a live volume or a live shadow copy: device and shadow copy paths
(`\\.\PhysicalDrive0`, `\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1`, `/dev/sda`) are refused
before anything is read (exit status 64, nothing written), as for any input. An image file is opened
read-only and never written.

## Formats

| Layer | Read | Library (exact version pinned in `Cargo.toml`) |
|---|---|---|
| Container | E01 (EnCase / EWF, one or more segments `.E01`, `.E02`, ...) | sootmark-ewf 0.1.3 |
| | raw (`.raw`, `.dd`, `.img`, `.ima`) and split raw (`.001`, `.002`, ...) | sootmark-disk 0.5.0 |
| | VHD, fixed and dynamic | vhd-core 0.1.4 |
| | VHDX, fixed and dynamic | sootmark-vhdx 0.1.4 |
| | VMDK: monolithic sparse, stream-optimized, split sparse, monolithic flat, and a delta (snapshot) disk on its parents | vmdk-core 0.8.4 |
| Partitions | GPT, MBR (extended partitions included), or none (a volume image) | sootmark-disk 0.5.0 |
| File systems | NTFS (compressed, sparse and resident files, alternate data streams), FAT12/16/32, exFAT | sootmark-disk 0.5.0 |
| Snapshots | Volume Shadow Copies of each NTFS volume | sootmark-vss 0.1.0 |

All are MIT or Apache-2.0. Why these and not the alternatives is measured, not assumed:
[eval/disk-image/README.md](../eval/disk-image/README.md) has the commands and results. In short,
`ewf` 0.4.10 returns a damaged chunk's data without an error where sootmark-ewf refuses it, `ntfs`
0.4.0 returns wrong bytes for LZNT1-compressed files and for `$Boot`, and `vsc-core` 0.2.2 gives a
wrong view of the older of two snapshots; libvshadow-based readers are AGPL or LGPL C libraries.

What is **not** read, and says so:

| Input | What Forensicat does |
|---|---|
| Ex01 (EWF2) and L01/Lx01 (logical evidence files) | refused before reading (exit 64), with the format named |
| A file with an image extension but no image signature | refused (exit 64) |
| Differencing VHD and VHDX disks | the run completes with one error, `image.unreadable`, naming the format; nothing is read without its parent |
| A VHD whose footer checksum does not match | `image.unreadable` (libvhdi reads such a file, qemu-img and vhd-core do not) |
| A VMDK delta whose parent has a different content ID (`CID`) than the delta's `parentCID` | `image.unreadable`: the parent changed after the delta was made |
| A VMDK descriptor naming an extent or parent outside its own directory | `image.unreadable` (vmdk-core refuses extents itself; Forensicat checks the parent name too) |
| A VHDX with writes still in its log | read as the blocks stand, with the warning `image.vhdx_pending_log` (the log is not replayed) |
| A BitLocker volume | listed, not read, warning `image.volume_encrypted` |
| A volume with no NTFS, FAT or exFAT file system (ext4, an empty partition) | listed in the report and manifest, not read; `image.no_readable_volume` when nothing in the image can be read |
| A shadow copy catalog that cannot be read | the live volume is still read; warning `image.vss_unreadable` (or `image.vss_problem` for one bad entry) |

## Names and evidence instances

A file's relative path starts with its volume:

| Prefix | Volume |
|---|---|
| `p<N>/` | partition N, in partition table order from 1 (for GPT and MBR) |
| `volume/` | the whole image, when it has no partition table |
| `p<N>-vss<M>/` (`volume-vss<M>/`) | that volume as shadow copy M recorded it, M counted from 1 for the oldest, as libvshadow and Plaso's `image_export` (`vss1`, `vss2`, ...) number them |

An alternate data stream is `<path>:<stream>`, so the USN journal is `p<N>/$Extend/$UsnJrnl:$J` and
the volume's `$MFT` is `p<N>/$MFT`; the journal is paired with that `$MFT` for paths, as in a
collection.

The live volumes' evidence instance is the image's label (`--evidence-instance`, or by default the
image's file name without its extension, so `HOST.E01` is `HOST`). Each shadow copy's is
`<label>@p<N>-vss<M>`: its events are never merged with the live volume's, and a pivot or an export
row says which one it came from. The manifest lists each snapshot with its creation time, store ID,
shadow copy ID and set ID, attributes and originating machine, as recorded in the volume's catalog.

## Which files are read

By default each volume gives

1. **the files `pounce` takes from a running system** in its `standard` profile. Both tools read the
   same target list, [windows.yaml](../crates/pounce/targets/windows.yaml), with the same code
   (`forensicat_core::pick`), so an image and a collection of one system give the same files. A volume
   with a `Windows` folder is a system drive; any other gives what pounce takes from a
   host's other drives, and the profiles that lie there;
2. **the files Forensicat decodes, wherever else they lie**, because an image is searched whole: the rules
   under `anywhere` at the end of the same list, for example every `*.evtx`, `*.pf`, `*.lnk`, `*.etl`,
   `*.pst` and `NTUSER.DAT`, and browser databases below any `User Data` or `Profiles` folder.

Case does not matter. The manifest's `input.listing` counts, per volume, the files listed, the files
selected, and how many each target (`selected_by_target`) and each rule (`selected_by_rule`) gave.

Some of the first group has no decoder: it is hashed into the manifest as `unsupported`. **Secrets**
(private keys, tokens, files with saved passwords; [pounce.md](pounce.md#secrets)) are read to the same
end: the manifest gives their path, size and SHA-256, and nothing they hold is written to the output.

What differs between an image and a collection:

- What a running system says of itself is not in an image: process and socket lists, the output of
  commands, folder listings, memory.
- pounce finds the user profiles in the registry of the running system. In an image they are the folders
  in `Users`, and any other folder outside `Windows` with an `NTUSER.DAT` in it.
- Files that change while Windows runs, such as `$LogFile`, differ between any two moments.

A selected file is then checked by content exactly as in a folder, so a file that only has the
right name is `unsupported`. The other way round, a PST or a trace renamed to another extension is
recognised by its content in a folder, but read from an image only with `--image-files all`, which takes
every allocated file and stream (every one is hashed into the manifest; only decodable ones add events).
A decoder added later needs a target or a rule in the list to be read from images.

For an NTFS volume one more file is added, `<volume>/$I30`: the indexes of all its folders, one after
another, from which deleted names are read ([ntfs-deep.md](ntfs-deep.md)). It is made by Forensicat, so
it is not counted as a selected file.

The contents of deleted files and the unallocated space are not searched; the snapshots are where
earlier versions of files come from. The names of deleted files are read from the `$MFT`, the folder
indexes and the `$LogFile`.

## How files are read

- **One volume listing at a time.** At the start every volume is listed in turn and only the
  selected files are kept; the listing is then dropped. When a file is decoded its volume is
  opened again, and closed once no job of the current wave needs it. The listing of a volume is
  the largest memory cost: about 440 MB peak for a generated volume of 200,000 files, measured with
  `/usr/bin/time` on the evaluation harness. A full Windows system volume can hold more.
- **Spooled like ZIP members.** A selected file is copied into a spool file under the output's work
  directory (`.forensicat-work/image/`, a name Forensicat chooses) when a worker is about to decode it, and deleted
  as soon as that job is done; the manifest's `run.image_spool` gives the files and bytes spooled and
  the peak on disk. A 1 MiB block of zeros is left as a hole, so a `$J` stream whose first gigabytes
  are deallocated (sparse) does not take that space; on Windows the spool file is marked sparse
  first (`FSCTL_SET_SPARSE`). Extraction from one volume is serialized; decoding is parallel.
- **The image is checked for change** by the size and modification time of each of its files
  (all E01 segments, split raw parts, VMDK extents and parents) before and after the run, not by
  hashing it: hashing a large image would cost as much as reading it twice. A change is a
  verification problem naming the file, and the run is marked `failed` (exit status 2), as when a
  file in a folder changes while it is read.
- **A file that cannot be read** from the image (a damaged E01 chunk, a cluster outside the volume)
  is an `image.file_unreadable` error on that file, which is `failed`; the rest of the image is read.
  CI flips one byte inside an E01 segment and checks that exactly one file fails this way and every
  other file is read with the same SHA-256 as from the intact image.

## Report and manifest

`report.md` gets a **Disk image** section only on image runs: the container files, the E01
acquisition details as the file states them (its acquisition date is POSIX seconds, per libyal's
[EWF format notes](https://github.com/libyal/libewf/blob/main/documentation/Expert%20Witness%20Compression%20Format%20(EWF).asciidoc),
and is also shown as UTC), the VMDK layers, the partition table, the selection, the readers, and
one row per volume and snapshot (offset, size, file system, evidence instance, snapshot time, files
listed and read). The rest of the report is unchanged, so a run on a folder's report is unchanged
too. The manifest's `input` has the same in full (`kind: "disk_image"`).

## Known limits

- With `--image-files all`, a file with several hard links is listed under one of its names only (the
  Sleuth Kit and `image_export` list every name). The default selection looks at every name.
- `$BadClus:$Bad` is read at its full size, as zeros (as `image_export` does; TSK's `icat` reads 0 bytes).
- A symbolic link or junction is read as its own (empty) data, never followed.
- The evidence time zone is one per run: if the live and snapshot SYSTEM hives disagree, the report
  says the zone is conflicting, as for two hives in a folder.
- Files compressed by the Windows Overlay Filter (CompactOS, `compact /exe`) keep their content in
  a `WofCompressedData` stream that Forensicat does not decompress, so such a file is read as its empty
  main stream. This is from how WOF stores files, not from a test: no sample with WOF files was
  available. It mostly concerns program files, not logs.
- Speed: one volume's files are extracted one at a time; a faster path is future work.

## How it is verified

`.github/workflows/disk-image.yml`, on every pull request:

1. **Same output as the files copied out.** `tools/disk-image/make-disk.sh` puts 34 pinned public
   samples (`tests/fixtures/image-tree.lock`: EVTX, hives with logs, Prefetch, LNK, jump lists,
   `$I`, PCA, SetupAPI, firewall log, transcript, Defender, Chromium, Firefox, SRUM, a PST and an
   OST) at their Windows paths on an NTFS partition written by ntfs-3g, with a FAT16 partition
   beside it, and writes the disk as E01 (libewf, three segments), split raw, raw, fixed and dynamic VHD, dynamic VHDX,
   monolithic sparse, stream-optimized and split sparse VMDK (qemu-img), each read back by qemu-img or
   `ewfexport` first. `tools/disk-image/reference_tree.py` copies the same files out of the raw disk
   with the Sleuth Kit (`fls`, `icat`). Forensicat's `timeline.jsonl`, `errors.jsonl`, `report.md` (apart
   from the Disk image section), exports, pivots and manifest (apart from `input`) are
   byte-identical between the folder run and each of the nine image runs. Locally: identical in all
   nine.
2. **Every file against the Sleuth Kit and libvshadow.** `tools/disk-image/tsk_check.py` compares
   every allocated file and stream of a `--image-files all` run with TSK, and every snapshot with
   libvshadow (pyvshadow) then TSK. Locally: the generated disk (48 + 1 files), the evaluation volume
   with compressed, sparse, fragmented and resident files, ADS and a hard link (286 files identical,
   the hard link's second name and `$Bad` as the known differences), and dfVFS's `vss.raw` (86 files
   in the live volume and both snapshots).
3. **Against Plaso's `image_export`.** `tools/disk-image/image_export_check.py`: on `vss.raw`, 84 of
   84 files both export are identical; the known differences are a symbolic link Forensicat lists as an
   empty file and two live files named `vss1` and `vss2` whose names `image_export` uses for its
   snapshot folders.
4. **How the sample was made.** dfVFS made `vss.raw` with diskpart, then twice a shadow copy and
   `echo VSS<n> > x:\vss<n>` (`utils/generate_test_data_windows.bat`). `tests/image_samples.rs` checks
   that the first snapshot has neither file, the second has `vss1`, the live volume both, each with
   the bytes `echo` writes, and that the store IDs, shadow copy IDs and times are libvshadow's.
5. **Windows itself.** On a Windows Server runner, `tools/disk-image/windows-vhdx.ps1` makes a VHDX
   with diskpart, copies the same samples onto it, creates a USN journal (`fsutil`), hashes every file
   (`Get-FileHash`), takes a shadow copy (`Win32_ShadowCopy`), changes three files, hashes again and
   reads the journal with `fsutil usn readjournal`, then detaches the disk. `windows_check.py` checks
   Forensicat's run on the VHDX against all of it: the shadow copy ID and time, every file of the snapshot
   and of the live volume against Windows' hashes, and every USN record. `forensicat.exe` must also refuse
   the live shadow copy's device path while the disk is attached. A Linux job then reads the same
   VHDX: byte-identical to the Windows run, and every file against libvshadow + TSK and `image_export`.
6. **The same files as pounce.** `tools/disk-image/target_tree.py` writes a file for every way a path of
   every target can be written, on a system drive and on another one, 27,000 in all, each holding its own
   path. pounce collects from the two drives and Forensicat reads an image of them, and `pick_check.py`
   compares the lists: every file pounce took or recorded as a secret is read from the image with the same
   SHA-256, and what Forensicat reads besides is what the `anywhere` rules gave. On Linux
   (`picks.sh`) pounce reads the drives as NTFS volumes and as mounted folders; on Windows
   (`windows-picks.ps1`) as folders, and in a live run where one of them is a drive of the machine
   with two of its users' profiles. Locally, on Linux: 23,210 files taken by both, and 120 besides.
7. **Built in the test.** `tests/image.rs` writes a FAT12 volume in an MBR disk byte by byte, as raw,
   fixed VHD and monolithic flat VMDK, and checks the runs equal the folder run; and it builds the
   refused cases (Ex01, L01, a fake E01 and raw, a bad VHD checksum, VMDK path escapes, a VMDK parent
   with the wrong content ID).
