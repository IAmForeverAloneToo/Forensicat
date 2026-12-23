# pounce: the Forensicat collector

`pounce` is the collector half of Forensicat. It copies a Windows or Linux
host's artifacts into one compressed, hashed collection that `forensicat` reads directly.
This is phase 1: the Windows target lists, a manifest with a SHA-256 for every
file, a chain-of-custody log, a detached run with a status file, and verify.
The collection format is in [collection-format.md](collection-format.md).
This page is written for Windows; [pounce-linux.md](pounce-linux.md) says what
differs on Linux.

Not in phase 1, on purpose: deduplication, the clock check, the fast priority
mode, memory acquisition, upload, encryption and chunked
parts. The design doc has the plan for each.

## Running it

Run it as administrator or SYSTEM. With no options it collects the
`standard` profile into the folder `pounce.exe` sits in, detached:

```
pounce.exe --profile standard --case IR-123 --operator analyst1
```

It prints the run name, the collector's process ID, the status file and the
log, waits up to three seconds for the collector to report that it started,
and exits 0. The collector carries on in the background and writes:

```
pounce_<HOST>_<yyyymmddThhmmssZ>.tar.zst            the collection
pounce_<HOST>_<yyyymmddThhmmssZ>.manifest.json      the manifest (a copy is inside)
pounce_<HOST>_<yyyymmddThhmmssZ>.status.json        progress, then the result
pounce_<HOST>_<yyyymmddThhmmssZ>.log                the chain-of-custody log
```

`pounce status [file-or-folder]` prints the newest status file in a folder
(default: pounce's own) and returns 0 complete, 3 complete with partial or
failed files or targets, 5 still running, 1 failed or interrupted. A run whose state says
running but whose process is gone is reported as interrupted, with the
segments that were written whole before it stopped.

`pounce verify <collection>` checks a collection against its manifest and
prints the result as JSON: 0 intact and complete, 3 intact with files or
targets the collector recorded as partial or failed, 2 not intact. `forensicat verify` runs the
same check.

`--foreground` runs the collection in the calling process instead, which is
what a test or a script that waits for the result wants.

### Options

| Option | Meaning |
|---|---|
| `--profile quick\|standard\|full` | What to take. With the built-in list: quick 37 targets, standard 148, full 154 (`pounce targets --profile <p>` lists them). |
| `--sensitive include\|exclude` | Whether to take the contents of private keys, cloud tokens, credential files and DPAPI material. The default is `exclude`, which records that they exist; see [Secrets](#secrets). |
| `--compression zstd\|xz` | zstd level 3 (default) or xz preset 9 extreme. |
| `--case`, `--operator` | Written to the manifest and the log. |
| `--include <group>` | Add an opt-in group: `search_index`, `browser_cache`, `recall_images`. The full profile includes them. |
| `--skip <group>` | Leave out `windows_old` or `credential_hives`. |
| `--targets <file.yaml>` | Add targets, or replace built-in ones with the same `id`. |
| `--out <dir>` | Where the collection goes. If it is on the volume being collected, the manifest and log say so. |
| `--no-vss` | Read the live volume without a snapshot. Locked files fail and hives fall back to `reg save`. |
| `--os windows\|linux` | What `--source` holds (worked out from it by default), or whose list `pounce targets` prints. |
| `--source <dir\|ntfs-image>`, `--volume X:` | Read a copied tree or an NTFS image instead of this host. No commands run and no snapshot is taken. Used by the tests. |

`pounce targets [same options]` prints every target with `take`, `record`
(its secrets are listed without their contents), or `skip` and the reason.

### Secrets

Copying live credentials would make every collection a new way to leak them,
so by default pounce leaves the contents out and records which ones exist.
That still answers which credentials were on the host and need replacing.

| | Default (`exclude`) | `--sensitive include` |
|---|---|---|
| SSH files with no secret: `authorized_keys*`, `known_hosts*`, `config`, `*.pub` in `.ssh`, and the server's `sshd_config`, `administrators_authorized_keys` and public host keys | collected | collected |
| Every other file in `.ssh`, and the server's private host keys | recorded | collected |
| `.aws`, `.azure`, kubeconfig, Docker, git and rclone credential files | recorded | collected |
| Windows Credential Manager files and DPAPI master keys | recorded | collected |

The manifest's `sensitive_files` lists each secret, in both modes, with its
path, owner, size, times and SHA-256, and `stored_as` when its contents were
taken. The target's status is `recorded`, and the log says how many were
left out. A file with a public name that contains a private key (an OpenSSH,
PEM or PuTTY one) is treated as a secret.

The owner is the SID in the file's security descriptor, so it is there on a
Windows run only. It gets a name when the user has a profile on the host or
the SID is the system's, a service account's or a built-in group's. pounce
does not look up any other SID, because Windows may ask a domain controller
for it.

What this does not cover: other artifacts can hold secrets too, such as a
password typed on a command line in the PowerShell history, or browser
databases. They are collected as evidence in either mode.

The quick profile runs the SSH, cloud and credential file targets. The
Credential Manager, DPAPI and host key targets are in standard and full.

## How a live run reads the host

1. Checks it is elevated, enables `SeBackupPrivilege`, and puts its collecting
   thread in background mode (`THREAD_MODE_BACKGROUND_BEGIN`, which in
   Microsoft's words "lowers the resource scheduling priorities of the
   thread"). It does not use the process-wide
   `PROCESS_MODE_BACKGROUND_BEGIN`, which in a field test capped the
   collector's working set so low that opening the volume paged for minutes.
2. Creates a shadow copy of the system volume with `Win32_ShadowCopy.Create`
   (context `ClientAccessible`) and reads files from its device path with
   backup semantics. If the snapshot cannot be made, it reads the live volume
   and the log and manifest say so.
3. Reads `$MFT`, `$Boot`, `$LogFile` and `$UsnJrnl:$J` / `$Max` from the same
   snapshot through the raw device with the `sootmark-disk` NTFS reader, since
   those cannot be opened through the file API.
4. Finds user profiles from the registry's `ProfileList` (skipping the
   service accounts), and the hives loaded under `HKEY_USERS` for per-user
   commands.
5. Runs the network and live-state commands from `System32` with a timeout
   (300 seconds unless the target says otherwise). Output goes to one text
   file per target; a non-zero exit code or a timeout is recorded.
6. Deletes the snapshot and checks it is gone.

It does not follow junctions or symbolic links, and it does not open cloud
placeholder files (OneDrive files whose content is not on the disk), because
reading one would download it. Those are recorded as skipped.

Every file goes into the collection as it is read, with its SHA-256, size,
times, attributes and where it came from (`snapshot`, `live`, `raw`). A file
that could not be read whole is stored with what was read and marked
partial; one that could not be opened is marked failed. Neither stops the
run.

## Targets

The built-in lists are `crates/pounce/targets/windows.yaml` and `linux.yaml`,
compiled into the binary. Every target names its `upstream`: the list it was ported from and
the commit. Keys:

| Key | Meaning |
|---|---|
| `id`, `description` | Name (`phase.what`) and a sentence. |
| `upstream` | Where it was ported from, with the commit. |
| `phase` | The run phase it belongs to; phases run in a fixed order, credential hives last. |
| `scope` | `system`, `user` (each profile), `windows_old`, `windows_old_user`, `host` (commands). Linux: `system`, `user`, `web_root`, `docker_root`. |
| `kind` | `file`, `dir`, `ntfs_metadata`, `listing`, `command`, `recycle_bin`. Linux: `file`, `dir`, `listing`, `filesystem_walk`, `deleted_exe`, `shadow_summary`. |
| `path`, `items`, `roots` | What to match. `*` and `?` match within one path component and `{a,b}` is an alternation within one component (an alternation containing `/` is refused; use `items`). `**` stands for any number of folders. Case matters on Linux only. |
| `dest` | Where it goes in the collection. |
| `exclude` | Globs left out of a `dir` target. |
| `sidecars` | `hive_logs` (`.LOG`, `.LOG1`, `.LOG2`) or `sqlite` (`-wal`, `-shm`, `-journal`, 512 MiB at most each). |
| `max_file_bytes`, `cap_bytes`, `listing_dest` | Size limits; a Recycle Bin over `cap_bytes` keeps its `$I` records and a listing instead. |
| `profiles`, `opt_in`, `unless_included`, `skip_option` | Selection, as above. |
| `sensitive` | Holds secrets, which are recorded without their contents unless `--sensitive include` is given (`file` and `dir` targets only). Six targets carry it: `userdata.credentials`, `userdata.dpapi`, `userdata.ssh`, `userdata.cloud_cli_dirs`, `userdata.credential_files`, `persistence.openssh_host_keys`. |
| `public` | On a sensitive target: globs of file names that hold no secret and are always collected. |
| `scan_keys` | Look for a private key inside each file; one that holds a key is treated as a secret (Linux). |
| `ignore_case` | Match without regard to case (Linux; Windows always does). |
| `fallback_reg_save` | On a live run, `reg save` this key when the hive file could not be copied. |
| `depth`, `list_matches` | Listing depth, and whether to list the matches rather than their content. |
| `exe`, `runs`, `runs_per_sid`, `capture_file`, `timeout_secs` | Commands: the program in `System32`, its argument lists, lists repeated for each loaded user hive, and whether it writes `{outfile}` itself. |

A list can also start with `secrets:`, rules that apply to every target: a
`path` pattern (`~/` is any user's home) and optional `public` globs of names
that hold no secret. The first rule that matches a path decides. `linux.yaml`
uses it.

Placeholders are listed at the top of `windows.yaml`.

## Port status

The list was ported from `Invoke-DFIRCollector.ps1` 1.34.0 in the DFIR
repository. The scripts there are unchanged. Same artifacts, same collection
paths (`01_FileSystem` to `10_WindowsOld`), same order. Not ported, or done
differently:

- **Live data the script gathers with PowerShell cmdlets or WMI**: processes
  with command lines, loaded modules, live services, WMI event subscriptions,
  Defender status and exclusions, hotfixes, installed software, environment
  variables, clipboard, named pipes, the shadow copy list, the
  `_COLLECTION_CONTEXT` summary and the Autoruns run. These need their own
  readers in Rust rather than a shell, so they are a later step. The
  `System32` command targets (ipconfig, netstat, arp, DNS cache, routes,
  firewall, Wi-Fi profiles, sessions, shares, tasks, local users and groups
  and the rest) are ported.
- **Memory**: not in phase 1.
- **`11_OtherVolumes`** and the script's `ParseEventLogs` step: not ported.
- **`collection_metadata.json`**: replaced by the manifest.
- **The BAM/DAM text fallback**: not ported; the hives are collected.
- **Command output encoding**: stored as the program wrote it. The script
  re-encodes it as UTF-8 with a BOM.
- **`reg save` for SOFTWARE and DEFAULT**: the script saves these with
  `reg save` first. pounce copies them from the snapshot with their logs and
  uses `reg save` only when the copy fails.
- **Free-space check before starting, 7-Zip compression, `pounce.toml`, a
  cleanup option**: not in phase 1.
- **Listings**: one set of columns for every listing (`FullName`,
  `Attributes`, `Length`, `CreationTimeUtc`, `LastWriteTimeUtc`,
  `LastAccessTimeUtc`), where the script used different columns for a few.
- **`$UsnJrnl:$J`** is stored at its full logical size, with the sparse
  start as zeros, the way a file copy of it reads.

## Checks

What the tests show, and on what:

- `crates/forensicat-core/tests/roundtrip.rs`: collections in both codecs
  verify; GNU tar and Python's `tarfile` list and extract them; a header for a
  9 GiB file with a name over 100 characters reads back in GNU tar; every
  kind of damage is caught.
- `crates/pounce/tests/collect.rs`: the built-in list parses and every target
  names its upstream; secrets are recorded without
  their contents unless asked for, and the public SSH files are taken either
  way; a synthetic
  profile tree collected with the standard profile lands at the expected
  paths with the expected hashes, verifies, and lists with `zstd -dc | tar
  -t`; a detached run reports through its status file; and, with
  `FCAT_NTFS_IMAGE` pointing at an NTFS image, `$MFT`, `$LogFile` and `$Boot`
  are byte-identical to Sleuth Kit's `icat` of inodes 0, 2 and 7.
- `tests/collection.rs` (forensicat): a collection gives the same outputs as the
  folder it unpacks to; recorded problems and damage are reported.

On Windows, the CI workflow `collector.yml` runs on GitHub's Windows Server
2025 runner: `selftest-vss`, a live `standard` collection with a shadow copy
(the first one took 674 files and read 5.7 GB, all complete, verified, with
the snapshot removed afterwards), `forensicat.exe` on that collection, and a
detached run. Of the two field tests below, the snapshot test has passed on
one desktop Windows machine; the Falcon RTR test has not been run.

During a long read, such as a large `$MFT` under xz, the status file names
the file being read (`file`) and moves `bytes_read` every two seconds or so.

## Field tests

Two things in the design could only be settled on real systems. The first,
under Falcon RTR, has not been run. The second has passed on one desktop
Windows machine; Windows 11 has not been tested.

### 1. Detached run under Falcon RTR

Question: does the detached collector keep running after the RTR command
returns and after the session closes?

On the RTR console (Windows host), with `pounce.exe` uploaded to the cloud
file store:

```
mkdir C:\Windows\Temp\pounce
cd C:\Windows\Temp\pounce
put "pounce.exe"
runscript -Raw=```& 'C:\Windows\Temp\pounce\pounce.exe' --profile quick --case RTR-TEST``` -Timeout=120
```

Expect the four lines (run, pid, status, log) and `state Running`. Then:

```
runscript -Raw=```& 'C:\Windows\Temp\pounce\pounce.exe' status 'C:\Windows\Temp\pounce'``` -Timeout=60
```

Close the RTR session. Wait a few minutes, open a new session, and run the
status command again. A pass is `"state": "complete"` (or
`complete_with_problems`) and exit 0 or 3. Then fetch the results (`get` is
limited to 4 GB a file):

```
get "C:\Windows\Temp\pounce\pounce_<HOST>_<time>.tar.zst"
get "C:\Windows\Temp\pounce\pounce_<HOST>_<time>.manifest.json"
get "C:\Windows\Temp\pounce\pounce_<HOST>_<time>.log"
```

and run `forensicat verify` on the collection. If the status says interrupted,
the detach does not survive RTR, and the log shows how far it got. If the
launcher could not break away from RTR's job object, the status file and the
log have a line saying it retried without `CREATE_BREAKAWAY_FROM_JOB`; that
line matters for the result either way. On GitHub's Windows runner the
breakaway is refused ("Access is denied") and the run carries on inside the
runner's job, so the same may happen under RTR; whether RTR then ends the
job when the command returns is what this test finds out.

The RTR commands follow UAC's published RTR instructions for `put`,
`runscript -Raw` and `get`, and its note that RTR sessions time out after ten
minutes: <https://tclahr.github.io/uac-docs/using_uac_with_cs_falcon_rtr/>.

### 2. Reading a live snapshot through the raw device

Question: on a real Windows 10 or 11 install, do `sootmark-disk` reads of the
snapshot device agree with file API reads of the same snapshot?

In an elevated PowerShell:

```
.\pounce.exe selftest-vss --out .\selftest
```

It creates a snapshot of the system drive, reads `$MFT`, `$Boot`, `$LogFile`
and the USN journal raw, reads SYSTEM, SOFTWARE, SAM, SECURITY, the System,
Security and Application event logs and `hosts` both raw and through the file
API, compares the hashes, deletes the snapshot and checks it is gone. It
prints JSON ending in `"result": "pass"` or `"FAIL"` and writes it to
`selftest\selftest-vss.json`. The timings in it are the first real numbers
for snapshot creation and raw reads.
