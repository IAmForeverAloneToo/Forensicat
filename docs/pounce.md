# pounce: the Forensicat collector

`pounce` is the collector half of Forensicat. It copies a Windows or Linux
host's artifacts into one compressed, hashed collection that `forensicat` reads directly.
It is one program with nothing to install; the releases have it for Windows x64
and for Linux on x86_64 and aarch64 ([release.md](release.md)).
The collection format is in [collection-format.md](collection-format.md).
This page is written for Windows; [pounce-linux.md](pounce-linux.md) says what
differs on Linux.

It can also send the collection to cloud storage: [upload.md](upload.md).

## Running it

Run it as administrator or SYSTEM. With no options it collects the
`standard` profile into the folder `pounce.exe` sits in, detached:

```powershell
pounce.exe --profile standard --case IR-123 --operator analyst1
```

It prints the run name, the collector's process ID, the status file and the
log, waits up to three seconds for the collector to report that it started,
and exits 0. The collector carries on in the background and writes:

```text
pounce_<HOST>_<yyyymmddThhmmssZ>.tar.zst            the collection
pounce_<HOST>_<yyyymmddThhmmssZ>.manifest.json      the manifest (a copy is inside)
pounce_<HOST>_<yyyymmddThhmmssZ>.status.json        progress, then the result
pounce_<HOST>_<yyyymmddThhmmssZ>.log                the chain-of-custody log
```

`pounce status [file-or-folder]` prints the newest status file in a folder (default:
`out` in `pounce.toml`, or pounce's own), a line below the JSON while the run is not
over, and returns 0 complete, 3 complete with partial or failed files or targets, 5
still running, 1 failed or interrupted, and, with `--parse`, 6 when the collection is
finished and good but has no [timeline](#collect-and-parse), and, with `--upload`, 7
when it is but not all of it was [sent](upload.md). A run that was killed is reported as
interrupted; see [Interrupted runs](#interrupted-runs-and-cleanup).

`pounce verify <collection>` checks a collection against its manifest and
prints the result as JSON: 0 intact and complete, 3 intact with files or
targets the collector recorded as partial or failed, 2 not intact, 4 encrypted
and no `--identity <key file>` given. `forensicat verify` runs the same check.
With `--manifest-sha256 <hash>` the manifest must also have the hash that you wrote down after
the run.

`pounce cleanup` removes what a killed run left on the host.

`--foreground` runs the collection in the calling process instead, which is
what a test or a script that waits for the result wants.

### Options

| Option | Meaning |
|---|---|
| `--profile quick\|standard\|full` | What to take. With the built-in list: quick 55 targets, standard 207, full 221 (`pounce targets --profile <p>` lists them). |
| `--sensitive include\|exclude` | Whether to take the contents of private keys, cloud tokens, credential files and DPAPI material. The default is `exclude`, which records that they exist; see [Secrets](#secrets). |
| `--compression zstd\|xz` | zstd level 3 (default) or xz preset 9 extreme. |
| `--part-size [size]` | Write the collection as numbered parts of at most this size (1 GiB if none is given, at least 1 MiB); see [Parts](#parts-and-encryption). |
| `--encrypt-to <public key>` | Encrypt the collection and the manifest to this age public key. Can be repeated; see [Encryption](#parts-and-encryption). |
| `--case`, `--operator` | Written to the manifest and the log. |
| `--memory none\|triage\|targeted\|full` | How much memory work to do; see [Memory](#memory-windows). The default is the profile's: quick `triage`, standard `targeted`, full `full`. |
| `--memory-tool <exe>`, `--memory-tool-args "<args>"`, `--memory-tool-sha256 <hash>` | The program that takes the full image, its switches, and the hash it must have. |
| `--lsass` | Dump `lsass.exe` too. |
| `--include <group>` | Add an opt-in group: `search_index`, `browser_cache`, `recall_images`, `pagefile`, `swapfile`, `hiberfil`, `crash_dumps`, `outlook_mail` (data files and opened attachments), `screenshots`, `defender_quarantine`, `exchange_logs` (all of them). The full profile includes them; without them pounce lists what is there. |
| `--priority`, `--low-impact` | How hard the run works the host; see [Pace](#pace). |
| `--min-free-space <size>` | How much stays free on the disk the collection goes to (default 1 GiB, `0` turns it off); see [Free space](#free-space). |
| `--time-server <host[:port]>` | Ask this time server once how far off the host's clock is; see [Clock](#clock). |
| `--parse` | When the collection is finished, have the `forensicat` beside pounce make its timeline; see [Collect and parse](#collect-and-parse). |
| `--upload <where>`, `--bandwidth <size>`, `--proxy <host:port>` | Send the collection to Azure, Google, Amazon S3 or an HTTPS address, at no more than this many bytes a second, through this proxy; see [upload.md](upload.md). `pounce send` finishes what was cut off. |
| `--cleanup` | Delete pounce and what was put beside it once the run has succeeded; see [Interrupted runs and cleanup](#interrupted-runs-and-cleanup). |
| `--config <file>`, `--no-config` | Read this settings file, or none; see [Settings file](#settings-file). |
| `--skip <group>` | Leave out `windows_old`, `credential_hives`, `other_volumes` ([Other drives](#other-drives)) or `live_data` (the lists in [Live data](#live-data-windows)). |
| `--targets <file.yaml>` | Add targets, or replace built-in ones with the same `id`. |
| `--out <dir>` | Where the collection goes. If it is on the volume being collected, the manifest and log say so. |
| `--no-vss` | Read the live volume without a snapshot. Locked files fail and hives fall back to `reg save`. |
| `--os windows\|linux` | What `--source` holds (worked out from it by default), or whose list `pounce targets` prints. |
| `--source-volume <X:=dir\|image>` | What stands for another drive of the host `--source` holds. Can be given more than once. |
| `--source <dir\|ntfs-image>`, `--volume X:` | Read a copied tree or an NTFS image instead of this host. No commands run and no snapshot is taken. Used by the tests. |

`pounce targets [same options]` prints every target with `take`, `record`
(its secrets are listed without their contents), or `skip` and the reason.

### Settings file

A `pounce.toml` beside pounce holds the options a team wants on every run, so
that the command on the host stays short:

```toml
profile = "standard"
out = "results"              # relative to this file's folder
case = "IR-123"
skip = ["windows_old"]
time_server = "192.0.2.10"
min_free_space = "2GiB"
memory_tool = "go-winpmem_amd64_1.0-rc2_signed.exe"
cleanup = true
```

- The keys are the options' names with underscores: `profile`, `out`,
  `memory`, `memory_tool`, `memory_tool_args`, `memory_tool_sha256`, `lsass`,
  `sensitive`, `compression`, `part_size`, `encrypt_to`, `case`, `operator`, `include`, `skip`,
  `targets`, `no_vss`, `foreground`, `time_server`, `min_free_space`,
  `upload`, `bandwidth`, `proxy`, `parse` and `cleanup`. `pace` is `"priority"` or `"low-impact"`. What belongs to one run
  (`--source`, `--source-volume`, `--os`, `--volume`) is for the command line only.
- An option on the command line wins over the file. The manifest's `settings`
  say for each value whether it came from a `flag`, `pounce.toml`, the
  `profile`, something `detected` or the `default`, and the log has the file's
  path and SHA-256.
- An unknown key or a wrong value stops the run before it starts, with the
  reason. A key for the other system, or for a live run when `--source` is
  given, is left out and the log says so, so that one file serves every host.
- pounce runs as an administrator or root and nobody named this file, so it is
  used only when it belongs to an administrator or root, to whoever runs
  pounce or to the owner of pounce itself, and, on Linux, when nobody else can
  write it. Otherwise the run stops and says so. `--config` uses it all the
  same. The same rule decides whether a WinPmem or a `forensicat` found beside pounce is run.

### Parts and encryption

The collection is one file unless you ask for parts. Two cases call for them:
a transfer with a limit per file (CrowdStrike RTR's `get` takes up to 4 GB; a
run whose file comes out larger says so in the status file and names this option), and
a slow line, where a failed part is cheaper to send again than everything.

```powershell
pounce.exe --part-size                      # parts of 1 GiB
pounce.exe --part-size 500MiB
pounce.exe --encrypt-to age1pq1...          # only the holder of the private key can open it
```

Make the key pair once, on your own machine, with `age-keygen -o key.txt`
([age](https://github.com/FiloSottile/age)). It prints the public key, which
goes on the command line or into `pounce.toml`:

```toml
part_size = "1GiB"
encrypt_to = ["age1pq1..."]
```

Keep `key.txt` away from the hosts, and keep a copy: without it nobody can open
the collection, pounce included. Then:

```sh
forensicat verify <any part> --identity key.txt
forensicat timeline <any part> --identity key.txt --out <folder>
```

What a lost part costs, how to join and decrypt with standard tools, and what
stays readable in the log and the status file are in
[collection-format.md](collection-format.md#parts). Files with the same content are
stored once in every collection; there is no option for it.

### Collect and parse

pounce collects and nothing more, unless you ask for more. With `--parse`, and
the parser of the same release beside it (`forensicat.exe`, on Linux
`forensicat`), it goes on once the collection is finished:

```powershell
pounce.exe --profile quick --parse
```

Beside the collection there is then a folder `pounce_<HOST>_<yyyymmddThhmmssZ>.timeline` with what `forensicat timeline`
writes: `timeline.jsonl`, `report.md` and so on.

The timeline is the one `forensicat timeline` makes of the same collection on
any other machine, file for file; only the manifest's run metadata (paths,
times, workers) differ. `--parse` is a convenience, for a host that is the
analyst's to use or a line that is too slow for the collection. When that is
not so, collect only and parse elsewhere, because parsing changes the host far
more than collecting does:

- **Disk.** The parser unpacks the collection next to it and sorts events on
  the same disk. Expect several times the size of the collection. All of it overwrites free space,
  where deleted files may still be: give `--out` another drive when there is one.
- **Time and load.** On a GitHub Windows Server machine a quick collection
  gives 5 to 9 million events, which take the parser 14 to 21 minutes. A
  low-impact run gives it one worker and, on Windows, the lowest CPU priority
  (its disk use has normal priority there); on Linux it has the run's own nice 19 and idle
  disk class. With `--priority` it uses what it wants.
- **Virus scanners.** Unpacked evidence can hold what a scanner knows. A file
  that a scanner takes away before it is read would be missing from the
  timeline, so the run then says that no timeline was made.

**The collection comes first.** It is closed, verified and has its final state
and exit code in the status file before the parser starts, and from then on it
can be fetched: `pounce status` says so and returns 5 until the parser is done.
Whatever happens to the parser changes nothing about that. The status file's
`parse` says what became of it, the log has its version, SHA-256 and last
lines, and the exit code of the run and of `pounce status` is

| Exit code | Collection | Timeline |
|---|---|---|
| 0 or 3 | As without `--parse` | Made. That the parser met damaged evidence files (its own exit status 3) is `complete_with_problems` in `parse` |
| 6 | Finished, and verifies | None: the parser failed, was killed or stopped, or the disk was getting full |
| 1 or 2 | Failed, interrupted, or does not verify | None: it was not started |

- The parser has to be there and to answer before anything is collected.
  Otherwise the run does not start (exit 64).
- `--parse` and `--encrypt-to` exclude each other: only the private key opens
  the collection, and it has no place on the host.
- [Free space](#free-space) is kept here too. The parser is not started when
  the collection would not fit unpacked, and is stopped when less than
  `--min-free-space` is left.
- Half a timeline is deleted. The parser ends when pounce does, even when
  pounce is killed; `pounce cleanup` then deletes what it had written.

### Pace

| | `--low-impact` (the default) | `--priority` (the default of the quick profile) |
|---|---|---|
| Windows | The collecting thread runs in background mode: low CPU, disk and memory priority | Normal priority |
| Linux | nice 19, and the idle disk class (`ionice -c 3`) | Normal priority |
| Compression | One core | Up to eight cores with zstd; xz always uses one |
| Order | The order of the phases | The quick profile's targets first, then the rest; the credential hives last either way |
| Slow targets | Taken as the profile says | Left out: `windows_old` and `filesystem_walk`. `--include <group>` adds them |

The full memory image is read at normal priority in both, since memory changes
while it is copied.

### Clock

The manifest's `clock` says what the host's clock showed at the start, its time
zone and offset, when the host started, and how it keeps its clock right (the
W32Time service's type and servers; on Linux the kernel's own view and the time
service that runs). None of this asks the network.

With `--time-server`, pounce sends that server one SNTP question (RFC 4330,
UDP port 123) and records how far the host's clock is off. That and
[`--upload`](upload.md) are the only times pounce itself sends anything over the network. An
upload also records how far the clock is off, from the time in the service's answers. pounce never sets the clock, and no
time in the collection or in `forensicat`'s output is shifted by the result:
the report states it, and the reader decides. A server that does not answer is
a warning, not a failure.

### Free space

A full system disk can take a host down, so pounce leaves 1 GiB free on the
disk the collection goes to, or what `--min-free-space` says.

- With less than that free, the run does not start (exit 1, nothing written).
- During the run it looks again after every 8 MiB it reads. When too little is
  left, the file it is reading is stored up to there and marked partial, and
  what comes after is marked failed with the reason, until there is room again.
  The collection is closed, verified, and exits 3.
- A memory image, a process dump or a page file is taken only when it would fit
  uncompressed.

With `0`, a disk that fills up ends the run (exit 1, state `failed`). What was
finished before stays readable; see below.

### Interrupted runs and cleanup

Ctrl-C, Ctrl-Break, and on Linux SIGTERM, SIGINT and SIGHUP, end a run in order:
it stops reading, removes its snapshot, its driver and its work folder, and its
state is `interrupted` (exit 1). A second one ends it at once.

A run that is killed, or that ends with the host, cannot do that. Then:

- `pounce status` says `interrupted`, with the phase it was in. It knows the
  process by its ID and its start time, so another process that got the same ID
  does not pass for the run.
- What it finished is not lost. At the end of every phase the part so far is
  closed and written to the disk, and the status file lists each with its
  SHA-256. `pounce verify` checks those and reports `collection.unfinished`
  (exit 2: it is no whole collection), with how many are intact and up to which
  byte. Each is a complete zstd or xz stream, so `zstd -dc` or `xz -dc` and
  `tar` read them up to there.
- `pounce cleanup` removes what the run left on the host: its snapshot, its
  memory driver with the service and the file, its work folder, and a timeline
  that was not finished. It keeps what was collected and writes what it did to the run's log.

```sh
pounce cleanup                                 # every run where runs go by default
pounce cleanup <folder|status file|collection>
pounce cleanup <status file> --output          # delete the collection, timeline, manifest, log and status file too
pounce cleanup --tools                         # delete pounce and what was put beside it
```

It touches only what is known to be the run's own. The run writes down that it
is about to make a snapshot or load a driver before it does, with the
snapshots that were there already, and the ID as soon as it has one. If it was
killed in between, cleanup waits for Windows to finish the snapshot and then
names the one made at that time, but does not delete it by itself, because
another program could have made it: `--snapshot <id>` does. `--output` deletes
a collection that verifies (and, with `--upload`, was all sent), or whose files are as they were written when it is
encrypted; `--force` deletes one that does not. A run that is
still going is never touched.

Exit codes: 0 nothing is left, 3 something is (each is named), 5 a run is still
going, 1 an error, 64 wrong usage.

`--tools`, or `--cleanup` on the run itself once it has succeeded, deletes
`pounce.toml`, a WinPmem, the `--memory-tool` and `--targets` files when they
are in pounce's own folder, the parser beside it (`--cleanup` only with
`--parse`), the file with the upload link, and pounce. While something is still to be sent, `--cleanup` leaves
pounce and that file. With `--parse`, a run without a timeline still counts
as a success here: the collection is good, and can be parsed anywhere. A running program cannot delete itself
on Windows: there pounce is marked for deletion at the next start of Windows,
and the log says so. To have it gone at once, delete it by hand.

### Secrets

Copying live credentials would make every collection a new way to leak them,
so by default pounce leaves the contents out and records which ones exist.
That still answers which credentials were on the host and need replacing.

| | Default (`exclude`) | `--sensitive include` |
|---|---|---|
| SSH files with no secret: `authorized_keys*`, `known_hosts*`, `config`, `*.pub` in `.ssh`, and the server's `sshd_config`, `administrators_authorized_keys` and public host keys | collected | collected |
| Every other file in `.ssh`, and the server's private host keys | recorded | collected |
| `.aws`, `.azure`, kubeconfig, Docker, git and rclone credential files | recorded | collected |
| Sign-in files of AI coding agents and their lists of servers, VS Code tunnel tokens, FileZilla's and WinSCP's saved servers, RustDesk's and Tailscale's keys | recorded | collected |
| Any file of an AI coding agent, an editor, Notepad (unsaved notes), AnyDesk or the Recycle Bin that contains a private key | recorded | collected |
| Windows Credential Manager files and DPAPI master keys | recorded | collected |

The manifest's `sensitive_files` lists each secret, in both modes, with its
path, owner, size, times and SHA-256, and `stored_as` when its contents were
taken. The target's status is `recorded`, and the log says how many were
left out. A file with a public name that contains a private key (an OpenSSH,
PEM or PuTTY one) is treated as a secret. So is a database file (`-wal`,
`-shm`, `-journal`) or registry log beside a secret. Where files are looked
through for keys, a database's `-wal`, `-shm` and `-journal` files are too,
each by itself: a change can be in one of them and not in the database yet.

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

### On a host that may not be trusted

pounce runs as an administrator or root on a machine that someone else may
control. What it does about that:

- **Who can read the collection.** On Windows the collection, its manifest,
  log, status file and work folder get an access list of their own:
  administrators, SYSTEM and the account that ran pounce. On Linux they are
  for the owner only. That is so in a shared folder as well.
- **Who can redirect it.** pounce makes its files as new ones. A link, a
  file or a folder that someone put in their place beforehand stops the run
  or is passed by; it is never written through.
- **What it starts.** Programs are started by their full path from the
  system's own folders. On Windows those come from the system, not from the
  environment (`SystemRoot`, `Path`), and libraries are loaded from the
  system folder only, so a DLL beside `pounce.exe` is not loaded. On Linux a
  program that does not belong to root, or that everyone can change, is not run.

None of this helps against whoever controls the kernel: that can lie to every
program on the host.

## How a live run reads the host

1. Checks it is elevated, enables `SeBackupPrivilege`, and, unless it runs with
   `--priority`, puts its collecting thread in background mode (`THREAD_MODE_BACKGROUND_BEGIN`, which in
   Microsoft's words "lowers the resource scheduling priorities of the
   thread"). It does not use the process-wide
   `PROCESS_MODE_BACKGROUND_BEGIN`, which in a field test capped the
   collector's working set so low that opening the volume paged for minutes.
2. Reads the live lists that change by the second (processes, sockets, modules
   and named pipes) into memory, with `SeDebugPrivilege` enabled so that other
   accounts' processes can be read.
3. With a memory level of `targeted` or more, stores those four lists, then
   takes the memory image and the process dumps ([Memory](#memory-windows)).
4. Creates a shadow copy of the system volume with `Win32_ShadowCopy.Create`
   (context `ClientAccessible`) and reads files from its device path with
   backup semantics. If the snapshot cannot be made, it reads the live volume
   and the log and manifest say so.
5. Reads `$MFT`, `$Boot`, `$LogFile` and `$UsnJrnl:$J` / `$Max` from the same
   snapshot through the raw device with the `sootmark-disk` NTFS reader, since
   those cannot be opened through the file API.
6. Finds user profiles from the registry's `ProfileList` (skipping the
   service accounts), and the hives loaded under `HKEY_USERS` for per-user
   commands.
7. Runs the network and live-state commands from `System32` with a timeout
   (300 seconds unless the target says otherwise). Output goes to one text
   file per target; a non-zero exit code or a timeout is recorded.
8. Reads the other live lists when their targets run.
9. Deletes the snapshot and checks it is gone.

10. Reads the host's other drives; see [Other drives](#other-drives).

It does not follow junctions or symbolic links. The listings have them, with
where they lead, and a target whose path stops at one has a note in the
manifest. It does not open cloud placeholder files either (OneDrive files whose
content is not on the disk), because reading one would download it. Those are
recorded as skipped.

Every file goes into the collection as it is read, with its SHA-256, size,
times, attributes and where it came from (`snapshot`, `live`, `raw`). A file
that could not be read whole is stored with what was read and marked
partial; one that could not be opened is marked failed. Neither stops the
run.

## Other drives

After the system drive, pounce takes each fixed drive that has a letter, one
at a time, and puts what it finds in `11_OtherVolumes/<letter>/`. An NTFS or
ReFS drive gets a snapshot of its own, which is deleted before the next drive's
turn, so there are never more than two. A drive without snapshots (FAT, exFAT)
is read live.

| | NTFS | ReFS, Dev Drives included | Others |
|---|---|---|---|
| `_volume_info.csv`: label, file system, size, free space | yes | yes | yes |
| `$MFT`, `$Boot`, `$LogFile`, `$UsnJrnl` | yes | there is no `$MFT`; the change journal comes from `fsutil usn readjournal`, as CSV | no |
| Recycle Bin (whole up to 2 GiB, otherwise its `$I` records) and its listing | yes | yes | yes |
| A listing five levels deep | yes | yes | yes |
| IIS logs, the newest 2 GiB | yes | yes | yes |
| What `fsutil` says of the file system | `volumeinfo`, `ntfsinfo` | `volumeinfo`, `refsinfo`, `devdrv query` | `volumeinfo` |

A user profile that was moved to another drive is collected like the rest, to
the same places. `--skip other_volumes` leaves out the drives, but not such a
profile.

The quick profile takes nothing from other drives but the profiles there. Not
read, and named in the log: removable drives, network drives, drives BitLocker
keeps locked, a letter that `subst` made, a second letter of the same volume.
A volume without a letter is not read either, and neither are the Desktop or
Documents folders of a user who moved only those to another drive.

`forensicat` reads the `$MFT` and the change journal of these drives. The CSV
of a ReFS journal is for people for now.

## Live data (Windows)

[pounce-linux.md](pounce-linux.md#live-data) has the same for Linux.

`09_LiveData/live/` holds twelve lists as JSON Lines: `processes`, `sockets`,
`modules`, `named_pipes`, `services`, `kernel_modules`, `wmi_subscriptions`,
`defender`, `software`, `hotfixes`, `shadow_copies` and `files`.
[live-data-format.md](live-data-format.md) describes every field.

**They can hold passwords.** A command line, a service's registered command or
a WMI subscription is stored as it is, with any password or token in it, also
without `--sensitive include`. Handle the collection accordingly, or leave
the lists out with `--skip live_data`. See
[What this data can expose](live-data-format.md#what-this-data-can-expose).

They are read through Windows' own interfaces. pounce starts no shell for
them, injects nothing into other processes and loads no driver for them. What that
means for the result:

- A rootkit that lies to the kernel's own interfaces is not seen through.
  Memory analysis is for that.
- The modules of protected processes (`csrss.exe`, Defender's own and a few
  more) cannot be read by anyone. The list has a `problem` line for each, and
  the target still counts as collected.
- Anything else that could not be read makes the target `partial`, with the
  reason in the list and a count in the manifest.
- WMI is asked from a thread with a time limit: 60 seconds without an answer,
  300 in all. A provider that hangs costs what it would have said, and the
  list says so.
- Turning a domain account's SID into a name asks a domain controller, as
  every Windows tool does.
- `files`, which reads and hashes every program file the other lists name, is
  not in the `quick` profile. The hashes of process images, services and
  drivers are in their own lists in every profile.

## Memory (Windows)

| Level | Takes |
|---|---|
| `none` | Nothing, the live lists included. |
| `triage` | The live lists: processes, modules, sockets and the rest. |
| `targeted` | And a dump of each process the target list's rules pick. |
| `full` | And an image of the physical memory. |

`--memory` decides. Without it, one `go-winpmem*.exe` beside `pounce.exe`
means `full`, and otherwise the profile does. The full profile without a tool
still takes everything else, and records the image as failed. Memory comes
from a running host only: with `--source` these options are refused. On Linux
the levels are the same, and pounce needs no tool:
[Memory](pounce-linux.md#memory).

Everything goes to `12_Memory/`. `forensicat` verifies it with the rest of
the collection and does not unpack or read it. Analyse it with a memory tool
such as [Volatility 3](https://github.com/volatilityfoundation/volatility3).

**A memory image holds whatever the host was working with**: passwords,
keys, documents, messages. Handle the collection accordingly.

### The full image

pounce has no memory driver of its own. It works with WinPmem, or with a tool
you bring.

**WinPmem.** Put `go-winpmem_amd64_1.0-rc2_signed.exe` from WinPmem's
[release v4.1.dev1](https://github.com/Velocidex/WinPmem/releases/tag/v4.1.dev1)
beside `pounce.exe`, or name it with `--memory-tool`. That is the release
pounce is tested with (SHA-256
`86691bb4af2c17dd9ec4834c04a99ad51e04f780a07d1b05bc382a5d1892e0c4`); with
another one it warns. pounce:

1. checks the tool's SHA-256, that the free space covers the whole memory and
   what `--min-free-space` keeps, and that no WinPmem driver is loaded already;
2. has the tool load its driver as the service `pounce_pmem_<pid>` from
   `%SystemRoot%`, where only administrators can write;
3. reads the memory from the driver's device straight into the collection, so
   no second copy of it is written to the disk;
4. stops the driver, deletes the service and the file, and checks that the
   service, the device, the file and the kernel's own entry for the driver are
   gone. If anything is left, the log, the manifest and the exit code say so,
   with the command that removes it. The status file has that command from
   before the driver is loaded, in case the run is killed.

`physical_memory.raw` is a raw image: an offset in the file is a physical
address. What lies between the memory ranges is zeros, and so is a page the
driver cannot read. `physical_memory.json` beside it lists the ranges and
every unreadable stretch.

pounce reads every page on one processor. WinPmem's driver points one
page-table entry at each page in turn and does not flush the old translation
(`pte_remap_rogue_page` in its
[source](https://github.com/Velocidex/WinPmem/blob/v4.1.dev1/src/pte_mmap.c)),
so a read that Windows moves to another processor can go on with an earlier
page. Without this, about 4 pages in a million were wrong on GitHub's
machines, and nothing showed it. With it, none of 10 million was put together
from two pages. If you run WinPmem as [your own tool](#the-full-image), its
own program does the reading, and pounce cannot help there.

**An image is not a snapshot.** It takes from half a minute to several, and
Windows goes on working. It can also move pages meanwhile: in one of 22 test
images about 64,000 of 1.3 million test pages were not where the page tables
said, and the memory of two of six test processes could not be reached. When
Volatility lists a process but finds nothing in it, search the raw image for
the text as well, use the process's dump if there is one, and take another
image if the host is still there.

**When Volatility 3 does not find the kernel** ("A translation layer
requirement was not fulfilled"), the image need not be damaged. Version
2.28.2 looks for Windows' page tables in a few ranges of addresses only, and
new Windows versions can keep them elsewhere. pounce records where they are:
`cr3` in `physical_memory.json`. Put it, as a decimal number, in a file such
as this one, and give that to Volatility in place of `-f`
(`vol -c image.json windows.pslist`):

```json
{
  "kernel.layer_name.class": "volatility3.framework.layers.intel.WindowsIntel32e",
  "kernel.layer_name.page_map_offset": 8212480,
  "kernel.layer_name.memory_layer.class": "volatility3.framework.layers.physical.FileLayer",
  "kernel.layer_name.memory_layer.location": "file:///D:/case/physical_memory.raw"
}
```

The risks, which the log and the manifest also name:

- Reading physical memory can crash the host. WinPmem up to 4.1 has a known
  way to do that ([CVE-2024-10972](https://nvd.nist.gov/vuln/detail/CVE-2024-10972)).
- While it is loaded, an administrator's program can misuse the driver
  ([CVE-2024-12668](https://nvd.nist.gov/vuln/detail/CVE-2024-12668)).
- An endpoint product may block or report the driver.
- WinPmem has no driver for Arm64 Windows, so there is no image there.

**Your own tool.** `--memory-tool DumpIt.exe --memory-tool-args "... {out}.raw"`
runs it with those arguments, `{out}` standing for a path without an extension
in the run's work folder. Every file it writes there is stored under its own
name. This needs twice the memory's size in free space. The command line is
logged and kept in the manifest, so put no password in it. pounce does not
know what such a tool leaves behind.

The image is read at normal priority, unlike the rest of the run, because
memory changes for as long as the reading takes. With `--compression xz` it is
compressed at xz's fastest setting for the same reason.

### Dumps of chosen processes

Each is a full minidump, `12_Memory/processes/<name>_<pid>.dmp`, which
debuggers and memory tools read. The rules are in the target list:

- its program file is gone from the disk;
- its program has no valid signature and lies where users can write: `Users`,
  `ProgramData`, `Temp`, `Windows\Temp`, the Recycle Bin and a few more;
- it is a script host or another Windows program that attackers borrow
  (`powershell.exe`, `mshta.exe`, `rundll32.exe` and so on) and is connected
  to a public address.

Each rule takes 10 processes, 2 GiB each and 8 GiB in all at most; what the
limit leaves out is named in the manifest. The target's notes say which
process was picked and why. Signatures are checked without the network, so a
certificate that was revoked still counts as valid.

pounce dumps from a snapshot of the process, which keeps running. When
Windows refuses the snapshot, the process itself is read and held for as long
as that takes, and the log says so. A copy of pounce does the work, so a
crash there does not end the run. Protected processes cannot be dumped, and
pounce does not try to get around that.

**`lsass.exe` is dumped with `--lsass` only**, whatever the level. It holds
password hashes, tickets and keys of whoever is signed in. Many endpoint
products report the attempt. If Windows runs it as a protected process, the
dump fails and the target says so.

### Page, swap, hibernation and crash files

The full profile takes them, or `--include pagefile`, `swapfile`, `hiberfil`
or `crash_dumps`:

- `pagefile.sys` and `swapfile.sys`, on every volume the registry says has one,
  and `hiberfil.sys`. Windows keeps them open, so pounce reads their clusters
  from the live volume with its NTFS reader. They change while they are read.
  A page file of nothing but zeros is one Windows has not needed yet;
- `crash_dumps`: the dump file and folder CrashControl names (by default
  `MEMORY.DMP` and `Minidump`), `LiveKernelReports`, and the users'
  `AppData\Local\CrashDumps`.

A file is left out, and named, when it might not fit on the disk the
collection goes to.

## Targets

The built-in lists are `crates/pounce/targets/windows.yaml` and `linux.yaml`,
compiled into the binary. Every target names its `upstream`: the list it was ported from and
the commit. Keys:

| Key | Meaning |
|---|---|
| `id`, `description` | Name (`phase.what`) and a sentence. |
| `upstream` | Where it was ported from, with the commit. |
| `phase` | The run phase it belongs to; phases run in a fixed order, credential hives last. On Linux `live` is read first, `commands` run after the file system was listed, and `packages` is last. |
| `scope` | `system`, `user` (each profile), `windows_old`, `windows_old_user`, `other_volume` (each drive but the system one, in phase `other_volumes`), `host` (commands, live data and memory). Linux: `system`, `user`, `web_root`, `docker_root`, `host`. |
| `kind` | `file`, `dir`, `ntfs_metadata`, `listing`, `command`, `recycle_bin`, `live`, `memory_image`, `process_dump`, `memory_file`, `volume_info`. Linux: `file`, `dir`, `listing`, `filesystem_walk`, `deleted_exe`, `shadow_summary`, `live`, `command`, `memory_image`, `process_dump`. |
| `filesystems` | With scope `other_volume`: only on drives with one of these file systems. |
| `live` | On a `live` target: which list. |
| `select` | On a `process_dump`: `image_deleted`, `unsigned` (Windows; `items` are folders), `in_folder` (`items` are folders its program lies in), `outside_connection` or `named` (`items` are program names), `lsass`. On a `memory_file`: `page_files` or `swap_files`, for those on other volumes too. |
| `max_count` | On a `process_dump`: how many processes at most. |
| `path`, `items`, `roots` | What to match. `*` and `?` match within one path component and `{a,b}` is an alternation within one component (an alternation containing `/` is refused; use `items`). `**` stands for any number of folders. Case matters on Linux only. |
| `dest` | Where it goes in the collection. |
| `exclude` | Globs left out of a `dir` or `listing` target: names directly in the folder, or with `**/` before them at any depth. |
| `sidecars` | `hive_logs` (`.LOG`, `.LOG1`, `.LOG2`) or `sqlite` (`-wal`, `-shm`, `-journal`, 512 MiB at most each). |
| `max_file_bytes`, `cap_bytes`, `listing_dest` | Size limits; a Recycle Bin over `cap_bytes` keeps its `$I` records and a listing instead; a `dir` over it gives its newest files up to that size, for each folder that matches. |
| `profiles`, `opt_in`, `unless_included`, `skip_option` | Selection, as above. `skip_option` can be a list of groups; any of them leaves the target out. |
| `slow` | `true`: left out with `--priority` unless `--include` names its group (the last one of `skip_option`). |
| `sensitive` | Holds secrets, which are recorded without their contents unless `--sensitive include` is given (`file` and `dir` targets only). Eight targets carry it: `userdata.credentials`, `userdata.dpapi`, `userdata.ssh`, `userdata.cloud_cli_dirs`, `userdata.credential_files`, `userdata.rclone_system`, `persistence.openssh_host_keys`, `execution.tailscale`. |
| `public` | On a sensitive target: globs of file names that hold no secret and are always collected. |
| `scan_keys` | Look for a private key inside each file; one that holds a key is treated as a secret. |
| `ignore_case` | Match without regard to case (Linux; Windows always does). |
| `fallback_reg_save` | On a live run, `reg save` this key when the hive file could not be copied. |
| `depth`, `list_matches` | Listing depth, and whether to list the matches rather than their content. |
| `exe`, `runs`, `runs_per_sid`, `capture_file`, `timeout_secs` | Commands: the program in `System32`, its argument lists, lists repeated for each loaded user hive, and whether it writes `{outfile}` itself. |
| `runs` (Linux) | Each entry has `file`, the output's name under `dest`; `any`, command lines of which the first whose program is there and succeeds is used (a text split at spaces, or a list of arguments); and optionally `needs`, processes of which one has to run. Programs are named without a folder. |

A list can also start with `secrets:`, rules that apply to every target: a
`path` pattern (`~/` is any user's home) and optional `public` globs of names
that hold no secret. The first rule that matches a path decides. Case matters
on Linux only.

And with `anywhere:`, rules for `forensicat` alone, which takes the files the
targets name out of a disk image too ([disk-images.md](disk-images.md#which-files-are-read)):
an `id`, `paths` that match wherever a file lies, and optional `not` globs of
names that a rule leaves out. pounce does not use them.

Placeholders are listed at the top of `windows.yaml`.

## Port status

The list was ported from `Invoke-DFIRCollector.ps1` 1.34.0 in the DFIR
repository. The scripts there are unchanged. Same artifacts, same collection
paths (`01_FileSystem` to `11_OtherVolumes`), same order. What was added since
comes from the KapeFiles targets or the page each target's `upstream` names.
Not ported, or done differently:

- **Live data the script gathers with PowerShell cmdlets or WMI** comes from
  pounce's own readers and is written in one format, not as the script's CSV
  files: see [Live data](#live-data-windows). Left out: environment variables (the
  persistent ones are in the collected hives), the clipboard, the
  `_COLLECTION_CONTEXT` summary (the manifest has it) and the Autoruns run.
  The lists are longer than the script's: services include the drivers and the
  per-user service templates, which `Get-Service` leaves out, and software
  includes each user's own programs and the `Uninstall` keys that hold no name.
- **Memory**: the script runs a tool named with `-MemoryToolPath`. pounce does
  more, and in its own way: see [Memory](#memory-windows).
- **The script's `ParseEventLogs` step**: not ported; `forensicat` reads the logs.
- **`11_OtherVolumes`**: the script lists a drive after it has removed the
  snapshot; pounce lists the snapshot. New in pounce: ReFS drives, IIS logs and
  moved profiles.
- **`collection_metadata.json`**: replaced by the manifest.
- **The BAM/DAM text fallback**: not ported; the hives are collected.
- **Command output encoding**: stored as the program wrote it. The script
  re-encodes it as UTF-8 with a BOM.
- **`reg save` for SOFTWARE and DEFAULT**: the script saves these with
  `reg save` first. pounce copies them from the snapshot with their logs and
  uses `reg save` only when the copy fails.
- **7-Zip compression**: not ported; the collection is a compressed tar.
- **Free-space check**: the script checks before it starts. pounce checks
  during the run too; see [Free space](#free-space).
- **Listings**: one set of columns for every listing (`FullName`,
  `Attributes`, `Length`, `CreationTimeUtc`, `LastWriteTimeUtc`,
  `LastAccessTimeUtc`, `LinkTarget`), where the script used different columns
  for a few.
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
- `crates/pounce/tests/windows_targets.rs`: every target added after the first
  port has at least one file on a made-up host, which must arrive at the path
  the list gives with the right hash, or only be recorded; what a target must
  leave out is there too. Other drives are folders given with
  `--source-volume`, one with a user profile on it.
- `crates/pounce/tests/output.rs`: identical files are stored once; parts and
  encryption from the command line and from `pounce.toml`; a missing part names
  its files; the wrong key, or none, never passes for checked; a killed run's parts
  open; cleanup removes every part.
- `tools/collection/parts.py`, on the Linux and Windows runners' own
  collections and made-up ones: each part removed and damaged in turn, against what `age`, zstd and
  Python's `tarfile` still give back.
- `crates/pounce/tests/parse.rs`: `--parse` with stand-ins for the parser that
  fail, hang, leave files out or are not the parser at all. The collection's own
  state, exit code and files must be the same each time.
- `tools/collection/parse.py`, with the real parser, on Windows and on Linux
  (x86_64 and arm64): the timeline made in the run against the one made of a
  copy of the collection in another folder, for one file, for parts, for a
  detached run, and for the machine itself; then the parser killed, pounce killed, and a stop.
- `tests/collection.rs` (forensicat): a collection gives the same outputs as the
  folder it unpacks to; recorded problems and damage are reported.

The workflow `live-data.yml` checks the live lists on GitHub's Windows Server
2022 and 2025 machines. It plants a process with a telling command line, TCP
and UDP sockets, a named pipe, a service, a service hidden by its
permissions, a WMI subscription and an uninstall entry, and each must be found
with the right values. Then `tools/live-eval/compare.py` compares every list
with PowerShell's, taken just before and just after: what both PowerShell
lists have must be in pounce's with the same values, and what only pounce has
must be explained. A machine does not stand still for this: a service that
starts or stops, or a module that is unloaded, between the lists counts as
explained only with evidence from the other lists or from the file itself.
Modules come and go the most, so up to one in 250 that both PowerShell lists
have may be missing, and WMI's own host processes, which load modules to answer
PowerShell, are not held to that. `netstat` and the services' registry keys are a second
opinion where PowerShell leaves something out.

The workflow `memory.yml` takes the memory of a GitHub Windows Server 2025
machine with WinPmem. A program planted there holds a random text in its
memory; Volatility 3 must find that process in the image and the text in the
process's memory. The rules must pick the planted processes (one unsigned, one
whose file is gone, one PowerShell connected to the internet), and their dumps
must hold what was planted. Windows' own tools must find no trace of the
driver afterwards. The image is then taken once more with WinPmem as the
responder's own tool, and a tool with the wrong hash must not be run.

Another planted process holds 2 GiB of numbered pages. The workflow looks up
each one in the image, and none that pounce read may go on with another page's
content. If Windows moved over 1,000 of them, and the marker is lost with them,
the image counts as undecided, not as passed, and a second one has to pass.

Last, the workflow takes memory until Windows has moved over 500 MiB into its
page file, and compares pounce's copy with what
[dissect.ntfs](https://github.com/fox-it/dissect.ntfs) reads from the disk at
the same place. At least half of the pages in use must be the same, since
Windows goes on writing in between. A page file that Windows has not needed
yet is all zeros on the disk as well.

The same was done once by hand on a computer with Windows 10, without
`--lsass`: the marker was found, the driver was gone afterwards, and the page
file matched the disk. The rule for programs whose file is gone is not tested
there, because Windows 10 refuses to delete the file of a running program in
the way the test does it. No memory image was taken on Windows 11.

Run control is tested by killing it. `crates/pounce/tests/control.rs` covers
the settings file, the pace, the reserve, a killed run and cleanup on both
systems. `tools/linux-collector/run_control.py` kills pounce at every single
write of its status file, one run each, and after each checks what `status`
says, that `zstd` reads every part the status file lists, and that cleanup
leaves no work folder; it also fills a small disk, with a reserve and without,
asks the kernel for the priority of a running pounce, and checks the clock
against a time server of its own that is 90 seconds behind or an hour ahead.
`tools/windows-collector/run_control.py` does the same on a real Windows with
shadow copies: a run killed in each phase it can catch, the making of the
snapshot included, after which `vssadmin list shadows` must show what it showed
before; Ctrl-Break; the clock; and `--cleanup`. `memory.yml` kills a run while
WinPmem's driver is loaded.

On Windows, the CI workflow `collector.yml` runs on GitHub's Windows Server
2025 runner: `selftest-vss`, a live `standard` collection with a shadow copy
(the first one took 674 files and read 5.7 GB, all complete, verified, with
the snapshot removed afterwards), `forensicat.exe` on that collection, and a
detached run. Before the live run `tools/windows-collector/other_drives.py`
gives the machine three virtual disks: NTFS, a Dev Drive (ReFS) and exFAT.
Afterwards it checks what pounce took from each, a file that another program
held open included, which only a snapshot gives.
`tools/windows-collector/compare_old.py` compares a collection with one the
DFIR script made just before on the same host; the script is private, so that
comparison is made by hand. Of the two field tests below, the snapshot test has passed on
one desktop Windows machine; the Falcon RTR test has not been run.

During a long read, such as a large `$MFT` under xz, the status file names
the file being read (`file`) and moves `bytes_read` every two seconds or so.

## Field tests

Two things in the design could only be settled on real systems. The first,
under Falcon RTR, has not been run. The second has passed on one desktop
Windows machine; this test has not been run on Windows 11.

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
limited to 4 GB a file; add `--part-size` to the run if it may be larger):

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

```powershell
.\pounce.exe selftest-vss --out .\selftest
```

It creates a snapshot of the system drive, reads `$MFT`, `$Boot`, `$LogFile`
and the USN journal raw, reads SYSTEM, SOFTWARE, SAM, SECURITY, the System,
Security and Application event logs and `hosts` both raw and through the file
API, compares the hashes, deletes the snapshot and checks it is gone. It
prints JSON ending in `"result": "pass"` or `"FAIL"` and writes it to
`selftest\selftest-vss.json`. The timings in it are the first real numbers
for snapshot creation and raw reads.
