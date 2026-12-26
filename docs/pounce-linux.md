# pounce on Linux

pounce copies a Linux host's files into the same kind of collection as on
Windows: one compressed tar with a SHA-256 for every file, a manifest, a log
and a status file. [pounce.md](pounce.md) describes the commands and options
both share, and [collection-format.md](collection-format.md) the format. This
page is about what differs on Linux.

It takes files, lists of what is running, what the host's own programs say,
and the host's [memory](#memory).

## Running it

pounce is one static program for x86_64 and one for arm64 (`aarch64`), each in
its own [release package](release.md). It needs no
library, no shell and no other program on the host, and it writes only to its
output folder.

```sh
sudo ./pounce --profile standard --case IR-123 --operator analyst1 --out /mnt/usb
```

It detaches (its own session, no terminal), prints the run name and the
status file, and exits. `--foreground` waits for the end. `pounce status`,
`pounce verify` and `pounce targets` work as on Windows.

The output files can be read by the user who ran it only, and the run lowers
its own CPU and disk priority (nice 19 and the idle class), unless it is given
`--priority` or runs the quick profile.

**Without root** it still runs, takes what that user can read, warns in the
log and the manifest, and names every file and target it was refused. Such a
run normally ends with exit code 3, since some targets are partial or failed.

| Exit code | Meaning |
|---|---|
| 0 | Every target was collected, absent, recorded or left out, and every file is complete |
| 3 | The collection is intact, but some files or targets are partial or failed; the manifest names each with its reason |
| 2 | The collection does not verify |
| 4 | `pounce verify` only: the collection is encrypted and no `--identity` was given, so only the hashes of its files were compared |
| 6 | With `--parse`: the collection is finished and intact, but there is no timeline |
| 7 | With `--upload`: the collection is finished and intact, but not all of it was [sent](upload.md) |
| 1 | The run stopped on an error, or was stopped |
| 64 | Wrong usage |

| Option | On Linux |
|---|---|
| `--profile quick\|standard\|full` | quick runs 58 targets, standard 87 and full 88, the memory's included. Quick leaves out the walk of the whole disk, the package checks, browsers, web content and the containers' output, and takes the main text logs in place of all of `/var/log`. |
| `--skip <group>` | `filesystem_walk`, `web_content`, `containers`, `live_data` (the lists in [Live data](#live-data)), `commands` ([Commands](#commands), package checks included), `package_checks` |
| `--priority`, `--low-impact` | [Pace](pounce.md#pace); priority leaves out the walk of the whole disk and the package checks, unless `--include filesystem_walk` or `--include package_checks` is given |
| `--memory none\|triage\|targeted\|full` | see [Memory](#memory). The default is the profile's: quick `triage`, standard `targeted`, full `full`. `--memory-tool` and `--lsass` are for Windows. |
| `--sensitive include\|exclude` | see [Secrets](#secrets) |
| `--parse` | [Collect and parse](pounce.md#collect-and-parse) needs `forensicat` beside pounce, from the Linux package for the same processor. It is one static program too |
| `--upload`, `--bandwidth`, `--proxy` | [As on Windows](upload.md); without `--proxy`, the one in `HTTPS_PROXY`. `sudo` drops that variable unless told to keep it |
| `--source <dir> --os linux` | Read a copied tree, or a mounted disk, as a Linux system. Without `--os` pounce works out which system the folder holds. |
| `--no-vss`, `--volume` | Windows only |

## Where files go

A file is stored under `rootfs/` at its own path: `/etc/passwd` is
`rootfs/etc/passwd`. It is stored once, by the first target that matches it.
Listings pounce writes itself are in numbered folders.

- When a folder on the way is a link (`/lib` to `usr/lib`, `/var/run` to
  `/run`), the file is stored at its real path.
- When the file itself is a link that a target asks for by name
  (`/etc/localtime`, `/etc/os-release`), the content is stored at the link's
  path, and the record's `link_target` says where it points.
- Links met inside a folder that is taken whole are listed in the manifest's
  `links` and not followed. That is where the enabled units of systemd
  (`*.wants/`) and the `rc?.d` entries are.
- A name can hold characters that Windows cannot store, or bytes that are not
  text. `\ : * ? " < > |`, control characters and those bytes are written
  `%5C`, `%3A` and so on in the stored name. The manifest's `source` has the
  real one.
- Two names that differ only in case (`Case`, `case`) are both stored, the
  second with `.dup2`, so that the collection also unpacks on Windows.

## Reading the host

- Files are opened without updating their access time where the kernel allows
  it (root, or the owner). Reading a folder can still move the folder's.
- Sockets, pipes and devices are never opened.
- A file that changed while it was read is stored as read, with
  `changed_while_read` in its record. A log that grows is stored up to the
  length it had when it was opened.
- A sparse file of 256 MiB or more that is less than half allocated, such as
  `/var/log/lastlog` on a host with high user IDs, is stored as its data only,
  with a map in the manifest (`sparse`).
- The walk of the disk stays out of `/proc`, `/sys`, `/run`, `/dev` (except
  `/dev/shm`), network file systems and FUSE mounts that lead elsewhere.
- A disk that systemd mounts on first use, as `/efi` on Rocky Linux 9, is
  walked when it is mounted. When it is not, the walk stays out, because going
  in would mount it, and the manifest says so.
- A disk, or a folder, that is mounted in two places is listed once: under `/`
  if it is there, else where it was mounted first. WSL mounts its own disk a second
  time, at `/mnt/wslg/distro`. The manifest names the places left out. What can be
  seen only there, because another mount covers it at the first place, is listed.
- A folder another user has mounted with FUSE refuses even root. It is named
  as not read, and the rest of the folder around it is taken.
- pounce's own output is left out of what it collects.

Where SELinux is enforcing, systemd may not start a program that lies in
`/tmp` (seen on Rocky Linux 8 and 9, Fedora and Leap 16, not on CentOS 7). To
start pounce as a service there, put it in `/usr/local/bin` or run
`chcon -t bin_t pounce` first. Started from a shell or with `sudo` it runs from
anywhere.

A network mount inside a folder that a target takes (a home on NFS, say) is
read like any other. If its server no longer answers, the run waits for it;
`pounce status` shows the file or target it is at.

Accounts come from the host's own `/etc/passwd`; pounce asks no directory
service. A folder under `/home` that no local account names is collected too.
Service accounts with a real home count, because a web shell runs as one.

## Live data

`09_LiveData/live/` holds twelve lists as JSON Lines: `processes`, `sockets`,
`unix_sockets`, `packet_sockets`, `open_files`, `modules`, `kernel_modules`,
`bpf_programs`, `containers`, `services`, `software` and `files`.
[live-data-format.md](live-data-format.md) describes every field. They are the
same format as on Windows, with more fields.

pounce reads them from `/proc`, `/sys`, the `bpf` system call, the package
databases and the container engines' files. It is one static program, so a
replaced `ps` or a library in `/etc/ld.so.preload` does not change what it
sees. Two lists need a program of the host: services come from `systemctl
show`, and RPM packages from `rpm`. What this means for the result:

- A rootkit in the kernel can lie to `/proc` as well. Memory analysis is for
  that. Differences between these lists and the output of the host's own `ps`
  and `ss`, which is kept beside them, are worth a look.
- **They can hold passwords**: a command line is stored as it is. Of a
  process's environment only variables that say how it was started have their
  value; of all others the name is kept, unless `--sensitive include` is
  given. See
  [What this data can expose](live-data-format.md#what-this-data-can-expose).
- Processes in containers are in the lists, with the `container_id`. So are
  sockets in other network namespaces, which `ss` on the host does not show.
- Containers of Docker, Podman and CRI-O are found when they or their engine
  are stopped, and rootless ones too. Of containerd's own only those that have
  a task are found.
- Without root, other users' processes have only what `/proc` shows everyone,
  and `bpf_programs` fails. Each list says what it could not read.
- A read that does not come back (a process stuck in the kernel, a file on a
  file server that is gone) is given up after 5 seconds, or 120 for hashing a
  file, and named.

The program of every process whose file has been deleted or replaced is copied
to `09_LiveData/deleted_programs/`, programs that were only ever in memory
(`memfd_create`) included.

## Memory

| Level | Takes |
|---|---|
| `none` | Nothing, the live lists included. |
| `triage` | The live lists. |
| `targeted` | And a dump of each process the target list's rules pick. |
| `full` | And an image of the physical memory. |

pounce reads the memory itself: no tool has to be brought, and no kernel
module is loaded. It needs root, and a running host: with `--source` these
options are refused. With `targeted` or `full` the live lists and the deleted
programs come first, then the memory, then everything else.

Everything goes to `12_Memory/`. `forensicat` verifies it with the rest of the
collection and does not read it.

**A memory image holds whatever the host was working with**: passwords, keys,
documents, messages. So does the dump of a process. Handle the collection
accordingly.

### The full image

[AVML](https://github.com/microsoft/avml) 0.22.0 (Microsoft, MIT) is built in
as a library. It reads `/proc/kcore`, or `/dev/crash` or `/dev/mem` where that
does not work. pounce takes the first of them that gives a page from the
middle of the memory, and names the ones that did not.

- `physical_memory.lime` is in the LiME format, which
  [Volatility 3](https://github.com/volatilityfoundation/volatility3) has a
  reader for: one record for each range that `/proc/iomem` calls `System RAM`.
- `physical_memory.json` says which source it came from, when, the ranges, and
  what could not be read. That is zeros in the image. AVML ends at the first
  block it cannot read; pounce goes on after it, page by page. A few pages
  missing are normal on a host started by UEFI: the kernel can list its memory
  in parts that meet inside a page, and `/proc/kcore` leaves such pages out.
- `kernel/` has the kernel's own types and symbols, which a memory tool needs
  to find its way in the image: `btf_vmlinux`, `kallsyms` and `System.map`,
  as far as the host has them. On Debian `System.map` is a file that only
  says where to get the real one.

The free space must cover the whole memory and what `--min-free-space` keeps.
The image is read at normal priority, because memory changes for as long as
the reading takes. For the same reason it is not a snapshot. Swap is not taken.

**Secure Boot does not stop it.** Most distributions' kernels are then locked
down in the mode `integrity` (Amazon Linux 2023's is not), which closes `/dev/mem` and refuses unsigned modules, and leaves
`/proc/kcore` open to root. What does stop it:

- the lockdown mode `confidentiality`, which none of the systems
  [tested](#virtual-machines) turns on by itself;
- a container, or a service without the capability `CAP_SYS_RAWIO`;
- not being root;
- a kernel built without `/proc/kcore`, if `/dev/mem` is restricted as usual.

The target `memory.image` then ends as `failed` with "memory capture blocked:"
and every source with its reason, the exit code is 3, and everything else is
collected. pounce does not try to get around any of these.

### Dumps of chosen processes

Each is an ELF core file, `12_Memory/processes/<name>_<pid>.core`, which `gdb
<program> <core file>` opens, with the process's memory map beside it
(`<name>_<pid>.maps.txt`). The rules are in the target list:

- its program file is gone, or was only ever in memory (`memfd_create`). One
  that was replaced, as an update does, does not count;
- its program lies where everyone can write (`/tmp`, `/var/tmp`, `/dev/shm`,
  `/run/user` and a few more) or in a web root;
- it is a shell, a script interpreter or a transfer tool (`bash`, `python3`,
  `perl`, `nc`, `socat`, `curl` and so on) and is connected to a public
  address.

Each rule takes 10 processes, 2 GiB each and 8 GiB in all at most; what the
limit leaves out is named in the manifest. The target's notes say which
process was picked and why.

The process is neither stopped nor traced, so it goes on changing while it is
read. The dump has every page that is in memory or in swap; a part of a file
that the process never touched is not read from the disk for it. Of the
registers it has only what the kernel shows of a waiting thread: the system
call, the stack pointer and the program counter. The others are zero.
Where `kernel.yama.ptrace_scope` is 3 nobody can read another process's
memory. In a container on a host with Yama, such as Ubuntu, that takes the
capability `CAP_SYS_PTRACE`, which Docker does not give by default. The target
then ends as `failed`, says so, and the exit code is 3. The same goes for
processes whose program or open files could not be read, so that a rule could
not judge them: the target says how many.

## Commands

The host's own programs give a second view, and some things nothing else says:
firewall rules, sessions, timers, SELinux and AppArmor, disks and volumes, and
what Docker, Podman, `crictl` and libvirt report. Each run writes one file, in
the folder of its subject. Where a program is missing the next one is asked:
`ss`, then `netstat`; `ip`, then `ifconfig` and `route`.

- Programs are looked for in the system's folders only, whatever `PATH` says.
  One that an account other than root owns, or that everyone can change, is
  not run.
- They are started without a shell, with an environment of pounce's own and no
  input, and stopped at a time limit with all they started. When pounce is
  stopped or killed they end too.
- They write to a pipe that pounce reads. SELinux lets a program it confines,
  such as `chronyc` on CentOS 7, write to no file in the output folder: its
  answer would be empty, with exit code 0.
- A service is asked only when it runs, so that asking does not start it.
- Every run is in the log, with its exit code, its duration and the SHA-256 of
  the program. An exit code other than 0 is in the manifest's notes.
- Listing firewall rules can make the kernel load the modules for them. That
  is not done in the quick profile. `--skip commands` runs none of these; the
  service and RPM lists above belong to `live_data`.

**Package checks** (`dpkg --verify`, `debsums`, `rpm -Va`, `pacman -Qkk`, `apk
audit`) name installed files that differ from their package. They read every
installed file, so they run last, and in standard and full only. Changed
configuration files are normal in their output. `rpm` runs without the
packages' own check scripts. On a host that mounts `/boot/efi` on first use
(Amazon Linux 2023), `rpm -Va` makes systemd mount it, because packages have
files there. `--skip package_checks` avoids that. In the same way `sysctl -a`
can mount `/proc/sys/fs/binfmt_misc`.

## Targets

The list is [`crates/pounce/targets/linux.yaml`](../crates/pounce/targets/linux.yaml),
and `pounce targets` prints it. Each target names what it was ported from.

| What | Where |
|---|---|
| Body file of every local file system (with birth times), and lists of SUID and SGID, world-writable, unowned and recently changed programs, and file capabilities | `01_FileSystem/` |
| All of `/etc`; which accounts have a password, its type and dates | `rootfs/etc`, `02_SystemConfig/accounts.csv` |
| All of `/var/log`, the volatile journal, wtmp, btmp, lastlog, utmp, lastlog2 and wtmpdb | `rootfs/` |
| Shell, interpreter, database and editor histories; at and cron spools | `rootfs/` |
| Listings of `/tmp`, `/var/tmp`, `/dev/shm`, `/opt`, `/srv` | `04_Execution/` |
| Web roots: a listing, and scripts up to 5 MiB. Apache's and nginx's configured roots are included | `04_Execution/webcontent/`, `rootfs/` |
| Per user: SSH, shell start-up files, credential files, GnuPG, recent files, listings of the home, Desktop and Downloads | `rootfs/`, `05_UserData/` |
| Firefox, Chrome, Chromium, Edge, Brave, Vivaldi and Opera, native, snap and Flatpak | `rootfs/` |
| Processes, sockets, open files, modules, BPF programs, containers, services, packages | `09_LiveData/live/`, see [Live data](#live-data) |
| Programs of running processes whose file was deleted | `09_LiveData/deleted_programs/` |
| The physical memory, and the memory of chosen processes | `12_Memory/`, see [Memory](#memory) |
| Output of the host's programs | `01_FileSystem/`, `02_SystemConfig/`, `04_Execution/`, `07_Persistence/`, `08_Network/`, `09_LiveData/`, see [Commands](#commands) |
| Open sockets, routes, ARP, mounts, modules from `/proc`; kernel settings and taint | `rootfs/proc/`, `rootfs/sys/` |

What the old script did not take, from the collector gap analysis:

1. systemd units in `/usr/lib`, `/usr/local/lib` and `/usr/share`, and
   transient and generated ones in `/run`.
2. systemd generators.
3. Docker containers' configuration and output, rootless Docker included, in
   the data folder `daemon.json` names.
4. cloud-init's data, with the scripts the instance was given.
5. VS Code server and tunnel state.
6. The program of every process whose file has been deleted. A package upgrade
   leaves such processes too, so finding one proves nothing by itself.
7. BPF programs, the packet sockets of sniffers, sockets in containers,
   memory that runs code no file is behind, and whether the kernel is tainted.
8. Podman, CRI-O and Kubernetes nodes: configuration, output and manifests of
   the containers, a user's own Podman containers included.
9. Settings, hooks and session logs of AI coding agents (Claude Code, Codex,
   Gemini, Copilot, Cursor), which can run programs. Sessions are not in the
   quick profile.
10. VS Code, VSCodium and Cursor settings, logs and local file history;
    IPython and Jupyter.
11. The desktop's trash, with where each file was and when it was deleted.
12. What AWS Systems Manager and Azure Run Command ran on the host.
13. Names and times of packages that apt, dnf, zypper, pacman, pip, npm, uv
    and yarn downloaded, and of core dumps.
14. Tailscale, ZeroTier and WireGuard state.

A target ends as `collected`, `recorded`, `absent`, `partial`, `failed` or
`skipped`, with a reason for every outcome but the first two.

## Secrets

The rule is the one Windows has: by default the contents of a secret stay on
the host, and the manifest's `sensitive_files` records its path, owner, size,
times and SHA-256. `--sensitive include` takes the contents.

On Linux the rules apply to every target, because whole folders are taken.
They are at the top of `linux.yaml`:

- password hashes (`shadow`, `gshadow`, `opasswd` and their backups);
- private host, TLS, Kerberos, WireGuard, IPsec and disk encryption keys;
- Wi-Fi, PPP, APT and Kubernetes credentials under `/etc`;
- everything in `.ssh` but `authorized_keys*`, `known_hosts*`, `config` and
  `*.pub`;
- cloud, Kubernetes, Docker, git, npm, curl, netrc, rclone, GitHub, PyPI,
  Terraform and ngrok credential files, VS Code tokens, the sign-in tokens and
  server lists of AI coding agents, GnuPG private keys, and cloud-init's
  `obj.pkl`;
- what a Kubernetes node or the AWS agent signs in with, Kerberos tickets in
  `/tmp`, and SSSD's databases.

Files under `/etc`, shell start-up files, web scripts, container
configuration and cloud-init data are also searched for private keys, and one
that holds a key is a secret whatever its name.

What this does not catch: a password in a configuration file with an ordinary
name, in a shell history, on a command line, in cloud-init user data, in what
somebody told an AI agent or in a container's configuration (which has its
environment) is collected as evidence in either mode.

## Compared with the old script

`tools/linux-collector/compare_old.py` compares a collection with one made by
`Collect-LinuxArtifacts.sh` 1.13.0 on the same host just before. That script is
in a private repository, so this comparison cannot run in CI. It was run on
23 December 2026 with the made-up evidence of `plant.sh` in Ubuntu 24.04,
Debian 12 and Rocky Linux 9 containers, and on a full Ubuntu system with
350,000 files. After live data and commands were added it was run again on
24 December 2026, in a Red Hat (UBI) 9 container where systemd runs and on the
Ubuntu system (there with the script's `--quick`). Every file and every listed name the script had is in pounce's
collection or is explained below.

| Difference | Why |
|---|---|
| `/proc/<pid>` is in `live/processes.jsonl`, `open_files.jsonl` and `modules.jsonl`, one record each | The script has a folder of text files for each process |
| Other variables than the listed ones have no value | The script stores every process's whole environment |
| No `lsof` output | `live/open_files.jsonl` is that list |
| No `last`, `lastb` and `lastlog` output | Their files are collected, and `forensicat` reads them |
| No `journalctl` text | The journals are collected |
| No `getent` output | It asks directory services over the network. `/etc/passwd` and `/etc/group` are collected |
| No `sudo -l`, `service --status-all` and `dumpe2fs` output | The first writes to the log it asks about, the second runs every init script, the third reads the raw disk |
| No `hostnamectl`, `free` and `crontab -l` output | What they show is in `/etc/hostname`, `/etc/os-release`, `uname.txt`, `dmidecode.txt`, `/proc/meminfo` and `/var/spool/cron` |
| Secrets have no contents | The rule above. The SHA-256 is the same as that of the script's copy |
| Files under `/etc` and `/var/log` are there once | The script has each in an archive, and many again as a copy |
| Links are in the manifest, not in the archive | The format stores regular files only |
| The body file has birth times | The script writes 0; `find` cannot print them |
| The body file writes `name -> target` for a link | As Sleuth Kit's `fls` does |
| The body file and the lists include `/dev/shm` | The script leaves out all of `/dev`, though world-writable files are looked for there |
| Files on some network mounts (rclone, s3fs) are not in the body file | The script does not know these types and walks them |
| A folder mounted in a second place is in the body file and the lists once | `find` lists it in both, unless one of the two is inside the other |
| "Unowned" means an ID that is not in `/etc/passwd` or `/etc/group` | The script's `find -nouser` also asks directory services |
| Web scripts are taken up to 5 MiB | `find -size -5M` rounds up, so the script stops at 4 MiB |
| Files written between the two runs differ | Both ran on a live system |

## Checks

`tools/linux-collector/` holds them, and the workflow `linux-collector.yml`
runs them on GitHub's x64 and arm64 Ubuntu runners:

- `plant.sh` plants made-up evidence, `reference.sh` has the system's own
  `find`, `sha256sum` and `readlink` say what is there, and `check.py`
  compares the collection with that: every file by SHA-256, every link, every
  name in the body file, every planted item, and that no made-up secret is in
  it.
- `distro.sh` does this in a container, as root (the full profile, with the
  timeline made there too by `--parse`) and as an ordinary user:
  RHEL (UBI) 9 and 10, Rocky Linux 9, AlmaLinux 8 and 10, CentOS 7, Amazon Linux 2
  and 2023, SLES 15 and 16 (BCI), Fedora, Debian 12 and 13, Ubuntu 22.04, 24.04 and
  26.04, and Alpine 3.22. The timeline may have one error, of a planted file that
  only calls itself a journal. A container shares the runner's kernel, so this
  tests each system's files, not its kernel.
- `minimal.sh` runs pounce in a container that holds nothing else.
- A live run on the runner itself: `getcap -r` against the capability list,
  a detached run, a run without statx (as on kernels before 4.11), a run next
  to a mount that refuses root, a run with the disk mounted a second time, as WSL
  has it, and with an empty Docker folder, and `forensicat` on the result. `joins.py` plants
  a process whose ID an earlier one had, and only its own log lines may be
  joined to it ([live-data.md](live-data.md#verification)).
- `run_control.py`: pounce killed at every write of its status file, a disk
  that fills up, the priority, the clock check, and a stop and a kill while a
  program of the host runs, which must end with pounce
  ([Checks](pounce.md#checks)).
- `tools/collection/parse.py`: `pounce --parse` with the real parser
  ([Checks](pounce.md#checks)).
- `live_data.py` plants processes (made-up arguments and environment, a
  deleted, a replaced and an in-memory program, a deleted library, a debugged
  process, one in another network namespace, one with memory it can write and
  run), sockets of every kind, a deleted open file, a BPF program, and
  containers of Docker, Podman, rootless Podman and containerd. Each must be in its list
  with the right values. Then it compares every list with `ps`, `ss`, `lsof`,
  `/proc/<pid>/maps`, `/proc/modules` and `modinfo`, `systemctl`, `dpkg` or
  `rpm`, and the engines' `inspect`, asked just before and just after: what
  both answers have must be in pounce's. What a machine cannot show is printed
  as `NOT TESTED`, and fails where CI requires it.
- `crates/pounce/tests/linux.rs`: odd names, links, sparse files, refused
  files, secrets, from a made-up tree.

### Virtual machines

A container has the kernel of the machine it runs on. `tools/linux-vm/` boots
the distributions' own cloud images in QEMU, so that pounce runs on their
kernels, with their SELinux or AppArmor on:

| System | Kernel | Disks | |
|---|---|---|---|
| CentOS 7.9 | 3.10 | xfs, btrfs | SELinux enforcing |
| Amazon Linux 2 | 5.10 | xfs, btrfs | |
| Rocky Linux 8.10 | 4.18 | xfs | SELinux enforcing |
| Rocky Linux 9.9 | 5.14 | xfs on LVM | SELinux enforcing |
| AlmaLinux 10.3 | 6.12 | xfs, btrfs | SELinux enforcing |
| Debian 12 | 6.1 | ext4, xfs, btrfs | AppArmor |
| Debian 13 | 6.12 | ext4, xfs, btrfs | AppArmor |
| Ubuntu 22.04 | 5.15 | ext4, xfs, btrfs | AppArmor |
| Ubuntu 24.04 | 6.8 | ext4, xfs, btrfs | AppArmor |
| Ubuntu 26.04 | 7.0 | ext4, xfs, btrfs | AppArmor |
| Amazon Linux 2023 | 6.1 | xfs, btrfs | SELinux permissive |
| openSUSE Leap 15.6 | 6.4 | xfs, btrfs | AppArmor |
| openSUSE Leap 16.1 | 6.12 | xfs, btrfs | SELinux enforcing |
| Fedora 45 | 7.2 | btrfs with subvolumes, xfs | SELinux enforcing |

SLES and RHEL themselves need a registration to download, so openSUSE Leap
stands in for the one and AlmaLinux and Rocky Linux for the other. `images.json` pins every image by SHA-256 and says what the booted system
must be; a machine with another kernel, root file system, SELinux or Secure Boot
state fails the test. When a publisher has replaced a pinned image, its current one
is used, checked against the publisher's own hash, and the output says so.

Each machine gets two more disks: xfs, which holds a web root, and btrfs, which
holds a user's home where the kernel knows btrfs. Both are mounted so that
every read is recorded. Then:

- `plant.sh`, `reference.sh` and `check.py` do what they do in containers,
  with `getcap -r` for the capability list and a 512 MiB sparse log.
- The access times of all files on the two disks are the same after the run as
  before it; reading one with `cat` afterwards does change its time.
- Birth times are the same as those of `stat`. CentOS 7's kernel has no statx,
  and there none is given.
- pounce runs four times: as root over SSH, detached from an SSH session that
  ends at once, as a systemd service, and as an ordinary user.
- The logs hold no SELinux or AppArmor refusal of pounce. A copy started as a
  service from `/tmp`, which SELinux does refuse, shows that such a refusal
  would be seen.
- `/efi` or `/boot/efi`, where systemd mounts it on first use, is in the body
  file when it is mounted, and stays unmounted when it is not (in a run without
  package checks).
- `forensicat verify` finds the collection intact, and `forensicat timeline`
  has the test's own SSH login from the systemd journal and from the login
  records (as many as `last` lists), the system's start, and auditd's events.
  journald goes on writing while its journal is copied: in 5 of the first 200
  machines the copy ended with an entry that was only half linked in.
  `forensicat` reads that entry and gives a warning. The test accepts it, for
  the machine's own `system.journal` and up to five entries, and the warning
  that a process ended while the list was made.
- The memory, last. A program holds 2,048 pages that are made from their number
  and a random seed, and notes the physical address of each before and after
  the image is taken. Every page that stayed where it was must be at that
  address in the image, whole; the ranges must be those of `/proc/iomem`, and
  the kernel's version text must be in it. A page that the kernel moved
  meanwhile proves nothing; the output has their number, and a quarter must
  have stayed. Three processes, one for each rule,
  must be dumped, with those pages at their address in the core file.
- Two captures must be blocked and say so, with exit code 3 and no image: one
  by a service without `CAP_SYS_RAWIO`, and one with the kernel's lockdown set
  to `confidentiality`, where the kernel offers it.
- Then the system boots a second time from the untouched image, **with Secure
  Boot**, and everything about memory is done again. The firmware must say that
  Secure Boot is on, and the kernel that it is locked down (`integrity`; the one
  of Amazon Linux 2023 does not do that).
  Amazon Linux 2023 trusts only Amazon's keys, so its own `amazon-linux-sb
  enroll` puts them in the firmware first. The images of CentOS 7 and Amazon
  Linux 2 have no EFI system partition and cannot start this way: there it is
  not tested, and the summary says so.
- The test starts when the services of the boot are done. Rocky Linux's kdump
  once built its image in `/var/tmp` during the run, and pounce said, rightly,
  that it could not list folders that were gone again.

`python3 tools/linux-vm/vm.py run <images> <pounce> <forensicat> <results>`
does all of it, without root. On GitHub's runner, which has `/dev/kvm`, a
machine takes 45 seconds to 5 minutes with four at once. Without KVM a machine takes 5 to 10 minutes. The workflow
`linux-vm.yml` runs it on `main` when any crate changes and every week, on
pull requests that change the Linux part of pounce or these tests, and by
hand with `repeat` to boot each system several times.

Not tested: arm64 kernels (GitHub's arm64 runners cannot start virtual
machines), so also no memory image on arm64, an analysis of the image with Volatility 3
(the tests read the image themselves), network file systems, SLES and RHEL themselves, and
containers of CRI-O and of a Kubernetes node on a real host (a unit test has
the layout of their files).
