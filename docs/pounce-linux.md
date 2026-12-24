# pounce on Linux

pounce copies a Linux host's files into the same kind of collection as on
Windows: one compressed tar with a SHA-256 for every file, a manifest, a log
and a status file. [pounce.md](pounce.md) describes the commands and options
both share, and [collection-format.md](collection-format.md) the format. This
page is about what differs on Linux.

It takes files. Running processes, open sockets with their processes, package
checks, `journalctl` output and memory are later roadmap pieces (C6 and C8).

## Running it

pounce is one static program for x86_64 and one for arm64. It needs no
library, no shell and no other program on the host, and it writes only to its
output folder.

```
sudo ./pounce --profile standard --case IR-123 --operator analyst1 --out /mnt/usb
```

It detaches (its own session, no terminal), prints the run name and the
status file, and exits. `--foreground` waits for the end. `pounce status`,
`pounce verify` and `pounce targets` work as on Windows.

The output files can be read by the user who ran it only, and the run lowers
its own CPU priority (nice 10).

**Without root** it still runs, takes what that user can read, warns in the
log and the manifest, and names every file and target it was refused. Such a
run normally ends with exit code 3, since some targets are partial or failed.

| Exit code | Meaning |
|---|---|
| 0 | Every target was collected, absent, recorded or left out, and every file is complete |
| 3 | The collection is intact, but some files or targets are partial or failed; the manifest names each with its reason |
| 2 | The collection does not verify |
| 1 | The run stopped on an error |
| 64 | Wrong usage |

| Option | On Linux |
|---|---|
| `--profile quick\|standard\|full` | quick runs 27 targets, standard and full 38. Quick leaves out the walk of the whole disk, browsers and web content, and takes the main text logs in place of all of `/var/log`. |
| `--skip <group>` | `filesystem_walk`, `web_content`, `containers` |
| `--sensitive include\|exclude` | see [Secrets](#secrets) |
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
- A folder another user has mounted with FUSE refuses even root. It is named
  as not read, and the rest of the folder around it is taken.
- pounce's own output is left out of what it collects.

Where SELinux is enforcing, systemd may not start a program that lies in
`/tmp` (seen on Rocky Linux 8 and 9, Fedora and Leap 16, not on CentOS 7). To start pounce as a service there, put it in
`/usr/local/bin` or run `chcon -t bin_t pounce` first. Started from a shell or
with `sudo` it runs from anywhere.

A network mount inside a folder that a target takes (a home on NFS, say) is
read like any other. If its server no longer answers, the run waits for it;
`pounce status` shows the file or target it is at.

Accounts come from the host's own `/etc/passwd`; pounce asks no directory
service. A folder under `/home` that no local account names is collected too.
Service accounts with a real home count, because a web shell runs as one.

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
| Open sockets, routes, ARP, mounts, modules from `/proc` | `rootfs/proc/` |

Six things the old script did not take, from the collector gap analysis:

1. systemd units in `/usr/lib`, `/usr/local/lib` and `/usr/share`, and
   transient and generated ones in `/run`.
2. systemd generators.
3. Docker containers' configuration and output, rootless Docker included, in
   the data folder `daemon.json` names.
4. cloud-init's data, with the scripts the instance was given.
5. VS Code server and tunnel state.
6. The program of every process whose file has been deleted. A package upgrade
   leaves such processes too, so finding one proves nothing by itself.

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
- cloud, Kubernetes, Docker, git, npm, curl, netrc and rclone credential
  files, VS Code tokens, GnuPG private keys, and cloud-init's `obj.pkl`.

Files under `/etc`, shell start-up files, web scripts, container
configuration and cloud-init data are also searched for private keys, and one
that holds a key is a secret whatever its name.

What this does not catch: a password in a configuration file with an ordinary
name, in a shell history, in cloud-init user data or in a container's
environment is collected as evidence in either mode.

## Compared with the old script

`tools/linux-collector/compare_old.py` compares a collection with one made by
`Collect-LinuxArtifacts.sh` 1.13.0 on the same host just before. That script is
in a private repository, so this comparison cannot run in CI. It was run on
23 December 2026 with the made-up evidence of `plant.sh` in Ubuntu 24.04,
Debian 12 and Rocky Linux 9 containers, and on a full Ubuntu system with
350,000 files. Every file and every listed name the script had is in pounce's
collection or is explained below.

| Difference | Why |
|---|---|
| Output of commands (`ps`, `ss`, `journalctl`, `rpm -Va`, ...) and `/proc/<pid>` is missing | Roadmap piece C6 |
| Secrets have no contents | The rule above. The SHA-256 is the same as that of the script's copy |
| Files under `/etc` and `/var/log` are there once | The script has each in an archive, and many again as a copy |
| Links are in the manifest, not in the archive | The format stores regular files only |
| The body file has birth times | The script writes 0; `find` cannot print them |
| The body file writes `name -> target` for a link | As Sleuth Kit's `fls` does |
| The body file and the lists include `/dev/shm` | The script leaves out all of `/dev`, though world-writable files are looked for there |
| Files on some network mounts (rclone, s3fs) are not in the body file | The script does not know these types and walks them |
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
- `distro.sh` does this in a container, as root and as an ordinary user:
  RHEL (UBI) 9, Rocky Linux 9, AlmaLinux 8 and 10, CentOS 7, Amazon Linux 2
  and 2023, SLES 15 (BCI), Fedora, Debian 12 and 13, Ubuntu 22.04, 24.04 and
  26.04, and Alpine 3.22. A container shares the runner's kernel, so this
  tests each system's files, not its kernel.
- `minimal.sh` runs pounce in a container that holds nothing else.
- A live run on the runner itself: `getcap -r` against the capability list,
  a detached run, a run without statx (as on kernels before 4.11), a run next
  to a mount that refuses root, and `forensicat` on the result.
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
| Debian 12 | 6.1 | ext4, xfs, btrfs | AppArmor |
| Ubuntu 24.04 | 6.8 | ext4, xfs, btrfs | AppArmor |
| Amazon Linux 2023 | 6.1 | xfs, btrfs | SELinux permissive |
| openSUSE Leap 15.6 | 6.4 | xfs, btrfs | AppArmor |
| openSUSE Leap 16.1 | 6.12 | xfs, btrfs | SELinux enforcing |
| Fedora 45 | 7.2 | btrfs with subvolumes, xfs | SELinux enforcing |

SLES itself needs a registration to download, so openSUSE Leap stands in for
it. `images.json` pins every image by SHA-256 and says what the booted system
must be; a machine with another kernel, root file system or SELinux state
fails the test. When a publisher has replaced a pinned image, its current one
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
  file when it is mounted, and stays unmounted when it is not.
- `forensicat verify` finds the collection intact, and `forensicat timeline`
  has the test's own SSH login from the systemd journal and from the login
  records (as many as `last` lists), the system's start, and auditd's events.
  journald goes on writing while its journal is copied. In 5 of the first 200
  machines the copy ended with an entry that was only half linked in. `forensicat`
  reads that entry and gives a warning, and the test accepts that one warning
  for the machine's own `system.journal`, up to five entries.

`python3 tools/linux-vm/vm.py run <images> <pounce> <forensicat> <results>`
does all of it, without root. On GitHub's runner, which has `/dev/kvm`, a
machine takes 45 to 100 seconds with four at once, and all ten take 3 to 4
minutes. Without KVM a machine takes 5 to 10 minutes. The workflow
`linux-vm.yml` runs it on `main` when any crate changes and every week, on
pull requests that change the Linux part of pounce or these tests, and by
hand with `repeat` to boot each system several times.

Not tested: arm64 kernels (GitHub's arm64 runners cannot start virtual
machines), Secure Boot, network file systems, and SLES and RHEL themselves.
