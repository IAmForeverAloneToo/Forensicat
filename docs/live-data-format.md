# The live-data format, `forensicat.live/1`

Live data is what a running system reports about itself: processes, sockets,
services and so on. [pounce](pounce.md) writes it on Windows and on Linux
([how](pounce-linux.md#live-data)), and `forensicat` reads it.
The code is `crates/forensicat-core/src/live.rs`, which holds the writer, the
reader and the record types.

In a collection the files are `09_LiveData/live/<list>.jsonl`. Their first line
says what they are, so a reader does not depend on the path.

## What this data can expose

Live data often holds secrets that no file on the disk shows. Treat a
collection like a memory image.

- **Command lines** (`process.command_line`, `service.command`,
  `service.failure_command`, `software.uninstall_command`) can hold passwords,
  tokens and connection strings that were typed or configured as arguments.
  So can `container.command`, and what a process named itself
  (`process.name`, `process.arguments`).
- **WMI subscriptions** hold whole scripts and command lines in
  `properties`, with whatever is written in them.
- **Defender settings** list the exclusions, which tell an attacker where
  malware is not looked for.
- **Sockets** show who the host talks to, and **account names, installed
  software and paths** say who uses it and for what.

pounce collects these lists by default, because an investigation needs them,
and it does not look for secrets in them or remove any. `--sensitive exclude`
(the default) is about secret files and does not change live data.
`--skip live_data` leaves these lists out, and so does `--memory none`.

**Environment variables** are where services and containers get their keys.
On Linux `process.environment` has the values of a fixed list of variables that
say how a program was started (`PATH`, `LD_PRELOAD`, `HOME`, `SSH_CONNECTION`
and so on), and `process.environment_withheld` only the names of all others.
With `--sensitive include` every value is kept.

Not collected, on purpose: the clipboard, environment variables on Windows (the
persistent ones are in the registry hives), a process's memory, and its
working directory on Windows, which only its memory holds.

## Lines

A file is UTF-8 JSON Lines: one object a line, `\n` after each. It holds one
list. Every line has `record`, which says what the line is:

1. `header`, exactly one, first.
2. The list's records, where `record` is the list's name, and `problem` lines,
   in any order.
3. `end`, exactly one, last. A file without it was cut off, and the reader
   says so.

A reader must accept fields and lists it does not know. A change that an
existing reader would misread gets a new number after the `/`.

`header`:

| Field | Meaning |
|---|---|
| `format` | `forensicat.live/1` |
| `list` | The list's name, from the sections below |
| `platform` | `windows` or `linux` |
| `host` | The host's name |
| `taken_utc` | When the list was read from the system |
| `boot_utc` | When the system started |
| `collector` | `name`, `version` and `pid`. The collector is in the process list too |
| `collected_as` | `user`, `session_id` and `elevated`: the account the collector ran as |
| `method` | The interface the list came from |

`problem` is something the list should have held but could not be read:

| Field | Meaning |
|---|---|
| `about` | What it concerns, as record fields (`{"pid": 612}`); empty for the whole list |
| `message` | Why |

`end`: `records` and `problems` count the lines above it, and `finished_utc`
says when the list was written.

## Values

- **Times** are UTC, `2026-12-23T17:55:00.1234567Z`, with the precision the
  system gives. On Linux the start of a process is known to a hundredth of a
  second, counted from the start of the system: `2026-12-23T17:55:00.12Z`. It
  is turned into a time with the clock as it is at the collection, so a clock
  that was set since then moves all of them by the same amount, as in `ps`.
- **A field that is left out** does not apply, or the system has no value for
  it. When there is a value that could not be read, the record's `unread` names
  the field and says why. No field is ever filled with a guess.
- **`unread`** can be on any record: field name to reason.
- **`lossy`** can be on any record. Text that is not valid Unicode is written
  with U+FFFD in place of the bad parts, and `lossy` has the field's original
  units in hexadecimal: UTF-16 units on Windows, four digits each, and bytes on
  Linux and for kernel module paths, two digits each.
- **Addresses in memory** are text, `0x7ff6a1b20000`, because JSON numbers do
  not hold 64 bits everywhere.
- **Accounts** are objects: `sid` on Windows, `uid` on Linux, and `name` when
  the system has one for it.
- **A process** is identified by `pid` with its start time. The ID alone is
  reused.

## process

Windows: `NtQuerySystemInformation`, one call for the whole list, then each
process's handle and token. Linux: `/proc/<pid>`, one process after another, so
one that ends in between is missing or has values in `unread`.

| Field | Meaning |
|---|---|
| `pid` | Process ID |
| `name` | Name as the kernel has it |
| `start_utc` | When it started |
| `parent` | `pid` of the process that started it, and `status`: `running` (then with `name` and `start_utc`), `exited`, `id_reused` (another process has the ID now) or `unknown`. A process can name another as its parent when it is started, so this is what was recorded, not proof |
| `image_path` | Program file. Left out for a process the kernel made without one (`System`, `Registry`, `Memory Compression`; kernel threads on Linux). For a process in a container it is the path in there. `/memfd:name` is a program that was never in a file |
| `image_sha256` | Windows: SHA-256 of the file that is at `image_path` now; a file replaced since the start has another hash than what is running. Linux: of the program that is running, also when its file was deleted or replaced |
| `command_line` | As recorded at the start. The process can change it on Linux. It can hold a zero character, as the ones of `WmiPrvSE.exe` do; tools that stop there, WMI included, do not show the rest |
| `working_directory` | Linux only. It ends with ` (deleted)` when the folder is gone |
| `user` | Account it runs as; on Linux the effective one, which decides what it may do |
| `session_id` | Logon session number. Linux: the audit session, `ses=` in the audit log, which stays the same through `sudo` and `su` |
| `logon_id` | The logon it belongs to, `0x3e7`, as event 4624 writes it |
| `integrity` | `untrusted`, `low`, `medium`, `medium_plus`, `high`, `system`, `protected`, or the number |
| `elevated` | Whether its token is elevated. Windows lets nobody read the token of `System` |
| `architecture` | `x64`, `x86`, `arm64`, `arm` |
| `protection` | For a protected process: `wintcb`, `wintcb_light`, `windows`, `windows_light`, `antimalware_light`, `lsa_light`, `codegen_light`, `authenticode`, `ppl_app`, or the number |
| `threads`, `handles` | Counts. Linux: `handles` are its open file descriptors |
| `cpu_user_ms`, `cpu_kernel_ms` | Processor time used |
| `memory_bytes` | Working set; Linux: resident memory |

On Linux also:

| Field | Meaning |
|---|---|
| `image_deleted` | `true` when the program's file was deleted or replaced since the start. A package upgrade does that too |
| `arguments` | The arguments one by one, only when `command_line`, which joins them with spaces, does not show where each ends |
| `real_user` | The account that started it, when that is not `user` (set-user-ID programs) |
| `login_user` | The account that logged in to the session it comes from, whatever it became since |
| `group` | Effective group: `gid`, and `name` |
| `capabilities` | Effective capabilities, one bit each (capabilities(7)) |
| `state` | `running`, `sleeping`, `disk_sleep`, `stopped`, `traced`, `zombie`, `dead`, `idle`, or the kernel's letter |
| `kernel_thread` | `true` for the kernel's own threads, by the kernel's flag. A program that calls itself `[kworker/0:1]` does not have it |
| `process_group`, `terminal` | `terminal` is `pts/0`, `tty1`, `ttyAMA0`, or `major:minor` for a device without a name |
| `traced_by` | The process that debugs it |
| `root_directory` | When that is not `/` |
| `container_id` | The container it is in, from its control group or its mount namespace |
| `control_group` | Under systemd it names the unit |
| `namespace_pid` | Its ID inside its container |
| `namespaces` | `mnt`, `net`, `pid` and `user`: the numbers of its namespaces. Processes with the same number share one |
| `unbacked_code` | Memory it can run code from that no file is behind: `base`, `size_bytes`, `access` (`rwx`, `r-x`) and the `name` it was given, if any. Just-in-time compilers (browsers, Node.js, Java) have it; injected and unpacked code is there too |
| `environment`, `environment_withheld` | See [What this data can expose](#what-this-data-can-expose). A program can change what is shown here |

Accounts of a process in a container are the container's, and its numbers mean
nothing in the host's account files, so `name` is left out.

## module

Executable files mapped in each process. On Windows the path is the file the
kernel mapped, not the text in the process's own memory, which the process can
change. A file with several names (hard links) can be here under another one
than in the process list. Code that was injected without a file is not in this
list. Protected processes let nobody read theirs, administrators included, and
neither do isolated ones, which run beside Windows (Credential Guard's
`LsaIso.exe`): each has a `problem` line that says so. On Linux this is what
`/proc/<pid>/maps` shows with the right to run.

| Field | Meaning |
|---|---|
| `pid`, `process_name`, `process_start_utc` | The process |
| `path` | The file |
| `base` | Load address |
| `size_bytes` | Size in memory. Linux: the parts mapped from the file added up |
| `deleted` | Linux: `true` when the file was deleted or replaced since it was loaded |

## open_file

Linux: every file descriptor of every process, which is what `lsof` lists.

| Field | Meaning |
|---|---|
| `pid`, `process_name`, `process_start_utc` | The process |
| `fd` | The descriptor's number |
| `kind` | `file`, `memory` (a file made with `memfd_create`), `socket`, `pipe`, `kernel` (what the kernel calls `anon_inode`: event queues, BPF programs), or the kernel's word for a namespace (`net`, `mnt`) |
| `path` | The path, or what the kernel shows in its place: `socket:[4711]` |
| `access` | `read`, `write` or `read_write`. Left out for a descriptor that is open for neither (`O_PATH`) |
| `deleted` | `true` when the file has no name any more |
| `inode` | For a socket, pipe or namespace: its number, which the socket lists have too |
| `size_bytes` | For a deleted or in-memory file: how much it holds |

## socket

| Field | Meaning |
|---|---|
| `protocol` | `tcp` or `udp`; on Linux also `udplite`, `raw` and `icmp` (the socket `ping` uses) |
| `family` | `ipv4` or `ipv6` |
| `local_address`, `local_port` | An IPv6 address with a scope has it after `%` |
| `remote_address`, `remote_port` | TCP, except for a listening socket |
| `state` | TCP: `listen`, `syn_sent`, `syn_received`, `established`, `fin_wait_1`, `fin_wait_2`, `close_wait`, `closing`, `last_ack`, `time_wait`, `closed`, `delete_tcb` |
| `pid` | Owner. Left out when the system names none, as for `time_wait` |
| `process_name`, `process_start_utc` | The owner in the process list read just before |
| `created_utc` | When it was opened (Windows) |
| `owner_module` | The service or program Windows names as the owner inside the process |
| `ip_protocol` | Linux, for `raw`: the IP protocol it receives (1 is ICMP) |
| `other_pids` | Linux: other processes that hold the same socket. `pid` is the one that started first |
| `user` | Linux: the account that opened it |
| `inode` | Linux: the socket's number |
| `network_namespace` | Linux: the network namespace it is in, as in `process.namespaces`. A container's sockets are here too, and `ss` on the host does not show those |

`Get-NetTCPConnection` also shows `Bound` rows, for a socket that has a port
and is neither listening nor connected. The interface used here leaves them
out. The other way round, a port that Windows itself opens for IPv4 and IPv6
(445, 5985) is two records here and in `netstat`, and one there, as `::`.

On Linux a socket that listens on `::` normally takes IPv4 connections too. The
sockets come from `/proc/<pid>/net` of one process in each network namespace,
their owners from what every process has open. A socket without `pid` belongs
to the kernel, was closed (`time_wait`), or its process could not be read, and
`unread` says when it is the last.

## unix_socket

Linux: sockets between processes of one host.

| Field | Meaning |
|---|---|
| `socket_type` | `stream`, `datagram` or `seqpacket` |
| `state` | `listen`, `unconnected`, `connecting`, `connected` or `disconnecting` |
| `path` | Its file. A name that is no file (the abstract namespace) begins with `@` |
| `pid`, `process_name`, `process_start_utc`, `other_pids` | Who holds it |
| `inode`, `network_namespace` | As for `socket` |

## packet_socket

Linux: sockets that receive whole network packets, as a sniffer's does. DHCP
clients and Docker have them too.

| Field | Meaning |
|---|---|
| `socket_type` | `raw` or `datagram` |
| `protocol` | The Ethernet protocol it receives; `0x0003` is all of them |
| `interface` | The interface it listens on. Left out when that is every one |
| `pid`, `process_name`, `process_start_utc`, `other_pids` | Who holds it |
| `user`, `inode`, `network_namespace` | As for `socket` |

## named_pipe

| Field | Meaning |
|---|---|
| `name` | Name, without `\\.\pipe\` |

## service

On Windows, drivers registered as services are here too.

| Field | Meaning |
|---|---|
| `name`, `display_name`, `description` | |
| `service_type` | `own_process`, `share_process`, `kernel_driver`, `file_system_driver`, `recognizer_driver`, `adapter`, `user_own_process`, `user_share_process`, either with `_instance` for one user's copy, or the number. A `share_process` can still have a process of its own, which `pid` shows. The desktop-interaction bit is not shown |
| `packaged` | It belongs to an app package |
| `state` | `running`, `stopped`, `start_pending`, `stop_pending`, `paused`, `pause_pending`, `continue_pending`, or `not_listed` |
| `start_type` | `boot`, `system`, `automatic`, `manual`, `disabled` |
| `delayed_start` | Automatic, but later |
| `pid` | Its process, when running |
| `account` | What it runs as; for a driver, its object name |
| `command` | As registered |
| `image_path`, `image_sha256` | The program file worked out from `command` by the rule Windows uses, and its hash |
| `service_dll`, `service_dll_sha256` | The DLL that a shared host process loads for it |
| `failure_command` | Program run when it fails |
| `triggers` | How many start or stop triggers it has |
| `depends_on` | Services and groups (`+name`) it needs |
| `key_modified_utc` | Last write of its registry key |

A per-user service (`user_own_process`, `user_share_process`) is the original
that Windows copies for each user who signs in. `Win32_Service` shows only the
copies.

`not_listed` is a service that the registry describes and the service manager
does not list. Windows Server 2022 and 2025 have one of their own, `Fs_Rec`. A service whose permissions were changed to hide it looks like
this. So does one that was added to the registry since the start, or deleted
and still in use.

On Linux these are systemd's services, as `systemctl show` gives them, on a
host where systemd runs. `name` is the unit's (`ssh.service`), `service_type`
systemd's word (`simple`, `forking`, `oneshot`, `notify`, `dbus`), `start_type`
the unit file's state (`enabled`, `disabled`, `static`, `masked` and so on),
and `state` one of `running`, `stopped`, `start_pending`, `stop_pending`,
`failed`, `exited` (it ended and still counts as started) or `not_found`
(another unit names it and it has no file). `command` joins several start
commands with ` ; `. `account` is left out for root. Two more fields:

| Field | Meaning |
|---|---|
| `unit_file` | The unit's file |
| `drop_ins` | Files that change it, a way to add a command to a service without touching its file |

## kernel_module

Windows: drivers. Linux: modules, from `/proc/modules` and `/sys/module`.

| Field | Meaning |
|---|---|
| `name`, `path` | On Linux `path` is the file for that name under `/lib/modules/<release>`. The kernel does not say what file a module came from |
| `image_sha256` | SHA-256 of the file at `path` now. The `dump_*.sys` drivers have no file |
| `base`, `size_bytes` | Where it is loaded, and its size in memory |
| `load_order` | From 0 |
| `state` | Linux: `live`, `loading` or `unloading` |
| `used_by` | Linux: modules that use it |
| `taint` | Linux: the kernel's letters for what is unusual about it: `O` built outside the kernel's sources, `E` not signed, `P` proprietary, `F` forced |
| `source_version` | Linux: the checksum of its source that the build put in it |
| `listed` | Linux: `false` when `/sys/module` has it and `/proc/modules` does not, which is what a module that hides itself carelessly looks like |

## bpf_program

Linux: BPF programs loaded in the kernel, from the `bpf` system call, which
needs root. systemd and container engines load some of their own.

| Field | Meaning |
|---|---|
| `id` | The kernel's number for it |
| `program_type` | `kprobe`, `tracepoint`, `xdp`, `socket_filter` and so on, or the number |
| `tag` | A hash of its instructions |
| `name` | At most 15 characters, chosen by whoever loaded it |
| `loaded_utc` | When it was loaded |
| `user` | The account that loaded it |
| `size_bytes` | Size of its instructions |
| `maps` | The BPF maps it uses, by ID |
| `pids` | Processes that hold it. Empty for one that is only attached or pinned |

## container

Linux: containers of Docker, Podman and CRI-O, running or not, and those of
containerd that have a task (it keeps the others in a database only). They
come from the engines' own files, so an engine that is stopped or broken does
not matter, and a user's own (rootless) containers are found without running
anything as that user.

| Field | Meaning |
|---|---|
| `engine` | `docker`, `podman`, `cri-o`, `containerd`, or `unknown` for one that is only known because a process is in it |
| `id`, `name`, `image`, `image_id` | |
| `user` | For a rootless container: whose it is |
| `state` | `running`, `paused`, `restarting`, `created`, `exited`, `dead`, or `not_running`. Podman writes how a container ended only into its database, which is in the collection |
| `pid` | Its first process, on the host |
| `exit_code` | Docker |
| `created_utc`, `started_utc`, `finished_utc` | The last two are Docker's. Podman's first is when its storage was made, a moment after the time `podman inspect` gives |
| `command` | What it runs |
| `privileged` | It may do on the host all that root may |
| `capabilities_added` | Capabilities beyond those the engine gives every container |
| `host_namespaces` | What it shares with the host: `net`, `pid`, `ipc`, `uts`, `user` |
| `mounts` | Folders of the host it sees, `source:destination:rw` or `:ro` |
| `ports`, `network_mode`, `restart_policy` | Docker |
| `pod` | Kubernetes pod, `namespace/name` |
| `config_path` | The file this came from. It also holds the container's environment |

## wmi_subscription

Permanent event subscriptions, from every WMI namespace.

| Field | Meaning |
|---|---|
| `part` | `filter` (when), `consumer` (what runs) or `binding` (which filter starts which consumer) |
| `namespace`, `class` | |
| `name` | |
| `creator` | Account that made it |
| `object_path` | Path inside the namespace, which bindings refer to |
| `properties` | Every property that has a value, as WMI gives it |

A new Windows already has `SCM Event Log Filter`, its consumer and the binding.

## defender

One record for each object of `MSFT_MpComputerStatus`, `MSFT_MpPreference`,
`MSFT_MpThreat` and `MSFT_MpThreatDetection`.

| Field | Meaning |
|---|---|
| `namespace`, `class` | |
| `properties` | Every property that has a value, as WMI gives it. Times are WMI's: `20261223175500.123456+060`, the offset in minutes |

## software

| Field | Meaning |
|---|---|
| `name`, `version`, `publisher` | As the installer recorded them. `name` is left out when it recorded none |
| `install_date` | In whatever form the installer chose |
| `install_location`, `uninstall_command` | |
| `scope` | `machine` or `user` |
| `user` | For `user`. Only users who are signed in have their hive loaded; the hives of the others are in the collection |
| `architecture` | `x64` or `x86`, from the registry view. Linux: the package's own word (`amd64`, `x86_64`, `noarch`) |
| `hidden` | `true` when it is marked to stay out of Windows' list of programs |
| `source` | `registry_uninstall`; Linux: `dpkg`, `rpm`, `apk` or `pacman` |
| `key` | Registry key or package ID |
| `key_modified_utc` | Last write of the key |
| `state` | dpkg's state, when that is not `install ok installed`: a removed package whose settings are left |

Store apps are not in these keys. On Linux `install_date` is UTC. dpkg records
none, so it is the time of the package's file list, which an upgrade renews;
apk has none.

## hotfix

| Field | Meaning |
|---|---|
| `id` | `KB5034441` |
| `description`, `installed_by` | |
| `installed_on` | As Windows gives it. Its form differs between updates and languages |

`Win32_QuickFixEngineering` lists what Component Based Servicing installed, not
updates from an MSI package.

## shadow_copy

| Field | Meaning |
|---|---|
| `id`, `volume`, `device` | |
| `created_utc` | |
| `own` | `true` for the one pounce made for this run, which it removes at the end |
| `persistent`, `client_accessible` | |

## file

Every program file that `process`, `module`, `service` and `kernel_module`
name, once. On Linux a file in a container is another one than the file with
the same path on the host, and a deleted file another than the one that now has
its name; each is read through a process that uses it. Files on other machines are not opened, because that would send
the collector's sign-in to them. Files over 2 GiB and cloud files that are not
on the disk are not hashed. `unread` says which of these it was.

| Field | Meaning |
|---|---|
| `path` | |
| `named_by` | The lists that name it |
| `size_bytes`, `created_utc`, `modified_utc` | |
| `sha256` | |
| `sha1` | For matching Amcache, which holds only SHA-1 |
| `company`, `description`, `product`, `file_version`, `original_name` | The version resource in the file itself, in the language it names. Its author can write anything there. PowerShell and Explorer show the language file's (`explorer.exe.mui`) for many Windows programs, with another version and name |
| `version_number` | The version resource's binary file version, `10.0.12345.678` |
| `changed_utc` | Linux: when its content, owner, mode or name last changed |
| `owner`, `group`, `mode` | Linux: `mode` in octal, `0755` |
| `inode`, `device` | Linux: `device` is `major:minor` |
| `deleted` | Linux: `true` when it has no name any more |
| `mount_namespace` | Linux: for a file that is not in the host's own file tree, the mount namespace its path is in, as in `process.namespaces` |
