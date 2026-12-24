# The live-data format, `forensicat.live/1`

Live data is what a running system reports about itself: processes, sockets,
services and so on. The collectors write it and `forensicat` reads it. Windows
data comes from [pounce](pounce.md) today; Linux will use the same records.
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

Not collected, on purpose: the clipboard, environment variables (the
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
  system gives.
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
process's handle and token.

| Field | Meaning |
|---|---|
| `pid` | Process ID |
| `name` | Name as the kernel has it |
| `start_utc` | When it started |
| `parent` | `pid` of the process that started it, and `status`: `running` (then with `name` and `start_utc`), `exited`, `id_reused` (another process has the ID now) or `unknown`. A process can name another as its parent when it is started, so this is what was recorded, not proof |
| `image_path` | Program file. Left out for a process the kernel made without one (`System`, `Registry`, `Memory Compression`) |
| `image_sha256` | SHA-256 of the file that is at `image_path` now. A file replaced since the start has another hash than what is running |
| `command_line` | As recorded at the start. The process can change it on Linux. It can hold a zero character, as the ones of `WmiPrvSE.exe` do; tools that stop there, WMI included, do not show the rest |
| `working_directory` | Linux only |
| `user` | Account it runs as |
| `session_id` | Logon session number (Windows) |
| `logon_id` | The logon it belongs to, `0x3e7`, as event 4624 writes it |
| `integrity` | `untrusted`, `low`, `medium`, `medium_plus`, `high`, `system`, `protected`, or the number |
| `elevated` | Whether its token is elevated. Windows lets nobody read the token of `System` |
| `architecture` | `x64`, `x86`, `arm64`, `arm` |
| `protection` | For a protected process: `wintcb`, `wintcb_light`, `windows`, `windows_light`, `antimalware_light`, `lsa_light`, `codegen_light`, `authenticode`, `ppl_app`, or the number |
| `threads`, `handles` | Counts |
| `cpu_user_ms`, `cpu_kernel_ms` | Processor time used |
| `memory_bytes` | Working set |

## module

Executable files mapped in each process. On Windows the path is the file the
kernel mapped, not the text in the process's own memory, which the process can
change. A file with several names (hard links) can be here under another one
than in the process list. Code that was injected without a file is not in this
list. Protected processes let nobody read theirs, administrators included, and
neither do isolated ones, which run beside Windows (Credential Guard's
`LsaIso.exe`): each has a `problem` line that says so.

| Field | Meaning |
|---|---|
| `pid`, `process_name`, `process_start_utc` | The process |
| `path` | The file |
| `base` | Load address |
| `size_bytes` | Size in memory |

## socket

| Field | Meaning |
|---|---|
| `protocol` | `tcp` or `udp` |
| `family` | `ipv4` or `ipv6` |
| `local_address`, `local_port` | An IPv6 address with a scope has it after `%` |
| `remote_address`, `remote_port` | TCP, except for a listening socket |
| `state` | TCP: `listen`, `syn_sent`, `syn_received`, `established`, `fin_wait_1`, `fin_wait_2`, `close_wait`, `closing`, `last_ack`, `time_wait`, `closed`, `delete_tcb` |
| `pid` | Owner. Left out when the system names none, as for `time_wait` |
| `process_name`, `process_start_utc` | The owner in the process list read just before |
| `created_utc` | When it was opened |
| `owner_module` | The service or program Windows names as the owner inside the process |

`Get-NetTCPConnection` also shows `Bound` rows, for a socket that has a port
and is neither listening nor connected. The interface used here leaves them
out. The other way round, a port that Windows itself opens for IPv4 and IPv6
(445, 5985) is two records here and in `netstat`, and one there, as `::`.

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

## kernel_module

| Field | Meaning |
|---|---|
| `name`, `path` | |
| `image_sha256` | SHA-256 of the file at `path` now. The `dump_*.sys` drivers have no file |
| `base`, `size_bytes` | Where it is loaded, and its size in memory |
| `load_order` | From 0 |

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
| `architecture` | `x64` or `x86`, from the registry view |
| `hidden` | `true` when it is marked to stay out of Windows' list of programs |
| `source` | `registry_uninstall`, or the package manager on Linux |
| `key` | Registry key or package ID |
| `key_modified_utc` | Last write of the key |

Store apps are not in these keys.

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
name, once. Files on other machines are not opened, because that would send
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
