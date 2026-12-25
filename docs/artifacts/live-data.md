# What was running: live data

<!-- covers: live_data -->

pounce asks the running system what it is doing and writes the answers as lists: processes, network connections, services, drivers,
loaded files and more. It does so before it copies files, since these answers change by the minute.

## What it tells you

- Which processes ran, with command line, parent, account and the SHA-256 of their program.
- Which connections were open, and by which process.
- On Windows also WMI subscriptions, named pipes, shadow copies and Defender's detections; on Linux open files and eBPF programs.

`live/processes.jsonl`, beside the timeline, has a line for each process with everything else the collection says about it: the event that
created it, its Prefetch file, its network use.

Read with care:

- `seen` means only that the thing was there when the list was made. It is used for everything without a time of its own.
- A system under someone else's control can lie. A rootkit can hide a process from these lists.
- Command lines can have passwords in them. Treat the output like the evidence.

## Where it comes from

<!-- targets: windows:live.processes; windows:live.sockets; windows:live.modules; windows:live.named_pipes; windows:live.services; windows:live.kernel_modules; windows:live.wmi_subscriptions; windows:live.defender; windows:live.software; windows:live.hotfixes; windows:live.shadow_copies; windows:live.files; linux:live.processes; linux:live.sockets; linux:live.unix_sockets; linux:live.packet_sockets; linux:live.open_files; linux:live.modules; linux:live.kernel_modules; linux:live.bpf_programs; linux:live.services; linux:live.software; linux:live.files -->
| On the computer | In a pounce collection | Profiles |
|---|---|---|
| Windows: Running processes with command line, parent, account, image and its SHA-256 | `09_LiveData/live/processes.jsonl` | quick, standard, full |
| Windows: TCP and UDP sockets with their processes | `09_LiveData/live/sockets.jsonl` | quick, standard, full |
| Windows: Executable files loaded by each process | `09_LiveData/live/modules.jsonl` | quick, standard, full |
| Windows: Named pipes | `09_LiveData/live/named_pipes.jsonl` | quick, standard, full |
| Windows: Services and driver services, with the ones the service manager does not list | `09_LiveData/live/services.jsonl` | quick, standard, full |
| Windows: Drivers loaded in the kernel | `09_LiveData/live/kernel_modules.jsonl` | quick, standard, full |
| Windows: WMI event subscriptions of every namespace | `09_LiveData/live/wmi_subscriptions.jsonl` | quick, standard, full |
| Windows: Microsoft Defender status, settings, threats and detections | `09_LiveData/live/defender.jsonl` | quick, standard, full |
| Windows: Installed software, for the machine and each signed-in user | `09_LiveData/live/software.jsonl` | quick, standard, full |
| Windows: Installed Windows updates | `09_LiveData/live/hotfixes.jsonl` | quick, standard, full |
| Windows: Volume shadow copies | `09_LiveData/live/shadow_copies.jsonl` | quick, standard, full |
| Windows: Size, times, hashes and version of every program file the lists above name (last) | `09_LiveData/live/files.jsonl` | standard, full |
| Linux: Running processes: program and its hash, command line, accounts, container, capabilities | `09_LiveData/live/processes.jsonl` | quick, standard, full |
| Linux: TCP, UDP, raw and ping sockets of every network namespace, with the processes that hold them | `09_LiveData/live/sockets.jsonl` | quick, standard, full |
| Linux: Unix sockets, with the processes that hold them | `09_LiveData/live/unix_sockets.jsonl` | quick, standard, full |
| Linux: Sockets that see whole packets, as a sniffer's do | `09_LiveData/live/packet_sockets.jsonl` | quick, standard, full |
| Linux: What each process has open, deleted files and files in memory included | `09_LiveData/live/open_files.jsonl` | quick, standard, full |
| Linux: Program files and libraries each process has mapped | `09_LiveData/live/modules.jsonl` | quick, standard, full |
| Linux: Kernel modules, those missing from the kernel's own list included | `09_LiveData/live/kernel_modules.jsonl` | quick, standard, full |
| Linux: BPF programs in the kernel and who holds them | `09_LiveData/live/bpf_programs.jsonl` | quick, standard, full |
| Linux: systemd services with their programs and drop-in files | `09_LiveData/live/services.jsonl` | quick, standard, full |
| Linux: Installed packages of dpkg, RPM, apk and pacman | `09_LiveData/live/software.jsonl` | quick, standard, full |
| Linux: Size, times, owner and hashes of each program file the other lists name | `09_LiveData/live/files.jsonl` | standard, full |
<!-- /targets -->

The program asks the running system for these; they are no files on it.

## On the timeline

`source.artifact` is `live_data`. `list` says from which list it is, and `record` has everything the list says.

| `kind` | When |
|---|---|
| `process_started`, `system_started` | a process or the system was started |
| `socket_opened` | a connection was opened, or a port |
| `service_key_modified`, `software_key_modified` | the registry key of a service or an installed program was last written |
| `shadow_copy_created` | a shadow copy was made |
| `file_created`, `file_modified` | the times of a program file of the lists |
| `threat_detected`, `threat_status_changed`, `threat_remediated` | from Defender |
| `seen` | when the list was made |

## Example

Processes, with the quick start's own collection. See
[Linux](../quick-start-linux.md#look-at-the-timeline) and [Windows](../quick-start-windows.md#look-at-the-timeline).

More: [live-data.md](../live-data.md), and [live-data-format.md](../live-data-format.md) for the lists themselves.
