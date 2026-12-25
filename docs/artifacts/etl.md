# Traces of Windows' own components: ETL files

<!-- covers: etl -->

Programs and drivers can write their events to a trace file (`.etl`) in place of the event log. Windows makes
some by itself, for example at each start of the computer.

## What it tells you

- Processes and the program files they loaded, with command lines, in a trace of the kernel such as
  `BootPerfDiagLogger.etl`.
- Whatever a trace was made for: network, PowerShell, an installation.

Read with care: a record often has only numbers, whose meaning is in the program that wrote it. Forensicat
decodes the events that describe themselves and the kernel's process and image events. It writes every other one
with its header, its data in hex, and the reason it is not decoded.

## Where it comes from

pounce has no target of its own for traces. It takes those that lie in folders it copies anyway, such as
`Prefetch\ReadyBoot`. Forensicat reads any `.etl` file in the input.

## On the timeline

`source.artifact` is `etl`.

| `kind` | What it is |
|---|---|
| `kernel_event` | an event of the kernel, such as a process or a loaded file |
| `provider_event` | an event of a program or a driver |
| `classic_event` | an event in the older form |
| `trace_start`, `trace_end` | when the trace began and ended |

## Example

Processes that a trace of a computer's start lists, with their command lines:

<!-- example: etl -->
```sh
jq -r 'select(.etl.event_name? == "Process/DCStart" and .etl.fields)
  | (.etl.fields | map({(.name): .value}) | add) as $data
  | [.time.value, $data.ProcessId, $data.ImageFileName, $data.CommandLine]
  | join("  ") | .[:110]' out/timeline.jsonl | tail -4
```

```text
2020-03-02T12:48:09.4139452Z  2876  dllhost.exe  C:\Windows\system32\dllhost.exe /Processid:{02D4B3F1-FD88-11D
2020-03-02T12:48:09.4140266Z  2904  wermgr.exe  C:\Windows\system32\wermgr.exe -upload
2020-03-02T12:48:09.4140430Z  2952  unsecapp.exe  C:\Windows\system32\wbem\unsecapp.exe -Embedding
2020-03-02T12:48:09.4141091Z  2980  WmiPrvSE.exe  C:\Windows\system32\wbem\wmiprvse.exe -secured -Embedding
```

More: [etl.md](../etl.md).
