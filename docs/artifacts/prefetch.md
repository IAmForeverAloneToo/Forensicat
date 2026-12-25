# Programs that ran: Prefetch

<!-- covers: prefetch -->

Windows keeps a file for each program it starts, with what the program loaded, so that it starts faster
the next time. The file's name is the program's name and a number that depends on its path.

## What it tells you

- That a program ran, how often, and when: the last eight times on Windows 8 and later, the last one
  before that.
- What it loaded in its first seconds, and from which volumes: `prefetch.volumes`.

Read with care:

- No Prefetch file does not mean that the program did not run. The Windows Server 2022 and 2025 machines
  that Forensicat is tested on write none at all.
- The count goes on beyond the times that are kept.

## Where it comes from

<!-- targets: windows:execution.prefetch; windows:windows_old.prefetch -->
| On the computer | In a pounce collection | Profiles |
|---|---|---|
| `C:\Windows\Prefetch` | `04_Execution/Prefetch` | quick, standard, full |
| `C:\Windows.old\Windows\Prefetch` | `10_WindowsOld/Prefetch` | standard, full |
<!-- /targets -->

Forensicat recognises the files by their content, compressed ones included.

## On the timeline

`source.artifact` is `prefetch`.

| `kind` | When |
|---|---|
| `run` | each time the program was started; `run_slot` 0 is the latest |
| `volume_created` | when a volume named in the file was created |

## Example

<!-- example: prefetch -->
```sh
jq -r 'select(.prefetch.kind? == "run")
  | [.time.value, .prefetch.executable, .prefetch.run_count] | join("  ")
  ' out/timeline.jsonl | head -6
```

```text
2015-12-17T22:34:21.5798615Z  CMD.EXE  55
2015-12-31T21:42:29.6670183Z  CMD.EXE  55
2016-01-04T18:38:10.9356554Z  CMD.EXE  55
2016-01-04T18:38:11.3441634Z  CMD.EXE  55
2016-01-04T19:09:08.9242865Z  DEVENV.EXE  54
2016-01-04T20:55:54.2918260Z  DEVENV.EXE  54
```

The programs of all sources together are in `programs/programs.csv`
([programs.md](../programs.md)).

More: [shell-artifacts.md](../shell-artifacts.md).
