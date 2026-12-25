# Programs started on Windows 11: the Program Compatibility Assistant

<!-- covers: pca -->

On Windows 11 the Program Compatibility Assistant, which looks for programs with compatibility problems,
keeps text files of the programs it saw.

## What it tells you

- `PcaAppLaunchDic.txt`: each program with its path and the last time it was launched.
- `PcaGeneralDb0.txt` and `PcaGeneralDb1.txt`: programs the assistant noted something about, with
  description, maker, version and exit code.

Read with care:

- By the published description the launch list has programs started through Explorer only.
- No public source says what the columns of the general database mean. Forensicat uses the names Plaso
  gives them.

## Where it comes from

<!-- targets: windows:execution.pca -->
| On the computer | In a pounce collection | Profiles |
|---|---|---|
| `C:\Windows\appcompat\pca` | `04_Execution/PCA` | quick, standard, full |
<!-- /targets -->

## On the timeline

`source.artifact` is `pca`.

| `kind` | When |
|---|---|
| `app_launch` | the program's last launch |
| `general_db` | the time of the record |

## Example

<!-- example: logs -->
```sh
jq -r 'select(.pca.kind? == "app_launch") | [.time.value, .pca.path] | join("  ")
  ' out/timeline.jsonl | tail -5
```

```text
2022-12-28T16:07:48.3040000Z  K:\MusicBee\MusicBee.exe
2022-12-28T19:08:33.8290000Z  C:\Program Files\Microsoft Office\root\Integration\Integrator.exe
2022-12-29T03:21:42.3440000Z  C:\Program Files\Just Great Software\EditPad Pro 8\EditPadPro8.exe
2023-01-03T05:20:36.2610000Z  C:\Program Files (x86)\Foxit Software\Foxit PDF Reader\FoxitPDFReader.exe
2023-01-21T04:14:27.8560000Z  C:\Program Files\Microsoft VS Code\Code.exe
```

More: [text-logs.md](../text-logs.md).
