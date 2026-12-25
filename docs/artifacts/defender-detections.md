# What Microsoft Defender found: DetectionHistory

<!-- covers: defender_detection -->

Defender keeps a file for each threat it found.

## What it tells you

- The threat's name, the files or registry keys it was in, the user and the process, and when Defender found it.

Read with care: the format is not documented. The meaning of three of the times is what the community worked out,
and each event says so in `notes`.

## Where it comes from

<!-- targets: windows:live.defender_detection_history -->
| On the computer | In a pounce collection | Profiles |
|---|---|---|
| `C:\ProgramData\Microsoft\Windows Defender\Scans\History\Service\DetectionHistory` | `09_LiveData/Defender/DetectionHistory` | quick, standard, full |
<!-- /targets -->

What Defender itself reports of its detections is also in the [live data](live-data.md).

## On the timeline

`source.artifact` is `defender_detection`.

| `kind` | When |
|---|---|
| `initial_detection` | Defender found it first |
| `last_status_change` | its state changed last |
| `remediation` | it was removed or blocked |
| `tracking_start` | Defender began to follow this file |

## Example

<!-- example: logs -->
```sh
jq -r 'select(.defender_detection.kind? == "initial_detection")
  | [.time.value, .defender_detection.threat_name, .defender_detection.resources[0].location]
  | join("  ")' out/timeline.jsonl | tail -4
```

```text
2022-03-10T21:05:24.1745805Z  Trojan:MSIL/Cryptor  C:\TMP\xCmd.exe
2022-07-22T05:32:27.6558959Z  PUA:Win32/EICAR_Test_File  C:\Users\testuser\Downloads\PotentiallyUnwanted.exe
2022-07-22T05:36:18.9293722Z  Virus:DOS/EICAR_Test_File  C:\Users\testuser\Downloads\eicar_com.zip
2026-10-10T16:52:13.2022359Z  Virus:DOS/EICAR_Test_File  C:\wmilab\eicar\eicar1.com
```

More: [text-logs.md](../text-logs.md).
