# The last run of a program, by user: BAM

<!-- covers: registry_hive:bam_entry -->

The Background Activity Moderator, and the older Desktop Activity Moderator (DAM), keep one time for
each program and user in the `SYSTEM` hive.

## What it tells you

- That a user ran a program, with its full path, and one time.

Read with care: Windows writes the time when a process starts and again when it ends, so it can be the
end of the last run.

## Where it comes from

<!-- targets: windows:credential_hives.system; windows:windows_old.hives -->
| On the computer | In a pounce collection | Profiles |
|---|---|---|
| `C:\Windows\System32\config\SYSTEM` | `02_Registry/SYSTEM` | quick, standard, full |
| `C:\Windows.old\Windows\System32\config\{SYSTEM,SOFTWARE,SAM,SECURITY,DEFAULT}` | `10_WindowsOld/Registry/<name>` | standard, full |
<!-- /targets -->

The key is `ControlSet...\Services\bam\State\UserSettings\<SID>`, or the same without `State` or with `dam`.

## On the timeline

`source.artifact` is `registry_hive` and `registry.event_type` is `bam_entry`, at the time the entry holds.

## Example

<!-- example: reg2 -->
```sh
jq -r 'select(.registry.event_type? == "bam_entry")
  | [.time.value, .registry.parsed.sid, .registry.parsed.path] | join("  ")
  ' out/timeline.jsonl | tail -5
```

```text
2020-04-21T08:43:42.9619431Z  S-1-5-21-2595688666-2948619230-3055395256-1001  \Device\HarddiskVolume2\Program Files\AccessData\FTK Imager\FTK Imager.exe
2020-04-22T12:02:56.3048475Z  S-1-5-21-2595688666-2948619230-3055395256-1001  Microsoft.WindowsAlarms_8wekyb3d8bbwe
2020-04-23T12:57:10.5582488Z  S-1-5-21-2595688666-2948619230-3055395256-1001  Microsoft.WindowsStore_8wekyb3d8bbwe
2020-04-24T05:02:11.9315130Z  S-1-5-21-2595688666-2948619230-3055395256-1001  Microsoft.XboxGamingOverlay_8wekyb3d8bbwe
2020-04-24T05:15:51.5936152Z  S-1-5-21-2595688666-2948619230-3055395256-1001  Microsoft.Windows.Cortana_cw5n1h2txyewy
```

More: [registry-artifacts.md](../registry-artifacts.md).
