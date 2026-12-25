# Programs that start by themselves: autostart keys

<!-- covers: registry_hive:autostart_entry -->

The registry has many places that name a program to be started when the computer starts or a user signs in. Intruders use
them to come back.

## What it tells you

- The name and the command of each entry in the `Run` and `RunOnce` keys and their relatives, in `Winlogon`,
  `AppInit_DLLs`, the debugger settings of `Image File Execution Options` and `SilentProcessExit`, and `BootExecute`.

Read with care: the time is the last write of the **key**. All entries of one key have the same time, and it is
the time of the last change to any of them.

## Where it comes from

<!-- targets: windows:registry.software; windows:registry.ntuser; windows:credential_hives.system; windows:windows_old.hives; windows:windows_old.user_hives[NTUSER.DAT] -->
| On the computer | In a pounce collection | Profiles |
|---|---|---|
| `C:\Windows\System32\config\SOFTWARE` | `02_Registry/SOFTWARE` | quick, standard, full |
| `C:\Users\<user>\NTUSER.DAT` | `02_Registry/Users/<user>/NTUSER.DAT` | quick, standard, full |
| `C:\Windows\System32\config\SYSTEM` | `02_Registry/SYSTEM` | quick, standard, full |
| `C:\Windows.old\Windows\System32\config\{SYSTEM,SOFTWARE,SAM,SECURITY,DEFAULT}` | `10_WindowsOld/Registry/<name>` | standard, full |
| `C:\Windows.old\Users\<user>\NTUSER.DAT` | `10_WindowsOld/Registry/Users/<user>/<name>` | standard, full |
<!-- /targets -->

## On the timeline

`source.artifact` is `registry_hive` and `registry.event_type` is `autostart_entry`. `location` says which place it is.

## Example

<!-- example: reg -->
```sh
jq -r 'select(.registry.event_type? == "autostart_entry" and .registry.parsed.location == "run")
  | [.time.value, .registry.parsed.name, .registry.parsed.command] | join("  ")
  ' out/timeline.jsonl | tail -5
```

```text
2022-01-26T16:55:38.8113279Z  Ditto  C:\Program Files\Ditto\Ditto.exe
2022-01-26T16:55:38.8113279Z  BCClipboard  C:\Program Files\Beyond Compare 4\BCClipboard.exe
2022-01-26T16:55:38.8113279Z  com.squirrel.Teams.Teams  C:\Users\tony\AppData\Local\Microsoft\Teams\Update.exe --processStart "Teams.exe" --process-start-args "--system-initiated"
2022-01-26T16:55:38.8113279Z  Lync  "C:\Program Files\Microsoft Office\root\Office16\lync.exe" /fromrunkey
2022-01-26T16:55:38.8113279Z  MicrosoftEdgeAutoLaunch_3B0495682C50FA578830674FBE201E82  "C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe" --no-startup-window --win-session-start /prefetch:5
```

Other ways to start by itself: [services](services.md), [scheduled tasks](scheduled-tasks.md), [BITS jobs](bits.md)
and [shortcuts](lnk.md) in a Startup folder. `pivots/persistence.jsonl` has them all.

More: [registry-artifacts.md](../registry-artifacts.md#autostarts).
