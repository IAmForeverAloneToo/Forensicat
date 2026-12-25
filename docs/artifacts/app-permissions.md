# Who used the camera, the microphone or the location

<!-- covers: windows_app_permissions registry_hive:app_permission_use -->

Windows 10 and 11 note for each program when it last used the camera, the microphone, the location or
another permission. Newer versions of Windows 11 also keep a history in a database.

## What it tells you

- That a program ran, and that it used the permission from one time to another.
- In the history also uses that were refused (`access_blocked`), and questions put to the user.

Read with care:

- The registry has only the **last** use of each program.
- `in_use` is `true` for a use that had started and not ended when the data was collected.

## Where it comes from

<!-- targets: windows:registry.ntuser; windows:registry.software; windows:execution.capability_access_manager -->
| On the computer | In a pounce collection | Profiles |
|---|---|---|
| `C:\Users\<user>\NTUSER.DAT` | `02_Registry/Users/<user>/NTUSER.DAT` | quick, standard, full |
| `C:\Windows\System32\config\SOFTWARE` | `02_Registry/SOFTWARE` | quick, standard, full |
| `C:\ProgramData\Microsoft\Windows\CapabilityAccessManager\**\*` | `04_Execution/CapabilityAccessManager/<name>` | quick, standard, full |
<!-- /targets -->

## On the timeline

| `source.artifact` | `registry.event_type` or `kind` | When |
|---|---|---|
| `registry_hive` | `app_permission_use` | start and end of the last use; `time.field` says which |
| `windows_app_permissions` | `permission_use_started`, `permission_use_stopped` | each use in the history |
| | `permission_prompt_shown` | Windows asked the user |
| | `program_last_observed` | the program was last seen |

## Example

<!-- example: windb -->
```sh
jq -r 'select(.registry.event_type? == "app_permission_use")
  | [.time.value, (.time.field | split(" ") | last), .registry.parsed.capability,
     .registry.parsed.path // .registry.parsed.package_family_name] | join("  ")
  ' out/timeline.jsonl | head -5
```

```text
2022-01-26T08:39:40.9976576Z  LastUsedTimeStart  microphone  windows.immersivecontrolpanel_cw5n1h2txyewy
2022-01-26T09:07:16.1864670Z  LastUsedTimeStop  microphone  windows.immersivecontrolpanel_cw5n1h2txyewy
2022-04-04T12:35:40.5951985Z  LastUsedTimeStart  webcam  C:\Users\tony\AppData\Roaming\Zoom\bin\Zoom.exe
2022-04-04T12:35:41.0192332Z  LastUsedTimeStart  microphone  C:\Users\tony\AppData\Roaming\Zoom\bin\Zoom.exe
2022-04-04T13:02:32.2470774Z  LastUsedTimeStop  microphone  C:\Users\tony\AppData\Roaming\Zoom\bin\Zoom.exe
```

<!-- example: windb -->
```sh
jq -r '.time.value as $time | .windows_app_permissions | objects
  | [$time, .kind, .capability, .app_name] | join("  ")' out/timeline.jsonl | head -4
```

```text
2025-04-07T11:20:20.4276055Z  permission_use_started  microphone  Sound Recorder
2025-04-07T11:20:26.1774039Z  permission_use_stopped  microphone  Sound Recorder
2025-04-07T13:00:55.6858623Z  permission_use_started  microphone  Microsoft Edge
2025-04-07T13:18:10.6926593Z  permission_use_stopped  microphone  Microsoft Edge
```

More: [windows-app-activity.md](../windows-app-activity.md#app-permissions).
