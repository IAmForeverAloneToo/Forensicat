# Programs a user started from the desktop: UserAssist

<!-- covers: registry_hive:userassist_entry -->

Explorer counts, for each user, the programs and shortcuts started through it. The names are stored
in ROT-13, which Forensicat turns back.

## What it tells you

- That this user started a program from the desktop, the Start menu or a folder window, how often, and
  when last.

Read with care:

- Programs started from a command prompt or by another program are not in it.
- In Windows Vista and before, the count starts at 5. Forensicat gives the count less 5 as `run_count` and the
  stored one as `run_count_raw`.
- Microsoft does not document this key. `focus_count` and `focus_time_ms` are the names the community
  uses for two more counters.

## Where it comes from

<!-- targets: windows:registry.ntuser; windows:windows_old.user_hives[NTUSER.DAT] -->
| On the computer | In a pounce collection | Profiles |
|---|---|---|
| `C:\Users\<user>\NTUSER.DAT` | `02_Registry/Users/<user>/NTUSER.DAT` | quick, standard, full |
| `C:\Windows.old\Users\<user>\NTUSER.DAT` | `10_WindowsOld/Registry/Users/<user>/<name>` | standard, full |
<!-- /targets -->

## On the timeline

`source.artifact` is `registry_hive` and `registry.event_type` is `userassist_entry`, at the last start. An
entry that was never started has a `missing` time.

## Example

<!-- example: reg -->
```sh
jq -r 'select(.registry.event_type? == "userassist_entry" and .time.status == "valid")
  | [.time.value, .registry.parsed.run_count,
     (.registry.parsed.name_with_known_folder_path // .registry.parsed.name)] | join("  ")
  ' out/timeline.jsonl | tail -5
```

```text
2022-05-29T08:56:45.9520000Z  1  MSEdge
2022-05-29T08:56:54.8350000Z  2  VMware.Workstation.vmui
2022-05-29T08:56:54.8350000Z  2  %ALLUSERSPROFILE%\Microsoft\Windows\Start Menu\Programs\VMware\VMware Workstation Pro.lnk
2022-05-29T09:02:17.3890000Z  1  %ALLUSERSPROFILE%\Microsoft\Windows\Start Menu\Programs\Administrative Tools\Registry Editor.lnk
2022-05-29T09:02:17.3900000Z  1  %windir%\regedit.exe
```

More: [registry-artifacts.md](../registry-artifacts.md).
