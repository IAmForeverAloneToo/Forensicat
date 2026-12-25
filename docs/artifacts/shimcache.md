# Program files Windows looked at: ShimCache

<!-- covers: registry_hive:appcompatcache_entry -->

The Application Compatibility Cache in the `SYSTEM` hive lists program files that Windows checked for
known compatibility problems.

## What it tells you

- That a program file was at this path at some time, and when the file was last modified.

Read with care:

- **It does not prove that the program ran.** Files that were only visible in a folder that someone
  opened can be in it too. Forensicat therefore leaves it out of the execution pivot and of the table of
  programs that ran.
- The time is the file's own modification time, not when it was looked at.

## Where it comes from

<!-- targets: windows:credential_hives.system; windows:windows_old.hives -->
| On the computer | In a pounce collection | Profiles |
|---|---|---|
| `C:\Windows\System32\config\SYSTEM` | `02_Registry/SYSTEM` | quick, standard, full |
| `C:\Windows.old\Windows\System32\config\{SYSTEM,SOFTWARE,SAM,SECURITY,DEFAULT}` | `10_WindowsOld/Registry/<name>` | standard, full |
<!-- /targets -->

The key is `ControlSet...\Control\Session Manager\AppCompatCache`.

## On the timeline

`source.artifact` is `registry_hive` and `registry.event_type` is `appcompatcache_entry`. `entry_index`
is the entry's place in the list. An entry without a time, as packaged apps have, is
written with a `missing` time.

## Example

<!-- example: reg -->
```sh
jq -r 'select(.registry.event_type? == "appcompatcache_entry" and .time.status == "valid")
  | [.time.value, .registry.parsed.entry_index, .registry.parsed.path] | join("  ")
  ' out/timeline.jsonl | uniq | tail -5
```

```text
2012-04-04T00:42:00.6064460Z  22  \??\C:\Windows\TEMP\a.exe
2012-04-04T00:43:06.0745868Z  21  \??\C:\Windows\TEMP\a.exe
2012-04-04T00:44:11.4167926Z  20  \??\C:\Windows\TEMP\a.exe
2012-04-04T01:00:45.2821374Z  15  \??\C:\windows\system32\hydrakatz.exe
2012-04-04T01:46:37.9329644Z  10  \??\C:\Windows\PSEXESVC.EXE
```

More: [registry-artifacts.md](../registry-artifacts.md), with the sources on what the cache proves.
