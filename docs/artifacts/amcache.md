# Program files and installed programs: Amcache

<!-- covers: registry_hive:amcache_file registry_hive:amcache_program -->

`Amcache.hve` is a registry hive in which Windows keeps an inventory of program files, with their
SHA-1, and of installed programs.

## What it tells you

- That a program file was on the computer, its path, its SHA-1, its maker's name and version, and when it was
  compiled (the link time). With the SHA-1 the file can be looked up even when it is gone.
- Which programs were installed.

Read with care:

- **It does not prove that the program ran.** It is an inventory.
- The SHA-1 is of the first 31,457,280 bytes of the file. For a larger file it is not the file's SHA-1.
- The key's last write is when Windows last wrote the entry, not when the file came.

## Where it comes from

<!-- targets: windows:registry.amcache; windows:windows_old.amcache -->
| On the computer | In a pounce collection | Profiles |
|---|---|---|
| `C:\Windows\AppCompat\Programs\Amcache.hve` | `02_Registry/Amcache.hve` | quick, standard, full |
| `C:\Windows.old\Windows\AppCompat\Programs\Amcache.hve` | `10_WindowsOld/Registry/Amcache.hve` | standard, full |
<!-- /targets -->

## On the timeline

`source.artifact` is `registry_hive`.

| `registry.event_type` | What it is | Times (`time.field`) |
|---|---|---|
| `amcache_file` | a program file | the key's last write; `amcache link time`; before Windows 10 also the file's modification and creation time |
| `amcache_program` | an installed program | the key's last write; `amcache program installation time` in older hives |

## Example

<!-- example: reg -->
```sh
jq -r 'select(.registry.event_type? == "amcache_file" and .time.field == "key last-write time")
  | [.time.value, .registry.parsed.sha1, .registry.parsed.path] | join("  ")
  ' out/timeline.jsonl | tail -5
```

```text
2019-12-16T21:04:21.8194282Z  b81bdbecf5fa2880b3c3f9af11bd4f9fe691209c  c:\program files (x86)\mozilla firefox\updater.exe
2019-12-16T21:04:24.0855270Z  9bec0c7ac3c1a29f21c738397093840ea06be928  c:\program files (x86)\mozilla maintenance service\maintenanceservice.exe
2019-12-16T21:04:24.0855270Z  48cc9c952ca3fcb3f45459b506371cbede741923  c:\program files (x86)\mozilla maintenance service\uninstall.exe
2019-12-16T21:05:59.8668841Z  d932604ab8e9debe475415851fd26929a0c0dcd1  c:\users\john doe\downloads\putty.exe
2019-12-17T05:30:28.2416496Z  75c5a97f521f760e32a4a9639a653eed862e9c61  c:\windows\system32\svchost.exe
```

More: [registry-artifacts.md](../registry-artifacts.md).
