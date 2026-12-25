# Folders a user opened: shellbags

<!-- covers: registry_hive:shellbag_entry -->

Explorer remembers how each folder's window looked. For that it keeps every folder that was opened in the
user's registry.

## What it tells you

- That this user opened a folder, also one that is gone, or was on a USB drive, a network share or in
  a ZIP file.

Read with care:

- The times are the **folder's own** (created, modified, last accessed), as they were when Windows wrote
  the entry. They are not when the user opened it.
- The registry key's last write is a `key_last_write` event. It belongs to all entries of the key together.

## Where it comes from

<!-- targets: windows:registry.usrclass; windows:registry.ntuser; windows:windows_old.user_hives -->
| On the computer | In a pounce collection | Profiles |
|---|---|---|
| `C:\Users\<user>\AppData\Local\Microsoft\Windows\UsrClass.dat` | `02_Registry/Users/<user>/UsrClass.dat` | quick, standard, full |
| `C:\Users\<user>\NTUSER.DAT` | `02_Registry/Users/<user>/NTUSER.DAT` | quick, standard, full |
| `C:\Windows.old\Users\<user>\NTUSER.DAT` | `10_WindowsOld/Registry/Users/<user>/<name>` | standard, full |
| `C:\Windows.old\Users\<user>\AppData\Local\Microsoft\Windows\UsrClass.dat` | `10_WindowsOld/Registry/Users/<user>/<name>` | standard, full |
<!-- /targets -->

## On the timeline

`source.artifact` is `registry_hive` and `registry.event_type` is `shellbag_entry`, one event for each time of the
folder. A drive or a control panel page has no time of its own and gets one event with a `missing` time.

## Example

<!-- example: reg -->
```sh
jq -r 'select(.registry.event_type? == "shellbag_entry" and .time.status == "valid")
  | [.time.value, .time.field, .registry.parsed.path] | join("  ")
  ' out/timeline.jsonl | tail -5
```

```text
2021-08-23T13:05:10.0000000Z  shell item modification time  <Computers and Devices>\<Users property view>\\\wsl$\Ubuntu\projects\CAD316_001\WebCacheV01---f3f0dzu_
2021-08-23T13:07:22.0000000Z  shell item access time  <Computers and Devices>\<Users property view>\\\wsl$\Ubuntu\projects\CAD316_001\History
2021-08-23T13:07:22.0000000Z  shell item creation time  <Computers and Devices>\<Users property view>\\\wsl$\Ubuntu\projects\CAD316_001\History
2021-08-23T13:07:22.0000000Z  shell item modification time  <Computers and Devices>\<Users property view>\\\wsl$\Ubuntu\projects\CAD316_001\History
2021-08-23T13:12:40.0000000Z  shell item access time  <Computers and Devices>\<Users property view>\\\wsl$\Ubuntu\projects\CAD316_001\WebCacheV01---f3f0dzu_
```

More: [registry-artifacts.md](../registry-artifacts.md).
