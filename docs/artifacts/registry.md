# The Windows registry

<!-- covers: registry_hive:key_last_write -->

The registry holds the settings of Windows, its programs and its users, in files called hives: `SYSTEM`, `SOFTWARE`,
`SAM` and `SECURITY` for the computer, `NTUSER.DAT` and `UsrClass.dat` for each user.

## What it tells you

- Every key with the time it was last written, and all its values.
- From some keys much more. They have pages of their own: [shimcache.md](shimcache.md), [amcache.md](amcache.md),
  [bam.md](bam.md), [userassist.md](userassist.md), [shellbags.md](shellbags.md), [usb-devices.md](usb-devices.md),
  [autostarts.md](autostarts.md), [services.md](services.md) and [app-permissions.md](app-permissions.md).

Read with care:

- The time belongs to the **key**, not to one value. It says that something in the key changed then, not what.
- When Windows runs, the newest changes are in transaction logs beside the hive (`.LOG1`, `.LOG2`). Forensicat
  applies them in memory. `locator.image` is `recovered` for a hive read that way.

## Where it comes from

<!-- targets: windows:credential_hives.system; windows:registry.software; windows:credential_hives.sam; windows:credential_hives.security; windows:registry.default; windows:registry.ntuser; windows:registry.usrclass; windows:registry.uwp_app_hives; windows:windows_old.hives; windows:windows_old.user_hives -->
| On the computer | In a pounce collection | Profiles |
|---|---|---|
| `C:\Windows\System32\config\SYSTEM` | `02_Registry/SYSTEM` | quick, standard, full |
| `C:\Windows\System32\config\SOFTWARE` | `02_Registry/SOFTWARE` | quick, standard, full |
| `C:\Windows\System32\config\SAM` | `02_Registry/SAM` | quick, standard, full |
| `C:\Windows\System32\config\SECURITY` | `02_Registry/SECURITY` | quick, standard, full |
| `C:\Windows\System32\config\DEFAULT` | `02_Registry/DEFAULT` | quick, standard, full |
| `C:\Users\<user>\NTUSER.DAT` | `02_Registry/Users/<user>/NTUSER.DAT` | quick, standard, full |
| `C:\Users\<user>\AppData\Local\Microsoft\Windows\UsrClass.dat` | `02_Registry/Users/<user>/UsrClass.dat` | quick, standard, full |
| `C:\Users\<user>\AppData\Local\Packages\*\SystemAppData\Helium\{*.dat,*.dat.LOG,*.dat.LOG?}` | `02_Registry/Users/<user>/UWP_AppHives/<folder>/<name>` | quick, standard, full |
| `C:\Windows.old\Windows\System32\config\{SYSTEM,SOFTWARE,SAM,SECURITY,DEFAULT}` | `10_WindowsOld/Registry/<name>` | standard, full |
| `C:\Windows.old\Users\<user>\NTUSER.DAT` | `10_WindowsOld/Registry/Users/<user>/<name>` | standard, full |
| `C:\Windows.old\Users\<user>\AppData\Local\Microsoft\Windows\UsrClass.dat` | `10_WindowsOld/Registry/Users/<user>/<name>` | standard, full |
<!-- /targets -->

pounce takes the transaction logs with each hive. Forensicat recognises hives by their content, whatever they are
called.

## On the timeline

`source.artifact` is `registry_hive` and `registry.event_type` is `key_last_write`. `registry.values` has the values.

## Example

The last keys written under `CurrentVersion` in the sample hives:

<!-- example: reg2 -->
```sh
jq -r 'select(.registry.event_type? == "key_last_write")
  | select(.registry.key_path | test("CurrentVersion"))
  | [.time.value, .registry.hive_file_name, .registry.key_path] | join("  ") | .[:120]
  ' out/timeline.jsonl | tail -4
```

```text
2019-02-13T21:01:29.7422803Z  \??\C:\Users\tony\ntuser.dat  Software\Microsoft\Windows NT\CurrentVersion\BackgroundModel
2019-02-13T21:01:30.1329075Z  \??\C:\Users\tony\ntuser.dat  Software\Microsoft\Windows NT\CurrentVersion\Devices
2019-02-13T21:01:30.1329075Z  \??\C:\Users\tony\ntuser.dat  Software\Microsoft\Windows NT\CurrentVersion\PrinterPorts
2019-02-13T21:01:30.2423141Z  \??\C:\Users\tony\ntuser.dat  Software\Microsoft\Windows NT\CurrentVersion\Windows
```

## Not read

Deleted keys and values. The logs of Windows XP to 8.0, which have another form, are not applied; the report says so.

More: [registry.md](../registry.md).
