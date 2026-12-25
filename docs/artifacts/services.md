# Services and drivers

<!-- covers: registry_hive:service -->

Each service and driver has a key in the `SYSTEM` hive that says what it runs, when, and as whom.

## What it tells you

- Which services are installed, their program (`image_path`, and `service_dll` for one inside `svchost.exe`), when they
  start and under which account.

Read with care: the time is the last write of the service's key. That can be its installation or any later
change. The event log has the installation itself (System, 7045).

## Where it comes from

<!-- targets: windows:credential_hives.system; windows:windows_old.hives -->
| On the computer | In a pounce collection | Profiles |
|---|---|---|
| `C:\Windows\System32\config\SYSTEM` | `02_Registry/SYSTEM` | quick, standard, full |
| `C:\Windows.old\Windows\System32\config\{SYSTEM,SOFTWARE,SAM,SECURITY,DEFAULT}` | `10_WindowsOld/Registry/<name>` | standard, full |
<!-- /targets -->

The key is `ControlSet...\Services\<name>`.

## On the timeline

`source.artifact` is `registry_hive` and `registry.event_type` is `service`.

## Example

Services that start with Windows (`auto start`), the last ones changed:

<!-- example: reg -->
```sh
jq -r 'select(.registry.event_type? == "service" and .registry.parsed.start_type == 2)
  | [.time.value, .registry.parsed.name, .registry.parsed.image_path] | join("  ")
  ' out/timeline.jsonl | uniq | tail -5
```

```text
2012-04-04T11:47:06.6718750Z  PEAUTH  system32\drivers\peauth.sys
2012-04-04T11:47:06.6718750Z  rspndr  system32\DRIVERS\rspndr.sys
2012-04-04T11:47:06.6718750Z  secdrv
2012-04-04T11:47:06.6875000Z  tcpipreg  System32\drivers\tcpipreg.sys
2012-04-04T11:47:06.6875000Z  VMMEMCTL  \??\C:\Program Files\VMware\VMware Tools\Drivers\memctl\vmmemctl.sys
```

Which services were running is in the [live data](live-data.md).

More: [registry-artifacts.md](../registry-artifacts.md#services).
