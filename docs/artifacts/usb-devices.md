# USB devices that were connected

<!-- covers: registry_hive:usb_device -->

The `SYSTEM` hive has a key for each USB device that was ever connected, by maker, product and serial number.

## What it tells you

- Which devices were connected, with name and serial number.
- On Windows 7 and later when it was first installed, last connected and last removed.

Read with care: not every device has all of these times. The key's last write alone does not say what was done
with the device.

## Where it comes from

<!-- targets: windows:credential_hives.system; windows:windows_old.hives -->
| On the computer | In a pounce collection | Profiles |
|---|---|---|
| `C:\Windows\System32\config\SYSTEM` | `02_Registry/SYSTEM` | quick, standard, full |
| `C:\Windows.old\Windows\System32\config\{SYSTEM,SOFTWARE,SAM,SECURITY,DEFAULT}` | `10_WindowsOld/Registry/<name>` | standard, full |
<!-- /targets -->

The keys are `ControlSet...\Enum\USBSTOR` (drives) and `ControlSet...\Enum\USB` (all devices).

## On the timeline

`source.artifact` is `registry_hive` and `registry.event_type` is `usb_device`. `time.field` says which time it is:
`device first install date`, `device install date`, `device last arrival date`, `device last removal date` or
`key last-write time`.

## Example

<!-- example: reg -->
```sh
jq -r 'select(.registry.event_type? == "usb_device" and .registry.parsed.bus == "usbstor")
  | [.time.value, .time.field, .registry.parsed.friendly_name, .registry.parsed.instance]
  | join("  ")' out/timeline.jsonl | uniq | tail -4
```

```text
2011-04-01T04:52:38.6860000Z  device install date  HP v100w USB Device  AA951D0000007252&0
2011-04-01T04:52:38.6860000Z  device first install date  HP v100w USB Device  AA951D0000007252&0
2012-04-03T21:17:56.8965398Z  key last-write time  HP v100w USB Device  AA951D0000007252&0
2012-04-07T10:31:37.6408714Z  key last-write time  HP v100w USB Device  AA951D0000007252&0
```

The first connection is also in the [SetupAPI log](setupapi.md), and files that were opened from the drive are
in [shortcuts](lnk.md) and [shellbags](shellbags.md).

More: [registry-artifacts.md](../registry-artifacts.md).
