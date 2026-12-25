# Devices and drivers that were installed: SetupAPI logs

<!-- covers: setupapi -->

Windows writes every installation of a device or driver to `setupapi.dev.log`, and those of components to
`setupapi.setup.log` and others.

## What it tells you

- When a device was connected to this computer **for the first time**, with its hardware ID and, for USB
  drives, the serial number.

Read with care: the log is in local time. Forensicat converts it with the time zone in the `SYSTEM` hive of the
same input. Without that hive the time has the status `local`.

## Where it comes from

<!-- targets: windows:execution.setupapi -->
| On the computer | In a pounce collection | Profiles |
|---|---|---|
| `C:\Windows\INF\setupapi*.log` | `04_Execution/SetupAPI/<name>` | quick, standard, full |
<!-- /targets -->

## On the timeline

`source.artifact` is `setupapi`.

| `kind` | When |
|---|---|
| `section_start`, `section_end` | an installation began and ended; `title` says what of, `exit_status` how it went |
| `boot_session` | the computer started |

## Example

<!-- example: logs -->
```sh
jq -r 'select(.setupapi.kind? == "section_start")
  | select(.setupapi.title | test("USBSTOR"))
  | [.time.value, .setupapi.exit_status, .setupapi.title] | join("  ")
  ' out/timeline.jsonl | tail -4
```

```text
2016-11-23T04:50:30.9380000Z  SUCCESS  Device Install (Hardware initiated) - SWD\WPDBUSENUM\_??_USBSTOR#Disk&Ven_Generic&Prod_Flash_Disk&Rev_8.07#99E2116A&0#{53f56307-b6bf-11d0-94f2-00a0c91efb8b}
```

What the registry says about the same devices: [usb-devices.md](usb-devices.md).

More: [text-logs.md](../text-logs.md).
