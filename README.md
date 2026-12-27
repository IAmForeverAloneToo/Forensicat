# Forensicat

Forensicat helps you find out what happened on a Windows or Linux computer. It is two programs, each one file with nothing to
install:

- **`pounce`** collects. It copies what a computer remembers, such as logs, the registry, browser history and the list of running
  programs, into one file with a hash for everything in it.
- **`forensicat`** reads. It turns a collection, a folder of files or a disk image into one timeline, with a report that says what
  was read, what was not and why. It works offline and changes nothing in its input.

On Linux, with both of them [downloaded](docs/quick-start-linux.md):

```sh
version=1.0.1
sudo ./pounce-$version-linux-x86_64/pounce --profile quick --case IR-123 --operator analyst1 --out evidence
./forensicat-$version-linux-x86_64/forensicat timeline evidence/*.tar.zst --out out
```

## Start here

- **[Quick start on Windows](docs/quick-start-windows.md)**
- **[Quick start on Linux](docs/quick-start-linux.md)**
- [What each artifact tells you](docs/artifacts/README.md): one page for each kind of evidence, with an example

## Download

From the [releases page](https://github.com/IAmForeverAloneToo/Forensicat/releases), each with its SHA-256 beside it:

| For | Collector | Parser |
|---|---|---|
| Windows x64, and Windows 11 on ARM | `pounce-<version>-windows-x64.zip` | `forensicat-<version>-windows-x64.zip` |
| Linux, x86_64 | `pounce-<version>-linux-x86_64.tar.gz` | `forensicat-<version>-linux-x86_64.tar.gz` |
| Linux, ARM | `pounce-<version>-linux-aarch64.tar.gz` | `forensicat-<version>-linux-aarch64.tar.gz` |

Either parser reads both Windows and Linux collections. The programs are not signed.

## What it reads

| | |
|---|---|
| **Programs that ran** | Prefetch, BAM, UserAssist, PCA, SRUM, Windows Timeline, ShimCache, Amcache |
| **What the user opened** | shortcuts, jump lists, shellbags, Recycle Bin, Notepad's tabs, notifications, Outlook |
| **Browsers** | Chrome, Edge, Brave, Vivaldi, Opera, Chromium and Firefox: history, downloads, sessions, forms, extensions, cache |
| **File system** | `$MFT`, change journal, `$LogFile`, folder indexes |
| **Windows logs** | event logs, PowerShell, Defender, firewall, SetupAPI, ETW traces, Intune, User Access Logging |
| **What starts by itself** | autostart keys, services, scheduled tasks, BITS |
| **Remote control** | AnyDesk, TeamViewer, ScreenConnect |
| **Linux** | logins, syslog, systemd journal, audit log, shell history, packages |
| **What was running** | processes, connections, drivers and more, from pounce |

[All of them, with a page for each](docs/artifacts/README.md). Beside the timeline there are tables of
[programs that ran](docs/programs.md) and of [events worth a first look](docs/pivots.md), and you can run your own
[Sigma rules](docs/sigma.md).

## Good to know

- **A collection is private.** It can hold command lines with passwords, cookies and mail, and on Windows
  the password hashes of the computer's own accounts. pounce leaves out the contents of private keys
  and cloud tokens unless you ask for them. **pounce 0.2.0 could store private keys that it should have left out**, so look into a collection it made
  before you share it.
- Sending a collection to Azure, Google or Amazon was tested only with stand-ins, not with the real services.
- The programs were not checked on Windows 11 on x64. [Every system they were run on](docs/release.md#every-system-it-was-run-on);
  [what else was not checked](docs/verification.md#not-verified-or-verified-only-in-ci).

## Documents

**Using it:** [forensicat](docs/forensicat.md) (options, outputs), [pounce](docs/pounce.md),
[pounce on Linux](docs/pounce-linux.md), [upload](docs/upload.md), [disk images](docs/disk-images.md),
[ZIP files](docs/zip-input.md), [CSV and body file](docs/exports.md), [programs that ran](docs/programs.md),
[pivots](docs/pivots.md), [Sigma](docs/sigma.md)

**How each artifact is read and what that was checked against:** [`$MFT`](docs/mft.md), [change journal](docs/usn.md),
[`$LogFile` and folder indexes](docs/ntfs-deep.md), [registry](docs/registry.md) and
[its artifacts](docs/registry-artifacts.md), [Prefetch, shortcuts, jump lists, Recycle Bin](docs/shell-artifacts.md),
[Windows' text logs](docs/text-logs.md), [Defender, remote control, PowerShell, Intune](docs/app-logs.md),
[browser history](docs/browser.md), [the rest of a browser profile](docs/browser-profile.md), [SRUM](docs/srum.md),
[Windows Timeline and notifications](docs/windows-sqlite.md), [WebCache](docs/webcache.md),
[database logs](docs/ese-logs.md), [scheduled tasks and BITS](docs/tasks-bits.md), [ETW traces](docs/etl.md),
[Outlook](docs/pst.md), [User Access Logging](docs/server-access-logs.md),
[EventTranscript, permissions, Recall, Notepad, error reports](docs/windows-app-activity.md),
[Linux logs](docs/linux-logs.md), [systemd journal](docs/journal.md), [live data](docs/live-data.md),
[what is not read](docs/unread.md)

**Formats:** [the collection](docs/collection-format.md), [live data](docs/live-data-format.md)

**How far to trust it:** [what was checked, and how](docs/verification.md), [evidence made to mislead](docs/hostile-input.md),
[samples](docs/samples.md), and why the decoders are what they are: [event logs](docs/decoder-evaluation.md),
[`$MFT` and registry](docs/dependency-proof-mft-registry.md), [change journal](docs/usn-decoder-evaluation.md),
[shortcuts and Prefetch](docs/shell-decoder-evaluation.md)

**Working on it:** [building and testing](docs/building.md), [releases](docs/release.md)

Up to version 0.1.0 Forensicat was called Windows Log Parser, and `forensicat` was `wlp`. The
[notes of 0.2.0](https://github.com/IAmForeverAloneToo/Forensicat/blob/main/release/v0.2.0.md) list every name that changed.

## License

Copyright (C) 2026 IAmForeverAloneToo

Forensicat (`forensicat`, `pounce` and the crate they share) is free software under the
[GNU Affero General Public License, version 3 only](LICENSE) (`AGPL-3.0-only`). It comes without any
warranty. Vendored crates and material from other projects keep their own licenses:
[docs/licensing.md](docs/licensing.md) lists them.
