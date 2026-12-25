# What each artifact tells you

One page for each kind of evidence Forensicat reads: what it says and does not say, where it lies on the computer and in
a pounce collection, which events it gives, and a command that takes them out of the timeline.

## Which page to open

**Did a program run?**

| Page | In short |
|---|---|
| [Prefetch](prefetch.md) | ran, how often, the last eight times |
| [BAM](bam.md) | the last run, by user |
| [UserAssist](userassist.md) | started from the desktop, by user |
| [PCA](pca.md) | the last launch, Windows 11 |
| [SRUM](srum.md) | network and processor use by hour |
| [Windows Timeline](windows-timeline.md) | what a user did, in which program |
| [EventTranscript](event-transcript.md) | Windows' diagnostic events, seldom there |
| [Error reports](error-reports.md) | crashed or hung |
| [Camera, microphone, location](app-permissions.md) | who used them, and when |
| [ShimCache](shimcache.md) | the file was there; no proof that it ran |
| [Amcache](amcache.md) | the file was there, with its SHA-1; no proof that it ran |

`programs/programs.csv` puts the signs of all sources together, one row for each program ([programs.md](../programs.md)).

**What did the user open?**

| Page | In short |
|---|---|
| [Shortcuts](lnk.md) | files that were opened |
| [Jump lists](jump-lists.md) | the same, by program |
| [Shellbags](shellbags.md) | folders that were opened |
| [Recycle Bin](recycle-bin.md) | files that were deleted |
| [WebCache](webcache.md) | Internet Explorer, old Edge, and local files opened in Explorer |
| [Notepad](notepad.md) | text in open tabs, also never saved |
| [Notifications](push-notifications.md) | messages shown to the user |
| [Recall](recall.md) | what was on the screen; only unencrypted |
| [Outlook](outlook.md) | mail and appointments |

**What did the browser do?** Chrome, Edge, Brave, Vivaldi, Opera, Chromium and Firefox

| Page | In short |
|---|---|
| [History and downloads](browser-history.md) | pages visited, files downloaded |
| [Sessions](browser-sessions.md) | open and closed tabs |
| [Address bar](browser-address-bar.md) | what was typed there |
| [Forms](browser-form-data.md) | what was typed into pages |
| [Bookmarks](browser-bookmarks.md) | pages that were saved, Edge's collections |
| [Logins](browser-logins.md) | saved logins, never the password |
| [Cookies](browser-cookies.md) | sites the browser had contact with |
| [Extensions](browser-extensions.md) | what was added to the browser |
| [Preferences](browser-preferences.md) | what sites were allowed, history cleared |
| [Cache](browser-cache.md) | every address loaded |
| [Icons and media](browser-icons-media.md) | page icons, video and sound |

**What happened to files?**

| Page | In short |
|---|---|
| [`$MFT`](mft.md) | every file and its times |
| [Change journal](usn.md) | created, written, renamed, deleted |
| [`$LogFile`](logfile.md) | the last changes in detail |
| [Folder indexes](ntfs-index.md) | names a folder no longer lists |

**What did Windows and its programs log?**

| Page | In short |
|---|---|
| [Event logs](event-logs.md) | logons, processes, services, PowerShell |
| [PowerShell history](powershell-history.md) | commands typed, no times |
| [PowerShell transcripts](powershell-transcripts.md) | whole sessions |
| [Defender's detections](defender-detections.md) | threats found |
| [Defender's support logs](defender-logs.md) | threats, and programs that were scanned |
| [Firewall log](firewall-log.md) | connections allowed and dropped |
| [SetupAPI](setupapi.md), [USB devices](usb-devices.md) | devices that were connected |
| [Trace files](etl.md) | ETW traces |
| [Intune](intune-logs.md) | what the management of the computer ran |
| [User Access Logging](user-access-logging.md) | who used a server, up to two years back |

**What starts by itself, and what is set?**

| Page | In short |
|---|---|
| [Autostart keys](autostarts.md) | Run keys and their relatives |
| [Services](services.md) | services and drivers |
| [Scheduled tasks](scheduled-tasks.md) | what runs when |
| [BITS](bits.md) | transfers in the background, finished ones too |
| [Registry](registry.md) | every key with its last write |

**Who controlled the computer from afar?** [AnyDesk](anydesk.md), [TeamViewer](teamviewer.md),
[ScreenConnect](screenconnect.md)

**Linux**

| Page | In short |
|---|---|
| [Logins](linux-logins.md) | `wtmp`, `btmp`, `utmp`, `lastlog` |
| [syslog](syslog.md) | `auth.log`, `secure`, `messages` and others |
| [Journal](journal.md) | the systemd journal |
| [Audit log](audit.md) | what the kernel's rules record |
| [Shell history](shell-history.md) | commands typed |
| [Packages](packages.md) | software installed and removed |

**What was running?** [Live data](live-data.md), from Windows and Linux

## How to run the commands

The pages' commands read `out/timeline.jsonl`, the timeline of a run with `--out out`. They need
[jq](https://jqlang.org/), a small program for Windows and Linux. Each prints a few columns, two spaces apart, and the
first is nearly always the time in UTC.

On Windows, save what stands between the quotes as a file and give jq that, since PowerShell and `cmd` treat quotes in their
own ways:

```powershell
jq -r -f filter.jq out\timeline.jsonl
```

`head` and `tail` are `Select-Object -First 5` and `Select-Object -Last 5` in PowerShell.

The outputs come from public samples, which [samples.md](../samples.md) lists, or from files made for a test where the page
says so. A check runs every command again for each change and compares what it prints with the page.

The table "Where it comes from" on each page shows which of pounce's profiles take a file. `quick` is the smallest, `standard`
is the default, `full` takes everything. A copy made by other means works too: Forensicat mostly goes by a file's content,
and the page says where it needs the name.

## Files that give no events

Forensicat reads some files only to understand others, and lists them in the report:

- `-wal` and `-journal` files beside SQLite databases, and transaction logs beside registry hives and ESE databases
  ([ese-logs.md](../ese-logs.md)): their changes are applied on a copy.
- `etc/localtime`, `etc/timezone` and `etc/passwd` of a Linux system: its time zone and the names of its accounts.
- `collection_metadata.json` and `collection.log` of the collector.

What pounce collects and Forensicat does not read, with the reasons: [unread.md](../unread.md).
