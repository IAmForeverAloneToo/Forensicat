# What Forensicat does not read of a collection

pounce collects more than forensicat puts on the timeline. Every file of a
collection is in `manifest.json` and `report.md` either way: read, or
`unsupported` with a reason. A file that no reader takes gets the reason of the
target it was collected for:

```text
not read: it is a setting, a script or a list without times of its own, to be read as it is; ...
```

The reasons are in one list,
[`crates/pounce/targets/unread.yaml`](../crates/pounce/targets/unread.yaml). It
has every target of both of pounce's lists (`windows.yaml` and `linux.yaml`)
exactly once: under `read` when there is a reader for all that the target takes,
and otherwise under the reason for the rest. A test
(`every_target_is_read_or_has_a_reason`) fails when a target is missing, so a new
one can't be added without saying whether it is read.

The reasons, in short:

| What | Why it is not read |
|---|---|
| Output of commands | For a person to read. It has no times of events, and what matters most of it is in the live data lists and the registry, which are read |
| File listings | To be searched or opened in a spreadsheet; on the timeline they would drown what happened |
| Memory, page files, crash dumps | Forensicat does not analyse memory. Use a tool such as Volatility |
| `$Boot`, `$UsnJrnl:$Max` | They say how the volume is laid out and hold no events |
| Programs, deleted files, pictures, web pages | Kept to be looked at with other tools |
| Credentials and keys | Forensicat takes no secrets out of files |
| Settings, scripts and lists | They have no times of their own. The times of the files are in the collection's manifest |
| Parts of browser profiles | Those that say nothing about when something happened; see [browser-profile.md](browser-profile.md) |
| Files beside one that is read | Such as Prefetch's `Layout.ini`, or the extra files of an error report |
| Formats without a reader yet | The WMI repository, the search index, shim databases, `RecentFileCache.bcf`, `SchedLgU.txt`, files in Defender's quarantine, the trash of a Linux desktop, and some programs' own logs and databases |

Three limits:

- The reason belongs to the target, not to the one file. Where a target takes
  several kinds of files, it covers all of those that are not read.
- Where all that a target takes has a reader, a file whose content doesn't fit
  keeps the general reason ("not a recognised artifact"). That is worth a look.
- Files of targets that came from your own list (`--targets`) keep the general
  reason as well.
