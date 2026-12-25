# EventTranscript, app permissions, Recall, Notepad tabs and error reports

Five places where Windows 10 and 11 keep what programs did, beside the
[Timeline](windows-sqlite.md), [SRUM](srum.md) and the registry:

| Artifact | File | Collected by [pounce](pounce.md) to |
|---|---|---|
| `windows_event_transcript` | `ProgramData\Microsoft\Diagnosis\EventTranscript\EventTranscript.db` | `04_Execution` |
| `windows_app_permissions` | `ProgramData\Microsoft\Windows\CapabilityAccessManager\CapabilityAccessManager.db` | `04_Execution/CapabilityAccessManager` |
| `windows_recall` | `AppData\Local\CoreAIPlatform.00\UKP\{GUID}\ukg.db` | `05_UserData/<user>/Recall` |
| `windows_notepad` | `AppData\Local\Packages\Microsoft.WindowsNotepad_8wekyb3d8bbwe\LocalState\TabState` and `WindowState` | `05_UserData/<user>/Notepad` |
| `windows_error_report` | `Report.wer` under `ProgramData\Microsoft\Windows\WER` and each user's `AppData\Local\Microsoft\Windows\WER` | `04_Execution/WER` |

App permissions are also in the registry: [below](#app-permissions). The samples are in
[samples.md](samples.md#windows-database-samples).

The first three are SQLite and are recognised by their tables, whatever the file is called. They are
read like the [browser databases](browser.md): the file alone, and with its `-wal` or `-journal`
applied on a copy, `sqlite_view` saying which of the two a row is from.

## EventTranscript

The diagnostic events Windows would send to Microsoft. It keeps them on the computer only while
"View diagnostic data" is on in Settings; turning it off "clears the existing diagnostic data"
([Microsoft](https://learn.microsoft.com/en-us/windows/privacy/diagnostic-data-viewer-overview)). So
the file is rarely there, and rich when it is.

One event per row of `events_persisted`, at its `timestamp` (a FILETIME, UTC): the event's name, the
user's SID, the program that logged it (`logging_binary`), the category Windows gives it (`tags`), and
the whole `payload` as JSON.

`Win32kTraceLogging.AppInteractivitySummary` says how long a program was used, and with how many
seconds of keyboard and mouse input. Its `AppId` names the program, and is taken apart into
`application`: the file's name, its SHA-1 and its program ID, as in Amcache. The pivot
`execution.app_interactivity` lists these.

## App permissions

Which program used the camera, the microphone, the location or another permission, and when.

**In the registry**, for every Windows 10 and 11: under
`Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\<permission>`, in a
user's `NTUSER.DAT` and in the `SOFTWARE` hive, each program has the start and the end of its **last**
use (`LastUsedTimeStart`, `LastUsedTimeStop`, FILETIMEs). Each time is a `registry_hive` event with
`event_type` `app_permission_use`. A program that is not a package has its path as the key's name, with
`#` for `\`; that is turned back. A key without either value, a permission nobody used, gives no
event beyond its key's own last write.

`in_use: true` says that the program had started and not stopped: the start has a value and the
stop is 0.

**In `CapabilityAccessManager.db`**, on newer Windows 11, there is a history:

| Table | `kind` | Column |
|---|---|---|
| `NonPackagedUsageHistory`, `PackagedUsageHistory` | `permission_use_started`, `permission_use_stopped` | `LastUsedTimeStart`, `LastUsedTimeStop` |
| `NonPackagedIdentityRelationship` | `program_last_observed` | `LastObservedTime` |
| `NonPackagedGlobalPromptHistory` | `permission_prompt_shown` | `ShownTime` |

The rows hold numbers for their texts, which are looked up in the tables beside them. A number whose
text is gone is shown as such (`ID 9`). `file_id` is the file's SHA-1 after `0000`, as in Amcache; `sha1`
has it alone. `access_blocked` tells a refused use from a real one.

The pivots `execution.app_permission_registry` and `execution.app_permission_database` list the
starts: the program ran then, and may have started earlier.

## Recall

**Forensicat reads a Recall database only when it is not encrypted**, as in the preview builds of 2024.
Since Recall's release, "Snapshots and any associated information in the vector database are always
encrypted", with keys that the computer's TPM protects
([Microsoft](https://learn.microsoft.com/en-us/windows/client-management/manage-recall)). An
encrypted `ukg.db` is `unsupported`, with that reason.

| Table | `kind` | Column |
|---|---|---|
| `WindowCapture` | `window_event` | `TimeStamp` |
| `AppDwellTime` | `app_dwell_time` | `HourStartTimestamp` |
| `WebDomainDwellTime` | `web_domain_dwell_time` | `HourStartTimestamp` |

Times are milliseconds since 1970. A window event has the window's title, the program, the open
web pages and files, the text read off the picture (`ocr_text`) and the picture's name in Recall's
`ImageStore` (`image`).

An event without a program of its own gets `window_app_path` when its window number has only ever
belonged to one program. Windows reuses these numbers, so with two candidates none is named.

## Notepad tabs

Windows 11's Notepad brings its tabs back after it was closed, and keeps their text for that, also of
notes that were never saved. The format is not documented. The layout is the one
[ogmini](https://github.com/ogmini/Notepad-State-Library) worked out, with one correction: what is
described there as the type of a tab's state file is the length up to its CRC-32, as in a window's file.

| `kind` | File | Content |
|---|---|---|
| `notepad_file_tab` | `TabState\<GUID>.bin` | a tab opened from or saved to a file: `path`, `file_size`, `file_sha256`, `encoding`, `line_endings`, and the text |
| `notepad_unsaved_tab` | the same | a tab without a file: the text |
| `notepad_tab_state` | `TabState\<GUID>.0.bin`, `.1.bin` | the selection and settings, written in turn; the higher `sequence` is the current one |
| `notepad_window` | `WindowState\<GUID>.0.bin`, `.1.bin` | a window's tabs in order, the active one, its place on the screen |

- **Time.** Only a file's tab has one: the file's own time when Notepad last read or wrote it
  (`notepad.file_time`, `type` `Content Modification Time`). The others have a `missing` time and come at the
  end of the timeline.
- **`content` is the text with everything typed since applied to it.** While Notepad is open it adds each
  change to the end of the file. `content_before_changes` is the text before them, `changes` their
  number, and `removed_text` what was deleted, with its position. Letters deleted one after the other
  are joined in reading order.
- **CRC-32.** Every block has one, and all are checked. When one is wrong, the values are given as read,
  `checksum_ok` is false, the file has the error `notepad.checksum`, and no change after it is applied.
- An empty file is `unsupported`: Notepad makes the second state file before it writes to it.

## Error reports

Windows writes a `Report.wer` when a program crashes, hangs or reports a fault itself
([Microsoft](https://learn.microsoft.com/en-us/windows/win32/wer/windows-error-reporting)). A program
that crashed has run, and the report stays when the program is gone.

- `error_report`, at `EventTime`: what happened (`event_type`, `event_name`), the program (`app_name`,
  `app_path`, `target_app_id`), the numbered `signature` values, the modules loaded, and every other line in
  `fields`.
- `error_report_sent`, at `UploadTime`, when the report was sent.

`TargetAppId` names the program as Amcache does, with its SHA-1. The pivot `execution.error_report` lists the
reports that name a program.

## l2tcsv

| Artifact | `source` | `sourcetype` | `type` (MACB) |
|---|---|---|---|
| `windows_event_transcript` | `EventTranscript` | `Windows EventTranscript` | `Recorded Time` (`....`), as in Plaso |
| `windows_app_permissions` | `LOG` | `Windows App Permissions` | `Start Time` (`.A..`), `End Time`, `Last Seen Time`, `Recorded Time` (`....`) |
| `registry_hive`, `app_permission_use` | `REG` | `App Permission Registry Key` | `Start Time` (`.A..`), `End Time` (`....`) |
| `windows_recall` | `LOG` | `Windows Recall` | `Recorded Time` (`....`) |
| `windows_notepad` | `LOG` | `Windows Notepad` | `Content Modification Time` (`M...`) for a file's tab |
| `windows_error_report` | `LOG` | `Windows Error Reporting` | `Recorded Time`, `Sent Time` (`....`) |

Plaso reads only EventTranscript of these.

## Verification

`tools/windb-eval/run.sh` (the `windb` workflow) compares every event, and puts each in a counted category:

- **EventTranscript, Plaso** 20261027: all 2,526 events equal in the time and the 13 values Plaso keeps.
- **App permissions, dissect.target** 3.25.1: all rows of its own sample database and the 4 uses in a public
  `NTUSER.DAT` equal; 127 permissions without a use give no event. On a made-up database with a prompt,
  a refused use and one still going on, all but the row whose path is missing, which dissect leaves empty.
- **Notepad, dissect.target**: 34 of 54 tabs equal in text, removed letters, path, time and SHA-256. The
  others are texts dissect does not get, each for a known reason: it stops at Notepad 11.2504's third
  option (10), takes the cursor's position for the text's length and so finds none when it is at the start
  (8), and does not read changes that follow a flag of 0 (2). `tools/verify_output.py` reads the
  text, the file's details and the CRC-32 of every tab again with its own code.
- **Error reports, dissect.target**: 6 reports equal. dissect keeps one of two values whose names differ
  only in capitals and spaces (`OSVersion`, `OS Version`).
- **Recall, published queries**: no public `ukg.db` was found, so the database is made up, with the tables of a
  [published schema](https://gist.github.com/dfeldman/5a5630d28b8336f403123c071cfdac9e). The queries of
  [TotalRecall](https://github.com/xaitax/TotalRecall) (2024) and of Velociraptor's
  [AllWindowEvents](https://docs.velociraptor.app/exchange/artifacts/pages/windows.system.recall.allwindowevents/)
  and [WindowCaptureEvent](https://docs.velociraptor.app/exchange/artifacts/pages/windows.system.recall.windowcaptureevent/)
  artifacts give the same events, for the file alone and with its log. Plaso cannot check it: its
  `pls_recall` plugin reads a file of PL/SQL Developer.

`tests/windb.rs` reads made-up files on every platform, damaged ones among them; `tests/windb_samples.rs`
the public ones, with exact counts.

## Not verified and not read

- **Recall against a real database.** Everything above rests on the published schema and a made-up file.
- Recall's pictures (`ImageStore`) and its second database, `SemanticTextStore.sidb`.
- `WERInternalMetadata.xml` and the memory dumps beside an error report.
- Notepad's `settings.dat`, a registry hive with its last files and its window's place.
- `CapabilityAccessManager_ConsentStore.txt`, pounce's export of the registry keys that the hives hold.

## References

- Plaso, [`windows_eventtranscript.py`](https://github.com/log2timeline/plaso/blob/34d63daad1beee52006f93de75ff17934700e3af/plaso/parsers/sqlite_plugins/windows_eventtranscript.py)
- dissect.target at `46c4a45c`: [`cam.py`](https://github.com/fox-it/dissect.target/blob/46c4a45c3548df9e6fa87cedf027a55222af6c2d/dissect/target/plugins/os/windows/cam.py),
  [`windowsnotepad.py`](https://github.com/fox-it/dissect.target/blob/46c4a45c3548df9e6fa87cedf027a55222af6c2d/dissect/target/plugins/apps/editor/windowsnotepad.py),
  [`wer.py`](https://github.com/fox-it/dissect.target/blob/46c4a45c3548df9e6fa87cedf027a55222af6c2d/dissect/target/plugins/os/windows/wer.py)
- Velociraptor, [Windows.Registry.CapabilityAccessManager](https://docs.velociraptor.app/exchange/artifacts/pages/windows.registry.capabilityaccessmanager/)
- ogmini, [Notepad-State-Library](https://github.com/ogmini/Notepad-State-Library/blob/ce53f9d66de4551fa78f3cb19df90d7820f08d94/README.md)
