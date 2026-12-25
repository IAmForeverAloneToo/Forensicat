# Diagnostic events kept on the computer: EventTranscript

<!-- covers: windows_event_transcript -->

Windows sends diagnostic events to Microsoft. While "View diagnostic data" is on in Settings, it also
keeps them on the computer, in `EventTranscript.db`.

## What it tells you

- How long a program was used, and with how much keyboard and mouse input
  (`Win32kTraceLogging.AppInteractivitySummary`).
- Many other things programs and Windows report about themselves. The whole event is in `payload`.

Read with care: the file is rarely there, because the setting is off unless someone turned it on, and
turning it off clears the data.

## Where it comes from

<!-- targets: windows:execution.eventtranscript -->
| On the computer | In a pounce collection | Profiles |
|---|---|---|
| `C:\ProgramData\Microsoft\Diagnosis\EventTranscript\EventTranscript.db` | `04_Execution/EventTranscript.db` | quick, standard, full |
<!-- /targets -->

## On the timeline

`source.artifact` is `windows_event_transcript` and `kind` is `diagnostic_event`, at the event's own time.
`event_name` says what it is, `logging_binary` which program logged it, and `application` names the program
an interactivity event is about.

## Example

Programs, and for how many milliseconds each was in front:

<!-- example: windb -->
```sh
jq -r '.time.value as $time | .windows_event_transcript | objects
  | select(.event_name == "Win32kTraceLogging.AppInteractivitySummary")
  | [$time, .application.file_name, .payload.data.InFocusDurationMS] | join("  ")
  ' out/timeline.jsonl | head -5
```

```text
2021-08-17T11:28:38.9790996Z  msedge.exe  17516
2021-08-17T11:28:49.3295878Z  msedge.exe  2656
2021-08-17T11:31:07.3571486Z  consent.exe  1531
2021-08-17T11:31:47.9183890Z  consent.exe  1344
2021-08-17T11:31:50.7288356Z  googleupdate.exe  28515
```

More: [windows-app-activity.md](../windows-app-activity.md#eventtranscript).
