# Scheduled tasks

<!-- covers: scheduled_task -->

The Task Scheduler starts programs at a time or when something happens. Each task is an XML file; Windows XP and Server
2003 had `.job` files.

## What it tells you

- What each task runs (`commands`), as whom (`run_as`), when (`triggers`), and who registered it.

Read with care:

- **`registered` is what the file says.** Whoever writes the file chooses the date, and many tasks of Windows
  itself have none or an old one.
- **A trigger's start is not a run.** It is the first moment the task may start. Whether it ran is in the event log
  and in [Prefetch](prefetch.md).
- A task whose file was deleted is missed. The registry has another list of tasks, whose keys are on the
  timeline as keys only.

## Where it comes from

<!-- targets: windows:persistence.tasks; windows:persistence.tasks_syswow64; windows:persistence.tasks_legacy; windows:windows_old.tasks; windows:windows_old.tasks_legacy -->
| On the computer | In a pounce collection | Profiles |
|---|---|---|
| `C:\Windows\System32\Tasks` | `07_Persistence/ScheduledTasks/System32` | quick, standard, full |
| `C:\Windows\SysWOW64\Tasks` | `07_Persistence/ScheduledTasks/SysWOW64` | quick, standard, full |
| `C:\Windows\Tasks` | `07_Persistence/ScheduledTasks/Legacy_Job` | quick, standard, full |
| `C:\Windows.old\Windows\System32\Tasks` | `10_WindowsOld/ScheduledTasks/System32` | standard, full |
| `C:\Windows.old\Windows\Tasks` | `10_WindowsOld/ScheduledTasks/Legacy_Job` | standard, full |
<!-- /targets -->

## On the timeline

`source.artifact` is `scheduled_task`.

| `kind` | When |
|---|---|
| `registered` | the date in the task, which carries the whole task; `missing` when it has none |
| `last_run` | a `.job` file's last run |
| `trigger_start`, `trigger_end` | from when to when a trigger is valid |

## Example

<!-- example: tb -->
```sh
jq -r 'select(.scheduled_task.kind? == "registered")
  | select(.scheduled_task.commands | length > 0)
  | [.time.value // "(no time)", .scheduled_task.uri, .scheduled_task.commands[0]] | join("  ") | .[:110]
  ' out/timeline.jsonl | tail -5
```

```text
(no time)  \Microsoft\XblGameSave\XblGameSaveTask  %windir%\System32\XblGameSaveTask.exe standby
(no time)  \MicrosoftEdgeUpdateTaskMachineCore  C:\Program Files (x86)\Microsoft\EdgeUpdate\MicrosoftEdgeUpdat
(no time)  \MicrosoftEdgeUpdateTaskMachineUA  C:\Program Files (x86)\Microsoft\EdgeUpdate\MicrosoftEdgeUpdate.
(no time)  \OneDrive Reporting Task-S-1-5-21-2212929841-2730996645-2649195864-1000  %localappdata%\Microsoft\O
(no time)  \OneDrive Standalone Update Task-S-1-5-21-2212929841-2730996645-2649195864-1000  %localappdata%\Mic
```

More: [tasks-bits.md](../tasks-bits.md#scheduled-tasks).
