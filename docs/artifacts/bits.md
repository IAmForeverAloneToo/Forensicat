# Transfers in the background: BITS jobs

<!-- covers: bits -->

The Background Intelligent Transfer Service downloads and uploads files for Windows Update, browsers and others. Any
program can use it, malware too: a job survives a restart, and it can start a program when it is done.

## What it tells you

- What was transferred: the address, the file on the computer, the user and the program that made the job.
- A program the job starts at its end (`notify_command`).
- Jobs that are finished and gone (`recovered` is `true`): their data stays in the file until it is overwritten.

Read with care: a recovered job can be years old, and its state is the last one found, not always the last one it had.

## Where it comes from

<!-- targets: windows:execution.bits_db; windows:persistence.bits_qmgr -->
| On the computer | In a pounce collection | Profiles |
|---|---|---|
| `C:\ProgramData\Microsoft\Network\Downloader` | `04_Execution/BITS_DB` | quick, standard, full |
| `C:\ProgramData\Microsoft\Network\Downloader` | `07_Persistence/BITS_qmgr` | quick, standard, full |
<!-- /targets -->

Both rows are the same folder, copied twice. Forensicat reads identical copies once.

## On the timeline

`source.artifact` is `bits`.

| `event` | When |
|---|---|
| `job_created`, `job_completed` | the job was made, and its transfer finished |
| `job_modified` | it was last changed, or bytes were last transferred |
| `job_accessed` | a program last read the job, for example one that lists the queue |
| `file_source_modified` | the file's last change on the server; it says nothing about the transfer |
| `job`, `file` | a job or a file without a time |

## Example

<!-- example: tb -->
```sh
jq -r 'select(.bits.event? == "job_created" and .bits.name)
  | [.time.value, .bits.name, .bits.recovered, .bits.urls[0]] | join("  ") | .[:120]
  ' out/timeline.jsonl | tail -5
```

```text
2025-12-29T16:20:37.5876607Z  Failed Download - 500 Error  false  http://httpbin.org/status/500
2025-12-29T16:20:43.6933725Z  Failed Download - Access Denied  false  http://httpbin.org/bytes/1024
2025-12-29T16:20:45.7638540Z  CallbackDownload_20251229_162045  false  http://httpbin.org/bytes/2048
2025-12-29T16:20:45.8788868Z  CallbackUpload_20251229_162045  false  http://10.0.2.2:8080/callback_test.txt
2025-12-29T16:20:45.9992203Z  CallbackMulti_20251229_162045  false  http://httpbin.org/bytes/1024
```

More: [tasks-bits.md](../tasks-bits.md#bits-jobs).
