# Quick start on Windows

From nothing to a timeline of one Windows computer: download, collect, check, parse, read.

You need an administrator's PowerShell window on the computer to examine: right-click **Windows PowerShell** in the Start menu and choose **Run
as administrator**. In a real case there are two computers: **collect** on the one to examine, and do the rest on your own. To try it, use one for both.
The commands are for Windows PowerShell, which every Windows has.

The outputs below are from a GitHub test machine with Windows Server 2025.

## Before you start

- **A collection is evidence and private.** It can hold command lines with passwords, web cookies, mail and names, and
  with the registry hives the password hashes of the computer's own accounts (`--skip credential_hives` leaves those out). pounce leaves out the contents
  of private keys, cloud tokens and credential files unless you ask for them, and lists that they exist. Treat the collection and the timeline like the
  computer itself.
- **Do not share a collection that pounce 0.2.0 made** before you have looked into it. That version could store private keys that it should have left out;
  0.3.0 leaves them out.
- The programs are not signed, so Windows may warn when you start one by double-click. Start them from PowerShell, and compare the hash, as shown below.
- The programs were tried on Windows 10, on Windows Server 2022 and 2025 and on Windows 11 on ARM. Nobody has checked them on Windows 11 on x64 yet.

## 1. Download

The [releases page](https://github.com/IAmForeverAloneToo/Forensicat/releases) has `pounce`, the collector, and `forensicat`, the parser.

```powershell
$version = "1.0.0"
$packages = "https://github.com/IAmForeverAloneToo/Forensicat/releases/download/v$version"
foreach ($program in "pounce", "forensicat") {
  $file = "$program-$version-windows-x64.zip"
  Invoke-WebRequest "$packages/$file" -OutFile $file -UseBasicParsing
  Invoke-WebRequest "$packages/$file.sha256" -OutFile "$file.sha256" -UseBasicParsing
  $expected = (Get-Content "$file.sha256").Split(" ")[0]
  "${file}: " + $(if ((Get-FileHash $file).Hash -eq $expected) { "OK" } else { "WRONG HASH, do not use it" })
}
```

```text
pounce-1.0.0-windows-x64.zip: OK
forensicat-1.0.0-windows-x64.zip: OK
```

Unpack them. Each is one program with its documents, and needs nothing installed.

```powershell
Expand-Archive "pounce-$version-windows-x64.zip" .
Expand-Archive "forensicat-$version-windows-x64.zip" .
```

## 2. Collect

On the computer to examine. `--out` is where the collection goes: best a USB drive or another disk, because what is written overwrites free
space, where deleted files may still be.

```powershell
& ".\pounce-$version-windows-x64\pounce.exe" --profile quick --case IR-123 --operator analyst1 --out evidence
```

<!-- output: shape -->
```text
run      pounce_runnervm8z2it_20261225T222601Z
pid      6852
status   D:\a\_temp\quick-start\evidence\pounce_runnervm8z2it_20261225T222601Z.status.json
log      D:\a\_temp\quick-start\evidence\pounce_runnervm8z2it_20261225T222601Z.log
state    Running
```

`quick` is the smallest of three profiles. `standard` is the default and right for most cases; `full` takes everything, a memory image too.
[pounce.md](pounce.md) has all options.

pounce works on in the background, so that a lost connection does not stop it. Ask how far it is, until `exit_code` is a number:

<!-- until: "exit_code": \d -->
```powershell
& ".\pounce-$version-windows-x64\pounce.exe" status evidence |
  Select-String '^  "(state|files_.*|manifest_sha256|exit_code)"' | ForEach-Object Line
```

<!-- output: shape -->
```text
  "state": "complete",
  "files_stored": 571,
  "files_partial": 0,
  "files_failed": 0,
  "manifest_sha256": "15b5fd03d20c02e76d989bfe872e6d6e2ed00344bd7250234a34094d91c9c7f9",
  "exit_code": 0,
```

`exit_code` 0 means that everything was read. 3 is common and no failure: the collection is good, but something could not be read.
The log and the report name each. 1 and 2 are failures.

Write down `manifest_sha256`. With it you can show later that the collection is still the same.

## 3. Take it to your own computer

The collection is the files whose names begin with `pounce_`. Copy all of them. Then check the copy. This compares every file in it with the manifest:

```powershell
$collection = (Get-Item evidence\*.tar.zst).FullName
& ".\forensicat-$version-windows-x64\forensicat.exe" verify $collection > verify.json
```

<!-- output: shape -->
```text
forensicat: D:\a\_temp\quick-start\evidence\pounce_runnervm8z2it_20261225T222601Z.tar.zst is intact: 10 segment(s), 571 entries, 5781921283 bytes checked; 0 partial and 0 failed file(s) recorded by the collector
```

`verify.json` has the hash of the manifest again, and what could not be read.

## 4. Make the timeline

`--out` must be a new or an empty folder. Leave room on the disk, several times the size of the collection: it is unpacked there while it is read. A
virus scanner may take away files it knows as evil while they lie there; the report says which files could not be read.

The quick collection of this test machine has 7.8 million events and took 13 minutes; on others of its kind it took 7 to 21.

```powershell
& ".\forensicat-$version-windows-x64\forensicat.exe" timeline $collection --out out
```

<!-- output: shape -->
```text
forensicat: complete: 573 file(s), 7847593 event(s), 0 error line(s), 1764 warning line(s); 0 file(s) failed or partial
```

Read `out\report.md` first. It says which files were read, which were not, and what went wrong with each. Its first table:

```powershell
Select-String "^\| (\w+|\*\*total\*\*) \| \d+ \| \d+ \|$" out\report.md | Select-Object -First 8 | ForEach-Object Line
```

<!-- output: shape -->
```text
| parsed_with_events | 412 | 7847593 |
| parsed_no_events | 118 | 0 |
| partial | 0 | 0 |
| failed | 0 | 0 |
| unsupported | 41 | 0 |
| excluded | 2 | 0 |
| not_run | 0 | 0 |
| **total** | 573 | 7847593 |
```

| File in `out` | What it is |
|---|---|
| `report.md` | what was read and what was not |
| `timeline.jsonl` | every event, one per line, sorted by time |
| `timeline.l2t.csv` | the same for a timeline viewer, with whole seconds |
| `programs\programs.csv` | one row for each program that ran, with every sign of it |
| `live\processes.jsonl` | what was running, and what the logs say about it |
| `pivots\` | events worth a first look: logins, programs, persistence, network |
| `errors.jsonl` | every problem |

## Look at the timeline

The programs that ran last, and which evidence says so:

```powershell
Import-Csv out\programs\programs.csv -Encoding UTF8 | Where-Object last_run_utc | Sort-Object last_run_utc -Descending |
  Select-Object -First 5 | ForEach-Object { "$($_.last_run_utc)  $($_.program)  $($_.sources)" }
```

<!-- output: list -->
```text
2026-12-25T22:26:01.9178987Z  \a\_temp\quick-start\pounce-1.0.0-windows-x64\pounce.exe  live_process
2026-12-25T22:25:57.2719296Z  \windows\system32\windowspowershell\v1.0\powershell.exe  live_process; security_4688; security_4688_parent; security_event; srum_app_resource_usage
2026-12-25T22:25:57.0571185Z  \hostedtoolcache\windows\python\3.12.10\x64\python.exe  live_process; security_4688; security_4688_parent
2026-12-25T22:25:57.0460415Z  \program files\git\usr\bin\bash.exe  live_process; security_4688; security_4688_parent; security_event
2026-12-25T22:25:57.0306575Z  \program files\git\usr\bin\cygpath.exe  security_4688
```

The last processes that were started and still ran, with their start, ID and command line:

```powershell
Get-Content out\live\processes.jsonl -Encoding UTF8 -Tail 5 | ForEach-Object {
  $row = $_ | ConvertFrom-Json
  "$($row.time.value)  $($row.process.pid)  $($row.process.name)  $($row.process.command_line)"
}
```

<!-- output: list -->
```text
2026-12-25T22:25:57.0460415Z  1304  bash.exe  "C:\Program Files\Git\bin\..\usr\bin\bash.exe" --noprofile --norc -e -o pipefail D:\a\_temp\99ec6c2b-9abe-414b-b9ff-9aeabbd42aee.sh
2026-12-25T22:25:57.0571185Z  5656  python.exe  C:\hostedtoolcache\windows\Python\3.12.10\x64\python.exe -I tools/docs-check/docs_check.py guide docs/quick-start-windows.md D:\a\_temp\quick-start
2026-12-25T22:25:57.2719296Z  2832  powershell.exe  powershell -NoProfile -ExecutionPolicy Bypass -File D:\a\_temp\quick-start.ps1
2026-12-25T22:26:01.8874000Z  6792  pounce.exe  "D:\a\_temp\quick-start\pounce-1.0.0-windows-x64\pounce.exe" --profile quick --case IR-123 --operator analyst1 --out evidence
2026-12-25T22:26:01.9178987Z  6852  pounce.exe  "D:\a\_temp\quick-start\pounce-1.0.0-windows-x64\pounce.exe" --profile quick --case IR-123 --operator analyst1 --out evidence --run-id pounce_runnervm8z2it_20261225T222601Z
```

Every record of the event logs with a word in it, here the first few with `powershell.exe`. Without `,EVT,.*` it looks through all kinds of evidence. In a timeline of this size it takes a few minutes:

```powershell
Select-String ",EVT,.*powershell.exe" out\timeline.l2t.csv -Encoding UTF8 | Select-Object -First 5 |
  ForEach-Object { ($_.Line -split ",")[0, 1, 9] -join "  " }
```

<!-- output: list -->
```text
12/09/2026  21:02:12  [28115 / 0x6dd3] Source Name: Microsoft-Windows-Shell-Core Strings: [Name=Win...
12/09/2026  21:02:12  [28115 / 0x6dd3] Source Name: Microsoft-Windows-Shell-Core Strings: [Name=Win...
12/14/2026  00:04:01  [600 / 0x0258] Source Name: PowerShell Strings: [Registry | Started |  Provid...
12/14/2026  00:04:01  [600 / 0x0258] Source Name: PowerShell Strings: [Alias | Started |  ProviderN...
12/14/2026  00:04:01  [600 / 0x0258] Source Name: PowerShell Strings: [Environment | Started |  Pro...
```

For more than a word, use [jq](https://jqlang.org/): the pages below have a command for each kind of evidence, and
[say how to run them on Windows](artifacts/README.md#how-to-run-the-commands).

Next:

- [artifacts](artifacts/README.md): what each kind of evidence tells you, with a command for each.
- [forensicat.md](forensicat.md): all options and outputs of the parser, disk images and [Sigma rules](sigma.md) too.
- [pounce.md](pounce.md): settings for a team, collections in parts, encryption, memory, sending to cloud
  storage. **Uploads were tested only with stand-ins for the cloud services**, so try yours before you depend on it.

## Clean up

On the computer that was examined, once you have the copy and have checked it. The first command deletes the collection, the second pounce. Windows
deletes a running program only at its next start:

```powershell
& ".\pounce-$version-windows-x64\pounce.exe" cleanup (Get-Item evidence\*.status.json).FullName --output
& ".\pounce-$version-windows-x64\pounce.exe" cleanup --tools
```

<!-- output: shape -->
```text
pounce_runnervm8z2it_20261225T222601Z
D:\a\_temp\quick-start\evidence\pounce_runnervm8z2it_20261225T222601Z.tar.zst removed
D:\a\_temp\quick-start\evidence\pounce_runnervm8z2it_20261225T222601Z.manifest.json removed
D:\a\_temp\quick-start\evidence\pounce_runnervm8z2it_20261225T222601Z.log removed
D:\a\_temp\quick-start\evidence\pounce_runnervm8z2it_20261225T222601Z.status.json removed
nothing of the run is left but this line
no run in D:\a\_temp\quick-start\pounce-1.0.0-windows-x64 left anything
D:\a\_temp\quick-start\pounce-1.0.0-windows-x64\pounce.exe cannot delete itself while it runs: Windows deletes it when it next starts, or delete it by hand now
```
