# Quick start on Linux

From nothing to a timeline of one Linux computer: download, collect, check, parse, read. It takes a few minutes.

You need `sudo` on the computer to examine, and [jq](https://jqlang.org/) where you read the timeline. In a real case these are two
computers: **collect** on the one to examine, and do the rest on your own. To try it, use one for both.

The outputs below are from a small Ubuntu container called `web01`. On a real computer you get far more events.

## Before you start

- **A collection is evidence and private.** It can hold command lines with passwords, web cookies, mail and names. pounce leaves out the contents
  of private keys, cloud tokens and password files unless you ask for them, and lists that they exist. Treat the collection and the timeline like the
  computer itself.
- **Do not share a collection that pounce 0.2.0 made** before you have looked into it. That version could store private keys that it should have left out;
  0.3.0 leaves them out.
- The programs are not signed. Compare the hash, as shown below.

## 1. Download

The [releases page](https://github.com/IAmForeverAloneToo/Forensicat/releases) has `pounce`, the collector, and `forensicat`, the parser. For a computer with an
ARM processor take the packages with `aarch64` in place of `x86_64`.

```sh
version=0.3.0
packages=https://github.com/IAmForeverAloneToo/Forensicat/releases/download/v$version
for program in pounce forensicat; do
  curl -fsSLO "$packages/$program-$version-linux-x86_64.tar.gz"
  curl -fsSLO "$packages/$program-$version-linux-x86_64.tar.gz.sha256"
done
sha256sum -c *.sha256
```

```text
forensicat-0.3.0-linux-x86_64.tar.gz: OK
pounce-0.3.0-linux-x86_64.tar.gz: OK
```

Unpack them. Each is one program with its documents, and needs nothing installed.

```sh
tar xzf pounce-$version-linux-x86_64.tar.gz
tar xzf forensicat-$version-linux-x86_64.tar.gz
```

## 2. Collect

On the computer to examine. `--out` is where the collection goes: best a USB drive or another disk, because what is written overwrites free
space, where deleted files may still be.

```sh
sudo ./pounce-$version-linux-x86_64/pounce --profile quick --case IR-123 --operator analyst1 --out evidence
```

<!-- output: shape -->
```text
run      pounce_web01_20261225T205540Z
pid      18
status   /home/analyst/evidence/pounce_web01_20261225T205540Z.status.json
log      /home/analyst/evidence/pounce_web01_20261225T205540Z.log
state    Running
```

`quick` is the smallest of three profiles. `standard` is the default and right for most cases; `full` takes everything, memory too.
[pounce-linux.md](pounce-linux.md) has all options.

pounce works on in the background, so that a lost connection does not stop it. Ask how far it is, until `exit_code` is a number:

<!-- until: "exit_code": \d -->
```sh
sudo ./pounce-$version-linux-x86_64/pounce status evidence | grep '"state"\|"files_\|"manifest_sha256"\|"exit_code"'
```

<!-- output: shape -->
```text
  "state": "complete_with_problems",
  "files_stored": 210,
  "files_partial": 0,
  "files_failed": 0,
  "manifest_sha256": "ada62fe84c3f3597bb5226cc681fa4ab70a6f95cb9c0ca2ed5b3e08f4da2b8a0",
  "exit_code": 3,
```

`exit_code` 0 means that everything was read. 3 is common and no failure: the collection is good, but something could not be read, here some processes
that the container hides. The log and the report name each. 1 and 2 are failures.

Write down `manifest_sha256`. With it you can show later that the collection is still the same.

## 3. Take it to your own computer

The collection is the files whose names begin with `pounce_`. Copy all of them. They belong to root, so make them yours:

```sh
sudo chown -R "$USER" evidence
ls evidence
```

<!-- output: shape -->
```text
pounce_web01_20261225T205540Z.log
pounce_web01_20261225T205540Z.manifest.json
pounce_web01_20261225T205540Z.status.json
pounce_web01_20261225T205540Z.tar.zst
```

Check the copy. This compares every file in it with the manifest:

```sh
./forensicat-$version-linux-x86_64/forensicat verify evidence/*.tar.zst > verify.json
```

<!-- output: shape -->
```text
forensicat: evidence/pounce_web01_20261225T205540Z.tar.zst is intact: 8 segment(s), 210 entries, 849988 bytes checked; 0 partial and 0 failed file(s) recorded by the collector
```

`verify.json` has the hash of the manifest again, and what could not be read.

## 4. Make the timeline

`--out` must be a new or an empty folder. Leave room on the disk: the collection is unpacked there while it is read.

```sh
./forensicat-$version-linux-x86_64/forensicat timeline evidence/*.tar.zst --out out
```

<!-- output: shape -->
```text
forensicat: complete: 212 file(s), 3301 event(s), 0 error line(s), 4 warning line(s); 0 file(s) failed or partial
```

Read `out/report.md` first. It says which files were read, which were not, and what went wrong with each.

```sh
sed -n '/^## Coverage/,/total/p' out/report.md
```

<!-- output: shape -->
```text
## Coverage
| Disposition | Files | Events |
|---|---:|---:|
| parsed_with_events | 9 | 3301 |
| parsed_no_events | 5 | 0 |
| partial | 0 | 0 |
| failed | 0 | 0 |
| unsupported | 198 | 0 |
| excluded | 0 | 0 |
| not_run | 0 | 0 |
| **total** | 212 | 3301 |
```

| File in `out` | What it is |
|---|---|
| `report.md` | what was read and what was not |
| `timeline.jsonl` | every event, one per line, sorted by time |
| `timeline.l2t.csv` | the same for a timeline viewer or a spreadsheet, with whole seconds |
| `programs/programs.csv` | one row for each program that ran, with every sign of it |
| `live/processes.jsonl` | what was running, and what the logs say about it |
| `pivots/` | events worth a first look: logins, programs, persistence, network |
| `errors.jsonl` | every problem |

## Look at the timeline

How many events of each kind:

```sh
jq -r '.source.artifact' out/timeline.jsonl | sort | uniq -c | sort -rn
```

<!-- output: list -->
```text
   3104 package_log
    197 live_data
```

The processes that were running, with their start, ID and command line:

```sh
jq -r 'select(.live_data.kind? == "process_started") | .time.value as $time | .live_data.record
  | [$time, .pid, .command_line // .name] | join("  ") | .[:110]' out/timeline.jsonl | head -5
```

<!-- output: list -->
```text
2026-12-25T20:55:39.1900000Z  1  bash /t.sh
2026-12-25T20:55:40.7300000Z  16  sudo ./pounce-0.3.0-linux-x86_64/pounce --profile quick --case IR-123 --oper
2026-12-25T20:55:40.7400000Z  17  ./pounce-0.3.0-linux-x86_64/pounce --profile quick --case IR-123 --operator
2026-12-25T20:55:40.7500000Z  18  /home/analyst/pounce-0.3.0-linux-x86_64/pounce --profile quick --case IR-123
```

The last events, whatever they come from. The CSV has a short text for each; in the JSON, events without a time come last, so they are not in the way
here:

```sh
tail -n 5 out/timeline.l2t.csv | cut -d, -f1,2,10
```

<!-- output: list -->
```text
12/25/2026,20:55:40,Live software: name: tar version: 1.35+dfsg-3ubuntu0.5 key: tar:amd64
12/25/2026,20:55:40,Live software: name: ubuntu-keyring version: 2023.11.28.1 key: ubuntu-keyring...
12/25/2026,20:55:40,Live software: name: unminimize version: 0.2.1 key: unminimize:amd64
12/25/2026,20:55:40,Live software: name: util-linux version: 2.39.3-9ubuntu6.7 key: util-linux:amd64
12/25/2026,20:55:40,Live software: name: zlib1g version: 1:1.3.dfsg-3.1ubuntu2.3 key: zlib1g:amd64
```

Next:

- [artifacts](artifacts/README.md): what each kind of evidence tells you, with a command for each.
- [forensicat.md](forensicat.md): all options and outputs of the parser, disk images and [Sigma rules](sigma.md) too.
- [pounce.md](pounce.md) and [pounce-linux.md](pounce-linux.md): settings for a team, collections in parts, encryption, memory, sending to cloud
  storage. **Uploads were tested only with stand-ins for the cloud services**, so try yours before you depend on it.

## Clean up

On the computer that was examined, once you have the copy and have checked it. The first command deletes the collection, the second pounce:

```sh
sudo ./pounce-$version-linux-x86_64/pounce cleanup evidence/*.status.json --output
sudo ./pounce-$version-linux-x86_64/pounce cleanup --tools
```

<!-- output: shape -->
```text
pounce_web01_20261225T205540Z
evidence/pounce_web01_20261225T205540Z.tar.zst removed
evidence/pounce_web01_20261225T205540Z.manifest.json removed
evidence/pounce_web01_20261225T205540Z.log removed
evidence/pounce_web01_20261225T205540Z.status.json removed
nothing of the run is left but this line
no run in /home/analyst/pounce-0.3.0-linux-x86_64 left anything
/home/analyst/pounce-0.3.0-linux-x86_64/pounce removed
```

The folder `evidence` belongs to root until you change that (step 3). If it still does, name the status file in full, because your shell
cannot look into the folder.
