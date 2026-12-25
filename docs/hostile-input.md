# Input made to break or mislead the programs

forensicat reads files that an attacker may have written, and pounce runs on a
machine that an attacker may control. This page says what both do about it, how
that is tested, and what is not covered.

## What the parser does

- **A damaged or invented file costs that file, not the run.** Each problem goes
  to `errors.jsonl` with its place. If a decoder panics, that is caught, recorded
  as `forensicat.decoder_panic`, and the other files are read. The run ends with 3, not 2.
- **Sizes are bounded.** A length field is never trusted for an allocation,
  compressed data is given up past a limit, and structures that point at each
  other are followed once. Events are sorted on disk, not in memory.
- **Nothing in the input chooses where something is written.** Names from a
  collection or a ZIP are refused when they lead elsewhere (`..`, absolute paths,
  a drive, on Windows also device names such as `NUL`), and links are not
  followed out of the input.
- **Evidence stays text.** File names and values can hold anything, and
  `report.md` is made to be opened in a viewer. There they can make no link, no
  picture, no HTML, no heading and no new table row, and marks that turn the
  direction of text around are written out (`(U+202E)`). In the CSV files a value
  that a spreadsheet would run as a formula is made text. `timeline.jsonl` and
  `manifest.json` have every value as it is.
- **It never goes to the network and runs nothing.**

What the collector does is in
[pounce.md](pounce.md#on-a-host-that-may-not-be-trusted), and what it leaves out
of secrets in [Secrets](pounce.md#secrets).

## Random input, each night

`fuzz/` gives random changes of real files to every reader, with
[cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) and libFuzzer, which keeps
the inputs that reach new code and changes those further.

- **The parser**: 82 kinds of input, from event logs to disk images and
  collections. Each input is written to a folder and goes through the whole of
  `forensicat timeline`, up to the check of what was written, so that the sorting,
  the exports, the report and the table of programs are tested with it.
- **pounce and the shared library**: 20 parsers of what a host, a disk or a server
  gives them: NTFS volumes, version resources, `/proc`, package databases,
  container settings, upload links and answers, manifests, tar archives.

A find is an input that makes a program panic, end with anything but 0 or 3, use
over 2 GiB or take over 20 seconds. Forensicat's own arithmetic is checked for
overflow in these builds, although it wraps in a release.

`fuzz.yml` runs this every night for ten minutes a reader and goes on from what
the nights before learnt. A find fails the run and is kept as an artifact.

### From a find to a test

```sh
fuzz/build.sh                                                   # needs cargo-fuzz 0.13.2
P=fuzz/target/x86_64-unknown-linux-gnu/release
python3 -I fuzz/seeds.py <samples> <corpus> --pounce target/release/pounce <reader>
fuzz/run.sh $P <corpus> <finds> 120 <reader>
```

What the real program makes of the find, and a smaller input that does the same:

```sh
python3 -I fuzz/try.py target/release/forensicat <work folder> <reader> <find>
FUZZ_READER=<reader> $P/parser -minimize_crash=1 -max_total_time=60 <find>
```

The smallest input goes to `tests/fixtures/hostile/<reader>/<what it is>`, and
`tests/hostile.rs` gives it to forensicat on every change, on Linux and Windows.
A find in pounce becomes a case in the unit test of that parser. `readers.json`
says for each reader which files an input becomes and what it starts from. A new
reader needs an entry there.

## The review for 0.3

Both programs were read for this release with the question what someone could do
with a file or a host they control. Found and fixed:

| Program | What | In 0.2.0 |
|---|---|---|
| pounce | A private key that was only in a database's `-wal`, `-shm` or `-journal` file was collected with its contents, although the database itself is looked through for keys | yes |
| pounce | Private keys in the Recycle Bin and in Notepad's unsaved tabs were collected with their contents | yes |
| pounce, Windows | `SystemRoot` and the like were taken from the environment, which the user who starts pounce can set | yes |
| pounce, Windows | A DLL placed beside `pounce.exe` was loaded (`iphlpapi.dll`, `propsys.dll`) | yes |
| pounce, Windows | In a folder that others can read, others could read the collection | yes |
| pounce | In a shared output folder, a link or folder placed there beforehand could lead writes elsewhere | yes |
| forensicat | A file name in the evidence could put links, remote pictures or made-up text into `report.md` | yes |
| forensicat | A zero character in a program's path stopped the whole run with exit 2 (found by the random input) | no, new since |
| forensicat, Windows | A device name such as `NUL` in a collection was opened as the device | yes |

The random input also found three sums that could overflow, which has no effect in
a release build.

## Not covered

- **Volume.** A ZIP or a collection can unpack to far more than its size. Only the
  free space of the output's disk limits that, so read input you don't trust on a
  disk that may fill up.
- **The libraries.** Decoders by others are fuzzed as part of the readers, but were
  not reviewed line by line.
- **Windows' own interfaces.** What pounce asks of Windows (WMI, services, sockets)
  can't be fuzzed this way. Its use of them was reviewed.
- **A lying host.** A collection says what the host showed. Its hashes prove that
  nothing changed after pounce read it, not that it was true.
