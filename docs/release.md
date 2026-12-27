# Releases

A release has six packages. Each holds one program that needs no installer and nothing else on the
machine (no Visual C++ redistributable, Python, .NET, Docker, WSL or Linux library). Unpack it
anywhere and run the program.

| Package | Program |
|---|---|
| `forensicat-<version>-windows-x64.zip` | `forensicat.exe`, the parser. It needs no admin rights and never uses the network |
| `forensicat-<version>-linux-x86_64.tar.gz` | `forensicat`, the same for Linux on x86_64 |
| `forensicat-<version>-linux-aarch64.tar.gz` | the same for Linux on arm64 |
| `pounce-<version>-windows-x64.zip` | `pounce.exe`, the collector for Windows ([pounce.md](pounce.md)) |
| `pounce-<version>-linux-x86_64.tar.gz` | `pounce`, the collector for Linux on x86_64 ([pounce-linux.md](pounce-linux.md)) |
| `pounce-<version>-linux-aarch64.tar.gz` | the same for Linux on arm64 |

Beside each is its SHA-256 in `<package>.sha256`, in the `sha256sum` format. The two Windows programs
also run on Windows 11 on ARM64, under its x64 emulation. The parser reads the same input and writes
the same output on every system: a Windows collection can be parsed on Linux and the other way round.
For `pounce --parse` ([pounce.md](pounce.md#collect-and-parse)), put the program of the parser's
package beside pounce.

A package holds one folder, named like the package:

| File | What it is |
|---|---|
| `forensicat.exe`, `forensicat`, `pounce.exe` or `pounce` | the program; the only executable in the package |
| `README.md`, `docs/*.md`, `docs/artifacts/*.md` | quick starts, what each artifact tells you, usage, output formats, verification and limits of both programs (this file is `docs/release.md`) |
| `LICENSE` | Forensicat's own license, AGPL-3.0-only (see [licensing.md](licensing.md)) |
| `THIRD-PARTY-LICENSES.txt` | license expression and license, notice and copyright files of every Rust crate linked into this program, the notices of the C code in it (SQLite, public domain, in the parser; musl, MIT, in both programs for Linux), and those of tables and paths taken from other projects |
| `BUILD-INFO.txt` | commit, workflow run, runner image, `rustc -vV`, and the SHA-256 of the program |
| `SHA256SUMS.txt` | SHA-256 of every other file in the folder |

## Where they come from

GitHub Actions builds them; nothing is built by hand, and nothing is built for the release: it ships the
programs that the checks of its commit built and tested.

1. **The programs.** Each is built once per run, tested, and kept with its `BUILD-INFO.txt` as a
   workflow artifact, only when every test in its job has passed:
   - `forensicat.exe` by the `windows-build` job of `ci.yml`, natively on GitHub's `windows-2025` image
     (`cargo build --locked --release`, target `x86_64-pc-windows-msvc`, C runtime linked statically by
     `.cargo/config.toml`). Its import table must list only Windows system DLLs and no networking DLL
     (`tools/check_pe_imports.py --no-network`).
   - `pounce.exe` by `collector.yml`, the same way.
   - `pounce` and `forensicat` for Linux by `linux-collector.yml`, on an x86_64 and an arm64 machine,
     linked statically. There this `forensicat` reads the pinned EVTX and `$MFT` samples, checked by
     `tools/verify_output.py`, and collections. The other sample checks, in `ci.yml`, run on x86_64
     with a build that uses the system's C library.
     It uses the memory allocator mimalloc, because with musl's own the parser took 2 to 3.6 times as
     long on the pinned samples (four processors, 2026-12-24); the outputs were the same.
2. **The packages.** `tools/third_party_licenses.py` writes `THIRD-PARTY-LICENSES.txt` from
   `cargo metadata` for the program and its platform; it fails on any license outside a permissive set,
   and on a crate with no license text. `tools/package_release.py` builds the package. Entries are
   sorted and carry the commit's time, so the same inputs give the same bytes; every package is built
   twice and compared. `ci.yml` packages the parser on every run, as the workflow artifact
   **`forensicat-windows-x64-release`** (90 days); `release.yml` packages `pounce`, and the parser for Linux.
3. **The release.** `.github/workflows/release.yml` publishes a GitHub release of `main`'s latest
   commit, marked as a pre-release when the version is below 1.0 or has a suffix. Start it by merging a release request, `release/<tag>.json`, to `main`, or from the Actions
   tab ("Run workflow" on `main`, with the tag). In this order, it
   - checks that the tag matches the version of every crate, that `release/<tag>.md` has the notes, and
     that neither the tag nor the release exists yet;
   - waits until **every** workflow that runs on `main` has finished on that commit, and stops unless
     every job of every one passed (`scripts/ci/release_gate.py` reads the list from
     `.github/workflows`, so a new check counts from the day it is added; a skipped or cancelled job is
     not a pass);
   - packages the programs those runs built, and compares the tree and the SHA-256 in each
     `BUILD-INFO.txt` with what is being released;
   - runs the packages on clean machines (below);
   - creates the tag and the release, with the notes, the SHA-256 of every package and program and
     the table of checks, then downloads the files again and compares them.

   On another branch, or with `trial` ticked, it does all of this but publish. A by-hand check on a PC
   is not required before a release.

4. **The quick starts.** They download a published version by its number, and `docs.yml` runs them on
   every change. Change the number in `docs/quick-start-linux.md`, `docs/quick-start-windows.md`,
   `README.md` and the PC check below in the change that makes the release, so that the packages
   carry the right one. Until the release is out, `docs.yml` runs them with packages it makes of the
   same commit, and says so. Start `docs.yml` by hand afterwards: it then uses the published ones.

## How the release is checked

`release.yml` runs the packages as they will be published, on machines that built nothing. Each package
is checked against its `.sha256` file, unpacked by the system's own program (`tar`, `Expand-Archive`)
and every file compared with `SHA256SUMS.txt`. Then `tools/release_smoke.py` has the programs do a
whole job:

| Machine | What runs there |
|---|---|
| Ubuntu 24.04, x86_64 and arm64 | `pounce` collects the machine as root, and makes its timeline in the same run (`--parse`), and collects a new Debian 13 container; both are verified. `forensicat` makes the first one's timeline again, which must be the same |
| Windows Server 2025 and 2022 (x64), Windows 11 (ARM64) | `pounce.exe` collects the machine through a snapshot, has `forensicat.exe` make the timeline in the same run, and verifies it; `forensicat.exe` verifies that collection and the two of the Debian containers, and makes the timelines of those |

The collections use the full profile, without a program for the memory image. Each must be intact for both programs, name the very program
that ran (by SHA-256) and hold what every such machine has; the snapshot must be gone; the timeline must
have live processes and records from files, as many events as its manifest says.

The parser's zip is also checked by the **release-smoke** job of every `ci.yml` run, on the same three
Windows images. It checks out only the test scripts; it builds nothing, and no Rust toolchain is used.
On each:

- The zip matches its `.sha256` file (with Python and with `Get-FileHash`), holds exactly the
  layout above, and every file matches `SHA256SUMS.txt`, before and after Windows' own
  `Expand-Archive` unpacks it.
- `forensicat.exe --version` runs with only `C:\Windows\System32` and `C:\Windows` on `PATH`.
- **Offline.** Windows Firewall blocks all outbound traffic of `forensicat.exe`. A copy of `curl.exe`
  under the same kind of rule is the control: it must fail to reach github.com while the normal
  `curl.exe` succeeds, so the rule is known to be in force.
- **No admin rights.** `forensicat.exe` runs as a newly created standard local user. `whoami /groups`,
  captured in the same process, must show no Administrators membership (or only "deny only") and
  a Medium (non-elevated) integrity level.
- In that offline, non-admin run, `forensicat.exe` reads all pinned public samples (EVTX and `$MFT`)
  and must exit 3 (complete, some sample files are deliberately damaged). `tools/verify_output.py`
  and `tools/verify_pivots.py` check the output independently, and `tools/compare_runs.py`
  requires it to equal the Linux run's output, apart from the documented run metadata.
- It refuses `C:\Windows\System32\winevt\Logs` (exit 64) and writes nothing.
- The PC check below gives the hashes written there.

## Not verified

- **Windows 11 on x64.** GitHub has no Windows 10 or Windows 11 x64 runner image for this
  repository (its x64 Windows images are Windows Server; the Windows 11 Desktop image exists only
  for paid larger runners of organizations). Windows 11 is covered only on ARM64, with both programs
  emulated.
- **Windows 10** has no runner either. It is checked by hand (below).
- **RHEL and SLES as whole machines**, and Linux kernels on arm64
  ([pounce-linux.md](pounce-linux.md#virtual-machines)).
- **Code signing.** The programs are not signed. Windows SmartScreen may warn when one is started from
  Explorer after a download; running it from a PowerShell or Command Prompt window is the
  expected use.

## Every system it was run on

"Whole job" is a collection with the full profile as administrator or root, its check by both programs, and
the timeline of it.

| System | Whole job | Where |
|---|---|---|
| Windows Server 2025 and 2022, x64 | yes | GitHub's machines, for each release |
| Windows 11, ARM64 (x64 programs emulated) | yes | GitHub's machine, for each release |
| Windows 10, x64 | yes | by hand, with 0.3.0. On Windows, 1.0.1 differs from it only in the wording of a few notes |
| **Windows 11, x64** | **no** | nowhere |
| Ubuntu 22.04, 24.04 and 26.04, Debian 12 and 13, CentOS 7, Rocky Linux 8 and 9, AlmaLinux 10, Amazon Linux 2 and 2023, openSUSE Leap 15.6 and 16.1, Fedora 45, x86_64 | yes | virtual machines with the system's own kernel ([pounce-linux.md](pounce-linux.md#virtual-machines)) |
| Ubuntu 24.04, arm64 | yes | GitHub's machine, for each release |
| RHEL 9 and 10, SLES 15 and 16, AlmaLinux 8, Alpine 3.22, x86_64 and arm64 | yes, their files | containers, with another system's kernel |
| **RHEL and SLES with their own kernel** | **no** | their images need a registration |

The image of the physical memory is tested apart from this: on Windows Server 2025
([pounce.md](pounce.md#checks)), and in those of the virtual machines that say so.

## Checked on a Windows 10 PC

In December 2026 version 0.3.0 collected a Windows 10 computer with the full profile and made its timeline in the same run
(`--parse`, without a memory image). Both ended with exit status 0, no file or target was partial or failed, and both programs
found the collection intact.

An earlier run compared the output with that of the other systems. It predates the rename to Forensicat: the program was still called `wlp`.

On 2026-12-10 the 0.1.0 zip from CI run
48477691125 (its log is no longer kept;
zip SHA-256 `4e4d4a65cc8ba75a02000b94a4a9a06007996aabd07373f5eee08269a8ecb433`, built from commit
`c1365b7`) was run by hand with the steps below on a Windows 10 Pro x64 PC, version 10.0.19045
(22H2), as the signed-in user from a normal PowerShell window: the zip hash matched,
`wlp.exe --version` ran, and the PC check exited 0 with `wlp: complete: 1 file(s), 2261
event(s)`; the sample, `timeline.jsonl` (`7d243d8f…`) and `report.md` (`8643d8b2…`, the 0.1.0
value) hashes all matched. That PC's output is byte-for-byte the output of Linux and of the CI
Windows runners for that input. Pre-releases built later were not re-checked on that PC.

## Check it on your own Windows 10 or 11 PC

About five minutes, in PowerShell (no admin window needed). Step 4 needs the internet once, to
fetch a public sample; everything after it can run with the network off.

1. Download `forensicat-1.0.1-windows-x64.zip` and `forensicat-1.0.1-windows-x64.zip.sha256` from the
   [v1.0.1 release](https://github.com/IAmForeverAloneToo/Forensicat/releases/tag/v1.0.1). For a newer
   build, open a green CI run on `main` in the **Actions** tab and download
   **forensicat-windows-x64-release** under **Artifacts** (GitHub needs you signed in).
2. In PowerShell, in that folder, check the zip:
   ```powershell
   (Get-FileHash .\forensicat-1.0.1-windows-x64.zip -Algorithm SHA256).Hash.ToLower()
   Get-Content .\forensicat-1.0.1-windows-x64.zip.sha256
   ```
   The two hashes must be the same.
3. Unpack it and ask for the version:
   ```powershell
   Expand-Archive .\forensicat-1.0.1-windows-x64.zip -DestinationPath $HOME\forensicat-check
   & $HOME\forensicat-check\forensicat-1.0.1-windows-x64\forensicat.exe --version
   ```
   It prints a line that starts with `forensicat 1.0.1`.
4. Fetch one public sample log (pinned, the same file the tests use) and check it:
   ```powershell
   New-Item -ItemType Directory $HOME\forensicat-check\in | Out-Null
   Invoke-WebRequest https://raw.githubusercontent.com/omerbenamram/evtx/b8f839c0e655d7b8235c846ca2e442c48e346abe/samples/security.evtx -OutFile $HOME\forensicat-check\in\Security.evtx
   (Get-FileHash $HOME\forensicat-check\in\Security.evtx).Hash.ToLower()
   ```
   Expected: `5f29a03cf8c1b4bfbd82c4074ccc81ecfe85d7ee15375afc352ed5025c9a4d8d`.
5. Optionally turn the network off now. Then run Forensicat and look at the result:
   ```powershell
   & $HOME\forensicat-check\forensicat-1.0.1-windows-x64\forensicat.exe timeline $HOME\forensicat-check\in --out $HOME\forensicat-check\out --evidence-instance pc-check
   "exit status: $LASTEXITCODE"
   (Get-FileHash $HOME\forensicat-check\out\timeline.jsonl).Hash.ToLower()
   (Get-FileHash $HOME\forensicat-check\out\report.md).Hash.ToLower()
   (Get-CimInstance Win32_OperatingSystem) | Format-List Caption, Version, OSArchitecture
   ```
   Expected: `forensicat: complete: 1 file(s), 2261 event(s), 0 error line(s), ...`, exit status `0`,
   timeline.jsonl `c9c7248822b302dc0b819d6abedb330146126ca93380d31a1941763b0f5fb6cb`, and report.md
   `3a8d47274b9a6a7bd3883a0ddac499b4e17f785bb4c61a7cc48c88ae38cea9af` for v1.0.1, which
   CI checks for the newest build of `main`.

   Builds from before the rename to Forensicat (`wlp.exe`) give timeline.jsonl
   `7d243d8fb73e3aa476479f8313aaff2a47be621eba1a93f9ca2017f015999844`, the same events under the
   old schema name and source ID prefix. The report.md differs by build, because the report names
   the version, decoders and pivot rules of the build that wrote it:

   | Build | report.md |
   |---|---|
   | CI run 48477691125, before the Prefetch, LNK and jump list input (PR 14) | `8643d8b24f503716a06800e29c2c92777552cc6c1cde56baadcd107846b6588c` |
   | with the text logs (PR 16), before the browser databases | `d51ab753dd9a3e1477420e1c1f0f3000d46a3df9714e7db68ac52e6809a6db72` |
   | with the browser databases, before SRUM | `3e1dbd50d9322f13e3c805edf8116fade429b5fb59349354bc7eb7ce8deb1cf3` |
   | with SRUM, before the Outlook PST/OST reader (v0.1.0) | `cdb4f09ee05cd2217155f22640b866dd2d265a089e65b299afcad8583bcb310b` |
   | with the PST/OST reader, before ETL trace logs | `367a831a26fdb5a96272364e49280a249cecbc59315b1c64df1da4763a9cd270` |
   | the last builds named `wlp` | `12498065e5ee933aa54170dcb011ed7e30beb080860fb62abb5e038b4e364833` |
   | the first builds named `forensicat`, before the scheduled task and BITS readers | `f188c7279d628139eb3dc8a74a54e850d118a7c9802c175b6fca62eb74b453fc` |
   | with the scheduled task and BITS readers, before the systemd journal reader | `0601a806f98a094b428b01b962a7345a09d3502a4ccefe1bfce92cf183ad622f` |
   | with the systemd journal reader, before the Linux logins and text logs | `2d10d6ed8ee02c8cbcee684a82bfc5c7c545422832a2b26d4ce00f1bb0e091aa` |
   | with the Linux logins and text logs, before journal messages were decoded | `43e10249569cadff3a393bf8ee3e987565b226b99184d8c95d05a6d419d1b3b0` |
   | with journal messages decoded, before the Defender, remote access and Intune logs | `a06285ec0d848ee9b002f9d98469b821a7bab98aad42298a75af103727a361c9` |
   | with the Defender, remote access and Intune logs, before live data | `37dae297804446fa754fd1c58b314e0db83e36b4dc51d3410789ead4ba489678` |
   | with live data, before version 0.2.0 | `62e2c1b807b5bb086f18a4eec93af8cc9aa5a0d88682e6fe1cb034bdfe4576d3` |
   | version 0.2.0 | `91a8ee0030c4c3fa01bfdce4e0f591eb40abaaa9f4edee0efb03c3e29cb3d614` |
   | with the Windows databases (EventTranscript and others), before the other browser files | `2fd7cb14cb761b7f87ec6d2ac38ff49b4ab3abada6e25c699b126251851a51ff` |
   | with the other browser files and the table of programs, before the folder indexes and the `$LogFile` | `18f5ac69390bebbb616f3f941718e9e5ed23fc16040477dc56e65d5eedf733f1` |
   | with the folder indexes and the `$LogFile`, before the ESE logs | `6f680cec0b88caf2b5849d1f6805bf3babb4908876ee16b3db1da260550916ed` |
   | with the ESE logs, before version 0.3.0 | `4ff4f2ac06d12973dd02e48d09c6425f32b56dbad46bf831d3f7482e82a920cd` |
   | version 0.3.0 | `331b2d5a3a4739ae9dc4d1e320c8bfcd890fa6bbe82cbbb4f95a9ef30db970b0` |
   | version 1.0.0 | `1b120fec2e705e72e89f183a2522f714a7ba6583d20b525d017bc70cfe349e99` |
   | version 1.0.1 | `3a8d47274b9a6a7bd3883a0ddac499b4e17f785bb4c61a7cc48c88ae38cea9af` |
6. Send back the Windows edition, version and architecture from the last command, the exit
   status and the two hashes. Matching hashes mean the PC produced byte-for-byte the output that
   Linux and the CI Windows runners produce. Delete `$HOME\forensicat-check` afterwards.
