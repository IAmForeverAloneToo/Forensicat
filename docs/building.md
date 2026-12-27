# Building and testing

How the checks in GitHub Actions are laid out, and what each one compares, is in [verification.md](verification.md). How the
documents are checked is [below](#documents).

## Building

Rust 1.97.0 (pinned in `rust-toolchain.toml`).

```sh
cargo build --release                                       # host
cargo build --release --target x86_64-pc-windows-msvc       # on Windows
cargo build --release --target x86_64-pc-windows-gnu        # cross-build from Linux (MinGW-w64)
```

Windows builds link the C runtime statically, so `forensicat.exe` imports only Windows system DLLs.

## Testing

```sh
cargo test                                        # unit tests and synthetic CLI tests
scripts/fetch-samples.sh .samples                 # pinned public samples, SHA-256 checked
FORENSICAT_SAMPLES=.samples cargo test -- --include-ignored
scripts/fetch-samples.sh .usn-samples/fetched tests/fixtures/usn-samples.lock
scripts/prepare-usn-samples.sh .usn-samples/fetched .usn-samples/tree   # needs qemu-img and icat
FORENSICAT_USN_SAMPLES=.usn-samples/tree cargo test --test usn_samples -- --include-ignored
scripts/fetch-samples.sh .samples-registry tests/fixtures/registry-samples.lock
FORENSICAT_SAMPLES=.samples FORENSICAT_REGISTRY_SAMPLES=.samples-registry cargo test --test registry_samples -- --include-ignored
scripts/fetch-samples.sh .samples-shell tests/fixtures/shell-samples.lock
FORENSICAT_SHELL_SAMPLES=.samples-shell cargo test --test shell_samples -- --include-ignored
scripts/fetch-samples.sh .samples-logs tests/fixtures/logs-samples.lock
FORENSICAT_LOGS_SAMPLES=.samples-logs cargo test --test logs_samples -- --include-ignored
scripts/fetch-samples.sh .samples-browser tests/fixtures/browser-samples.lock
FORENSICAT_BROWSER_SAMPLES=.samples-browser cargo test --test browser_samples -- --include-ignored
scripts/fetch-samples.sh .samples-browser-files tests/fixtures/browser-files-samples.lock
FORENSICAT_BROWSER_FILES_SAMPLES=.samples-browser-files cargo test --test browser_files_samples -- --include-ignored
scripts/fetch-samples.sh .samples-srum tests/fixtures/srum-samples.lock   # needs 7z
FORENSICAT_SRUM_SAMPLES=.samples-srum cargo test --test srum_samples -- --include-ignored
scripts/fetch-samples.sh .samples-winact tests/fixtures/winact-samples.lock
FORENSICAT_WINACT_SAMPLES=.samples-winact cargo test --test winact_samples -- --include-ignored
scripts/fetch-samples.sh .samples-task-bits tests/fixtures/task-bits-samples.lock
FORENSICAT_TASK_BITS_SAMPLES=.samples-task-bits cargo test --test task_bits_samples -- --include-ignored
scripts/fetch-samples.sh .samples-etl tests/fixtures/etl-samples.lock
FORENSICAT_ETL_SAMPLES=.samples-etl cargo test --test etl_samples -- --include-ignored
scripts/fetch-samples.sh .samples-linux tests/fixtures/linux-samples.lock
FORENSICAT_LINUX_SAMPLES=.samples-linux cargo test --test linux_samples -- --include-ignored
scripts/fetch-samples.sh .samples-applog tests/fixtures/applog-samples.lock
FORENSICAT_APPLOG_SAMPLES=.samples-applog cargo test --test applogs_samples -- --include-ignored
sudo tools/linux-eval/run.sh target/release/forensicat .samples-linux /tmp/linux-eval   # last, ausearch, bash, ... (Linux)
scripts/fetch-samples.sh .samples-journal tests/fixtures/journal-samples.lock   # needs zstd
FORENSICAT_JOURNAL_SAMPLES=.samples-journal cargo test --test journal_samples -- --include-ignored
scripts/fetch-samples.sh .samples-image tests/fixtures/image-samples.lock
FORENSICAT_IMAGE_SAMPLES=.samples-image cargo test --test image_samples -- --include-ignored
tools/sigma-eval/run-references.sh target/release/forensicat .sigma-eval   # Sigma vs Zircolite, Chainsaw, Hayabusa (Linux x64)
scripts/fetch-samples.sh .samples-pst tests/fixtures/pst-samples.lock
python3 -I tools/pst-eval/mutate.py .samples-pst .samples-pst-mutated 12
FORENSICAT_PST_SAMPLES=.samples-pst FORENSICAT_PST_MUTATED=.samples-pst-mutated cargo test --test pst_samples -- --include-ignored
```

`.github/workflows/disk-image.yml` builds disk images from the pinned samples and checks image
runs against the Sleuth Kit, libvshadow, Plaso's `image_export` and, on a Windows runner, a VHDX and
shadow copy Windows made itself ([disk-images.md](disk-images.md#how-it-is-verified)).

Write and finalization failures are tested by running out of disk space for real: the output goes
to a dedicated small volume (a 64 MiB NTFS VHD on Windows, a 64 MiB tmpfs on Linux), and the test
finds a run that fails in each write phase (see [verification.md](verification.md#disk-full)):

```sh
FORENSICAT_SMALL_VOLUME=/mnt/forensicat-small FORENSICAT_PIVOT_SAMPLES=.samples-pivots cargo test --test disk_full -- --include-ignored --nocapture
```

`.github/workflows/ci.yml` runs these on Linux and natively on Windows, plus the comparisons in
[verification.md](verification.md), and builds and smoke-tests the parser's release zip.

## Documents

`.github/workflows/docs.yml` runs every command of the documents and compares what it prints with what they show
(`tools/docs-check/docs_check.py`):

```sh
python3 -I tools/docs-check/docs_check.py static
python3 -I tools/docs-check/docs_check.py examples target/release/forensicat .samples-docs docs-examples
python3 -I tools/docs-check/docs_check.py reference target/release .samples-docs docs-reference
```

- `static` looks at links, long dashes and the tables of what pounce takes, which come from its target lists. It fails when a kind of
  event has no page in [artifacts](artifacts/README.md), or a command is in no list of what is run.
- `examples` runs the command of each page on public samples. With `--update` it writes the output into the page, to be
  read before it is committed.
- `reference` runs the commands of the other documents. `tools/docs-check/commands.yaml` has an entry for each, with what
  it needs, which other check runs it, or why nothing does.
- `guide` goes through a quick start from download to clean-up. It collects the computer it runs on, so run it on
  one that is made for that. A quick start names a version. While that one is not
  published yet, the check makes packages of its own commit and runs with those ([release.md](release.md#where-they-come-from)).
