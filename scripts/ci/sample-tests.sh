#!/usr/bin/env bash
# Every test of the forensicat package, the ones that need the pinned samples included
# (cargo test -- --include-ignored), with the test programs run next to each other instead
# of one after the other. The disk-full test needs its own small volume and has its own step.
# The test programs are the library's and the program's unit tests, the documentation tests
# and every tests/*.rs, so a new test file is picked up by itself.
set -euo pipefail
cd "$(dirname "$0")/../.."
source scripts/ci/par.sh
cargo test --locked --release --no-run
t() { cargo test --locked --release "$@" -- --include-ignored --skip disk_full_in_every_write_phase_is_surfaced; }
par "unit tests: library" t --lib
par "unit tests: program" t --bins
par "documentation tests" cargo test --locked --release --doc
for f in tests/*.rs; do n="$(basename "$f" .rs)"; par "tests/$n.rs" t --test "$n"; done
par_wait
