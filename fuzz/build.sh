#!/usr/bin/env bash
# Build the programs of the fuzzing (docs/hostile-input.md, test only).
#
# usage: fuzz/build.sh [more options of cargo fuzz build]
#        fuzz/build.sh --check     only that Cargo.lock is up to date and has the versions
#                                  the two programs are built with
#
# They end up in fuzz/target/<target>/release/: parser and pounce.
set -euo pipefail
cd "$(dirname "$0")"
# pounce is a program, and only a library can be called: the same crate, as one
mkdir -p pounce
sed -e 's/^\[\[bin\]\]/[lib]/' -e 's#"src/main.rs"#"../../crates/pounce/src/main.rs"#' \
  -e 's#"\.\./forensicat-core"#"../../crates/forensicat-core"#' ../crates/pounce/Cargo.toml >pounce/Cargo.toml
grep -q '^\[lib\]' pounce/Cargo.toml
if [ "${1:-}" = --check ]; then
  cargo metadata --locked --format-version 1 >/dev/null
  cargo fmt --check
  python3 -I - <<'EOF'
import sys, tomllib
def lock(p):
    v = {}
    for x in tomllib.load(open(p, "rb"))["package"]:
        v.setdefault(x["name"], set()).add((x["version"], x.get("source", "")))
    return v
ours, theirs = lock("Cargo.lock"), lock("../Cargo.lock")
bad = [f"{n}: {sorted(v)} here, {sorted(theirs[n])} there" for n, v in ours.items() if n in theirs and not v <= theirs[n]]
if bad:
    sys.exit("fuzz/Cargo.lock differs from Cargo.lock (run: cp Cargo.lock fuzz/ && fuzz/build.sh):\n" + "\n".join(bad))
print(f"fuzz/Cargo.lock: {len(ours)} packages, as in Cargo.lock")
EOF
  exit
fi
# the coverage counters need a compiler flag that is only for nightly builds;
# the compiler is the one the programs are built with
cd .. && RUSTC_BOOTSTRAP=1 cargo fuzz build -O -s none "$@"
