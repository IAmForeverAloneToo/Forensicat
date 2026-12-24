# shellcheck shell=bash
# Shared by scripts/ci/linux-checks.sh and scripts/ci/windows-checks.sh.
#
#   $WORK  where outputs go (the runner's temporary directory)
#   $PY    the Python that runs the checkers under tools/
source "$(dirname "${BASH_SOURCE[0]}")/par.sh"
WORK="${WORK:-${RUNNER_TEMP:?set WORK or RUNNER_TEMP}}"
RULES=src/pivots/rules.json

# run_tree <exe> <expected exit status> <input> <output> <evidence instance or ""> [options...]
# 0: complete. 3: complete with input problems (a damaged or unreadable sample).
run_tree() {
  local exe="$1" want="$2" input="$3" out="$4" instance="$5" rc; shift 5
  if [ -n "$instance" ]; then set -- --evidence-instance "$instance" "$@"; fi
  set +e
  "$exe" timeline "$input" --out "$out" "$@"
  rc=$?
  set -e
  echo "$exe on $input: exit status $rc (expected $want)"
  test "$rc" -eq "$want"
}

verify_output() { "$PY" -I tools/verify_output.py "$1" "$2"; }
verify_pivots() { "$PY" -I tools/verify_pivots.py "$1" "$RULES"; }

# verify_programs <output> [name in the fixture]: one row per program, made again. "none"
# is for trees without any record that a program ran.
verify_programs() {
  "$PY" -I tools/verify_programs.py "$1" ${2:+--expect tests/fixtures/programs-expected.json "$2"}
}

# verify_exports <output> <exports>: the whole result only when it fails
verify_exports() {
  "$PY" -I tools/verify_exports.py "$1" --require "$2" > "$1-exports.json" || { cat "$1-exports.json"; return 1; }
  "$PY" -I -c 'import json,sys; d=json.load(open(sys.argv[1])); print({k: (v["rows"], v["skipped"]) for k, v in d["exports"].items()})' "$1-exports.json"
}
