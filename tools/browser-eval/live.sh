#!/usr/bin/env bash
# Profiles made on this computer by its own browsers, read by Forensicat and checked against what was
# done in them, then read again by the independent checkers (test tooling;
# .github/workflows/browser-files.yml runs it on GitHub's machines).
# usage: tools/browser-eval/live.sh <forensicat> <python with selenium> <new work dir> <chrome|edge|firefox>...
# The drivers are those of $CHROMEWEBDRIVER, $EDGEWEBDRIVER and $GECKOWEBDRIVER (folders) when set, else
# what Selenium finds. A browser that is missing is a failure.
set -euo pipefail
here="$(cd "$(dirname "$0")/../.." && pwd)"
exe="$(realpath "$1")"; py="$2"; work="$3"; shift 3
mkdir "$work"
one() {
  local b="$1" d="" n="" args=()
  case "$b" in
    chrome) d="${CHROMEWEBDRIVER:-}"; n=chromedriver ;;
    edge) d="${EDGEWEBDRIVER:-}"; n=msedgedriver ;;
    firefox) d="${GECKOWEBDRIVER:-}"; n=geckodriver ;;
  esac
  if [ -n "$d" ]; then
    for f in "$d/$n" "$d/$n.exe"; do [ ! -f "$f" ] || args=(--driver "$f"); done
  fi
  "$py" -I "$here/tools/browser-eval/live_profile.py" "$b" "$work/$b" ${args[@]+"${args[@]}"}
  "$exe" timeline "$work/$b" --out "$work/out-$b" --evidence-instance live --bodyfile
  "$py" -I "$here/tools/browser-eval/live_check.py" "$work/$b" "$work/out-$b"
  "$py" -I "$here/tools/verify_output.py" "$work/out-$b" "$work/$b"
  "$py" -I "$here/tools/verify_exports.py" "$work/out-$b" --require l2tcsv,bodyfile
  echo "cache files:"
  find "$work/$b" \( -path '*/Cache_Data/*' -o -path '*/cache2/*' \) -type f | sed 's:.*/::' | sort | head -8
}
pids=()
for b in "$@"; do ( set -e; one "$b" ) > "$work/log-$b" 2>&1 & pids+=($!); done
rc=0
for b in "$@"; do
  s=0; wait "${pids[0]}" || s=$?; pids=("${pids[@]:1}")
  echo "== $b: $([ "$s" = 0 ] && echo passed || echo FAILED)"
  cat "$work/log-$b"
  [ "$s" = 0 ] || rc=1
done
exit $rc
