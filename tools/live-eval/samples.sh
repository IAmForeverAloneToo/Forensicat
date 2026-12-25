#!/usr/bin/env bash
# Makes three collections from public samples and made-up process lists, joins them with
# forensicat and compares every field with tools/verify_live.py, and the rows of the programs
# that ran, which here have signs from up to six sources, with tools/verify_programs.py.
#
# usage: tools/live-eval/samples.sh <forensicat> <samples root> <new work dir>
#
# <samples root> holds the sets of scripts/fetch_samples.py as .samples, .samples-shell,
# .samples-srum and .samples-registry-artifacts.
set -euo pipefail
exe="$(realpath "$1")"
root="$(realpath "$2")"
work="$3"
py="${PY:-python3}"
here="$(cd "$(dirname "$0")/../.." && pwd)"
mkdir "$work"
work="$(realpath "$work")"
evtx="$root/.samples/omerbenamram-evtx"

mkdir -p "$work/case"/{A/03_EventLogs,A/04_Execution/Prefetch,A/02_Registry,B/03_EventLogs,C/03_EventLogs,C/04_Execution,C/02_Registry}
cp "$evtx/2-system-Security-dirty.evtx" "$work/case/A/03_EventLogs/Security.evtx"
for d in "$root/.samples-shell/ez-prefetch"/Win10 "$root/.samples-shell/ez-prefetch"/Win8x "$root/.samples-shell/ez-prefetch"/Win7; do
  mkdir "$work/case/A/04_Execution/Prefetch/$(basename "$d")"
  cp "$d"/*.pf "$work/case/A/04_Execution/Prefetch/$(basename "$d")/"
done
cp "$root/.samples-registry-artifacts/input/plaso/winreg/win10-Amcache.hve" "$work/case/A/02_Registry/Amcache.hve"
cp "$root/.samples-srum/w10-belkasoft/Clean/SRUDB.dat" "$work/case/A/04_Execution/SRUDB.dat"
cp "$evtx/security_big_sample.evtx" "$work/case/B/03_EventLogs/Security.evtx"
cp "$evtx/sysmon.evtx" "$evtx/system.evtx" "$work/case/C/03_EventLogs/"
cp "$root/.samples-srum/w10-rathbun/Clean/SRUDB.dat" "$work/case/C/04_Execution/SRUDB.dat"
cp "$root/.samples-registry-artifacts/input/regipy/amcache.hve" "$work/case/C/02_Registry/Amcache.hve"

run() { # exit 3 is "read, with problems in some input files"
  "$exe" timeline "$1" --out "$2" "${@:3}" 2> "$2.log" || { [ $? = 3 ] || { cat "$2.log"; return 1; }; }
}
for h in "A DESKTOP-0QT8017" "B WIN-WFBHIBE5GXZ.example.co.jp" "C DESKTOP-2KGM189"; do
  set -- $h
  (run "$work/case/$1" "$work/before-$1" && "$py" -I "$here/tools/live-eval/make_case.py" "$work/before-$1" "$work/case/$1" "$2") &
done
for _ in 1 2 3; do wait -n; done
run "$work/case" "$work/all" --bodyfile &
run "$work/case/A" "$work/one" --workers 1 &
run "$work/case/A" "$work/many" --workers 7 &
for _ in 1 2 3; do wait -n; done
# what each join must have found, so that one that finds nothing does not pass
"$py" -I "$here/tools/verify_live.py" "$work/all" --require 1201 --joined event_log=474,prefetch=65,srum=251,amcache=286 &
"$py" -I "$here/tools/verify_live.py" "$work/one" --require 425 &
"$py" -I "$here/tools/verify_programs.py" "$work/all" --expect "$here/tests/fixtures/programs-expected.json" live &
"$py" -I "$here/tools/verify_output.py" "$work/all" "$work/case" > "$work/output.txt" &
"$py" -I "$here/tools/verify_exports.py" "$work/all" --require l2tcsv,bodyfile > "$work/exports.txt" &
"$py" -I "$here/tools/verify_pivots.py" "$work/all" "$here/src/pivots/rules.json" > "$work/pivots.txt" &
for _ in 1 2 3 4 5 6; do wait -n; done
cmp "$work/one/live/processes.jsonl" "$work/many/live/processes.jsonl"
cmp "$work/one/timeline.jsonl" "$work/many/timeline.jsonl"
cmp "$work/one/programs/programs.jsonl" "$work/many/programs/programs.jsonl"
echo "live joins: three collections in one input, and one alone with 1 and 7 workers"
