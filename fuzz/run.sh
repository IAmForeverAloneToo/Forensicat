#!/usr/bin/env bash
# Fuzz some readers (docs/hostile-input.md, test only).
#
# usage: [JOBS=n] [MERGE=1] fuzz/run.sh <programs> <corpus> <finds> <seconds each> <reader> ...
#
# <programs> is the folder build.sh made them in; <corpus>/<reader> holds what a reader starts
# from and takes what is learnt; every input that crashed it, took over 20 seconds or 2 GiB goes
# to <finds>/<reader>/. Goes on after a find. Ends with 1 when there was one, so look there.
#
# JOBS readers run at once (1). MERGE=1 leaves out of the corpus what adds nothing to the rest.
# FUZZ_DIR is where the files of an input are written, best in memory, but not below /dev.
set -uo pipefail
programs=$(realpath "$1") corpus=$(realpath "$2") finds=$3 seconds=$4
shift 4
mkdir -p "$finds" && finds=$(realpath "$finds")
work=$(mktemp -d "${FUZZ_DIR:-${TMPDIR:-/tmp}}/fuzz.XXXXXX")
trap 'rm -rf "$work"' EXIT
here=$(cd "$(dirname "$0")" && pwd)

one() {
  local r=$1 program max dir=$work/$1 n
  read -r program max < <(python3 -I -c 'import json, sys
r = json.load(open(sys.argv[1]))[sys.argv[2]]
print(r.get("program", "parser"), r["max"])' "$here/readers.json" "$r") || { echo "$r: not in readers.json"; return 1; }
  mkdir -p "$finds/$r" "$corpus/$r" "$dir"
  export FUZZ_READER=$r FUZZ_DIR=$dir TMPDIR=$dir
  local limits=(-max_len="$max" -timeout=20 -rss_limit_mb=2048 -artifact_prefix="$finds/$r/")
  # One process tries hundreds of inputs a second but ends with its first find. The rest of the
  # time then goes to processes that are started again and again, and read the corpus each time.
  local end=$((SECONDS + seconds)) left tries=0
  if ! (cd "$dir" && "$programs/$program" "$corpus/$r" "${limits[@]}" -max_total_time="$seconds") >"$finds/$r.log" 2>&1; then
    left=$((end - SECONDS))
    [ "$left" -lt 10 ] || (cd "$dir" && "$programs/$program" "$corpus/$r" "${limits[@]}" -fork=1 \
      -ignore_crashes=1 -ignore_timeouts=1 -ignore_ooms=1 -max_total_time="$left") >>"$finds/$r.log" 2>&1
  fi
  n=$(find "$finds/$r" -type f | wc -l)
  tries=$(grep -aoE '^#[0-9]+:?\s.*cov: [1-9]' "$finds/$r.log" | grep -oE '^#[0-9]+' | tr -d '#' | sort -n | tail -1)
  # a program that did not run at all found nothing either
  if [ -z "$tries" ]; then
    echo "$r: did not run"; tail -20 "$finds/$r.log"; return 1
  fi
  echo "$r: $n find(s) in $tries inputs; $(grep -aoE 'cov: [0-9]+ ft: [0-9]+' "$finds/$r.log" | tail -1)"
  if [ "${MERGE:-0}" = 1 ]; then
    mkdir "$corpus/$r.new"
    if (cd "$dir" && timeout 900 "$programs/$program" -merge=1 "$corpus/$r.new" "$corpus/$r" \
      -max_len="$max" -timeout=20 -rss_limit_mb=2048 -artifact_prefix="$dir/") >"$finds/$r.merge.log" 2>&1; then
      rm -rf "${corpus:?}/$r" && mv "$corpus/$r.new" "$corpus/$r"
    else
      rm -rf "$corpus/$r.new"
    fi
  fi
  rm -rf "$dir"
  [ "$n" = 0 ]
}

bad=0 running=0
for r in "$@"; do
  if [ "$running" -ge "${JOBS:-1}" ]; then
    wait -n || bad=1
    running=$((running - 1))
  fi
  one "$r" &
  running=$((running + 1))
done
while [ "$running" -gt 0 ]; do
  wait -n || bad=1
  running=$((running - 1))
done
exit "$bad"
