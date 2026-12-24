#!/usr/bin/env bash
# Reads every file under INPUT with Plaso's systemd_journal parser, one Plaso
# run per file, and writes OUT.jsonl for compare_plaso.py.
#
# One run per file because Plaso 20261027 keeps "this file is compact" from one
# file to the next (parsers/systemd_journal.py sets _is_compact and never
# clears it), so a regular journal read after a compact one gives no events.
#
# usage: run_plaso.sh PLASO_BIN_DIR INPUT NEW_WORK_DIR
set -euo pipefail
bin=$(realpath "$1"); input=$(realpath "$2"); work=$3
mkdir "$work"
one() {
  "$1/log2timeline" --quiet --status_view none --single-process --parsers systemd_journal \
    --storage-file "$2/$3.plaso" --logfile "$2/$3.log" "$4" > "$2/$3.out" 2>&1
  "$1/psort" -a --status_view none -o json_line --logfile "$2/$3.psort.log" -w "$2/$3.jsonl" "$2/$3.plaso" >> "$2/$3.out" 2>&1
}
export -f one
find "$input" -type f -print0 | sort -z | awk 'BEGIN{RS=ORS="\0"} {print NR; print}' |
  xargs -0 -n2 -P"$(nproc)" bash -c 'one "$0" "$1" "$2" "$3"' "$bin" "$work"
cat "$work"/*.jsonl > "$work/all.jsonl"
wc -l "$work/all.jsonl"
