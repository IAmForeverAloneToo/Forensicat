#!/usr/bin/env bash
# Every comparison of Forensicat's Linux events with other programs' (test
# tooling; .github/workflows/linux-logs.yml runs it):
#   1. make login records, logs and histories with the programs that write
#      them (make_samples.py), read them with Forensicat, and compare with
#      the programs that read them (compare_tools.py);
#   2. the same, and the pinned public samples, against Plaso (plaso_linux.py).
# usage: tools/linux-eval/run.sh <forensicat> <samples dir> <new work dir> [<plaso venv>]
# Needs root (lastlog reads another system with chroot) and util-linux,
# login (lastlog), auditd (ausearch), rsyslog, bash, zsh and fish.
# <samples dir> is what scripts/fetch-samples.sh .samples-linux
# tests/fixtures/linux-samples.lock made. Debian 13's lastlog2 and wtmpdb are
# downloaded from snapshot.debian.org by hash (tests/fixtures/linux-tools.lock)
# and run with their own C library, without being installed.
set -euo pipefail
here="$(cd "$(dirname "$0")/../.." && pwd)"
exe="$(realpath "$1")"; samples="$(realpath "$2")"; work="$3"; plaso="${4:-}"
for t in last lastb utmpdump lastlog ausearch rsyslogd bash zsh fish script dpkg-deb; do
  command -v "$t" > /dev/null || { echo "run.sh: $t is not installed" >&2; exit 1; }
done
mkdir "$work"; work="$(realpath "$work")"

echo "== Debian 13's lastlog2 and wtmpdb"
mkdir "$work/deb" "$work/debian"
while IFS=$'\t' read -r file want url; do
  [[ -z "$file" || "$file" == \#* ]] && continue
  curl -fsSL --retry 4 --retry-all-errors -o "$work/deb/$file" "$url"
  echo "$want  $work/deb/$file" | sha256sum -c --quiet
  dpkg-deb -x "$work/deb/$file" "$work/debian"
done < "$here/tests/fixtures/linux-tools.lock"

echo "== Samples from the programs that write them, against those that read them"
python3 -I "$here/tools/linux-eval/make_samples.py" "$work/made" "$work/debian"
"$exe" timeline "$work/made" --out "$work/out-made" --evidence-instance made --bodyfile
python3 -I "$here/tools/linux-eval/compare_tools.py" "$work/out-made" "$work/made" "$work/debian"
rc=0; "$exe" timeline "$samples" --out "$work/out-samples" --evidence-instance samples --bodyfile || rc=$?
test "$rc" = 3 # damaged samples among them
python3 -I "$here/tools/linux-eval/compare_tools.py" "$work/out-samples" "$samples" "$work/debian"

if [[ -n "$plaso" ]]; then
  echo "== Plaso"
  parsers=utmp,fish_history,text/syslog,text/syslog_traditional,text/bash_history,text/zsh_extended_history,text/dpkg,text/apt_history,text/selinux
  cd "$work"
  run() { # name, time zone, folder
    "$plaso/bin/log2timeline" --quiet --status_view none --timezone "$2" --parsers "$parsers" --storage-file "$1.plaso" "$3" > "$1.log" 2>&1
    "$plaso/bin/psort" --status_view none -a -o json_line -w "$1.jsonl" "$1.plaso" >> "$1.log" 2>&1
  }
  run samples UTC "$samples" & a=$!
  run ny America/New_York "$work/made/ny" & b=$!
  run tokyo Asia/Tokyo "$work/made/tokyo" & c=$!
  wait $a; wait $b; wait $c
  cat ny.jsonl tokyo.jsonl > made.jsonl
  expected="$here/tests/fixtures/linux-plaso-expected.json"
  rc=0
  python3 -I "$here/tools/linux-eval/plaso_linux.py" out-samples samples.jsonl "$samples" --expect "$expected" --name samples || rc=1
  python3 -I "$here/tools/linux-eval/plaso_linux.py" out-made made.jsonl made --expect "$expected" --name made || rc=1
  exit $rc
fi
