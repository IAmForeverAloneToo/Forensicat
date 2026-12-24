#!/usr/bin/env bash
# Every comparison of Forensicat's events from the other files of a browser profile
# (docs/browser-profile.md) with other programs' (test tooling; .github/workflows/browser-files.yml
# runs it): Plaso for Preferences and the caches, Hindsight for all it reads, dissect.target for
# saved logins and Firefox add-ons, and SQLECmd's published queries for icons and collections.
# usage: tools/browser-eval/run_profile.sh <forensicat> <samples dir> <schema dir> <new work dir>
#          <plaso venv> <dissect venv> <hindsight venv> <hindsight source>
# <samples dir> and <schema dir> are what scripts/fetch-samples.sh made of
# tests/fixtures/browser-files-samples.lock and browser-profile-schema.lock.
set -euo pipefail
here="$(cd "$(dirname "$0")/../.." && pwd)"
exe="$(realpath "$1")"; samples="$(realpath "$2")"; schema="$(realpath "$3")"; work="$4"
plaso="$(realpath "$5")"; dissect="$(realpath "$6")"; hindsight="$(realpath "$7")"; source="$(realpath "$8")"
eval="$here/tools/browser-eval"
mkdir "$work"; cd "$work"
expect() { echo "--expect $here/tests/fixtures/browser-files-expected.json --name $1"; }

python3 -I "$eval/make_profile.py" make made "$schema"
"$exe" timeline "$samples" --out out --evidence-instance samples --bodyfile
"$exe" timeline made/input --out out-made --evidence-instance made --bodyfile

plaso_compare() {
  mkdir p
  ( cd p
    "$plaso/bin/log2timeline" --quiet --status_view none --timezone UTC --parsers chrome_preferences,chrome_cache,firefox_cache,firefox_cache2 --storage-file p.plaso "$samples"
    "$plaso/bin/psort" --status_view none -a -o json_line -w plaso.jsonl p.plaso ) > p.log 2>&1 || { cat p.log; return 1; }
  python3 -I "$eval/plaso_profile.py" out "$samples" p/plaso.jsonl $(expect plaso)
}
hs() { python3 -I "$eval/hindsight_profile.py" "$2" "$3" "$hindsight/bin/python" "$source/hindsight.py" "w-$1" $(expect "$1"); }

names=(); pids=()
run() { names+=("$1"); ( set -e; shift; "$@" ) > "log-${#names[@]}" 2>&1 & pids+=($!); }
run "what was made is what was read" python3 -I "$eval/make_profile.py" check made out-made
run "Plaso, public samples" plaso_compare
run "Hindsight, public samples" hs hindsight out "$samples"
run "Hindsight, made-up profiles" hs hindsight-made out-made made/input
run "dissect.target, public samples" "$dissect/bin/python" -I "$eval/dissect_profile.py" out "$samples" $(expect dissect)
run "SQLECmd's queries, made-up profiles" python3 -I "$eval/sqlecmd_profile.py" out-made made/input "$schema" $(expect sqlecmd-made)
rc=0
for i in "${!pids[@]}"; do
  s=0; wait "${pids[$i]}" || s=$?
  echo "== ${names[$i]}: $([ "$s" = 0 ] && echo passed || echo FAILED)"
  cat "log-$((i + 1))"
  [ "$s" = 0 ] || rc=1
done
exit $rc
