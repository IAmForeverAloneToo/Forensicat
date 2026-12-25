#!/usr/bin/env bash
# Every comparison of Forensicat's User Access Logging, EventTranscript, app
# permission, Recall, Notepad and error report events with other programs' (test
# tooling; .github/workflows/windb.yml runs it): Plaso for User Access Logging
# and EventTranscript, dissect.target for all but EventTranscript and Recall, and
# TotalRecall's and Velociraptor's published queries for Recall.
# usage: tools/windb-eval/run.sh <forensicat> <samples dir> <new work dir> <plaso venv> <dissect venv>
# <samples dir> is what scripts/fetch-samples.sh .samples-windb
# tests/fixtures/windb-samples.lock made.
set -euo pipefail
here="$(cd "$(dirname "$0")/../.." && pwd)"
exe="$(realpath "$1")"; samples="$(realpath "$2")"; work="$3"; plaso="$(realpath "$4")"; dissect="$(realpath "$5")"
expected="$here/tests/fixtures/windb-expected.json"; eval="$here/tools/windb-eval"
mkdir "$work"; cd "$work"

python3 -I "$eval/make_synthetic.py" made
for x in "$samples out" "made out-made"; do
  set -- $x
  rc=0; "$exe" timeline "$1" --out "$2" --evidence-instance samples --bodyfile || rc=$?
  test "$rc" = 3 # damaged files in both
done

# one run per folder: Plaso would carry one server's role names over to the next
pids=()
for d in "$samples"/ual/* "$samples/eventtranscript"; do
  n="$(basename "$d")"; mkdir "p-$n"
  ( cd "p-$n"
    "$plaso/bin/log2timeline" --quiet --status_view none --timezone UTC --parsers esedb/user_access_logging,sqlite/windows_eventtranscript --storage-file p.plaso "$d"
    "$plaso/bin/psort" --status_view none -a -o json_line -w plaso.jsonl p.plaso ) > "p-$n.log" 2>&1 &
  pids+=($!)
done
for p in "${pids[@]}"; do wait "$p" || { cat p-*.log; exit 1; }; done

rc=0
echo "== Plaso"
python3 -I "$eval/plaso_windb.py" out "$samples" p-*/plaso.jsonl --expect "$expected" --name plaso || rc=1
echo "== dissect.target, public samples"
"$dissect/bin/python" -I "$eval/dissect_windb.py" out "$samples" --expect "$expected" --name dissect || rc=1
echo "== dissect.target, made-up files"
"$dissect/bin/python" -I "$eval/dissect_windb.py" out-made made --expect "$expected" --name dissect-made || rc=1
echo "== TotalRecall's and Velociraptor's queries"
python3 -I "$eval/recall_sql.py" out-made made/05_UserData/ann/Recall/*/ukg.db --expect "$expected" --name recall || rc=1
exit $rc
