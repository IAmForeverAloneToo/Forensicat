#!/usr/bin/env bash
# Every comparison of Forensicat's Defender, AnyDesk, TeamViewer and CMTrace
# events with other programs' (test tooling; .github/workflows/app-logs.yml
# runs it): Plaso for TeamViewer and CMTrace, dissect.target for Defender,
# AnyDesk and TeamViewer.
# usage: tools/applog-eval/run.sh <forensicat> <samples dir> <new work dir> <plaso venv> <dissect venv>
# <samples dir> is what scripts/fetch-samples.sh .samples-applog
# tests/fixtures/applog-samples.lock made.
set -euo pipefail
here="$(cd "$(dirname "$0")/../.." && pwd)"
exe="$(realpath "$1")"; samples="$(realpath "$2")"; work="$3"; plaso="$(realpath "$4")"; dissect="$(realpath "$5")"
expected="$here/tests/fixtures/applog-expected.json"
mkdir "$work"; cd "$work"

rc=0; "$exe" timeline "$samples" --out out --evidence-instance samples --bodyfile || rc=$?
test "$rc" = 3 # damaged samples among them

parsers=text/teamviewer_application_log,text/teamviewer_connections_incoming,text/teamviewer_connections_outgoing,text/sccm
"$plaso/bin/log2timeline" --quiet --status_view none --timezone UTC --parsers "$parsers" --storage-file p.plaso "$samples" > plaso.log 2>&1
"$plaso/bin/psort" --status_view none -a -o json_line -w plaso.jsonl p.plaso >> plaso.log 2>&1

rc=0
echo "== Plaso"
python3 -I "$here/tools/applog-eval/plaso_applogs.py" out plaso.jsonl "$samples" --expect "$expected" --name plaso || rc=1
echo "== dissect.target"
"$dissect/bin/python" -I "$here/tools/applog-eval/dissect_applogs.py" out "$samples" --expect "$expected" --name dissect || rc=1
exit $rc
