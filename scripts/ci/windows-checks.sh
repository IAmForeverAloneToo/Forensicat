#!/usr/bin/env bash
# Run the native Windows forensicat.exe (MSVC) and the one cross-built on Linux (MinGW) on
# every pinned sample tree, check the MSVC output independently, and require both programs
# to give the same output. Called by the windows-checks job of .github/workflows/ci.yml
# (Git Bash). The compare job then compares these outputs with the Linux ones
# (scripts/ci/compare-outputs.sh). Each check is a function started with par (par.sh).
#
# Needs: target/release/forensicat.exe, winbin/forensicat-gnu.exe, the samples, and the
# trees of the "trees" job (.usn-samples, brsyn, winsyn).
set -euo pipefail
cd "$(dirname "$0")/../.."
PY=python
source scripts/ci/lib.sh
MSVC=./target/release/forensicat.exe
GNU=./winbin/forensicat-gnu.exe

# both <name> <expected exit> <input> <evidence instance> [options...]
both() {
  local name="$1" want="$2" input="$3" instance="$4"; shift 4
  run_tree $MSVC "$want" "$input" "$WORK/out-$name-win" "$instance" "$@"
  run_tree $GNU "$want" "$input" "$WORK/out-$name-gnu" "$instance" "$@"
  "$PY" -I tools/compare_runs.py "$WORK/out-$name-win" "$WORK/out-$name-gnu"
}
# checks <name> <input>: the independent checkers on the MSVC output
checks() {
  verify_output "$WORK/out-$1-win" "$2"
  verify_exports "$WORK/out-$1-win" l2tcsv,bodyfile
  verify_pivots "$WORK/out-$1-win"
}
no_work_left() { test ! -e "$WORK/out-$1-win/.forensicat-work"; }

run_sigma() {
  local W="$WORK/sigma" args
  mkdir -p "$W"
  bash scripts/fetch-samples.sh "$W/samples" tests/fixtures/sigma-samples.lock
  git -c advice.detachedHead=false -c core.longpaths=true clone -q --depth 1 --branch r2026-07-01 https://github.com/SigmaHQ/sigma.git "$W/sigma"
  test "$(git -C "$W/sigma" rev-parse HEAD)" = 552f3fee420ef232a8e5790c4fae591847e32347
  args=(--sigma sigma/rules --sigma sigma/rules-threat-hunting --sigma sigma/rules-emerging-threats --sigma sigma/rules-dfir --sigma sigma/rules-compliance --sigma sigma/rules-placeholder)
  local exe="$PWD/$MSVC" gnu="$PWD/$GNU"
  # relative arguments, so that the outputs do not depend on where the work directory is
  (cd "$W" && "$exe" timeline samples/eas --out out-msvc "${args[@]}")
  "$PY" -I tools/verify_output.py "$W/out-msvc" "$W/samples/eas"
  (cd "$W" && "$gnu" timeline samples/eas --out out-gnu "${args[@]}")
  "$PY" -I tools/compare_runs.py "$W/out-msvc" "$W/out-gnu"
  sed -n '/^## Sigma rules/,/^### Rules with hits/p' "$W/out-msvc/report.md"
}
samples_pivots() {
  verify_pivots "$WORK/out-samples-win"
  "$PY" -I tools/verify_pivots.py --cases tests/fixtures/pivots/cases.jsonl "$RULES"
}
attack_checks() { verify_output "$WORK/out-pivots-win" .samples-pivots; verify_pivots "$WORK/out-pivots-win"; }
windows_rendering() { "$PY" -I tools/decoder-eval/windows_check.py "$WORK/out-samples-win" .samples tests/fixtures/windows-rendering-expected.json; }
zips() { pwsh -NoProfile -File scripts/ci/windows-zips.ps1; }
srum_checks() { checks srum .samples-srum; no_work_left srum; }
browser_checks() { checks br .samples-browser; no_work_left br; }
browser_synthetic() { "$PY" -I tools/browser-eval/make_synthetic.py check brsyn "$WORK/out-brsyn-win"; checks brsyn brsyn/input; }
winact_checks() { checks winact .samples-winact; no_work_left winact; }
winact_synthetic() {
  "$PY" -I tools/winact-eval/make_synthetic.py check winsyn "$WORK/out-winsyn-win"
  verify_output "$WORK/out-winsyn-win" winsyn/input
  verify_exports "$WORK/out-winsyn-win" l2tcsv,bodyfile
}
live_joins() {
  PY=$PY bash tools/live-eval/samples.sh $MSVC . "$WORK/live-joins"
  mv "$WORK/live-joins/all" "$WORK/out-live-win"
}
pst_checks() { checks pst .samples-pst; no_work_left pst; }

$MSVC --version
$GNU --version

par "SRUM: both programs (expect exit 3)" both srum 3 .samples-srum srum-samples --bodyfile
par "registry: both programs (expect exit 3)" both reg 3 .samples-registry/input registry-samples --bodyfile
par "EVTX and MFT: both programs (expect exit 3)" both samples 3 .samples samples --bodyfile
par "Sigma rules: both programs, independent output check" run_sigma
par "registry values (expect exit 3)" run_tree $MSVC 3 .samples-registry-artifacts/input "$WORK/out-art-win" registry-artifact-samples --bodyfile
par "USN: both programs" both usn 0 .usn-samples/tree usn-samples --bodyfile
par "pivot attack samples: both programs" both pivots 0 .samples-pivots pivot-samples
par "shell: both programs" both shell 0 .samples-shell shell-samples --bodyfile
par "text logs: both programs" both logs 0 .samples-logs logs-samples --bodyfile
par "browsers: both programs" both br 0 .samples-browser browser-samples --bodyfile
par "browsers, synthetic: both programs" both brsyn 0 brsyn/input browser-synthetic --bodyfile
par "Timeline and WebCache: both programs" both winact 0 .samples-winact winact-samples --bodyfile
par "Timeline, synthetic: both programs (expect exit 3)" both winsyn 3 winsyn/input winact-synthetic --bodyfile
par "live data: joins of 1,201 processes, every field" live_joins
par "PST: both programs" both pst 0 .samples-pst pst-samples --bodyfile
par_wait

par "SRUM: output, exports, pivots" srum_checks
par "EVTX and MFT: ZIPs written by 7-Zip, .NET and Compress-Archive" zips
par "registry: output, exports, pivots" checks reg .samples-registry/input
par "EVTX and MFT: output" verify_output "$WORK/out-samples-win" .samples
par "EVTX and MFT: exports" verify_exports "$WORK/out-samples-win" l2tcsv,bodyfile
par "EVTX and MFT: pivots, synthetic cases" samples_pivots
par "EVTX: Windows' own rendering" windows_rendering
par "registry values: output, exports, pivots" checks art .samples-registry-artifacts/input
par "USN: output, exports, pivots" checks usn .usn-samples/tree
par "pivot attack samples: output, pivots" attack_checks
par "shell: output, exports, pivots" checks shell .samples-shell
par "text logs: output, exports, pivots" checks logs .samples-logs
par "browsers: output, exports, pivots" browser_checks
par "browsers, synthetic: ground truth, output, exports, pivots" browser_synthetic
par "Timeline and WebCache: output, exports, pivots" winact_checks
par "Timeline, synthetic: ground truth, output, exports" winact_synthetic
par "PST: output, exports, pivots" pst_checks
for o in samples pivots reg art shell logs srum winact winsyn usn:none br:none brsyn:none pst:none; do
  par "one row per program: ${o%%:*}" verify_programs "$WORK/out-${o%%:*}-win" "${o#*:}"
done
par_wait
