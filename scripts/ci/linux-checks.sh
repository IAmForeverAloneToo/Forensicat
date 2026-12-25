#!/usr/bin/env bash
# Run the built Forensicat on every pinned sample tree on Linux and check the output
# independently and against the reference tools. Called by .github/workflows/ci.yml, one
# job per group, so the groups run at the same time:
#
#   scripts/ci/linux-checks.sh files    EVTX, $MFT, USN journals, the pivot attack samples
#   scripts/ci/linux-checks.sh hives    registry, Prefetch/LNK/jump lists/Recycle Bin, text
#                                       logs, browsers, SRUM, Windows Timeline/WebCache, PST/OST
#
# A check here is a shell function; `par "name" function` starts it next to the others and
# par_wait fails the job when any of them failed. Every output is made in phase 1, and
# phase 2 only reads them. To add an artifact, add its run to phase 1 and its checks to
# phase 2 of a group.
#
# Needs: ./target/release/forensicat; the samples from scripts/fetch-samples.sh; the trees
# of the "trees" job (.usn-samples, $WORK/brsyn, $WORK/winsyn, $WORK/fsntfsinfo-plaso.txt);
# Python 3.13 as $PY313; mactime, zip, lspst. Reference tools are test-only: Forensicat
# never runs or links them.
set -euo pipefail
cd "$(dirname "$0")/../.."
PY=python3
source scripts/ci/lib.sh
PY313="${PY313:-python3.13}"
F=./target/release/forensicat
R="$WORK/ref"; Z="$WORK/zips"; P="$WORK/plaso-venv/bin"
mkdir -p "$R" "$Z"

# --- helpers -------------------------------------------------------------------------

venv() { # <name> <python> <pip install arguments...>
  local d="$WORK/$1" py="$2"; shift 2
  "$py" -m venv "$d"
  "$d/bin/python" -m pip install -q "$@"
}
plaso_venv() {
  venv plaso-venv "$PY313" -r tools/export-eval/requirements-plaso.txt
  "$P/log2timeline" --version
  "$P/psort" --version
}

# the l2tcsv and body file of <output>, read back independently and with mactime
exports_mactime() {
  verify_exports "$WORK/$1" l2tcsv,bodyfile
  python3 -I tools/export-eval/mactime_check.py "$WORK/$1/timeline.body"
}

# plaso_run <name> <parsers> <input> <psort output format> <extension> [-- log2timeline options -- psort options]
# Several of these run at once, so each has its own log file name.
plaso_run() {
  local name="$1" parsers="$2" input="$3" format="$4" ext="$5" l2t=() ps=(); shift 5
  if [ "${1:-}" = -- ]; then shift; while [ "$1" != -- ]; do l2t+=("$1"); shift; done; shift; ps=("$@"); fi
  "$P/log2timeline" --quiet --status_view none --logfile "$R/$name-l2t.log.gz" "${l2t[@]}" --parsers "$parsers" --storage-file "$R/$name.plaso" "$input" > /dev/null
  "$P/psort" --status_view none --logfile "$R/$name-psort.log.gz" "${ps[@]}" -o "$format" -w "$R/$name.$ext" "$R/$name.plaso" > /dev/null
}
l2t() { plaso_run "$1" "$2" "$3" l2tcsv l2t.csv; }
# -a: psort drops duplicate events otherwise
events() { plaso_run "$1" "$2" "$3" json_line jsonl -- -- -a; }

# Plaso's bodyfile parser on Forensicat's body file, every line accounted for
plaso_body() {
  plaso_run "body-$1" bodyfile "$WORK/$1/timeline.body" l2tcsv l2t.csv
  python3 -I tools/export-eval/plaso_bodyfile_check.py "$WORK/$1/timeline.body" "$R/body-$1.l2t.csv"
}

# report <result.json> <command...>: run a comparison, print its summary, keep its exit status
report() {
  local json="$1" rc; shift
  set +e; "$@" > "$json"; rc=$?; set -e
  python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); print(json.dumps({k: d.get(k) for k in ("categories", "unexplained", "count_differences")}, indent=1))' "$json"
  return "$rc"
}
# compare_l2t <name> <output> <input> [options]: Forensicat's l2tcsv with Plaso's own, every row accounted for
compare_l2t() {
  local name="$1" out="$2" input="$3"; shift 3
  report "$R/$name-compare.json" python3 -I tools/export-eval/plaso_compare.py "$WORK/$out/timeline.l2t.csv" "$R/$name.l2t.csv" "$input" "$@" \
    --expect tests/fixtures/plaso-l2tcsv-expected.json --name "$name"
}
plaso_l2t() { # <name> <parsers> <input> <output>
  l2t "$1" "$2" "$3"
  compare_l2t "$1" "$4" "$3"
}

# A tree as a ZIP must give the same outputs as the directory (only the manifest's run
# metadata and its "input" object differ).
zip_equals() { # <zip name> <expected exit> <directory's output> <output> <evidence instance>
  run_tree $F "$2" "$Z/$1.zip" "$WORK/$4" "$5" --bodyfile
  python3 -I tools/compare_runs.py --input-may-differ "$WORK/$3" "$WORK/$4"
}
zip_tree() { # <tree> <zip name> <expected exit> <directory's output> <output> <evidence instance>
  python3 -I tools/zip_tree.py "$1" "$Z/$2.zip"
  zip_equals "$2" "$3" "$4" "$5" "$6"
}
infozip_tree() {
  (cd "$1" && zip -qr -X "$Z/$2.zip" .)
  zip_equals "$2" "$3" "$4" "$5" "$6"
}

output_pivots() { verify_output "$WORK/$1" "$2"; verify_pivots "$WORK/$1"; }
run_report() { run_tree "$@"; cat "$4/report.md"; }

# --- EVTX, $MFT, USN journals, pivots ---------------------------------------------------

run_synth() {
  mkdir -p "$WORK/synth/C"
  cp tests/fixtures/mft/synth.MFT "$WORK/synth/C/\$MFT"
  run_tree $F 0 "$WORK/synth" "$WORK/out-synth" "" --bodyfile
}
run_attack() {
  run_tree $F 0 .samples-pivots "$WORK/out-pivots-linux" pivot-samples
  sed -n '/^## Analyst pivots/,$p' "$WORK/out-pivots-linux/report.md"
}
reference_venv() {
  venv venv python3 "$PYTHON_EVTX"
  # libfsntfs-python is built from the pinned sdist
  echo "$LIBFSNTFS_PYTHON" > "$WORK/req-fsntfs.txt"
  "$WORK/venv/bin/python" -m pip install -q --no-binary :all: --require-hashes -r "$WORK/req-fsntfs.txt"
  "$WORK/venv/bin/python" -m pip install -q -r tools/requirements-usn-reference.txt
}

# The independent checker reads the extracted directory to confirm every locator.
samples_zip() { # <name>
  zip_equals "$1" 3 out-linux "out-$1" samples
  verify_output "$WORK/out-$1" .samples > /dev/null
  python3 -I -c 'import json,sys; m=json.load(open(sys.argv[1])); print(json.dumps({"input": m["input"], "zip_spool": m["run"]["zip_spool"]}))' "$WORK/out-$1/manifest.json"
}
samples_infozip() {
  (cd .samples && zip -qr -X "$Z/samples-infozip.zip" .)
  samples_zip samples-infozip
}
samples_py64() {
  python3 -I tools/zip_tree.py .samples "$Z/samples-py64.zip" --zip64
  samples_zip samples-py64
}
samples_pivots() {
  verify_pivots "$WORK/out-linux"
  python3 -I tools/verify_pivots.py --cases tests/fixtures/pivots/cases.jsonl "$RULES"
}
attack_checks() {
  output_pivots out-pivots-linux .samples-pivots
  verify_exports "$WORK/out-pivots-linux" l2tcsv
}
python_evtx() {
  "$WORK/venv/bin/python" -I tools/decoder-eval/fixture_check.py .samples "$WORK/out-linux" "$WORK/refcache" tests/fixtures/expected-differences.json
}
windows_rendering() { python3 -I tools/decoder-eval/windows_check.py "$WORK/out-linux" .samples tests/fixtures/windows-rendering-expected.json; }
libfsntfs() {
  "$WORK/venv/bin/python" -I tools/mft_check.py "$WORK/out-linux" .samples \
    --dfxml omerbenamram-mft/samples/ntfs1-gen2.MFT=.samples/omerbenamram-mft/testdata/ntfs/ntfs1-gen2.xml
}
libfsntfs_synth() {
  verify_output "$WORK/out-synth" "$WORK/synth"
  "$WORK/venv/bin/python" -I tools/mft_check.py "$WORK/out-synth" "$WORK/synth" \
    --truth 'C/$MFT=tests/fixtures/mft/synth-truth.json'
}
usn_references() {
  local T=.usn-samples/tree O="$WORK/out-usn-linux" U="$WORK/usn-ref"; mkdir -p "$U"
  ref() { "$WORK/venv/bin/python" -I tools/usn_reference.py "$@"; }
  ref "$T/SZECHUAN/C/\$Extend/\$J" --mft "$T/SZECHUAN/C/\$MFT" > "$U/szechuan.jsonl"
  ref "$T/PLASO/vol/\$Extend/\$J" --mft "$T/PLASO/vol/\$MFT" > "$U/plaso.jsonl"
  ref "$T/NARCOS/C/\$Extend/\$J" > "$U/narcos.jsonl"
  ref "$T/PB/\$UsnJrnl_\$J" > "$U/pb.jsonl"
  python3 -I tools/verify_usn.py --out "$O" --rel 'SZECHUAN/C/$Extend/$J' --ref "$U/szechuan.jsonl" --journal "$T/SZECHUAN/C/\$Extend/\$J" \
    --expect matched=82113 --expect ref_skips_after_zeros=38 --expect paths_equal=67910 --expect ref_root_dot=172 --expect paths_both_unresolved=14031
  python3 -I tools/verify_usn.py --out "$O" --rel 'PLASO/vol/$Extend/$J' --ref "$U/plaso.jsonl" --journal "$T/PLASO/vol/\$Extend/\$J" \
    --fsntfsinfo "$WORK/fsntfsinfo-plaso.txt" --expect matched=19 --expect ref_root_dot=19 --expect fsntfsinfo_matched=19
  python3 -I tools/verify_usn.py --out "$O" --rel 'NARCOS/C/$Extend/$J' --ref "$U/narcos.jsonl" --journal "$T/NARCOS/C/\$Extend/\$J" --expect matched=248
  python3 -I tools/verify_usn.py --out "$O" --rel 'PB/$UsnJrnl_$J' --ref "$U/pb.jsonl" --journal "$T/PB/\$UsnJrnl_\$J" --expect matched=6
}
# 8 copies of the 82k-record journal with path resolution, 8 MiB sort budget
memory_usn() {
  local d
  for d in a b c d e f g h; do mkdir -p "$WORK/usnbig/$d/\$Extend"; cp ".usn-samples/tree/SZECHUAN/C/\$Extend/\$J" "$WORK/usnbig/$d/\$Extend/"; done
  cp ".usn-samples/tree/SZECHUAN/C/\$MFT" "$WORK/usnbig/"
  python3 -I tools/peak_rss.py 64 -- $F timeline "$WORK/usnbig" --out "$WORK/out-usnbig" --sort-memory-mb 8
  wc -l "$WORK/out-usnbig/timeline.jsonl"
}
# 3 copies of the 186k-record sample, 8 MiB sort budget; then the same from a ZIP
memory_evtx() {
  local d
  for d in a b c; do mkdir -p "$WORK/big/$d"; cp .samples/omerbenamram-evtx/security_big_sample.evtx "$WORK/big/$d/"; done
  python3 -I tools/peak_rss.py 64 -- $F timeline "$WORK/big" --out "$WORK/out-big" --sort-memory-mb 8
  wc -l "$WORK/out-big/timeline.jsonl"
  (cd "$WORK/big" && zip -qr -X "$WORK/big.zip" .)
  python3 -I tools/peak_rss.py 64 -- $F timeline "$WORK/big.zip" --out "$WORK/out-big-zip" --sort-memory-mb 8
  python3 -I tools/compare_runs.py --input-may-differ "$WORK/out-big" "$WORK/out-big-zip"
  python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["run"]["zip_spool"])' "$WORK/out-big-zip/manifest.json"
}
# 130,880 records: 10 copies of the public sample end to end
memory_mft() {
  local i; mkdir -p "$WORK/bigmft"
  for i in 1 2 3 4 5 6 7 8 9 10; do cat .samples/omerbenamram-mft/samples/MFT; done > "$WORK/bigmft/\$MFT"
  python3 -I tools/peak_rss.py 64 -- $F timeline "$WORK/bigmft" --out "$WORK/out-bigmft" --sort-memory-mb 8 --workers 1
  wc -l "$WORK/out-bigmft/timeline.jsonl"
}
# Plaso reads its own USN test image (the qcow2); Forensicat reads the files extracted from it.
plaso_usn_image() {
  $F timeline .usn-samples/tree/PLASO --out "$WORK/out-usn-plaso"
  l2t usn_plaso_image usnjrnl,mft "$PWD/.usn-samples/fetched/plaso/usnjrnl.qcow2"
  compare_l2t usn_plaso_image out-usn-plaso "$PWD/.usn-samples/tree/PLASO" \
    --map 'NTFS:\$Extend\$UsnJrnl:$J=vol/$Extend/$J' --map 'NTFS:\$MFT=vol/$MFT'
}

group_files() {
  local o
  par "run: EVTX and MFT samples (expect exit 3)" run_report $F 3 .samples "$WORK/out-linux" samples --bodyfile
  par "run: synthetic MFT" run_synth
  par "run: USN samples" run_report $F 0 .usn-samples/tree "$WORK/out-usn-linux" usn-samples --bodyfile
  par "run: pivot attack samples" run_attack
  par "install: python-evtx, libfsntfs, dissect.ntfs" reference_venv
  par "install: Plaso" plaso_venv
  par_wait

  # the longest first
  par "EVTX and MFT: l2tcsv against Plaso" plaso_l2t samples winevtx,mft "$PWD/.samples" out-linux
  par "EVTX: python-evtx, every record and field" python_evtx
  par "EVTX and MFT: body file read by Plaso" plaso_body out-linux
  par "USN: body file read by Plaso" plaso_body out-usn-linux
  par "EVTX: bounded memory, directory and ZIP" memory_evtx
  par "USN: bounded memory" memory_usn
  par "MFT: bounded memory" memory_mft
  par "EVTX and MFT: Info-ZIP ZIP equals the directory" samples_infozip
  par "EVTX and MFT: ZIP64 ZIP equals the directory" samples_py64
  par "EVTX and MFT: independent output check" verify_output "$WORK/out-linux" .samples
  par "EVTX and MFT: independent pivot check, synthetic cases" samples_pivots
  par "EVTX and MFT: exports and mactime" exports_mactime out-linux
  par "USN: exports and mactime" exports_mactime out-usn-linux
  par "USN: independent output and pivot check" output_pivots out-usn-linux .usn-samples/tree
  par "USN: dissect.ntfs and libfsntfs, every record, field and path" usn_references
  par "USN: ZIP equals the directory" infozip_tree .usn-samples/tree usn 0 out-usn-linux out-usn-zip usn-samples
  par "USN: l2tcsv against Plaso on its own image" plaso_usn_image
  par "attack samples: independent output, pivot and export checks" attack_checks
  par "EVTX: Windows' own rendering" windows_rendering
  for o in linux:samples pivots-linux:pivots usn-linux:none synth:none; do
    par "one row per program: ${o%%:*}" verify_programs "$WORK/out-${o%%:*}" "${o#*:}"
  done
  par "MFT: libfsntfs and fiwalk DFXML" libfsntfs
  par "synthetic MFT: libfsntfs and ground truth" libfsntfs_synth
  par "synthetic MFT: exports and mactime" exports_mactime out-synth
  par "synthetic MFT: body file read by Plaso" plaso_body out-synth
  par_wait
}

# --- registry and the other artifacts -----------------------------------------------------

# The registry samples again without their transaction logs, for the value-parser
# comparisons: neither Plaso nor regipy replays logs.
run_reg_primary() {
  mkdir -p "$WORK/reg-primary"
  (cd .samples-registry/input && tar -cf - --exclude='*.[lL][oO][gG][12]' .) | tar -xf - -C "$WORK/reg-primary"
  run_tree $F 3 "$WORK/reg-primary" "$WORK/out-regp-linux" ""
}
# without the SYSTEM hive, times stay local
run_logs_nozone() {
  mkdir -p "$WORK/logs-nozone"
  (cd .samples-logs && tar -cf - --exclude=./zone .) | tar -xf - -C "$WORK/logs-nozone"
  test ! -e "$WORK/logs-nozone/zone"
  run_tree $F 0 "$WORK/logs-nozone" "$WORK/out-logs-nozone" logs-samples --bodyfile
}
pypff_venv() {
  echo "$LIBPFF_PYTHON" > "$WORK/req-pff.txt"
  venv pypff-venv python3 --no-binary :all: --require-hashes -r "$WORK/req-pff.txt"
}
hindsight_venv() {
  venv hindsight-venv "$PY313" -r tools/browser-eval/requirements-hindsight.txt
  local commit=36beb3b929c23f202279c03dbc0ef264a7292a3b
  git init -q "$WORK/hindsight"
  git -C "$WORK/hindsight" fetch -q --depth 1 https://github.com/obsidianforensics/hindsight "$commit"
  git -C "$WORK/hindsight" checkout -q FETCH_HEAD
  test "$(git -C "$WORK/hindsight" rev-parse HEAD)" = "$commit"
  "$WORK/hindsight-venv/bin/python" -m pip install -q --no-deps "$WORK/hindsight"
  "$WORK/hindsight-venv/bin/python" -c 'import pyhindsight; print("Hindsight", pyhindsight.__version__)'
}
regipy_venv() {
  venv regipy-venv "$PY313" -r tools/registry-eval/requirements-regipy.txt
  "$WORK/regipy-venv/bin/python" -m pip freeze
}

yarp() { "$WORK/yarp-venv/bin/python" -I tools/registry-eval/yarp_check.py .samples-registry "$WORK/out-reg-linux" tests/fixtures/registry-expected-differences.json; }
folder_tables() {
  local commit
  commit=$(sed -n 's/^COMMIT = "\([0-9a-f]*\)"$/\1/p' tools/gen_folder_tables.py)
  echo "winshl-kb commit: $commit"
  git init -q "$WORK/winshl-kb"
  git -C "$WORK/winshl-kb" fetch -q --depth 1 https://github.com/libyal/winshl-kb "$commit"
  git -C "$WORK/winshl-kb" checkout -q FETCH_HEAD
  python3 -I tools/gen_folder_tables.py "$WORK/winshl-kb" > "$WORK/folders.rs"
  rustfmt --edition 2021 "$WORK/folders.rs"
  diff "$WORK/folders.rs" src/registry/artifacts/folders.rs
}
# 4 copies of the 36 MiB SOFTWARE sample, 4 workers, 8 MiB sort budget
memory_registry() {
  local i; mkdir -p "$WORK/bigreg"
  for i in 1 2 3 4; do cp .samples-registry/input/regipy/single/SOFTWARE "$WORK/bigreg/SOFTWARE-$i"; done
  python3 -I tools/peak_rss.py 400 -- $F timeline "$WORK/bigreg" --out "$WORK/out-bigreg" --workers 4 --sort-memory-mb 8
}
plaso_values() { # <name> <input> <output>
  events "values-$1" winreg "$2"
  report "$R/values-$1-compare.json" python3 -I tools/registry-eval/plaso_artifacts.py "$WORK/$3/timeline.jsonl" "$R/values-$1.jsonl" "$2" \
    --expect tests/fixtures/registry-artifacts-plaso-expected.json --name "$1"
}
regipy() { # <name> <input> <output>
  report "$R/regipy-$1-compare.json" "$WORK/regipy-venv/bin/python" -I tools/registry-eval/regipy_artifacts.py "$WORK/$3/timeline.jsonl" "$2" \
    --expect tests/fixtures/registry-artifacts-regipy-expected.json --name "$1"
}

shell_zip() {
  # Python's zipfile marks non-ASCII names as UTF-8; Info-ZIP here leaves
  # them unmarked, which Forensicat reads as code page 437 (with a warning).
  python3 -I -c 'import os, sys, zipfile
z = zipfile.ZipFile(sys.argv[2], "w", zipfile.ZIP_DEFLATED)
for d, _, fs in os.walk(sys.argv[1]):
    for f in sorted(fs):
        z.write(os.path.join(d, f), os.path.relpath(os.path.join(d, f), sys.argv[1]))
z.close()' .samples-shell "$Z/shell.zip"
  zip_equals shell 0 out-shell-linux out-shell-zip shell-samples
}
damaged() { # <mutated tree> <output> <expected exit> <evidence instance> [command prefix...]
  local tree="$1" out="$2" want="$3" instance="$4" rc; shift 4
  set +e
  timeout 600 "$@" $F timeline "$tree" --out "$out" --evidence-instance "$instance"
  rc=$?
  set -e
  echo "forensicat exit status: $rc"
  test "$rc" -eq "$want"
  verify_output "$out" "$tree" > "$out-check.json" || { cat "$out-check.json"; return 1; }
  verify_programs "$out"
  python3 -I -c 'import json,sys; m=json.load(open(sys.argv[1])); print(m["status"], m["totals"])' "$out/manifest.json"
}
shell_damaged() {
  python3 -I tools/shell-eval/mutate.py .samples-shell "$WORK/shell-mutated" 12
  damaged "$WORK/shell-mutated" "$WORK/out-shell-mutated" 3 mutated
  verify_programs "$WORK/out-shell-mutated" shell-damaged
}
# CRC-valid damage included
pst_damaged() {
  damaged .samples-pst-mutated "$WORK/out-pst-mutated" 0 pst-damaged python3 -I tools/peak_rss.py 1024 --
  if grep -q '"forensicat.decoder_panic"' "$WORK/out-pst-mutated/errors.jsonl"; then echo "a decoder panicked"; return 1; fi
}
# One Plaso run per parser group: with all of them in one run over the tree,
# Plaso 20261027 leaves ez-prefetch/Win10/DEVENV.EXE-854D7862.pf unparsed
# (docs/shell-artifacts.md). The four outputs are joined under one header.
plaso_shell() {
  local g S="$PWD/.samples-shell"
  l2t shell-prefetch prefetch "$S"
  l2t shell-lnk lnk "$S"
  l2t shell-olecf olecf,custom_destinations "$S"
  l2t shell-recycle recycle_bin,recycle_bin_info2 "$S"
  { head -n1 "$R/shell-prefetch.l2t.csv"; for g in prefetch lnk olecf recycle; do tail -n +2 "$R/shell-$g.l2t.csv"; done; } > "$R/shell.l2t.csv"
  compare_l2t shell out-shell-linux "$S"
}
# The text logs: one Plaso run per parser, with --timezone America/New_York (the zone of
# the SYSTEM hive in zone/, which Forensicat converts with), and psort -a so no row is
# deduplicated away. Plaso 20261027 reads nothing from its own windows_firewall.log,
# because it requires a space after '#Software: Microsoft Windows Firewall' that the file
# lacks; it also reads a copy with the space added, which is compared under the original's
# path (docs/text-logs.md).
plaso_logs() {
  local g L="$PWD/.samples-logs"
  zoned() { plaso_run "$1" "$2" "$3" l2tcsv l2t.csv -- --timezone America/New_York -- -a; }
  mkdir -p "$R/fw"
  sed 's/^#Software: Microsoft Windows Firewall$/& /' .samples-logs/plaso/firewall/windows_firewall.log > "$R/fw/windows_firewall.log"
  zoned logs-pca winpca_db0,winpca_dic "$L"
  zoned logs-setupapi text/setupapi "$L"
  zoned logs-fw text/winfirewall "$L"
  zoned logs-fwspace text/winfirewall "$R/fw"
  zoned logs-ps text/powershell_transcript "$L"
  zoned logs-def windefender_history "$L"
  test "$(wc -l < "$R/logs-fw.l2t.csv")" -eq 1
  { head -n1 "$R/logs-pca.l2t.csv"; for g in pca setupapi fw fwspace ps def; do tail -n +2 "$R/logs-$g.l2t.csv"; done; } > "$R/logs.l2t.csv"
  compare_l2t logs out-logs-linux "$L" \
    --skip zone/ --map "OS:$R/fw/windows_firewall.log=plaso/firewall/windows_firewall.log"
}

# Every value the generator wrote is in truth.json and checked back.
browser_synthetic() {
  python3 -I tools/browser-eval/make_synthetic.py check "$WORK/brsyn" "$WORK/out-brsyn-linux"
  output_pivots out-brsyn-linux "$WORK/brsyn/input"
}
BROWSER_PLUGINS=sqlite/chrome_8_history,sqlite/chrome_27_history,sqlite/chrome_17_cookies,sqlite/chrome_66_cookies,sqlite/chrome_autofill,sqlite/chrome_extension_activity,sqlite/firefox_history,sqlite/firefox_downloads,sqlite/firefox_118_downloads,sqlite/firefox_2_cookies,sqlite/firefox_10_cookies
plaso_browser() { # <name> <input> <output>
  events "br-$1" "$BROWSER_PLUGINS" "$2"
  report "$R/br-$1-compare.json" python3 -I tools/browser-eval/plaso_browser.py "$WORK/$3" "$R/br-$1.jsonl" "$2" \
    --expect tests/fixtures/browser-plaso-expected.json --name "$1"
}
hindsight() { # <name> <input> <output>
  report "$R/hindsight-$1-compare.json" python3 -I tools/browser-eval/hindsight_browser.py "$WORK/$3" "$2" "$WORK/hindsight-venv/bin/python" "$WORK/hindsight/hindsight.py" "$WORK/hs-$1" \
    --expect tests/fixtures/browser-hindsight-expected.json --name "$1"
}

srum_dissect() {
  "$WORK/dissect-esedb-venv/bin/python" -I tools/srum-eval/dissect_srum.py "$WORK/out-srum-linux" .samples-srum \
    --expect tests/fixtures/srum-dissect-expected.json
}
srum_plaso() {
  events srum esedb/srum "$PWD/.samples-srum"
  python3 -I tools/srum-eval/plaso_srum.py "$WORK/out-srum-linux" "$R/srum.jsonl" "$PWD/.samples-srum" \
    --expect tests/fixtures/srum-plaso-expected.json
}

winact_checks() {
  output_pivots out-winact-linux .samples-winact
  verify_exports "$WORK/out-winact-linux" l2tcsv,bodyfile
}
winact_synthetic() {
  python3 -I tools/winact-eval/make_synthetic.py check "$WORK/winsyn" "$WORK/out-winsyn-linux"
  verify_output "$WORK/out-winsyn-linux" "$WORK/winsyn/input"
  verify_exports "$WORK/out-winsyn-linux" l2tcsv,bodyfile
}
winact_dissect() {
  "$WORK/dissect-winact-venv/bin/python" -I tools/winact-eval/dissect_winact.py "$WORK/out-winact-linux" .samples-winact \
    --expect tests/fixtures/winact-dissect-expected.json
}
WINACT_PLUGINS=sqlite/windows_timeline,sqlite/windows_push_notification,esedb/msie_webcache
winact_plaso() {
  events winact-events "$WINACT_PLUGINS" "$PWD/.samples-winact"
  python3 -I tools/winact-eval/plaso_winact.py "$WORK/out-winact-linux" "$R/winact-events.jsonl" "$PWD/.samples-winact" \
    --expect tests/fixtures/winact-plaso-expected.json
}

pst_references() {
  local T="$WORK/pst-ref" f b pairs=() lspairs=(); mkdir -p "$T"
  for f in .samples-pst/*; do
    b=$(basename "$f")
    "$WORK/pypff-venv/bin/python" -I tools/pst-eval/pypff_pst.py "$f" > "$T/$b.jsonl"
    pairs+=("$b=$T/$b.jsonl")
  done
  python3 -I tools/pst-eval/compare.py "$WORK/out-pst-linux" "${pairs[@]}" > "$T/compare.json" || { cat "$T/compare.json"; return 1; }
  python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); [print(k, v["forensicat_messages"], v["values_compared"], v["differences"]) for k, v in d.items()]' "$T/compare.json"
  # lspst lists every message of these four; it cannot read the wVer 36 OSTs
  # or passworded.pst, and lists dist-list.pst's contact by name, so those are not compared
  for b in go-32-bit.pst go-enron.pst pe-enron.pst tika-testPST.pst; do
    lspst ".samples-pst/$b" > "$T/$b.lspst.txt"
    lspairs+=("$b=$T/$b.lspst.txt")
  done
  python3 -I tools/pst-eval/lspst_compare.py "$WORK/out-pst-linux" "${lspairs[@]}"
}

# made-up process lists beside real event logs, Prefetch files, SRUM and Amcache
live_joins() {
  bash tools/live-eval/samples.sh $F . "$WORK/live-joins"
  mv "$WORK/live-joins/all" "$WORK/out-live-linux"
}

group_hives() {
  local o
  # Exit 3: some of these hives are dirty and their logs are not published with them.
  par "run: SRUM samples (expect exit 3)" run_report $F 3 .samples-srum "$WORK/out-srum-linux" srum-samples --bodyfile
  par "run: registry samples (expect exit 3)" run_report $F 3 .samples-registry/input "$WORK/out-reg-linux" registry-samples --bodyfile
  par "run: registry samples without logs (expect exit 3)" run_reg_primary
  par "run: registry value samples (expect exit 3)" run_tree $F 3 .samples-registry-artifacts/input "$WORK/out-art-linux" registry-artifact-samples --bodyfile
  par "run: Prefetch, LNK, jump lists, Recycle Bin" run_report $F 0 .samples-shell "$WORK/out-shell-linux" shell-samples --bodyfile
  par "run: text logs and Defender" run_report $F 0 .samples-logs "$WORK/out-logs-linux" logs-samples --bodyfile
  par "run: text logs without the SYSTEM hive" run_logs_nozone
  par "run: browser samples" run_report $F 0 .samples-browser "$WORK/out-br-linux" browser-samples --bodyfile
  par "run: synthetic browser tree" run_report $F 0 "$WORK/brsyn/input" "$WORK/out-brsyn-linux" browser-synthetic --bodyfile
  par "run: Windows Timeline, notifications, WebCache" run_report $F 0 .samples-winact "$WORK/out-winact-linux" winact-samples --bodyfile
  par "run: synthetic Timeline tree (expect exit 3)" run_tree $F 3 "$WORK/winsyn/input" "$WORK/out-winsyn-linux" winact-synthetic --bodyfile
  par "live data: joins of 1,201 processes, every field" live_joins
  par "run: PST and OST samples" run_report $F 0 .samples-pst "$WORK/out-pst-linux" pst-samples --bodyfile
  par "install: Plaso" plaso_venv
  par "install: yarp" venv yarp-venv python3 "$YARP"
  par "install: regipy" regipy_venv
  par "install: Hindsight" hindsight_venv
  par "install: dissect.esedb" venv dissect-esedb-venv python3 -r tools/srum-eval/requirements-dissect.txt
  par "install: dissect for Timeline and WebCache" venv dissect-winact-venv python3 -r tools/winact-eval/requirements-dissect.txt
  par "install: libpff" pypff_venv
  par_wait

  # the longest first
  par "registry: body file read by Plaso" plaso_body out-reg-linux
  par "registry: l2tcsv against Plaso" plaso_l2t registry winreg "$PWD/.samples-registry/input" out-reg-linux
  par "SRUM: exports and mactime" exports_mactime out-srum-linux
  par "SRUM: ZIP equals the directory" zip_tree .samples-srum srum 3 out-srum-linux out-srum-zip srum-samples
  par "SRUM: independent output and pivot check" output_pivots out-srum-linux .samples-srum
  par "SRUM: dissect.esedb, every value" srum_dissect
  par "SRUM: Plaso's plugin, every value" srum_plaso
  par "registry values: Plaso's plugins" plaso_values art "$PWD/.samples-registry-artifacts/input" out-art-linux
  par "registry values, no logs: Plaso's plugins" plaso_values registry_primary_only "$WORK/reg-primary" out-regp-linux
  par "registry values: regipy" regipy art "$PWD/.samples-registry-artifacts/input" out-art-linux
  par "registry values, no logs: regipy" regipy registry_primary_only "$WORK/reg-primary" out-regp-linux
  par "registry: independent output and pivot check" output_pivots out-reg-linux .samples-registry/input
  par "registry, no logs: independent output check" verify_output "$WORK/out-regp-linux" "$WORK/reg-primary"
  par "registry values: independent output and pivot check" output_pivots out-art-linux .samples-registry-artifacts/input
  par "registry: yarp key by key" yarp
  par "registry: ZIP equals the directory" infozip_tree .samples-registry/input registry 3 out-reg-linux out-reg-zip registry-samples
  par "registry: bounded memory" memory_registry
  par "registry: folders.rs is generated from the pinned winshl-kb commit" folder_tables

  par "text logs: l2tcsv against Plaso" plaso_logs
  par "text logs: independent output and pivot check" output_pivots out-logs-linux .samples-logs
  par "text logs, no SYSTEM hive: independent output and pivot check" output_pivots out-logs-nozone "$WORK/logs-nozone"

  par "shell: l2tcsv against Plaso" plaso_shell
  par "shell: independent output and pivot check" output_pivots out-shell-linux .samples-shell
  par "shell: ZIP equals the directory" shell_zip
  par "shell: damaged copies end in bounded time" shell_damaged

  par "browsers: independent output and pivot check" output_pivots out-br-linux .samples-browser
  par "browsers, synthetic: ground truth, output and pivot check" browser_synthetic
  par "browsers: ZIP equals the directory" zip_tree .samples-browser browser 0 out-br-linux out-br-zip browser-samples
  par "browsers, synthetic: ZIP equals the directory" zip_tree "$WORK/brsyn/input" brsyn 0 out-brsyn-linux out-brsyn-zip browser-synthetic
  par "browsers: l2tcsv against Plaso" plaso_l2t browser sqlite "$PWD/.samples-browser" out-br-linux
  par "browsers, synthetic: l2tcsv against Plaso" plaso_l2t browser_synthetic sqlite "$WORK/brsyn/input" out-brsyn-linux
  par "browsers: Plaso's plugins, every field" plaso_browser public-samples "$PWD/.samples-browser" out-br-linux
  par "browsers, synthetic: Plaso's plugins, every field" plaso_browser synthetic "$WORK/brsyn/input" out-brsyn-linux
  par "browsers: Hindsight, every record" hindsight public-samples "$PWD/.samples-browser" out-br-linux
  par "browsers, synthetic: Hindsight, every record" hindsight synthetic "$WORK/brsyn/input" out-brsyn-linux

  par "Timeline and WebCache: independent output, pivot and export check" winact_checks
  par "Timeline, synthetic: ground truth, output and exports" winact_synthetic
  par "Timeline and WebCache: dissect, every value" winact_dissect
  par "Timeline and WebCache: ZIP equals the directory" zip_tree .samples-winact winact 0 out-winact-linux out-winact-zip winact-samples
  par "Timeline and WebCache: l2tcsv against Plaso" plaso_l2t winact "$WINACT_PLUGINS" "$PWD/.samples-winact" out-winact-linux
  par "Timeline and WebCache: Plaso's plugins, every value" winact_plaso

  par "PST: independent output and pivot check" output_pivots out-pst-linux .samples-pst
  par "PST: libpff every value, libpst every subject" pst_references
  par "PST: damaged copies end in bounded time and memory" pst_damaged
  par "PST: ZIP equals the directory" zip_tree .samples-pst pst 0 out-pst-linux out-pst-zip pst-samples

  for o in reg art shell logs srum winact winsyn br:none brsyn:none pst:none; do
    par "one row per program: ${o%%:*}" verify_programs "$WORK/out-${o%%:*}-linux" "${o#*:}"
  done
  par "one row per program: registry, no logs" verify_programs "$WORK/out-regp-linux" regp
  par "one row per program: logs, no SYSTEM hive" verify_programs "$WORK/out-logs-nozone" logs-nozone
  for o in reg art shell logs br brsyn pst; do par "$o: exports and mactime" exports_mactime out-$o-linux; done
  par "logs, no SYSTEM hive: exports and mactime" exports_mactime out-logs-nozone
  for o in art shell logs br brsyn; do par "$o: body file read by Plaso" plaso_body out-$o-linux; done
  par_wait
}

case "${1:-}" in
  files) group_files ;;
  hives) group_hives ;;
  *) echo "usage: $0 files|hives" >&2; exit 64 ;;
esac
