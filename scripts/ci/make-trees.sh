#!/usr/bin/env bash
# Build the sample trees that need Linux tools or a generator, once, so that every job
# (the Windows ones too) reads the same bytes. Called by the "trees" job of ci.yml.
#   .usn-samples/            plaso's USN test volume extracted with qemu-img and Sleuth Kit
#   $WORK/fsntfsinfo-plaso.txt  libfsntfs' reading of that volume
#   $WORK/brsyn              browser databases made from Chromium's own schemas, with truth.json
#   $WORK/winsyn             Timeline, notification and damaged WebCache databases, with the truth
set -euo pipefail
cd "$(dirname "$0")/../.."
WORK="${WORK:-${RUNNER_TEMP:?set WORK or RUNNER_TEMP}}"
bash scripts/fetch-samples.sh .samples-browser-schema tests/fixtures/browser-schema.lock
bash scripts/fetch-samples.sh .samples-winact tests/fixtures/winact-samples.lock
bash scripts/fetch-samples.sh .usn-samples/fetched tests/fixtures/usn-samples.lock
FSNTFSINFO_OUT="$WORK/fsntfsinfo-plaso.txt" bash scripts/prepare-usn-samples.sh .usn-samples/fetched .usn-samples/tree
python3 -I tools/browser-eval/make_synthetic.py make "$WORK/brsyn" .samples-browser-schema/history.70.sql .samples-browser-schema/version_163.sql
W=.samples-winact
python3 -I tools/winact-eval/make_synthetic.py make "$WORK/winsyn" \
  "$W/museum/Windows/WindowsTimeline/Win10/RathbunVM/ActivitiesCache.db" \
  "$W/museum/Windows/WindowsNotificationDB/Win11/wpndatabase.db" "$W/plaso/WebCacheV01.dat"
