#!/usr/bin/env bash
# The native Windows run of every sample tree must give the Linux run's outputs, byte for
# byte (run metadata excluded). Called by the compare job of .github/workflows/ci.yml.
#   scripts/ci/compare-outputs.sh <folder with the Linux outputs> <folder with the Windows outputs>
# A tree missing on either side fails the check.
set -euo pipefail
cd "$(dirname "$0")/../.."
source scripts/ci/par.sh
linux="$1"; windows="$2"
same() { python3 -I tools/compare_runs.py "$linux/$1" "$windows/$2"; }
par "EVTX and MFT" same out-linux out-samples-win
for t in reg art usn pivots shell logs br brsyn srum live winact winsyn pst; do
  par "$t" same "out-$t-linux" "out-$t-win"
done
par "Sigma rules" same forensicat-sigmahq sigma/out-msvc
par_wait
