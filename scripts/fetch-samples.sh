#!/usr/bin/env bash
# Download the pinned public samples listed in a lock file (default:
# tests/fixtures/samples.lock, the EVTX and $MFT samples) into a directory
# (default: .samples/) and verify every SHA-256.
# usage: scripts/fetch-samples.sh [dest] [lock-file]
# For registry samples: scripts/fetch-samples.sh .samples-registry tests/fixtures/registry-samples.lock
# For pivot samples:    scripts/fetch-samples.sh .samples-pivots tests/fixtures/pivot-samples.lock
# For Prefetch, LNK, jump list and Recycle Bin samples:
#                       scripts/fetch-samples.sh .samples-shell tests/fixtures/shell-samples.lock
# A lock row with a 7th column is an .xz file upstream: the download is checked
# against column 6, decompressed (Python's lzma module), and the result checked
# against column 7. A 7th column of the form zip:<member>|<sha256> means the
# upstream file is a ZIP archive: the download is checked against column 6,
# the named member is extracted (Python's zipfile module) and checked against
# the SHA-256 after the "|". A 7th column 7z:<member>|<sha256> is the same for
# a 7-Zip archive (extracted with the 7z command, 7-Zip or p7zip). An archive
# is downloaded once per run.
# For SRUM databases:   scripts/fetch-samples.sh .samples-srum tests/fixtures/srum-samples.lock
# A 7th column gz:<sha256> means the upstream file is gzip-compressed: the download is checked
# against column 6, decompressed (Python's gzip module) and checked against the SHA-256. A repo
# column lfs:<owner>/<repo> names a file the repository keeps in Git LFS: it is downloaded from
# media.githubusercontent.com, which serves the LFS object, not the pointer.
# A 7th column zst:<sha256> is the same for a Zstandard-compressed file (decompressed with the zstd command).
# For Windows Timeline, push notification and WebCache databases:
#                       scripts/fetch-samples.sh .samples-winact tests/fixtures/winact-samples.lock
# For scheduled task files and BITS databases:
#                       scripts/fetch-samples.sh .samples-task-bits tests/fixtures/task-bits-samples.lock
# For PCA, SetupAPI, firewall, transcript and Defender samples:
#                       scripts/fetch-samples.sh .samples-logs tests/fixtures/logs-samples.lock
# For systemd journals: scripts/fetch-samples.sh .samples-journal tests/fixtures/journal-samples.lock
# The samples are NOT committed to this repository; see docs/samples.md for why.
# The work is done by scripts/fetch_samples.py (Python and curl): it checks what is already
# there, downloads the rest 16 at a time, and checks every file again.
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
dest="${1:-$here/.samples}"
lock="${2:-$here/tests/fixtures/samples.lock}"
for c in python3 python; do
  if command -v "$c" >/dev/null && "$c" -c 'import lzma' 2>/dev/null; then
    exec "$c" -I "$here/scripts/fetch_samples.py" "$dest" "$lock"
  fi
done
echo "fetch-samples: needs Python 3 with lzma" >&2
exit 1
