#!/usr/bin/env bash
# Compare what Forensicat reads from folder indexes, $MFT record ends and $LogFile with
# dfir_ntfs and The Sleuth Kit on the pinned samples, and, where a volume can be mounted, with
# what was really done on it (docs/ntfs-deep.md). Test tooling only.
#   usage: tools/ntfs-eval/run.sh <forensicat> <samples> <work dir> <dfir_ntfs checkout>
# Needs fls and icat; the volume needs mkntfs, ntfs-3g and root (it is left out without them
# only when NO_VOLUME=1 is set).
set -euo pipefail
f="$(realpath "$1")" s="$(realpath "$2")" d="$(realpath "$4")"
here="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$3"; w="$(realpath "$3")"
expected="$here/../../tests/fixtures/ntfs-names-expected.json"
timeline() { local rc=0; "$f" timeline "$1" --out "$2" --evidence-instance ntfs || rc=$?; [ "$rc" = "$3" ]; }

files() { # the exported files
  mkdir "$w/files"
  cp -r "$s/mftecmd" "$s/szechuan" "$s/dfir_ntfs" "$w/files/"
  timeline "$w/files" "$w/out-files" 3 # one record of a sample is marked bad
  python3 -I "$here/names_check.py" "$d" "$w/out-files" "$w/files" --expected "$expected"
  python3 -I "$here/logfile_check.py" "$d" "$w/out-files" "$w/files"
}
image() { # <image> <volume's name> <volume's first sector>: the volume, and its log extracted
  timeline "$s/images/$1" "$w/out-$1" 0
  python3 -I "$here/names_check.py" "$d" "$w/out-$1" "$s/images/$1" --offset $((512 * $3)) --fls fls
  mkdir -p "$w/$1/$2"
  icat -o "$3" "$s/images/$1" 2 > "$w/$1/$2/\$LogFile"
  icat -o "$3" "$s/images/$1" 0 > "$w/$1/$2/\$MFT"
  # (the log of the third image is empty)
  [ "$1" = ntfs3_attrlist.raw ] || python3 -I "$here/logfile_check.py" "$d" "$w/out-$1" "$w/$1"
  # the files extracted by another tool give the same events as the image
  timeline "$w/$1" "$w/out-$1-files" 0
  python3 -I "$here/same_events.py" "$w/out-$1" "$w/out-$1-files"
}
volume() {
  truncate -s 64M "$w/volume.img"
  mkntfs -q -F -c 4096 -p 0 -H 16 -S 63 "$w/volume.img"
  mkdir "$w/mnt"
  ntfs-3g "$w/volume.img" "$w/mnt"
  python3 -I "$here/volume_truth.py" make "$w/mnt" "$w/truth.json" || { umount "$w/mnt"; return 1; }
  umount "$w/mnt"
  timeline "$w/volume.img" "$w/out-volume" 0
  python3 -I "$here/volume_truth.py" check "$w/out-volume" "$w/truth.json" --at-least 70
  python3 -I "$here/names_check.py" "$d" "$w/out-volume" "$w/volume.img" --fls fls
}
source "$here/../../scripts/ci/par.sh"
par "exported files" files
par "test.ntfs.dd" image test.ntfs.dd volume 0
par "ntfs_index.raw" image ntfs_index.raw p1 128
par "ntfs3_attrlist.raw" image ntfs3_attrlist.raw volume 0
[ "${NO_VOLUME:-0}" = 1 ] || par "a volume with known changes" volume
par_wait
