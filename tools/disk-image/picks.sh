#!/usr/bin/env bash
# A disk image gives forensicat the files that pounce takes from the same drives (test only).
#
# usage: picks.sh <folder with pounce and forensicat> <new work folder>     (as root, for ntfs-3g)
#
# Two NTFS volumes, a system drive and another one, get a file for every target of the Windows
# list (target_tree.py). pounce reads them as volume images, then as mounted folders; forensicat
# reads one disk with both as partitions. pick_check.py compares what each took.
set -euo pipefail
B=$(realpath "$1"); W=$2; HERE=$(dirname "$(realpath "$0")")
LIST=$HERE/../../crates/pounce/targets/windows.yaml
mkdir "$W"; cd "$W"; mkdir sys oth
trap 'umount sys oth 2>/dev/null || true' EXIT
for v in sys oth; do
  truncate -s 400M $v.raw
  mkntfs -q -F -Q $v.raw > /dev/null
  ntfs-3g $v.raw $v
  python3 -I "$HERE/target_tree.py" "$LIST" $v $([ $v = sys ] || echo --other)
  umount $v
done
truncate -s 802M disk.raw
T=EBD0A0A2-B9E5-4433-87C0-68B6B72699C7
printf 'label: gpt\nstart=2048, size=819200, type=%s\nstart=821248, size=819200, type=%s\n' $T $T | sfdisk -q disk.raw
dd if=oth.raw of=disk.raw bs=1M seek=1 conv=notrunc status=none
dd if=sys.raw of=disk.raw bs=1M seek=401 conv=notrunc status=none

partial() { "$@" || [ $? -eq 3 ]; } # files that only have the right name do not decode
partial "$B/forensicat" timeline disk.raw --out image > image.log
"$B/pounce" --foreground --source sys.raw --source-volume D:=oth.raw --out volumes > volumes.log
ntfs-3g -o ro sys.raw sys; ntfs-3g -o ro oth.raw oth
"$B/pounce" --foreground --source sys --os windows --source-volume D:=oth --out folders > folders.log
umount sys oth
for c in volumes folders; do
  echo "== pounce on the two drives as $c"
  python3 -I "$HERE/pick_check.py" $c/pounce_*.manifest.json image C:=p2 D:=p1
done
