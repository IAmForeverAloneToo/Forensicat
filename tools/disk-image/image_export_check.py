"""Compare a Forensicat run on a disk image with Plaso's image_export (test tooling only).

usage: python -I tools/disk-image/image_export_check.py <forensicat-output-dir> <image_export-dir>

<forensicat-output-dir> is a run with --image-files all on an image holding one
volume (with or without shadow copies); <image_export-dir> is what

  image_export --partitions all --vss_stores all --include_duplicates -w <dir> <image>

wrote for the same image. image_export writes the live volume at the top of
<dir> and shadow copy N under vssN/ (counted from 1, oldest first, like Forensicat);
it writes each character of PathHelper._DIRTY_CHARACTERS (control characters,
"/", "!$%&*+:;<>?@|~" and DEL) as "_" and a data stream as "<file>_<stream>"
(see _CreateSanitizedDestination and _SanitizeExportPathSegments in
plaso/cli/image_export_tool.py and PathHelper.SanitizePathSegments in
plaso/engine/path_helper.py, Plaso 20261027), so Forensicat's "$Secure:$SDS" is
image_export's "_Secure__SDS" and an event log channel's "%4" is "_4".

Every file both export must have the same SHA-256. Files only one of them
exports are printed with the reason when it is one of these, and fail the
check otherwise:
  empty_link     a 0-byte file image_export does not export: in the dfVFS
                 sample this is a_link, a symbolic link (istat shows an empty
                 $DATA and a $REPARSE_POINT); Forensicat reads its empty $DATA and
                 never follows the link
  name_taken     a live file named vss1, vss2, ...: image_export's own
                 snapshot folder of that name is in its place
  hard_link      a second name of a hard-linked file: image_export exports
                 every name, sootmark-disk lists one (Forensicat must have the same
                 content under another name; tsk_check.py checks the inode)
  folder_indexes Forensicat's own <volume>/$I30, made of the folders' indexes, which
                 image_export does not export (tsk_check.py compares its bytes)
"""
import hashlib
import json
import os
import re
import sys

# plaso/engine/path_helper.py PathHelper._DIRTY_CHARACTERS (os.path.sep is "/"
# on the Linux runner; ":" separates Forensicat's stream name, which image_export
# joins with "_" as well)
DIRTY = frozenset([chr(c) for c in range(0x20)] + list("/!$%&*+:;<>?@|~") + ["\x7f"])


def sanitize(path):
    return "/".join("".join("_" if ch in DIRTY else ch for ch in seg) for seg in path.split("/"))


def sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def main():
    out_dir, ie = sys.argv[1:3]
    m = json.load(open(os.path.join(out_dir, "manifest.json"), encoding="utf-8"))
    vols = [v for v in m["input"]["volumes"] if v.get("evidence_instance")]
    if len(vols) != 1 or "all" not in m["input"]["selection"]:
        print("needs a run with --image-files all on an image holding one readable volume")
        return 1
    live = vols[0]["label"]
    forensicat = {}
    for f in m["files"]:
        top, rest = f["relative_path"].split("/", 1)
        if top == live:
            pre = ""
        else:
            pre = "vss%s/" % re.fullmatch(re.escape(live) + r"-vss(\d+)", top).group(1)
        forensicat[pre + sanitize(rest)] = (f["relative_path"], f["sha256"], f["size"])
    plaso = {}
    for root, _, names in os.walk(ie):
        for n in names:
            a = os.path.join(root, n)
            rel = os.path.relpath(a, ie).replace(os.sep, "/")
            if rel == "hashes.json":
                continue
            plaso[rel] = sha(a)
    bad, same, known = 0, 0, 0
    for k in sorted(set(forensicat) | set(plaso)):
        if k in forensicat and k in plaso:
            if forensicat[k][1] == plaso[k]:
                same += 1
            else:
                print("DIFFERENT %s: Forensicat %s, image_export %s" % (forensicat[k][0], forensicat[k][1][:16], plaso[k][:16]))
                bad += 1
        elif k in forensicat:
            rel, digest, size = forensicat[k]
            name = k.rsplit("/", 1)[-1]
            if rel.count("/") == 1 and name == "_I30":
                print("folder_indexes %s (%d bytes)" % (rel, size))
                known += 1
                continue
            if re.fullmatch(r"vss\d+", k) and any(p.startswith(k + "/") for p in plaso):
                print("name_taken  %s (image_export's %s/ folder is in its place)" % (rel, k))
                known += 1
            elif size == 0 and not name.startswith("_"):
                print("empty_link  %s (0 bytes; not exported by image_export)" % rel)
                known += 1
            else:
                print("ONLY Forensicat  %s" % rel)
                bad += 1
        elif any(d == plaso[k] for _, d, _ in forensicat.values()):
            print("hard_link   %s (Forensicat has the same content under another name)" % k)
            known += 1
        else:
            print("ONLY image_export %s" % k)
            bad += 1
    print("same SHA-256: %d; known differences: %d" % (same, known))
    print("image_export_check:", "FAILED, %d difference(s)" % bad if bad else "passed")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
