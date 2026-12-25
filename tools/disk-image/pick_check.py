"""Check that a disk image gives forensicat the files pounce takes from the same drives (test only).

usage: python -I tools/disk-image/pick_check.py <pounce manifest> <forensicat output> <X:=label>... [--live]

The manifest is of a run of pounce in its standard profile, on the drives as folders or as
images. <X:=label> says which volume of the image each of its drives is (C:=p2). Every file it
stored, and every secret it recorded with its hash, must be among those forensicat read from the
image, with the same SHA-256. What forensicat read besides must be as many files as its manifest
counts under `selected_by_rule`: those found wherever they lie, by the list's `anywhere` rules.
The NTFS metadata is left out where pounce read a folder, which has none; with --live, for a run
on a volume that was in use, it has to be there but may have changed since.

Exit status 1 when a file is missing on either side or differs.
"""
import json
import sys
from pathlib import Path

LIVE = "--live" in sys.argv
DRIVES = dict(a.split("=", 1) for a in sys.argv[3:] if a != "--live")


def rel(source):
    """A path of pounce's (C:\\a\\b) as forensicat names it (p2/a/b), whatever the case."""
    if source[:2] not in DRIVES or source[2:3] != "\\":
        return None
    return f"{DRIVES[source[:2]]}/{source[3:]}".replace("\\", "/").lower()


def is_metadata(path):
    """Whether a path below a volume's label is NTFS's own ($MFT, $Extend/$UsnJrnl:$J)."""
    return path.startswith("$") and not path.lower().startswith("$recycle.bin")


def main():
    m = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    out = json.loads((Path(sys.argv[2]) / "manifest.json").read_text(encoding="utf-8"))
    took, bad = {}, []
    for f in m["files"] + m["sensitive_files"]:
        r = rel(f["source"])
        if r is None:
            continue  # a listing that pounce wrote itself
        if f.get("error") or not f.get("sha256"):
            bad.append(f"pounce could not read {f['source']}: {f.get('error')}")
        elif took.setdefault(r, f["sha256"]) != f["sha256"]:
            bad.append(f"pounce read {f['source']} twice, and it differs")
    labels = set(DRIVES.values())
    folders = {v for v in labels if f"{v}/$mft" not in took}
    read = {}
    for f in out["files"]:
        label, path = f["relative_path"].split("/", 1)
        # $I30 is made by forensicat, of the volume's folder indexes
        if label in labels and path != "$I30" and not (is_metadata(path) and label in folders):
            read[f["relative_path"].lower()] = f["sha256"]
    bad += [f"only pounce takes {p}" for p in sorted(set(took) - set(read))]
    for p in sorted(set(took) & set(read)):
        if took[p] != read[p] and not (LIVE and is_metadata(p.split("/", 1)[1])):
            bad.append(f"{p} differs")
    counts = [v for v in out["input"]["listing"] if v["label"] in labels]
    by_target = sum(
        n
        for v in counts
        for t, n in v["selected_by_target"].items()
        if v["label"] not in folders or not t.endswith(".ntfs_metadata")
    )
    by_rule = sum(n for v in counts for n in v["selected_by_rule"].values())
    more = sorted(set(read) - set(took))
    print(f"pounce: {len(took)} files; forensicat: the same {by_target}, and {by_rule} wherever they lie")
    for p in more:
        print("  besides:", p)
    if len(more) != by_rule or len(took) != by_target:
        bad.append(f"{len(more)} files besides pounce's {len(took)}, not {by_rule} besides {by_target}")
    if len(took) < 100:
        bad.append("too few files to say anything")
    for b in bad[:50]:
        print("FAIL", b)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
