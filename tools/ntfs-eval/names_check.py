"""Compare the deleted names Forensicat finds in folder indexes and in the
unused end of $MFT records with dfir_ntfs and The Sleuth Kit. Test tooling
only: Forensicat never runs or links either.

usage: python -I tools/ntfs-eval/names_check.py <dfir_ntfs checkout> <output-dir> <input>
           [--offset BYTES] [--fls fls] [--expected FILE]

<input> is the raw image (then the volume at --offset) or the directory
Forensicat read.

For every $MFT, the names dfir_ntfs carves from each record's unused end, and
for every folder index those it carves from the unused end of its blocks, are
taken with their folder, namespace, sizes, attributes and four raw FILETIMEs.
Without those that only repeat what the record or the index still lists, they
must be the ones on Forensicat's timeline: no more and no fewer, except names
with a time dfir_ntfs takes for impossible (before 1997 or after 2060), which
are listed. For an image, every deleted name `fls -rd` gives, unless the same
path is still in use, must be on the timeline too: from an index, a record's
unused end, or a free $MFT record.

Exit status 1 on any difference that is not listed with --expected.
"""
import argparse
import collections
import json
import os
import re
import struct
import subprocess
import sys

ap = argparse.ArgumentParser()
ap.add_argument("dfir_ntfs")
ap.add_argument("out")
ap.add_argument("input")
ap.add_argument("--offset", type=int, default=0)
ap.add_argument("--fls")
ap.add_argument("--expected", help="JSON: {file: {kind of difference: count}}")
args = ap.parse_args()
sys.path.insert(0, args.dfir_ntfs)
from dfir_ntfs import MFT, Attributes  # noqa: E402

NS = {0: "POSIX", 1: "Win32", 2: "DOS", 3: "Win32AndDos"}
KEYS = ("created", "modified", "entry_modified", "accessed")


def key(value):
    """A $FILE_NAME value as (folder, (name, namespace, attributes, size, allocated, times))."""
    parent = struct.unpack_from("<Q", value)[0]
    n = value[0x40]
    name = value[0x42:0x42 + 2 * n].decode("utf-16-le", "replace")
    allocated, size, attributes = struct.unpack_from("<QQI", value, 0x28)
    folder = None if parent == 0xFFFFFFFFFFFFFFFF else (parent & 0xFFFFFFFFFFFF, parent >> 48)
    return folder, (name, NS.get(value[0x41]), attributes, size, allocated, struct.unpack_from("<4Q", value, 8))


def carve(slack):
    return [key(bytes(n.value)) for n in slack.carve()]


def entries(node):
    out = []
    for e in node.index_entries():
        v = e.get_attribute()
        if v is not None and len(v) > 66:
            out.append(key(bytes(v)))
    return out


def left(found, listed):
    """Names that say something the listed ones do not, each once, with the folders
    its copies give. Folders are None, or not one at all, where they were overwritten."""
    seen, out = {k for _, k in listed}, collections.defaultdict(set)
    for folder, k in found:
        if k not in seen:
            out[k].add(folder)
    return [(frozenset(folders), k) for k, folders in out.items()]


def record_names(data):
    """{record: names} from the unused ends of the records of an $MFT."""
    size = struct.unpack_from("<I", data, 0x1C)[0]
    out = {}
    for i in range(len(data) // size):
        buf = data[i * size:(i + 1) * size]
        if buf[:4] != b"FILE":
            continue
        try:
            frs = MFT.FileRecordSegment(buf)
            slack = frs.get_slack()
        except MFT.MasterFileTableException:
            continue
        if slack is None:
            continue
        found = carve(slack)
        if not found:
            continue
        listed = []
        for a in frs.attributes():
            if type(a) is MFT.AttributeRecordResident:
                if a.type_code == 0x30:
                    listed.append(key(bytes(a.value)))
                elif a.type_code == 0x90 and a.name == "$I30":
                    listed += entries(a.value_decoded())
        found = left(found, listed)
        if found:
            out[i] = found
    return out


def index_names(path, offset):
    """{folder: names} from the unused ends of the index blocks of a volume."""
    out = {}
    with open(path, "rb") as f:
        fs = MFT.FileSystemParser(f, offset)
        for rec in MFT.MasterFileTableParser(fs).file_records(True):
            # the names at the top of a large index are in the record
            top = [e for a in rec.attributes(True) if a.type_code == 0x90 and a.name == "$I30"
                   for e in entries(a.value_decoded())]
            for a in rec.attributes(True):
                if type(a) is MFT.AttributeRecordResident or a.name != "$I30" or a.type_code != 0xA0:
                    continue
                i30 = a.value_decoded(f, offset, fs.cluster_size)
                listed = top + [e for b in i30.index_buffers() for e in entries(b)]
                found = left(carve(MFT.SlackSpace(i30.get_slack())), listed)
                if found:
                    out[rec.get_master_file_table_number()] = found
    return out


manifest = json.load(open(os.path.join(args.out, "manifest.json"), encoding="utf-8"))
ours = collections.defaultdict(lambda: collections.defaultdict(dict))
paths = collections.defaultdict(set)
with open(os.path.join(args.out, "timeline.jsonl"), encoding="utf-8") as f:
    for line in f:
        e = json.loads(line)
        rel, art = e["source"]["relative_path"], e["source"]["artifact"]
        x = e.get({"mft": "event", "ntfs_index": "ntfs_index"}.get(art, ""))
        if x is None:
            continue
        name = x.get("name")
        if art == "mft" and x["attribute"] != "$FILE_NAME (slack)":
            if name and not x["in_use"]:
                paths[rel.split("/")[0]].add(x["path"])
            continue
        if art == "ntfs_index" and x["found_in"] not in ("slack", "damaged_block"):
            continue
        paths[rel.split("/")[0]].add(x["path"])
        where = x["record"]["entry"] if art == "mft" else e["locator"].get("folder_entry")
        at = e["locator"].get("record_offset", e["locator"].get("index_offset", e["locator"].get("file_offset")))
        k = ours[rel][where, at]
        k["parent"] = (x["parent"]["entry"], x["parent"]["sequence"]) if "parent" in x else None
        # a name whose start was overwritten has its folder from the index
        k["lost"] = any("folder's reference was overwritten" in n for n in e.get("notes", []))
        k["key"] = (name, x["namespace"], x["file_attributes"], x["logical_size"], x["allocated_size"])
        for t in x["timestamps"]:
            k.setdefault("times", {})[t] = e["time"].get("filetime") or int(e["time"].get("raw") or 0)

want_diff = json.load(open(args.expected)) if args.expected else {}
bad = checked = 0
for f in manifest["files"]:
    rel, art = f["relative_path"], f["artifact"]
    if art not in ("mft", "ntfs_index") or f["disposition"] == "failed":
        continue
    image = os.path.isfile(args.input)
    if art == "mft":
        if image:
            with open(args.input, "rb") as g:
                fs = MFT.FileSystemParser(g, args.offset)
                fs.seek(0)
                data = fs.read(f["size"])
        else:
            data = open(os.path.join(args.input, rel), "rb").read()
        want = record_names(data)
    elif image:
        want = index_names(args.input, args.offset)
    else:
        buf = open(os.path.join(args.input, rel), "rb").read()
        blocks = [Attributes.IndexBuffer(bytearray(buf[o:o + 4096])) for o in range(0, len(buf) - 4095, 4096)
                  if buf[o:o + 4] == b"INDX"]
        want = {None: left(carve(MFT.SlackSpace([b.get_slack() for b in blocks])), [e for b in blocks for e in entries(b)])}
    checked += 1
    diff = collections.Counter()

    def report(kind, *what):
        diff[kind] += 1
        if diff[kind] <= 5:
            print(f"  {rel}: {kind}:", *what)
    a = {(w, k): p for w, s in want.items() for p, k in s}
    b = {}
    for (w, _), k in ours[rel].items():
        b[w, (*k["key"], tuple(k["times"].get(t, 0) for t in KEYS))] = k
    for k in sorted(set(a) - set(b), key=str):
        report("only in dfir_ntfs", k, a[k])
    for k in sorted(set(b) - set(a), key=str):
        if all(125000000000000000 <= t <= 145000000000000000 for t in k[1][5]):
            report("only in Forensicat", k)
        else:
            report("time outside dfir_ntfs's range", k)
    for k in set(a) & set(b):
        if not b[k]["lost"] and b[k]["parent"] not in a[k]:
            report("folder differs", k, sorted(a[k], key=str), b[k]["parent"])
    print(f"{rel}: {len(a)} names with dfir_ntfs, {len(b)} with Forensicat")
    if dict(diff) != want_diff.get(rel, {}):
        print(f"  UNEXPECTED: {dict(diff)}, listed as explained: {want_diff.get(rel, {})}")
        bad += 1
if args.fls:
    r = subprocess.run([args.fls, "-rdp", "-o", str(args.offset // 512), args.input], capture_output=True, text=True, check=True)
    names = set()
    r2 = subprocess.run([args.fls, "-rup", "-o", str(args.offset // 512), args.input], capture_output=True, text=True, check=True)
    # an older copy of an entry that is still listed is no deleted name
    live = {line.split("\t", 1)[1] for line in r2.stdout.splitlines() if "\t" in line}
    for line in r.stdout.splitlines():
        m = re.match(r"\S+ \* (\d+)(-\S+)?(\(realloc\))?:\t(.*)$", line)
        # attributes other than the content (":stream") have no name of their own
        if m and not m[4].startswith("$OrphanFiles/") and m[4] not in live:
            names.add(m[4].split(":")[0])
    volume = {p.lstrip("\\").replace("\\", "/") for v, s in paths.items() if "vss" not in v for p in s}
    missing = sorted(n for n in names if n not in volume)
    print(f"fls: {len(names)} deleted names, {len(missing)} of them not found")
    for n in missing[:10]:
        print("  only in fls:", n)
    checked += 1
    if len(missing) != want_diff.get("fls", 0):
        bad += 1
if not checked:
    sys.exit("nothing to compare in the output")
sys.exit(1 if bad else 0)
