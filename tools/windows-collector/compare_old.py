#!/usr/bin/env python3
"""Compare a pounce collection with one Invoke-DFIRCollector.ps1 made on the
same host right before it, with -SkipCompression:

    compare_old.py <old folder> <folder of pounce's collection> [<report file>]

Every file the script stored is looked for by SHA-256 in what pounce stored or
recorded, then by its path; every listing is compared name by name. What
docs/pounce.md explains, or what was written between the two runs, is counted
by reason. The rest is printed with its path, exit 1. The report has the same,
with every path; it says what is on the host, so it stays with whoever may
know that. Needs Python 3.14, the zstandard module or a zstd program.
"""
import collections
import csv
import datetime
import hashlib
import io
import json
import pathlib
import re
import subprocess
import sys
import tarfile

csv.field_size_limit(1 << 30)
old, folder = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
m = json.loads(next(folder.glob("*.manifest.json")).read_text(encoding="utf-8"))
why, bad = collections.defaultdict(list), collections.defaultdict(list)


def unpack(path):
    try:
        from compression import zstd
        return zstd.open(path, "rb")
    except ImportError:
        pass
    try:
        import zstandard
        # pounce writes one frame for each part
        return zstandard.ZstdDecompressor().stream_reader(open(path, "rb"), read_across_frames=True)
    except ImportError:
        return subprocess.Popen(["zstd", "-dc", str(path)], stdout=subprocess.PIPE).stdout


def when(s):
    """2026-12-24T09:49:07.9772869Z, as either collector writes it."""
    g = re.match(r"(\d{4}-\d\d-\d\d)[T ](\d\d:\d\d:\d\d)", s or "")
    return datetime.datetime.fromisoformat(f"{g[1]}T{g[2]}+00:00").timestamp() if g else 0


mine = {f["path"].lower(): f for f in m["files"]}
stored = collections.defaultdict(list)
for f in m["files"]:
    if f["status"] == "complete":
        stored[f["sha256"]].append(f["path"])
recorded = {s["sha256"] for s in m["sensitive_files"]}
listings, live = {}, set()
with tarfile.open(fileobj=unpack(folder / m["file_name"]), mode="r|") as t:
    for e in t:
        if re.search(r"listing[^/]*\.csv$", e.name):
            # a link when an earlier file has the same content
            listings[e.name.lower()] = (listings[e.linkname.lower()] if e.islnk()
                                        else t.extractfile(e).read().decode("utf-8-sig"))
        elif e.name.startswith("09_LiveData/live/"):
            live.add(pathlib.PurePosixPath(e.name).stem)
theirs = {p.relative_to(old).as_posix(): p for p in sorted(old.rglob("*")) if p.is_file()}
# the first thing the script writes
start = min(p.stat().st_ctime for p in theirs.values()) - 60

# what a cmdlet or WMI told the script -> the list pounce reads itself
LIVE = {
    r"07_Persistence/services_live\.csv": "services", r"07_Persistence/WMI\w*/.*": "wmi_subscriptions",
    r"09_LiveData/processes_(ps|cim)\.csv": "processes", r"09_LiveData/loaded_modules\.csv": "modules",
    r"09_LiveData/installed_x(64|86)\.csv": "software", r"09_LiveData/hotfixes\.csv": "hotfixes",
    r"09_LiveData/shadow_copies.*\.csv": "shadow_copies", r"09_LiveData/named_pipes\.txt": "named_pipes",
    r"09_LiveData/Defender/(ThreatDetections|Preferences|ComputerStatus)\.csv": "defender",
}
# left out on purpose; docs/pounce.md says why
DROPPED = {
    r"collection\.log|collection_metadata\.json|.*/_COLLECTION_CONTEXT\.txt|.*/collection_utc_time\.txt|"
    r"09_LiveData/vss_shadowstorage_pre_collection\.txt": "the script's own records: the manifest and the log have them",
    r"09_LiveData/env_vars_\w+\.txt": "environment variables: the persistent ones are in the hives",
    r"09_LiveData/clipboard\.txt": "the clipboard: left out",
    r"04_Execution/BAM/.*": "BAM and DAM as text: the SYSTEM hive is collected",
}
# written all the time, or kept open and written without a new time
BUSY = re.compile(r"\.(evtx|etl|dat|hve|db|edb|sqlite|jrs|jfm|chk|log\d?|jcp|regtrans-ms|blf|btr|map|mkd|data)$|"
                  r"-(wal|shm|journal)$|/\$(MFT|LogFile|UsnJrnl(_\$\w+)?)$|"
                  r"02_Registry/(Users/[^/]+/)?[^/]+$", re.I)


def one(rel, p):
    if re.search(r"listing[^/]*\.csv$", rel):
        return listing(rel, p)
    h = hashlib.sha256()
    with open(p, "rb") as f:
        while b := f.read(1 << 20):
            h.update(b)
    sha, f = h.hexdigest(), mine.get(rel.lower())
    same = rel.lower() in (x.lower() for x in stored.get(sha, []))
    if same or sha in stored and p.stat().st_size:
        return why["same bytes, same path" if same else "same bytes, another path"].append(rel)
    if sha in recorded:
        return why["a secret: recorded with the same SHA-256, contents left out"].append(rel)
    for k, name in LIVE.items():
        if re.fullmatch(k, rel, re.I):
            ok = name in live
            return (why if ok else bad)["from a cmdlet: in a list pounce reads itself" if ok
                                        else "pounce has no such list"].append(rel)
    for k, reason in DROPPED.items():
        if re.fullmatch(k, rel, re.I):
            return why[f"left out on purpose, {reason}"].append(rel)
    if not f:
        if p.stat().st_mtime >= start:
            return why["not there any more, or only for the script: written while it ran"].append(rel)
        return bad["not in pounce's collection"].append(rel)
    if f["status"] != "complete":
        return bad[f"{f['status']} in pounce's collection: {f.get('error')}"].append(rel)
    if not f.get("modified_utc"):
        return why["what a program printed: the same program's output in both"].append(rel)
    # Copy-Item keeps the time of the file it copies
    if when(f["modified_utc"]) >= start or when(f["modified_utc"]) > p.stat().st_mtime + 2:
        return why["written between the two runs"].append(rel)
    if BUSY.search(rel):
        return why["a database, log or hive in use, which Windows writes without a new time"].append(rel)
    bad["other bytes, and no sign that the file was written in between"].append(rel)


def rows(text):
    return {r["FullName"].rstrip("\\").lower(): r for r in csv.DictReader(io.StringIO(text)) if r.get("FullName")}


def listing(rel, p):
    if rel.lower() not in listings:
        a = rows(p.read_text(encoding="utf-8-sig"))
        return (bad["pounce has no such listing"] if a else why["an empty listing"]).append(rel)
    a, b = rows(p.read_text(encoding="utf-8-sig")), rows(listings[rel.lower()])
    # the script lists files the way Windows shows them, pounce from its snapshot's folder
    print(f"{rel}: old {len(a)}, pounce {len(b)}, both {len(a.keys() & b.keys())}")
    for x in sorted(a.keys() - b.keys()):
        r = a[x]
        new = max(when(r.get("CreationTimeUtc")), when(r.get("LastWriteTimeUtc"))) >= start - 600
        (why["listing: gone between the two runs"] if new
         else bad[f"only in the script's {rel}"]).append(r["FullName"])
    for x in sorted(b.keys() - a.keys()):
        r = b[x]
        new = max(when(r.get("CreationTimeUtc")), when(r.get("LastWriteTimeUtc"))) >= start
        (why["listing: new between the two runs"] if new
         else bad[f"only in pounce's {rel}"]).append(r["FullName"])
    for x in sorted(a.keys() & b.keys()):
        if a[x].get("Length", "") == b[x]["Length"] or "Directory" in a[x].get("Attributes", ""):
            why["listing: same name and size"].append(x)
        elif when(b[x]["LastWriteTimeUtc"]) >= start or BUSY.search(x.replace("\\", "/")):
            why["listing: written between the two runs"].append(x)
        else:
            bad[f"other size in {rel}"].append(a[x]["FullName"])


for rel, p in theirs.items():
    one(rel, p)
names = {r.lower() for r in theirs}
extra = collections.Counter(f["target"] for f in m["files"] if f["path"].lower() not in names)
print("\nExplained:")
for k, v in sorted(why.items(), key=lambda x: -len(x[1])):
    print(f"{len(v):7} {k}")
print("\nOnly pounce has these paths, by target:")
for k, n in extra.most_common():
    print(f"{n:7} {k}")
print("\nNot explained:" if bad else "\nEvery difference is explained.")
for k, v in sorted(bad.items(), key=lambda x: -len(x[1])):
    print(f"{len(v):7} {k}")
    for x in v[:15]:
        print(f"          {x}")
if len(sys.argv) > 3:
    pathlib.Path(sys.argv[3]).write_text(
        json.dumps({"explained": why, "not_explained": bad, "only_pounce": extra}, indent=1), encoding="utf-8")
sys.exit(bool(bad))
