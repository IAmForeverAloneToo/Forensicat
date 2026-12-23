#!/usr/bin/env python3
"""Compare Forensicat's BITS events with BitsParser and ANSSI's bits_parser.

usage: compare_bits.py REFERENCE OUT RELATIVE_PATH=DATABASE ...

REFERENCE holds FireEye's BitsParser (Apache-2.0) with ANSSI's bits module (MIT) beside it, which
docs/tasks-bits.md pins by commit. qmgr.db rows are read with Fox-IT's dissect.esedb, an ESE reader
unrelated to Forensicat's, because the one BitsParser bundles fails on newer databases, and each row
goes through BitsParser's own job and file parsers. Its carver then runs over the whole file. Older
qmgr0.dat and qmgr1.dat files go through ANSSI's parser and carver.

Every live job and file must match field by field. Every job and file the carver finds with a
sensible job time and path must be in Forensicat's output, live or recovered, with the same values.
Records only Forensicat finds are counted. Exits 1 on any difference.

Two things these tools cannot check, which compare_dissect.py does: the job type (they take the
constant 0 before the priority for it, so an upload reads "download") and the times of a job with an
error, whose error block they give one fixed length. Jobs whose times were not compared are counted.
"""
import datetime
import io
import json
import re
import struct
import sys
import uuid
import warnings

sys.dont_write_bytecode = True
warnings.simplefilter("ignore")
sys.path.insert(0, sys.argv[1])
import BitsParser as bp  # noqa: E402

EPOCH = datetime.datetime(1601, 1, 1)
FLAGS = {1: "job_transferred", 2: "job_error", 4: "disabled", 8: "job_modification", 16: "file_transferred", 32: "file_ranges_transferred"}


def ticks(d):
    """FILETIME ticks of BitsParser's datetime, which keeps whole microseconds."""
    if not isinstance(d, datetime.datetime):
        return None
    s = d.replace(tzinfo=None) - EPOCH
    return (s.days * 86400 + s.seconds) * 10**7 + s.microseconds * 10


def ours_ticks(s):
    if not s:
        return None
    d = datetime.datetime.strptime(s[:19], "%Y-%m-%dT%H:%M:%S") - EPOCH
    return (d.days * 86400 + d.seconds) * 10**7 + int(s[20:27]) // 10 * 10


def near(a, b):
    # BitsParser rounds a time to the nearest microsecond through a float
    return a == b or (a is not None and b is not None and abs(a - b) <= 10)


def clean(s):
    return (str(s) if s is not None else "").rstrip("\0") or None


def job_of(j):
    """A parsed BitsParser job as the fields both tools report."""
    f = j.get("flags")
    f = f if isinstance(f, int) else getattr(f, "intvalue", None)
    # what BitsParser calls "mtime" is the time a program last read the job (docs/tasks-bits.md)
    return {
        "job_id": "{%s}" % str(j["job_id"]).upper(),
        "name": clean(j.get("name")), "description": clean(j.get("desc")),
        "priority": str(j["priority"]), "state": str(j["state"]),
        "owner_sid": clean(j.get("sid")),
        "command": clean(j.get("cmd")), "arguments": clean(j.get("args")),
        **({} if "ctime" not in j or j.get("error_count") else {
            "created": ticks(j.get("ctime")), "accessed": ticks(j.get("mtime")), "modified": ticks(j.get("other_time0")),
        }),
    }


def our_job(b):
    return {
        "job_id": b["job_id"], "name": b["name"] or None, "description": b["description"] or None,
        "priority": b["priority"], "state": {"acknowledged": "acknowleged"}.get(b["state"], b["state"]),
        "owner_sid": b["owner_sid"], "command": b["notify_command"], "arguments": b["notify_arguments"],
        "created": ours_ticks(b["created"]), "accessed": ours_ticks(b["accessed"]), "modified": ours_ticks(b["modified"]),
    }


def file_of(f):
    n = f["transfer_size"]
    return {
        "local_file": clean(f["dest_fn"]), "remote_url": clean(f["src_fn"]), "temp_file": clean(f["tmp_fn"]),
        "bytes_transferred": f["download_size"], "bytes_total": None if n in (2**64 - 1, "") else n,
        "volume_path": clean(f["drive"]), "volume_guid_path": clean(f["vol_guid"]),
    }


FILE_KEYS = list(file_of(dict(transfer_size=0, download_size=0, dest_fn="", src_fn="", tmp_fn="", drive="", vol_guid="")))


def our_file(f):
    return {k: f.get(k) or (0 if k == "bytes_transferred" else f.get(k) if k == "bytes_total" else None) for k in FILE_KEYS}


def same(theirs, mine):
    return all(near(v, mine[k]) if k in ("created", "accessed", "modified") else v == mine[k] for k, v in theirs.items() if k in mine)


def sensible_job(j):
    """Whether the carver landed on a job rather than on unrelated bytes that hold its delimiter."""
    c = j.get("created")
    return not j["state"].isdigit() and not j["priority"].isdigit() and j["job_id"] != "{%s}" % uuid.UUID(int=0) and (
        "created" not in j or c is not None and 130000000000000000 < c < 160000000000000000)


def sensible_file(f):
    return bool(f["local_file"] and re.match(r"(?:[A-Za-z]:|\\)\\", f["local_file"]) and f["remote_url"])


class Quiet:
    """The job dictionaries as BitsParser parsed them, before it formats them."""

    def __init__(self, job, _parser):
        self.job, self.job_dict = job, {}


def main():
    bp.BitsJob = Quiet
    out, bad, total = sys.argv[2], [], {}
    ours = {}
    for line in open(out + "/timeline.jsonl", encoding="utf-8"):
        o = json.loads(line)
        if o["source"]["artifact"] == "bits":
            ours.setdefault(o["source"]["relative_path"], []).append(o["bits"])
    for arg in sys.argv[3:]:
        rel, path = arg.split("=", 1)
        data = open(path, "rb").read()
        mine = ours.pop(rel, [])
        jobs, files = [], []
        for b in mine:
            live = not b.get("recovered")
            if b["record"] == "job":
                jobs.append((live, our_job(b)))
                files += [(live, f.get("file_id"), our_file(f)) for f in b["files"]]
            else:
                files.append((live, b.get("file_id"), our_file(b)))
        n = dict.fromkeys(("live_jobs", "live_jobs_without_times", "live_files", "carved_jobs", "carved_files", "carved_not_sensible"), 0)
        parser = bp.BitsParser("", True, False, None)
        parser.file_entries = {}
        carved_jobs, carved_files = [], []
        if bp.BitsParser.is_qmgr10_database(data):
            from dissect.esedb import EseDB

            db = EseDB(io.BytesIO(data))
            for r in db.table("Files").records():
                # straight to the record parser: BitsParser skips records under 256 bytes
                n["live_files"] += 1
                want = file_of(bp.FILE.parse(bytes(r["Blob"])[16:]))
                if not any(l and same(want, f) for l, _, f in files):
                    bad.append("%s: live file %s: %s" % (rel, r["Id"], json.dumps(want)))
            for r in db.table("Jobs").records():
                blob = bytes(r["Blob"])
                n["live_jobs"] += 1
                # an upload job starts with one more GUID than the parser expects
                skip = 16 if struct.unpack_from("<L", blob, 28)[0] < 3 else 32
                p = parser.parse_qmgr10_job(blob[skip:])
                want = job_of(p.job) if p else None
                n["live_jobs_without_times"] += "created" not in (want or {})
                if want is None or not any(l and same(want, j) for l, j in jobs):
                    bad.append("%s: live job %s: %s\n  Forensicat: %s" % (rel, r["Id"], json.dumps(want), json.dumps([j for l, j in jobs if want and l and j["job_id"] == want["job_id"]][:1])))
            parser.file_entries = {}
            for c in parser.carve_qmgr10_records(data):
                (carved_jobs if "job_id" in c.job else carved_files).append(c.job)
        else:
            import bits

            b = bits.Bits.load_file(path)
            for j in b.parse():
                n["live_jobs"] += 1
                want = job_of(j)
                n["live_jobs_without_times"] += "created" not in want
                if not any(l and same(want, o) for l, o in jobs):
                    bad.append("%s: live job %s" % (rel, json.dumps(want)))
                for f in j["files"]:
                    n["live_files"] += 1
                    if not any(l and same(file_of(f), o) for l, _, o in files):
                        bad.append("%s: live file %s" % (rel, json.dumps(file_of(f))))
            for j in list(b.carve()) + list(b.carve(raw=False)):
                (carved_jobs if j.get("job_id") else carved_files).append(j)
        seen_jobs, seen_files = [], []
        for j in carved_jobs:
            try:
                want = job_of(j)
            except KeyError:
                n["carved_not_sensible"] += 1
                want = None
            if want and sensible_job(want):
                seen_jobs.append(want)
            elif want:
                n["carved_not_sensible"] += 1
            carved_files.append(j)
        for j in carved_files:
            for f in j.get("files") or []:
                try:
                    f = file_of(f)
                except KeyError:
                    n["carved_not_sensible"] += 1
                    continue
                if sensible_file(f):
                    seen_files.append(f)
                else:
                    n["carved_not_sensible"] += 1
        for w in seen_jobs:
            n["carved_jobs"] += 1
            if not any(same(w, j) for _, j in jobs):
                bad.append("%s: carved job only in BitsParser: %s" % (rel, json.dumps(w)))
        for w in seen_files:
            n["carved_files"] += 1
            if not any(same(w, f) for _, _, f in files):
                bad.append("%s: carved file only in BitsParser: %s" % (rel, json.dumps(w)))
        rj = {json.dumps(j) for l, j in jobs if not l}
        rf = {json.dumps(f) for l, _, f in files if not l}
        n["recovered_jobs"], n["recovered_files"] = len(rj), len(rf)
        n["recovered_jobs_only_forensicat"] = sum(not any(same(w, json.loads(j)) for w in seen_jobs) for j in rj)
        n["recovered_files_only_forensicat"] = sum(not any(same(w, json.loads(f)) for w in seen_files) for f in rf)
        print(json.dumps({"file": rel, **n}))
        for k, v in n.items():
            total[k] = total.get(k, 0) + v
    print(json.dumps({"total": total, "differences": len(bad)}))
    for b in bad[:40]:
        print("DIFFERENCE", b[:600])
    return 1 if bad or not total.get("live_jobs") else 0


sys.exit(main())
