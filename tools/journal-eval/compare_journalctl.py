#!/usr/bin/env python3
"""Every field of every entry, against journalctl.

Reads each journal with `journalctl --file F -o export --all` (the format
systemd.io/JOURNAL_EXPORT_FORMATS describes, binary safe) and compares it with
Forensicat's timeline.jsonl:

- every entry journalctl shows is on the timeline, with the same sequence
  number and its ID, realtime, monotonic time, boot ID, entry hash, and the
  same fields with the same bytes (a value Forensicat cut is compared by its
  size, SHA-256 and first 64 KiB);
- in the same order;
- an entry may differ only if Forensicat has flagged it as damaged (a note or
  an undecoded field); these are counted;
- every entry on the timeline that journalctl does not show is accounted for:
  it is marked `linked: false`, or the file has an error or warning that says
  why the two differ (counted and printed, never silent).

For damaged copies made by damage.py, --originals is the folder they were made
from. It is the control: damage explains a missing entry only if this machine's
journalctl shows every entry of the undamaged journal. Where it does not, the
file is counted as `journalctl_cannot_read_the_original`, with journalctl's own
reason, and says nothing about Forensicat (damage.py check still compares every
entry of that copy with the original).

Standard library only. A journal can have `<name>.export` in --exports,
written by the journalctl of the system that made it; that is used instead.
"""
import argparse
import collections
import hashlib
import json
import os
import struct
import subprocess
import sys

INLINE_MAX = 64 << 10


def parse_export(b):
    """Yields each entry as a list of (name, value) byte pairs. The last one is
    left out when journalctl stopped in the middle of it, at damage."""
    at, entry = 0, []
    while at < len(b):
        nl = b.find(b"\n", at)
        if nl < 0:
            return
        line = b[at:nl]
        at = nl + 1
        if not line:
            if entry:
                yield entry
            entry = []
        elif b"=" in line:
            n, v = line.split(b"=", 1)
            entry.append((n, v))
        else:
            if at + 8 > len(b):
                return
            (size,) = struct.unpack_from("<Q", b, at)
            v = b[at + 8 : at + 8 + size]
            if len(v) != size:
                return
            if b[at + 8 + size : at + 9 + size] not in (b"\n", b""):
                raise ValueError(f"export field {line!r} is cut off")
            entry.append((line, v))
            at += 9 + size


def key_of(v):
    """A value of ours as (size, sha256, first 64 KiB)."""
    if isinstance(v, str):
        b = v.encode()
        return len(b), hashlib.sha256(b).hexdigest(), b[:INLINE_MAX]
    if v.get("truncated"):
        b = v["text"].encode() if "text" in v else bytes.fromhex(v["hex"])
        return v["size"], v["sha256"], b
    b = bytes.fromhex(v["hex"])
    assert len(b) == v["size"], "hex and size disagree"
    return len(b), hashlib.sha256(b).hexdigest(), b[:INLINE_MAX]


def same(ours, theirs):
    size, sha, start = ours
    # a cut may leave out a split UTF-8 character
    return (
        size == len(theirs)
        and sha == hashlib.sha256(theirs).hexdigest()
        and theirs.startswith(start)
        and len(start) >= min(size, INLINE_MAX) - 3
    )


def compare(entry, e, seqnum_id):
    """What differs between a journalctl entry and one of ours."""
    p = e["systemd_journal"]
    meta, fields = {}, collections.defaultdict(list)
    for n, v in entry:
        n = n.decode("utf-8", "replace")
        if n.startswith("__") or n == "_BOOT_ID":
            meta[n] = v.decode()
        else:
            fields[n].append(v)
    cursor = dict(x.split("=", 1) for x in meta["__CURSOR"].split(";"))
    bad = []
    for what, a, b in [
        ("cursor s", cursor["s"], seqnum_id),
        ("cursor i", int(cursor["i"], 16), p["seqnum"]),
        ("cursor b", cursor["b"], p["boot_id"]),
        ("cursor m", int(cursor["m"], 16), p["monotonic_us"]),
        ("cursor t", int(cursor["t"], 16), p["realtime_us"]),
        ("cursor x", int(cursor["x"], 16), int(p["xor_hash"], 16)),
        ("__REALTIME_TIMESTAMP", int(meta["__REALTIME_TIMESTAMP"]), p["realtime_us"]),
        ("__MONOTONIC_TIMESTAMP", int(meta["__MONOTONIC_TIMESTAMP"]), p["monotonic_us"]),
        ("_BOOT_ID", meta["_BOOT_ID"], p["boot_id"]),
    ]:
        if a != b:
            bad.append(f"{what}: journalctl {a}, ours {b}")
    ft = p["realtime_us"] * 10 + 116444736000000000
    if e["time"]["filetime"] != ft:
        bad.append(f"time {e['time']} is not realtime {p['realtime_us']}")
    ours = {n: v if isinstance(v, list) else [v] for n, v in p["fields"].items()}
    # the export writes the entry's own boot ID in place of the field
    for v in ours.pop("_BOOT_ID", []):
        if v != p["boot_id"]:
            bad.append(f"field _BOOT_ID {v} is not the entry's {p['boot_id']}")
    n = 0
    for name in set(ours) | set(fields):
        a, b = ours.get(name, []), list(fields.get(name, []))
        n += len(b)
        if len(a) != len(b):
            bad.append(f"{name}: journalctl has {len(b)}, ours {len(a)}")
            continue
        for v in a:
            k = key_of(v)
            hit = next((i for i, t in enumerate(b) if same(k, t)), None)
            if hit is None:
                bad.append(f"{name}: our {str(v)[:80]!r} is not journalctl's {b[:1]!r}"[:300])
            else:
                b.pop(hit)
    return bad, n


def journalctl(path, **env):
    return subprocess.run(
        ["journalctl", "--file", path, "-o", "export", "--all", "--no-pager", "-q"],
        capture_output=True,
        env={**os.environ, **env},
    )


def refused(path):
    """Why this journalctl does not show every entry of an undamaged journal,
    or None when it does."""
    with open(path, "rb") as f:
        (entries,) = struct.unpack_from("<Q", f.read(160), 152)  # the header's n_entries
    r = journalctl(path, SYSTEMD_LOG_LEVEL="debug")
    shown = len(list(parse_export(r.stdout)))
    if shown == entries:
        return None
    log = " | ".join(r.stderr.decode("utf-8", "replace").splitlines()[-6:])
    return f"shows {shown} of {entries} entries, exit status {r.returncode}: {log}"


def main():
    a = argparse.ArgumentParser(description=__doc__)
    a.add_argument("--out", required=True, help="Forensicat's output folder")
    a.add_argument("--input", required=True, help="the folder it read")
    a.add_argument("--exports", help="folder with <relative path>.export files")
    a.add_argument("--originals", help="the folder damage.py made the --input copies from")
    a.add_argument("--expect", action="append", default=[], metavar="NAME=N")
    a = a.parse_args()

    files = {}
    for f in json.load(open(os.path.join(a.out, "manifest.json")))["files"]:
        if f["artifact"] == "systemd_journal":
            files[f["relative_path"]] = f
    ours = collections.defaultdict(list)
    with open(os.path.join(a.out, "timeline.jsonl"), encoding="utf-8") as t:
        for line in t:
            e = json.loads(line)
            if e["source"]["artifact"] == "systemd_journal":
                ours[e["source"]["relative_path"]].append(e)
    problems = collections.defaultdict(list)
    with open(os.path.join(a.out, "errors.jsonl"), encoding="utf-8") as t:
        for line in t:
            e = json.loads(line)
            if e.get("source"):
                problems[e["source"]["relative_path"]].append(e)

    made_from = json.load(open(a.input.rstrip("/") + ".json")) if a.originals else {}
    total = collections.Counter()
    wrong = []
    for rel, f in sorted(files.items()):
        path = os.path.join(a.input, rel)
        export = a.exports and os.path.join(a.exports, rel + ".export")
        if export and os.path.exists(export):
            b = open(export, "rb").read()
            total["from_own_export"] += 1
        else:
            r = journalctl(path)
            b = r.stdout
            if r.returncode:
                total["journalctl_failed"] += 1
        theirs = list(parse_export(b))
        # the file's own order: by the event's index in it
        mine = sorted(ours[rel], key=lambda e: e["locator"]["item"])
        details = (f.get("details") or {}).get("journal") or {}
        by_cursor = collections.defaultdict(list)
        for i, e in enumerate(mine):
            p = e["systemd_journal"]
            by_cursor[(p["seqnum"], p["realtime_us"], p["monotonic_us"], p["xor_hash"])].append(i)
        last, matched = -1, set()
        for entry in theirs:
            meta = dict(entry[:8])
            c = dict(x.split("=", 1) for x in meta[b"__CURSOR"].decode().split(";"))
            k = (int(c["i"], 16), int(c["t"], 16), int(c["m"], 16), f"{int(c['x'], 16):016x}")
            i = next((i for i in by_cursor.get(k, []) if i not in matched), None)
            if i is None:
                wrong.append(f"{rel}: journalctl's entry {k} is not on the timeline")
                continue
            matched.add(i)
            bad, n = compare(entry, mine[i], details.get("seqnum_id"))
            total["fields_compared"] += n
            total["entries_compared"] += 1
            if bad and (mine[i]["systemd_journal"].get("undecoded") or mine[i].get("notes")):
                # journalctl leaves out what it cannot read, and a field name
                # that damage made invalid
                total["entries_different_and_flagged"] += 1
            elif bad:
                wrong.append(f"{rel}: entry {k[0]}: " + "; ".join(bad[:4]))
            if i < last:
                wrong.append(f"{rel}: entry {k[0]} is out of order")
            last = i
        extra = [e for i, e in enumerate(mine) if i not in matched]
        recovered = sum(not e["systemd_journal"]["linked"] for e in extra)
        total["files"] += 1
        total["only_ours_recovered"] += recovered
        if len(extra) > recovered:
            n = len(extra) - recovered
            total["only_ours_linked"] += n
            if not problems[rel]:
                original = os.path.join(a.originals, made_from[rel]) if a.originals else None
                why = original and refused(original)
                if why:
                    total["journalctl_cannot_read_the_original"] += 1
                    print(f"{rel}: this journalctl cannot read the undamaged {made_from[rel]} either: {why}")
                else:
                    wrong.append(f"{rel}: {n} entries journalctl does not show, and no problem is reported for the file")
        if extra:
            print(f"{rel}: journalctl {len(theirs)}, Forensicat {len(mine)} ({recovered} recovered)")
    print(json.dumps(dict(sorted(total.items()))))
    for w in wrong[:40]:
        print("WRONG", w)
    for x in a.expect:
        name, n = x.split("=")
        if total[name] != int(n):
            wrong.append(x)
            print(f"WRONG expected {x}, got {total[name]}")
    if wrong or not total["entries_compared"]:
        print(f"{len(wrong)} problem(s)")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
