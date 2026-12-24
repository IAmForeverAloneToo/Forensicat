#!/usr/bin/env python3
"""Damages real journals in many ways and checks what Forensicat makes of them.

    damage.py make  --input FOLDER --out MUTANTS [--each 14] [--files 12] [--seed 1]
    forensicat timeline MUTANTS --out OUT
    damage.py check --input FOLDER --mutants MUTANTS --out OUT

`check` holds every damaged copy against the undamaged file and requires:

- nothing readable is lost: every entry whose own bytes and fields are
  untouched is on the timeline, whatever happened to the rest of the file;
- nothing changed is passed off as intact: an entry that differs from the
  original has a note, an undecoded field or an error at its offset, unless
  only its sequence number, times or boot ID changed. journald stores no hash
  of those, so no reader can tell; they are counted;
- every damaged file with an entry missing or changed has a problem listed.

Standard library only.
"""
import argparse
import collections
import json
import os
import random
import struct
import sys

KINDS = ["bit", "bytes", "zero4k", "random4k", "cut", "hole", "flag", "size", "chain", "item"]


def used(b):
    """End of the last object: journald allocates zeros after it."""
    return min(len(b), len(b.rstrip(b"\0")) + 8)


def objects(b):
    at = struct.unpack_from("<Q", b, 88)[0]
    while at + 16 <= len(b) and b[at]:
        size = struct.unpack_from("<Q", b, at + 8)[0]
        if size < 16:
            return
        yield at, b[at], size
        at = (at + size + 7) & ~7


def mutate(b, kind, r):
    b = bytearray(b)
    first = struct.unpack_from("<Q", b, 88)[0]
    objs = [o for o in objects(b) if o[1] in (1, 3, 6)]
    # past the hash tables, which hold nothing an entry needs
    first = min((o[0] for o in objs), default=first)
    end = used(b)
    at = r.randrange(first, end)
    if kind == "bit":
        for _ in range(20):
            b[r.randrange(first, end)] ^= 1 << r.randrange(8)
    elif kind == "bytes":
        n = min(r.randrange(1, 200), end - at)
        b[at : at + n] = r.randbytes(n)
    elif kind in ("zero4k", "random4k"):
        at &= ~4095
        at = max(at, first)
        n = min(4096 * r.randrange(1, 5), end - at)
        b[at : at + n] = bytes(n) if kind == "zero4k" else r.randbytes(n)
    elif kind == "cut":
        del b[at:]
    elif kind == "hole":  # bytes missing in the middle: the rest moves up
        del b[at : at + 8 * r.randrange(1, 50)]
    else:
        want = {"flag": 1, "size": None, "chain": 6, "item": 3}[kind]
        o = [o for o in objs if want in (None, o[1])]
        for at, _, size in r.sample(o, min(3, len(o))):
            if kind == "flag":
                b[at + 1] ^= r.choice([1, 2, 4, 7, 255])
            elif kind == "size":
                struct.pack_into("<Q", b, at + 8, r.choice([0, 15, size + 8, size - 8, 1 << 40, 2**64 - 1]))
            elif kind == "chain":
                struct.pack_into("<Q", b, at + 16, r.choice([at, 8, first, 1 << 50, at + 8]))
            else:
                compact = struct.unpack_from("<I", b, 12)[0] & 16
                w = 4 if compact else 16
                i = at + 64 + w * r.randrange((size - 64) // w)
                b[i : i + w // (1 if compact else 2)] = r.randbytes(w // (1 if compact else 2))
    return bytes(b)


def write_sparse(path, b):
    with open(path, "wb") as f:
        for at in range(0, len(b), 4096):
            block = b[at : at + 4096]
            if block.count(0) != len(block):
                f.seek(at)
                f.write(block)
        f.truncate(len(b))


def journals(folder):
    for d, _, names in sorted(os.walk(folder)):
        for n in sorted(names):
            if n.endswith((".journal", ".journal~")):
                yield os.path.relpath(os.path.join(d, n), folder)


def make(a):
    found = []
    for rel in journals(a.input):
        b = open(os.path.join(a.input, rel), "rb").read()
        n = sum(k == 3 for _, k, _ in objects(b)) if b[:8] == b"LPKSHHRH" else 0
        if n >= 20:
            found.append((rel, b))
    # evenly over the list, so every system and format is in it
    step = max(1, len(found) // a.files)
    count = 0
    index = {}
    for f, (rel, b) in enumerate(found[::step]):
        for i in range(a.each):
            kind = KINDS[(i + f) % len(KINDS)]
            name = f"{f:03}/{i:03}-{kind}.journal"
            path = os.path.join(a.out, name)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            write_sparse(path, mutate(b, kind, random.Random(f"{a.seed}/{name}")))
            index[name] = rel
            count += 1
    json.dump(index, open(a.out.rstrip("/") + ".json", "w"), indent=0)
    print(f"{count} damaged copies of {len(found[::step])} journals")


def entry_parts(b, at, compact):
    """The byte ranges an entry is read from."""
    size = struct.unpack_from("<Q", b, at + 8)[0]
    parts = [(at, at + size)]
    items = b[at + 64 : at + size]
    for (o,) in struct.iter_unpack("<I" if compact else "<Q8x", items):
        n = struct.unpack_from("<Q", b, o + 8)[0]
        # the hash, and the payload; the links between are not read
        parts += [(o, o + 24), (o + (72 if compact else 64), o + n)]
    return parts


def content(e):
    p = e["systemd_journal"]
    return {k: p[k] for k in ("fields", "xor_hash")}


def header(e):
    p = e["systemd_journal"]
    return [p[k] for k in ("seqnum", "realtime_us", "monotonic_us", "boot_id")]


def check(a):
    index = json.load(open(a.mutants.rstrip("/") + ".json"))
    events, problems = collections.defaultdict(dict), collections.defaultdict(list)
    for line in open(os.path.join(a.out, "timeline.jsonl"), encoding="utf-8"):
        e = json.loads(line)
        events[e["source"]["relative_path"]][e["locator"]["file_offset"]] = e
    for line in open(os.path.join(a.out, "errors.jsonl"), encoding="utf-8"):
        e = json.loads(line)
        problems[e["source"]["relative_path"]].append(e)
    originals = collections.defaultdict(dict)
    for line in open(os.path.join(a.original, "timeline.jsonl"), encoding="utf-8"):
        e = json.loads(line)
        originals[e["source"]["relative_path"]][e["locator"]["file_offset"]] = e
    n, wrong = collections.Counter(), []
    for name, rel in index.items():
        kind = name.split("-")[1].split(".")[0]
        orig = open(os.path.join(a.input, rel), "rb").read()
        mut = open(os.path.join(a.mutants, name), "rb").read()
        compact = struct.unpack_from("<I", orig, 12)[0] & 16
        ours, truth, trouble = events[name], originals[rel], problems[name]
        # a hole moves what follows it; entries then point into nowhere
        changed = 0
        for at, e in truth.items():
            intact = all(orig[x:y] == mut[x:y] for x, y in entry_parts(orig, at, compact))
            got = ours.get(at)
            if intact:
                n["entries_intact"] += 1
                if got is None or content(got) != content(e) or header(got) != header(e):
                    wrong.append(f"{name}: the intact entry at {at} is {'missing' if got is None else 'different'}")
                elif not got["systemd_journal"]["linked"]:
                    n["intact_entries_recovered_without_the_chain"] += 1
            elif got is None:
                changed += 1
                n["entries_lost_to_damage"] += 1
        for at, e in ours.items():
            t = truth.get(at)
            if t and content(e) == content(t):
                if header(e) != header(t):
                    n["entries_with_changed_times_or_ids_" + ("flagged" if e.get("notes") else "unnoticed")] += 1
                continue
            changed += 1
            p = e["systemd_journal"]
            if e.get("notes") or p.get("undecoded"):
                n["entries_changed_and_flagged"] += 1
            else:
                wrong.append(f"{name}: the entry at {at} differs from the original without a word")
        if changed:
            n["files_with_entries_lost_or_changed"] += 1
            if not trouble:
                wrong.append(f"{name}: {changed} entries lost or changed and no problem listed")
        if any(p["code"].startswith("forensicat.") for p in trouble):
            wrong.append(f"{name}: {[p['message'] for p in trouble if p['code'].startswith('forensicat.')]}")
        n[f"files_{kind}"] += 1
    print(json.dumps(dict(sorted(n.items())), indent=1))
    for w in wrong[:30]:
        print("WRONG", w)
    if wrong or not n["entries_intact"] or not n["files_with_entries_lost_or_changed"]:
        print(f"{len(wrong)} problem(s)")
        return 1
    return 0


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("what", choices=["make", "check"])
    p.add_argument("--input", required=True, help="the undamaged journals")
    p.add_argument("--original", help="check: Forensicat's output for --input")
    p.add_argument("--mutants", help="check: the folder `make` wrote")
    p.add_argument("--out", required=True, help="make: new folder; check: Forensicat's output for it")
    p.add_argument("--each", type=int, default=14)
    p.add_argument("--files", type=int, default=12)
    p.add_argument("--seed", default="1")
    a = p.parse_args()
    return make(a) if a.what == "make" else check(a)


if __name__ == "__main__":
    sys.exit(main())
