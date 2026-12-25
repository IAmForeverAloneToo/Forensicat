"""Create, rename, move, link, change and delete files on a mounted NTFS volume, and check
what Forensicat reads from the volume's image against what was done. Test tooling only.

usage: python -I tools/ntfs-eval/volume_truth.py make <volume root> <truth.json>
       python -I tools/ntfs-eval/volume_truth.py check <output-dir> <truth.json> [--log]
           [--at-least N]

`check` wants every name Forensicat recovered (from the unused parts of folder indexes and
$MFT records) to be one the folder really had, with the right state in the $MFT: no name is
made up, none that is still in use is called deleted. With --log every action must be in
$LogFile's events too, in order, at the time it was done, and nothing else may be, except the
entries NTFS moved inside an index, which must be of files that were made: that needs
a volume Windows wrote, because ntfs-3g writes no log. A log is a ring, so the first actions
may be gone from it; the ones after the first that is there must all be. --at-least is the
smallest share, in percent, of the deleted files whose name must be found somewhere.
"""
import argparse
import collections
import json
import os
import random
import sys
import time

ROOT = "forensicat-truth"
# seconds between the clock Python reads and the one NTFS stamps with
SLACK = 0.1
EPOCH = 116444736000000000


def make(volume, truth):
    r = random.Random(8)
    top = os.path.join(volume, ROOT)
    acts, live, once = [], set(), set()

    def act(kind, path, new=None):
        def full(p):
            return os.path.join(volume, *p.split("/"))
        start = time.time_ns()
        if kind == "folder":
            os.mkdir(full(path))
        elif kind == "create":
            with open(full(path), "wb") as f:
                f.write(b"a" * r.randrange(3000))
        elif kind == "delete" or kind == "unlink":
            os.remove(full(path))
        elif kind == "remove_folder":
            os.rmdir(full(path))
        elif kind == "rename":
            os.rename(full(path), full(new))
        elif kind == "link":
            os.link(full(path), full(new))
        elif kind == "stamp":
            os.utime(full(path), (1_000_000_000, 1_000_000_000))
        acts.append({"act": kind, "path": path, "new": new, "from": start, "to": time.time_ns()})
        if kind in ("folder", "create"):
            live.add(path)
            once.add(path)
        if kind in ("delete", "unlink", "remove_folder", "rename"):
            live.discard(path)
        if new:
            live.add(new)
            once.add(new)

    act("folder", ROOT)
    kept = []
    for d, n in (("small", 6), ("medium", 60), ("large", 700), ("deep", 0), ("deep/a", 40), ("gone", 30)):
        d = "%s/%s" % (ROOT, d)
        act("folder", d)
        files = ["%s/%s %04d%s.%s" % (d, r.choice(["report", "photo", "Übersicht", "ログ", "x"]), i,
                                      "-" + "n" * r.randrange(40) if r.random() < .5 else "", r.choice(["txt", "docx", "jpg"]))
                 for i in range(n)]
        r.shuffle(files)
        for f in files:
            act("create", f)
        for f in r.sample(files, n if d.endswith("/gone") else n // 3):
            act("delete", f)
            files.remove(f)
        for f in r.sample(files, len(files) // 5):
            act("rename", f, "%s/new-%s" % (d, f.rsplit("/", 1)[1]))
            files.remove(f)
        kept += files
    act("remove_folder", ROOT + "/gone")
    some = r.sample(kept, 40)
    for f in some[:15]:
        act("rename", f, "%s/deep/%s" % (ROOT, f.rsplit("/", 1)[1]))
    for f in some[15:25]:
        act("link", f, "%s/small/link to %s" % (ROOT, f.rsplit("/", 1)[1]))
    for f in some[15:20]:
        act("unlink", f)
    for f in some[25:]:
        act("stamp", f)
    act("rename", ROOT + "/medium", ROOT + "/medium renamed")
    old, new = ROOT + "/medium/", ROOT + "/medium renamed/"
    # names are found in a folder under the name it has now
    json.dump({"acts": acts,
               "live": sorted({p.replace(old, new) for p in live}),
               "once": sorted({p.replace(old, new) for p in once})},
              open(truth, "w", encoding="utf-8"), ensure_ascii=False, indent=0)
    print("%d actions, %d paths in use, %d ever used" % (len(acts), len(live), len(once)))


WANT = {"folder": "file_created", "create": "file_created", "delete": "file_deleted", "remove_folder": "file_deleted",
        "rename": "file_renamed", "link": "name_added", "unlink": "name_removed", "stamp": "times_changed"}


def check(out, truth, log, at_least):
    t = json.load(open(truth, encoding="utf-8"))
    live, once = set(t["live"]), set(t["once"])
    bad = collections.Counter()

    def report(kind, *what):
        bad[kind] += 1
        if bad[kind] <= 8:
            print("  %s:" % kind, *what)
    seen, states, ops = collections.defaultdict(set), collections.Counter(), []
    dropped = set()
    rolled_back = []
    with open(os.path.join(out, "timeline.jsonl"), encoding="utf-8") as f:
        for line in f:
            e = json.loads(line)
            art = e["source"]["artifact"]
            x = e.get({"mft": "event"}.get(art, art))
            if art not in ("mft", "ntfs_index", "ntfs_log"):
                continue
            path = x["path"].lstrip("\\").replace("\\", "/")
            if art == "ntfs_log":
                old = x.get("old_path", "").lstrip("\\").replace("\\", "/")
                if (path + "/").startswith(ROOT + "/") or (old + "/").startswith(ROOT + "/"):
                    if x.get("rolled_back"):
                        # NTFS took the change back and made it again
                        rolled_back.append((x["operation"], path))
                    else:
                        ops.append((x["lsns"][0], x["operation"], path, old, e["time"]))
                continue
            if not path.startswith(ROOT) or x.get("namespace") == "DOS":
                continue
            left = art == "ntfs_index" and x["found_in"] != "index" or art == "mft" and "slack" in x["attribute"]
            if not left:
                if art == "mft" and not x["in_use"]:
                    seen[path].add("free $MFT record")
                continue
            seen[path].add("index" if art == "ntfs_index" else "record")
            state = x["mft_state"]
            states[art, state] += 1
            if path not in once:
                report("never the name of a file", path, state)
            elif (state == "present") != (path in live) and state != "unknown":
                report("wrong state", path, state)
            elif x.get("name_still_listed") is not None and x["name_still_listed"] != (path in live):
                report("wrong name_still_listed", path, state)
    gone = [a["path"].replace(ROOT + "/medium/", ROOT + "/medium renamed/") for a in t["acts"] if a["act"] == "delete"]
    found = sum(p in seen for p in gone)
    print("%d of %d deleted files have their name found" % (found, len(gone)))
    print("  by where:", dict(collections.Counter(w for p in gone for w in seen.get(p, ()))))
    print("  states:", {"%s %s" % k: n for k, n in sorted(states.items())})
    if 100 * found < at_least * len(gone):
        report("too few found", found, len(gone))
    if log:
        # each action's event, in the order of the log
        ops.sort(key=lambda o: o[0])
        at, first, none = 0, None, []
        used = set()
        for n, a in enumerate(t["acts"]):
            want = WANT[a["act"]]
            path = a["new"] or a["path"]
            old = a["path"] if a["act"] == "rename" else None
            hit = next((i for i in range(at, len(ops)) if ops[i][1] == want and ops[i][2] == path
                        and (old is None or ops[i][3] == old)), None)
            if hit is None:
                if first is not None:
                    none.append(a)
                    report("not in the log", a["act"], a["path"], a["new"] or "")
                continue
            first = n if first is None else first
            used.add(hit)
            if a["act"] != "stamp":
                at = hit + 1
            time_ = ops[hit][4]
            if time_["status"] == "valid":
                ns = (time_["filetime"] - EPOCH) * 100
                if not a["from"] - SLACK * 1e9 <= ns <= a["to"] + SLACK * 1e9:
                    report("wrong time", a["act"], path, time_["value"], a["from"], a["to"])
            else:
                dropped.add(hit)
        rest = collections.Counter(o[1] for i, o in enumerate(ops) if i not in used and o[1] != "times_changed")
        print("%d of %d actions are in the log, from action %s on; %d of them without a time"
              % (len(used), len(t["acts"]), first, len(dropped)))
        made = {p for a in t["acts"] for p in (a["path"], a["new"])}
        for op, path in rolled_back:
            if path not in made:
                report("rolled back by nobody", op, path)
        print("  rolled back by NTFS:", rolled_back)
        for i, o in enumerate(ops):
            if o[1] == "index_entry_moved" and o[2] in made:
                continue
            if i not in used and o[1] not in ("times_changed", "usn_record"):
                report("done by nobody", o[1], o[2], o[3])
        print("  events without an action:", dict(rest))
        if len(used) < 100:
            report("too few in the log", len(used))
    if bad:
        sys.exit("FAILED: %s" % dict(bad))


ap = argparse.ArgumentParser()
ap.add_argument("what", choices=("make", "check"))
ap.add_argument("at")
ap.add_argument("truth")
ap.add_argument("--log", action="store_true")
ap.add_argument("--at-least", type=int, default=50)
args = ap.parse_args()
if args.what == "make":
    make(args.at, args.truth)
else:
    check(args.at, args.truth, args.log, args.at_least)
