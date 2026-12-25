"""Compare Forensicat's events of databases that were in use, read with their
logs, with its events of the same databases after `esentutl /r`.

    python same_events.py OUT_DIRTY OUT_RECOVERED

Both are outputs of `forensicat timeline`: one of the folders `<name>/dirty`,
one of `<name>/recovered`. Every event that is true with the logs (`ese_view`
`logs` or `file_and_logs`, or none) must be an event of the recovered
database and the other way round, with the same time, content and notes.
Jobs that BITS deleted are left out: they are found in unused space, which
Windows clears in another way than Forensicat.
"""
import collections
import json
import os
import sys


def events(out, part):
    got, views = collections.defaultdict(collections.Counter), collections.defaultdict(collections.Counter)
    with open(os.path.join(out, "timeline.jsonl"), encoding="utf-8") as f:
        for line in f:
            e = json.loads(line)
            a = e["source"]["artifact"]
            if a not in ("srum", "webcache", "bits", "user_access_logging"):
                continue
            path = e["source"]["relative_path"].replace("/%s/" % part, "/")
            view = e[a].pop("ese_view", None)
            views[path][view or "no logs applied"] += 1
            if view != "file_superseded_by_logs" and not e[a].get("recovered"):
                got[path][json.dumps([e["time"], e[a], e.get("notes")], sort_keys=True, ensure_ascii=False)] += 1
    return got, views


def main(dirty, recovered):
    ours, views = events(dirty, "dirty")
    theirs, _ = events(recovered, "recovered")
    bad = 0
    for path in sorted(set(ours) | set(theirs)):
        less, more = theirs[path] - ours[path], ours[path] - theirs[path]
        print("%s: %d events of the recovered database, %d missing, %d too many; %s"
              % (path, sum(theirs[path].values()), sum(less.values()), sum(more.values()), dict(views[path])))
        for what, some in (("missing", less), ("too many", more)):
            for e in list(some)[:3]:
                print("  %s: %s" % (what, e[:600]))
        bad += bool(less or more)
    m = json.load(open(os.path.join(dirty, "manifest.json"), encoding="utf-8"))
    for f in m["files"]:
        for d in (f.get("details") or {}).values():
            if isinstance(d, dict) and "log_replay" in d:
                print(f["relative_path"], json.dumps(d["log_replay"]))
                if d["log_replay"]["state"] == "not_applied":
                    bad += 1
    if not ours:
        sys.exit("no events to compare")
    if bad:
        sys.exit("%d database(s) differ" % bad)


main(*sys.argv[1:3])
