"""The $MFT and $LogFile events of two runs over the same volume, one of its image and one
of files another tool took from it, must be the same. Test tooling only.

usage: python -I tools/ntfs-eval/same_events.py <output-dir> <output-dir>
"""
import collections
import json
import os
import sys


def events(out):
    c = collections.Counter()
    for line in open(os.path.join(out, "timeline.jsonl"), encoding="utf-8"):
        e = json.loads(line)
        if e["source"]["artifact"] in ("mft", "ntfs_log"):
            del e["source"]["source_id"]
            c[json.dumps(e, sort_keys=True)] += 1
    return c


a, b = events(sys.argv[1]), events(sys.argv[2])
for only, name in ((a - b, sys.argv[1]), (b - a, sys.argv[2])):
    print("%d events only in %s" % (sum(only.values()), name))
    for line in list(only)[:3]:
        print(" ", line[:600])
print("%d events in both" % sum((a & b).values()))
sys.exit(1 if a != b or not a else 0)
