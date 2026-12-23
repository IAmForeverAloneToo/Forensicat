#!/usr/bin/env python3
"""Compare Forensicat's .job events with Plaso's winjob parser.

usage: compare_job_plaso.py OUT RELATIVE_PATH=PSORT_JSON_LINE ...

Each file's Plaso events (psort -a -o json_line) are matched with Forensicat's: the last run, each
trigger's start and, where the file marks an end date as set, its end; the application, parameters,
working directory, author ("username"), comment and trigger type. One difference is expected and
counted: Plaso writes a trigger's end date whether or not the trigger's HAS_END_DATE flag is set
([MS-TSCH] 2.4.2.11), Forensicat only when it is. Exits 1 on any other difference.
"""
import json
import sys

TYPES = {0: "once", 1: "daily", 2: "weekly", 3: "monthly_date", 4: "monthly_day_of_week", 5: "on_idle", 6: "at_system_start", 7: "at_logon"}


def wall(o):
    t = o["time"]
    return t["local"]["wall_clock"][:23] if t.get("local") else None


def plaso_wall(d):
    """Plaso's date_time object as YYYY-MM-DDThh:mm:ss.mmm."""
    if d["__class_name__"] == "Systemtime":
        y, mo, _, da, h, mi, s, ms = d["system_time_tuple"]
    elif d["__class_name__"] == "TimeElementsInMilliseconds":
        y, mo, da, h, mi, s, ms = d["time_elements_tuple"]
    elif d["__class_name__"] == "TimeElements":
        (y, mo, da, h, mi, s), ms = d["time_elements_tuple"], 0
    else:
        return None  # NotSet
    return "%04d-%02d-%02dT%02d:%02d:%02d.%03d" % (y, mo, da, h, mi, s, ms)


def main():
    out = {}
    for line in open(sys.argv[1] + "/timeline.jsonl", encoding="utf-8"):
        o = json.loads(line)
        if o["source"]["artifact"] == "scheduled_task" and o["scheduled_task"]["format"] == "job":
            out.setdefault(o["source"]["relative_path"], []).append(o)
    bad, compared, unset_ends = [], 0, 0
    for arg in sys.argv[2:]:
        rel, path = arg.split("=", 1)
        ours = sorted(out.pop(rel, []), key=lambda o: o["locator"]["item"])
        if not ours:
            bad.append("%s: no Forensicat event" % rel)
            continue
        job = ours[0]["scheduled_task"]
        have = {}
        for o in ours:
            b = o["scheduled_task"]
            have.setdefault((b["kind"], (b.get("trigger") or {}).get("type"), wall(o)), []).append(o)
        for line in open(path, encoding="utf-8"):
            e = json.loads(line)
            compared += 1
            w = plaso_wall(e["date_time"])
            if e["data_type"] == "windows:tasks:job":
                key = ("last_run", None, w)
                for theirs, mine in (("application", "application"), ("parameters", "parameters"), ("working_directory", "working_directory"), ("username", "author"), ("comment", "description")):
                    if (e.get(theirs) or None) != job[mine]:
                        bad.append("%s: %s: Plaso %r, Forensicat %r" % (rel, mine, e.get(theirs), job[mine]))
            else:
                start = e["timestamp_desc"] == "Scheduled to start"
                key = ("trigger_start" if start else "trigger_end", TYPES[e["trigger_type"]], w)
            if have.get(key):
                have[key].pop()
            elif key[0] == "trigger_end" and any(t["type"] == key[1] and t["end_date"] is None for t in job["triggers"]):
                unset_ends += 1
            else:
                bad.append("%s: Plaso event %r is not in Forensicat" % (rel, key))
        bad += ["%s: Forensicat event %r is not in Plaso" % (rel, k) for k, v in have.items() for _ in v]
    print(json.dumps({"files": len(sys.argv) - 2, "plaso_events": compared, "ends_plaso_writes_without_the_flag": unset_ends, "differences": len(bad)}))
    for b in bad[:40]:
        print("DIFFERENCE", b)
    return 1 if bad or not compared else 0


sys.exit(main())
