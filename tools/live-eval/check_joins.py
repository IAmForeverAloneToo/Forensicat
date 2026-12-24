#!/usr/bin/env python3
"""Checks the joins of the programs plant-joins.ps1 started, against what it wrote down.

usage: python3 -I check_joins.py <forensicat output> <joins.json> [--need prefetch,srum,amcache]
       [--least event_log=N,...]

Security events are always needed. Prefetch, SRUM and Amcache depend on the machine: for each
one not in --need the script says what is there, and says so when nothing could be checked.
--least fails when a part is joined for fewer than N of all the processes.
It also prints how far creation events and Prefetch run times are from the start times of the
processes they name, as numbers only, so that the output can be shown for any machine.
"""
import argparse
import collections
import datetime
import json
import os
import re


def ticks(s):
    d = datetime.datetime.fromisoformat(s[:19]) - datetime.datetime(1601, 1, 1)
    frac = s[19:].lstrip(".").rstrip("Z").split("+")[0]
    return (d.days * 86400 + d.seconds) * 10**7 + int((frac + "0000000")[:7])


def on_volume(path):
    r"""The path without its volume: an event can name it as \Device\HarddiskVolume3 or as D:."""
    return re.sub(r"^([a-z]:|\\device\\harddiskvolume\d+)(?=\\)", "", path.lower())


def spread(what, deltas):
    d = sorted(deltas)
    if not d:
        print(f"{what}: none")
        return
    at = lambda q: d[min(len(d) - 1, int(q * len(d)))] / 1e4
    print(f"{what}: {len(d)}, ms after the start: least {at(0):.3f}, 1% {at(.01):.3f}, half {at(.5):.3f}, "
          f"99% {at(.99):.3f}, most {at(1):.3f}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("out")
    ap.add_argument("planted")
    ap.add_argument("--need", default="")
    ap.add_argument("--least", default="")
    a = ap.parse_args()
    need = set(filter(None, a.need.split(",")))
    planted = json.load(open(a.planted, encoding="utf-8-sig"))["processes"]
    rows = [json.loads(l) for l in open(os.path.join(a.out, "live", "processes.jsonl"), encoding="utf-8")]
    created, runs, by_pid = (collections.defaultdict(list) for _ in range(3))
    with open(os.path.join(a.out, "timeline.jsonl"), encoding="utf-8") as fh:
        lines = {}
        wanted = {c["timeline_line"] for r in rows for c in r["event_log"].get("creation", [])}
        for n, l in enumerate(fh, 1):
            if n in wanted:
                lines[n] = json.loads(l)
            if '"4688"' in l:
                e = json.loads(l)
                if e.get("event", {}).get("event_id") == "4688" and e["time"].get("filetime"):
                    p = {x["name"]: x["value"] for x in e["event"]["payload"]}
                    path = (p.get("NewProcessName") or "").lower()
                    created[(int(p["NewProcessId"], 0), path.split("\\")[-1])].append(e["time"]["filetime"])
                    by_pid[int(p["NewProcessId"], 0)].append((e["time"]["filetime"], n, path))
            elif '"artifact":"prefetch"' in l:
                e = json.loads(l)
                if e["prefetch"]["kind"] == "run" and e["time"].get("filetime"):
                    runs[e["prefetch"]["executable"].lower()].append(e["time"]["filetime"])

    # the nearest event for each process, whatever the joins' windows are
    ev, pf = [], []
    for r in rows:
        start = r["time"].get("filetime")
        name = (r["process"].get("name") or "").lower()
        if not start or r["time"]["field"] != "start_utc":
            continue
        near = min((t - start for t in created[(r["process"]["pid"], name)]), key=abs, default=None)
        if near is not None and abs(near) < 600 * 10**7:
            ev.append(near)
        near = min((t - start for t in runs[name[:29]]), key=abs, default=None)
        if near is not None and abs(near) < 60 * 10**7:
            pf.append(near)
    spread("creation events", ev)
    spread("Prefetch run times", pf)
    for part in "event_log", "prefetch", "srum", "amcache":
        print(part, dict(collections.Counter(r[part]["status"] for r in rows)))

    problems = []
    for x in filter(None, a.least.split(",")):
        part, n = x.split("=")
        k = sum(r[part]["status"] == "joined" for r in rows)
        if k < int(n):
            problems.append(f"{part}: joined for {k} processes, {n} expected")

    def check(ok, what):
        if not ok:
            problems.append(what)

    for p in planted:
        who = f"{p['role']} ({p['name']}, {p['pid']})"
        mine = [r for r in rows if r["process"]["pid"] == p["pid"]]
        check(len(mine) == 1, f"{who}: {len(mine)} rows")
        if len(mine) != 1:
            continue
        r = mine[0]
        check(r["process"]["image_path"].lower() == p["path"].lower(), f"{who}: image path")
        # .NET's StartTime is the time the list has, to the tick
        check(r["time"]["filetime"] == ticks(p["start_utc"]), f"{who}: start time")
        e = r["event_log"]
        check(e["status"] == "joined" and len(e["creation"]) == 1, f"{who}: creation events {len(e['creation'])}")
        for c in e["creation"]:
            x = {v["name"]: v["value"] for v in lines[c["timeline_line"]]["event"]["payload"]}
            check(int(x["NewProcessId"], 0) == p["pid"], f"{who}: creation event of another process ID")
            check(x["NewProcessName"].split("\\")[-1].lower() == p["name"], f"{who}: creation event of another program")
        if p["role"] == "reused":
            earlier = e["not_joined"]["last_earlier_creation"] or {}
            # every program that got this ID before; Windows may have given it to others in between
            had = sorted(x for x in by_pid[p["pid"]] if x[0] < r["time"]["filetime"] and x[1] not in
                         {c["timeline_line"] for c in e["creation"]})
            seen = [f"{x[2]} {(ticks(p['earlier_start_utc']) - x[0]) / 1e7:.3f} s before the known start" for x in had]
            check(any(on_volume(x[2]) == on_volume(p["earlier_path"]) for x in had),
                  f"{who}: no event of the earlier program {p['earlier_path']}, only {seen}")
            check(earlier.get("timeline_line") in {x[1] for x in had if x[0] == had[-1][0]},
                  f"{who}: not the last earlier creation event")
            check(e["not_joined"]["before_its_start"] >= 1, f"{who}: the earlier process's events are not set aside")
            print("reused process ID: this process has", len(e["creation"]), "creation event and",
                  e["not_joined"]["before_its_start"], "earlier events are not joined;", len(had), "programs had the ID before it")
            print("the event names the earlier program as", [x[2] for x in had if on_volume(x[2]) == on_volume(p["earlier_path"])])

        f = r["prefetch"]["files"]
        if r["prefetch"]["status"] == "joined":
            check(all(x["executable"].lower() == p["name"] for x in f), f"{who}: Prefetch file of another program")
            check(sum(x["this_start"] is not None for x in f) == 1, f"{who}: its start is not in one Prefetch file")
        else:
            print(f"{who}: Prefetch {r['prefetch']['status']}")
            check("prefetch" not in need, f"{who}: Prefetch {r['prefetch']['status']}")
        for part in "srum", "amcache":
            if r[part]["status"] != "joined":
                print(f"{who}: {part} {r[part]['status']}")
                check(part not in need, f"{who}: {part} {r[part]['status']}")
        for x in r["amcache"]["entries"]:
            check(x["sha1_matches"] is not False, f"{who}: Amcache SHA-1")
    print(json.dumps({"planted": len(planted), "problems": problems}, indent=1))
    raise SystemExit(bool(problems))


if __name__ == "__main__":
    main()
