#!/usr/bin/env python3
"""Writes process, service, file and socket lists for a collection of public samples, so the
joins of docs/live-data.md can be made with real event logs, Prefetch files, SRUM and
Amcache.

usage: python3 -I tools/live-eval/make_case.py <out> <collection> <HOST> [seed]

<out> is what `forensicat timeline` wrote for <collection> without live data. The lists go in
<collection>/09_LiveData/live. The processes are made up from what the timeline holds: some
fit a record exactly, and some are made to fit nearly (an ID used before by another program,
a start a minute off, the same name in another folder, a changed file, an ID that is in the
list twice). What is expected of each is worked out by tools/verify_live.py, not here; the
unit tests in src/live/join.rs name single cases.
"""
import datetime
import json
import os
import random
import sys

SEC = 10_000_000
EPOCH = datetime.datetime(1601, 1, 1)


def utc(t):
    d = EPOCH + datetime.timedelta(seconds=t // SEC)
    return d.strftime("%Y-%m-%dT%H:%M:%S") + ".%07dZ" % (t % SEC)


def main():
    out, coll, host = sys.argv[1:4]
    rnd = random.Random(int(sys.argv[4]) if len(sys.argv) > 4 else 1)
    created, logons, pf, srum, am = [], [], [], {}, {}
    with open(os.path.join(out, "timeline.jsonl"), encoding="utf-8") as fh:
        for raw in fh:
            o = json.loads(raw)
            a, t = o["source"]["artifact"], o["time"].get("filetime")
            if t is None:
                continue
            if a == "evtx" and (o["event"]["computer"] or "").split(".")[0] == host.split(".")[0]:
                e = o["event"]
                p = {x["name"]: x["value"] for x in e["payload"]}
                if e["event_id"] == "4688" and p.get("NewProcessId"):
                    created.append((t, int(p["NewProcessId"], 16), p["NewProcessName"], p.get("SubjectLogonId")))
                elif e["event_id"] == "1" and p.get("Image"):
                    created.append((t, int(p["ProcessId"]), p["Image"], p.get("LogonId")))
                elif e["event_id"] == "4624" and p.get("TargetLogonId"):
                    logons.append((t, p["TargetLogonId"]))
            elif a == "prefetch" and o["prefetch"]["kind"] == "run":
                b = o["prefetch"]
                own = [f["path"] for f in b.get("loaded_files") or []
                       if f["path"].rsplit("\\", 1)[-1].upper()[:29] == b["executable"].upper()]
                pf.append((t, own[0] if own else None, b["executable"]))
            elif a == "srum" and o["srum"]["event"] == "recorded" and o["srum"]["app"]:
                srum.setdefault((o["srum"]["app"], o["srum"]["user_sid"], o["srum"]["app_id_type"]), []).append(t)
            elif a == "registry_hive" and o["registry"].get("event_type") == "amcache_file":
                b = o["registry"]["parsed"]
                if b.get("path"):
                    am[b["path"]] = b.get("sha1")
    procs, files, services, pids = [], [], [], set()

    def pid():
        while True:
            p = 4 * rnd.randrange(2, 16000)
            if p not in pids:
                pids.add(p)
                return p

    def add(p, start, path, **more):
        r = {"record": "process", "pid": p, "name": (path or "System").rsplit("\\", 1)[-1]}
        if start is not None:
            r["start_utc"] = utc(start)
        if path:
            r["image_path"] = path
        r.update(more)
        procs.append(r)

    # programs with a creation event: the last one of each ID, and variations
    last = {}
    for c in created:
        last[c[1]] = c
    times = sorted(c[0] for c in last.values())
    for i, (t, p, image, logon) in enumerate(sorted(last.values())):
        pids.add(p)
        way = i % 6
        start = {0: t - rnd.randrange(0, 30000), 1: t - 4 * SEC, 2: t + SEC // 2,
                 3: t + 60 * SEC,            # the ID was used before, by the same program
                 4: t - rnd.randrange(0, 30000), 5: t - 6 * SEC}[way]
        path = "C:\\Other\\new.exe" if way == 4 else image
        add(p, start, path, logon_id=logon or "0x3e7", session_id=1)
    for t, logon in logons[:40]:
        add(pid(), t + rnd.randrange(-2 * SEC, 100 * SEC), "C:\\Windows\\explorer.exe", logon_id=logon.upper().replace("X", "x"))
    # programs with a Prefetch file
    for i, (t, path, name) in enumerate(sorted(pf, key=str)):
        if i % 3 and len(pf) > 300:
            continue
        where = "C:" + path[path.index("\\", 2):].title() if path and path.startswith("\\") and "\\" in path[2:] else "C:\\X\\" + name
        if path and path.upper().startswith("\\DEVICE\\"):
            where = "C:\\" + path.split("\\", 3)[3]
        if i % 7 == 0:
            where = "C:\\Elsewhere\\" + where.rsplit("\\", 1)[-1]
        add(pid(), t + rnd.choice([0, 10000, -10000, SEC, SEC + 1, 90 * SEC, -90 * SEC, -10 ** 16]), where)
    # programs, packages and services in SRUM
    apps = sorted(srum, key=str)
    rnd.shuffle(apps)
    n = {}
    for app, sid, kind in apps:
        how = "exe" if app.startswith("\\") else "service" if kind == 1 else "package" if app.count("_") >= 4 else "name"
        n[how] = n.get(how, 0) + 1
        if n[how] > 60 or app.startswith("!!"):
            continue
        ts = srum[app, sid, kind]
        start = rnd.choice(ts + [ts[0] - SEC, ts[-1] + SEC]) + rnd.choice([0, 0, 1, -1])
        user = {"user": {"sid": sid}} if sid else {}
        p = pid()
        if how == "exe":
            add(p, start, "C:\\" + app.split("\\", 3)[3], **user)
            if n[how] % 5 == 0:
                add(pid(), start + 1000 * SEC, "c:\\" + app.split("\\", 3)[3].upper(), **user)
        elif how == "service":
            add(p, start, "C:\\Windows\\System32\\svchost.exe", user={"sid": "S-1-5-18"})
            services.append({"record": "service", "name": app, "service_type": "share_process", "state": "running", "pid": p})
        elif how == "package":
            full = app.split("!")[0]
            exe = app.split("!")[2] if app.count("!") > 2 else "App.exe"
            add(p, start, "C:\\Program Files\\WindowsApps\\%s\\%s" % (full, exe), **user)
            parts = full.split("_")
            add(pid(), start, "C:\\Windows\\SystemApps\\%s_%s\\%s" % (parts[0], parts[-1], exe), **user)
        else:
            procs.append({"record": "process", "pid": p, "name": app, "start_utc": utc(start), **user})
    # programs in Amcache: the same file, a changed one, one too large to compare, no hash
    base = times[len(times) // 2] if times else 133_000_000_000_000_000
    for i, path in enumerate(sorted(am)[:120]):
        where = path if path[1:2] == ":" else "C:\\" + path.lstrip("\\")
        add(pid(), base + i, where.upper() if i % 2 else where)
        sha1, size = am[path] or "0" * 40, 1000
        if i % 4 == 1:
            sha1 = "ab" * 20
        if i % 4 == 2:
            sha1, size = "cd" * 20, 40_000_000
        if i % 4 != 3:
            files.append({"record": "file", "path": where, "named_by": ["process"], "size_bytes": size, "sha1": sha1,
                          "created_utc": utc(base), "modified_utc": utc(base + 5)})
        if i % 10 == 0 and am[path]:    # the same file under another name
            add(pid(), base + i, "C:\\Copied\\%d.exe" % i)
            files.append({"record": "file", "path": "C:\\Copied\\%d.exe" % i, "named_by": ["process"],
                          "size_bytes": 1000, "sha1": am[path].upper()})
    add(4, None, None)
    if procs[0]["pid"] != 4:
        procs.append(dict(procs[0]))    # an ID that is there twice
    sockets = [{"record": "socket", "protocol": "tcp", "family": "ipv4", "local_address": "192.0.2.10",
                "local_port": 50000 + i, "remote_address": "198.51.100.7", "remote_port": 443,
                "state": "established", "pid": p["pid"], "process_name": p["name"], "created_utc": utc(base + i)}
               for i, p in enumerate(procs[:20])]
    rnd.shuffle(procs)
    every = [t for c in (created, logons, pf) for t, *_ in c] + [t for ts in srum.values() for t in ts]
    # most of what the timeline holds is before the list was read, some is after it
    taken = sorted(every)[int(len(every) * 0.9)] if every else base
    where = os.path.join(coll, "09_LiveData", "live")
    os.makedirs(where)
    for name, recs in (("process", procs), ("service", services), ("file", files), ("socket", sockets)):
        head = {"record": "header", "format": "forensicat.live/1", "list": name, "platform": "windows",
                "host": host.split(".")[0], "taken_utc": utc(taken), "boot_utc": utc(taken - 10 ** 17),
                "collector": {"name": "make_case", "version": "1", "pid": 1}, "collected_as": {"elevated": True},
                "method": "made for a test"}
        end = {"record": "end", "records": len(recs), "problems": 0, "finished_utc": utc(taken)}
        with open(os.path.join(where, name + ".jsonl"), "x", encoding="utf-8", newline="\n") as fh:
            for r in [head] + recs + [end]:
                fh.write(json.dumps(r, separators=(",", ":"), ensure_ascii=False) + "\n")
    print("%s: %d processes, %d services, %d files" % (host, len(procs), len(services), len(files)))


if __name__ == "__main__":
    main()
