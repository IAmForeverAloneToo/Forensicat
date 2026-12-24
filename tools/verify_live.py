#!/usr/bin/env python3
"""Makes the joins of docs/live-data.md again, from timeline.jsonl alone, and compares
every field of live/processes.jsonl with the result.

usage: python3 -I tools/verify_live.py <out> [--require N] [--joined part=N,...] [--show PID]

Written from the document, not from src/live/join.rs: it keeps every event that can matter
in memory and looks at all of them for each process. --require N fails when fewer than N
processes are in the file, --joined when a part is not joined for exactly N. --show prints what was found for a process ID.
"""
import argparse
import collections
import hashlib
import json
import os
import re
import sys

SEC = 10_000_000
SHOWN = 20
SUMS = ["BytesSent", "BytesRecvd", "ForegroundBytesRead", "ForegroundBytesWritten",
        "BackgroundBytesRead", "BackgroundBytesWritten"]
WANTED = {"evtx", "prefetch", "srum", "live_data", "linux_audit", "systemd_journal", "linux_syslog"}


def key(path):
    """A path without its drive or volume, in lower case."""
    p = path.lower()
    p = re.sub(r"^\\(\\\?|\?\?)\\", "", p)
    return re.sub(r"^([a-z]:|\\volume\{[^\\]*|\\device\\harddiskvolume[^\\]*)(?=\\|$)|^[a-z]:", "", p)


def last(path):
    return re.split(r"[\\/]", path)[-1]


def cut29(name):
    return name.upper().encode("utf-16-le")[:58].decode("utf-16-le", "replace")


def number(s):
    if isinstance(s, bool) or s is None:
        return None
    if isinstance(s, int):
        return s if 0 <= s < 1 << 32 else None
    m = re.fullmatch(r"0[xX]([0-9a-fA-F]+)|\+?([0-9]+)", s)
    if not m:
        return None
    n = int(m[1], 16) if m[1] else int(m[2])
    return n if n < 1 << 32 else None


def ticks(s):
    """100 ns since 1601 of a UTC time, cut to 100 ns; None for anything else."""
    m = re.fullmatch(r"(\d{4})-(\d\d)-(\d\d)[Tt ](\d\d):(\d\d):(\d\d)(?:\.(\d{1,9}))?Z", s or "")
    if not m:
        return None
    import datetime
    try:
        d = datetime.datetime(*(int(x) for x in m.groups()[:6]))
    except ValueError:
        return None
    delta = d - datetime.datetime(1601, 1, 1)
    return (delta.days * 86400 + delta.seconds) * SEC + int(((m[7] or "") + "0000000")[:7])


def family(full):
    """name_version_architecture_resource_publisher -> name_publisher"""
    m = re.fullmatch(r"([^_]+)_.*_.*_.*_([^_]+)", full)
    return m and m[1] + "_" + m[2]


def package(k):
    m = re.search(r"\\windowsapps\\([^\\]+)\\", k)
    if m:
        return family(m[1])
    m = re.search(r"\\windows\\systemapps\\([^\\]*_[^\\]*)\\", k)
    return m and m[1]


class Event:
    def __init__(self, n, raw, o):
        self.n, self.o = n, o
        self.sha = hashlib.sha256(raw).hexdigest()
        self.t = o["time"].get("filetime")
        self.src = o["source"]
        self.a = self.src["artifact"]

    def ref(self, **more):
        r = {"timeline_line": self.n, "timeline_line_sha256": self.sha, "time": self.o["time"]["value"],
             "source_id": self.src["source_id"], "relative_path": self.src["relative_path"],
             "locator": self.o["locator"]}
        r.update(more)
        return r


def load(out):
    events = []
    with open(os.path.join(out, "timeline.jsonl"), "rb") as fh:
        for n, raw in enumerate(fh, 1):
            raw = raw.rstrip(b"\n")
            o = json.loads(raw)
            a = o["source"]["artifact"]
            if a in WANTED or a == "registry_hive" and o["registry"].get("event_type") == "amcache_file":
                events.append(Event(n, raw, o))
    return events


def folder(rel):
    return rel[:rel.rfind("/") + 1]


def root(rel, only):
    i = rel.lower().rfind("/09_livedata/")
    if rel.lower().startswith("09_livedata/"):
        return ""
    if i >= 0:
        return rel[:i + 1]
    return "" if only else folder(rel)


def old_windows(rel):
    return any(p.lower() == "10_windowsold" or p.lower().startswith("windows.old") for p in rel.split("/"))


def state(found, there):
    return "joined" if found else "no_match" if there else "not_in_input"


def payload(ev, name):
    for p in ev.o["event"].get("payload") or []:
        if p["name"] == name:
            return p["value"]
    return None


def named_pids(ev):
    e = ev.o["event"]
    if e["provider"] not in ("Microsoft-Windows-Security-Auditing", "Microsoft-Windows-Sysmon",
                             "Microsoft-Windows-WMI-Activity"):
        return set()
    found = set()
    for p in e.get("payload") or []:
        name = p["name"] if p["name"] is not None else last(p["path"])
        if name.lower().endswith("processid"):
            n = number(p["value"])
            if n is not None:
                found.add(n)
    return found


def creation(ev):
    """The process ID and program a process creation event is about."""
    e = ev.o["event"]
    if e["provider"] == "Microsoft-Windows-Security-Auditing" and e["event_id"] == "4688":
        return number(payload(ev, "NewProcessId")), payload(ev, "NewProcessName") or ""
    if e["provider"] == "Microsoft-Windows-Sysmon" and e["event_id"] == "1":
        return number(payload(ev, "ProcessId")), payload(ev, "Image") or ""
    return None


class Table:
    """One process list and the events of its collection."""

    def __init__(self, out_events, sid, rel, lists, roots, only):
        self.sid, self.rel, self.root = sid, rel, root(rel, only)
        self.own = lists[sid]
        b = self.own[0].o["live_data"]
        self.host, self.platform, self.taken = b["host"], b["platform"], ticks(b["taken_utc"])
        self.boot = None
        self.procs = []
        for e in self.own:
            b = e.o["live_data"]
            if b["kind"] == "system_started":
                self.boot = e.t
            else:
                self.procs.append((e, b["record"]))
        self.services, self.sha1 = collections.defaultdict(set), {}
        beside = {}
        for other, evs in lists.items():
            b = evs[0].o["live_data"]
            if folder(evs[0].src["relative_path"]) == folder(rel) and b["host"] == self.host:
                beside.setdefault(b["list"], evs)
        for e in beside.get("service", []):
            r = e.o["live_data"]["record"]
            if "pid" in r:
                self.services[r["pid"]].add(r["name"].lower())
        for e in beside.get("file", []):
            r = e.o["live_data"]["record"]
            if "sha1" in r:
                self.sha1[r["path"].lower()] = (r["sha1"].lower(), r.get("size_bytes"))
        self.by = collections.defaultdict(list)
        self.other_host = 0
        near = {}
        for e in out_events:
            r = e.src["relative_path"]
            if r not in near:
                own = "" if old_windows(r) else max((x for x in roots if r.startswith(x)), key=len, default=None)
                near[r] = own == self.root and not old_windows(r)
            if not near[r]:
                continue
            if e.a == "evtx":
                c = e.o["event"]["computer"]
                if c is not None and c.split(".")[0].lower() != self.host.split(".")[0].lower():
                    self.other_host += 1
                    continue
            self.by[e.a].append(e)
        self.pids = collections.Counter(r["pid"] for _, r in self.procs)
        self.index()

    def index(self):
        self.naming, self.writing, self.logons = (collections.defaultdict(list) for _ in range(3))
        self.creations = 0
        for e in self.by["evtx"]:
            self.creations += creation(e) is not None
            if e.t is None:
                continue
            for p in named_pids(e):
                self.naming[p].append(e)
            self.writing[number(e.o["event"].get("process_id"))].append(e)
            if e.o["event"]["provider"] == "Microsoft-Windows-Security-Auditing" and e.o["event"]["event_id"] == "4624":
                self.logons[(payload(e, "TargetLogonId") or "").lower()].append(e)
        self.pf = collections.defaultdict(lambda: collections.defaultdict(list))
        for e in self.by["prefetch"]:
            if e.o["prefetch"]["kind"] == "run":
                self.pf[e.o["prefetch"]["executable"].upper()][e.src["source_id"]].append(e)
        self.srum = collections.defaultdict(list)
        self.name_only = collections.Counter()
        for e in self.by["srum"]:
            b = e.o["srum"]
            if b["event"] != "recorded" or e.t is None or b["app"] is None:
                continue
            app = b["app"].lower()
            if app.startswith("!!"):
                self.name_only[app[2:].split("!")[0]] += 1
            elif app.startswith("\\") or app[1:2] == ":":
                self.srum["path", key(app), "", b["user_sid"] or ""].append(e)
            elif family(app.split("!")[0]):
                program = (app.split("!") + ["", ""])[2]
                self.srum["package", family(app.split("!")[0]), program, b["user_sid"] or ""].append(e)
            elif app in set().union(*self.services.values()):
                self.srum["service", app, "", ""].append(e)
            else:
                self.srum["name", app, "", b["user_sid"] or ""].append(e)
        self.am = {}
        for e in self.by["registry_hive"]:
            loc = e.o["locator"]    # an entry is a key; its events are values of it
            k = (e.src["source_id"], loc["image"] != "primary", loc["key_file_offset"])
            if e.o["time"]["field"] == "key last-write time" or k not in self.am:
                if k not in self.am or self.am[k].o["time"]["field"] != "key last-write time":
                    self.am[k] = e
        self.linux = {a: collections.defaultdict(list) for a in ("linux_audit", "linux_syslog", "systemd_journal")}
        for a, get in (("linux_audit", lambda o: o["linux_audit"].get("pid")),
                       ("linux_syslog", lambda o: o["linux_syslog"].get("pid")),
                       ("systemd_journal", lambda o: o["systemd_journal"]["fields"].get("_PID"))):
            for e in self.by[a]:
                p = get(e.o)
                if e.t is not None and not isinstance(p, (list, dict)):
                    self.linux[a][number(p)].append(e)

    def event_log(self, r):
        if self.pids[r["pid"]] > 1:
            return {"status": "pid_not_unique"}
        start = ticks(r.get("start_utc"))
        if start is None:
            return {"status": "no_start_time"}
        until = self.taken if self.taken is not None else 1 << 62
        created, rest, before, after, prev = [], [], 0, 0, None
        for e in self.naming[r["pid"]]:
            c = creation(e)
            what = {"provider": e.o["event"]["provider"], "event_id": e.o["event"]["event_id"]}
            about = c is not None and c[0] == r["pid"]
            same = about and (key(c[1]) == key(r["image_path"]) if r.get("image_path") is not None
                              else last(c[1]).lower() == r["name"].lower())
            if same and -SEC <= e.t - start <= 5 * SEC:
                created.append((abs(e.t - start), e.n, e, what))
            elif start <= e.t <= until:
                rest.append(e.ref(**what))
            elif e.t < start:
                before += 1
                if about:
                    prev = e.ref(image=c[1], **what)
            else:
                after += 1
        best = {}
        for _, _, e, what in sorted(created, key=lambda x: x[:2]):
            best.setdefault(what["provider"], e.ref(seconds_from_start=(e.t - start) / SEC, **what))
        logon = None
        if r.get("logon_id") is not None:
            for e in self.logons[r["logon_id"].lower()]:
                if e.t <= start + SEC and (self.boot is None or e.t >= self.boot - SEC):
                    logon = e
        if logon is not None:
            logon = logon.ref(logon_type=payload(logon, "LogonType"), user=payload(logon, "TargetUserName"),
                              domain=payload(logon, "TargetDomainName"), address=payload(logon, "IpAddress"))
        written = collections.Counter(e.o["event"]["channel"] or "" for e in self.writing[r["pid"]]
                                      if start <= e.t <= until)
        return {"status": state(best or logon or rest or written, self.by["evtx"]),
                "creation": list(best.values()), "logon": logon,
                "naming_it": {"count": len(rest), "shown": rest[:SHOWN]}, "written_by_it": dict(written),
                "not_joined": {"before_its_start": before, "last_earlier_creation": prev, "after_the_list": after}}

    def prefetch(self, r):
        if r.get("image_path") is None:
            return {"status": "no_program_file"}
        k, start = key(r["image_path"]), ticks(r.get("start_utc"))
        name = cut29(last(r["image_path"]))
        files, other = [], 0
        for sid in sorted(self.pf.get(name, {})):
            evs = self.pf[name][sid]
            loaded = [key(f["path"]) for e in evs for f in e.o["prefetch"].get("loaded_files") or []
                      if cut29(last(f["path"])) == name]
            if loaded and k not in loaded:
                other += 1
                continue
            runs = [e for e in evs if e.t is not None]
            near = None
            if start is not None and runs:
                e = min(runs, key=lambda e: abs(e.t - start))
                if abs(e.t - start) <= SEC:
                    near = e.ref(run_slot=e.o["prefetch"]["run_slot"], seconds_from_start=(e.t - start) / SEC)
            newest = max(runs, key=lambda e: (e.t, e.n), default=None)
            p = evs[0].o["prefetch"]
            files.append({"executable": p["executable"], "prefetch_hash": p["prefetch_hash"],
                          "run_count": p["run_count"], "path_confirmed": k in loaded, "this_start": near,
                          "last_run": newest and newest.ref(run_slot=newest.o["prefetch"]["run_slot"]),
                          "all_kept_runs_are_later": bool(near is None and start is not None and runs
                                                          and min(e.t for e in runs) > start)})
        files.sort(key=lambda f: f["this_start"] is None)
        there = any(e.o["prefetch"]["kind"] == "run" for e in self.by["prefetch"])
        return {"status": state(files, there), "files": files[:SHOWN], "files_not_shown": max(0, len(files) - SHOWN),
                "same_name_other_path": other}

    def srum_part(self, r):
        k, sid = key(r.get("image_path") or ""), (r.get("user") or {}).get("sid") or ""
        if r.get("image_path") is None:
            keys = [("name", r["name"].lower(), "", sid)]
        else:
            keys = [("path", k, "", sid)]
            if package(k):
                keys += [("package", package(k), "", sid), ("package", package(k), last(k), sid)]
        keys += [("service", s, "", "") for s in self.services.get(r["pid"], ())]
        start = ticks(r.get("start_utc"))
        since = start if start is not None else self.boot if self.boot is not None else -(1 << 62)
        until = self.taken if self.taken is not None else 1 << 62
        groups, before, after = [], 0, 0
        for how, name, program, user in keys:
            tables = collections.defaultdict(list)
            for e in self.srum.get((how, name, program, user), []):
                tables[e.o["srum"]["kind"]].append(e)
            for kind, evs in tables.items():
                before += sum(e.t < since for e in evs)
                mine = [e for e in evs if since <= e.t <= max(until, since - 1)]
                after += sum(e.t >= since for e in evs) - len(mine)
                if mine:
                    totals = {}
                    for s in SUMS:
                        if any(isinstance(e.o["srum"]["columns"].get(s), int) for e in evs):
                            totals[s] = sum(e.o["srum"]["columns"].get(s) or 0 for e in mine)
                    groups.append({"table": kind, "app": dict({how: name}, **({"program": program} if program else {})), "rows": len(mine), "totals": totals,
                                   "first": mine[0].ref(), "last": mine[-1].ref()})
        same = 1 if r.get("image_path") is None else sum(1 for _, q in self.procs if q.get("image_path") is not None and key(q["image_path"]) == k
                   and ((q.get("user") or {}).get("sid") or "") == sid)
        there = any(e.o["srum"]["event"] == "recorded" for e in self.by["srum"])
        return {"status": state(groups, there), "since_its_start": groups, "rows_before_its_start": before,
                "rows_after_the_list": after, "rows_naming_only_the_file": self.name_only[last(k)] if k else 0,
                "other_processes_of_program_and_user": same - 1}

    def amcache(self, r):
        if r.get("image_path") is None:
            return {"status": "no_program_file"}
        k = key(r["image_path"])
        # the file list names a path once, whatever its letters' case
        sha, size = self.sha1.get(r["image_path"].lower(), (None, None))
        by_path, by_hash = [], []
        for id_, e in sorted(self.am.items()):
            b = e.o["registry"]["parsed"]
            p = b.get("path")
            h = b["sha1"].lower() if b.get("sha1") else None
            here = p is not None and key(p) == k
            if not here and (sha is None or h != sha):
                continue
            same = None
            if sha is not None and h is not None:
                same = True if h == sha else None if (size or 0) > 31_457_280 else False
            (by_path if here else by_hash).append(e.ref(path_matches=here, sha1=h, sha1_matches=same))
        hits = by_path + by_hash
        there = any(e.o["time"]["field"] == "key last-write time" for e in self.by["registry_hive"])
        return {"status": state(hits, there), "file_sha1": sha, "entries": hits[:SHOWN],
                "entries_not_shown": max(0, len(hits) - SHOWN)}

    def linux_logs(self, r):
        if self.pids[r["pid"]] > 1:
            return {"status": "pid_not_unique"}
        start = ticks(r.get("start_utc"))
        if start is None:
            return {"status": "no_start_time"}
        until = self.taken if self.taken is not None else 1 << 62
        res, before, after = {}, 0, 0
        for part, a in (("audit", "linux_audit"), ("journal", "systemd_journal"), ("syslog", "linux_syslog")):
            evs = self.linux[a][r["pid"]]
            mine = [e for e in evs if start - 2 * SEC <= e.t <= until]
            before += sum(e.t < start - 2 * SEC for e in evs)
            after += sum(e.t > until for e in evs)
            res[part] = {"status": state(mine, self.by[a]), "count": len(mine), "shown": [e.ref() for e in mine[:SHOWN]]}
            if part == "audit":
                ran = [e for e in mine if e.o[a]["kind"] == "program_executed" and r.get("image_path") is not None
                       and e.o[a].get("exe") == r["image_path"]]
                res[part]["executed"] = ran[-1].ref() if ran else None
        res["not_joined"] = {"before_its_start": before, "after_the_list": after}
        return res

    def rows(self):
        shown = ("pid", "name", "start_utc", "parent", "image_path", "image_sha256", "command_line", "user",
                 "session_id", "logon_id")
        for e, r in self.procs:
            row = {"forensicat_schema": "forensicat.live-process/1", "timeline_line": e.n,
                   "timeline_line_sha256": e.sha, "time": e.o["time"], "source": e.src, "locator": e.o["locator"],
                   "host": self.host, "platform": self.platform, "process": {k: r[k] for k in shown if k in r}}
            if self.platform == "windows":
                row.update(event_log=self.event_log(r), prefetch=self.prefetch(r), srum=self.srum_part(r),
                           amcache=self.amcache(r))
            else:
                row["linux_logs"] = self.linux_logs(r)
            yield row


def differences(a, b, at=""):
    if isinstance(a, dict) and isinstance(b, dict):
        for k in sorted(set(a) | set(b)):
            if k not in a or k not in b:
                yield "%s.%s only in the %s" % (at, k, "file" if k in b else "check")
            else:
                yield from differences(a[k], b[k], at + "." + k)
    elif isinstance(a, list) and isinstance(b, list) and len(a) == len(b):
        for i, (x, y) in enumerate(zip(a, b)):
            yield from differences(x, y, "%s[%d]" % (at, i))
    elif a != b:
        yield "%s: expected %.200r, the file has %.200r" % (at, a, b)


def by_table(row):
    # which table or log comes first is not part of the format
    if "srum" in row and "since_its_start" in row["srum"]:
        row["srum"]["since_its_start"].sort(key=lambda g: (g["table"], json.dumps(g["app"], sort_keys=True)))
    if "event_log" in row and "creation" in row["event_log"]:
        row["event_log"]["creation"].sort(key=lambda c: c["provider"])
    return row


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("out")
    ap.add_argument("--require", type=int, default=0)
    ap.add_argument("--joined", default="", help="part=N,...: how many processes each part must have joined")
    ap.add_argument("--show", type=int)
    a = ap.parse_args()
    events = load(a.out)
    lists = collections.defaultdict(list)
    for e in events:
        if e.a == "live_data":
            lists[e.src["source_id"]].append(e)
    procs = [s for s, evs in lists.items() if evs[0].o["live_data"]["list"] == "process"
             and any(e.o["live_data"]["kind"] != "system_started" for e in evs)]
    procs.sort(key=lambda s: lists[s][0].src["relative_path"])
    roots = {root(lists[s][0].src["relative_path"], len(procs) == 1) for s in procs}
    expected = []
    for s in procs:
        expected += Table(events, s, lists[s][0].src["relative_path"], lists, roots, len(procs) == 1).rows()
    expected.sort(key=lambda r: r["timeline_line"])
    path = os.path.join(a.out, "live", "processes.jsonl")
    got = [json.loads(x) for x in open(path, encoding="utf-8")] if os.path.exists(path) else []
    problems = []
    if [r["timeline_line"] for r in got] != [r["timeline_line"] for r in expected]:
        problems.append("%d processes in the file, %d expected, or in another order" % (len(got), len(expected)))
    else:
        for w, g in zip(expected, got):
            if a.show is not None and g["process"]["pid"] == a.show:
                print(json.dumps(g, indent=1))
            problems += ["pid %s%s" % (g["process"]["pid"], d) for d in differences(by_table(w), by_table(g))]
    if len(got) < a.require:
        problems.append("%d processes, at least %d required" % (len(got), a.require))
    parts = collections.Counter("%s %s" % (p, g[p]["status"]) for g in got
                                for p in ("event_log", "prefetch", "srum", "amcache") if p in g)
    for want in filter(None, a.joined.split(",")):
        part, n = want.split("=")
        if parts[part + " joined"] != int(n):
            problems.append("%d processes joined in %s, %s expected" % (parts[part + " joined"], part, n))
    print("%d process(es): %s" % (len(got), ", ".join("%s %d" % x for x in sorted(parts.items()))))
    for p in problems[:30]:
        print("PROBLEM", p)
    if problems:
        sys.exit("verify_live: %d difference(s)" % len(problems))
    print("verify_live: every field is as docs/live-data.md says")


if __name__ == "__main__":
    main()
