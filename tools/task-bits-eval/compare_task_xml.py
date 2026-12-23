#!/usr/bin/env python3
"""Compare Forensicat's scheduled task events with Python's own XML parser (expat).

usage: compare_task_xml.py OUT INPUT [--min-files N]

Every task XML file under INPUT is parsed with xml.etree.ElementTree and turned into what
docs/tasks-bits.md says Forensicat writes: each element and attribute of the registration
information, triggers, settings, principals, actions and data, and one event per registration
date, StartBoundary and EndBoundary. Times are computed here with Python's datetime. Exits 1 on any
difference, or when fewer than N files were compared.
"""
import datetime
import json
import pathlib
import re
import sys
import xml.etree.ElementTree as ET

NS = "{http://schemas.microsoft.com/windows/2004/02/mit/task}"
EPOCH = datetime.datetime(1601, 1, 1, tzinfo=datetime.timezone.utc)


def name(e):
    return e.tag.rsplit("}", 1)[-1]


def text(e):
    kids = list(e)
    t = (e.text or "") + "".join(k.tail or "" for k in kids)
    return "" if kids and not t.strip() else t


def members(e):
    m = {"@" + k.rsplit("}", 1)[-1]: v for k, v in e.attrib.items()}
    for k in e:
        v, n = plain(k), name(k)
        if n not in m:
            m[n] = v
        elif isinstance(m[n], list):
            m[n].append(v)
        else:
            m[n] = [m[n], v]
    if text(e).strip():
        m["#text"] = text(e)
    return m


def plain(e):
    return text(e) if not len(e) and not e.attrib else members(e)


def typed(e):
    return {"type": name(e), **members(e)}


def when(raw):
    """(kind, FILETIME ticks): 'utc', 'local' or 'invalid'."""
    m = re.fullmatch(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d+))?(Z|[+-]\d\d:\d\d)?", raw.strip())
    if not m:
        return "invalid", None
    try:
        d = datetime.datetime.strptime(m[1], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=datetime.timezone.utc)
    except ValueError:
        return "invalid", None
    s = d - EPOCH
    ticks = (s.days * 86400 + s.seconds) * 10**7 + int(((m[2] or "") + "0" * 7)[:7])
    if m[3] in (None, "Z"):
        return ("utc" if m[3] else "local"), ticks
    off = int(m[3][1:3]) * 60 + int(m[3][4:6])
    return "utc", ticks - (1 if m[3][0] == "+" else -1) * off * 60 * 10**7


def expected(root):
    def part(n):
        e = root.find(NS + n)
        return e if e is not None else ET.Element(n)

    reg, trig = part("RegistrationInfo"), part("Triggers")
    body = {
        "registration_info": members(reg),
        "triggers": [typed(t) for t in trig],
        "settings": members(part("Settings")),
        "principals": [plain(p) for p in part("Principals")],
        "actions": [typed(a) for a in part("Actions")],
        "data": plain(root.find(NS + "Data")) if root.find(NS + "Data") is not None else None,
    }
    events = []
    d = reg.find(NS + "Date")
    raw = (d.text or "").strip() if d is not None else ""
    events.append(("registered", "RegistrationInfo/Date", raw))
    seen = {}
    for t in trig:
        seen[name(t)] = seen.get(name(t), 0) + 1
        for kind, el in (("trigger_start", "StartBoundary"), ("trigger_end", "EndBoundary")):
            b = t.find(NS + el)
            if b is not None and b.text:
                events.append((kind, "Triggers/%s[%d]/%s" % (name(t), seen[name(t)], el), b.text.strip()))
    return body, events


def check_time(raw, t):
    if raw == "":
        return t["status"] == "missing"
    kind, ticks = when(raw)
    if kind == "invalid":
        return t["status"] == "invalid" and t["raw"] == raw
    if kind == "utc":
        return t["status"] == "valid" and t["filetime"] == ticks and "local" not in t
    wall = (EPOCH + datetime.timedelta(microseconds=ticks // 10)).strftime("%Y-%m-%dT%H:%M:%S.") + "%07d" % (ticks % 10**7)
    return t["local"]["wall_clock"] == wall and t["status"] in ("valid", "local")


def main():
    args = sys.argv[1:]
    need = 1
    if "--min-files" in args:
        i = args.index("--min-files")
        need = int(args[i + 1])
        del args[i:i + 2]
    out, root = map(pathlib.Path, args)
    ours = {}
    for line in open(out / "timeline.jsonl", encoding="utf-8"):
        o = json.loads(line)
        if o["source"]["artifact"] == "scheduled_task" and o["scheduled_task"]["format"] == "xml":
            ours.setdefault(o["source"]["relative_path"], []).append(o)
    bad, files, events, kinds = [], 0, 0, {}
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(root).as_posix()
        try:
            tree = ET.fromstring(p.read_bytes())
        except ET.ParseError:
            if rel in ours:
                bad.append("%s: Forensicat reads it, Python's parser does not" % rel)
            continue
        if tree.tag != NS + "Task":
            continue
        files += 1
        got = sorted(ours.pop(rel, []), key=lambda o: o["locator"]["item"])
        body, want = expected(tree)
        if [(o["scheduled_task"]["kind"], o["locator"]["element"]) for o in got] != [w[:2] for w in want]:
            bad.append("%s: events differ: %d here, %d in Forensicat" % (rel, len(want), len(got)))
            continue
        for k, v in body.items():
            if got[0]["scheduled_task"].get(k) != v:
                bad.append("%s: %s differs:\n  python %s\n  forensicat %s" % (rel, k, json.dumps(v)[:400], json.dumps(got[0]["scheduled_task"].get(k))[:400]))
        for w, o in zip(want, got):
            events += 1
            kinds[o["time"]["status"]] = kinds.get(o["time"]["status"], 0) + 1
            if not check_time(w[2], o["time"]):
                bad.append("%s: %s %r: %s" % (rel, w[1], w[2], json.dumps(o["time"])))
    bad += ["%s: only Forensicat reads it as a task" % r for r in ours]
    print(json.dumps({"files": files, "events": events, "times": kinds, "differences": len(bad)}))
    for b in bad[:40]:
        print("DIFFERENCE", b)
    if files < need:
        print("only %d files compared, %d expected" % (files, need))
        return 1
    return 1 if bad else 0


sys.exit(main())
