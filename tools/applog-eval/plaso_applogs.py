"""Compare Forensicat's TeamViewer and CMTrace events with Plaso's for the
same files (test tooling only; Plaso is a reference, never run or linked by
Forensicat).

usage: python3 -I tools/applog-eval/plaso_applogs.py <forensicat out dir> <plaso json_line> <input root>
           [--expect expected.json --name NAME]

<plaso json_line> is `psort -a -o json_line` of a log2timeline run over the
input root with --timezone UTC and the parsers text/teamviewer_application_log,
text/teamviewer_connections_incoming, text/teamviewer_connections_outgoing and
text/sccm.

Events are joined per file on what they say (process, component, message,
connection), white space left out because Plaso joins a message's lines
without a break. What is compared is the wall clock in the line, to the
millisecond, which both tools keep; the UTC time is compared apart, because
Plaso ignores the UTC offset a TeamViewer log states and reads a CMTrace
line's number with the other sign (docs/app-logs.md). Every event on either
side is counted in one named category; one with "different" or "only" in its
name fails the check unless --expect explains it, and with --expect the
counts must be the recorded ones.
"""
import collections
import datetime as dt
import json
import os
import re
import sys

DATA_TYPES = {
    "teamviewer:application_log:entry": "teamviewer log",
    "teamviewer:connections_incoming:entry": "teamviewer connections",
    "teamviewer:connections_outgoing:entry": "teamviewer connections",
    "sccm_log:entry": "cmtrace",
}


def bare(s):
    return re.sub(r"\s+", "", s or "")


def ours(e):
    a = e["source"]["artifact"]
    b = e.get(a) or {}
    t = e["time"]
    wall = (t.get("local") or {}).get("wall_clock") or (t["value"] or "").rstrip("Z") or None
    wall = wall and (wall + "0000000")[:23]
    utc = t["value"] and t["value"][:23]
    if a == "teamviewer_log" and "connection_id" in b:
        return "teamviewer connections", (b["connection_id"], b["partner_id"], b.get("user") or "", b["connection_type"], b.get("partner_name") or ""), wall, utc
    if a == "teamviewer_log":
        return "teamviewer log", (b.get("pid"), bare(b.get("message"))), wall, utc
    if a == "cmtrace_log":
        return "cmtrace", (b.get("component") or "", bare(b.get("message"))), wall, utc
    return None


def theirs(e):
    k = DATA_TYPES.get(e["data_type"])
    if k is None:
        return None
    n = list(e["date_time"]["time_elements_tuple"]) + [0]
    unit = 1 if e["date_time"]["__class_name__"] == "TimeElementsInMicroseconds" else 1000
    wall = dt.datetime(*n[:6], n[6] * unit).isoformat(timespec="milliseconds")
    utc = (dt.datetime(1970, 1, 1) + dt.timedelta(microseconds=e["timestamp"])).isoformat(timespec="milliseconds")
    if k == "teamviewer connections":
        partner = e.get("source_identifier", e.get("destination_identifier"))
        key = (e["connection_identifier"], str(partner), e.get("local_account") or "", e["activity_type"], e.get("connection_display_name") or "")
    elif k == "cmtrace":
        key = (e.get("component") or "", bare(e.get("text")))
    else:
        key = (e.get("process_identifier"), bare(e.get("message_body")))
    return k, key, wall, utc


def main():
    args = sys.argv[1:]
    expect = name = None
    if "--expect" in args:
        i = args.index("--expect")
        expect, name = args[i + 1], args[i + 3]
        args = args[:i]
    out, plaso, root = args
    root = os.path.abspath(root)
    counts, examples = collections.Counter(), {}

    def count(cat, *ex):
        counts[cat] += 1
        examples.setdefault(cat, ex)

    mine, other = collections.defaultdict(list), collections.defaultdict(list)
    for line in open(f"{out}/timeline.jsonl", encoding="utf-8"):
        e = json.loads(line)
        o = ours(e)
        if o:
            mine[e["source"]["relative_path"], o[0], o[1]].append((o[2] or "", o[3], e[e["source"]["artifact"]]["kind"]))
    for line in open(plaso, encoding="utf-8"):
        e = json.loads(line)
        t = theirs(e)
        if t:
            rel = os.path.relpath(e["display_name"].split(":", 1)[1], root)
            other[rel, t[0], t[1]].append((t[2], t[3]))
    plaso_files = {k[0] for k in other}
    for key in sorted(set(mine) | set(other), key=repr):
        rel, k, _ = key
        a, b = sorted(mine.get(key, []), key=lambda x: x[0]), sorted(other.get(key, []))
        if rel not in plaso_files:
            for x in a:
                count(f"{k}: file Plaso finds nothing in ({rel})", x)
            continue
        while a and b:
            hit = next(((x, y) for x in a for y in b if x[0] == y[0]), None)
            if hit is None:
                x, y = a[0], b[0]
                count(f"{k}: wall clock different", key, x, y)
            else:
                x, y = hit
                count(f"{k}: same event, same wall clock", key)
                count(f"{k} UTC: " + ("not known here, read as UTC by Plaso" if x[1] is None else "same" if x[1] == y[1] else "Plaso leaves out or turns round the offset"), key, x, y)
            a.remove(x)
            b.remove(y)
        for x in a:
            count(f"{k}: {x[2]} only Forensicat has", key, x)
        for y in b:
            count(f"{k}: only Plaso has", key, y)
    report(counts, examples, expect, name)


def report(counts, examples, expect, name):
    known, failed = {}, []
    if expect:
        want = json.load(open(expect, encoding="utf-8"))[name]
        known = want["explanations"]
        if dict(counts) != want["counts"]:
            failed.append("counts are not the recorded ones")
    for c in sorted(counts):
        bad = ("different" in c or "only" in c) and c not in known
        print(f"{counts[c]:7} {c}" + (f"  [{known[c]}]" if c in known else ""))
        if bad:
            failed.append(c)
            print(f"        e.g. {examples[c]!r}"[:1500])
    if not counts:
        failed.append("nothing was compared")
    if failed:
        print(json.dumps(dict(sorted(counts.items())), indent=1))
        sys.exit("FAILED: " + "; ".join(failed))
    print("OK")


if __name__ == "__main__":
    main()
