#!/usr/bin/env python3
"""Every attribute Plaso reads of every entry, against Plaso.

    run_plaso.sh PLASO_BIN_DIR FOLDER WORK
    compare_plaso.py --out OUT --input FOLDER --plaso WORK/all.jsonl

Plaso 20261027's systemd_journal parser takes 27 attributes from an entry's
fields. Each file's entries are compared as a multiset of all of them with
their written and recorded times, both ways. An entry only one side has fails
the check unless Forensicat says why: `linked: false`, `undecoded` fields, or
an entry of a file Plaso stopped reading (it gives up a file at the first
damaged entry array). Each kind is counted and printed. Standard library only.
"""
import argparse
import collections
import json
import os
import sys

# Plaso attribute: journal fields, first one present (ParseFileObject)
ATTRIBUTES = {
    "audit_login_identifier": ["_AUDIT_LOGINUID"],
    "audit_session_identifier": ["_AUDIT_SESSION"],
    "boot_identifier": ["_BOOT_ID"],
    "command_line": ["_CMDLINE"],
    "control_group": ["_SYSTEMD_CGROUP"],
    "effective_capabilities": ["_CAP_EFFECTIVE"],
    "executable": ["_EXE"],
    "facility": ["SYSLOG_FACILITY"],
    "group_identifier": ["_GID"],
    "hostname": ["_HOSTNAME"],
    "machine_identifier": ["_MACHINE_ID"],
    "message_body": ["MESSAGE"],
    "message_type_identifier": ["MESSAGE_ID"],
    "owner_user_identifier": ["_SYSTEMD_OWNER_UID"],
    "pid": ["_PID", "SYSLOG_PID"],
    "process_name": ["_COMM"],
    "reporter": ["SYSLOG_IDENTIFIER", "_COMM"],
    "selinux_context": ["_SELINUX_CONTEXT"],
    "severity": ["PRIORITY"],
    "systemd_invocation_identifier": ["_SYSTEMD_INVOCATION_ID"],
    "systemd_session_identifier": ["_SYSTEMD_SESSION"],
    "systemd_slice": ["_SYSTEMD_SLICE"],
    "systemd_unit": ["_SYSTEMD_UNIT"],
    "transport": ["_TRANSPORT"],
    "user_identifier": ["_UID"],
}
FACILITIES = [
    "kernel message", "user-level message", "mail system", "system daemons",
    "security/authorization messages", "messages generated internally by syslogd",
    "line printer subsystem", "network news subsystem", "UUCP subsystem", "clock daemon",
    "security/authorization messages", "FTP daemon", "NTP subsystem", "log audit", "log alert",
    "clock daemon", *(f"local use {n}" for n in range(8)),
]


def text(v):
    """One of our values as Plaso holds it: bytes that are not UTF-8 escaped."""
    if v is None or isinstance(v, str):
        return v or None
    if v.get("truncated"):
        return ("cut", v["text"] if "text" in v else v["hex"])
    return bytes.fromhex(v["hex"]).decode("utf-8", "backslashreplace")


def ours_of(p):
    fields = p["fields"]
    # Plaso keeps the last value of a repeated field
    get = lambda n: text(fields[n][-1] if isinstance(fields.get(n), list) else fields.get(n))
    d = {}
    for a, names in ATTRIBUTES.items():
        d[a] = next((get(n) for n in names if get(n)), None)
    if d["facility"] and d["facility"].isdigit() and int(d["facility"]) < 24:
        d["facility"] = FACILITIES[int(d["facility"])]
    if not d["reporter"] or d["reporter"] == "kernel":
        d["pid"] = None
    d["time"] = p["realtime_us"]
    source = get("_SOURCE_REALTIME_TIMESTAMP")
    return d, dict(d, time=int(source)) if source else None


def number(v):
    return str(v) if v is not None else None


def theirs_of(o):
    d = {a: number(o.get(a)) or None for a in ATTRIBUTES}
    d["time"] = o["date_time"]["timestamp"]
    return d


def key(d):
    m = d["message_body"]
    m = m[1] if isinstance(m, tuple) else m
    return d["time"], m and m[:200]


def equal(ours, theirs):
    return all(
        theirs[k] and theirs[k].startswith(v[1]) if isinstance(v, tuple) else theirs[k] == v
        for k, v in ours.items()
    )


def compare(what, ours, plaso, wrong):
    left = collections.defaultdict(list)
    for d in plaso:
        left[key(d)].append(d)
    n = collections.Counter()
    for d, (linked, undecoded) in ours:
        c = left.get(key(d), [])
        i = next((i for i, t in enumerate(c) if equal(d, t)), None)
        if i is not None:
            c.pop(i)
            n["entries_equal"] += what.endswith("(written)")
            n["source_times_equal"] += what.endswith("(recorded)")
            n["attributes_equal"] += sum(v is not None for v in d.values())
        elif not linked:
            n["only_ours_recovered"] += 1
        elif undecoded:
            n["only_ours_undecoded"] += 1
        elif c:
            diff = {k: (v, c[0][k]) for k, v in d.items() if v != c[0][k]}
            wrong.append(f"{what}: entry at {d['time']} differs (ours, Plaso's): {diff}"[:600])
        else:
            n["only_ours"] += 1
    only = [d for c in left.values() for d in c]
    if only:
        wrong.append(f"{what}: {len(only)} of Plaso's entries are not ours, first {only[0]}"[:600])
    if n["only_ours"]:
        print(f"{what}: {n['only_ours']} entries Plaso does not give ({len(plaso)} it does)")
    return n


def main():
    a = argparse.ArgumentParser(description=__doc__)
    a.add_argument("--out", required=True)
    a.add_argument("--input", required=True)
    a.add_argument("--plaso", required=True)
    a.add_argument("--expect", action="append", default=[], metavar="NAME=N")
    a = a.parse_args()
    root = os.path.realpath(a.input)
    # Plaso writes an entry as an event at its written time and, when it has a
    # source time, a second one ("Recorded Time") with the same attributes
    plaso = {"written": collections.defaultdict(list), "recorded": collections.defaultdict(list)}
    kinds = {"Content Modification Time": "written", "Recorded Time": "recorded"}
    with open(a.plaso, encoding="utf-8") as f:
        for line in f:
            o = json.loads(line)
            if o.get("data_type") == "systemd:journal":
                rel = os.path.relpath(o["pathspec"]["location"], root)
                plaso[kinds[o["timestamp_desc"]]][rel].append(theirs_of(o))
    ours = {"written": collections.defaultdict(list), "recorded": collections.defaultdict(list)}
    with open(os.path.join(a.out, "timeline.jsonl"), encoding="utf-8") as f:
        for line in f:
            o = json.loads(line)
            if o["source"]["artifact"] != "systemd_journal":
                continue
            p, rel = o["systemd_journal"], o["source"]["relative_path"]
            state = (p["linked"], bool(p.get("undecoded")))
            for k, d in zip(("written", "recorded"), ours_of(p)):
                if d:
                    ours[k][rel].append((d, state))
    total, wrong = collections.Counter(), []
    for kind in ours:
        for rel in sorted(set(ours[kind]) | set(plaso[kind])):
            total += compare(f"{rel} ({kind})", ours[kind][rel], plaso[kind][rel], wrong)
    print(json.dumps(dict(sorted(total.items()))))
    for x in a.expect:
        k, v = x.split("=")
        if total[k] != int(v):
            wrong.append(f"expected {x}, got {total[k]}")
    for w in wrong[:30]:
        print("WRONG", w)
    if wrong or not total["entries_equal"]:
        print(f"{len(wrong)} problem(s)")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
