"""Compare Forensicat's Linux events with Plaso's for the same files (test
tooling only; Plaso is a reference, never run or linked by Forensicat).

usage: python3 -I tools/linux-eval/plaso_linux.py <forensicat out dir> <plaso json_line> <input root>
           [--expect expected.json --name NAME]

<plaso json_line> is `psort -a -o json_line` of a log2timeline run over the
input root, or over one system in it with that system's --timezone, with the
parsers utmp, fish_history and text/{syslog,syslog_traditional,bash_history,
zsh_extended_history,dpkg,apt_history,selinux}.

Events are joined per file on the record they are about, then time and values
are compared. Every event on either side is counted in one named category;
one ending in "different" fails the check unless --expect explains it, and
with --expect the counts must be the recorded ones.
"""
import collections
import ipaddress
import json
import os
import re
import sys

KINDS = {  # Forensicat kinds with no Plaso event of their own
    "package_transaction_ended",
}
SSH = {
    "syslog:ssh:login": {"username": "user", "ip_address": "source_ip", "port": "source_port", "authentication_method": "method"},
    "syslog:ssh:failed_connection": {"username": "user", "ip_address": "source_ip", "port": "source_port", "authentication_method": "method"},
    "syslog:ssh:opened_connection": {"ip_address": "source_ip", "port": "source_port"},
    "syslog:ssh:closed_connection": {"username": "user", "ip_address": "source_ip", "port": "source_port"},
    "syslog:ssh:received_disconnect": {"ip_address": "source_ip", "port": "source_port", "disconnect_reason_code": "reason_code", "disconnect_reason": "reason"},
    "syslog:ssh:invalid_user": {"username": "user", "ip_address": "source_ip", "port": "source_port"},
    "syslog:sudo:command": {"username": "user", "account": "target_user", "command_line": "command", "working_directory": "cwd"},
    "syslog:cron:task_run": {"username": "user", "command": "command"},
}


def squeeze(s):
    return re.sub(r"\s+", " ", s or "").strip()


def ours_time(e):
    """The time to compare with: UTC, or the wall clock Plaso reads as UTC;
    without its year when Forensicat has none."""
    t = e["time"]
    if t["status"] == "valid":
        return t["value"][:26]
    if t["status"] == "local":
        w = t["local"]["wall_clock"]
        return w if w.startswith("--") else (w + ".000000")[:26]
    return None


def theirs_time(e):
    if e["timestamp_desc"] == "Not a time":
        return None
    s, us = divmod(e["timestamp"], 10**6)
    import datetime as dt
    return (dt.datetime(1970, 1, 1) + dt.timedelta(seconds=s, microseconds=us)).isoformat(timespec="microseconds")


def ours_body(e):
    """(what the event is about, the values to compare)."""
    a = e["source"]["artifact"]
    b = e[a]
    if a == "linux_login_records":
        if b["file"] == "lastlog":
            return None, None
        at = e["locator"].get("file_offset", e["locator"].get("decompressed_offset"))
        return ("record", at), {
            "type": b["type"], "pid": b["pid"], "user": b["user"] or "", "terminal": b["terminal"] or "",
            "host": "" if (b["host"] or "").startswith(":") else b["host"] or "", "address": b["address"] or "0.0.0.0", "exit": b["exit"]["exit"],
        }
    if a == "linux_syslog":
        return ("line", b.get("program") or "", str(b.get("pid") or ""), squeeze(b["message"])), {"host": b.get("host") or "", "parsed": b.get("parsed") or {}}
    if a == "shell_history":
        return ("command", squeeze(b["command"])), {}
    if a == "package_log":
        if b["manager"] == "apt":
            return ("apt", b.get("command") or "", b["kind"]), {}
        return ("dpkg", squeeze(b["message"])), {}
    return None, None


def theirs_body(e):
    d = e["data_type"]
    if d == "linux:utmp:event":
        host = e.get("hostname") or ""
        term = e.get("terminal") or ""
        # Plaso replaces a boot record's terminal with its own words and a
        # host that is a local display (":0") with "localhost"
        term = None if term == "system boot" else term
        return ("record", e["offset"]), {
            "type": e["login_type"], "pid": e["pid"], "user": e.get("username") or "", "terminal": term,
            "host": "" if host == "localhost" else host, "address": str(ipaddress.ip_address(e.get("ip_address") or "0.0.0.0")), "exit": e["exit_status"],
        }
    if d.startswith("syslog:"):
        parsed = {k: e[p] for p, k in SSH.get(d, {}).items() if e.get(p) not in (None, "")}
        return ("line", e.get("reporter") or "", str(e.get("pid") or ""), squeeze(e.get("message_body"))), {"host": e.get("hostname") or "", "parsed": parsed}
    if d in ("bash:history:entry", "fish:history:entry", "shell:zsh:history"):
        return ("command", squeeze(e["command"])), {}
    if d == "linux:apt_history_log:entry":
        return ("apt", e.get("command_line") or "", "package_transaction_started"), {}
    if d == "linux:dpkg_log:entry":
        return ("dpkg", squeeze(e["message_body"])), {}
    return None, None


def values_differ(a, b):
    """Names of the values that differ; a parsed value counts only where
    Plaso has one."""
    out = [k for k in b if k != "parsed" and b[k] is not None and a.get(k) != b[k]]
    out += ["parsed." + k for k, v in b.get("parsed", {}).items() if str(a["parsed"].get(k)) != str(v).rstrip()]
    return out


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

    ours = collections.defaultdict(list)
    for line in open(f"{out}/timeline.jsonl", encoding="utf-8"):
        e = json.loads(line)
        ours[e["source"]["relative_path"]].append(e)
    for v in ours.values():
        v.sort(key=lambda e: e["locator"]["item"])
    theirs = collections.defaultdict(list)
    for line in open(plaso, encoding="utf-8"):
        e = json.loads(line)
        path = e["display_name"].split(":", 1)[1]
        theirs[os.path.relpath(path, root)].append(e)

    for rel in sorted(set(ours) | set(theirs)):
        mine, other = ours.get(rel, []), theirs.get(rel, [])
        art = (mine[0]["source"]["artifact"] if mine else "nothing")
        if not other:
            for e in mine:
                count(f"{art}: a file Plaso has no events for", rel)
            continue
        if art == "linux_audit":
            # one event per record type and line in Plaso, one per event here
            have = collections.Counter(
                (ours_time(e)[:23], r["type"], e[art]["serial"]) for e in mine for r in e[art]["records"]
            )
            for e in other:
                k = (theirs_time(e)[:23], e["audit_type"], e.get("audit_serial"))
                if have[k]:
                    have[k] -= 1
                    count("linux_audit: record same")
                else:
                    count("linux_audit: record only in Plaso, different", rel, k)
            for k, n in have.items():
                for _ in range(n):
                    count("linux_audit: record only in Forensicat", rel, k)
            continue
        waiting = collections.defaultdict(collections.deque)
        for e in other:
            k, v = theirs_body(e)
            waiting[k].append((theirs_time(e), v, e))
        for k in waiting:
            waiting[k] = collections.deque(sorted(waiting[k], key=lambda x: x[0] or ""))
        for e in mine:
            k, v = ours_body(e)
            if e[art]["kind"] in KINDS:
                count(f"{art}: transaction's end, which Plaso does not write", rel)
                continue
            q = waiting.get(k)
            if not q:
                count(f"{art}: only in Forensicat", rel, k)
                continue
            t = ours_time(e)
            # the same message can stand in a log many times: take the one at
            # this time when there is one
            at = next((i for i, x in enumerate(q) if x[0] == t or (t and t.startswith("--") and x[0] and x[0][5:19] == t[2:])), 0)
            tt, vv, pe = q[at]
            del q[at]
            bad = values_differ(v, vv)
            if bad:
                count(f"{art}: values different ({', '.join(bad)})", rel, k, v, vv)
            elif t == tt:
                count(f"{art}: same" if e["time"]["status"] == "valid" else f"{art}: same, the zone marked unknown by Forensicat" if t else f"{art}: same, no time")
            elif t and t.startswith("--") and tt and tt[5:19] == t[2:]:
                count(f"{art}: same but for the year, which Plaso takes from the file and Forensicat marks unknown")
            elif any("occurs twice" in str(x) for x in (e["time"].get("local") or {}).values()):
                count(f"{art}: same, in the hour a clock change repeats")
            else:
                count(f"{art}: time different", rel, k, t, tt)
        for k, q in waiting.items():
            for tt, vv, e in q:
                if e["data_type"] == "linux:utmp:event" and e["timestamp"] == 0 and e["pid"] == 0:
                    count(f"{art}: an all-zero record, an event at 1970 in Plaso")
                else:
                    count(f"{art}: only in Plaso, different", rel, k, tt)
    got = dict(sorted(counts.items()))
    failed = []
    if expect:
        want = json.load(open(expect, encoding="utf-8"))
        explained = want["explanations"]
        if got != want[name]:
            failed.append("counts are not the recorded ones")
        failed += [f"no explanation: {k}" for k in got if "different" in k and k not in explained]
    else:
        failed += [f"{k}: {n}" for k, n in got.items() if "different" in k]
    if not any(": " in k and "same" in k for k in got):
        failed.append("nothing was compared")
    print(json.dumps({"counts": got, "failed": failed, "examples": {k: v for k, v in examples.items() if v}}, indent=1, ensure_ascii=False, default=str))
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
