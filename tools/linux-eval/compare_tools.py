"""Compare Forensicat's Linux events with the programs that own the formats
(test tooling only; none of them is run or linked by Forensicat).

usage: python3 -I tools/linux-eval/compare_tools.py <forensicat out dir> <input root> <debian packages dir>

The input is what tools/linux-eval/make_samples.py wrote, or any tree with
login records and audit logs under it. Compared, each value by value:

  utmpdump          every wtmp, btmp and utmp record it can read
  last, lastb       who, where, when, and how each session ended
  lastlog           (its own database file under <input root>.work/jail)
  lastlog2, wtmpdb  Debian 13's, on the databases they wrote
  ausearch -i       every audit record: event, type, and each value as its
                    interpreter shows it
  bash, zsh, fish   the histories as the shell itself lists them
  rsyslog           <name>.1.gz, which has no year or zone, against
                    <name>.iso, the same messages with both

Prints counts as JSON and exits 1 when anything differs or nothing was
compared.
"""
import collections
import datetime as dt
import gzip
import json
import os
import re
import subprocess
import sys
import tempfile
import time

ENV = {"PATH": os.environ["PATH"], "TZ": "UTC", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "HOME": "/nonexistent", "TERM": "dumb"}
problems, counts = [], collections.Counter()


def tool(*a, env=ENV, ok=(0,)):
    p = subprocess.run(a, capture_output=True, env=env)
    if p.returncode not in ok:
        sys.exit(f"{a}: exit {p.returncode}: {p.stderr.decode(errors='replace')[:500]}")
    return p.stdout.decode("utf-8", "replace")


def differ(what, ours, theirs):
    counts[f"{what}: different"] += 1
    if counts[f"{what}: different"] <= 3:
        problems.append({"what": what, "forensicat": ours, "reference": theirs})


def compare(what, ours, theirs):
    """Two lists, in order."""
    for i in range(max(len(ours), len(theirs))):
        a = ours[i] if i < len(ours) else None
        b = theirs[i] if i < len(theirs) else None
        if a == b:
            counts[f"{what}: same"] += 1
        else:
            differ(what, a, b)


def micro(v):
    """An event time as whole microseconds text."""
    return v[:26] if v else None


def second(v):
    return v[:19] if v else None


def plain_copy(path):
    if not path.endswith(".gz"):
        return path
    f = tempfile.NamedTemporaryFile(delete=False)
    f.write(gzip.open(path).read())
    f.close()
    return f.name


ROW = re.compile(r"^\[(\d+)\] \[(-?\d+)\] \[(.{4})\] \[(.*?)\s*\] \[(.*?)\s*\] \[(.*?)\s*\] \[(.*?)\s*\] \[(\S+?)\]$")


def utmpdump(rel, path, events):
    theirs = []
    for line in tool("utmpdump", path).splitlines():
        m = ROW.match(line)
        if not m:
            sys.exit(f"utmpdump line not understood: {line!r}")
        typ, pid, ident, user, term, host, addr, when = m.groups()
        when = when.replace(",", ".")[:26]
        if (typ, int(pid), ident.strip(), user, term, when) == ("0", 0, "", "", "", "1970-01-01T00:00:00.000000"):
            counts["utmpdump: all-zero record, no event"] += 1
            continue
        if int(typ) > 9:
            counts["utmpdump: type no glibc defines, an error in Forensicat"] += 1
            continue
        theirs.append([int(typ), int(pid), ident.strip(), user, term, host, None if addr in ("0.0.0.0", "::") else addr, when])
    ours = [
        [b["type"], b["pid"], (b["terminal_id"] or "").strip(), b["user"] or "", b["terminal"] or "", b["host"] or "", b["address"], micro(e["time"]["value"])]
        for e in events for b in [e["linux_login_records"]]
    ]
    compare(f"utmpdump", ours, theirs)


LAST = re.compile(r"^(\S*)\s+(\S+)\s+(\S*)\s+(\d{4}-\S+)\s+(.*?)\s*$")


def last(rel, path, events):
    """`last` prints newest first; a session's end is a time or a reason."""
    how = {"logout": "time", "next_login_on_terminal": "time", "shutdown": "down", "reboot": "crash", "none_recorded": None}
    theirs = []
    for line in tool("last", "-w", "--time-format", "iso", "-f", path).splitlines():
        if not line.strip() or " begins " in line:
            continue
        if line.startswith("reboot  "):
            continue
        m = LAST.match(line)
        if not m:
            sys.exit(f"last line not understood: {line!r}")
        user, term, host, start, rest = m.groups()
        r = re.match(r"- (\S+)", rest)
        end = r.group(1) if r else None  # gone - no logout, still logged in
        theirs.append([user, term, host, start[:19], end if end in ("down", "crash", None) else end[:19]])
    ours = []
    for e in events:
        b = e["linux_login_records"]
        # last leaves out records with an empty name or terminal
        if b["kind"] != "login" or not b["terminal"]:
            continue
        s = b["session_end"]
        end = how[s["how"]]
        ours.append([b["user"] or "", b["terminal"], b["host"] or "", second(e["time"]["value"]), second(s["time"]) if end == "time" else end])
    compare("last", ours[::-1], theirs)


def lastb(rel, path, events):
    theirs = []
    for line in tool("lastb", "-w", "--time-format", "iso", "-f", path).splitlines():
        if not line.strip() or " begins " in line:
            continue
        # an empty name leaves its column blank
        user, rest = (line[:8].strip(), line[9:]) if line.startswith(" ") else line.split(None, 1)
        term, host, start = rest.split()[:3]
        theirs.append([user, term, host, start[:19]])
    ours = [[b["user"] or "", b["terminal"], b["host"] or "", second(e["time"]["value"])] for e in events for b in [e["linux_login_records"]]]
    compare("lastb", ours[::-1], theirs)


def asctime(t):
    return dt.datetime.strptime(t, "%a %b %d %H:%M:%S %z %Y").strftime("%Y-%m-%dT%H:%M:%S")


NEVER = "**Never logged in**"
LASTLOG = re.compile(r"^(\S+)\s+(\S*)\s+(\S*)\s+(\w{3} \w{3} +\d+ \d\d:\d\d:\d\d [+-]\d{4} \d{4})\s*$")


def lastlog_rows(text):
    rows = []
    for line in text.splitlines()[1:]:
        if NEVER in line:
            continue
        m = LASTLOG.match(line)
        if not m:
            sys.exit(f"lastlog line not understood: {line!r}")
        rows.append([m[1], m[2], m[3], asctime(m[4])])
    return sorted(rows)


# ausearch -i fields that Forensicat keeps as the log has them, because
# the tool's text depends on the machine it runs on or on its libraries
AS_LOGGED = {
    "arch", "syscall", "a0", "a1", "a2", "a3", "exit", "saddr", "mode", "flags", "sig", "proto", "cap_fp", "cap_fi",
    "cap_fe", "cap_fver", "cap_frootid", "auid", "uid", "gid", "euid", "suid", "fsuid", "egid", "sgid", "fsgid", "ouid", "ogid",
    "oauid", "id", "ses", "capability", "old-auid", "new-auid", "old-ses", "new-ses", "list", "reason", "rdev", "nametype", "perm", "tty",
}
HEAD = re.compile(r"^(?:node=(\S+) )?type=(\S+) msg=audit\((\S+) (\S+?)\.(\d+):(\d+)\) : ?(.*)$", re.S)
PAIR = re.compile(r"(?:^|\s)([A-Za-z_][\w-]*)=")


def pairs(text):
    """key=value pairs of interpreted text, whose values are not quoted: a
    value runs to the next key."""
    at = [(m.start(1), m.end(), m.group(1)) for m in PAIR.finditer(text)]
    out = {}
    for i, (_, end, key) in enumerate(at):
        stop = at[i + 1][0] if i + 1 < len(at) else len(text)
        out[key] = text[end:stop].strip()
    return out


def ausearch(rel, path, events):
    theirs = collections.Counter()
    values = {}
    out = tool("ausearch", "-if", path, "-i", ok=(0, 1))
    records, lines = [], out.split("\n")
    for line in lines:
        if HEAD.match(line):
            records.append(line)
        elif line and line != "----" and records:
            records[-1] += "\n" + line
    for r in records:
        node, typ, day, clock, ms, serial, rest = HEAD.match(r).groups()
        d = dt.datetime.strptime(f"{day} {clock}", "%m/%d/%y %H:%M:%S").strftime("%Y-%m-%dT%H:%M:%S")
        key = (node or "", f"{d}.{ms}", int(serial), typ)
        theirs[key] += 1
        values.setdefault(key, []).append(rest.strip())
    ours, own = collections.Counter(), {}
    for e in events:
        b = e["linux_audit"]
        for r in b["records"]:
            key = (b.get("node") or "", e["time"]["value"][:23], b["serial"], r["type"])
            ours[key] += 1
            own.setdefault(key, []).append(r)
    for key in sorted(set(ours) | set(theirs)):
        unknown = key[3].startswith("UNKNOWN[") or (not ours[key] and any(k[:3] == key[:3] and k[3].startswith("UNKNOWN[") for k in ours))
        if unknown:
            counts["ausearch: a type the kernel logged by number, which the tool names"] += 1
            continue
        if key[2] == 0 and not ours[key]:
            counts["ausearch: a time without milliseconds and serial, an error in Forensicat"] += 1
            continue
        if ours[key] == theirs[key]:
            counts["ausearch records: same"] += ours[key]
        else:
            differ("ausearch records", [*key, ours[key]], [*key, theirs[key]])
            continue
        # the tool prints an event's records last to first
        for r, text in zip(sorted(own[key], key=lambda r: r["line"]), reversed(values[key])):
            fields = dict(r.get("fields") or {})
            fields.update(r.get("msg") or {})
            their = pairs(text.replace("msg='", "").rstrip("'"))
            for k, v in fields.items():
                if k in AS_LOGGED or isinstance(v, (dict, list)):
                    continue
                t = their.get(k)
                if t is None:
                    continue
                # "?" is a value the program did not have; the tool puts a
                # space for each NUL and trims the end
                a, b = "?" if v is None else str(v).replace("\0", " ").strip(), t
                if len(b) > 1 and b[0] == b[-1] == '"' and a[:1] != '"':
                    b = b[1:-1]  # the tool leaves some values' quotes on
                if (r["type"], k) == ("LOGIN", "res"):
                    b = {"yes": "1", "no": "0"}.get(b, b)
                if b == "(null)":
                    b = "?"
                if k == "key" and "\x01" in a:
                    # several rule keys: the tool prints key= once for each
                    a = a.split("\x01")[-1]
                if k == "proctitle" and len(a) % 2 and re.fullmatch("[0-9A-F]+", a):
                    counts["ausearch: hex cut short, kept as it is by Forensicat"] += 1
                    continue
                if a == b:
                    counts["ausearch values: same"] += 1
                else:
                    differ(f"ausearch value {r['type']}.{k}", a, b)


def shell(name, path, events):
    ours = [[b["command"], second(e["time"]["value"])] for e in events for b in [e["shell_history"]]]
    if name == "bash":
        with open(path, "rb") as f:
            first = f.readline()
        if any(o[1] for o in ours) and not re.match(rb"#\d+$", first):
            # bash looks at the first line only, and then lists every time
            # as a command of its own
            counts["bash: times after a first line that is none, not compared"] += 1
            return
        # one command per number; the time as seconds, or none
        script = f"HISTFILE='{path}'; HISTSIZE=100000; HISTTIMEFORMAT='\x01%s\x02'; set -o history; history"
        text = tool("bash", "--norc", "-c", script)
        rows = re.findall(r"^ *\d+\*? +\x01(\d+)\x02(.*?)(?=\n *\d+\*? +\x01|\Z)", text, re.S | re.M)
        rows = [r for r in rows if not r[1].startswith("history\n")]
    elif name == "zsh":
        text = tool("zsh", "-f", "-c", f"fc -p '{path}' 100000 100000; fc -l -t '\x01%s\x02' 1")
        rows = re.findall(r"^ *\d+\*? +\x01(\d+)\x02 *(.*?)(?=\n *\d+\*? +\x01|\Z)", text, re.S | re.M)
        rows = [(t, c.replace("\\n", "\n")) for t, c in rows]
    else:
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(f"{d}/fish")
            with open(path, "rb") as f, open(f"{d}/fish/fish_history", "wb") as o:
                data = f.read()
                o.write(data)
            # fish leaves out entries dated after its own start, and the made history can
            # be a second old, or ahead when the runner's clock was set back meanwhile
            newest = max(map(int, re.findall(rb"^  when: (\d+)$", data, re.M)), default=0)
            if 0 <= newest + 1 - time.time() < 60:
                time.sleep(newest + 2 - time.time())
            env = {**ENV, "XDG_DATA_HOME": d, "XDG_CONFIG_HOME": d, "HOME": d}
            text = tool("fish", "-c", "history --reverse --null --show-time='%s\x02'", env=env)
        rows = [tuple(x.lstrip("\n").split("\x02", 1)) for x in text.split("\0") if x.strip()]
    # a history without times is dated by the shell with the time it is read
    timed = any(o[1] for o in ours)
    theirs = [
        [c.rstrip("\n"), dt.datetime.fromtimestamp(int(t), dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S") if timed else None]
        for t, c in rows
    ]
    compare(name, [[c.rstrip("\n"), t] for c, t in ours], theirs)


def twins(rel, events, iso):
    """The same messages with and without a year and a zone. In the hour a
    clock change repeats, the log cannot say which of the two it was: the
    event is the first and says so, and an hour's difference is right."""
    for e, i in zip(events, iso):
        a, b = e["time"]["value"], i["time"]["value"]
        if a and "occurs twice" in str((e["time"].get("local") or {}).get("note")):
            d = dt.datetime.fromisoformat(b[:19]) - dt.datetime.fromisoformat(a[:19])
            if d == dt.timedelta(hours=1):
                counts["rsyslog: in the repeated hour, the first taken and noted"] += 1
                e["time"]["value"] = b
    def row(e):
        b = e["linux_syslog"]
        return [second(e["time"]["value"]), b.get("host"), b.get("program"), b.get("pid"), b["kind"], b.get("parsed"), b["message"]]
    compare("rsyslog, year and zone supplied", [row(e) for e in events], [row(e) for e in iso])


def main():
    out, root, deb = map(os.path.abspath, sys.argv[1:4])
    lib = f"{deb}/usr/lib/x86_64-linux-gnu"

    def debian(name, *a):
        return tool(f"{lib}/ld-linux-x86-64.so.2", "--library-path", lib, f"{deb}/usr/bin/{name}", *a)

    files = collections.defaultdict(list)
    for line in open(f"{out}/timeline.jsonl", encoding="utf-8"):
        e = json.loads(line)
        files[(e["source"]["artifact"], e["source"]["relative_path"])].append(e)
    for v in files.values():
        v.sort(key=lambda e: e["locator"]["item"])
    skipped = []
    for (artifact, rel), events in sorted(files.items()):
        path = f"{root}/{rel}"
        if artifact == "linux_login_records":
            f = events[0]["linux_login_records"]["file"]
            if f == "lastlog":
                jail = f"{root}.work/jail"
                if not os.path.isdir(jail):
                    skipped.append(rel)
                    continue
                ours = sorted([b["user"], b["terminal"], b["host"] or "", second(e["time"]["value"])] for e in events for b in [e["linux_login_records"]])
                compare("lastlog", ours, lastlog_rows(tool("lastlog", "-R", jail)))
                continue
            size = events[1]["locator"].get("file_offset", 384) if len(events) > 1 else 384
            if any(x in rel for x in ("aarch64", "s390")):
                # another machine's layout, which this machine's tools cannot read
                skipped.append(rel)
                continue
            plain = plain_copy(path)
            utmpdump(rel, plain, events)
            # last reads from the end, so an odd length puts it out of step
            if os.path.getsize(plain) % 384 == 0:
                if f == "wtmp":
                    last(rel, plain, events)
                elif f == "btmp":
                    lastb(rel, plain, events)
        elif artifact == "linux_login_database":
            rows = [(e["linux_login_database"], e) for e in events]
            if rel.endswith("lastlog2.db"):
                ours = sorted([b["user"], b["terminal"], b["host"] or "", second(e["time"]["value"])] for b, e in rows)
                compare("lastlog2", ours, lastlog_rows(debian("lastlog2", "-d", path)))
            else:
                theirs = []
                for line in debian("wtmpdb", "last", "-w", "--time-format", "iso", "-f", path).splitlines():
                    m = LAST.match(line)
                    if not line.strip() or " begins " in line or line.startswith("reboot "):
                        continue
                    r = re.match(r"- (\d{4}-\S+)", m[5])
                    theirs.append([m[1], m[2], m[3], m[4][:19], r.group(1)[:19] if r else None])
                ends = {e["locator"]["rowid"]: second(e["time"]["value"]) for b, e in rows if b["kind"] == "logout"}
                ours = [
                    [b["user"], b["terminal"], b["host"] or "", second(e["time"]["value"]), ends.get(e["locator"]["rowid"])]
                    for b, e in rows if b["kind"] == "login"
                ]
                compare("wtmpdb", sorted(ours, key=str), sorted(theirs, key=str))
        elif artifact == "linux_audit":
            ausearch(rel, plain_copy(path), events)
        elif artifact == "shell_history":
            shell(events[0]["shell_history"]["shell"], path, events)
        elif artifact == "linux_syslog":
            iso = files.get((artifact, rel.removesuffix(".1.gz") + ".iso"))
            if rel.endswith(".1.gz") and iso:
                twins(rel, events, iso)
            v5424 = files.get((artifact, rel.removesuffix(".iso") + ".5424"))
            if rel.endswith(".iso") and v5424:
                twins(rel, events, v5424)
    bad = sum(v for k, v in counts.items() if k.endswith(": different"))
    print(json.dumps({"counts": dict(sorted(counts.items())), "not_compared": skipped, "problems": problems}, indent=1, ensure_ascii=False))
    if bad or not any(k.endswith(": same") for k in counts):
        sys.exit(1)


if __name__ == "__main__":
    main()
