#!/usr/bin/env python3
"""Test tooling: compare pounce's live lists with PowerShell's.

usage: compare.py <folder with *.jsonl> <planted.json, or - for none> <before.json> <after.json>

PowerShell's lists were taken before and after pounce's. What both have, pounce
must have with the same values. What only pounce has must be in one of the two
or be explained. Every difference is printed; one with no explanation fails."""
import collections, contextlib, ctypes, datetime, hashlib, ipaddress, json, ntpath, os, re, sys, traceback
import pefile

FORMAT = "forensicat.live/1"
bad = []


def fail(what):
    print("  FAILED", what)
    bad.append(what)


@contextlib.contextmanager
def section(name):
    """One list that stops the comparison does not hide the lists after it."""
    try:
        yield
    except Exception as e:
        traceback.print_exc(file=sys.stdout)
        fail("%s: stopped at %s %s" % (name, type(e).__name__, e))


def report(name, fails, limit=12):
    for f in fails[:limit]:
        print("  DIFFERENT", f)
    if len(fails) > limit:
        print("  and", len(fails) - limit, "more")
    bad.extend("%s: %s" % (name, f) for f in fails)


def read(folder, name):
    lines = [json.loads(x) for x in open(os.path.join(folder, name + ".jsonl"), encoding="utf-8")]
    h, e = lines[0], lines[-1]
    assert h["record"] == "header" and h["format"] == FORMAT, name
    assert e["record"] == "end", name
    rows = [x for x in lines[1:-1] if x["record"] == h["list"]]
    problems = [x for x in lines[1:-1] if x["record"] == "problem"]
    assert (len(rows), len(problems)) == (e["records"], e["problems"]), name
    unread = collections.Counter(k + ": " + v for r in rows for k, v in r.get("unread", {}).items())
    print("%s: %d records, %d problems" % (name, len(rows), len(problems)))
    for k, n in unread.most_common(8):
        print("  unread", n, k)
    for m, n in collections.Counter(p["message"] for p in problems).most_common(6):
        print("  problem", n, m)
    return h, rows, problems


def load(p):
    d = json.load(open(p, encoding="utf-8-sig"))
    return {k: [x for x in v if x is not None] if isinstance(v, list) else v for k, v in d.items()}


folder, planted_file, before_file, after_file = sys.argv[1:]
planted = None if planted_file == "-" else load(planted_file)
before, after = load(before_file), load(after_file)


def same(a, b):
    return (a or None) == (b or None)


def low(s):
    return s.lower() if s else None


def plain(p):
    r"""A path without the \\?\ that a program can be started with; pounce leaves it out too."""
    return p[4:] if re.match(r"\\\\\?\\[a-zA-Z]:\\", p or "") else p


def second(t):  # PowerShell gives a socket's time in whole seconds
    return t[:19] if t else None


def micro(t):  # WMI times stop at the microsecond
    return t[:26] if t else None


def seconds(t):
    return datetime.datetime.fromisoformat(t[:19]).timestamp()


def compare(name, key, ours, first, last, fields, explained=lambda r: None, changed=lambda r, f, p, q: None):
    """fields: name -> (from ours, from theirs)."""
    fails, notes = [], collections.Counter()
    o, a, b = ({} for _ in range(3))
    for d, rows, k in ((o, ours, key[0]), (a, first, key[1]), (b, last, key[1])):
        for r in rows:
            d.setdefault(k(r), r)
    both = a.keys() & b.keys()
    for k in sorted(both - o.keys(), key=str):
        fails.append("%s is in both PowerShell lists, not in pounce's" % (k,))
    for k in sorted(o.keys() - a.keys() - b.keys(), key=str):
        why = explained(o[k])
        if why:
            notes[why] += 1
        else:
            fails.append("%s is only in pounce's list" % (k,))
    for k in both & o.keys():
        for f, (x, y) in fields.items():
            v, p, q = x(o[k]), y(a[k]), y(b[k])
            if f in o[k].get("unread", {}):
                notes["pounce says it could not read %s" % f] += 1
            elif not same(v, p) and not same(v, q):
                why = changed(o[k], f, p, q)
                if why:
                    notes[why] += 1
                    continue
                fails.append("%s %s: %r, PowerShell %r" % (k, f, v, p))
    print("  compared %d on %d fields; %s" % (len(both & o.keys()), len(fields), dict(notes) or "nothing to explain"))
    if not both & o.keys():
        fails.append("nothing was compared")
    report(name, fails)
    return o


def image_size(path):
    """How much memory a program file takes when it is loaded, from its header."""
    try:
        with pefile.PE(path, fast_load=True) as pe:
            return pe.OPTIONAL_HEADER.SizeOfImage
    except (OSError, pefile.PEFormatError):
        return None


def replaced_after(path, moment):
    """Windows replaced or wrote this file after `moment` (Unix time). Installers
    set the other times of a file, but not NTFS's own time of its last change."""
    import msvcrt
    with open(path, "rb") as f:
        info = (ctypes.c_int64 * 5)()  # FILE_BASIC_INFO: created, accessed, written, changed, attributes
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        if not kernel.GetFileInformationByHandleEx(ctypes.c_void_p(msvcrt.get_osfhandle(f.fileno())), 0, info, ctypes.sizeof(info)):
            raise ctypes.WinError(ctypes.get_last_error())
    return info[3] / 1e7 - 11644473600 > moment


VERSION = {"company": "CompanyName", "description": "FileDescription", "product": "ProductName",
           "file_version": "FileVersion", "original_name": "OriginalFilename", "version_number": None}


def resource(path):
    try:
        with pefile.PE(path, fast_load=True) as pe:
            pe.parse_data_directories([pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"]])
            if not hasattr(pe, "VS_FIXEDFILEINFO"):
                return {}
            x = pe.VS_FIXEDFILEINFO[0]
            tables, language = [], None
            for i in getattr(pe, "FileInfo", [[]])[0]:
                for t in getattr(i, "StringTable", []):
                    tables.append((t.LangID.decode().lower(), {k.decode(): s.decode("utf-8", "replace") for k, s in t.entries.items()}))
                for t in getattr(i, "Var", []):
                    e = list(t.entry.values())
                    if e and language is None:
                        language = "%04x%04x" % tuple(int(n, 16) for n in e[0].split()[:2])
    except pefile.PEFormatError:
        return {}
    t = next((s for k, s in tables if k == language), tables[0][1] if tables else {})
    t = {k.lower(): v for k, v in reversed(t.items())}  # some write OriginalFileName
    out = {k: t.get(n.lower()) for k, n in VERSION.items() if n}
    out["version_number"] = "%d.%d.%d.%d" % (x.FileVersionMS >> 16, x.FileVersionMS & 65535, x.FileVersionLS >> 16, x.FileVersionLS & 65535)
    return out


# --------------------------------------------------------------- processes
with section("processes"):
    h, procs, _ = read(folder, "processes")
    assert h["platform"] == "windows" and h["collected_as"]["elevated"] is True
    assert not planted or h["collected_as"]["user"]["sid"] == planted["sid"], h["collected_as"]

    def short(r):
        """A process that began after the first PowerShell list."""
        return (r.get("start_utc") or "") > max(p["start"] or "" for p in before["processes"])


    # WMI gives the Idle and System processes the time Windows started
    def born(pid, t):
        return (pid, None if pid in (0, 4) else micro(t))

    compare("processes", (lambda r: born(r["pid"], r.get("start_utc")), lambda r: born(r["pid"], r["start"])),
            procs, before["processes"], after["processes"], {
                "name": (lambda r: r["name"], lambda r: r["name"]),
                "parent": (lambda r: (r.get("parent") or {}).get("pid", 0), lambda r: r["ppid"]),
                "session_id": (lambda r: r.get("session_id"), lambda r: r["session"]),
            },
            lambda r: "began after the first PowerShell list and was over before the second" if short(r) else None)
    by = {born(r["pid"], r.get("start_utc")): r for r in procs}
    stayed = {born(p["pid"], p["start"]) for p in before["processes"]} & {born(p["pid"], p["start"]) for p in after["processes"]}

    def gone(r, why):
        return why.startswith("the process ended") and born(r["pid"], r.get("start_utc")) not in stayed

    def removed(r, f, why):
        """An installer that ended and took its program file with it, as Defender's updates do."""
        return (f == "image_sha256" and re.search(r"\(error [23]\)$", why) and r.get("image_path") and not os.path.exists(r["image_path"])
                and born(r["pid"], r.get("start_utc")) not in {born(p["pid"], p["start"]) for p in after["processes"]})

    fails, more = [], collections.Counter()
    for p in before["processes"]:  # only this one has the owners
        r = by.get(born(p["pid"], p["start"]))
        if not r:
            continue
        for f, mine, his in (("image_path", low(r.get("image_path")), low(p["path"]) and ntpath.normpath(low(plain(p["path"])))),
                             ("command_line", (r.get("command_line") or "").strip(), (p["command_line"] or "").strip()),
                             ("user", (r.get("user") or {}).get("sid"), p["sid"])):
            if same(mine, his):
                more[f + " equal"] += 1
                if f == "image_path" and plain(p["path"]) != p["path"]:
                    more["image_path that PowerShell gives with \\\\?\\"] += 1
            elif not his:
                more[f + " only pounce has"] += 1
            elif f in r.get("unread", {}):
                if gone(r, r["unread"][f]):
                    more[f + " of a process that ended while pounce read it"] += 1
                else:
                    fails.append("%s %s: could not be read (%s), PowerShell has it" % (p["name"], f, r["unread"][f]))
            elif f == "command_line" and mine.split("\0")[0].strip() == his:
                more["command_line that PowerShell cuts at a zero"] += 1
            else:
                fails.append("%s %s: %r, PowerShell %r" % (p["name"], f, mine, his))
    print(" ", dict(more))
    for r in procs:  # everything that is not read has one of these reasons
        for f, why in r.get("unread", {}).items():
            token = f in ("user", "logon_id", "integrity", "elevated")
            if removed(r, f, why):
                print("  %s ended, and its program file is gone: %s" % (r["name"], r["image_path"]))
            elif not gone(r, why) and not (r["pid"] == 4 and token) and not (f == "command_line" and why.startswith("an isolated process")):
                fails.append("%s %s could not be read: %s" % (r["name"], f, why))
    report("processes", fails)

    if planted:
        us = [r for r in procs if r["pid"] == planted["pid"]]
        assert len(us) == 1, us
        us = us[0]
        print("  planted:", json.dumps(us, ensure_ascii=False))
        assert us["command_line"].endswith(planted["arguments"]) and "caf\u00e9" in us["command_line"]
        assert us["parent"]["pid"] == planted["parent"] and us["parent"]["status"] == "exited"
        assert low(us["image_path"]) == low(planted["exe"])
        assert us["user"]["sid"] == planted["sid"] and us["architecture"] == "x64" and us["elevated"] is True
        assert re.fullmatch("[0-9a-f]{64}", us["image_sha256"])
        x86 = [r for r in procs if r["pid"] == planted["x86_pid"]][0]
        assert x86["architecture"] == "x86" and "syswow64" in low(x86["image_path"]), x86
    collector = [r for r in procs if r["pid"] == h["collector"]["pid"]][0]
    assert low(collector["name"]) == "pounce.exe"

# ----------------------------------------------------------------- sockets
with section("sockets"):
    _, socks, problems = read(folder, "sockets")
    assert not problems
    STATE = {"SynReceived": "syn_received", "SynSent": "syn_sent", "FinWait1": "fin_wait_1", "FinWait2": "fin_wait_2",
             "CloseWait": "close_wait", "LastAck": "last_ack", "TimeWait": "time_wait", "DeleteTCB": "delete_tcb"}


    def addr(a):
        a, _, scope = a.partition("%")
        return str(ipaddress.ip_address(a)) + ("%" + scope if scope and scope != "0" else "")


    def tcp_key(la, lp, ra, rp):
        return (addr(la), lp, addr(ra) if ra else None, rp)


    def ps_tcp(rows):
        out = [r for r in rows if r["state"] not in ("Bound", "100")]
        print("  PowerShell's Bound rows, which this list does not have:", len(rows) - len(out))
        return out


    def listening(r):
        return r["state"] == "Listen"


    def ps_key(r):
        return tcp_key(r["la"], r["lp"], None if listening(r) else r["ra"], None if listening(r) else r["rp"])


    began = max(p["start"] or "" for p in before["processes"])
    # a connection is not stable for long, so only the listeners of both must be there
    netstat, netstat2 = ({(r["la"], r["lp"], r["pid"]) for r in x["netstat"]} for x in (before, after))
    stable = [r for r in ps_tcp(before["tcp"]) if listening(r)]
    stable2 = [r for r in ps_tcp(after["tcp"]) if listening(r)]
    tcp = [r for r in socks if r["protocol"] == "tcp"]
    fields = {
        "pid": (lambda r: r.get("pid"), lambda r: r["pid"]),
        "created_utc": (lambda r: second(r.get("created_utc")), lambda r: second(r["created"])),
    }
    compare("tcp listeners", (lambda r: tcp_key(r["local_address"], r["local_port"], None, None), ps_key),
            [r for r in tcp if r["state"] == "listen"], stable, stable2, fields,
            lambda r: "netstat has it, and PowerShell only its IPv6 half" if any(
                (r["local_address"], r["local_port"], r["pid"]) in n and ("::", r["local_port"]) in {(s["la"], s["lp"]) for s in t}
                for n, t in ((netstat, stable), (netstat2, stable2)))
            else "opened after the first PowerShell list and closed before the second" if (r.get("created_utc") or "") > began else None)
    ours = {(r["local_address"], r["local_port"], r["pid"]) for r in tcp if r["state"] == "listen"}
    print("  netstat's IPv4 listeners:", len(netstat))
    report("netstat", ["netstat has %s twice, pounce does not" % (x,) for x in sorted((netstat & netstat2) - ours)])
    conn = {ps_key(r): r for r in ps_tcp(before["tcp"]) + ps_tcp(after["tcp"]) if not listening(r)}
    fails, seen = [], 0
    for r in tcp:
        p = conn.get(tcp_key(r["local_address"], r["local_port"], r.get("remote_address"), r.get("remote_port")))
        if p and STATE.get(p["state"], low(p["state"])) == r["state"]:
            seen += 1
            if (r.get("pid") or 0) != p["pid"]:
                fails.append("%s pid %s, PowerShell %s" % (r, r.get("pid"), p["pid"]))
    print("  connections compared:", seen)
    report("tcp connections", fails)
    if not seen:
        fail("no TCP connection was compared")
    compare("udp", (lambda r: (addr(r["local_address"]), r["local_port"], r.get("pid")), lambda r: (addr(r["la"]), r["lp"], r["pid"])),
            [r for r in socks if r["protocol"] == "udp"], before["udp"], after["udp"],
            {"created_utc": fields["created_utc"]}, lambda r: "short-lived")
    if planted:
        P = planted["ports"]
        for proto, a, port, st in (("tcp", "127.0.0.1", P["tcp4"], "listen"), ("tcp", "::1", P["tcp6"], "listen"),
                                   ("udp", "127.0.0.1", P["udp4"], None), ("tcp", "127.0.0.1", P["client"], "established")):
            m = [r for r in socks if (r["protocol"], r["local_address"], r["local_port"], r.get("state")) == (proto, a, port, st)]
            assert len(m) == 1 and m[0]["pid"] == planted["pid"] and m[0]["process_start_utc"] == us["start_utc"], (proto, a, port, m)
            if st == "established":
                assert m[0]["remote_port"] == P["tcp4"], m
        print("  planted sockets: all four found, with the planted process")

# ------------------------------------------------------------------- pipes
with section("pipes"):
    _, pipes, _ = read(folder, "named_pipes")
    one = (lambda r: r["name"], lambda r: r)
    compare("named_pipes", one, pipes, before["pipes"], after["pipes"], {}, lambda r: "short-lived")
    if planted:
        assert any(r["name"] == "fcat-planted-pipe" for r in pipes)

# ---------------------------------------------------------------- services
with section("services"):
    _, svcs, _ = read(folder, "services")
    START = {"Boot": "boot", "System": "system", "Auto": "automatic", "Manual": "manual", "Disabled": "disabled"}
    KEYTYPE = {16: "own_process", 32: "share_process"}  # WMI has "Unknown" for a packaged service
    TYPE = {"Own Process": "own_process", "Share Process": "share_process", "Kernel Driver": "kernel_driver",
            "File System Driver": "file_system_driver", "Recognizer Driver": "recognizer_driver"}
    unlisted = [r for r in svcs if r["state"] == "not_listed"]
    print("  not listed by the service manager:", [r["name"] for r in unlisted])
    keys = {low(k["name"]): k for k in before["service_keys"]}
    # the process lists are from other moments than pounce's list of services. Only
    # the later ones count: a number the first one has can be given to a new process
    seen_pids = {p["pid"] for p in after["processes"] + procs}
    hosts = {r["pid"]: r for r in procs}
    sides = [{low(r["name"]): r for r in x["services"]} for x in (before, after)]

    def briefly(r, f, p, q):
        """Why a service that started or stopped between the lists differs from both, or None."""
        if f not in ("state", "pid"):
            return
        p, q = (x[low(r["name"])] for x in sides)
        if p["pid"] == q["pid"] and p["pid"]:
            return  # it ran in one process all the time, so there is one right answer
        pid, host = r.get("pid") or 0, hosts.get(r.get("pid"))
        if not pid:
            if p["pid"] and q["pid"]:
                return "%s stopped and started again between the lists: PowerShell has process %d, then %d" % (r["name"], p["pid"], q["pid"])
        elif pid in (p["pid"], q["pid"]):
            if r["state"] in ("start_pending", "stop_pending"):
                return "%s was starting or stopping in process %d, which one PowerShell list has" % (r["name"], pid)
        elif pid not in seen_pids:
            return "%s ran for a moment between the lists, in process %d, which no later process list has" % (r["name"], pid)
        # the program is the one PowerShell has for the service; a shared process can be older than the service's run
        elif host and host.get("image_path") and drv(p["command"]).lstrip('"').startswith(low(host["image_path"])) \
                and (short(host) or p["type"] == "Share Process"):
            return "%s ran between the lists in process %d, which has its program and began %s" % (r["name"], pid, host["start_utc"])

    driver = lambda r: r["service_type"].endswith("_driver")


    def drv(p):  # WMI expands a driver's path in its own way; the file is what matters
        p = low(p or "")
        for a, b in (("\\??\\", ""), ("\\systemroot\\", "c:\\windows\\")):
            if p.startswith(a):
                p = b + p[len(a):]
        return p


    compare("services", (lambda r: low(r["name"]), lambda r: low(r["name"])),
            [r for r in svcs if r["state"] != "not_listed"], before["services"], after["services"], {
                "display_name": (lambda r: r.get("display_name"), lambda r: r["display"]),
                "start_type": (lambda r: r.get("start_type"), lambda r: START.get(r["start"], r["start"])),
                "state": (lambda r: r["state"], lambda r: low(r["state"]).replace(" ", "_")),
                "pid": (lambda r: r.get("pid"), lambda r: r["pid"]),
                "account": (lambda r: None if driver(r) else low(r.get("account")), lambda r: None if r["driver"] else low(r["account"])),
                "command": (lambda r: drv(r.get("image_path")) if driver(r) else r.get("command"),
                            lambda r: drv(r["command"]) if r["driver"] else r["command"]),
                "service_type": (lambda r: r["service_type"] if r["service_type"] in TYPE.values() else None,
                                 lambda r: TYPE.get(r["type"]) or KEYTYPE.get(keys.get(low(r["name"]), {}).get("type", 0) & 0xff)),
                "delayed_start": (lambda r: bool(r.get("delayed_start")), lambda r: bool(r["delayed"])),
            },
            # bit 0x40 is a per-user service, 0x80 one user's copy of it
            lambda r: "a per-user service, by its registry key" if keys.get(low(r["name"]), {}).get("type", 0) & 0xc0 == 0x40 else None,
            briefly)
    moved = [r["name"] for r in svcs if r["state"] != "not_listed" and r.get("pid")
             and all(low(r["name"]) in x and x[low(r["name"])]["pid"] != r["pid"] for x in sides)]
    if len(moved) > 5:  # a few services do this in a minute, not many
        fail("services: the process differs from both PowerShell lists for %s" % moved)
    have = {low(r["name"]) for r in svcs}
    print("  registry keys of services:", len(keys))
    report("services", ["the registry has %s, pounce does not" % k for k in sorted(keys.keys() & {low(k["name"]) for k in after["service_keys"]} - have)])
    if planted:
        s = [r for r in svcs if r["name"] == "fcat-planted"][0]
        print("  planted:", json.dumps(s))
        assert s["command"] == planted["service_command"] and s["state"] == "stopped" and s["start_type"] == "manual"
        assert low(s["image_path"]).endswith("\\system32\\svchost.exe") and s["description"] == "Planted by CI"
        assert s["failure_command"] == "C:\\fcat\\failed.exe -x" and s["account"] == "LocalSystem"
        assert not any(low(r["name"]) == "fcat-hidden" for r in before["services"]), "the hidden service is not hidden"
        s = [r for r in svcs if r["name"] == "fcat-hidden"][0]
        print("  hidden:", json.dumps(s))
        assert s["state"] == "not_listed" and s["command"].endswith("-k fcat-hidden")

# --------------------------------------------------------- kernel, modules
with section("kernel, modules"):
    _, kern, _ = read(folder, "kernel_modules")
    assert kern[0]["name"] == "ntoskrnl.exe" and kern[0]["load_order"] == 0
    loaded = {low(k["path"]) for k in kern}
    running = [r for r in after["services"] if r["driver"] and r["state"] == "Running" and r["command"]]
    miss = [r["name"] for r in running if drv(r["command"]) not in loaded]
    print("  running drivers of Win32_SystemDriver that are loaded: %d of %d; not there: %s" % (len(running) - len(miss), len(running), miss))
    # a driver can run inside another image (ntoskrnl) or be loaded under a second name
    if len(miss) > len(running) // 20:
        fail("kernel_modules: %s" % miss)

    _, mods, problems = read(folder, "modules")
    ours = {(m["pid"], m["base"]): m for m in mods}
    starts = {(p["pid"], micro(p["start"])) for p in before["processes"]} & {(p["pid"], micro(p["start"])) for p in after["processes"]}
    alive = {p for p, _ in starts}
    unreadable = {p["about"].get("pid") for p in problems}
    known = ("a protected process", "an isolated process", "the process ended")
    report("modules", ["%s: %s" % (p["about"], p["message"]) for p in problems if not p["message"].startswith(known)])
    _, files, _ = read(folder, "files")
    hashes = {low(f["path"]): f.get("sha256") for f in files}
    theirs = {low(plain(f["path"])): f["sha256"] for f in before["files"]}
    base = lambda p: ntpath.basename(low(p))
    names = [collections.defaultdict(set) for _ in range(2)]  # process -> its modules, for pounce and for PowerShell
    for d, rows in zip(names, (mods, before["modules"] + after["modules"])):
        for m in rows:
            d[m["pid"]].add(base(m["path"]))

    def reused(o, m):
        """One module was unloaded and another loaded at its address: each is only in its own list,
        and the size pounce gives is the size of the file it names."""
        return (base(o["path"]) not in names[1][o["pid"]] and base(m["path"]) not in names[0][o["pid"]]
                and image_size(o["path"]) == o["size_bytes"])

    last = {(m["pid"], m["base"]): m for m in after["modules"]}
    wmi_hosts = {p["pid"] for p in before["processes"] if low(p["name"]) == "wmiprvse.exe"}
    fails, n, links, notes = [], 0, 0, collections.Counter()
    for m in before["modules"]:
        if m["pid"] not in alive:
            continue
        o, again = ours.get((m["pid"], m["base"])), last.get((m["pid"], m["base"]))
        if not o:
            if m["pid"] in unreadable:
                fails.append("PowerShell reads the modules of %s and pounce does not" % m["pid"])
            if not again or base(again["path"]) != base(m["path"]):
                notes["unloaded after the first PowerShell list"] += 1
            elif m["pid"] in wmi_hosts:
                notes["loaded by WMI for each PowerShell list, to answer it"] += 1
            else:
                notes["in both PowerShell lists"] += 1
            continue
        n += 1
        if again and base(o["path"]) == base(again["path"]) != base(m["path"]):
            m = again
        if o["size_bytes"] == m["size"] and hashes.get(low(o["path"])) and hashes[low(o["path"])] == theirs.get(low(plain(m["path"]))):
            links += low(o["path"]) != low(plain(m["path"]))  # one file, two names
        elif o["size_bytes"] != m["size"] or base(o["path"]) != base(m["path"]):
            if (m["pid"] in wmi_hosts or not again or base(again["path"]) != base(m["path"])) and reused(o, m):
                notes["another module at its address by then"] += 1
            else:
                fails.append("%s, PowerShell %s" % (o, m))
    print("  modules equal: %d; of these under another name of the same content: %d; not in pounce's list: %s" % (n, links, dict(notes)))
    # a module can be unloaded and come back at the same address, but not many do
    if notes["in both PowerShell lists"] > n // 250 or not n:
        fail("modules: %d that both PowerShell lists have are missing" % notes["in both PowerShell lists"])
    report("modules", fails)
    if planted:
        assert any(m["pid"] == planted["pid"] and low(m["path"]).endswith("\\ntdll.dll") for m in mods)

# --------------------------------------------------------------------- WMI
with section("WMI"):
    _, wmi, _ = read(folder, "wmi_subscriptions")
    def ref(p):
        m = re.search(r'Name="([^"]*)"', p or "")
        return m.group(1) if m else p


    wkey = (lambda r: (low(r["namespace"]).replace("\\", "/"), r["class"], r.get("name") or ref(r["properties"].get("Filter"))),
            lambda r: (r["namespace"], r["class"], r["name"] or r["filter"]))
    compare("wmi_subscriptions", wkey, wmi, before["wmi"], before["wmi"], {
        "query": (lambda r: r["properties"].get("Query"), lambda r: r["query"]),
        "command": (lambda r: r["properties"].get("CommandLineTemplate"), lambda r: r["command"]),
        "consumer": (lambda r: ref(r["properties"].get("Consumer")), lambda r: r["consumer"]),
        "creator": (lambda r: (r.get("creator") or {}).get("sid"), lambda r: r["sid"]),
    }, lambda r: "in a namespace PowerShell was not asked for" if low(r["namespace"]) not in ("root\\subscription", "root\\default") else None)
    if planted:
        ours = {r["part"]: r for r in wmi if "fcat-planted" in json.dumps(r)}
        assert set(ours) == {"filter", "consumer", "binding"}, ours
        print("  planted:", json.dumps(ours["consumer"]))
        assert ours["filter"]["properties"]["Query"] == planted["query"]
        assert ours["consumer"]["properties"]["CommandLineTemplate"] == planted["consumer"]
        assert ours["consumer"]["creator"]["sid"] == planted["sid"]
        assert ours["filter"]["object_path"] in ours["binding"]["properties"]["Filter"]

# ---------------------------------------------------------------- Defender
with section("Defender"):
    d = before["defender"]
    if d and os.path.exists(os.path.join(folder, "defender.jsonl")):
        head, defs, problems = read(folder, "defender")
        fails, n = [], 0
        # Defender updates itself when it likes. Its service then starts anew,
        # and says that it does not run when it is asked in that moment.
        engine = [{(p["pid"], p["start"]): p["start"] for p in x["processes"] if low(p["name"]) == "msmpeng.exe"} for x in (before, after)]
        asked = head["taken_utc"]
        anew = [at for p, at in engine[1].items() if engine[0] and p not in engine[0] and abs(seconds(at) - seconds(asked)) < 120]
        for cls, part in (("MSFT_MpComputerStatus", "status"), ("MSFT_MpPreference", "preference")):
            r = [x for x in defs if x["class"] == cls][0]["properties"]
            starting = r.get("AMServiceEnabled") is False if part == "status" else any(x["about"].get("class") == cls for x in problems)
            if anew and starting:
                print("  %s not compared: Defender's service began anew at %s, and was asked at %s" % (cls, anew[0], asked))
                continue
            for k, v in d[part].items():
                n += 1
                if not same(r.get(k), v) and not (after["defender"] and same(r.get(k), after["defender"][part][k])):
                    fails.append("%s: %r, PowerShell %r" % (k, r.get(k), v))
        print("  Defender values compared:", n)
        report("defender", fails)
    else:
        print("defender: PowerShell %s, pounce's file %s" % ("has it" if d else "has none", os.listdir(folder)))
        if d:
            fail("defender: PowerShell has it and pounce does not")

# ---------------------------------------------------- software and hotfixes
with section("software and hotfixes"):
    _, soft, problems = read(folder, "software")
    assert not problems
    sid = h["collected_as"]["user"]["sid"]


    def root(k):
        k = low(k).replace("hkcu:", "hku\\" + low(sid)).replace("hklm:", "hklm")
        return k


    mine = [r for r in soft if r["scope"] == "machine" or low(r["user"]["sid"]) == low(sid)]
    compare("software", (lambda r: low(r["key"]), lambda r: root(r["root"]) + "\\" + low(r["key"])), mine, before["software"], after["software"], {
        "name": (lambda r: r.get("name"), lambda r: r["name"]),
        "version": (lambda r: r.get("version"), lambda r: str(r["version"]) if r["version"] else None),
        "publisher": (lambda r: r.get("publisher"), lambda r: r["publisher"]),
        "install_date": (lambda r: r.get("install_date"), lambda r: r["date"]),
        "uninstall_command": (lambda r: r.get("uninstall_command"), lambda r: r["uninstall"]),
    })
    if planted:
        s = [r for r in soft if r["key"].endswith("fcat-planted")][0]
        assert s["name"] == "Forensicat planted caf\u00e9" and s["hidden"] is True and s["scope"] == "user", s
    _, hot, _ = read(folder, "hotfixes")
    compare("hotfixes", (lambda r: r["id"], lambda r: r["id"]), hot, before["hotfixes"], after["hotfixes"], {
        "description": (lambda r: r.get("description"), lambda r: r["description"]),
        "installed_by": (lambda r: r.get("installed_by"), lambda r: r["by"])})
    _, shadows, _ = read(folder, "shadow_copies")
    assert [s["own"] for s in shadows].count(True) == 1, shadows

# ------------------------------------------------------------------- files
with section("files"):
    mine = {low(f["path"]): f for f in files}
    fails, n, gone = [], 0, 0
    for p in before["files"]:
        f = mine.get(low(plain(p["path"])))
        if not f:
            gone += 1
            continue
        n += 1
        for k, v in (("sha256", p["sha256"]), ("size_bytes", p["size"]), ("modified_utc", p["modified"])):
            if f.get(k) != v:
                fails.append("%s %s: %r, PowerShell %r" % (p["path"], k, f.get(k), v))
    print("  files compared: %d; named by no list of pounce's: %d" % (n, gone))
    # PowerShell answers for a system file with its language file's version, so
    # pefile, which reads the file itself, is the reference for these
    v, none, updated = 0, 0, []
    for f in files:
        if f.get("sha256") and os.path.exists(f["path"]):
            with open(f["path"], "rb") as h:
                now = hashlib.sha256(h.read()).hexdigest()
            if now != f["sha256"]:
                # Defender, for one, updates itself while this runs
                if replaced_after(f["path"], os.path.getmtime(before_file)):
                    updated.append(f["path"])
                else:
                    fails.append("%s sha256: %r, the file itself %r" % (f["path"], f["sha256"], now))
                continue
            his = resource(f["path"])
            v += 1
            none += not his
            for k in VERSION:
                if f.get("unread", {}).get(k) == "not stored as text in the file":
                    continue  # pefile reads the numbers there as letters
                if not same(f.get(k), (his.get(k) or "").strip()):
                    fails.append("%s %s: %r, pefile %r" % (f["path"], k, f.get(k), his.get(k)))
    print("  version resources compared with pefile: %d, of which %d files have none" % (v, none))
    print("  not compared, because Windows replaced the file after pounce started: %d %s" % (len(updated), updated))
    report("files", fails)
    if v - none < 100:
        fail("only %d version resources compared" % (v - none))
    if n < 100:
        fail("only %d files compared" % n)
    if planted:
        if us["image_sha256"] != mine[low(us["image_path"])]["sha256"]:
            fail("the planted process and the file list disagree on its hash")

print()
if bad:
    print("%d unexplained difference(s)" % len(bad))
    sys.exit(1)
print("every list agrees with PowerShell's")
