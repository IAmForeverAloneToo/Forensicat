#!/usr/bin/env python3
"""Makes the table of docs/programs.md again, from timeline.jsonl alone, and compares every
field of every row of programs/programs.jsonl, every cell of programs/programs.csv and the
counts in manifest.json with the result.

usage: python3 -I tools/verify_programs.py <out> [--expect FILE NAME] [--show PROGRAM]

Written from the document, not from src/programs: it keeps all signs in memory and works
on each program's whole list. --expect fails when the counts are not exactly those the JSON
file has under NAME, so that two programs that both find nothing do not pass. --show prints
the row made for a program.
Known folders come from the generated table in src/registry/artifacts/folders.rs, which is
data from Microsoft's list and not a rule.
"""
import argparse
import collections
import csv
import datetime
import hashlib
import json
import os
import re
import sys

SEC = 10_000_000
ORDER = ["path", "package", "app_id", "name"]
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EPOCH = datetime.datetime(1601, 1, 1)


def folders():
    text = open(os.path.join(HERE, "src/registry/artifacts/folders.rs"), encoding="utf-8").read()
    text = text[text.index("pub const KNOWN_FOLDERS"):]
    rows = re.findall(r'\(\s*"([0-9a-f-]{36})",\s*"[^"]*",\s*"[^"]*",\s*"([^"]*)",?\s*\)', text)
    assert len(rows) > 100, "the known folder table was not read"
    return {"{%s}" % g: p.replace("\\\\", "\\").lower() for g, p in rows if p}


KNOWN = folders()


def ticks(s):
    m = re.fullmatch(r"(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)(?:\.(\d{1,7}))?Z", s or "")
    if not m:
        return None
    d = datetime.datetime(*(int(x) for x in m.groups()[:6])) - EPOCH
    return (d.days * 86400 + d.seconds) * SEC + int((m[7] or "").ljust(7, "0"))


def utc(t):
    if t is None:
        return None
    d = EPOCH + datetime.timedelta(seconds=t // SEC)
    return d.strftime("%Y-%m-%dT%H:%M:%S").rjust(19, "0") + ".%07dZ" % (t % SEC)


def last(path):
    return re.split(r"[\\/]", path)[-1]


def cut29(name):
    return name.upper().encode("utf-16-le", "surrogatepass")[:58].decode("utf-16-le", "replace")


def full_name(s):
    p = s.split("_")
    return p[0] + "_" + p[-1] if len(p) >= 5 and p[0] and p[-1] else None


FAMILY = re.compile(r"[^_]+_[0-9A-Za-z]{13}")
START = {"sysvol": "", r"\systemroot": r"\windows", "%systemroot%": r"\windows", "%windir%": r"\windows", "%systemdrive%": "",
         "%programfiles%": r"\program files", "%programfiles(x86)%": r"\program files (x86)",
         "%programdata%": r"\programdata", "%allusersprofile%": r"\programdata", "%public%": r"\users\public"}


# what Unicode calls white space; Python's own list has four control characters more
SPACE = r"[^\S\x1c-\x1f]"


def bare(text):
    return re.sub(r'^(?:"|%s)+|(?:"|%s)+$' % (SPACE, SPACE), "", text)


def program(text, ids=False, user=None):
    """(kind, program) of a text, or None. `ids`: text that is no program file name is an application ID."""
    t = bare(text)
    if t in ("", "-"):
        return None
    if t[0] == "/":
        t = re.sub(r" \(deleted\)$", "", t)
        return ("path", t) if last(t) else None
    t = t.lower()
    t = "\\\\" + t[8:] if t.startswith("\\\\?\\unc\\") else re.sub(r"^\\(?:\\\?|\?\?)\\", "", t)
    m = re.match(r"(\{[^}]*\})(?=\\)", t)
    if m and m[1] in KNOWN:
        t = KNOWN[m[1]] + t[m.end():]
    m = re.match(r"(%[^%\\]*%|\\systemroot|sysvol)(?=\\)", t)
    if m:
        more = {}
        if user:
            home = "\\users\\" + user
            more = {"%userprofile%": home, "%appdata%": home + r"\appdata\roaming",
                    "%localappdata%": home + r"\appdata\local"}
        t = START.get(m[1], more.get(m[1], m[1])) + t[m.end():]
    if re.match(r"[a-z]:[\\/]", t):
        t = t[2:].replace("/", "\\")
    elif re.match(r"\\volume\{|\\device\\harddiskvolume", t):
        m = re.match(r"(?:\\volume\{[^\\]*|\\device\\harddiskvolume[^\\]*)(\\.*)", t, re.S)
        if not m:
            return None
        t = m[1]
    if "\\" in t:
        if not last(t):
            return None
        m = re.search(r"\\windowsapps\\([^\\]*)\\", t)
        if m and full_name(m[1]):
            t = t[:m.start(1)] + full_name(m[1]) + t[m.end(1):]
        return "path", t
    head = t.split("!")[0]
    if full_name(head):
        return "package", full_name(head)
    if FAMILY.fullmatch(head):
        return "package", head
    if t.startswith("*pid"):
        return None
    if ids and not t.endswith((".exe", ".com", ".scr", ".bat", ".cmd", ".pif")):
        return "app_id", t
    return "name", t


def package(path):
    m = re.search(r"\\windowsapps\\", path) or re.search(r"\\windows\\systemapps\\", path)
    if not m or "\\" not in path[m.end():]:
        return None
    folder = path[m.end():].split("\\")[0]
    return folder if FAMILY.fullmatch(folder) else None


def word(command):
    c = re.sub("^%s+" % SPACE, "", command)
    return c[1:].split('"')[0] if c.startswith('"') else re.split(r"[ \t]", c)[0]


def number(v):
    if isinstance(v, int) and not isinstance(v, bool):
        return v if 0 <= v < 1 << 32 else None
    m = re.fullmatch(r"0[xX]([0-9a-fA-F]+)|([0-9]+)", v or "")
    n = m and (int(m[1], 16) if m[1] else int(m[2]))
    return n if m and n < 1 << 32 else None


def unhex(v):
    return int(v, 16) if re.fullmatch(r"(?:0[xX])?[0-9a-fA-F]+", v or "") else None


def full(v):
    return v if isinstance(v, str) and v not in ("", "-") else None


def sha1(v):
    v = full(v)
    return ["sha1:" + v.lower()] if v and v != "11".ljust(40, "0") else []


def session(v, t):
    """(time, start and process ID) of a record at t with an application session ID."""
    m = re.fullmatch(r"([0-9a-fA-F]{8})-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-([0-9a-fA-F]{4})-([0-9a-fA-F]{12})", v or "")
    began = int.from_bytes(bytes.fromhex(m[2] + m[3]), "little") if m else 1 << 63
    if began >= 1 << 63:
        return t, {}
    ok = began > 0 and (t is None or began <= t)
    return began if ok else t, {"start": ok, "pid": int(m[1], 16)}


Sign = collections.namedtuple("Sign", "source start t what cut written pid computer user cmd parent hashes counter same files")


class Reader:
    """One timeline event to its signs."""

    def __init__(self):
        self.signs, self.unused, self.listed, self.prefetch = [], [], None, None

    def add(self, source, what, written, t, same, start=False, pid=None, computer=None, user=None, cmd=None,
            parent=None, hashes=(), counter=None, cut=False, files=False):
        if not what or what[1].endswith(".lnk"):
            self.unused.append(source)
        else:
            self.signs.append(Sign(source, start and t is not None, t, what, cut, bare(written), pid, computer,
                                   user, cmd, parent, list(hashes), counter, same, files))

    def read(self, o):
        t = o["time"].get("filetime") if o["time"]["status"] == "valid" else None
        a = o["source"]["artifact"]
        getattr(self, "on_" + a, lambda b, t: None)(o.get("event" if a == "evtx" else
                                                         "registry" if a == "registry_hive" else a), t)
        return self

    def on_evtx(self, e, t):
        pay = e.get("payload") or []
        d = {}
        for p in pay:
            d.setdefault(p["name"], p["value"])
        provider, eid = e["provider"], e["event_id"]
        only = lambda x: (lambda w: w if w and w[0] == "path" else None)(program(x))

        def put(source, field, process, how=only, value=None, **more):
            text = full(d.get(field)) if value is None else value
            if text:
                raw = d.get(process)
                same = (e.get("computer"), e.get("channel"), eid, e.get("event_record_id"), raw, text)
                more.setdefault("pid", number(raw))
                self.add(source, how(text), text, more.pop("t", t), same, computer=full(e.get("computer")), **more)

        if provider == "Microsoft-Windows-Security-Auditing" and eid == "4688":
            who = None
            for side in ("Target", "Subject"):
                name, domain = full(d.get(side + "UserName")), full(d.get(side + "DomainName"))
                if name and not who:
                    who = domain + "\\" + name if domain else name
            put("security_4688", "NewProcessName", "NewProcessId", start=True, user=who,
                cmd=full(d.get("CommandLine")), parent=full(d.get("ParentProcessName")))
            put("security_4688_parent", "ParentProcessName", "ProcessId")
        elif provider == "Microsoft-Windows-Security-Auditing":
            put("security_event", "ProcessName", "ProcessId")
            put("security_event", "CallerProcessName", "CallerProcessId")
            put("security_event", "Application", "ProcessId" if d.get("ProcessId") is not None else "ProcessID")
            put("security_event", "TargetProcessName", "TargetProcessId")
        elif provider == "Microsoft-Windows-Sysmon" and eid == "1":
            pairs = [h.split("=", 1) for h in (d.get("Hashes") or "").split(",") if "=" in h]
            put("sysmon_1", "Image", "ProcessId", start=True, user=full(d.get("User")),
                cmd=full(d.get("CommandLine")), parent=full(d.get("ParentImage")),
                hashes=[(k + ":" + h).lower() for k, h in pairs])
            put("sysmon_1_parent", "ParentImage", "ParentProcessId")
        elif provider == "Microsoft-Windows-Sysmon":
            put("sysmon_event", "Image", "ProcessId")
            put("sysmon_event", "SourceImage", "SourceProcessId")
            put("sysmon_event", "TargetImage", "TargetProcessId")
        elif provider == "Application Error" and eid == "1000":
            v = [p["value"] for p in pay] + [None] * 11
            began = unhex(v[9])
            ok = began and began < 1 << 63 and (t is None or began <= t)
            n = unhex(v[8])
            d["crashed"] = v[8]
            put("application_error", None, "crashed", program, full(v[10]) or full(v[0]), start=bool(ok),
                t=began if ok else t, pid=n if n is not None and n < 1 << 32 else None)
        elif provider == "Microsoft-Windows-TaskScheduler" and eid in ("129", "200"):
            def action(x):
                w = program(x)
                return w if w and (w[0] == "path" or w[0] == "name" and w[1].endswith(".exe")) else None
            if eid == "129":
                put("task_scheduler_129", "Path", "ProcessID", action, start=True)
            else:
                put("task_scheduler_200", "ActionName", None, action, start=True)

    def on_prefetch(self, b, t):
        exe = full(b.get("executable"))
        if b["kind"] != "run" or not exe:
            return
        hits = {}
        for f in b.get("loaded_files") or []:
            if cut29(last(f["path"])) == exe.upper():
                w = program(f["path"])
                if w and w[0] == "path":
                    hits.setdefault(w, f["path"])
        n = b.get("run_count")
        if len(hits) == 1:
            self.prefetch = next(iter(hits.items()))
        self.add("prefetch", ("name", exe.lower()), exe, t, (exe, b.get("prefetch_hash")), start=True, cut=True,
                 counter=None if n is None else ("%s-%s" % (exe, b.get("prefetch_hash") or ""), n))

    def on_registry_hive(self, r, t):
        p, kind = r.get("parsed") or {}, r.get("event_type")
        hive = (r.get("hive_file_name") or "").lower()
        m = re.search(r"([^\\/]+)\\ntuser\.dat$", hive)
        user = m and m[1]
        if kind == "userassist_entry":
            name, n = full(p.get("name")), p.get("run_count") or 0
            if not name or not n or name.startswith("UEME_") and not name.startswith("UEME_RUNPATH:"):
                return
            shown = full(p.get("name_with_known_folder_path"))
            if name.startswith("UEME_RUNPATH:"):
                shown = name[13:]
            elif not shown or shown.startswith("\\"):
                shown = name
            home = re.search(r"\\users\\([^\\]+)\\ntuser\.dat$", hive)
            self.add("userassist", program(shown, True, home and home[1]), shown, t,
                     (hive, p.get("guid"), name, n), start=True, user=user,
                     counter=(user + ": " + shown if user else shown, n))
        elif kind == "bam_entry" and full(p.get("path")):
            self.add("bam", program(p["path"], True), p["path"], t, (p.get("sid"), p["path"]), user=full(p.get("sid")))
        elif kind == "app_permission_use" and t is not None:
            app = full(p.get("path")) or full(p.get("package_family_name"))
            if app:
                self.add("app_permission_registry", program(app), app, t,
                         (hive, r.get("key_path"), r.get("value_name")), user=user)
        elif kind in ("amcache_file", "appcompatcache_entry") and p.get("path"):
            w = program(p["path"])
            if w and w[0] == "path":
                if kind == "amcache_file":
                    self.listed = ("amcache", w, full(p.get("sha1")) and p["sha1"].lower())
                else:
                    self.listed = ("shimcache", w, full((p.get("file_modification_time") or {}).get("value")))

    def on_pca(self, b, t):
        if b["kind"] == "app_launch" and full(b.get("path")):
            self.add("pca_app_launch", program(b["path"]), b["path"], t, (b["path"],), start=True, files=True)

    def on_srum(self, b, t):
        app = full(b.get("app"))
        if b["event"] != "recorded" or b["kind"] not in ("app_resource_usage", "network_usage", "app_timeline") \
                or b.get("app_id_type") not in (0, 2) or not app:
            return
        if app.startswith("!!"):
            name = app[2:].split("!")[0].lower()
            what, text = name and ("name", name), app
        else:
            text = app[:app.index(" [")] if "\\" in app and app.endswith("]") and " [" in app else app
            what = program(text)
        self.add("srum_" + b["kind"], what, text, t, (b.get("auto_inc_id"), app, b.get("user_sid")),
                 user=full(b.get("user_sid")))

    def on_scheduled_task(self, b, t):
        app, args = full(b.get("application")), full(b.get("parameters"))
        if b["kind"] == "last_run" and app and t is not None:
            self.add("task_job_last_run", program(app), app, t, (app, b.get("parameters")), start=True,
                     cmd=args and app + " " + args)

    def on_defender_log(self, b, t):
        if b["kind"] == "scan_time" and full(b.get("process")):
            self.add("defender_scan_time", program(b["process"]), b["process"], t,
                     (b["process"], b.get("pid"), b.get("text")), pid=number(b.get("pid")), files=True)
        elif b["kind"] == "behavior_telemetry" and full(b.get("image_path")):
            began = ticks(b.get("process_creation_time"))
            same = tuple(b.get(k) for k in ("image_path", "pid", "guid", "signature_id", "process_creation_time"))
            self.add("defender_behavior", program(b["image_path"]), b["image_path"], t if began is None else began,
                     same, start=began is not None, pid=number(b.get("pid")), files=True)

    def on_powershell_transcript(self, b, t):
        c = full(b.get("host_application"))
        if b["kind"] == "transcript_start" and c:
            machine = full(b.get("machine"))
            self.add("powershell_transcript", program(word(c)), word(c), t, (c, b.get("process_id"), machine),
                     pid=number(b.get("process_id")), computer=machine and machine.split(" (")[0],
                     user=full(b.get("username")), cmd=c, files=True)

    def on_windows_timeline(self, b, t):
        a = full(b.get("application"))
        if b["kind"] == "activity_started" and b.get("ActivityType") in (5, 6) and a:
            self.add("windows_timeline", program(a, True), a, t, (b.get("Id"),))

    def on_windows_app_permissions(self, b, t):
        app = full(b.get("path")) or full(b.get("package_family_name"))
        if b["kind"] in ("permission_use_started", "permission_use_stopped") and app and t is not None:
            w = program(app)
            self.add("app_permission_database", w if w and w[0] in ("path", "package") else None, app, t,
                     (b["kind"], b.get("user_sid"), b.get("capability"), app), user=full(b.get("user_sid")),
                     hashes=sha1(b.get("sha1")))

    def on_windows_event_transcript(self, b, t):
        app = b.get("application") or {}
        name = full(app.get("file_name")) or full(app.get("package"))
        if b["event_name"] == "Win32kTraceLogging.AppInteractivitySummary" and name:
            data = b["payload"].get("data") or {} if isinstance(b.get("payload"), dict) else {}
            t, more = session(data.get("AppSessionId"), t)
            self.add("app_interactivity", program(name), name, t, (b.get("user_sid"), data.get("AppSessionId"), name),
                     user=full(b.get("user_sid")), hashes=sha1(app.get("sha1")), **more)

    def on_windows_error_report(self, b, t):
        target = b.get("target") or {}
        path, name = full(b.get("app_path")), full(target.get("file_name")) or full(target.get("package"))
        if b["kind"] != "error_report" or not path and not name:
            return
        t, more = session(b.get("app_session_guid"), t)
        w, hashes = path and program(path), sha1(target.get("sha1"))
        if not w or w[0] != "path":
            path, w = name or "", program(name or "")
        elif not name or name.lower() != last(w[1]):
            hashes = []
        self.add("error_report", w, path, t, (b.get("report_id"), b.get("app_path")), user=full(b.get("user")),
                 hashes=hashes, **more)

    def on_windows_recall(self, b, t):
        user = full((b.get("profile") or {}).get("user"))
        path, app = full(b.get("app_path")), full(b.get("app_id"))
        if b["kind"] == "window_event" and path:
            self.add("recall_window", program(path, True), path, t, (b.get("id"), b.get("event"), path), user=user)
        elif b["kind"] == "app_dwell_time" and app:
            self.add("recall_dwell_time", program(app, True), app, t, (app,), user=user)

    def on_etl(self, b, t):
        name = b.get("event_name")
        if b["kind"] != "kernel_event" or name not in ("Process/Start", "Process/DCStart", "Process/DCEnd",
                                                       "Process/End"):
            return
        d = {}
        for x in b.get("fields") or []:
            d.setdefault(x["name"], x["value"])
        exe, cmd = full(d.get("ImageFileName")), full(d.get("CommandLine"))
        if not exe or number(d.get("ProcessId")) == 0:
            return
        text = word(cmd or "")
        w = program(text)
        if last(text).lower() != exe.lower() or not w or w[0] != "path":
            text, w = exe, program(exe)
        start = name == "Process/Start"
        self.add("etl_process_start" if start else "etl_process_seen", w, text, t,
                 (d.get("UniqueProcessKey"), d.get("ProcessId"), exe), start=start, pid=number(d.get("ProcessId")),
                 user=full(d.get("UserSID")), cmd=cmd)

    def on_live_data(self, b, t):
        r = b.get("record") or {}
        text = full(r.get("image_path")) or full(r.get("name"))
        if b.get("list") != "process" or b["kind"] not in ("process_started", "seen") or not text \
                or r.get("kernel_thread") is True:
            return
        start = b["kind"] == "process_started"
        user, parent = r.get("user") or {}, r.get("parent") or {}
        sha = full(r.get("image_sha256"))
        self.add("live_process" if start else "live_process_seen", program(text), text, t,
                 (b.get("host"), r.get("pid"), r.get("name")), start=start, pid=number(r.get("pid")),
                 computer=full(b.get("host")), user=full(user.get("name")) or full(user.get("sid")),
                 cmd=full(r.get("command_line")), parent=full(parent.get("name")),
                 hashes=["sha256:" + sha.lower()] if sha else [])

    def command(self, source, cmd, t, same, **more):
        if full(cmd):
            w = word(cmd)
            self.add(source, program(w) if re.fullmatch(r"/[A-Za-z0-9/._+\-@:,%=~]*", w) else None, w, t, same,
                     start=True, cmd=cmd, **more)

    def on_linux_audit(self, b, t):
        exe, only = full(b.get("exe")), None
        if exe:
            only = program(exe)
            only = only if only and only[0] == "path" else None
        same = (b.get("serial"), b.get("pid"))
        if b["kind"] == "program_executed":
            if exe and b.get("success") != "no":
                self.add("audit_exec", only, exe, t, same + (exe,), start=True, pid=number(b.get("pid")),
                         user=full(b.get("user")), cmd=full(b.get("command")))
            return
        if b["kind"] == "sudo_command" and b.get("result") != "failed":
            self.command("audit_sudo", b.get("command"), t, same + (b.get("command"),))
        if exe and b.get("pid") is not None:
            self.add("audit_event", only, exe, t, same + (exe,), pid=number(b.get("pid")), user=full(b.get("user")))

    def logged(self, prefix, p, t, same, **more):
        act = (p or {}).get("action")
        if act in ("sudo_command", "pkexec_command"):
            self.command(prefix + "_sudo", p.get("command"), t, same, user=full(p.get("target_user")), **more)
        elif act == "cron_command":
            self.command(prefix + "_cron", p.get("command"), t, same, user=full(p.get("user")), **more)

    def on_linux_syslog(self, b, t):
        self.logged("syslog", b.get("parsed"), t, (b.get("host"), b.get("pid"), b.get("message")),
                    computer=full(b.get("host")), files=True)

    def on_systemd_journal(self, b, t):
        f = b.get("fields") or {}
        same = (b.get("boot_id"), b.get("monotonic_us"), b.get("xor_hash"))
        name = full(f.get("_HOSTNAME"))
        self.logged("journal", b.get("parsed"), t, same, computer=name)
        exe = full(f.get("_EXE"))
        if exe:
            w = program(exe)
            self.add("journal_exe", w if w and w[0] == "path" else None, exe, t, same,
                     pid=number(f.get("_PID")), computer=name)


READ = {k[3:] for k in dir(Reader) if k.startswith("on_")}


class Rec:
    """A sign with the timeline line it is on."""

    def __init__(self, n, k, sha, src, loc, s, copy):
        self.n, self.k, self.sha, self.src, self.loc, self.s, self.copy = n, k, sha, src, loc, s, copy

    def ref(self, **more):
        return {"source": self.s.source, "time": utc(self.s.t), "timeline_line": self.n,
                "timeline_line_sha256": self.sha, "source_id": self.src["source_id"],
                "relative_path": self.src["relative_path"], "locator": self.loc, **more}


def load(out):
    recs, listed, unused, seen, prefetch = [], [], collections.Counter(), {}, {}
    whole = hashlib.sha256()
    with open(os.path.join(out, "timeline.jsonl"), "rb") as fh:
        for n, raw in enumerate(fh, 1):
            whole.update(raw)
            m = re.search(rb'"artifact":"([a-z_]+)"', raw)
            if not m or m[1].decode() not in READ:
                continue
            line = raw.rstrip(b"\n")
            o = json.loads(line)
            r = Reader().read(o)
            unused.update(r.unused)
            if not r.signs and not r.listed:
                continue
            if r.prefetch:
                prefetch[o["source"]["source_id"]] = r.prefetch
            sha, src = hashlib.sha256(line).hexdigest(), o["source"]
            for k, s in enumerate(r.signs):
                same = ["" if x is None else x if isinstance(x, str) else json.dumps(x) for x in s.same]
                who = (o["time"].get("filetime"), s.source, json.dumps(same))
                first = seen.setdefault(who, (n, k, src["source_id"]))
                copy = first[:2] != (n, k) and not (s.files and first[2] == src["source_id"])
                recs.append(Rec(n, k, sha, src, o["locator"], s, copy))
            if r.listed:
                listed.append((n, sha, src, o["locator"]) + r.listed)
    # only the event of a Prefetch file's latest run lists the loaded files
    for r in recs:
        if r.s.source == "prefetch" and r.src["source_id"] in prefetch:
            what, text = prefetch[r.src["source_id"]]
            r.s = r.s._replace(what=what, written=text, cut=False)
    return recs, listed, unused, whole.hexdigest()


def runs_of(starts):
    """Lists of signs, each one start of the program."""
    runs = []
    host = lambda c: c.split(".")[0].lower()
    known = lambda run, f: next((f(x.s) for x in run if f(x.s) is not None), None)
    for r in starts:
        best = None
        for run in runs:
            if r.s.t - run[0].s.t > 5 * SEC:
                continue
            c, p = known(run, lambda s: s.computer), known(run, lambda s: s.pid)
            if c is not None and r.s.computer is not None and host(c) != host(r.s.computer):
                continue
            if p is not None and r.s.pid is not None:
                rank = 2 if p == r.s.pid else 0
            else:
                rank = 0 if any(x.s.source == r.s.source for x in run) else 1
            if rank and (best is None or rank >= best[0]):
                best = rank, run
        if best:
            best[1].append(r)
        else:
            runs.append([r])
        yield_from = [x for x in runs if r.s.t - x[0].s.t <= 5 * SEC]
        for x in runs[:len(runs) - len(yield_from)]:
            yield x
        runs = yield_from
    yield from runs


def make(recs, listed):
    paths = {r.s.what[1] for r in recs if r.s.what[0] == "path"} | {x[5][1] for x in listed}
    by = {"name": collections.defaultdict(set), "cut": collections.defaultdict(set),
          "package": collections.defaultdict(set)}
    for p in paths:
        by["name"][last(p).lower()].add(p)
        by["cut"][cut29(last(p))].add(p)
        if package(p) and p.endswith(".exe"):
            by["package"][package(p)].add(p)

    rows = collections.defaultdict(list)
    for r in recs:
        kind, what = r.s.what
        c = by["cut"].get(cut29(what)) if r.s.cut else by[kind].get(what) if kind in by else None
        rows[("path", next(iter(c))) if c and len(c) == 1 else (kind, what)].append(r)
    files = collections.defaultdict(list)
    for x in listed:
        files[x[5]].append(x)

    table = []
    for (kind, what), all_ in rows.items():
        all_.sort(key=lambda r: (r.s.t is None, r.s.t or 0, r.n, r.k))
        mine = [r for r in all_ if not r.copy]
        dated = [r for r in mine if r.s.t is not None]
        lists = {"paths": [r.s.written for r in mine], "computers": [r.s.computer for r in mine],
                 "users": [r.s.user for r in mine], "command_lines": [r.s.cmd for r in mine],
                 "parents": [r.s.parent for r in mine], "hashes": [h for r in mine for h in r.s.hashes]}
        lists = {k: list(dict.fromkeys(x for x in v if x is not None)) for k, v in lists.items()}
        runs = list(runs_of([r for r in dated if r.s.start]))
        pick = lambda run, f: next((f(x.s) for x in run if f(x.s) is not None), None)
        shown = [{"time": utc(x[0].s.t), "pid": pick(x, lambda s: s.pid), "computer": pick(x, lambda s: s.computer),
                  "user": pick(x, lambda s: s.user), "command_line": pick(x, lambda s: s.cmd),
                  "parent": pick(x, lambda s: s.parent), "signs": [r.ref() for r in x]}
                 for x in (runs if len(runs) <= 20 else runs[:10] + runs[-10:])]
        counters = {}
        for r in mine:
            if r.s.counter:
                k = (r.s.source, r.s.counter[0])
                if k not in counters or r.s.counter[1] > counters[k][0]:
                    counters[k] = (r.s.counter[1], r)
        top = sorted(counters.items(), key=lambda c: (-c[1][0], c[0]))[:20]
        groups = collections.defaultdict(list)
        for r in all_:
            groups[(r.s.source, r.s.start, ORDER.index(r.s.what[0]))].append(r)
        signs = []
        for (source, start, m), g in sorted(groups.items()):
            real = [r for r in g if not r.copy]
            at = [r for r in real if r.s.t is not None]
            signs.append({"source": source, "class": "start" if start else "seen", "matched_by": ORDER[m],
                          "count": len(real), "without_time": len(real) - len(at), "copies": len(g) - len(real),
                          "first": at[0].ref() if at else None, "last": at[-1].ref() if at else None})
        row = {"forensicat_schema": "forensicat.program/1", "kind": kind, "program": what,
               "name": last(what) if kind == "path" else what,
               "first_sign": dated[0].ref() if dated else None, "last_sign": dated[-1].ref() if dated else None,
               "runs": {"count": len(runs), "first": utc(runs[0][0].s.t) if runs else None,
                        "last": utc(runs[-1][0].s.t) if runs else None, "shown": shown,
                        "not_shown": len(runs) - len(shown)},
               "reported_run_counts": [r.ref(of=k[1], run_count=n) for k, (n, r) in top],
               "reported_run_counts_total": len(counters), "signs": signs}
        for k, v in lists.items():
            row[k], row[k + "_total"] = v[:20], len(v)
        there = {}
        for name, field in (("amcache", "sha1"), ("shimcache", "file_modified")):
            values = {}
            for n, sha, src, loc, a, _, value in files.get((kind, what), []) if kind == "path" else []:
                if a == name:
                    values.setdefault(value, {"source": a, "timeline_line": n, "timeline_line_sha256": sha,
                                              "source_id": src["source_id"], "relative_path": src["relative_path"],
                                              "locator": loc, field: value})
            there[name], there[name + "_total"] = list(values.values())[:20], len(values)
        row["files"] = there
        if kind != "path":
            c = set()
            if kind in ("name", "package"):
                c |= by[kind].get(what, set())
            if kind == "name":
                c |= by["cut"].get(cut29(what), set())
            row["same_name"], row["same_name_total"] = sorted(c, key=str.encode)[:20], len(c)
        table.append((row, all_))
    table.sort(key=lambda x: (ORDER.index(x[0]["kind"]), x[0]["program"].encode()))
    only = set(files) - {(r["kind"], r["program"]) for r, _ in table}
    return table, len(only)


def cells(row):
    def top(source, rows):
        n = [r.s.counter[1] for r in rows if r.s.source == source and r.s.counter and not r.copy]
        return str(max(n)) if n else ""
    r, all_ = row
    t = lambda x: x["time"] if x else ""
    of = lambda a: "; ".join(h[len(a):] for h in r["hashes"] if h.startswith(a))
    c = [r["kind"], r["program"], r["name"], t(r["first_sign"]), t(r["last_sign"]), str(r["runs"]["count"]),
         r["runs"]["first"] or "", r["runs"]["last"] or "", top("prefetch", all_), top("userassist", all_),
         str(sum(not x.copy for x in all_)), str(sum(x.copy for x in all_)),
         "; ".join(sorted({x.s.source for x in all_})), "; ".join(r["computers"]), "; ".join(r["users"]),
         of("sha1:"), of("sha256:")]
    return ["'" + x if x[:1] in ("=", "+", "-", "@", "\t", "\r") and x else x for x in c]


HEAD = ("kind,program,name,first_sign_utc,last_sign_utc,runs,first_run_utc,last_run_utc,prefetch_run_count,"
        "userassist_run_count,signs,copies,sources,computers,users,sha1,sha256").split(",")


def differences(a, b, at=""):
    if isinstance(a, dict) and isinstance(b, dict):
        for k in list(a) + [k for k in b if k not in a]:
            if k not in a or k not in b:
                yield "%s/%s is only in the %s" % (at, k, "file" if k in b else "check")
            else:
                yield from differences(a[k], b[k], at + "/" + k)
    elif isinstance(a, list) and isinstance(b, list) and len(a) == len(b):
        for i, (x, y) in enumerate(zip(a, b)):
            yield from differences(x, y, "%s/%d" % (at, i))
    elif a != b or type(a) is not type(b):
        yield "%s: %.300s in the file, %.300s here" % (at, json.dumps(b), json.dumps(a))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("out")
    ap.add_argument("--expect", nargs=2, metavar=("FILE", "NAME"))
    ap.add_argument("--show")
    args = ap.parse_args()
    problems = []
    recs, listed, unused, sha = load(args.out)
    manifest = json.load(open(os.path.join(args.out, "manifest.json"), encoding="utf-8"))
    if manifest["outputs"]["timeline.jsonl"]["sha256"] != sha:
        problems.append("timeline.jsonl is not the file in the manifest")
    table, listed_only = make(recs, listed)

    if args.show:
        for r, _ in table:
            if args.show in (r["program"], r["name"]):
                print(json.dumps(r, indent=1, ensure_ascii=False))
    name = os.path.join(args.out, "programs", "programs.jsonl")
    with open(name, "rb") as fh:
        got = [json.loads(x) for x in fh]
    if len(got) != len(table):
        problems.append("%d rows in the file, %d here" % (len(got), len(table)))
    mine = {(r["kind"], r["program"]): r for r, _ in table}
    theirs = {(r["kind"], r["program"]): r for r in got}
    for k in mine.keys() - theirs.keys():
        problems.append("no row for %s %s" % k)
    for k in theirs.keys() - mine.keys():
        problems.append("a row for %s %s that the timeline does not give" % k)
    if list(theirs) != [k for k in mine if k in theirs]:
        problems.append("the rows are not in order")
    for k in mine.keys() & theirs.keys():
        problems.extend("%s %s: %s" % (k + (d,)) for d in differences(mine[k], theirs[k]))

    with open(os.path.join(args.out, "programs", "programs.csv"), encoding="utf-8", newline="") as fh:
        lines = list(csv.reader(fh, strict=True))
    want = [HEAD] + [cells(r) for r in table]
    if len(lines) != len(want):
        problems.append("%d lines in the CSV, %d here" % (len(lines), len(want)))
    for a, b in zip(want, lines):
        if a != b:
            problems.append("CSV %s: %s" % (a[1], [(h, x, y) for h, x, y in zip(HEAD, a, b) if x != y] or b))

    counts = collections.defaultdict(lambda: {"signs": 0, "copies": 0})
    for r in recs:
        counts[r.s.source]["copies" if r.copy else "signs"] += 1
    runs = [r["runs"]["count"] for r, _ in table]
    block = {"rows": len(table), "rows_by_kind": dict(collections.Counter(r["kind"] for r, _ in table)),
             "rows_with_runs": sum(n > 0 for n in runs), "runs": sum(runs), "signs": dict(counts),
             "not_used": dict(unused), "files_listed_without_a_sign": listed_only}
    problems.extend("manifest: " + d for d in
                    differences(block, {k: manifest["programs"].get(k) for k in block}))
    if manifest["verification"].get("programs_readback") != "passed":
        problems.append("the manifest does not say that the table was read back")

    have = {"rows": len(table), "runs": sum(runs), "copies": sum(c["copies"] for c in counts.values()),
            "listed_only": listed_only, "by_name": sum(r.s.what[0] != "path" and row["kind"] == "path"
                                                       for row, all_ in table for r in all_),
            **{k: v["signs"] for k, v in counts.items()}}
    if args.expect:
        want = json.load(open(args.expect[0], encoding="utf-8"))[args.expect[1]]
        problems.extend("%s: %s" % (args.expect[1], d) for d in differences(have, want))
    for p in problems[:40]:
        print("PROBLEM", p[:1500])
    print(json.dumps({"rows": len(table), "runs": sum(runs), "signs": len(recs) - have["copies"],
                      "problems": len(problems), "counts": dict(sorted(have.items()))}))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
