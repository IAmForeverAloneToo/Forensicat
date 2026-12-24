#!/usr/bin/env python3
"""Writes made-up timelines for tests/programs.rs: few programs, computers and times, and
every source of docs/programs.md, so that copies, runs seen by several sources, names with
several paths and odd values meet often. The rows of the parser and of
tools/verify_programs.py must be the same for each of them.

usage: python3 -I tools/program-eval/make_timeline.py <dir> <first seed> <seeds>
Writes <dir>/<seed>/timeline.jsonl.
"""
import datetime
import json
import os
import random
import sys

EPOCH = datetime.datetime(1601, 1, 1)
BASE = 133_500_000_000_000_000
SEC = 10_000_000
FAMILY = "Micro.Calc_8wekyb3d8bbwe"
FULL = "Micro.Calc_%s_x64__8wekyb3d8bbwe"


def utc(t):
    d = EPOCH + datetime.timedelta(seconds=t // SEC)
    return d.strftime("%Y-%m-%dT%H:%M:%S") + ".%07dZ" % (t % SEC)


class Maker:
    def __init__(self, seed):
        self.r = random.Random(seed)
        r = self.r
        # half of the timelines are crowded into a minute, where runs meet
        self.span = r.choice([20, 60, 3600]) * SEC
        self.records = r.choice([5, 40, 400])
        self.computers = ["WS1", "ws1.corp.example", "WS2.corp.example", None][: r.randint(1, 4)]
        self.pids = r.sample(range(1, 40000), 4)
        self.names = ["cmd.exe", "Tool.EXE", "a_name_longer_than_29_characters.exe", "a_name_longer_than_29_characterZ.exe",
                      "straße.exe", "ΟΔΟΣ.exe", "İx.exe", "日本語.exe", "=calc.exe", "a b.exe", "x.lnk", "noext", 'q"x.exe']
        self.dirs = ["\\Windows\\System32", "\\Windows\\SysWOW64", "\\Users\\Ann\\AppData\\Roaming", "\\Program Files\\X, Y",
                     "\\Program Files\\WindowsApps\\" + FULL % "1.0.0.0", "\\Program Files\\WindowsApps\\" + FULL % "2.1.0.0",
                     "\\Windows\\SystemApps\\Micro.Search_cw5n1h2txyewy", ""]
        # few of them, so that a name often has one path only
        self.names = r.sample(self.names, r.choice([1, 2, 4, len(self.names)]))
        self.dirs = r.sample(self.dirs, r.choice([1, 2, len(self.dirs)]))
        self.linux = ["/usr/bin/id", "/usr/bin/python3", "/bin/sh", "/tmp/.x/a b", "/tmp/ΣΑΣ", "/usr/bin/id (deleted)", "/", "/opt/$x"]
        self.users = ["CORP\\ann", "S-1-5-18", "root", "-", "", None, "+plus", "a;b"]
        self.sources = [("src-%d" % i, "in/%d/file%d" % (i % 3, i)) for i in range(8)]
        self.events = []

    def maybe(self, v, p=0.85):
        return v if self.r.random() < p else self.r.choice([None, "", "-"])

    def time(self):
        r = self.r
        step = r.choice([1, SEC // 100, SEC])
        return BASE + r.randrange(0, self.span // step + 1) * step

    def path(self):
        r = self.r
        p = r.choice(self.dirs) + "\\" + r.choice(self.names)
        form = r.randrange(16)
        system = p.replace("\\Windows\\", "", 1) if p.startswith("\\Windows\\") else None
        if form == 0:
            return "\\Device\\HarddiskVolume3" + p
        if form == 1:
            return "\\VOLUME{01d9aabb-1234}" + p.upper()
        if form == 2:
            return "\\??\\C:" + p
        if form == 3:
            return "\\\\?\\D:" + p
        if form == 4 and system:
            return r.choice(["\\SystemRoot\\", "%SystemRoot%\\", "%windir%\\"]) + system
        if form == 5:
            return "C:" + p.replace("\\", "/")
        if form == 6:
            return "\\\\?\\UNC\\srv\\share" + p
        if form == 7:
            return "\\\\srv\\share" + p
        if form == 8 and "System32" in p:
            return "{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}" + p.split("System32", 1)[1]
        if form == 9:
            return '"C:' + p + '"'
        if form == 10:
            return r.choice(["SYSVOL", "%SystemDrive%", "%ProgramData%", "%TEMP%", "%", "\\Device\\CdRom0"]) + p
        if form == 11 and "Roaming" in p:
            return "%APPDATA%" + p.split("Roaming", 1)[1]
        if form == 12:
            return r.choice(["C:\\", "C:", "\\Device\\HarddiskVolume3", "System", " ", "\x1c", "\u3000", "%windir%", "\\\\?\\"])
        return r.choice("CcD") + ":" + p

    def text(self):
        r = self.r
        return r.choice([self.path, lambda: r.choice(self.names), lambda: FAMILY + "!App", lambda: FULL % "3.0.0.0",
                         lambda: r.choice(["Chrome", "*PID000010ec", "Microsoft.Office.EXCEL.EXE.15", "A_B", "a_b_c_d_e", "System",
                                           "UEME_CTLSESSION", "UEME_RUNPIDL:x", "UEME_RUNPATH:C:\\Windows\\System32\\cmd.exe"])])()

    def pid(self, hexed=False):
        n = self.r.choice(self.pids)
        return self.r.choice(["0x%x" % n, str(n), "0X%X" % n] if hexed else [n, n, str(n)]) if self.r.random() < 0.9 else \
            self.r.choice([None, "", "0x1ffffffff", "x", 0])

    def session(self):
        """An application session ID: process ID, session, boot and the start time's bytes."""
        r = self.r
        t = r.choice([self.time(), self.time(), 0, 1 << 63, (1 << 64) - 1]).to_bytes(8, "little").hex()
        good = "%08x-0001-000a-%s-%s" % (r.choice(self.pids), t[:4], t[4:])
        return r.choice([good, good.upper(), good, good[1:], "", None, "x" * 36])

    def add(self, artifact, body, t="now", key=None):
        t = self.time() if t == "now" else t
        r = self.r
        if t is not None and r.random() < 0.03:
            t = None
        times = {"status": "valid", "value": utc(t), "filetime": t, "field": "f"} if t is not None else \
            {"status": r.choice(["missing", "invalid"]), "value": None, "field": "f"}
        e = {"time": times, "key": key or artifact, "artifact": artifact, "body": body}
        self.events.append((e, r.choice(self.sources)))
        # the same record again, in another file or the same one, now and then with a change
        for _ in range(r.choice([0, 0, 0, 0, 1, 2])):
            again = json.loads(json.dumps(e))
            if r.random() < 0.2 and isinstance(again["body"].get("run_count"), int):
                again["body"]["run_count"] += 1
            self.events.append((again, r.choice(self.sources)))

    def evtx(self, provider, eid, payload):
        r = self.r
        # an old value of a field that is there twice must not win
        body = {"provider": provider, "event_id": eid, "event_record_id": r.choice([None, str(r.randint(1, 9))]),
                "channel": r.choice(["Security", "x"]), "computer": r.choice(self.computers),
                "payload": [{"path": "EventData/Data", "name": k, "value": v} for k, v in payload if v is not False]}
        self.add("evtx", body, key="event")

    def one(self):
        r, path, pid, user = self.r, self.path, self.pid, lambda: r.choice(self.users)
        command = lambda p: r.choice(["{} -x", '"{}" -x', "{}", "  {}\t1", ""]).replace("{}", p) if r.random() < 0.9 else None
        security, sysmon = "Microsoft-Windows-Security-Auditing", "Microsoft-Windows-Sysmon"
        kind = r.randrange(28)
        if kind == 0:
            p = path()
            self.evtx(security, "4688", [
                ("SubjectUserName", user()), ("SubjectDomainName", r.choice(["CORP", "-"])), ("NewProcessId", pid(True)),
                ("NewProcessName", self.maybe(p)), ("ProcessId", pid(True)), ("CommandLine", self.maybe(command(p))),
                ("TargetUserName", r.choice([False, "-", "bob"])), ("TargetDomainName", r.choice([False, "-", "D"])),
                ("ParentProcessName", r.choice([False, path(), "-"]))])
        elif kind == 1:
            p = path()
            self.evtx(sysmon, "1", [
                ("ProcessId", pid()), ("Image", self.maybe(p)), ("CommandLine", command(p)), ("User", user()),
                ("Hashes", r.choice(["SHA1=AB,MD5=CD,SHA256=" + r.choice("12") * 64, "SHA1=AC", "", None, "x"])),
                ("ParentProcessId", pid()), ("ParentImage", self.maybe(path()))])
        elif kind == 2:
            name, field = r.choice([("ProcessName", "ProcessId"), ("CallerProcessName", "CallerProcessId"),
                                    ("Application", "ProcessId"), ("Application", "ProcessID"),
                                    ("TargetProcessName", "TargetProcessId")])
            self.evtx(security, r.choice(["4689", "5156", "4624"]), [(field, pid(True)), (name, self.maybe(path())), (name, path())])
        elif kind == 3:
            self.evtx(sysmon, r.choice(["3", "5", "10", "6"]), [
                (n, v) for n, v in [("Image", path()), ("ProcessId", pid()), ("SourceImage", path()), ("SourceProcessId", pid()),
                                    ("TargetImage", path()), ("TargetProcessId", pid()), ("ImageLoaded", path())] if r.random() < 0.6])
        elif kind == 4:
            began = r.choice(["%x" % self.time(), "0x%X" % self.time(), "0", "zz", "f" * 16, None, "1" * 20])
            v = [r.choice(self.names), "1", "2", "m", "1", "2", "c", "o", r.choice(["%x" % r.choice(self.pids), "0x%x" % r.choice(self.pids), "", None]),
                 began, self.maybe(path(), 0.7), "mod"]
            self.evtx("Application Error", "1000", [(None, x) for x in v[: r.choice([12, 12, 12, 10, 1, 0])]])
        elif kind == 5:
            if r.random() < 0.5:
                self.evtx("Microsoft-Windows-TaskScheduler", "129", [("TaskName", "\\t"), ("Path", self.text()), ("ProcessID", pid())])
            else:
                self.evtx("Microsoft-Windows-TaskScheduler", "200", [("TaskName", "\\t"), ("ActionName", self.text()), ("EnginePID", pid())])
        elif kind in (6, 7):
            # a Prefetch file has up to eight runs, and its list of files only on the first event
            name, where = r.choice(self.names), r.choice(self.dirs)
            exe = name.upper().encode("utf-16-le")[:58].decode("utf-16-le", "replace")
            files = ["\\VOLUME{01d9aabb-1234}" + where.upper() + "\\" + name.upper(), "\\VOLUME{01d9aabb-1234}\\WINDOWS\\SYSTEM32\\NTDLL.DLL"]
            if r.random() < 0.3:
                files.append("\\DEVICE\\HARDDISKVOLUME3" + r.choice(self.dirs).upper() + "\\" + name.upper())
            if r.random() < 0.1:
                files = []
            h, n = "0x%08X" % r.choice([1, 2]), r.randint(1, 9)
            # the file, and now and then a copy of it from a snapshot
            files_of = [("pf-%d-%d" % (len(self.events), i), "in/%d/%d.pf" % (i, len(self.events))) for i in range(r.choice([1, 1, 2]))]
            for slot in range(r.randint(1, 8)):
                b = {"kind": "run", "executable": exe, "prefetch_hash": h, "run_count": n, "run_slot": slot}
                if slot == 0:
                    b["loaded_files"] = [{"path": f, "file_reference": None} for f in files]
                before = len(self.events)
                self.add("prefetch", b)
                e = self.events[before][0]
                del self.events[before:]
                for src in files_of:
                    if r.random() < 0.95:
                        self.events.append((e, src))
        elif kind == 8:
            name = self.text()
            b = {"event_type": "userassist_entry", "hive_file_name": r.choice(["\\??\\C:\\Users\\Ann\\ntuser.dat", "s and Settings\\joe\\NTUSER.DAT", "", None, "\\x\\UsrClass.dat"]),
                 "parsed": {"guid": "{G}", "name": name, "run_count": r.choice([0, 1, 5])}}
            if r.random() < 0.3:
                b["parsed"]["name_with_known_folder_path"] = r.choice(["%windir%\\system32\\cmd.exe", "\\x.exe", "%LOCALAPPDATA%\\a.exe", "%UserProfile%\\a.exe"])
            self.add("registry_hive", b, key="registry")
        elif kind == 9:
            self.add("registry_hive", {"event_type": "bam_entry", "parsed": {"sid": user(), "path": self.text()}}, key="registry")
        elif kind == 10:
            if r.random() < 0.5:
                b = {"event_type": "amcache_file", "parsed": {"path": path(), "sha1": self.maybe(r.choice(["AB", "ab", "cd"]) * 20)}}
            else:
                b = {"event_type": "appcompatcache_entry", "parsed": {"path": self.text(), "file_modification_time": {"status": "valid", "value": r.choice([utc(BASE), utc(BASE + 1), None])}}}
            self.add("registry_hive", b, key="registry")
        elif kind == 11:
            self.add("pca", {"kind": r.choice(["app_launch", "app_launch", "general"]), "path": path()})
        elif kind in (12, 13):
            app = r.choice(["!!%s!2020/01/01:00:00:00!1!" % r.choice(self.names), "!!", "%s [netsvcs] [BITS]" % path(), "%s [1].exe" % path(), self.text(),
                            "%s!x!y.exe" % (FULL % "9.0.0.0"), "SysInt [x]"])
            self.add("srum", {"kind": r.choice(["app_resource_usage", "network_usage", "app_timeline", "vfu"]), "event": r.choice(["recorded", "recorded", "EndTime"]),
                              "auto_inc_id": r.randint(1, 5), "app_id_type": r.choice([0, 0, 2, 1]), "app": self.maybe(app), "user_sid": user()})
        elif kind == 14:
            self.add("scheduled_task", {"kind": r.choice(["last_run", "registered"]), "application": self.text(), "parameters": self.maybe("-x y")})
        elif kind == 15:
            p = path()
            if r.random() < 0.5:
                self.add("defender_log", {"kind": "scan_time", "process": r.choice(self.names), "pid": pid(), "text": "t%d" % r.randint(0, 1)})
            else:
                self.add("defender_log", {"kind": "behavior_telemetry", "guid": "{1}", "signature_id": "1", "image_path": p, "pid": pid(),
                                          "process_creation_time": r.choice([None, "bad", utc(self.time()), utc(self.time())[:19] + "Z"])})
        elif kind == 16:
            p = path()
            self.add("powershell_transcript", {"kind": r.choice(["transcript_start", "transcript_end"]), "username": user(), "machine": r.choice(["WS1 (Microsoft Windows NT 10.0)", "WS2", None]),
                                               "host_application": command(p), "process_id": self.maybe(str(r.choice(self.pids)))})
        elif kind == 17:
            self.add("windows_timeline", {"kind": r.choice(["activity_started", "activity_started", "activity_ended"]), "Id": r.choice("ab"),
                                          "ActivityType": r.choice([5, 6, 10]), "application": self.maybe(self.text())})
        elif kind == 18:
            name = r.choice(self.names)
            p = r.choice([path(), "C:\\Windows\\System32\\" + name])
            self.add("etl", {"kind": "kernel_event", "event_name": r.choice(["Process/Start", "Process/Start", "Process/End", "Process/DCStart", "Process/Defunct"]),
                             "fields": [{"name": k, "type": "x", "value": v} for k, v in [
                                 ("UniqueProcessKey", r.choice(["0x1", "0x2"])), ("ProcessId", str(r.choice(self.pids + [0]))), ("UserSID", user()),
                                 ("ImageFileName", name), ("CommandLine", command(p))]]})
        elif kind == 19:
            rec = {"pid": pid(), "name": r.choice(self.names + ["System"])}
            for k, v in [("image_path", path() if r.random() < 0.8 else r.choice(self.linux)), ("command_line", "c%d" % r.randint(0, 40)), ("image_sha256", r.choice("AB") * 64),
                         ("user", r.choice([{"sid": "S-1-5-18"}, {"sid": "S-1", "name": "ann"}, {"uid": 0}])), ("parent", {"pid": 4, "name": "p.exe"}), ("kernel_thread", r.random() < 0.3)]:
                if r.random() < 0.7:
                    rec[k] = v
            self.add("live_data", {"kind": r.choice(["process_started", "process_started", "seen"]), "list": r.choice(["process", "process", "service"]), "host": r.choice([c or "WS1" for c in self.computers]), "record": rec})
        elif kind == 21:
            b = {"event_type": "app_permission_use", "key_path": r.choice(["k1", "k2"]), "value_name": r.choice(["LastUsedTimeStart", "LastUsedTimeStop"]),
                 "hive_file_name": r.choice(["\\??\\C:\\Users\\Ann\\ntuser.dat", "\\x\\SOFTWARE", None]), "parsed": {"capability": "webcam"}}
            b["parsed"][r.choice(["path", "package_family_name"])] = r.choice([path(), FAMILY, "", None])
            self.add("registry_hive", b, key="registry")
        elif kind == 22:
            self.add("windows_app_permissions", {"kind": r.choice(["permission_use_started", "permission_use_stopped", "program_last_observed"]), "capability": r.choice("ab"),
                                                 "path": self.maybe(path(), 0.6), "package_family_name": r.choice([None, FAMILY, "ID 9"]), "user_sid": user(), "sha1": r.choice(["ab" * 20, "AB" * 20, "11" + "0" * 38, None])})
        elif kind == 23:
            app = r.choice([{"file_name": self.maybe(r.choice(self.names)), "sha1": r.choice(["ab" * 20, "11" + "0" * 38, None])}, {"package": FULL % "1.0.0.0" + "!App"}, None])
            self.add("windows_event_transcript", {"event_name": r.choice(["Win32kTraceLogging.AppInteractivitySummary"] * 4 + ["Other"]), "user_sid": user(), "application": app,
                                                  "payload": r.choice(["text", {"data": {"AppSessionId": self.session()}}, {"data": {"AppSessionId": self.session()}}])})
        elif kind == 24:
            p = path()
            target = r.choice([None, {"file_name": p.split("\\")[-1].upper(), "sha1": "cd" * 20}, {"file_name": "other.exe", "sha1": "ef" * 20}, {"package": FULL % "1.0.0.0" + "!App"}])
            self.add("windows_error_report", {"kind": r.choice(["error_report"] * 3 + ["error_report_sent"]), "report_id": r.choice("12"), "app_path": r.choice([p, p, self.text(), None]),
                                              "target": target, "user": user(), "app_session_guid": self.session()})
        elif kind == 25:
            self.add("windows_recall", {"kind": r.choice(["window_event", "window_event", "app_dwell_time", "web_domain_dwell_time"]), "id": r.randint(1, 3), "event": "e",
                                        "app_path": r.choice([path(), self.text(), None]), "app_id": self.text(), "profile": r.choice([{"user": "ann"}, None])})
        elif kind == 20:
            p = r.choice(self.linux)
            b = {"kind": r.choice(["program_executed", "program_executed", "login_session", "sudo_command"]), "serial": r.randint(1, 4), "pid": pid(), "exe": self.maybe(p), "user": user(), "command": self.maybe(command(p))}
            if r.random() < 0.5:
                b["success"] = r.choice(["yes", "no"])
            if r.random() < 0.5:
                b["result"] = r.choice(["success", "failed"])
            self.add("linux_audit", b)
        else:
            p = r.choice(self.linux)
            parsed = r.choice([None, {"action": r.choice(["sudo_command", "cron_command", "pkexec_command", "sudo_denied"]), "user": user(), "target_user": user(), "command": self.maybe(command(p))}])
            if r.random() < 0.5:
                b = {"kind": "x", "host": r.choice(self.computers), "pid": self.maybe("7"), "message": "m%d" % r.randint(0, 2)}
                a = "linux_syslog"
            else:
                a = "systemd_journal"
                b = {"kind": "entry", "boot_id": "b", "monotonic_us": r.randint(1, 3), "xor_hash": "h",
                     "fields": {"_HOSTNAME": r.choice([c or "WS1" for c in self.computers]), "_EXE": self.maybe(p), "_PID": self.maybe(str(r.choice(self.pids)))}}
            if parsed:
                b["parsed"] = parsed
            self.add(a, b)

    def lines(self):
        for _ in range(self.records):
            self.one()
        out = []
        for i, (e, (sid, rel)) in enumerate(self.events):
            t = e["time"].get("filetime")
            o = {"forensicat_schema": "forensicat.timeline.event/1", "time": e["time"],
                 "source": {"source_id": sid, "relative_path": rel, "evidence_instance": "made-up", "artifact": e["artifact"]},
                 "locator": {"file_offset": i}, e["key"]: e["body"]}
            out.append(((t is None, t or 0, rel, i), json.dumps(o, ensure_ascii=False, separators=(",", ":"))))
        return [x for _, x in sorted(out)]


def main():
    root, first, count = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
    for seed in range(first, first + count):
        d = os.path.join(root, str(seed))
        os.makedirs(d)
        with open(os.path.join(d, "timeline.jsonl"), "w", encoding="utf-8", newline="\n") as fh:
            for x in Maker(seed).lines():
                fh.write(x + "\n")


if __name__ == "__main__":
    main()
