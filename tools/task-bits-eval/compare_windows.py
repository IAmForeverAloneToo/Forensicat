#!/usr/bin/env python3
"""Compare Forensicat's scheduled tasks and BITS jobs with what Windows reports for them.

usage: compare_windows.py OUT TRUTH_DIR [--min-tasks N] [--min-jobs N]

OUT is Forensicat's output for OUT_DIR/input of make_windows_data.ps1, TRUTH_DIR its OUT_DIR/truth.

Tasks: the XML the Task Scheduler service gives for every task has its registration date, author,
commands, accounts and each trigger's start and end; Get-ScheduledTaskInfo gives the last and next
run times as Windows works them out, which settles whether a time in the file is local. A task the
service knows and that has no file is counted, and so is a file that no task in the registry belongs to. An author kept in the file as a reference to a text in a
program file (`$(@program,-number)`) is counted too, because Windows shows the text.
BITS: Get-BitsTransfer gives every job's state, owner, times and files, bitsadmin the program it runs.
Get-BitsTransfer is read again once BITS was stopped, its database copied, and BITS started; that
listing is the one compared, and what differs from the one before is printed.

Windows changes some of its own tasks at any time (its licensing service moves SvcRestartTask, for
one), so a file can be ahead of the service's copy or behind it. Each task's XML is therefore read
before and after the files are copied, and one of the two has to match. If neither does, Forensicat has
to agree with the file as Python reads it; that is printed, counted (`file_and_service_differ`) and
allowed for three tasks at most, none of them made here.

A task or job Windows lists and Forensicat does not, or the reverse, is a difference. Exits 1 on
any difference, or when fewer tasks or jobs than asked for were compared.
"""
import datetime
import json
import pathlib
import re
import sys
import xml.etree.ElementTree as ET

sys.stdout.reconfigure(encoding="utf-8")  # a job here is named in Japanese
NS = "{http://schemas.microsoft.com/windows/2004/02/mit/task}"
STATES = {"Queued": "queued", "Connecting": "connecting", "Transferring": "transferring", "Suspended": "suspended",
          "Error": "error", "TransientError": "transient_error", "Transferred": "transferred",
          "Acknowledged": "acknowledged", "Cancelled": "cancelled"}
TYPES = {"Download": "download", "Upload": "upload", "UploadReply": "upload_reply"}
PRIORITIES = {"Foreground": "foreground", "High": "high", "Normal": "normal", "Low": "low"}
TICKS = 10**7
SIDS = {"SYSTEM": "S-1-5-18", "LOCAL SERVICE": "S-1-5-19", "LOCALSERVICE": "S-1-5-19", "NETWORK SERVICE": "S-1-5-20",
        "NETWORKSERVICE": "S-1-5-20", "INTERACTIVE": "S-1-5-4", "AUTHENTICATED USERS": "S-1-5-11",
        "ADMINISTRATORS": "S-1-5-32-544", "USERS": "S-1-5-32-545"}


def say(ticks):
    if ticks is None:
        return "none"
    return (datetime.datetime(1601, 1, 1) + datetime.timedelta(microseconds=ticks // 10)).isoformat() + "Z"


def moment(raw):
    """A time as written, comparable: FILETIME ticks when it has a zone, else the text. The
    service gives a time with a zone in the machine's own zone, in whole seconds; the file keeps what
    was registered."""
    m = re.fullmatch(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d+))?(?:(Z)|([+-])(\d\d):(\d\d))", raw or "")
    if not m:
        return raw
    d = datetime.datetime.strptime(m[1], "%Y-%m-%dT%H:%M:%S") - datetime.datetime(1601, 1, 1)
    off = 0 if m[3] else (1 if m[4] == "+" else -1) * (int(m[5]) * 60 + int(m[6])) * 60
    return (d.days * 86400 + d.seconds - off) * TICKS


def account(a, sids):
    """An account as its SID: the file and the service may each give the name or the SID."""
    return sids.get(a) or SIDS.get((a or "").upper().removeprefix("NT AUTHORITY\\").removeprefix("BUILTIN\\"), a)


def text(e, path):
    x = e.find("/".join(NS + p for p in path.split("/")))
    return x.text.strip() if x is not None and x.text else None


def command(a):
    kind = a.tag.rsplit("}", 1)[-1]
    if kind == "Exec":
        return " ".join(x for x in (text(a, "Command"), text(a, "Arguments")) if x)
    if kind == "ComHandler":
        return " ".join(x for x in ("COM handler", text(a, "ClassId"), text(a, "Data")) if x)
    return None


def parse(xml):
    return ET.fromstring(re.sub(r"^\s*<\?xml[^>]*\?>", "", xml))


def facts(x, sids):
    """What is compared of a task, from its XML."""
    times = [("registered", moment(text(x, "RegistrationInfo/Date")))]
    trig = x.find(NS + "Triggers")
    for tr in trig if trig is not None else []:
        for kind, el in (("trigger_start", "StartBoundary"), ("trigger_end", "EndBoundary")):
            if text(tr, el):
                times.append((kind, moment(text(tr, el))))
    acts = x.find(NS + "Actions")
    return {
        "times": times, "author": text(x, "RegistrationInfo/Author"),
        "commands": [c for c in map(command, acts if acts is not None else []) if c is not None],
        "accounts": [account(text(p, "UserId") or text(p, "GroupId"), sids) for p in x.iter(NS + "Principal")],
        "enabled": (text(x, "Settings/Enabled") or "true").lower() in ("true", "1"),
    }


def unlike(theirs, ours):
    return {k: (v, ours[k]) for k, v in theirs.items() if v != ours[k]}


def tasks(events, truth, registry, source, bad):
    ours = {}
    for o in events:
        if o["scheduled_task"]["format"] == "xml":
            rel = o["source"]["relative_path"]
            ours.setdefault("/" + rel.split("System32/Tasks/", 1)[1].lower(), []).append(o)
    done = {"tasks": 0, "times": 0, "next_run_times": 0, "tasks_without_xml": 0,
            "only_in_the_registry": 0, "authors_kept_as_a_reference": 0, "file_and_service_differ": 0}
    for t in truth:
        key = t["path"].replace("\\", "/").lower()  # the service and the disk differ in letter case
        got = ours.pop(key, None)
        if got is None:
            if t["on_disk"]:
                bad.append("%s: Windows has a file for it, Forensicat has no event" % t["path"])
            else:
                done["only_in_the_registry"] += 1
            continue
        if not t["xml"]:
            done["tasks_without_xml"] += 1
            print("no XML for %s: %s" % (t["path"], t["xml_error"]))
            continue
        done["tasks"] += 1
        got.sort(key=lambda o: o["locator"]["item"])
        b = got[0]["scheduled_task"]
        have = {
            "times": [(o["scheduled_task"]["kind"], moment((o["time"].get("raw") or "").strip() or None)) for o in got],
            "author": b["author"], "commands": b["commands"],
            "accounts": [account(a, t["sids"]) for a in b["run_as"]], "enabled": b["enabled"],
        }
        done["times"] += len(have["times"])
        # what the service held before the files were copied, and after if that had changed
        apart = [unlike(facts(parse(v), t["sids"]), have) for v in (t["xml"], t.get("xml_after")) if v]
        if any("author" in d and str(have["author"]).startswith("$(@") for d in apart):
            done["authors_kept_as_a_reference"] += 1
            for d in apart:
                d.pop("author", None)
        if all(apart):
            # The file itself may say something else than the service: Windows changes some of its own
            # tasks at any time. Then Forensicat has to agree with the file, read here by Python.
            file = ET.fromstring((source / got[0]["source"]["relative_path"]).read_bytes())
            if t["path"].startswith("\\Forensicat\\") or unlike(facts(file, t["sids"]), have):
                bad += ["%s: %s: Windows %r, Forensicat %r" % (t["path"], k, *v) for k, v in apart[0].items()]
            else:
                done["file_and_service_differ"] += 1
                print("%s: the file and the service differ; the service's copy %s while the files were copied; (service, file): %r" % (
                    t["path"], "changed" if t.get("xml_after") else "did not change", apart))
        if t["path"].startswith("\\Forensicat\\Next run"):
            done["next_run_times"] += 1
            h = [o["time"].get("filetime") for o in got if o["scheduled_task"]["kind"] == "trigger_start"]
            if h != [t["next_run"]]:
                bad.append("%s: Windows will run it at %s, Forensicat has %s" % (t["path"], say(t["next_run"]), list(map(say, h))))
    if done["file_and_service_differ"] > 3:
        bad.append("%d files differ from the service: too many to be tasks Windows was changing" % done["file_and_service_differ"])
    known = {k.replace("\\", "/").lower() for k in registry}
    done["files_of_no_task"] = len(set(ours) - known)
    for k in ours:
        if k in known:
            bad.append("%s: Forensicat has it, Windows does not list it" % k)
        else:
            print("a file of no task: %s" % k)
    return done


def job_files(events, truth, bad):
    by = {t["path"]: t for t in truth}
    seen = {}
    for o in events:
        if o["scheduled_task"]["format"] == "job":
            seen.setdefault(o["source"]["relative_path"].rsplit("/", 1)[1][:-4], []).append(o)
    for name, got in sorted(seen.items()):
        t = by.get("\\" + name)
        if t is None:
            bad.append("%s.job: Windows lists no such task" % name)
            continue
        for o in got:
            k, w = o["scheduled_task"]["kind"], o["time"]
            print(".job %s %s: %s %s; Windows' last run %s, next run %s" % (
                name, k, w["status"], w["value"] or w.get("raw"), say(t["last_run"]), say(t["next_run"])))
            if k == "last_run" and w["status"] == "valid" and abs(w["filetime"] - (t["last_run"] or 0)) >= TICKS:
                bad.append("%s.job: last run %s, Windows says %s" % (name, w["value"], say(t["last_run"])))
    return len(seen)


def bits(events, truth, admin, bad):
    jobs, deleted = {}, set()
    for o in events:
        b = o["bits"]
        if b["record"] == "job":
            if b["recovered"]:
                deleted.add(b["job_id"])
            else:
                jobs[b["job_id"]] = b
    # BITS reads its own file when it starts, so the listing after the restart is what the file says.
    # It does not save every change at once: one it had not saved is in the listing before only.
    before = {w["job_id"]: w for w in truth["before"]}
    for w in truth["after"]:
        b = jobs.pop(w["job_id"], None)
        if b is None:
            bad.append("job %s: Windows lists it, Forensicat does not" % w["job_id"])
            continue
        was = before.pop(w["job_id"], None)
        if was is None:
            bad.append("job %s: listed after the restart only" % w["job_id"])
        for k in was or {}:
            if was[k] != w[k]:
                print("job %s: %s was %r before BITS stopped and is %r after" % (w["job_id"], k, was[k], w[k]))
        if b["accessed"] != b["modified"]:
            last = exact(b["accessed"])
            since = {k: round((last - v) / TICKS, 2) for k, v in truth["steps"].items()}
            print("job %s (%s): accessed, seconds after each step: %s" % (w["job_id"], b["state"], since))
            if not truth["steps"]["bitsadmin"] <= last <= truth["steps"]["stopped"]:
                bad.append("job %s: accessed %s is not between the bitsadmin listing and the stop" % (w["job_id"], b["accessed"]))
        elif b["state"] == "transferred":
            bad.append("job %s: finished and listed, but its access time did not move" % w["job_id"])

        err = (b["error"] or {}).get("code")
        pairs = [
            ("name", w["name"], b["name"]), ("description", w["description"] or None, b["description"] or None),
            ("type", TYPES[w["type"]], b["type"]), ("state", STATES[w["state"]], b["state"]),
            ("priority", PRIORITIES[w["priority"]], b["priority"]), ("owner", w["owner"], b["owner_sid"]),
            ("created", w["created"], filetime(b["created"])), ("modified", w["modified"], filetime(b["modified"])),
            ("completed", w["completed"], filetime(b["completed"])),
            ("retry interval", w["retry_interval"], b["retry_delay_seconds"]),
            ("retry timeout", w["retry_timeout"], b["no_progress_timeout_seconds"]),
            ("transient errors", w["transient_errors"], b["transient_error_count"]),
            ("files", [(f["remote"], f["local"].lower()) for f in w["files"]],
             [(f["remote_url"], f["local_file"].lower()) for f in b["files"]]),
        ]
        if w["state"] in ("Error", "TransientError"):
            pairs.append(("error", w["error_code"], err and "0x%08X" % int(str(err), 0)))
        for name, a, h in pairs:
            if a != h:
                if name in ("created", "modified", "completed"):
                    a, h = say(a), say(h)
                bad.append("job %s (%s): %s: Windows %r, Forensicat %r" % (w["job_id"], w["name"], name, a, h))
        block = admin.get(w["job_id"], "")
        m = re.search(r"NOTIFICATION COMMAND LINE: (.*)", block)
        cmd = m[1].strip() if m else None
        cmd = None if cmd in (None, "none", "") else cmd
        ours = " ".join(x for x in (b["notify_command"], b["notify_arguments"]) if x) or None
        if (cmd or "").replace("'", "").split() != (ours or "").replace("'", "").split():
            bad.append("job %s: notify command: bitsadmin %r, Forensicat %r" % (w["job_id"], cmd, ours))
    bad += ["job %s: gone after the restart" % k for k in before]
    bad += ["job %s (%s): Forensicat reads it as live, Windows does not list it" % (k, b["name"]) for k, b in jobs.items()]
    if truth["cancelled"] in jobs:
        bad.append("the cancelled job is read as live")
    print("the cancelled job %s recovered" % ("is" if truth["cancelled"] in deleted else "is not"))
    return len(truth["after"])


def exact(s):
    """FILETIME of a time as Forensicat writes it."""
    d = datetime.datetime.strptime(s[:19], "%Y-%m-%dT%H:%M:%S") - datetime.datetime(1601, 1, 1)
    return (d.days * 86400 + d.seconds) * TICKS + int(s[20:27])


def filetime(s):
    """The same cut to the millisecond, as Get-BitsTransfer gives it."""
    return None if s is None else exact(s) // 10**4 * 10**4


def main():
    args, need = sys.argv[1:], {"--min-tasks": 1, "--min-jobs": 1}
    for k in need:
        if k in args:
            i = args.index(k)
            need[k] = int(args[i + 1])
            del args[i:i + 2]
    out, truth = map(pathlib.Path, args)
    read = lambda p: json.loads(p.read_text(encoding="utf-8-sig"))
    task_events, bits_events = [], []
    for line in open(out / "timeline.jsonl", encoding="utf-8"):
        if '"artifact":"scheduled_task"' in line:
            task_events.append(json.loads(line))
        elif '"artifact":"bits"' in line:
            bits_events.append(json.loads(line))
    bad = []
    t = read(truth / "tasks.json")
    done = tasks(task_events, t, read(truth / "registry.json"), truth.parent / "input", bad)
    done["job_files"] = job_files(task_events, t, bad)
    admin = {}
    for part in re.split(r"(?=^GUID: )", (truth / "bitsadmin.txt").read_text(encoding="utf-8-sig"), flags=re.M):
        m = re.match(r"GUID: (\{[0-9A-Fa-f-]+\})", part)
        if m:
            admin[m[1].upper()] = part
    done["bitsadmin_blocks"] = len(admin)
    done["bits_jobs"] = bits(bits_events, read(truth / "bits.json"), admin, bad)
    print(json.dumps({**done, "differences": len(bad)}))
    for b in bad[:300]:
        print("DIFFERENCE", b[:600])
    if len(bad) > 300:
        print("%d more differences are not shown" % (len(bad) - 300))
    if done["tasks"] < need["--min-tasks"] or done["bits_jobs"] < need["--min-jobs"]:
        print("fewer tasks or jobs compared than asked for: %s" % need)
        return 1
    return 1 if bad else 0


sys.exit(main())
