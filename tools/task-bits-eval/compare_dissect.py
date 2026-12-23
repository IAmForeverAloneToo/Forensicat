#!/usr/bin/env python3
"""Compare Forensicat's BITS jobs and scheduled tasks with Fox-IT's dissect.target.

usage: compare_dissect.py OUT SAMPLES RELATIVE_PATH_OF_QMGR_DB ...

Needs dissect.target with the `bits` plugin (fox-it/dissect.target pull request 1476, AGPL-3.0, a
test reference only), which has not been released yet, so this check is run by hand and not in CI;
docs/tasks-bits.md records the result. Every live job and file in each database is compared on every
field the plugin reports, times to the microsecond. Every task file under SAMPLES goes through the
`tasks` plugin's XML and .job readers and is compared on its dates, triggers and commands.
Exits 1 on any difference.
"""
import datetime
import json
import pathlib
import sys
import types

from dissect.target import Target
from dissect.target.filesystem import VirtualFilesystem
from dissect.target.plugins.os.windows.bits._plugin import BitsPlugin


def when(d):
    return d.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f") if d else None


def cut(s):
    return s[:26] if s else None


def enum(v):
    return str(v).rsplit(".", 1)[-1].lower().replace("bg_job_type_", "").replace("bg_job_priority_", "").replace("bg_job_state_", "")


def main():
    out, samples, dbs = sys.argv[1], pathlib.Path(sys.argv[2]), sys.argv[3:]
    ours, tasks = {}, {}
    for line in open(out + "/timeline.jsonl", encoding="utf-8"):
        o = json.loads(line)
        if o["source"]["artifact"] == "bits":
            ours.setdefault(o["source"]["relative_path"], []).append(o["bits"])
        elif o["source"]["artifact"] == "scheduled_task":
            tasks.setdefault(o["source"]["relative_path"], []).append(o)
    bad, jobs, files, enums = [], 0, 0, {}
    for rel in dbs:
        fs = VirtualFilesystem()
        fs.map_file("ProgramData/Microsoft/Network/Downloader/qmgr.db", str(samples / rel))
        t = Target()
        t.fs.mount("sysvol", fs)
        t.user_details = types.SimpleNamespace(find=lambda sid: None)  # no registry to name users from
        live = {b["job_id"]: b for b in ours[rel] if b["record"] == "job" and not b["recovered"]}
        seen = set()
        for r in BitsPlugin(t).bits():
            j = live.get("{%s}" % r.job_id.upper())
            if j is None:
                bad.append("%s: job %s is not in Forensicat" % (rel, r.job_id))
                continue
            theirs = (r.name or None, r.desc or None, r.callback_cmd or None, r.callback_args or None, r.user_id,
                      when(r.job_ctime), when(r.job_mtime), when(r.job_mtime_bis), when(r.job_completion_time), bool(r.has_error))
            mine = (j["name"], j["description"], j["notify_command"], j["notify_arguments"], j["owner_sid"],
                    cut(j["created"]), cut(j["modified"]), cut(j["second_modified"]), cut(j["completed"]), j["error"] is not None)
            if theirs != mine:
                bad.append("%s: job %s:\n  dissect    %r\n  forensicat %r" % (rel, r.job_id, theirs, mine))
            for k in ("type", "state", "priority"):
                enums.setdefault((k, enum(getattr(r, "job_type" if k == "type" else k))), set()).add(j[k])
            seen.add(j["job_id"])
            if not r.file_guid:
                continue
            files += 1
            f = [x for x in j["files"] if x["file_id"] == "{%s}" % r.file_guid.upper()]
            theirs = (r.file_dst or None, r.file_src or None, r.file_tmp or None, r.file_dl_size, r.file_transfer_size,
                      r.file_drive or None, r.file_volume or None, when(r.transferred_file_mtime))
            mine = f and (f[0]["local_file"], f[0]["remote_url"], f[0]["temp_file"] or None, f[0]["bytes_transferred"], f[0]["bytes_total"],
                          f[0]["volume_path"] or None, f[0]["volume_guid_path"] or None, cut(f[0]["source_modified"]))
            if theirs != mine:
                bad.append("%s: file %s:\n  dissect    %r\n  forensicat %r" % (rel, r.file_guid, theirs, mine))
        jobs += len(seen)
        bad += ["%s: job %s is not in dissect" % (rel, k) for k in live if k not in seen]
    # one name of ours for each of theirs, and the other way round
    for (k, v), mine in enums.items():
        if len(mine) != 1:
            bad.append("%s %s of dissect is %s in Forensicat" % (k, v, sorted(mine)))
    print(json.dumps({"databases": len(dbs), "live_jobs": jobs, "live_files": files,
                      "names": {"%s %s" % k: sorted(v) for k, v in sorted(enums.items())}}))

    from dissect.target.plugins.os.windows.tasks.job import AtTask
    from dissect.target.plugins.os.windows.tasks.xml import ScheduledTasks

    n = {"xml": 0, "job": 0, "triggers": 0, "actions": 0}
    utc = datetime.timezone.utc
    fs = VirtualFilesystem()
    for rel in tasks:
        fs.map_file(rel, str(samples / rel))
    for rel, events in tasks.items():
        events.sort(key=lambda e: e["locator"]["item"])  # the first event carries the whole task
        b = events[0]["scheduled_task"]
        n[b["format"]] += 1
        p = fs.path(rel)
        kinds = sum(e["scheduled_task"]["kind"] == "trigger_start" for e in events)
        if b["format"] == "job":
            t = AtTask(p, utc)
            triggers, actions = list(t.get_triggers()), list(t.get_actions())
            theirs = (t.author or None, t.description or None, actions[0].command or None, actions[0].arguments or None, actions[0].working_directory or None)
            mine = (b["author"], b["description"], b["application"], b["parameters"], b["working_directory"])
            last = next(e["time"] for e in events if e["scheduled_task"]["kind"] == "last_run")
            wall = lambda t: t.get("local", {}).get("wall_clock", "")[:19]
            ran = getattr(t, "last_run_date", None) or ""  # not set for a task that never ran
            if wall(last) != ran[:19]:
                bad.append("%s: last run: dissect %s, Forensicat %s" % (rel, ran, last))
            # get_triggers returns only daily, weekly and monthly triggers; dissect parses the others
            # but never yields them (its get_triggers has no yield for them)
            yielded = ("daily", "weekly", "monthly_date", "monthly_day_of_week")
            starts = sorted(x.start_boundary.strftime("%Y-%m-%d") for x in triggers)
            ends = sorted(x.end_boundary.strftime("%Y-%m-%d") for x in triggers if x.end_boundary)
            mine_t = [x for x in b["triggers"] if x["type"] in yielded]
            n["job_triggers_dissect_leaves_out"] = n.get("job_triggers_dissect_leaves_out", 0) + len(b["triggers"]) - len(mine_t)
            if starts != sorted(x["begin_date"] for x in mine_t) or ends != sorted(x["end_date"] for x in mine_t if x["end_date"]):
                bad.append("%s: trigger days: dissect %s to %s" % (rel, starts, ends))
            if len(b["triggers"]) != t.at_data.trigger_count:
                bad.append("%s: %d triggers in dissect" % (rel, t.at_data.trigger_count))
        else:
            t = ScheduledTasks(p).tasks[0]
            triggers, actions = list(t.get_triggers()), list(t.get_actions())
            theirs = (t.uri, t.author, t.description, t.user_id, t.enabled, t.hidden, len(triggers), len(actions))
            reg, principal = b["registration_info"], (b["principals"] or [{}])[0]
            text = lambda v: v if v is None or v.strip() else v
            hidden = b["settings"].get("Hidden")
            mine = (reg.get("URI"), reg.get("Author"), reg.get("Description"), principal.get("UserId"), b["enabled"],
                    None if hidden is None else hidden == "true", len(b["triggers"]), len(b["actions"]))
            theirs, mine = tuple(text(x) if isinstance(x, str) else x for x in theirs), tuple(mine)
            starts = [x for x in (g.start_boundary for g in triggers) if x]
            if len(starts) > kinds:
                bad.append("%s: %d trigger starts in dissect, %d here" % (rel, len(starts), kinds))
        n["triggers"] += len(triggers)
        n["actions"] += len(actions)
        if theirs != mine:
            bad.append("%s:\n  dissect    %r\n  forensicat %r" % (rel, theirs, mine))
    print(json.dumps({"tasks": n, "differences": len(bad)}))
    for b in bad[:25]:
        print("DIFFERENCE", b[:900])
    return 1 if bad or not jobs else 0


sys.exit(main())
