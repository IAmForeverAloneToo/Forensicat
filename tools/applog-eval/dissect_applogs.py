"""Compare Forensicat's Defender, AnyDesk and TeamViewer events with those of
Fox-IT's dissect.target for the same files (test tooling only; never run or
linked by Forensicat).

usage: python -I tools/applog-eval/dissect_applogs.py <forensicat out dir> <input root>
           [--expect expected.json --name NAME]

Every Defender support log, AnyDesk trace, AnyDesk file transfer list,
TeamViewer log and TeamViewer incoming list Forensicat read is put, one at a
time, in a made-up Windows system at the path dissect looks in, and its
plugins `defender.mplog`, `anydesk.logs`, `anydesk.filetransfer`,
`teamviewer.logs` and `teamviewer.incoming` read it. That system has no time
zone, so dissect gives a local time as if it were UTC: it is compared with
Forensicat's wall clock.

Events are joined per file on kind and values. dissect knows fourteen kinds of
Defender entry; Forensicat's others are counted, not compared. Every event
on either side is counted in one named category; one with "different" or
"only" in its name fails the check unless --expect explains it, and with
--expect the counts must be the recorded ones.
"""
import collections
import json
import logging
import os
import pathlib
import re
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from plaso_applogs import report  # noqa: E402

from flow.record.fieldtypes import command  # noqa: E402

from dissect.target import Target  # noqa: E402
from dissect.target.filesystem import VirtualFilesystem  # noqa: E402
from dissect.target.helpers.regutil import VirtualHive, VirtualKey  # noqa: E402
from dissect.target.plugins.apps.remoteaccess.anydesk import AnydeskPlugin  # noqa: E402
from dissect.target.plugins.apps.remoteaccess.teamviewer import TeamViewerPlugin  # noqa: E402
from dissect.target.plugins.os.windows import registry  # noqa: E402
from dissect.target.plugins.os.windows._os import WindowsPlugin  # noqa: E402
from dissect.target.plugins.os.windows.defender._plugin import MicrosoftDefenderPlugin  # noqa: E402

PLUGINS = {"defender": MicrosoftDefenderPlugin, "anydesk": AnydeskPlugin, "teamviewer": TeamViewerPlugin}

FILTER = {"process": "process", "status": "status", "state": "state", "scan_request": "scan_request", "file_id": "file_id",
          "reason": "reason", "io_status_block_for_new_file": "io_status_block", "desired_access": "desired_access",
          "file_attributes": "file_attributes", "scan_attributes": "scan_attributes", "access_state_flags": "access_state_flags",
          "backing_file_info": "backing_file_info"}
# dissect record -> (Forensicat kind, {dissect field: Forensicat field})
MPLOG = {
    "processimage": ("scan_time", {"process_image_name": "process", "pid": "pid", "total_time": "total_time_ms", "count": "count",
                                   "max_time": "max_time_ms", "max_time_file": "max_time_file", "estimated_impact": "estimated_impact_percent"}),
    "minfiluss": ("scan_unsuccessful", {"path": "path", **FILTER}),
    "blockedfile": ("file_blocked", {"blocked_file": "path", **FILTER}),
    "bmtelemetry": ("behavior_telemetry", {"guid": "guid", "signature_id": "signature_id", "sigsha": "sigsha", "process_id": "pid",
                                           "session_id": "session_id"}),
    "ems": ("memory_scan", {"process": "process", "pid": "pid", "sigseq": "sigseq", "send_memory_scan_report": "send_memory_scan_report",
                            "source_id": "source"}),
    "originalfilename": ("original_file_name", {"original_file_name": "original_name", "full_path": "path", "hr": "result"}),
    "exclusion": ("exclusion", {"full_path_with_drive_letter": "path", "full_path_with_device_path": "device_path"}),
    "lowfi": ("command_line_lowfi", {"lowfi": "command_line"}),
    "threat": ("command_line_threat", {"threat": "command_line"}),
    "detectionadd": ("detection_added", {}),
    "detectionevent": ("detection", {}),
    "resourcescan": ("resource_scan", {"scan_id": "scan_id", "scan_source": "scan_source", "result_count": "result_count"}),
    "threataction": ("threat_actions", {}),
    "rtp_log": ("protection_counters", {}),
}


def text(v):
    """A value as both tools can agree on: dissect's path type turns every
    slash into one backslash, and its command type splits the first word off."""
    if isinstance(v, command):
        v = " ".join([str(v.executable), *v.args])
    v = re.sub(r"\s+", " ", "" if v is None else str(v)).strip()
    return re.sub(r"[\\/]+", r"\\", v)


def theirs_value(kind, field, v):
    """dissect keeps the full stop after a file's name and the # before a
    request's number, which belong to the sentence."""
    if kind in ("scan_unsuccessful", "file_blocked"):
        if field in ("path", "blocked_file"):
            return text(v).removesuffix(".")
        if field == "scan_request":
            return text(v).removeprefix("#")
    return text(v)


def paths(items):
    return sorted(text(r.get("path")) for r in items or [])


def ours_extra(kind, b):
    """Values that dissect keeps as one piece of text or as a list."""
    if kind == "detection_added":
        return [text(b["text"].split(" ", 1)[1])]
    if kind == "detection":
        return [text(b["threat"]), *paths(b["resources"])]
    if kind == "resource_scan":
        # dissect keeps the last of the resources that were scanned
        return [[text(x.get("path")) for x in b.get("scanned", [])[-1:]], sorted(text(x["threat"]) for x in b.get("found", []) if "threat" in x),
                sorted(p for x in b.get("found", []) for p in paths(x.get("resources")))]
    if kind == "threat_actions":
        return [sorted(text(x["threat"]) for x in b["threats"])]
    if kind == "protection_counters":
        return [sorted(map(text, b[k])) for k in ("process_exclusions", "path_exclusions", "extension_exclusions")]
    return []


def theirs_extra(kind, r):
    if kind == "detection_added":
        return [text(r.detection)]
    if kind == "detection":
        return [text("HackTool:" + r.threat_type), text(r.command)]
    if kind == "resource_scan":
        return [[text(r.resource_path)], sorted(map(text, r.threats)), sorted(map(text, r.resources))]
    if kind == "threat_actions":
        return [sorted(map(text, r.threats))]
    if kind == "protection_counters":
        return [sorted(map(text, x)) for x in (r.process_exclusions, r.path_exclusions, r.ext_exclusions)]
    return []


def wall(e):
    t = e["time"]
    w = (t.get("local") or {}).get("wall_clock") or (t["value"] or "").rstrip("Z")
    return (w + "000")[:23] if w else None


def stamp(ts):
    return ts.replace(tzinfo=None).isoformat(timespec="milliseconds")[:23] if ts else None


def run(tmp, where, path, plugin, function):
    fs = VirtualFilesystem(case_sensitive=False, alt_separator="\\")
    fs.makedirs("windows/system32/config")
    fs.map_file(where, path)
    t = Target()
    t.path = pathlib.Path(tmp) / "made-up-system"
    t._os_plugin = WindowsPlugin
    t.filesystems.add(fs)
    t.add_plugin(registry.RegistryPlugin, check_compatible=False)
    hive = VirtualHive()
    hive.map_key("SYSTEM\\ControlSet001", VirtualKey(hive, "SYSTEM\\ControlSet001"))
    t.registry.add_hive("HKEY_LOCAL_MACHINE", "HKEY_LOCAL_MACHINE", hive, t.fs.path(""))
    t.apply()
    t.fs.mount("c:", fs)
    # its own check wants an event log or a quarantine too
    t.add_plugin(PLUGINS[plugin], check_compatible=False)
    return list(getattr(getattr(t, plugin), function)())


def main():
    logging.disable(logging.CRITICAL)
    args = sys.argv[1:]
    expect = name = None
    if "--expect" in args:
        i = args.index("--expect")
        expect, name = args[i + 1], args[i + 3]
        args = args[:i]
    out, root = args
    counts, examples = collections.Counter(), {}

    def count(cat, *ex):
        counts[cat] += 1
        examples.setdefault(cat, ex)

    files = collections.defaultdict(list)
    for line in open(f"{out}/timeline.jsonl", encoding="utf-8"):
        e = json.loads(line)
        files[e["source"]["relative_path"]].append(e)
    tmp = tempfile.mkdtemp()
    for rel, events in sorted(files.items()):
        a = events[0]["source"]["artifact"]
        path = os.path.join(os.path.abspath(root), rel)
        base = os.path.basename(rel)
        rows = [(e, e[a]) for e in events]
        mine, other = [], []
        if a == "defender_log" and base.startswith("MPLog-"):
            what = "defender"
            by_kind = {v[0]: (k, v[1]) for k, v in MPLOG.items()}
            for e, b in rows:
                if b["kind"] not in by_kind:
                    count(f"defender: a kind dissect does not know, {b['kind']}")
                    continue
                m = by_kind[b["kind"]][1]
                mine.append((b["kind"], wall(e), [text(b.get(f)) for f in m.values()] + ours_extra(b["kind"], b)))
            for r in run(tmp, f"ProgramData/Microsoft/Windows Defender/Support/{base}", path, "defender", "mplog"):
                kind, m = MPLOG[r._desc.name.rsplit("/", 1)[1]]
                ts = r.ts
                other.append((kind, stamp(ts), [theirs_value(kind, f, getattr(r, f)) for f in m] + theirs_extra(kind, r)))
        elif a == "anydesk_log" and base.endswith(".trace"):
            what = "anydesk trace"
            mine = [("line", wall(e), [text(b["level"]), text(b["message"])]) for e, b in rows]
            for r in run(tmp, "ProgramData/AnyDesk/ad.trace", path, "anydesk", "logs"):
                m = re.match(r"(\S+) \S+ (?:\d+ \d+ (?:\d+ )?)?(?:\S+ )?-(.*)", r.message)
                other.append(("line", stamp(r.ts), [text(m[1]), text(m[2])] if m else [r.message]))
        elif a == "anydesk_log" and base == "file_transfer_trace.txt":
            what = "anydesk file transfers"
            mine = [("transfer", wall(e), [text(b["file"]), text(b["text"])]) for e, b in rows]
            other = [("transfer", stamp(r.ts), [text(r.filename), text(r.message.removesuffix("\\x0a"))])
                     for r in run(tmp, "ProgramData/AnyDesk/file_transfer_trace.txt", path, "anydesk", "filetransfer")]
        elif a == "teamviewer_log" and base.lower() == "connections_incoming.txt":
            what = "teamviewer incoming"
            keys = ("partner_id", "partner_name", "user", "connection_type", "connection_id")
            mine = [(b["kind"], wall(e), [text(b.get(k)) for k in keys]) for e, b in rows]
            for r in run(tmp, "Program Files/TeamViewer/connections_incoming.txt", path, "teamviewer", "incoming"):
                v = [text(x) for x in (r.remote_id, r.name, r.user, r.connection_type, r.connection_id)]
                other += [("session_started", stamp(r.ts), v), ("session_ended", stamp(r.end), v)]
        elif a == "teamviewer_log" and base.lower().endswith(".log"):
            what = "teamviewer log"
            mine = [("line", wall(e), [text((b.get("message") or "").split("\n")[0])]) for e, b in rows]
            offset = re.compile(r"^\d+ +\d+ +[A-Z]?\d\S* +")
            for r in run(tmp, "Program Files/TeamViewer/TeamViewer15_Logfile.log", path, "teamviewer", "logs"):
                other.append(("line", stamp(r.ts), [text(offset.sub("", r.message))]))
        else:
            for _ in events:
                count(f"{a}: file dissect has no reader for ({base})")
            continue
        compare(what, rel, mine, other, count)
    report(counts, examples, expect, name)


def compare(what, rel, mine, other, count):
    theirs = collections.defaultdict(list)
    for k, t, v in other:
        theirs[k, repr(v)].append((t, v))
    left = []
    for k, t, v in mine:
        c = theirs.get((k, repr(v)))
        hit = c and next((x for x in c if x[0] in (t, None)), None)
        if hit:
            c.remove(hit)
            count(f"{what}: {k} same" if k != "line" else f"{what}: same line")
        else:
            left.append((k, t, v))
    rest = [(k[0], t, v) for k, c in theirs.items() for t, v in c]
    for k, t, v in left:
        same_values = next((x for x in rest if x[0] == k and x[2] == v), None)
        same_time = next((x for x in rest if x[0] == k and x[1] == t), None)
        x = same_values or same_time
        if x:
            rest.remove(x)
            count(f"{what}: {k} time different" if same_values else f"{what}: {k} values different", rel, (t, v), x[1:])
        else:
            count(f"{what}: {k} only Forensicat has", rel, t, v)
    for k, t, v in rest:
        count(f"{what}: {k} only dissect has", rel, t, v)


if __name__ == "__main__":
    main()
