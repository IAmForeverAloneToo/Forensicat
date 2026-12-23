"""Compare Forensicat's SRUM events with Plaso's esedb/srum plugin for the same
databases (test tooling only; Plaso is a reference, never run or linked by Forensicat).

usage: python -I tools/srum-eval/plaso_srum.py <forensicat out dir> <plaso json_line> <input root>
           [--expect expected.json]

<plaso json_line> is `psort -a -o json_line` output of `log2timeline --parsers
esedb/srum` over <input root>, the directory Forensicat read.

Plaso reads three SRUM tables (network data usage, application resource usage,
network connectivity) and writes one event per row at its TimeStamp ("Recorded
Time"), plus one at ConnectStartTime ("Last Connection Time") for
connectivity. Each Plaso event is joined to the Forensicat event of the same file,
table, AutoIncId (Plaso's `identifier`) and time meaning; a database Forensicat
excluded as a byte-identical copy is joined through the file Forensicat read
instead. For every pair the time and every value both tools carry are
compared. Every event on either side is counted: a joined pair under
"joined, every value equal" or "value differs", an unjoined one under "plaso
only" or "Forensicat only". Further categories count how a joined pair was reached
or compared (through an excluded copy, the time rounding, a NULL IdBlob), so
one event can be in several. With --expect the counts must equal the
recorded ones.
"""
import collections
import json
import os
import sys

DIFF_US = 11644473600 * 1000000  # 1601 to 1970 in microseconds

# Plaso (data_type, timestamp_desc) -> (Forensicat kind, Forensicat event)
KIND = {
    ("windows:srum:network_usage", "Recorded Time"): ("network_usage", "recorded"),
    ("windows:srum:application_usage", "Recorded Time"): ("app_resource_usage", "recorded"),
    ("windows:srum:network_connectivity", "Recorded Time"): ("network_connectivity", "recorded"),
    ("windows:srum:network_connectivity", "Last Connection Time"): ("network_connectivity", "ConnectStartTime"),
}
FORENSICAT_KINDS = {"network_usage", "app_resource_usage", "network_connectivity"}

# Plaso attribute -> Forensicat column (srum.columns)
COLUMNS = {
    "bytes_received": "BytesRecvd",
    "bytes_sent": "BytesSent",
    "interface_luid": "InterfaceLuid",
    "l2_profile_flags": "L2ProfileFlags",
    "l2_profile_identifier": "L2ProfileId",
    "connected_time": "ConnectedTime",
    "background_bytes_read": "BackgroundBytesRead",
    "background_bytes_written": "BackgroundBytesWritten",
    "background_context_switches": "BackgroundContextSwitches",
    "background_cycle_time": "BackgroundCycleTime",
    "background_number_for_flushes": "BackgroundNumberOfFlushes",
    "background_number_for_read_operations": "BackgroundNumReadOperations",
    "background_number_for_write_operations": "BackgroundNumWriteOperations",
    "face_time": "FaceTime",
    "foreground_bytes_read": "ForegroundBytesRead",
    "foreground_bytes_written": "ForegroundBytesWritten",
    "foreground_context_switches": "ForegroundContextSwitches",
    "foreground_cycle_time": "ForegroundCycleTime",
    "foreground_number_for_flushes": "ForegroundNumberOfFlushes",
    "foreground_number_for_read_operations": "ForegroundNumReadOperations",
    "foreground_number_for_write_operations": "ForegroundNumWriteOperations",
}


def main(argv):
    out, plaso_path, root = argv[1], argv[2], os.path.realpath(argv[3])
    expect = argv[argv.index("--expect") + 1] if "--expect" in argv else None
    manifest = json.load(open(os.path.join(out, "manifest.json")))
    # a copy Forensicat excluded -> the file it read
    via = {}
    for f in manifest["files"]:
        r = f["reason"]
        if f["disposition"] == "excluded" and r.startswith("byte-identical copy of "):
            via[f["relative_path"]] = r[len("byte-identical copy of "):].split(" (same SHA-256)")[0]
    forensicat = {}
    forensicat_seen = collections.Counter()
    for line in open(os.path.join(out, "timeline.jsonl"), encoding="utf-8"):
        v = json.loads(line)
        if v["source"]["artifact"] != "srum":
            continue
        s = v["srum"]
        if s["kind"] not in FORENSICAT_KINDS:
            continue
        key = (v["source"]["relative_path"], s["table"], s["auto_inc_id"], s["event"])
        if key in forensicat:
            raise SystemExit(f"two Forensicat events for {key}")
        forensicat[key] = v
    cats = collections.Counter()
    problems = []
    max_us = 0
    for line in open(plaso_path, encoding="utf-8"):
        p = json.loads(line)
        k = KIND.get((p["data_type"], p["timestamp_desc"]))
        if k is None:
            cats["plaso: event of another kind"] += 1
            continue
        rel = os.path.relpath(p["pathspec"]["location"], root).replace(os.sep, "/")
        read = via.get(rel, rel)
        table = {
            "network_usage": "{973F5D5C-1D90-4944-BE8E-24B94231A174}",
            "app_resource_usage": "{D10CA2FE-6FCF-4F6D-848E-B2E99266FA89}",
            "network_connectivity": "{DD6636C4-8929-4683-974E-22C046A43763}",
        }[k[0]]
        key = (read, table, p.get("identifier"), k[1])
        v = forensicat.get(key)
        if v is None:
            cats["plaso only"] += 1
            problems.append(f"Plaso event with no Forensicat event: {key}")
            continue
        forensicat_seen[key] += 1
        if read != rel:
            cats["joined through the copy Forensicat read (Forensicat excluded this byte-identical copy)"] += 1
        s = v["srum"]
        bad = []
        # time
        dt = p["date_time"]
        forensicat_us = (v["time"]["filetime"] // 10 - DIFF_US) if v["time"]["filetime"] is not None else None
        if k[1] == "recorded":
            if dt.get("__class_name__") != "OLEAutomationDate" or dt.get("timestamp") != s["recorded"]["ole_date"]:
                bad.append(f"OLE date {dt} vs {s['recorded']['ole_date']}")
            d = None if forensicat_us is None else forensicat_us - p["timestamp"]
            if d == 0:
                cats["recorded time: same microsecond"] += 1
            elif d is not None and abs(d) < 1000:
                cats["recorded time: Forensicat rounds the same OLE date to the millisecond (.NET), Plaso to the microsecond"] += 1
                max_us = max(max_us, abs(d))
            else:
                bad.append(f"time {forensicat_us} vs {p['timestamp']}")
        else:
            if dt.get("__class_name__") != "Filetime" or dt.get("timestamp") != v["time"]["filetime"]:
                bad.append(f"FILETIME {dt} vs {v['time']['filetime']}")
            else:
                cats["ConnectStartTime: same FILETIME"] += 1
        # application and user: Plaso maps through SruDbIdMapTable or keeps the number
        for attr, wid, wval in (("application", "app_id", "app"), ("user_identifier", "user_id", "user_sid")):
            pv = p.get(attr)
            if isinstance(pv, str):
                if pv != s[wval]:
                    bad.append(f"{attr} {pv!r} vs {s[wval]!r}")
            elif pv == s[wid] and s[wval] is None:
                cats[f"{attr}: Plaso keeps the number, the SruDbIdMapTable entry has no IdBlob (Forensicat: {wval} null)"] += 1
            else:
                bad.append(f"{attr} {pv!r} vs {s[wid]!r}/{s[wval]!r}")
        for pa, col in COLUMNS.items():
            if pa in p or col in s["columns"]:
                if col in s["columns"] and pa not in p and s["columns"][col] is None:
                    continue
                if p.get(pa) != s["columns"].get(col):
                    bad.append(f"{pa} {p.get(pa)!r} vs {col} {s['columns'].get(col)!r}")
        if bad:
            cats["value differs"] += 1
            problems.append(f"{key}: " + "; ".join(bad))
        else:
            cats["joined, every value equal"] += 1
    for key in forensicat:
        if forensicat_seen[key] == 0:
            cats["Forensicat only"] += 1
            problems.append(f"Forensicat event with no Plaso event: {key}")
    cats["Forensicat events of the three tables Plaso reads"] = len(forensicat)
    result = {"categories": dict(sorted(cats.items())), "max_rounding_us": max_us}
    print(json.dumps(result, indent=1))
    for p in problems[:50]:
        print("PROBLEM", p, file=sys.stderr)
    ok = not problems
    if expect:
        want = json.load(open(expect))
        if want != result:
            print(f"counts differ from {expect}", file=sys.stderr)
            ok = False
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
