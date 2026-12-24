"""Compare Forensicat's User Access Logging and EventTranscript events with
Plaso's for the same files (test tooling only; Plaso is a reference, never run
or linked by Forensicat).

usage: python3 -I tools/windb-eval/plaso_windb.py <forensicat out dir> <input root> <plaso json_line>...
           [--expect expected.json --name NAME]

Each <plaso json_line> is `psort -a -o json_line` of a log2timeline run with the
parsers esedb/user_access_logging and sqlite/windows_eventtranscript, one run
per folder: Plaso keeps the role names of the first SystemIdentity.mdb it reads
and gives them to every later server, so one run over all the folders would
depend on the order they come in.

Events are joined per file (a system identity per folder, because Plaso names
the database it was reading then) and compared on the time to 100 ns and every
value Plaso keeps. Every event on either side is counted in one named category.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import Tally, arguments, events  # noqa: E402

UAL = {  # Plaso's data type and description -> Forensicat's event
    ("clients", "First Access Time"): "client_first_access",
    ("clients", "Last Access Time"): "client_last_access",
    ("role_access", "First Seen Time"): "role_first_seen",
    ("role_access", "Last Seen Time"): "role_last_seen",
    ("dns", "Last Seen Time"): "dns_last_seen",
    ("virtual_machines", "Creation Time"): "virtual_machine_created",
    ("virtual_machines", "Last Active Time"): "virtual_machine_last_active",
    ("system_identity", "Creation Time"): "system_identity_recorded",
}


def low(v):
    return v.lower() if isinstance(v, str) else v


def ual_ours(e):
    b = e["user_access_logging"]
    c, k = b["columns"], b["record"]
    if k == "client":
        v = {"user": b["user"], "client": b["client_name"], "address": b["address"], "role": low(b["role_guid"]),
             "role name": b["role"], "tenant": low(c["TenantId"]), "accesses": b["total_accesses"]}
    elif k == "role":
        v = {"role": low(b["role_guid"]), "role name": b["role"]}
    elif k == "dns":
        v = {"host": c["HostName"], "address": c["Address"]}
    elif k == "system_identity":
        v = {"build": c["OSBuildNumber"], "host": c["SystemDNSHostName"], "domain": c["SystemDomainName"]}
    else:
        v = {"vm": low(c["VmGuid"]), "bios": low(c["BIOSGuid"]), "serial": c["SerialNumber"]}
    return {"time": e["time"]["filetime"], **v}


def ual_theirs(kind, p):
    g = p.get
    role = None if g("role_name") == "Unknown" else g("role_name")  # Plaso's word for no name
    if kind == "clients":
        v = {"user": g("authenticated_username"), "client": g("client_name"), "address": g("source_ip_address"), "role": g("role_identifier"),
             "role name": role, "tenant": g("tenant_identifier"), "accesses": g("total_accesses")}
    elif kind == "role_access":
        v = {"role": g("role_identifier"), "role name": role}
    elif kind == "dns":
        v = {"host": g("hostname"), "address": g("ip_address")}
    elif kind == "system_identity":
        v = {"build": g("operating_system_build"), "host": g("system_dns_hostname"), "domain": g("system_domain_name")}
    else:
        v = {"vm": g("vm_identifier"), "bios": g("bios_identifier"), "serial": g("serial_number")}
    return {"time": p["date_time"]["timestamp"], **v}


def transcript_ours(e):
    b = e["windows_event_transcript"]
    p, name = b["payload"], b["event_name"]
    d = p["data"]
    app = {}
    if name == "Microsoft.Windows.Inventory.Core.InventoryApplicationAdd":
        app = {"application": d["Name"], "version": d["Version"], "folder": d["RootDirPath"]}
    elif name == "Win32kTraceLogging.AppInteractivitySummary":
        app = {"application": None, "version": d["AppVersion"], "folder": None}
    return {"time": e["time"]["filetime"], "sid": b["user_sid"], "hash": b["event_name_hash"], "keywords": b["event_keywords"],
            "binary": b["logging_binary"], "friendly": b["logging_binary_friendly_name"], "core": b["is_core"],
            "size": b["compressed_payload_size"], "group": b["provider_group_id"], "producer": b["producer_id"],
            "payload": [p["ver"], p["name"], p["iKey"]], **(app or {"application": None, "version": None, "folder": None})}


def transcript_theirs(p):
    g = p.get
    return {"time": p["date_time"]["timestamp"], "sid": g("user_identifier"), "hash": g("event_name_hash"), "keywords": g("event_keywords"),
            "binary": g("logging_binary_name"), "friendly": g("friendly_logging_binary_name"), "core": g("is_core"),
            "size": g("compressed_payload_size"), "group": g("provider_group_identifier"), "producer": g("producer_identifier"),
            "payload": [g("version"), g("name"), g("ikey")], "application": g("application_name"), "version": g("application_version"),
            "folder": g("application_root_directory")}


def main():
    (out, root, *plaso), expect, name = arguments()
    root = os.path.abspath(root)
    t = Tally()
    theirs = {"UAL": [], "EventTranscript": []}
    read = set()
    for path in plaso:
        for line in open(path, encoding="utf-8"):
            p = json.loads(line)
            kind = p["data_type"]
            rel = os.path.relpath(p["display_name"].split(":", 1)[1], root)
            if kind.startswith("windows:user_access_logging:"):
                k = kind.rsplit(":", 1)[1]
                event = UAL[k, p["timestamp_desc"]]
                read.add(os.path.dirname(rel))
                x = ((os.path.dirname(rel) if k == "system_identity" else rel, event), ual_theirs(k, p))
                # each of Plaso's workers gives the server's identities once, so their number depends on how many ran
                if k != "system_identity" or x not in theirs["UAL"]:
                    theirs["UAL"].append(x)
            elif kind == "windows:diagnosis:eventtranscript":
                theirs["EventTranscript"].append(((rel, p["event_name"]), transcript_theirs(p)))
    mine = {"UAL": [], "EventTranscript": []}
    for e in events(out):
        a, rel = e["source"]["artifact"], e["source"]["relative_path"]
        if a == "user_access_logging":
            event, folder = e[a]["event"], os.path.dirname(rel)
            if event == "system_boot":
                t.count("UAL: the machine's last start, which Plaso does not read")
            elif folder not in read:
                t.count(f"UAL: a folder Plaso finds nothing in ({folder})")
            else:
                mine["UAL"].append(((folder if event == "system_identity_recorded" else rel, event), ual_ours(e)))
        elif a == "windows_event_transcript":
            mine["EventTranscript"].append(((rel, e[a]["event_name"]), transcript_ours(e)))
    for what in mine:
        t.compare(what, mine[what], theirs[what], "Plaso")
    t.report(expect, name)


if __name__ == "__main__":
    main()
