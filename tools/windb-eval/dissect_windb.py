"""Compare Forensicat's User Access Logging, app permission, Notepad and error
report events with those of Fox-IT's dissect.target for the same files (test
tooling only; never run or linked by Forensicat).

usage: python -I tools/windb-eval/dissect_windb.py <forensicat out dir> <input root>
           [--expect expected.json --name NAME]

Each file (for User Access Logging, each server's folder) is put in a made-up
Windows system at the path dissect looks in, and its plugins `ual`, `cam`,
`windowsnotepad` and `wer` read it. Times are compared to the microsecond, all
dissect keeps. Every event on either side is counted in one named category.
"""
import logging
import os
import pathlib
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import Tally, arguments, events  # noqa: E402

from dissect.target import Target  # noqa: E402
from dissect.target.filesystem import VirtualFilesystem  # noqa: E402
from dissect.target.helpers.regutil import RegfHive, VirtualHive, VirtualKey, VirtualValue  # noqa: E402
from dissect.target.plugins.apps.editor.windowsnotepad import WindowsNotepadTab  # noqa: E402
from dissect.target.plugins.os.windows import registry  # noqa: E402
from dissect.target.plugins.os.windows._os import WindowsPlugin  # noqa: E402
from dissect.target.plugins.os.windows.cam import CamPlugin  # noqa: E402
from dissect.target.plugins.os.windows.ual import UalPlugin  # noqa: E402
from dissect.target.plugins.os.windows.wer import WindowsErrorReportingPlugin  # noqa: E402

CAM_KEY = CamPlugin.CAP_DB_REG_PATH.removeprefix("HKLM\\")


SID = "S-1-5-21-1-2-3-1001"


def us(filetime):
    """0 is no time, as in dissect."""
    return filetime // 10 if filetime else None


def dt_us(t):
    if t is None:
        return None
    d = t.replace(tzinfo=None) - type(t)(1601, 1, 1).replace(tzinfo=None)
    return (d.days * 86400 + d.seconds) * 10**6 + d.microseconds


def base_name(path):
    return str(path).replace("\\", "/").rsplit("/", 1)[1]


def text(v):
    return None if v in (None, "") else str(v)


def system(tmp, files, keys=(), user_hive=None):
    """A made-up Windows with these {path in it: file} and registry values."""
    fs = VirtualFilesystem(case_sensitive=False, alt_separator="\\")
    fs.makedirs("windows/system32/config")
    for where, path in files.items():
        fs.map_file(where, path)
    t = Target()
    t.path = pathlib.Path(tmp) / "made-up-system"
    t._os_plugin = WindowsPlugin
    t.filesystems.add(fs)
    t.add_plugin(registry.RegistryPlugin, check_compatible=False)
    hive = VirtualHive()
    hive.map_key("SYSTEM\\ControlSet001", VirtualKey(hive, "SYSTEM\\ControlSet001"))
    for path, name, value in [("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "SystemRoot", "C:\\Windows"), *keys]:
        k = VirtualKey(hive, path)
        k.add_value(name, VirtualValue(hive, name, value))
        hive.map_key(path, k)
    t.registry.add_hive("HKEY_LOCAL_MACHINE", "HKEY_LOCAL_MACHINE", hive, t.fs.path(""))
    if user_hive:
        t.registry.add_hive(SID, f"HKEY_USERS\\{SID}", user_hive, t.fs.path(""))
    t.apply()
    t.fs.mount("c:", fs)
    t.fs.mount("sysvol", fs)
    return t


# --------------------------------------------------------------- the server logs

IDENTITY = {"physical_processor_count": "PhysicalProcessorCount", "cores_per_physical_processor": "CoresPerPhysicalProcessor",
            "logical_processors_per_physical_processor": "LogicalProcessorsPerPhysicalProcessor", "maximum_memory": "MaximumMemory",
            "os_major_version": "OSMajor", "os_minor_version": "OSMinor", "os_build": "OSBuildNumber", "os_platform_id": "OSPlatformId",
            "service_pack_major_version": "ServicePackMajor", "service_pack_minor_version": "ServicePackMinor", "os_suite_mask": "OSSuiteMask",
            "os_product_type": "OSProductType", "os_current_time_zone": "OSCurrentTimeZone", "os_daylight_in_effect": "OSDaylightInEffect",
            "system_manufacturer": "SystemManufacturer", "system_product_name": "SystemProductName", "system_sm_bios_uuid": "SystemSMBIOSUUID",
            "system_serial_number": "SystemSerialNumber", "system_dns_hostname": "SystemDNSHostName", "system_domain_name": "SystemDomainName",
            "os_serial_number": "OSSerialNumber", "os_country_code": "OSCountryCode", "os_last_boot_up_time": "OSLastBootUpTime"}


def bare_guid(v):
    return str(v or "").strip("{}").lower()


def ual(t, tmp, root, folder, rows):
    mine = []
    seen = set()
    for e, b in rows:
        rel, c, k = e["source"]["relative_path"], b["columns"], b["record"]
        # dissect gives one record per row, with all its times
        row = (rel, e["locator"]["table"], e["locator"]["row"])
        if row in seen:
            continue
        seen.add(row)
        base = os.path.basename(rel)
        if k == "client":
            for d in b["days"]:
                mine.append(((base, k, d["date"]), {
                    "first": us(c["InsertDate"]), "last": us(c["LastAccess"]), "address": b["address"], "user": text(b["user"]), "client": text(b["client_name"]),
                    "total": b["total_accesses"], "accesses": d["accesses"], "tenant": bare_guid(c["TenantId"]), "role": bare_guid(b["role_guid"]), "role name": b["role"]}))
            if not b["days"]:
                t.count("UAL: a client without a daily count, which dissect leaves out")
        elif k == "role":
            mine.append(((base, k), {"first": us(c["FirstSeen"]), "last": us(c["LastSeen"]), "role": bare_guid(b["role_guid"]), "role name": b["role"]}))
        elif k == "dns":
            mine.append(((base, k), {"last": us(c["LastSeen"]), "address": c["Address"], "host": c["HostName"]}))
        elif k == "virtual_machine":
            mine.append(((base, k), {"created": us(c["CreationTime"]), "last": us(c["LastSeenActive"]), "vm": bare_guid(c["VmGuid"]),
                                     "bios": bare_guid(c["BIOSGuid"]), "serial": text(c["SerialNumber"])}))
        else:
            mine.append(((base, k), {"created": us(c["CreationTime"]), **{f: text(int(c[g]) if isinstance(c[g], bool) else c[g]) for f, g in IDENTITY.items()}}))
    here = os.path.join(root, folder)
    names = [n for n in os.listdir(here) if n.endswith(".mdb")]
    p = UalPlugin(system(tmp, {f"windows/system32/LogFiles/Sum/{n}": os.path.join(here, n) for n in names}))
    other = []
    for r in p.client_access():
        other.append(((base_name(r.path), "client", r.access_date.date().isoformat()), {
            "first": dt_us(r.insert_date), "last": dt_us(r.last_access_date), "address": str(r.address), "user": text(r.authenticated_user), "client": text(r.client_name),
            "total": r.total_access_count, "accesses": r.access_count, "tenant": bare_guid(r.tenant_id), "role": bare_guid(r.role_guid), "role name": r.role_name}))
    for r in p.role_access():
        other.append(((base_name(r.path), "role"), {"first": dt_us(r.first_seen_date), "last": dt_us(r.last_seen_date), "role": bare_guid(r.role_guid), "role name": r.role_name}))
    for r in p.domains_seen():
        other.append(((base_name(r.path), "dns"), {"last": dt_us(r.last_seen_date), "address": str(r.address), "host": r.resolved_hostname}))
    for r in p.virtual_machines():
        other.append(((base_name(r.path), "virtual_machine"), {"created": dt_us(r.creation_time), "last": dt_us(r.last_seen_active_date), "vm": bare_guid(r.vm_guid),
                                                         "bios": bare_guid(r.bios_guid), "serial": text(r.serial)}))
    for r in p.system_identities():
        other.append(((base_name(r.path), "system_identity"), {"created": dt_us(r.creation_time), **{f: text(getattr(r, f)) for f in IDENTITY}}))
    t.compare("UAL", mine, other, "dissect")


# --------------------------------------------------------------- app permissions

def permissions_database(t, tmp, path, rows):
    mine, seen = [], set()
    for e, b in rows:
        row = (e["locator"]["table"], e["locator"]["rowid"])
        if row in seen:
            continue
        seen.add(row)
        v = {"path": text(b.get("path")), "file id": text(b.get("file_id")), "program id": text(b.get("program_id"))}
        if b["record"] == "usage":
            v |= {"start": us(b["LastUsedTimeStart"]), "stop": us(b["LastUsedTimeStop"]), "capability": b["capability"], "blocked": str(int(b["access_blocked"])),
                  "package": text(b.get("package_family_name")), "access": text(b["access_guid"]), "label": str(b["label"]), "app": text(b["app_name"]),
                  "service": text(b.get("service_name"))}
        elif b["record"] == "program":
            v |= {"seen": us(b["LastObservedTime"])}
        else:
            v |= {"shown": us(b["ShownTime"]), "capability": b["capability"]}
        mine.append(((b["record"],), v))
    where = "ProgramData/Microsoft/Windows/CapabilityAccessManager"
    s = system(tmp, {f"{where}/CapabilityAccessManager.db": path}, [(CAM_KEY, "DatabaseRoot", "C:\\" + where.replace("/", "\\"))])
    other = []
    for r in CamPlugin(s).history():
        kind = r._desc.name.rsplit("/", 1)[1]
        v = {"path": text(getattr(r, "binary_full_path", None)), "file id": text(r.file_id), "program id": text(r.program_id)}
        if kind == "usagehistory":
            v |= {"start": dt_us(r.last_used_time_start), "stop": dt_us(r.last_used_time_stop), "capability": r.capability, "blocked": str(r.access_blocked),
                  "package": text(r.package_family_name), "access": text(r.access_guid), "label": str(r.label), "app": text(r.app_name), "service": text(r.service_name)}
            other.append((("usage",), v))
        elif kind == "identityrelationshiphistory":
            other.append((("program",), v | {"seen": dt_us(r.last_observed_time)}))
        else:
            other.append((("prompt",), v | {"shown": dt_us(r.shown_time), "capability": r.capability}))
    t.compare("app permissions, database", mine, other, "dissect")


def permissions_registry(t, tmp, path, rows):
    mine, seen = [], set()
    for e, b in rows:
        if b["key_path"] in seen:
            continue
        seen.add(b["key_path"])
        p = b["parsed"]
        mine.append(((b["key_path"].rsplit("\\", 1)[1],), {
            "written": us(b["key_last_write"]["filetime"]), "capability": p["capability"], "path": text(p.get("path")),
            "start": us(p["last_used_start"]["filetime"]), "stop": us(p["last_used_stop"]["filetime"])}))
    s = system(tmp, {}, user_hive=RegfHive(pathlib.Path(path)))
    other = []
    for r in CamPlugin(s).registry():
        if r.last_started is None and r.last_stopped is None:
            t.count("app permissions, registry: a permission without a use, no event")
            continue
        other.append(((r.app_name,), {"written": dt_us(r.ts), "capability": r.device, "path": text(r.path), "start": dt_us(r.last_started), "stop": dt_us(r.last_stopped)}))
    t.compare("app permissions, registry", mine, other, "dissect")


# --------------------------------------------------------------- Notepad

def letters(v):
    """Letters removed, in no order: Forensicat puts text deleted letter by
    letter in reading order, dissect in the order it was deleted."""
    return "".join(sorted(v or ""))


def notepad(t, path, e, b):
    if b["kind"] in ("notepad_tab_state", "notepad_window"):
        t.count("Notepad: a tab's state or window file, which dissect does not read")
        return
    mine = {"content": b["content"] or "", "removed": letters("".join(x["text"] for x in b.get("removed_text", []))), "path": b.get("path"),
            "time": us(b.get("file_time_raw")), "sha256": b.get("file_sha256")}
    kind = b["kind"]
    try:
        tab = WindowsNotepadTab(pathlib.Path(path))
    except Exception as x:  # noqa: BLE001
        t.count(f"Notepad: dissect stops with {type(x).__name__}, only Forensicat reads it", path)
        return
    h = tab.tab_header
    saved = bool(tab.is_saved)
    other = {"content": tab.content, "removed": letters(tab.deleted_content), "path": h.filePath if saved else None,
             "time": h.timestamp // 10 if saved else None, "sha256": h.sha256.hex() if saved else None}
    if other["sha256"] == "0" * 64:
        other["sha256"] = None
    if b["content"] and not tab.content and b["selection_start"] == b["selection_end"] == 0:
        # what dissect reads as the text's length is where the selection starts
        t.count("Notepad: the cursor at the start, which dissect takes for no text, only Forensicat has it")
        mine["content"] = ""
    elif b["changes"] and not b["unsaved_flag"] and tab.content == b["content_before_changes"]:
        t.count("Notepad: changes after a flag that says there are none, only Forensicat applies them")
        mine["content"] = tab.content
        mine["removed"] = letters(tab.deleted_content)
    more = "" if not b["changes"] else (", typed after a save" if b["content_before_changes"] else ", all of it typed")
    t.compare("Notepad" + more, [((os.path.basename(path), kind), mine)], [((os.path.basename(path), "notepad_file_tab" if saved else "notepad_unsaved_tab"), other)], "dissect")


# --------------------------------------------------------------- error reports

def error_report(t, tmp, path, e, b):
    where = "ProgramData/Microsoft/Windows/WER/ReportArchive/x/Report.wer"
    r, = WindowsErrorReportingPlugin(system(tmp, {where: path})).wer()
    get = lambda k: text(getattr(r, k, None))  # noqa: E731
    fields = {x["name"]: x["value"] for x in b["fields"]}
    mine = {"time": us(e["time"]["filetime"]), "version": fields.get("Version"), "type": text(b["event_type"]), "consent": text(b.get("consent")), "id": text(b["report_id"]),
            "event": text(b["event_name"]), "app": text(b["app_name"]), "path": text(b["app_path"]),
            "signature": [text(x["value"]) for x in b["signature"]], "dynamic": [text(x["value"]) for x in b.get("dynamic_signature", [])]}
    clean = WindowsErrorReportingPlugin._sanitize_key
    first = {clean(None, x["name"]) for x in b["signature"]}
    for x in list(b.get("dynamic_signature", [])):
        if clean(None, x["name"]) in first:
            t.count("error report: a name given twice, of which dissect keeps the first, only Forensicat has both")
            b["dynamic_signature"].remove(x)
            mine["dynamic"].remove(text(x["value"]))
    other = {"time": dt_us(getattr(r, "ts", None)), "version": get("version"), "type": get("event_type"), "consent": get("consent"), "id": get("report_identifier"),
             "event": get("friendly_event_name"), "app": get("app_name"), "path": get("app_path"),
             "signature": [get(clean(None, x["name"])) for x in b["signature"]], "dynamic": [get(clean(None, x["name"])) for x in b.get("dynamic_signature", [])]}
    t.compare("error report", [((path,), mine)], [((path,), other)], "dissect")


def main():
    logging.disable(logging.CRITICAL)
    (out, root), expect, name = arguments()
    root = os.path.abspath(root)
    t, tmp = Tally(), tempfile.mkdtemp()
    ual_rows, files = {}, {}
    for e in events(out):
        a, rel = e["source"]["artifact"], e["source"]["relative_path"]
        if a == "user_access_logging":
            ual_rows.setdefault(os.path.dirname(rel), []).append((e, e[a]))
        elif a == "windows_app_permissions" or a == "registry_hive" and e["registry"].get("event_type") == "app_permission_use":
            files.setdefault((a, rel), []).append((e, e.get(a) or e["registry"]))
        elif a == "windows_notepad":
            notepad(t, os.path.join(root, rel), e, e[a])
        elif a == "windows_error_report":
            if e[a]["kind"] == "error_report":
                error_report(t, tmp, os.path.join(root, rel), e, e[a])
            else:
                t.count("error report: the time it was sent, which dissect does not turn into a time")
    for folder, rows in sorted(ual_rows.items()):
        ual(t, tmp, root, folder, rows)
    for (a, rel), rows in sorted(files.items()):
        (permissions_registry if a == "registry_hive" else permissions_database)(t, tmp, os.path.join(root, rel), rows)
    t.report(expect, name)


if __name__ == "__main__":
    main()
