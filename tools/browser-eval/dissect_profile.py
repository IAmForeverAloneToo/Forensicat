"""Compare Forensicat's saved logins and Firefox add-ons with those of Fox-IT's dissect.target for the same
files (test tooling only; never run or linked by Forensicat).

usage: python -I tools/browser-eval/dissect_profile.py <forensicat out dir> <input root>
           [--expect expected.json --name NAME]

Each file is put in the Chrome or Firefox profile of a made-up Windows system, and dissect's plugins
read it. Times are compared to the microsecond, all dissect keeps. Every event on either side is
counted in one named category."""
import collections
import logging
import os
import pathlib
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "windb-eval"))
from common import Tally, arguments, events  # noqa: E402

from dissect.target import Target  # noqa: E402
from dissect.target.filesystem import VirtualFilesystem  # noqa: E402
from dissect.target.helpers.regutil import VirtualHive, VirtualKey, VirtualValue  # noqa: E402
from dissect.target.plugins.apps.browser.chrome import ChromePlugin  # noqa: E402
from dissect.target.plugins.apps.browser.firefox import FirefoxPlugin  # noqa: E402
from dissect.target.plugins.os.windows import registry  # noqa: E402
from dissect.target.plugins.os.windows._os import WindowsPlugin  # noqa: E402

CHROME = "Users/made/AppData/Local/Google/Chrome/User Data/Default/"
FIREFOX = "Users/made/AppData/Roaming/Mozilla/Firefox/Profiles/a.default/"
NT = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion"


def system(tmp, where, path):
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
    for key, name, value in [(NT, "SystemRoot", "C:\\Windows"),
                             (NT + "\\ProfileList\\S-1-5-21-1-2-3-1001", "ProfileImagePath", "C:\\Users\\made")]:
        k = VirtualKey(hive, key)
        k.add_value(name, VirtualValue(hive, name, value))
        hive.map_key(key, k)
    t.registry.add_hive("HKEY_LOCAL_MACHINE", "HKEY_LOCAL_MACHINE", hive, t.fs.path(""))
    t.apply()
    t.fs.mount("c:", fs)
    t.fs.mount("sysvol", fs)
    return t


def us(t):
    """Microseconds since 1601. 1601 itself is a stored 0: no time, and for Firefox so is 1970."""
    if t is None:
        return None
    d = t.replace(tzinfo=None) - type(t)(1601, 1, 1).replace(tzinfo=None)
    v = (d.days * 86400 + d.seconds) * 10**6 + d.microseconds
    return None if v in (0, 11644473600 * 10**6) else v


def main():
    logging.disable(logging.CRITICAL)
    (out, root), expect, name = arguments()
    tally = Tally()
    files = collections.defaultdict(list)
    for v in events(out):
        a, rel = v["source"]["artifact"], v["source"]["relative_path"]
        base = os.path.basename(rel)
        if a in ("chromium_logins", "firefox_addons"):
            files[rel, a].append(v)
        elif a == "firefox_logins":
            tally.count(f"{base}: a login, for which dissect needs the profile's key; compared with Hindsight")
        elif a == "chromium_preferences" and v[a]["record"] == "extension":
            # dissect 3.25.1 stops with a TypeError at the first time, which a browser writes as text
            tally.count("extensions: in Chromium's Preferences, at which dissect stops; compared with Hindsight")
    with tempfile.TemporaryDirectory() as tmp:
        for (rel, a), vs in sorted(files.items()):
            chrome = a.startswith("chromium")
            t = system(tmp, (CHROME if chrome else FIREFOX) + os.path.basename(rel), os.path.join(root, rel))
            t.add_plugin(ChromePlugin if chrome else FirefoxPlugin, check_compatible=False)
            left, right = [], []
            for v in vs:
                b, ft = v[a], v["time"].get("filetime")
                when = None if ft is None else ft // 10
                if a == "chromium_logins":
                    if b["record"] != "login":
                        tally.count(f"logins: {b['record']}, which dissect does not read")
                        continue
                    left.append(((v["locator"]["rowid"], b["kind"].replace("never_save", "saved"), when), {"url": b["origin_url"], "user": b.get("username_value") or ""}))
                else:
                    kind = b["kind"]
                    if when is None:
                        kind = "extension_installed"
                    left.append(((b["extension_id"], kind, when), {"name": b.get("extension_name") or None, "version": b.get("version")}))
            source = (t.chrome if chrome else t.firefox)
            if a == "chromium_logins":
                for r in source.passwords():
                    for kind, x in (("login_saved", r.ts_created), ("login_used", r.ts_last_used), ("login_password_changed", r.ts_last_changed)):
                        if us(x) is not None:
                            right.append(((r.id, kind, us(x)), {"url": str(r.url), "user": r.decrypted_username or ""}))
            else:
                for r in source.extensions():
                    i, u = us(r.ts_install), us(r.ts_update)
                    rest = {"name": r.name or None, "version": r.version}
                    if i is not None or u is None:
                        right.append(((r.extension_id, "extension_installed", i), rest))
                    if u is not None:
                        right.append(((r.extension_id, "extension_updated", u), rest))
            tally.compare("logins" if a == "chromium_logins" else "extensions", left, right, "dissect")
    tally.report(expect, name)


main()
