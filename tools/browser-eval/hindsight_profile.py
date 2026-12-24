"""Compare Forensicat's events from the browser files of docs/browser-profile.md with Hindsight's for
the same profiles (test tooling only; Hindsight is a reference, never run or linked by Forensicat).

usage: python -I tools/browser-eval/hindsight_profile.py <forensicat out dir> <input root>
           <hindsight python> <hindsight.py> <work dir> [--expect expected.json --name NAME]

Every profile Forensicat read one of these files in is copied under the names a browser uses into
<work dir>/stage/<n>, and Hindsight reads it whole. Every event of either side is then in one named
category. What Hindsight says of History, Cookies, Web Data and places.sqlite is compared by
hindsight_browser.py and left out here."""
import collections
import datetime
import json
import os
import re
import shutil
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "windb-eval"))
from common import Tally, arguments, events  # noqa: E402

DIFF_US = 11644473600 * 1000000
EPOCH = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)
MINE = {"chromium_logins", "chromium_top_sites", "chromium_shortcuts", "chromium_favicons", "chromium_media_history",
        "chromium_action_predictor", "chromium_site_interactions", "chromium_cache", "chromium_preferences",
        "chromium_bookmarks", "chromium_sessions", "firefox_form_history", "firefox_permissions", "firefox_favicons",
        "firefox_logins", "firefox_addons", "firefox_cache", "firefox_session"}
# where a file is below its profile, when it is not in it
BELOW = [("Cache/Cache_Data", r"(data_\d|index|f_[0-9a-f]{6}|[0-9a-f]{16}_[01s]|sqldb\d.*|the-real-index)"),
         ("cache2/entries", r"[0-9A-Z]{40}"), ("Sessions", r"(Session|Tabs)_\d+"),
         ("sessionstore-backups", r"(recovery|previous|upgrade)\..*")]
OTHERS = {"chrome:history:page_visited", "chrome:history:file_downloaded", "chrome:autofill:entry", "chrome:cookie:entry",
          "chrome:sync_data:entry", "firefox:history:page_visited", "firefox:cookie:entry", "firefox:bookmark:entry",
          "firefox:bookmark:folder", "firefox:history:file_downloaded"}

# the times of Preferences that Forensicat puts on the timeline, as Hindsight names them
READ = (r"creation_time |Session event log |profile\.last_engagement_time |browser\.last_clear_browsing_data_time |"
        r"browser\.time_of_last_normal_window_close |download\.last_complete_time |signedin_time ")


def us(s, unit=1):
    if not s:
        return None
    return (datetime.datetime.fromisoformat(s) - EPOCH) // datetime.timedelta(microseconds=1) // unit * unit or None


def profiles(out, root, work):
    """[(folder Hindsight reads, its browser, {file as Forensicat names it})]"""
    found = collections.defaultdict(set)
    for f in json.load(open(os.path.join(out, "manifest.json"), encoding="utf-8"))["files"]:
        rel = f["relative_path"]
        if f.get("artifact") not in MINE and not re.search(r"/(data_\d|f_[0-9a-f]{6})$", rel):
            continue
        folder, name = os.path.split(rel)
        sub = next((b for b, p in BELOW if re.fullmatch(p, name)), "")
        for part in reversed(sub.split("/")) if sub else ():
            if os.path.basename(folder).lower() == part.lower():
                folder = os.path.dirname(folder)
        found[folder].add((rel, os.path.join(sub, name)))
    done = []
    for n, (folder, files) in enumerate(sorted(found.items())):
        d = os.path.join(work, "stage", str(n))
        for rel, to in files:
            os.makedirs(os.path.dirname(os.path.join(d, to)), exist_ok=True)
            for x in ("", "-wal", "-journal"):
                if os.path.exists(os.path.join(root, rel + x)):
                    shutil.copyfile(os.path.join(root, rel + x), os.path.join(d, to + x))
        firefox = any(re.search(r"(\.sqlite|\.json|lz4|entries/[0-9A-Z]{40})$", to) for _, to in files)
        done.append((d, "Firefox" if firefox else "Chrome", {rel for rel, _ in files}, folder))
    return done


def hindsight(py, hs, d, browser, o, tmp):
    r = subprocess.run([py, "-I", hs, "-i", d, "-b", browser, "-o", o, "-f", "jsonl", "-t", "UTC", "-l", o + ".log",
                        "--temp_dir", tmp, "--progress", "none"], capture_output=True, text=True)
    if r.returncode or not os.path.exists(o + ".jsonl"):
        sys.exit(f"hindsight failed on {d}:\n{r.stdout[-2000:]}\n{r.stderr[-2000:]}")
    with open(o + ".jsonl", encoding="utf-8") as f:
        return [json.loads(x) for x in f if x.strip()]


def theirs(e, note):
    """One of Hindsight's rows as [(what, key, values)]"""
    dt, item = e["data_type"], e.get("source_item") or ""
    t = None if e.get("timestamp_desc") == "Not a time" else us(e["datetime"])
    url, val = e.get("url"), e.get("value")
    if dt == "chrome:login_item:entry":
        i = e["interpretation"]
        if val == "<encrypted>":
            return note("logins: Hindsight's second row, for the password")
        kind = ("login_never_save" if "Never save" in i else "login_save_dismissed" if "declined" in i
                else "login_used" if "tried to log in" in i else "login_saved")
        return [("logins", (os.path.basename(item), kind, url, val or "", t), {"count": e.get("usage_count")})]
    if dt == "chrome:bookmark:entry":
        return [("bookmarks", (url, e["name"], e["parent_folder"].replace(" > ", "/"), t), {})]
    if dt == "chrome:bookmark:folder":
        return [("bookmarks", (None, e["name"], e["parent_folder"].replace(" > ", "/"), t), {"modified": int(e.get("date_modified") or 0)})]
    if dt == "chrome:cache:entry":
        return [("cache", (e.get("cache_key"), us(e["response_time"])), {"status": e["http_status"], "url": url})]
    if dt == "chrome:history:media_playback":
        return [("media history", (url, t), {"title": e.get("title") or None, "has_video": e["has_video"], "has_audio": e["has_audio"]})]
    if dt == "chrome:ntp:top_site":
        return [("top sites", (url, e.get("rank")), {"title": e.get("title")})]
    if dt == "chrome:omnibox:prediction":
        return [("action predictor", (url, e["user_text"]), {"hits": e["number_of_hits"], "misses": e["number_of_misses"]})]
    if dt == "chrome:omnibox:shortcut":
        return [("shortcuts", (url, e["text"], t), {"hits": e["number_of_hits"], "contents": e.get("contents"), "description": e.get("description")})]
    if dt == "chrome:site_setting:entry" and item == "DIPS":
        if "popup on" in e["key"]:
            return [("site interactions", (url, val, t), {})]
        return [("site interactions", (url, e["key"], t), {})]
    if dt == "chrome:site_setting:entry":
        m = re.match(r"(\w+) in (.*?)\.profile\.content_settings\.exceptions\.(\w+)\]$", e["key"])
        p = (m[3], m[1]) if m else (e["key"].split(" ")[0], "time")
        return [("site settings", (os.path.basename(item), p[0], url, t), {})]
    if dt == "chrome:session:navigation":
        return [("sessions: pages", (os.path.basename(item), e["session_id"], e["nav_index"], url, t),
                 {"referrer": e.get("referrer_url") or None, "status": e["http_status"], "transition": e["transition_type_raw"], "post": e["has_post_data"]})]
    if dt in ("chrome:session:tab_closed", "chrome:session:closed_tab", "chrome:session:tab_last_active", "chrome:session:closed_window", "chrome:session:window_closed"):
        kind = {"tab_last_active": "tab_active", "closed_window": "window_closed", "closed_tab": "tab_closed"}.get(dt.split(":")[2], dt.split(":")[2])
        return [("sessions: tabs and windows", (os.path.basename(item), kind, e["session_id"], t), {})]
    if dt == "chrome:session:window":
        return note("sessions: Hindsight's summary of a window, whose pages are compared")
    if dt == "chrome:preferences:entry":
        if e.get("source_item") is None:
            return note("preferences: Hindsight's table of settings, without times")
        if re.fullmatch(r"[a-p]{32}", url or ""):
            return [("extensions", (os.path.basename(item), url, t), {})]
        if not re.match(READ, e["key"]):
            return note("preferences: a time of the browser's own housekeeping, which Forensicat leaves out")
        return [("preferences", (os.path.basename(item), t), {})]
    if dt == "chrome:extension:installed":
        return note("extensions: Hindsight's inventory, whose times are compared")
    if dt == "firefox:autofill:entry":
        return [("form history", (e["field_name"], val, t), {"count": e["usage_count"]})]
    if dt == "firefox:site_setting:entry" and item == "permissions.sqlite":
        return [("permissions", (url, e["key"], t), {"value": val.lower().replace("block", "deny")})]
    if dt == "firefox:login_item:entry":
        g = re.search(r"GUID: (\S*?);", e["interpretation"])[1]
        kind = {"timeCreated": "login_saved", "timeLastUsed": "login_used", "timePasswordChanged": "login_password_changed"}[e["interpretation"].split(";")[0]]
        return [("logins", (kind, g, t), {"count": e.get("usage_count"), "url": url})]
    if dt == "firefox:cache:entry":
        return [("cache", (e["cache_key"], t), {"status": (e.get("http_status") or "").strip(), "url": url})]
    if dt == "firefox:extension:installed":
        m = json.loads(e["manifest"])
        return [("extensions", (e["ext_id"], k, m[k] * 1000 or None), {"name": e["name"], "version": e["version"], "active": m["active"]})
                for k in ("installDate", "updateDate") if m[k] or k == "installDate"]
    if dt == "firefox:session:navigation":
        return [("sessions: pages", (e["window_id"], e["session_id"], e["nav_index"], url, t), {"title": e.get("title") or ""})]
    if dt == "firefox:session:closed_tab":
        return [("sessions: closed tabs", (url, t), {"title": e.get("title") or ""})]
    if dt == "firefox:history:page_visited" and item == "favicons.sqlite":
        # it gives the page one of its icons' expiry as a visit
        return [("favicons: pages", (url,), {})]
    if dt == "firefox:preferences:entry":
        return note("Firefox's settings (prefs.js), which have no times and Forensicat does not read")
    if dt == "firefox:session:window":
        return note("sessions: Hindsight's summary of a window, whose pages are compared")
    return note(f"rows of another kind: only Hindsight has them ({dt})")


def mine(a, b, loc, t, rel, note):
    k, r, name = b["kind"], b["record"], os.path.basename(rel)
    if a == "chromium_logins":
        if k in ("login_password_changed", "login_filled_in", "login_received"):
            return note(f"logins: {k}, which Hindsight has no row for")
        c = b.get("dismissal_count") if k == "login_save_dismissed" else b.get("times_used")
        return [("logins", (name, k, b.get("origin_url", b.get("origin_domain")), "" if k == "login_never_save" else b.get("username_value") or "", t), {"count": c})]
    if a == "chromium_bookmarks":
        if k in ("bookmark_used", "bookmark_folder_modified"):
            return note(f"bookmarks: {k}, which Hindsight has no row for")
        return [("bookmarks", (b.get("url"), b["title"], b["folder"], t), {"modified": b["_mod"]} if r == "bookmark_folder" else {})]
    if a == "chromium_cache":
        if k != "cache_response":
            return note(f"cache: {k}, which Hindsight has no row for")
        if "table" in loc:
            return note("cache: the SQL form, which Hindsight does not read")
        if t is None:
            return note("cache: an entry without a response, which Hindsight leaves out")
        return [("cache", (b["cache_key"], t), {"status": b.get("status_line"), "url": b["url"]})]
    if a == "chromium_media_history":
        if r == "media_session":
            return note("media history: a session, which Hindsight joins to the playback")
        return [("media history", (b["url"], t), {"title": b["_title"], "has_video": b["has_video"], "has_audio": b["has_audio"]})]
    if a == "chromium_top_sites":
        return [("top sites", (b["url"], b["url_rank"]), {"title": b["title"]})]
    if a == "chromium_action_predictor":
        return [("action predictor", (b["url"], b["user_text"]), {"hits": b["number_of_hits"], "misses": b["number_of_misses"]})]
    if a == "chromium_shortcuts":
        return [("shortcuts", (b["url"], b["text"], t), {"hits": b["number_of_hits"], "contents": b.get("contents"), "description": b.get("description")})]
    if a == "chromium_site_interactions":
        if r == "popup":
            return [("site interactions", (b["opener_site"], b["popup_site"], t), {})]
        return [("site interactions", (b["site"], b["_field"], t), {})]
    if a == "chromium_preferences":
        if r == "site_setting":
            p, pattern = re.fullmatch(r"profile\.content_settings\.exceptions\.(\w+)\[(.*)\]", loc["json_path"]).groups()
            if k == "site_permission_used":
                return note("site settings: last_used, which Hindsight has no row for")
            return [("site settings", (name, p, pattern, t), {})]
        if r == "extension":
            if name == "Preferences":
                return note("extensions: in Preferences, where Hindsight does not look")
            if loc["json_path"].startswith("extensions.opsettings."):
                return note("extensions: in Opera's own list, which Hindsight does not read")
            if t is None:
                return note("extensions: one without a time, which Hindsight has no row for")
            if k == "extension_updated" and b["_other"].get("extension_installed") == t:
                return note("extensions: last updated when it was installed, for which Hindsight has one row")
            return [("extensions", (name, b["extension_id"], t), {})]
        if t is None:
            return note("preferences: a profile whose file has no creation time, which Hindsight has no row for")
        if b.get("setting", "").count(".") > 1:
            return note("preferences: a setting deeper than Hindsight looks")
        return [("preferences", (name, t), {})]
    if a == "chromium_sessions":
        if r == "page":
            return [("sessions: pages", (name, b["tab_id"], b["history_index"], b["url"], t),
                     {"referrer": b.get("referrer"), "status": b.get("status"), "transition": b["transition"], "post": b.get("has_post_data")})]
        return [("sessions: tabs and windows", (name, k, b.get("tab_id", b.get("window_id")), t), {})]
    if a == "chromium_favicons":
        return note("favicons: Hindsight reads Firefox's only")
    if a == "firefox_form_history":
        if k != "form_text_first_used":
            return note(f"form history: {k}, which Hindsight has no row for")
        return [("form history", (b["fieldname"], b["value"], t), {"count": b["timesUsed"]})]
    if a == "firefox_permissions":
        if r == "site_use":
            return note("permissions: a site's last use, which Hindsight has no row for")
        return [("permissions", (b.get("origin", b.get("host")), b["type"], t), {"value": b.get("permission_name") or ""})]
    if a == "firefox_favicons":
        if r == "icon_without_page":
            return note("favicons: an icon of no page, which Hindsight has no row for")
        if all(u.startswith("fake-favicon-uri:") for u in b["icon_urls"]):
            return note("favicons: a page whose icon only has a made-up address, which Hindsight leaves out")
        return [("favicons: pages", (b["page_url"],), {})]
    if a == "firefox_logins":
        if name == "logins.db":
            return note("logins: logins.db, which Hindsight does not read")
        if k != "login_saved" and t == b["_other"].get("login_saved"):
            return note(f"logins: {k} at the time it was saved, for which Hindsight has one row")
        return [("logins", (k, b["guid"], t), {"count": b["timesUsed"], "url": b["origin"]})]
    if a == "firefox_addons":
        key = "installDate" if k == "extension_installed" else "updateDate"
        return [("extensions", (b["extension_id"], key, t), {"name": b.get("extension_name") or b["extension_id"], "version": b["version"], "active": b["active"]})]
    if a == "firefox_cache":
        if k != "cache_entry_fetched":
            return note(f"cache: {k}, compared with Plaso")
        return [("cache", (b["cache_key"], t), {"status": (b.get("status_line") or "").strip(), "url": b["url"]})]
    if a == "firefox_session":
        return [("firefox session", (name, k), b)]
    raise SystemExit(f"no rule for {a}")


def main():
    (out, root, py, hs, work), expect, name = arguments()
    root, work = os.path.abspath(root), os.path.abspath(work)
    os.makedirs(os.path.join(work, "out"))
    tally = Tally()

    def note(c):
        tally.count(c)
        return []

    per = collections.defaultdict(list)
    for v in events(out):
        if v["source"]["artifact"] in MINE:
            per[v["source"]["relative_path"]].append(v)
    for n, (d, browser, files, folder) in enumerate(profiles(out, root, work)):
        left, right = collections.defaultdict(list), collections.defaultdict(list)
        vs = [v for rel in files for v in per.pop(rel, [])]
        # what Hindsight carries on another row
        modified = {(v["source"]["relative_path"], v["locator"]["json_path"]): v for v in vs if v[v["source"]["artifact"]]["kind"] == "bookmark_folder_modified"}
        titles = {v["time"].get("filetime"): v["chromium_media_history"]["title"] for v in vs
                  if v["source"]["artifact"] == "chromium_media_history" and v["chromium_media_history"]["record"] == "media_session"}
        # every time of the record an event belongs to
        other = collections.defaultdict(dict)

        def record(v):
            return v["source"]["relative_path"], json.dumps({k: x for k, x in v["locator"].items() if k != "item"}, sort_keys=True)

        for v in vs:
            ft = v["time"].get("filetime")
            other[record(v)][v[v["source"]["artifact"]]["kind"]] = None if ft is None else ft // 10 - DIFF_US
        for v in vs:
            a, ft = v["source"]["artifact"], v["time"].get("filetime")
            b, t = dict(v[a]), None if ft is None else ft // 10 - DIFF_US
            if a == "chromium_bookmarks" and b["record"] == "bookmark_folder":
                m = modified.get((v["source"]["relative_path"], v["locator"]["json_path"]))
                b["_mod"] = m["time"]["filetime"] // 10 if m else 0
            b["_title"], b["_field"], b["_other"] = titles.get(ft), v["time"]["field"], other[record(v)]
            for what, key, values in mine(a, b, v["locator"], t, v["source"]["relative_path"], note):
                left[what].append((key, values))
        for e in hindsight(py, hs, d, browser, os.path.join(work, "out", str(n)), os.path.join(work, "tmp")):
            if e["data_type"] in OTHERS and e.get("source_item") != "favicons.sqlite":
                continue
            for what, key, values in theirs(e, note):
                right[what].append((key, values))
        if browser == "Firefox":
            firefox_sessions(left, right, note)
        elif right["sessions: pages"]:
            # Hindsight has a row for every time a page was written, Forensicat one for the last
            seen = set()
            keep = []
            for key, values in reversed(right["sessions: pages"]):
                if key in seen:
                    note("sessions: a page written again, the same page and time in Hindsight's rows")
                else:
                    seen.add(key)
                    keep.append((key, values))
            right["sessions: pages"] = keep
        for what in sorted(set(left) | set(right)):
            tally.compare(what, left[what], right[what], "Hindsight")
    if per:
        sys.exit(f"events of files in no profile: {sorted(per)}")
    tally.report(expect, name)


def firefox_sessions(left, right, note):
    """Hindsight joins the session files of a profile and names each page once, with the time its tab
    was last used: every one of its rows must be in one of the files as Forensicat reads them."""
    have = [(k, b) for (_, k), b in left.pop("firefox session", [])]
    pages = {(b.get("url"), b.get("title") or "") for _, b in have}
    for what in ("sessions: pages", "sessions: closed tabs"):
        for key, values in right.pop(what, []):
            url = key[3] if what == "sessions: pages" else key[0]
            ok = (url, values["title"]) in pages
            note(f"{what}: Hindsight's row is among Forensicat's" if ok else f"{what}: only Hindsight has it")
    for k, _ in have:
        note(f"sessions: {k}, in each file it is in")


main()
