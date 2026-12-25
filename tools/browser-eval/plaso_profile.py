"""Compare Forensicat's events from Chromium's Preferences and disk cache and Firefox's cache with
Plaso's chrome_preferences, chrome_cache and firefox_cache2 parsers (test tooling only).

usage: plaso_profile.py <forensicat out dir> <input root> <plaso.jsonl> [--expect expected.json --name NAME]

<plaso.jsonl> is what psort -a -o json_line wrote. Every event of either side is in one category."""
import collections
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "windb-eval"))
from common import Tally, arguments, events  # noqa: E402

DIFF_US = 11644473600 * 1000000


def main():
    (out, root, plaso), expect, name = arguments()
    root = os.path.abspath(root) + "/"
    tally = Tally()
    left, right = collections.defaultdict(list), collections.defaultdict(list)
    with open(plaso, encoding="utf-8") as f:
        for line in f:
            p = json.loads(line)
            rel = p["display_name"].split(root, 1)[1]
            kind, t = p["data_type"], p["timestamp"]
            if rel.endswith("/_CACHE_001_"):
                tally.count("Firefox's cache before version 32, which Forensicat says it does not read")
            elif kind == "chrome:cache:entry":
                right["cache"].append(((rel, p["original_url"], t), {}))
            elif kind == "firefox:cache:record":
                what = {"Last Visited Time": "cache_entry_fetched", "Content Modification Time": "cache_entry_modified", "Expiration Time": "cache_entry_expires"}[p["timestamp_desc"]]
                right["cache2"].append(((rel, what, p["url"], t),
                                        {"fetched": p["fetch_count"], "method": p.get("request_method"), "status": p.get("response_code"), "frecency": p.get("frequency")}))
            elif kind == "chrome:preferences:extension_installation":
                right["extensions"].append(((rel, p["extension_identifier"], t), {"name": p.get("extension_name"), "path": p.get("path")}))
            elif kind == "chrome:preferences:content_settings:exceptions":
                right["site settings"].append(((rel, p["permission"], p.get("primary_url") or "", p.get("secondary_url") or "*", t), {}))
            else:
                right["browser events"].append(((rel, p["message_body"], t), {}))
    said = {"extensions.autoupdate.last_check": "Chrome extensions autoupdater last run",
            "extensions.autoupdate.next_check": "Chrome extensions autoupdater next run",
            "browser.last_clear_browsing_data_time": "Chrome history was cleared by user"}
    # Plaso reads a file that has both of these at its top (chrome_preferences.py, _REQUIRED_KEYS)
    seen = {}

    def read(rel):
        if rel not in seen:
            top = json.load(open(root + rel, encoding="utf-8"))
            seen[rel] = "browser" in top and "extensions" in top
        return seen[rel]

    for v in events(out):
        a, rel, ft = v["source"]["artifact"], v["source"]["relative_path"], v["time"].get("filetime")
        b, t = v[a], None if ft is None else ft // 10 - DIFF_US
        k = b.get("kind")
        if a == "chromium_cache":
            if k == "cache_entry_created":
                # Plaso reads the first 160 bytes of a key, those in the entry's first block
                left["cache"].append(((rel, b["cache_key"][:160], t), {}))
            else:
                tally.count(f"cache: {k}, which Plaso does not read")
        elif a == "firefox_cache":
            left["cache2"].append(((rel, k, b["cache_key"], t), {"fetched": b["times_fetched"], "method": b.get("method"), "status": b.get("status_line"), "frecency": b.get("frecency")}))
        elif a == "chromium_preferences":
            if not read(rel):
                tally.count("preferences: a file Plaso's parser does not take, without a browser or extensions part")
            elif b["record"] == "extension" and v["time"]["field"] == "extension install_time" and t is not None:
                left["extensions"].append(((rel, b["extension_id"], t), {"name": b.get("extension_name"), "path": b.get("path")}))
            elif k == "site_permission_used":
                left["site settings"].append(((rel, b["permission"], b["site"], b.get("inside_site", "*"), t), {}))
            elif b["record"] == "browser_event" and b["setting"] in said:
                left["browser events"].append(((rel, said[b["setting"]], t), {}))
            else:
                tally.count(f"preferences: {k}, which Plaso does not read")
    for what in sorted(set(left) | set(right)):
        tally.compare(what, left[what], right[what], "Plaso")
    tally.report(expect, name)


main()
