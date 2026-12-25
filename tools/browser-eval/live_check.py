"""Checks Forensicat's events against what was done in a real browser (test tooling).

  live_check.py <folder live_profile.py made> <Forensicat's output folder>

Everything live_profile.py wrote down in truth.json must be on the timeline: the pages opened with
their titles, the tab closed, what was typed, the page icons, and the server's files in the cache
with their size, status and time. Times must be those of the steps."""

import json
import re
import sys
from pathlib import Path
from urllib.parse import urlsplit

SLACK = 3  # seconds between a step and what the browser writes down


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    made, out = Path(sys.argv[1]), Path(sys.argv[2])
    truth = json.loads((made / "truth.json").read_text())
    firefox = truth["browser"] == "firefox"
    ev = {}
    for line in (out / "timeline.jsonl").open(encoding="utf-8"):
        v = json.loads(line)
        a, ft = v["source"]["artifact"], v["time"].get("filetime")
        ev.setdefault(a, []).append((None if ft is None else ft / 1e7 - 11644473600, v[a], v["source"]["relative_path"]))
    errors = [json.loads(x) for x in (out / "errors.jsonl").open(encoding="utf-8")]
    problems = [f"{e['severity']} {e['code']}: {e['message']}" for e in errors if e["severity"] == "error"]
    done = []

    def want(what, ok, seen=""):
        (done if ok else problems).append(f"{what}{'' if ok else f': not found; there is {seen}'}")

    lo, hi = truth["from"] - SLACK, truth["to"] + SLACK
    base = truth["base"]
    steps = truth["steps"]
    sessions = ev.get("firefox_session" if firefox else "chromium_sessions", [])
    pages = [(t, b) for t, b, _ in sessions if b.get("url")]
    # Firefox has one time for a tab and the pages of its history without one
    pages += [(t, {**p, "kind": "page"}) for t, b, _ in sessions if b["kind"] == "tab_active" for p in b.get("history") or []]

    def during(t, s):
        return s["began"] - SLACK < t < s["time"] + SLACK

    for s in steps:
        if s["what"] == "visit":
            hit = [t for t, b in pages if b["url"] == s["url"] and b["title"] == s["title"]
                   and (firefox or b["kind"] == "page_opened" and during(t, s))]
            want(f"session: {s['url'][len(base):]} between {s['began']} and {s['time']}", hit, [(t, b["kind"], b["url"], b["title"]) for t, b in pages])
        elif s["what"] == "closed_tab":
            hit = [t for t, b in pages if b["kind"] == "tab_closed" and b["url"] == s["url"] and during(t, s)]
            want("session: the closed tab", hit, [(t, b["url"]) for t, b in pages if b["kind"] == "tab_closed"])

    cache = ev.get("firefox_cache" if firefox else "chromium_cache", [])
    kind = "cache_entry_fetched" if firefox else "cache_response"
    ours = {urlsplit(b["url"]).path: (t, b) for t, b, _ in cache if b["kind"] == kind and (b.get("url") or "").startswith(base)}
    first = {}
    for r in truth["requests"]:
        first.setdefault(r["path"], r)
    for path in ("/article", "/small.js", "/big.png"):
        t, b = ours.get(path, (None, {}))
        ok = t and b.get("status") == 200 and b["body_bytes"] == truth["bodies"][path] and -1 < t - first[path]["time"] + (1 if firefox else 0) < (hi - lo if firefox else SLACK)
        want(f"cache: {path}", ok, (t, {k: b.get(k) for k in ("status", "body_bytes")}, first[path], truth["bodies"][path]))

    icons = ev.get("firefox_favicons" if firefox else "chromium_favicons", [])
    for s in steps:
        if s["what"] == "visit" and s["url"].endswith(("/article", "/media")):
            want(f"page icon: {s['url'][len(base):]}", any(b.get("page_url") == s["url"] and base + "/icon.png" in (b.get("icon_urls") or [b.get("icon_url")]) for _, b, _ in icons),
                 [b.get("page_url") for _, b, _ in icons])
    if firefox:
        typed = [b for t, b, _ in ev.get("firefox_form_history", []) if b["fieldname"] == "fcat_field" and lo < t < hi]
        want("form history: the text typed", any(b["value"] == "forensicat typed this" for b in typed), typed)
        want("add-ons", ev.get("firefox_addons"))
    else:
        prefs = ev.get("chromium_preferences", [])
        want("preferences: the profile was made then", any(b["kind"] == "profile_created" and t and lo < t < hi for t, b, _ in prefs))
        want("preferences: the browser session", any(b["kind"] == "browser_session" and t and lo < t < hi for t, b, _ in prefs))
        host = urlsplit(base).netloc
        want("preferences: the site was used", any(b["kind"] == "site_used" and b["site"].startswith(f"http://{host}") and lo < t < hi for t, b, _ in prefs),
             [b.get("site") for _, b, _ in prefs if b["kind"] == "site_used"])
        want("site interactions", any(lo < (t or 0) < hi for t, _, _ in ev.get("chromium_site_interactions", [])))
    # nothing may be dated outside the run, but for what lies ahead by design
    for a, vs in ev.items():
        for t, b, rel in vs:
            if a in ("firefox_favicons", "chromium_logins", "chromium_cookies", "firefox_cookies", "firefox_places") or "expires" in b["kind"] or t is None:
                continue
            if a == "firefox_cache" and b["kind"] == "cache_entry_modified" or a == "firefox_addons":
                continue
            if not lo < t < hi and not re.search(r"next_check", b.get("setting") if isinstance(b.get("setting"), str) else ""):
                problems.append(f"{a} {b['kind']} in {rel} is at {t}, outside the run {lo} to {hi}")
    print(f"{truth['browser']} {truth['version']} on {truth['platform']}: {len(done)} things found, {sum(map(len, ev.values()))} events; "
          + ", ".join(f"{a} {len(v)}" for a, v in sorted(ev.items())))
    formats = {f.get("format") for f in json.loads((out / "manifest.json").read_text(encoding="utf-8"))["files"] if f.get("format")}
    print("  " + "; ".join(sorted(f for f in formats if re.search("cache|session", f, re.I))))
    if problems:
        sys.exit("FAILED:\n" + "\n".join(problems))


main()
