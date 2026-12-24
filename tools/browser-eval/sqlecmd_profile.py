"""Compare Forensicat's page icon and Edge collection events with what the queries of Eric Zimmerman's
SQLECmd maps give for the same databases (test tooling; the queries run in Python's own SQLite).

usage: python3 -I tools/browser-eval/sqlecmd_profile.py <forensicat out dir> <input root> <maps>
           [--expect expected.json --name NAME]

<maps> is what tests/fixtures/browser-profile-schema.lock brings. The queries give whole seconds."""
import collections
import os
import shutil
import sqlite3
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "windb-eval"))
from common import Tally, arguments, events  # noqa: E402

MAPS = {"chromium_favicons": "Windows_ChromiumBrowser_Favicons", "firefox_favicons": "Windows_Firefox_Favicons",
        "edge_collections": "Windows_EdgeBrowser_Collections"}


def query(maps, name):
    with open(os.path.join(maps, name + ".smap"), encoding="utf-8-sig") as f:
        lines = f.read().split("\n")
    at = next(i for i, x in enumerate(lines) if x.strip() == "Query: |")
    indent = len(lines[at]) - len(lines[at].lstrip())
    sql = []
    for x in lines[at + 1:]:
        if x.strip() and len(x) - len(x.lstrip()) <= indent:
            break
        sql.append(x)
    return "\n".join(sql)


def rows(path, sql):
    with tempfile.TemporaryDirectory() as tmp:
        for x in ("", "-wal"):
            if os.path.exists(path + x):
                shutil.copyfile(path + x, os.path.join(tmp, "db" + x))
        c = sqlite3.connect(os.path.join(tmp, "db"))
        c.row_factory = sqlite3.Row
        try:
            return [dict(r) for r in c.execute(sql)]
        finally:
            c.close()


def main():
    os.environ["TZ"] = "UTC"
    (out, root, maps), expect, name = arguments()
    tally = Tally()
    files = collections.defaultdict(list)
    for v in events(out):
        a = v["source"]["artifact"]
        if a in MAPS:
            files[a, v["source"]["relative_path"]].append(v)
    for (a, rel), vs in sorted(files.items()):
        theirs = rows(os.path.join(root, rel), query(maps, MAPS[a]))
        left, right = [], []
        for v in vs:
            b, t = v[a], (v["time"].get("value") or "")[:19].replace("T", " ")
            if b["sqlite_view"] == "file_superseded_by_wal":
                tally.count("what the file held before its log, which a query does not show")
            elif b["record"] == "icon_without_page":
                tally.count("page icons: an icon of no page, which the map leaves out")
            elif b["kind"] == "page_icon_requested":
                tally.count("page icons: last_requested, which the map does not read")
            elif a == "chromium_favicons":
                left.append(((b["page_url"], b["icon_url"], t), {}))
            elif a == "firefox_favicons":
                left.append(((b["page_url"], t), {"icons": sorted(b["icon_urls"])}))
            else:
                left.append(((b["kind"], b["title"], t), {"collection": b.get("collection"), "source": b.get("source"), "text": b.get("text_content"), "type": b.get("type")}))
        if a == "chromium_favicons":
            # a row for every size of an icon; Forensicat has the newest
            newest = {}
            for r in theirs:
                k = (r["PageURL"], r["FaviconURL"])
                newest[k] = max(newest.get(k, ""), r["LastUpdated"])
            right = [((*k, t), {}) for k, t in newest.items()]
        elif a == "firefox_favicons":
            pages = collections.defaultdict(list)
            for r in theirs:
                pages[r["PageURL"]].append((r["Expiration"], r["FaviconURL"]))
            right = [((p, max(t for t, _ in x)), {"icons": sorted(u for _, u in x)}) for p, x in pages.items()]
        else:
            nothing = {"collection": None, "source": None, "text": None, "type": None}
            for r in {(r["collection_id"]): r for r in theirs}.values():
                right += [((k, r["Collection_Title"], r[c]), nothing) for k, c in (("collection_created", "Collection_CreationUTC"), ("collection_modified", "Collection_ModifiedUTC"))]
            for r in theirs:
                x = {"collection": r["Collection_Title"], "source": r["Item_Source"], "text": r["Item_TextContent"], "type": r["Item_Type"]}
                right += [((k, r["Item_Title"], r[c]), x) for k, c in (("collection_item_added", "Item_CreationUTC"), ("collection_item_modified", "Item_ModifiedUTC"))]
        tally.compare({"edge_collections": "collections"}.get(a, "page icons"), left, right, "the map")
    tally.report(expect, name)


main()
