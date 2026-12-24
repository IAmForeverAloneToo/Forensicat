"""Makes browser files no public sample was found of, with Python alone and not with Forensicat, and
checks what Forensicat says about them (test tooling; docs/browser-profile.md).

  make_profile.py make <new output folder> <Chromium's SQL dumps>
  make_profile.py check <that folder> <Forensicat's output folder>

<Chromium's SQL dumps> is what scripts/fetch-samples.sh .samples-browser-profile
tests/fixtures/browser-profile-schema.lock made: databases of Chromium's own tests, whose rows are
kept, and to which rows are added here. The other tables are as the browser's source makes them, and
Edge's Collections as SQLECmd's map of it reads them.

"make" writes truth.json beside the files: one line for every event, with the values it must have.
"check" wants exactly those events, no more and no fewer."""

import collections
import datetime
import hashlib
import json
import os
import sqlite3
import struct
import sys

CH = "06_Browser/carol/Chrome/Default"
ED = "06_Browser/carol/Edge/Default"
FF = "06_Browser/carol/Firefox/c1d2e3.default-release"
EPOCH = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)
DIFF = 11644473600


def us(iso):
    """Microseconds since 1970."""
    return (datetime.datetime.fromisoformat(iso) - EPOCH) // datetime.timedelta(microseconds=1)


def webkit(iso):
    return us(iso) + DIFF * 1_000_000


def of_webkit(v):
    return v - DIFF * 1_000_000


T = "2026-03-0{}T{}+00:00".format


class Maker:
    def __init__(self, out, sql):
        self.out, self.sql, self.truth = out, sql, []

    def path(self, rel):
        p = os.path.join(self.out, "input", rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        return p

    def write(self, rel, data):
        with open(self.path(rel), "wb") as f:
            f.write(data)

    def db(self, rel, *scripts):
        c = sqlite3.connect(self.path(rel), isolation_level=None)
        for s in scripts:
            c.executescript(s)
        return c

    def dump(self, name):
        with open(os.path.join(self.sql, name), encoding="utf-8") as f:
            return f.read()

    def says(self, rel, artifact, kind, time, **values):
        """An event: `time` in microseconds since 1970, or None for a record without one."""
        self.truth.append({"file": rel, "artifact": artifact, "kind": kind, "time": time, "values": values})


def chromium_databases(m):
    rel = f"{CH}/Shortcuts"
    c = m.db(rel, m.dump("Shortcuts.v1.sql"))
    c.execute("INSERT INTO omni_box_shortcuts(id,text,url,contents,description,last_access_time,number_of_hits,fill_into_edit,transition,type,keyword)"
              " VALUES('A','fcat','https://intranet.example/wiki','intranet.example/wiki','Wiki ä€',?,7,'intranet.example/wiki',1,1,'')", (webkit(T(1, "09:00:00.123456")),))
    for text, url, t, hits in c.execute("SELECT text, url, last_access_time, number_of_hits FROM omni_box_shortcuts"):
        m.says(rel, "chromium_shortcuts", "address_bar_choice", of_webkit(t), record="shortcut", text=text, url=url, number_of_hits=hits)
    c.close()

    rel = f"{CH}/Top Sites"
    c = m.db(rel, m.dump("TopSites.v5.sql"))
    for url, rank, title in c.execute("SELECT url, url_rank, title FROM top_sites"):
        m.says(rel, "chromium_top_sites", "top_site", None, url=url, url_rank=rank, title=title)
    c.close()

    rel = f"{CH}/Favicons"
    c = m.db(rel, m.dump("Favicons.v8.sql"))
    c.execute("DELETE FROM favicon_bitmaps")
    rows = [(1, T(1, "10:00:00.5")), (1, T(1, "11:00:00")), (2, T(1, "12:00:00")), (3, T(1, "13:00:00"))]
    for icon, t in rows:
        c.execute("INSERT INTO favicon_bitmaps(icon_id,last_updated,image_data,width,height,last_requested) VALUES(?,?,x'00',16,16,0)", (icon, webkit(t)))
    # an icon no page uses any more, asked for once
    c.execute("INSERT INTO favicons(id,url,icon_type) VALUES(9,'https://old.example/f.ico',1)")
    c.execute("INSERT INTO favicon_bitmaps(icon_id,last_updated,image_data,width,height,last_requested) VALUES(9,?,x'00',16,16,?)",
              (webkit(T(1, "14:00:00")), webkit(T(2, "14:00:00"))))
    for page, url, t in c.execute("SELECT page_url, url, (SELECT max(last_updated) FROM favicon_bitmaps b WHERE b.icon_id=m.icon_id)"
                                  " FROM icon_mapping m JOIN favicons f ON f.id=m.icon_id"):
        m.says(rel, "chromium_favicons", "page_icon_updated", of_webkit(t), record="page_icon", page_url=page, icon_url=url)
    for kind, t in (("page_icon_updated", T(1, "14:00:00")), ("page_icon_requested", T(2, "14:00:00"))):
        m.says(rel, "chromium_favicons", kind, us(t), record="icon_without_page", icon_url="https://old.example/f.ico")
    c.close()

    rel = f"{CH}/DIPS"
    c = m.db(rel, m.dump("v9.sql"))
    # its times are 1 to 6 microseconds after 1601
    c.execute("DELETE FROM bounces")
    c.execute("INSERT INTO bounces VALUES('tracker.example',?,?,?,?,?,?,?,?,NULL,?)",
              tuple(webkit(T(2, f"0{i}:00:00")) for i in range(9)))
    c.execute("INSERT INTO popups VALUES('shop.example','pay.example',5,?,1,1)", (webkit(T(2, "20:00:00")),))
    kinds = {"site_storage": "site_stored_data", "user_activation": "site_used", "stateful_bounce": "site_redirected",
             "bounce": "site_redirected", "web_authn_assertion": "site_signed_in"}
    cur = c.execute("SELECT * FROM bounces")
    names = [d[0] for d in cur.description]
    for row in cur:
        for n, v in zip(names[1:], row[1:]):
            if v is not None:
                m.says(rel, "chromium_site_interactions", kinds[n.split("_", 1)[1][:-5]], of_webkit(v), record="site", site=row[0], **{n: v})
    for i, day in ((1, 1), (2, 2)):
        # a text where a number belongs, in Chromium's own test file
        m.says(rel, "chromium_site_interactions", "site_opened_popup", "invalid", record="popup", opener_site=f"site{i}.com")
    m.says(rel, "chromium_site_interactions", "site_opened_popup", us(T(2, "20:00:00")), record="popup",
           opener_site="shop.example", popup_site="pay.example", is_authentication_interaction=1)
    c.close()

    # chrome/browser/media/history/media_history_{origin,playback,session}_table.cc at 100.0.4896.60
    rel = f"{CH}/Media History"
    c = m.db(rel, """
      CREATE TABLE meta(key LONGVARCHAR NOT NULL UNIQUE PRIMARY KEY, value LONGVARCHAR);
      CREATE TABLE origin(id INTEGER PRIMARY KEY AUTOINCREMENT, origin TEXT NOT NULL UNIQUE, last_updated_time_s INTEGER);
      CREATE TABLE playback(id INTEGER PRIMARY KEY AUTOINCREMENT, origin_id INTEGER NOT NULL, url TEXT, watch_time_s INTEGER,
        has_video INTEGER, has_audio INTEGER, last_updated_time_s BIGINT NOT NULL);
      CREATE TABLE playbackSession(id INTEGER PRIMARY KEY AUTOINCREMENT, origin_id INTEGER NOT NULL, url TEXT NOT NULL UNIQUE,
        duration_ms INTEGER, position_ms INTEGER, last_updated_time_s BIGINT NOT NULL, title TEXT, artist TEXT, album TEXT, source_title TEXT);
      INSERT INTO origin VALUES(1,'https://video.example',0);""")
    t = T(3, "08:30:00")
    s = webkit(t) // 1_000_000
    c.execute("INSERT INTO playback VALUES(1,1,'https://video.example/a',93,1,1,?)", (s,))
    c.execute("INSERT INTO playback VALUES(2,1,'https://video.example/b',4,0,1,?)", (s + 60,))
    c.execute("INSERT INTO playbackSession VALUES(1,1,'https://video.example/a',600000,93500,?,'Clip A','Some One','','video.example')", (s,))
    c.close()
    m.says(rel, "chromium_media_history", "media_played", us(t), record="media_playback", url="https://video.example/a", watch_time_s=93, has_video=1)
    m.says(rel, "chromium_media_history", "media_played", us(t) + 60_000_000, record="media_playback", url="https://video.example/b", watch_time_s=4, has_video=0)
    m.says(rel, "chromium_media_history", "media_played", us(t), record="media_session", title="Clip A", artist="Some One", position_ms=93500)

    # chrome/browser/predictors/autocomplete_action_predictor_table.cc
    rel = f"{CH}/Network Action Predictor"
    c = m.db(rel, "CREATE TABLE network_action_predictor(id TEXT PRIMARY KEY, user_text TEXT, url TEXT, number_of_hits INTEGER, number_of_misses INTEGER);")
    for i, (text, url, h, n) in enumerate([("in", "https://intranet.example/", 3, 1), ("int", "https://intranet.example/", 3, 0)]):
        c.execute("INSERT INTO network_action_predictor VALUES(?,?,?,?,?)", (str(i), text, url, h, n))
        m.says(rel, "chromium_action_predictor", "address_bar_text", None, user_text=text, url=url, number_of_hits=h, number_of_misses=n)
    c.close()


def chromium_bookmarks(m):
    """components/bookmarks/browser/bookmark_codec.cc"""
    def url(name, u, added, used="0"):
        return {"date_added": str(added), "date_last_used": str(used), "guid": "g-" + name, "id": "9", "name": name, "type": "url", "url": u}

    def folder(name, children, added, modified):
        return {"children": children, "date_added": str(added), "date_last_used": "0", "date_modified": str(modified),
                "guid": "g-" + name, "id": "9", "name": name, "type": "folder"}
    a, b, c, d, e = (webkit(T(4, f"0{i}:15:00.25")) for i in range(5))
    doc = {"checksum": "0" * 32, "roots": {
        "bookmark_bar": folder("Bookmarks bar", [url("Wiki ä€", "https://intranet.example/wiki", a, b),
                                                 folder("Bank", [url("Log in", "https://bank.example/", c)], b, c)], a, d),
        "other": folder("Other bookmarks", [url("News", "https://news.example/", d, e)], a, 0),
        "synced": folder("Mobile bookmarks", [], a, 0)}, "version": 1}
    rel = f"{CH}/Bookmarks"
    m.write(rel, json.dumps(doc, indent=3).encode())
    k = "chromium_bookmarks"
    m.says(rel, k, "bookmark_added", of_webkit(a), title="Wiki ä€", url="https://intranet.example/wiki", folder="Bookmarks bar")
    m.says(rel, k, "bookmark_used", of_webkit(b), title="Wiki ä€")
    m.says(rel, k, "bookmark_added", of_webkit(b), title="Bank", record="bookmark_folder", folder="Bookmarks bar")
    m.says(rel, k, "bookmark_folder_modified", of_webkit(c), title="Bank")
    m.says(rel, k, "bookmark_added", of_webkit(c), title="Log in", url="https://bank.example/", folder="Bookmarks bar/Bank")
    m.says(rel, k, "bookmark_added", of_webkit(d), title="News", folder="Other bookmarks")
    m.says(rel, k, "bookmark_used", of_webkit(e), title="News")


def pickle(*items):
    """base::Pickle: a length, then values on 4-byte boundaries."""
    b = b""
    for i in items:
        if isinstance(i, bytes):
            b += struct.pack("<i", len(i)) + i
        elif isinstance(i, str):
            b += struct.pack("<i", len(i.encode("utf-16-le")) // 2) + i.encode("utf-16-le")
        elif isinstance(i, tuple):
            b += struct.pack("<q", i[0])
        else:
            b += struct.pack("<I", i & 0xFFFFFFFF)
        b += bytes(-len(b) % 4)
    return struct.pack("<I", len(b)) + b


def chromium_simple_cache(m):
    """net/disk_cache/simple/simple_entry_format.h, and net/http/http_response_info.cc for the response"""
    k = "chromium_cache"
    begin, end = 0xFCFB6D1BA7725C30, 0xF4FA6F45970D41D8
    for i, (url, status, sha, version) in enumerate([("https://news.example/", 200, True, 9), ("https://news.example/logo.png", 404, False, 5)]):
        key = (f"1/0/_dk_https://news.example https://news.example {url}" if version == 9 else url).encode()
        sent, got = webkit(T(5, f"0{i}:00:00.1")), webkit(T(5, f"0{i}:00:00.35"))
        raw = f"HTTP/1.1 {status} Some\0Content-Type: text/html\0Server: made up\0\0".encode()
        head = pickle(3, (sent,), (got,), raw)
        body = b"<html>" * (10 + i)
        rec = lambda flags, data, size: struct.pack("<QIIII", end, flags, 0, size, 0)
        f = struct.pack("<QIII4x", begin, version, len(key), 0) + key + body + rec(1, body, 0) + head
        if sha:
            f += hashlib.sha256(key).digest()
        f += rec(3 if sha else 1, head, len(head))
        rel = f"{CH}/Cache/Cache_Data/{hashlib.sha1(key).hexdigest()[:16]}_0"
        m.write(rel, f)
        m.says(rel, k, "cache_response", of_webkit(got), url=url, status=status, content_type="text/html", body_bytes=len(body), request_time=sent)
    # the browser was stopped while it wrote this one
    key = b"https://news.example/late"
    rel = f"{CH}/Cache/Cache_Data/00112233445566aa_0"
    m.write(rel, struct.pack("<QIII4x", begin, 9, len(key), 0) + key + b"half a pa")
    m.says(rel, k, "cache_response", None, url="https://news.example/late")


def chromium_old_session(m):
    """components/sessions/core: a version 1 file, as before Chrome 86"""
    def cmd(i, data):
        return struct.pack("<HB", len(data) + 1, i) + data

    def nav(tab, index, url, title, t, status=200):
        return cmd(6, pickle(tab, index, url.encode(), title, b"", 1, 0, b"https://from.example/", 0, url.encode(), 0, (t,), "", status))
    t = [webkit(T(6, f"0{i}:00:00")) for i in range(5)]
    data = b"SNSS" + struct.pack("<i", 1)
    data += cmd(0, struct.pack("<ii", 1, 10)) + cmd(0, struct.pack("<ii", 1, 11))
    data += nav(10, 0, "https://intranet.example/", "Loading", t[0]) + nav(10, 0, "https://intranet.example/", "Intranet ä€", t[0])
    data += nav(10, 1, "https://intranet.example/wiki", "Wiki", t[1], 404) + nav(11, 0, "https://bank.example/", "Bank", t[2])
    data += cmd(7, struct.pack("<ii", 10, 1)) + cmd(7, struct.pack("<ii", 11, 0))
    data += cmd(21, struct.pack("<iiq", 11, 0, t[2])) + cmd(21, struct.pack("<iiq", 10, 0, 5_000_000))
    data += cmd(16, struct.pack("<iiq", 11, 0, t[3])) + cmd(17, struct.pack("<iiq", 1, 0, t[4]))
    rel, k = f"{CH}/Last Session", "chromium_sessions"
    m.write(rel, data)
    m.says(rel, k, "page_opened", of_webkit(t[0]), title="Intranet ä€", tab_id=10, window_id=1, current_page=False, status=200, referrer="https://from.example/")
    m.says(rel, k, "page_opened", of_webkit(t[1]), title="Wiki", tab_id=10, history_index=1, current_page=True, status=404)
    m.says(rel, k, "page_opened", of_webkit(t[2]), title="Bank", tab_id=11, current_page=True)
    m.says(rel, k, "tab_active", of_webkit(t[2]), tab_id=11, url="https://bank.example/")
    m.says(rel, k, "tab_active", None, tab_id=10, active_ticks_us=5_000_000)
    m.says(rel, k, "tab_closed", of_webkit(t[3]), tab_id=11, title="Bank")
    m.says(rel, k, "window_closed", of_webkit(t[4]), window_id=1)


def edge_collections(m):
    """The tables SQLECmd's Windows_EdgeBrowser_Collections.smap reads"""
    rel, k = f"{ED}/Collections/collectionsSQLite", "edge_collections"
    c = m.db(rel, """
      CREATE TABLE collections(id TEXT PRIMARY KEY, title TEXT, date_created REAL, date_modified REAL, position INTEGER, is_syncable INTEGER,
        suggestion_url TEXT, suggestion_dismissed INTEGER, suggestion_type INTEGER, thumbnail BLOB, is_custom_thumbnail INTEGER, tag TEXT,
        thumbnail_url TEXT, is_marked_for_deletion INTEGER);
      CREATE TABLE items(id TEXT PRIMARY KEY, title TEXT, date_created REAL, date_modified REAL, source BLOB, entity_blob BLOB, canonical_image_data BLOB,
        third_party_data BLOB, favicon BLOB, favicon_url TEXT, text_content TEXT, html_content TEXT, type TEXT, tag TEXT, is_marked_for_deletion INTEGER);
      CREATE TABLE collections_items_relationship(item_id TEXT PRIMARY KEY, parent_id TEXT, position INTEGER);
      CREATE TABLE collections_sync(collection_id TEXT PRIMARY KEY, date_last_synced REAL, is_syncable INTEGER, server_id TEXT);
      CREATE TABLE items_sync(item_id TEXT PRIMARY KEY, date_last_synced REAL, is_syncable INTEGER);
      CREATE TABLE items_offline_data(item_id TEXT PRIMARY KEY, offline_file_data BLOB);
      CREATE TABLE comments(id TEXT PRIMARY KEY, parent_id TEXT, text TEXT, properties TEXT);""")
    made, changed, web, note = (us(T(7, f"0{i}:00:00.5")) // 1000 for i in range(4))
    c.execute("INSERT INTO collections(id,title,date_created,date_modified,is_marked_for_deletion) VALUES('c1','Trip ä€',?,?,0)", (made, changed))
    src = json.dumps({"url": "https://hotel.example/", "websiteName": "Hotel"}).encode()
    c.execute("INSERT INTO items(id,title,date_created,date_modified,source,type,favicon_url) VALUES('i1','Hotel',?,?,?,'website','https://hotel.example/f.ico')", (web // 1000, web, src))
    c.execute("INSERT INTO items(id,title,date_created,date_modified,text_content,type) VALUES('i2','',?,?,'call them','annotation')", (note, note))
    c.execute("INSERT INTO collections_items_relationship VALUES('i1','c1',0),('i2','c1',1)")
    c.close()
    m.says(rel, k, "collection_created", made * 1000, title="Trip ä€")
    m.says(rel, k, "collection_modified", changed * 1000, title="Trip ä€")
    m.says(rel, k, "collection_item_added", web // 1000 * 1_000_000, title="Hotel", collection="Trip ä€", source=src.decode())
    m.says(rel, k, "collection_item_modified", web * 1000, title="Hotel", type="website")
    m.says(rel, k, "collection_item_added", note * 1000, text_content="call them", collection="Trip ä€")
    m.says(rel, k, "collection_item_modified", note * 1000, text_content="call them")


def firefox(m):
    # toolkit/components/satchel/FormHistory.sys.mjs
    rel, k = f"{FF}/formhistory.sqlite", "firefox_form_history"
    c = m.db(rel, """
      CREATE TABLE moz_formhistory(id INTEGER PRIMARY KEY, fieldname TEXT NOT NULL, value TEXT NOT NULL, timesUsed INTEGER, firstUsed INTEGER, lastUsed INTEGER, guid TEXT);
      CREATE TABLE moz_deleted_formhistory(id INTEGER PRIMARY KEY, timeDeleted INTEGER, guid TEXT);""")
    a, b, d = us(T(8, "01:00:00.123456")), us(T(8, "02:00:00")), us(T(8, "03:00:00"))
    c.execute("INSERT INTO moz_formhistory VALUES(1,'searchbar-history','how to ä€',2,?,?,'g1')", (a, b))
    c.execute("INSERT INTO moz_deleted_formhistory VALUES(1,?,'g0')", (d,))
    c.close()
    m.says(rel, k, "form_text_first_used", a, fieldname="searchbar-history", value="how to ä€", timesUsed=2)
    m.says(rel, k, "form_text_last_used", b, value="how to ä€")
    m.says(rel, k, "form_text_deleted", d, guid="g0")

    # extensions/permissions/PermissionManager.cpp
    rel, k = f"{FF}/permissions.sqlite", "firefox_permissions"
    c = m.db(rel, """
      CREATE TABLE moz_perms(id INTEGER PRIMARY KEY, origin TEXT, type TEXT, permission INTEGER, expireType INTEGER, expireTime INTEGER, modificationTime INTEGER);
      CREATE TABLE moz_hosts(id INTEGER PRIMARY KEY, host TEXT, type TEXT, permission INTEGER, expireType INTEGER, expireTime INTEGER, modificationTime INTEGER, isInBrowserElement INTEGER);""")
    c.execute("INSERT INTO moz_perms VALUES(1,'https://meet.example','camera',1,0,0,?)", (a // 1000,))
    c.execute("INSERT INTO moz_perms VALUES(2,'https://spam.example','desktop-notification',2,2,?,?)", (d // 1000, b // 1000))
    c.execute("INSERT INTO moz_hosts VALUES(1,'old.example','popup',1,0,0,0,0)")
    c.close()
    m.says(rel, k, "site_permission_set", a // 1000 * 1000, origin="https://meet.example", type="camera", permission_name="allow", expiry_name="never")
    m.says(rel, k, "site_permission_set", b, origin="https://spam.example", permission_name="deny", expiry_name="at expireTime", expireTime=d // 1000)
    m.says(rel, k, "site_permission_set", None, host="old.example", type="popup")

    # toolkit/components/places/nsPlacesTables.h
    rel, k = f"{FF}/favicons.sqlite", "firefox_favicons"
    c = m.db(rel, """
      CREATE TABLE moz_icons(id INTEGER PRIMARY KEY, icon_url TEXT NOT NULL, fixed_icon_url_hash INTEGER NOT NULL, width INTEGER NOT NULL DEFAULT 0,
        root INTEGER NOT NULL DEFAULT 0, color INTEGER, expire_ms INTEGER NOT NULL DEFAULT 0, flags INTEGER NOT NULL DEFAULT 0, data BLOB);
      CREATE TABLE moz_pages_w_icons(id INTEGER PRIMARY KEY, page_url TEXT NOT NULL, page_url_hash INTEGER NOT NULL);
      CREATE TABLE moz_icons_to_pages(page_id INTEGER NOT NULL, icon_id INTEGER NOT NULL, expire_ms INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(page_id, icon_id)) WITHOUT ROWID;""")
    c.executemany("INSERT INTO moz_icons(id,icon_url,fixed_icon_url_hash,expire_ms) VALUES(?,?,0,?)",
                  [(1, "https://news.example/a.ico", a // 1000), (2, "https://news.example/b.svg", b // 1000), (3, "https://gone.example/favicon.ico", d // 1000)])
    c.execute("INSERT INTO moz_pages_w_icons VALUES(1,'https://news.example/',0)")
    c.execute("INSERT INTO moz_icons_to_pages VALUES(1,1,0),(1,2,0)")
    c.close()
    m.says(rel, k, "page_icon_expires", b, record="page_icon", page_url="https://news.example/", icon_urls=["https://news.example/a.ico", "https://news.example/b.svg"])
    m.says(rel, k, "page_icon_expires", d, record="icon_without_page", icon_url="https://gone.example/favicon.ico")

    # toolkit/components/contentprefs/ContentPrefService2.sys.mjs
    rel, k = f"{FF}/content-prefs.sqlite", "firefox_content_prefs"
    c = m.db(rel, """
      CREATE TABLE groups(id INTEGER PRIMARY KEY, name TEXT NOT NULL);
      CREATE TABLE settings(id INTEGER PRIMARY KEY, name TEXT NOT NULL);
      CREATE TABLE prefs(id INTEGER PRIMARY KEY, groupID INTEGER REFERENCES groups(id), settingID INTEGER NOT NULL REFERENCES settings(id), value BLOB, timestamp INTEGER NOT NULL DEFAULT 0);
      INSERT INTO groups VALUES(1,'files.example'); INSERT INTO settings VALUES(1,'browser.download.lastDir'),(2,'browser.content.full-zoom');""")
    c.execute("INSERT INTO prefs VALUES(1,1,1,'E:\\Copied',?)", (a / 1_000_000,))
    c.execute("INSERT INTO prefs VALUES(2,NULL,2,1.5,0)")
    c.close()
    m.says(rel, k, "site_preference_set", a // 1000 * 1000, site="files.example", setting="browser.download.lastDir", value="E:\\Copied")
    m.says(rel, k, "site_preference_set", None, setting="browser.content.full-zoom", value=1.5)

    # services/logins (application-services), logins.db
    rel, k = f"{FF}/logins.db", "firefox_logins"
    common = "id INTEGER PRIMARY KEY, origin TEXT NOT NULL, httpRealm TEXT, formActionOrigin TEXT, usernameField TEXT, passwordField TEXT, timesUsed INTEGER, " \
             "timeCreated INTEGER, timeLastUsed INTEGER, timePasswordChanged INTEGER, secFields TEXT, guid TEXT NOT NULL UNIQUE"
    c = m.db(rel, f"CREATE TABLE loginsM({common}, server_modified INTEGER, is_overridden INTEGER);"
                  f"CREATE TABLE loginsL({common}, local_modified INTEGER, is_deleted INTEGER, sync_status INTEGER);")
    c.execute("INSERT INTO loginsL VALUES(1,'https://mail.example',NULL,'https://mail.example','user','pass',4,?,?,?,'HIDDEN-FIELDS','guid-1',0,0,1)", (a // 1000, d // 1000, b // 1000))
    c.close()
    for kind, t in (("login_saved", a // 1000 * 1000), ("login_used", d), ("login_password_changed", b)):
        m.says(rel, k, kind, t, origin="https://mail.example", timesUsed=4)


def make(out, sql):
    if os.path.exists(out):
        sys.exit(f"{out} exists")
    m = Maker(out, sql)
    for part in (chromium_databases, chromium_bookmarks, chromium_simple_cache, chromium_old_session, edge_collections, firefox):
        part(m)
    with open(os.path.join(out, "truth.json"), "w", encoding="utf-8") as f:
        json.dump(m.truth, f, indent=1, ensure_ascii=False)
    print(f"{len(m.truth)} events in {len({t['file'] for t in m.truth})} files")


def check(folder, out):
    truth = json.load(open(os.path.join(folder, "truth.json"), encoding="utf-8"))
    left = collections.defaultdict(list)
    n = bad = 0
    with open(os.path.join(out, "timeline.jsonl"), encoding="utf-8") as f:
        for line in f:
            if "HIDDEN-FIELDS" in line:
                sys.exit("a login's encrypted fields are in the timeline")
            v = json.loads(line)
            a, t = v["source"]["artifact"], v["time"]
            when = (t["filetime"] // 10 - DIFF * 1_000_000 if t["status"] == "valid" else None if t["status"] == "missing" else t["status"])
            left[(v["source"]["relative_path"], a, v[a]["kind"], when)].append(v[a])
            n += 1
    for w in truth:
        have = left[(w["file"], w["artifact"], w["kind"], w["time"])]
        hit = next((b for b in have if all(b.get(k) == x for k, x in w["values"].items())), None)
        if hit is None:
            bad += 1
            print("MISSING", w, "\n   have", [{k: b.get(k) for k in w["values"]} for b in have][:3])
        else:
            have.remove(hit)
    for key, rest in left.items():
        for b in rest:
            bad += 1
            print("NOT EXPECTED", key, json.dumps(b, ensure_ascii=False)[:400])
    if bad or n != len(truth):
        sys.exit(f"FAILED: {bad} differences, {n} events, {len(truth)} expected")
    print(f"OK: {n} events are exactly the ones made")


if len(sys.argv) == 4 and sys.argv[1] in ("make", "check"):
    {"make": make, "check": check}[sys.argv[1]](sys.argv[2], sys.argv[3])
else:
    sys.exit(__doc__)
