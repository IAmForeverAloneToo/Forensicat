"""Compare Forensicat's Windows Recall events with what other people's published
queries give for the same made-up database (test tooling; run by Python's own
SQLite, never by Forensicat).

usage: python3 -I tools/windb-eval/recall_sql.py <forensicat out dir> <ukg.db> [--expect expected.json --name NAME]

The queries, as published: TotalRecall's of 2024 (github.com/xaitax/TotalRecall)
for the windows, their images and the text index, and the two of Velociraptor's
artifacts Windows.System.Recall.AllWindowEvents and WindowCaptureEvent
(docs.velociraptor.app). Plaso's `pls_recall` plugin is another program's file
(PL/SQL Developer), and neither Plaso nor dissect reads Recall. They run on
copies: the database file alone, and with its write-ahead log, which is what
Forensicat's `sqlite_view` tells apart.
"""
import os
import shutil
import sqlite3
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import Tally, arguments, events  # noqa: E402

TOTALRECALL = "SELECT WindowTitle, TimeStamp, ImageToken FROM WindowCapture WHERE (WindowTitle IS NOT NULL OR ImageToken IS NOT NULL)"
TOTALRECALL_TEXT = "SELECT c1, c2 FROM WindowCaptureTextIndex_content WHERE c1 LIKE ? OR c2 LIKE ?"
ALL_EVENTS = """SELECT WindowCapture.TimeStamp, WindowCapture.Name as EventName, WindowCapture.WindowTitle as WindowTitle, App.Name as AppName, App.Path as AppProcess FROM WindowCapture LEFT JOIN (SELECT  WindowId as wid, AppId FROM WindowCapture LEFT JOIN WindowCaptureAppRelation ON Id=WindowCaptureId WHERE WindowId is not NULL and AppId is not NULL GROUP BY WindowId, AppId ORDER BY WindowId) WindowApp ON WindowCapture.WindowId=WindowApp.wid LEFT JOIN App ON App.Id=WindowApp.AppId ORDER BY TimeStamp"""
CAPTURES = """SELECT WindowCapture.TimeStamp as TimeStamp, WindowCapture.Name as EventName, WindowCapture.WindowTitle as WindowTitle, WindowCapture.WindowId as WindowId, App.Path as Process, WindowCaptureTextIndex_content.c2 as OcrText, ImageToken FROM WindowCaptureTextIndex_content INNER JOIN WindowCapture ON WindowCapture.Id == WindowCaptureTextIndex_content.c0 INNER JOIN WindowCaptureAppRelation ON WindowCaptureAppRelation.WindowCaptureId == WindowCaptureTextIndex_content.c0 INNER JOIN App ON App.Id == WindowCaptureAppRelation.AppId WHERE WindowCapture.Name == 'WindowCaptureEvent' AND OcrText IS NOT NULL"""


def rows(path, wal, query, *values):
    with tempfile.TemporaryDirectory() as tmp:
        copy = os.path.join(tmp, "ukg.db")
        shutil.copyfile(path, copy)
        if wal:
            shutil.copyfile(path + "-wal", copy + "-wal")
        c = sqlite3.connect(copy)
        try:
            return c.execute(query, values).fetchall()
        finally:
            c.close()


def main():
    (out, path), expect, name = arguments()
    t = Tally()
    views = {False: [], True: []}
    for e in events(out):
        b = e.get("windows_recall")
        if b and b["record"] == "window_event":
            v = b["sqlite_view"]
            if v != "wal":
                views[False].append(b)
            if v != "file_superseded_by_wal":
                views[True].append(b)
    for wal, mine in views.items():
        view = "with the log" if wal else "file alone"

        def compare(query, ours, theirs):
            t.compare(f"{view}, {query}", [((), dict(enumerate(x))) for x in ours], [((), dict(enumerate(x))) for x in theirs], "the query")

        compare("TotalRecall's windows and images", [(b["window_title"], b["TimeStamp"], b["image"]) for b in mine if b["window_title"] or b["image"]],
                rows(path, wal, TOTALRECALL))
        compare("TotalRecall's text", [(b["window_title"], b["ocr_text"]) for b in mine if b["ocr_text"]], rows(path, wal, TOTALRECALL_TEXT, "%", "%"))
        compare("Velociraptor's captures", [(b["TimeStamp"], b["event"], b["window_title"], b["window_id"], b["app_path"], b["ocr_text"], b["image"])
                                            for b in mine if b["event"] == "WindowCaptureEvent" and b["ocr_text"] and b["app_path"]], rows(path, wal, CAPTURES))
        # one row per program the window ever belonged to; Forensicat names a program only when the
        # event has its own, or when there is one candidate
        theirs = {}
        for at, event, title, _, program in rows(path, wal, ALL_EVENTS):
            theirs.setdefault((at, event, title), set()).add(program)
        for b in mine:
            programs = theirs.pop((b["TimeStamp"], b["event"], b["window_title"]), None)
            own = b["app_path"] or b["window_app_path"]
            q = f"{view}, Velociraptor's window events"
            if programs is None:
                t.count(f"{q}: only Forensicat has it", b)
            elif programs == {own}:
                t.count(f"{q}: same")
            elif len(programs) > 1 and b["app_path"] in programs:
                t.count(f"{q}: a window number two programs used, the event's own program among them")
            elif len(programs) > 1 and own is None:
                t.count(f"{q}: a window number two programs used, neither named here")
            else:
                t.count(f"{q}: different program", b, programs)
        for x in theirs:
            t.count(f"{view}, Velociraptor's window events: only the query has it", x)
    t.report(expect, name)


if __name__ == "__main__":
    main()
