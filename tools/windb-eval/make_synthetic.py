"""Write the made-up files of these checks, laid out as pounce collects them
(test tooling): what no public sample has.

usage: python3 -I tools/windb-eval/make_synthetic.py <new dir>

A Recall database with rows in its write-ahead log only, one encrypted as
Recall has done since its release (random bytes), an app permission database
with a prompt, a use still going on and a refused one, damaged Notepad tabs,
and error reports without times.
"""
import os
import random
import sqlite3
import sys
import tempfile
import zlib

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../tests/fixtures/windb")
RECALL = "05_UserData/%s/Recall/{DA73A0DB-DDF4-4A81-9506-CCB5DE8B0F14}/ukg.db"


def sql(name):
    return open(os.path.join(FIXTURES, name), encoding="utf-8").read()


def main(root):
    os.makedirs(root)

    def put(rel, data):
        path = os.path.join(root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(data)

    def database(rel, *scripts):
        """The first script is in the file, the others only in its -wal."""
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "x.db")
            c = sqlite3.connect(path, isolation_level=None)
            c.execute("PRAGMA journal_mode=WAL")
            c.execute("PRAGMA wal_autocheckpoint=0")
            c.executescript("BEGIN;" + scripts[0] + "COMMIT;")
            c.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            for s in scripts[1:]:
                c.executescript("BEGIN;" + s + "COMMIT;")
            # copied while open: closing it would fold the log into the file
            put(rel, open(path, "rb").read())
            if len(scripts) > 1:
                put(rel + "-wal", open(path + "-wal", "rb").read())
            c.close()

    database(RECALL % "ann", sql("recall.sql"), sql("recall-wal.sql"))
    put(RECALL % "bob", random.Random(1).randbytes(65536))
    database("05_UserData/_System/CapabilityAccessManager/CapabilityAccessManager.db", sql("permissions.sql"))

    def tab(text, changes=b"", cut=None):
        body = b"\0\0\x01" + bytes([len(text)] * 2) + b"\x01\0\0\x02\x01\x01" + bytes([len(text)]) + text.encode("utf-16-le") + b"\x01"
        data = b"NP" + body + zlib.crc32(body[1:]).to_bytes(4, "big") + changes
        return data[:cut]

    def change(at, gone, new):
        b = bytes([at, gone, len(new)]) + new.encode("utf-16-le")
        return b + zlib.crc32(b).to_bytes(4, "big")

    np = "05_UserData/ann/Notepad/%s.bin"
    typed = change(5, 0, "!") + change(0, 1, "J")
    put(np % "00000000-0000-0000-0000-000000000001", tab("hello", typed))
    put(np % "00000000-0000-0000-0000-000000000002", tab("hello", typed[:-3]))
    put(np % "00000000-0000-0000-0000-000000000003", tab("hello", cut=16))

    def report(*lines):
        return b"\xff\xfe" + "".join(x + "\r\n" for x in lines).encode("utf-16-le")

    wer = "04_Execution/WER/ReportQueue/%s/Report.wer"
    head = ["Version=1", "EventType=APPCRASH"]
    app = ["ReportIdentifier=0a0b0c0d-0000-0000-0000-000000000001", "Sig[0].Name=Application Name", "Sig[0].Value=evil.exe",
           "FriendlyEventName=Stopped working", "AppName=evil", "AppPath=C:\\Users\\ann\\evil.exe"]
    put(wer % "AppCrash_evil.exe_1", report(*head, "EventTime=133700000000000000", "UploadTime=0", *app))
    put(wer % "AppCrash_evil.exe_2", report(*head, *app))


if __name__ == "__main__":
    main(sys.argv[1])
