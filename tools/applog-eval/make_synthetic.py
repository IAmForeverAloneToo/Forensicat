"""Lay the made-up application logs of tests/fixtures/applogs out as pounce
collects them (test tooling only).

usage: python3 -I tools/applog-eval/make_synthetic.py <new dir>

Defender's log and AnyDesk's transfer list become UTF-16 with CRLF line ends,
as the programs write them; ScreenConnect's Session.db is made from
session.sql with Python's sqlite3 module. A cut copy, an empty file and files
that only have the name complete the set.
"""
import os
import pathlib
import sqlite3
import sys

HERE = pathlib.Path(__file__).resolve().parents[2] / "tests" / "fixtures" / "applogs"
DEFENDER = "09_LiveData/Defender"
REMOTE = "04_Execution/RemoteAccess"
LAYOUT = {
    "MPLog-20240701-080000.log": (f"{DEFENDER}/Support/MPLog-20240701-080000.log", "utf-16"),
    "MPLog-20260701-080000.log": (f"{DEFENDER}/Support/MPLog-20260701-080000.log", "utf-16"),
    "MpCmdRun.log": (f"{DEFENDER}/MpCmdRun.log", "utf-16"),
    "ad_svc.trace": (f"{REMOTE}/AnyDesk/ProgramData/ad_svc.trace", "utf-8"),
    "connection_trace.txt": (f"{REMOTE}/AnyDesk/ProgramData/connection_trace.txt", "utf-8"),
    "file_transfer_trace.txt": (f"{REMOTE}/AnyDesk/ana/file_transfer_trace.txt", "utf-16"),
    "TeamViewer15_Logfile.log": (f"{REMOTE}/TeamViewer/Program Files/TeamViewer15_Logfile.log", "utf-8"),
    "Connections_incoming.txt": (f"{REMOTE}/TeamViewer/Program Files/Connections_incoming.txt", "utf-8"),
    "Connections.txt": (f"{REMOTE}/TeamViewer/ana/Connections.txt", "utf-8"),
    "User.xml": (f"{REMOTE}/ScreenConnect/Program Files (x86)/User.xml", "utf-8"),
    "user.config": (f"{REMOTE}/ScreenConnect/ScreenConnect Client (0123456789abcdef)/user.config", "utf-8"),
    "ConsoleHost_history.txt": ("05_UserData/ana/PSReadLine/ConsoleHost_history.txt", "utf-8"),
    "AppWorkload.log": ("04_Execution/IntuneManagementExtension_Logs/AppWorkload.log", "utf-8"),
}


def main():
    root = pathlib.Path(sys.argv[1])
    root.mkdir()

    def put(rel, data):
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)

    for name, (rel, encoding) in LAYOUT.items():
        text = (HERE / name).read_text(encoding="utf-8").replace("\n", "\r\n")
        # "utf-16" writes the byte order mark in this machine's order
        put(rel, b"\xff\xfe" + text.encode("utf-16-le") if encoding == "utf-16" else text.encode("utf-8"))
    mplog = (root / LAYOUT["MPLog-20240701-080000.log"][0]).read_bytes()
    # ends inside the resource scan, in the middle of a UTF-16 unit
    cut = mplog.index("Threat Name".encode("utf-16-le")) + 7
    put(f"{DEFENDER}/Support/MPLog-20240702-080000.log", mplog[:cut])
    put(f"{DEFENDER}/Support/MPLog-20240703-080000.log", b"")
    put(f"{DEFENDER}/Support/MPDetection-20240703-080000.log", b"not a log\r\n")
    put(f"{REMOTE}/AnyDesk/ProgramData/ad.trace", bytes(range(256)))
    db = root / REMOTE / "ScreenConnect/Program Files (x86)/Session.db"
    con = sqlite3.connect(os.fspath(db))
    con.executescript((HERE / "session.sql").read_text(encoding="utf-8"))
    con.commit()
    con.close()


if __name__ == "__main__":
    main()
