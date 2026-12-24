#!/usr/bin/env python3
"""A running process whose ID an earlier process had, for the joins in live/processes.jsonl.

  joins.py plant <state.json>                  root: an earlier process writes a line to syslog and
                                               ends, then another gets its ID, writes one and stays
  joins.py check <state.json> <forensicat out> only the second line may be joined
  joins.py stop <state.json>

The process ID comes from /proc/sys/kernel/ns_last_pid (proc_sys_kernel(5)): the next process
gets the number after it.
"""
import json
import os
import signal
import sys
import syslog
import time


def start(line, stay):
    """A child that waits for the word, then logs `line`. Returns its ID and the pipe to say it."""
    r, w = os.pipe()
    pid = os.fork()
    if pid:
        os.close(r)
        return pid, w
    os.close(w)
    if os.read(r, 1) == b"g":
        syslog.openlog("fcat-joins", syslog.LOG_PID, syslog.LOG_USER)
        syslog.syslog(line)
        if stay:
            os.setsid()
            null = os.open(os.devnull, os.O_RDWR)
            for fd in 0, 1, 2:
                os.dup2(null, fd)
            time.sleep(3600)
    os._exit(0)


def plant(state):
    pid, w = start("fcat earlier", False)
    os.write(w, b"g")
    os.waitpid(pid, 0)
    # the joins allow a record 2 seconds before the start (docs/live-data.md)
    time.sleep(5)
    for tries in range(1, 1001):
        with open("/proc/sys/kernel/ns_last_pid", "w") as f:
            f.write(str(pid - 1))
        got, w = start("fcat later", True)
        if got == pid:
            os.write(w, b"g")
            break
        os.close(w)  # another program was faster
        os.waitpid(got, 0)
    else:
        sys.exit(f"process ID {pid} was not given out again")
    time.sleep(2)
    with open(f"/proc/{pid}/stat") as f:
        ticks = int(f.read().rsplit(")", 1)[1].split()[19])
    json.dump({"pid": pid, "start_ticks": ticks}, open(state, "w"))
    print(f"process ID {pid} given out twice, on try {tries}")


def check(state, out):
    pid = json.load(open(state))["pid"]
    rows = [r for r in map(json.loads, open(out + "/live/processes.jsonl", encoding="utf-8")) if r["process"]["pid"] == pid]
    assert len(rows) == 1, rows
    logs = rows[0]["linux_logs"]
    shown = {x["timeline_line"] for part in ("journal", "syslog") for x in logs[part]["shown"]}
    found = {}
    with open(out + "/timeline.jsonl", encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            for which in "earlier", "later":
                if f"fcat {which}" in line:
                    part = {"systemd_journal": "journal", "linux_syslog": "syslog"}.get(json.loads(line)["source"]["artifact"])
                    if part:
                        found.setdefault((part, which), []).append(n)
    print("lines on the timeline:", found)
    print("linux_logs:", json.dumps(logs))
    bad = []
    for part in "journal", "syslog":
        for which in "earlier", "later":
            lines = found.get((part, which), [])
            if len(lines) != 1:
                bad.append(f"{part}: {len(lines)} lines of the {which} process")
            elif (lines[0] in shown) != (which == "later"):
                bad.append(f"{part}: the line of the {which} process is {'' if lines[0] in shown else 'not '}joined")
        if logs[part]["status"] != "joined":
            bad.append(f"{part}: {logs[part]['status']}")
    if logs["not_joined"]["before_its_start"] < 2:
        bad.append(f"not_joined: {logs['not_joined']}")
    assert not bad, bad
    print("only the running process's own lines are joined, in the journal and in syslog")


def stop(state):
    s = json.load(open(state))
    try:
        with open(f"/proc/{s['pid']}/stat") as f:
            same = int(f.read().rsplit(")", 1)[1].split()[19]) == s["start_ticks"]
    except FileNotFoundError:
        same = False
    assert same, "the planted process has ended"
    os.kill(s["pid"], signal.SIGKILL)


if __name__ == "__main__":
    {"plant": plant, "check": check, "stop": stop}[sys.argv[1]](*sys.argv[2:])
