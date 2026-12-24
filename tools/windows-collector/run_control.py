#!/usr/bin/env python3
"""run_control.py <pounce.exe> <results folder> [part ...]: kill and stop
pounce on a real Windows on purpose, and check what it says and leaves
(docs/pounce.md, Interrupted runs). As an administrator, on a machine that is
thrown away afterwards. The Linux twin is tools/linux-collector/run_control.py.

  kill      killed in one phase after the other, the making of the snapshot
            included; the snapshots of the host are the same afterwards
  stop      Ctrl-Break: the run removes its snapshot itself
  clock     a time server of our own; the boot time and offset as Windows has them
  tools     --cleanup, up to what Windows is told to delete at its next start
  memory    killed with the driver loaded; WinPmem must be beside pounce, so it
            runs only when it is named

Without a part named, all but memory.
"""
import datetime
import json
import os
import pathlib
import re
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
import winreg

pounce, base = os.path.abspath(sys.argv[1]), pathlib.Path(sys.argv[2]).absolute() / "control"
base.mkdir(parents=True)
NTP = 2208988800  # RFC 4330 section 3: seconds from 1900 to 1970


def run(*args, code=None, exe=None):
    p = subprocess.run([exe or pounce, *map(str, args)], capture_output=True, text=True,
                       encoding="utf-8", errors="replace", timeout=600)
    if code is not None and p.returncode not in (code if isinstance(code, tuple) else (code,)):
        sys.exit(f"pounce {args}: exit {p.returncode}, not {code}\n{p.stdout}{p.stderr}")
    return p


def powershell(s):
    p = subprocess.run(["powershell", "-NoProfile", "-Command", s], capture_output=True, text=True, check=True)
    return p.stdout.strip()


def shadows():
    """As Windows' own command lists them."""
    p = subprocess.run(["vssadmin", "list", "shadows"], capture_output=True, text=True)
    return set(re.findall(r"Shadow Copy ID: (\{[-0-9a-fA-F]+\})", p.stdout))


def one(folder, end):
    v = [p for p in folder.iterdir() if p.name.endswith(end)]
    assert len(v) <= 1, v
    return v[0] if v else None


def load(folder, end):
    return json.loads(one(folder, end).read_text(encoding="utf-8"))


def peek(folder):
    try:
        p = one(folder, ".status.json")
        return json.loads(p.read_text(encoding="utf-8")) if p else {}
    except (OSError, ValueError):
        return {}  # being replaced at this moment


def start(out, *args):
    out.mkdir()
    return subprocess.Popen([pounce, "--foreground", "--out", str(out), *args],
                            stdout=subprocess.DEVNULL, stderr=open(base / f"{out.name}.err", "w"),
                            creationflags=subprocess.CREATE_NEW_PROCESS_GROUP)


def until(p, out, when):
    end = time.time() + 600
    while time.time() < end:
        st = peek(out)
        if when(st):
            return st
        if p.poll() is not None:
            return None
        time.sleep(0.002)
    sys.exit("waited ten minutes")


def after_kill(out):
    """What pounce says of a run that was killed, and that cleanup takes
    away what it left. The status it left is returned."""
    file = one(out, ".status.json")
    st = load(out, ".status.json")
    assert st["state"] == "running", st["state"]
    s = run("status", file, code=1).stdout
    assert '"state": "interrupted"' in s, s
    c = one(out, ".tar.zst")
    if c and one(out, ".manifest.json"):
        run("verify", c, code=(0, 3))
    elif c:
        v = run("verify", c, code=2).stdout
        assert "collection.unfinished" in v and '"code": "segment.' not in v, v
    p = run("cleanup", file)
    print("   ", p.stdout.replace("\n", "\n    ").rstrip())
    maybe = re.findall(r"--snapshot (\{[-0-9a-fA-F]+\})", p.stdout)
    if p.returncode == 3 and maybe:
        # killed before it knew the ID, so it asks; nothing else makes snapshots here
        assert st["made"][0]["state"] == "making" and len(set(maybe)) == 1, (st["made"], maybe)
        p = run("cleanup", file, "--snapshot", maybe[0])
    assert p.returncode == 0, p.stdout + p.stderr
    left = [x.name for x in out.iterdir() if x.name.endswith((".work", ".tmp"))]
    assert not left, left
    assert load(out, ".status.json")["state"] == "interrupted"
    assert not [m for m in load(out, ".status.json")["made"] if m["state"] != "removed"]
    return st


def nth(phase, n):
    """A phase comes up again when a later target belongs to it: true the
    n-th time it does."""
    got = []

    def when(st):
        if st.get("phase") and (not got or got[-1] != st["phase"]):
            got.append(st["phase"])
        return got[-1:] == [phase] and got.count(phase) == n
    return when


def kill():
    before = shadows()
    # the phases of this profile, in the order they come in
    done = base / "whole"
    p = start(done, "--profile", "quick")
    seen = []

    def look(st):
        if st.get("phase") and (not seen or seen[-1] != st["phase"]):
            seen.append(st["phase"])

    t = time.time()
    until(p, done, look)
    assert p.wait() in (0, 3), p.returncode
    assert shadows() == before
    print(f"kill   a whole run takes {time.time() - t:.0f} s; phases seen: {seen}")
    for need in ("snapshot", "opening the volume for raw NTFS reads", "verify"):
        assert need in seen, need
    # the snapshot twice: at once, and while Windows is at work on it
    plan = [(x, seen[:i + 1].count(x), 0) for i, x in enumerate(seen)] + [("snapshot", 1, 1.0)]
    missed = []
    for n, (phase, time_no, wait) in enumerate(plan):
        out = base / f"kill{n}"
        p = start(out, "--profile", "quick")
        st = until(p, out, nth(phase, time_no))
        time.sleep(wait)
        p.kill()
        p.wait()
        if st is None:
            missed.append(phase)  # over in less than one look
            continue
        st = after_kill(out)
        print(f"kill   in {phase!r} (time {time_no}), seen as {st['phase']!r}: {len(st['segments'])} part(s) whole")
        now = shadows()
        assert now == before, (now, before)
        if (c := one(out, ".tar.zst")):
            c.unlink()
    assert len(missed) <= len(plan) // 3, missed
    assert not {"snapshot", "opening the volume for raw NTFS reads", "verify"} & set(missed), missed


def stop():
    before = shadows()
    out = base / "stop"
    p = start(out, "--profile", "quick")
    assert until(p, out, lambda s: s.get("files_stored", 0) > 0 and any(
        m["state"] == "present" for m in s["made"]))
    assert shadows() != before
    t = time.time()
    os.kill(p.pid, signal.CTRL_BREAK_EVENT)
    assert p.wait(60) == 1, p.returncode
    st = load(out, ".status.json")
    assert st["state"] == "interrupted" and st["made"][0]["state"] == "removed", st
    assert shadows() == before and not one(out, ".work")
    print(f"stop   ended {time.time() - t:.1f} s after Ctrl-Break, its snapshot gone: {st['error']}")


def clock():
    def serve(sock):
        while True:
            try:
                q, who = sock.recvfrom(512)
            except OSError:
                continue
            now = struct.pack(">Q", int((time.time() + 90 + NTP) * 2**32))
            sock.sendto(bytes([0x24, 2, 0, 0xEC]) + bytes(12) + now + q[40:48] + now + now, who)

    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    threading.Thread(target=serve, args=(s,), daemon=True).start()
    out = base / "clock"
    run("--foreground", "--profile", "quick", "--no-vss", "--time-server",
        f"127.0.0.1:{s.getsockname()[1]}", "--out", out, code=(0, 3))
    c = load(out, ".manifest.json")["clock"]
    print("clock ", json.dumps(c))
    # Windows' clock moves in steps of up to 16 ms
    assert abs(c["check"]["offset_ms"] - 90000) < 100 and not c["check"]["error"]
    boot = datetime.datetime.fromisoformat(powershell(
        "(Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString('s')"))
    mine = datetime.datetime.fromisoformat(c["boot_utc"][:19])
    assert abs((mine - boot).total_seconds()) < 30, (mine, boot)
    offset = int(powershell("[int]([TimeZoneInfo]::Local.GetUtcOffset([DateTime]::Now).TotalMinutes)"))
    assert c["utc_offset_minutes"] == offset
    zone = powershell("[TimeZoneInfo]::Local.Id")
    assert zone in c["time_zone"], (zone, c["time_zone"])


def tools():
    kit = base / "kit"
    (kit / "src/Windows/System32/drivers/etc").mkdir(parents=True)
    (kit / "src/Windows/System32/drivers/etc/hosts").write_text("x")
    exe = kit / "pounce.exe"
    exe.write_bytes(pathlib.Path(pounce).read_bytes())
    (kit / "pounce.toml").write_text('cleanup = true\nprofile = "quick"\n')
    (kit / "go-winpmem_x.exe").write_text("MZ")
    run("--foreground", "--source", kit / "src", "--out", kit / "out", code=0, exe=str(exe))
    assert sorted(x.name for x in kit.iterdir()) == ["out", "pounce.exe", "src"]
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\Session Manager") as k:
        later = winreg.QueryValueEx(k, "PendingFileRenameOperations")[0]
    assert any(x.lower().endswith(str(exe).lower()) for x in later), later
    print("tools  gone; pounce.exe goes at the next start")


def memory():
    """The driver is WinPmem's; driver-gone.ps1 has the last word on it."""
    out = base / "memory"
    p = start(out, "--profile", "quick", "--memory", "full")
    st = until(p, out, lambda s: any(m["kind"] == "driver" and m["state"] == "present" for m in s.get("made", [])))
    assert st, "no driver was loaded: " + (base / "memory.err").read_text()
    time.sleep(3)
    p.kill()
    p.wait()
    d = next(m for m in st["made"] if m["kind"] == "driver")
    there = subprocess.run(["sc", "query", d["service"]], capture_output=True, text=True).stdout
    assert "RUNNING" in there and os.path.exists(d["file"]), there
    after_kill(out)
    assert subprocess.run(["sc", "query", d["service"]], capture_output=True).returncode == 1060
    assert not os.path.exists(d["file"])
    one(out, ".tar.zst").unlink(missing_ok=True)
    print(f"memory killed with {d['service']} loaded; service and file gone")


for part in [globals()[x] for x in sys.argv[3:]] or (clock, tools, stop, kill):
    t = time.time()
    part()
    print(f"== {part.__name__} passed in {time.time() - t:.1f} s", flush=True)
