#!/usr/bin/env python3
"""parse.py <pounce> <forensicat> <results folder> [--live]: `pounce --parse`
with the real parser (docs/pounce.md, Collect and parse), on a made-up Windows tree.

  same      the timeline pounce has made is, byte for byte, what forensicat
            makes of a copy of the collection in another place, with other
            settings (tools/compare_runs.py); the same in parts, and detached
  parser    the parser killed: the collection is good, and says so
  pounce    pounce killed while the parser runs: the parser ends with it,
            the collection is good, and cleanup removes the half timeline
  stop      Ctrl-Break, or SIGTERM: the same, and nothing is left to clean up
  full_disk as root on Linux: the parser fills a small disk, and is stopped by what
            --min-free-space keeps; without that, the disk is full, and that is said
  live      with --live only, as administrator or root: this very machine collected with
            the quick profile (on Windows without the $MFT and the change journal, which
            would make it a matter of half an hour), and compared like the made-up tree

Linux and Windows. Python standard library only.
"""
import json
import os
import pathlib
import shutil
import signal
import subprocess
import sys
import time

WINDOWS = os.name == "nt"
base = pathlib.Path(sys.argv[3]).absolute() / "parse"
kit = base / "kit"
kit.mkdir(parents=True)
pounce = shutil.copy2(sys.argv[1], kit)
forensicat = shutil.copy2(sys.argv[2], kit)
compare = pathlib.Path(__file__).resolve().parent.parent / "compare_runs.py"
src = base / "src"


def call(*args, code):
    p = subprocess.run([str(a) for a in args], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=900)
    if p.returncode not in (code if isinstance(code, tuple) else (code,)):
        sys.exit(f"{args}: exit {p.returncode}, not {code}\n{p.stdout}{p.stderr}")
    return p.stdout + p.stderr


def tree(lines):
    """Files the parser makes events of; the more lines, the longer it takes."""
    log = src / "Windows/System32/LogFiles/Firewall/pfirewall.log"
    log.parent.mkdir(parents=True, exist_ok=True)
    with open(log, "w", newline="\r\n") as f:
        f.write("#Version: 1.5\n#Software: Microsoft Windows Firewall\n#Time Format: Local\n#Fields: date time action "
                "protocol src-ip dst-ip src-port dst-port size tcpflags tcpsyn tcpack tcpwin icmptype icmpcode info path pid\n")
        for i in range(lines):
            f.write(f"2026-11-{1 + i // 86400:02} {i // 3600 % 24:02}:{i // 60 % 60:02}:{i % 60:02} ALLOW TCP 10.0.0.1 "
                    f"192.0.2.{i % 250} {1024 + i % 60000} 443 0 - 0 0 0 - - - SEND {i % 9999}\n")
    h = src / "Users/bob/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt"
    h.parent.mkdir(parents=True, exist_ok=True)
    h.write_text("whoami\nGet-ChildItem\n")
    # a damaged event log: the parser says 3, which is not a failure
    e = src / "Windows/System32/winevt/Logs/broken.evtx"
    e.parent.mkdir(parents=True, exist_ok=True)
    e.write_bytes(b"ElfFile\0" + os.urandom(2_500_000))  # more than one part


def one(folder, end):
    v = [p for p in folder.iterdir() if p.name.endswith(end)]
    assert len(v) <= 1, v
    return v[0] if v else None


def status(folder):
    try:
        return json.loads(one(folder, ".status.json").read_text(encoding="utf-8"))
    except (OSError, ValueError, AttributeError):
        return {}  # not there yet, or being replaced


def options(out, more):
    return [pounce, "--source", str(src), "--parse", "--out", str(out), *more]


def alive(pid):
    if WINDOWS:
        t = subprocess.run(["tasklist", "/FI", f"PID eq {pid}", "/NH"], capture_output=True, text=True).stdout
        return "forensicat" in t
    try:
        return open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()[0] not in "ZX"
    except OSError:
        return False


def start(name, *more):
    """A run whose parser is at work: its folder, its process, its status."""
    out = base / name
    p = subprocess.Popen(options(out, ["--foreground", *more]), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         **({"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP} if WINDOWS else {}))
    end = time.time() + 300
    while time.time() < end:
        st = status(out) if out.exists() else {}
        x = st.get("parse") or {}
        # its work folder: it has begun
        if x.get("pid") and x["state"] == "running" and (pathlib.Path(x["output"]) / ".forensicat-work").exists():
            assert st["state"].startswith("complete") and st["exit_code"] in (0, 3), st
            t = call(pounce, "status", out, code=5)
            assert "can be fetched" in t, t
            assert "still going" in call(pounce, "cleanup", out, code=5)
            assert alive(x["pid"])
            return out, p, st
        assert p.poll() is None, f"it ended before the parser was seen at work: {st}"
        time.sleep(0.01)
    sys.exit("waited five minutes")


def good(out, state, how):
    """The collection is as good as without --parse; the timeline is not there."""
    st = status(out)
    assert st["state"].startswith("complete") and st["exit_code"] in (0, 3) and not st["error"], st
    assert st["parse"]["state"] == state and how in st["parse"]["error"], st["parse"]
    assert not one(out, ".timeline") and not one(out, ".work") and not one(out, ".tmp"), list(out.iterdir())
    any_part = next(p for p in sorted(out.iterdir()) if ".tar.zst" in p.name)
    call(pounce, "verify", any_part, code=(0, 3))
    call(pounce, "status", out, code=6)
    assert "no run in" in call(pounce, "cleanup", out, code=0)


def elsewhere(out, at_least):
    """Parse a copy of the collection as another machine would, and compare."""
    st = status(out)
    # the collection's own exit code, whatever the parser's
    call(pounce, "status", out, code=st["exit_code"])
    x = st["parse"]
    assert st["exit_code"] in (0, 3) and x["state"].startswith("complete"), st
    there = base / f"{out.name}-there"
    there.mkdir()
    for p in out.iterdir():
        if ".tar.zst" in p.name or p.name.endswith(".manifest.json"):
            shutil.copy2(p, there)
    files = sorted(p for p in there.iterdir() if ".tar.zst" in p.name)
    call(shutil.copy2(forensicat, there), "timeline", files[0], "--out", there / "out",
         "--workers", "3", "--sort-memory-mb", "16", code=x["exit_code"])
    said = call(sys.executable, "-I", compare, there / "out", one(out, ".timeline"), code=0)
    with open(there / "out/timeline.jsonl", "rb") as f:
        n = sum(1 for _ in f)
    assert n >= at_least and "timeline.jsonl" in said, (n, said)
    print(f"same   {out.name}: {n} events, {len(files)} file(s), parser's exit status {x['exit_code']}; equal in both places")
    call(pounce, "cleanup", one(out, ".status.json"), "--output", code=0)
    assert not list(out.iterdir()), list(out.iterdir())
    shutil.rmtree(there)
    return len(files), x


def same():
    for name, more in [("plain", ["--foreground"]), ("parts", ["--foreground", "--part-size", "1MiB", "--priority"]), ("detached", [])]:
        out = base / name
        call(*options(out, more), code=0)
        end = time.time() + 300
        while subprocess.run([pounce, "status", str(out)], capture_output=True).returncode == 5 and time.time() < end:
            time.sleep(0.2)
        files, x = elsewhere(out, 20_000)
        assert x["exit_code"] == 3 and (files > 1) == (name == "parts"), (files, x)


def live():
    out = base / "live"
    args = [pounce, "--foreground", "--profile", "quick", "--parse", "--out", out]
    if WINDOWS:
        t = base / "targets.yaml"
        t.write_text("targets:\n" + "".join(
            f"  - {{id: {i}, phase: filesystem, kind: file, scope: system, path: Windows/win.ini, "
            f"dest: 01_FileSystem/{i}.ini, upstream: none, profiles: [quick]}}\n"
            for i in ("filesystem.ntfs_metadata", "filesystem.usn_fsutil")))
        args += ["--targets", t]
    t = time.time()
    call(*args, code=(0, 3))
    print(f"live   collected and parsed in {time.time() - t:.0f} s")
    m = json.loads(one(out, ".manifest.json").read_text(encoding="utf-8"))
    assert m["host"]["source"] == "live" and m["settings"]["parse"] == {"value": True, "source": "flag"}, m["settings"]
    if WINDOWS:
        assert m["snapshots"] and all(s["state"] == "removed" for s in m["snapshots"]), m["snapshots"]
    elsewhere(out, 1000)


def parser():
    out, p, st = start("parser")
    os.kill(st["parse"]["pid"], signal.SIGTERM if WINDOWS else signal.SIGKILL)
    assert p.wait(60) == 6, p.returncode
    good(out, "failed", "the parser failed")


def pounce_killed():
    out, p, st = start("pounce")
    p.kill()
    p.wait(60)
    end = time.time() + 10
    while alive(st["parse"]["pid"]):
        assert time.time() < end, "the parser outlived pounce"
        time.sleep(0.05)
    assert one(out, ".timeline")
    t = call(pounce, "status", out, code=6)
    assert "pounce cleanup" in t and '"state": "complete' in t, t
    call(pounce, "cleanup", out, code=0)
    good(out, "interrupted", "before the parser was done")


def stop():
    out, p, st = start("stop", "--part-size", "1MiB")
    p.send_signal(signal.CTRL_BREAK_EVENT if WINDOWS else signal.SIGTERM)
    assert p.wait(60) == 6, p.returncode
    assert not alive(st["parse"]["pid"])
    good(out, "interrupted", "stopped by")


def full_disk():
    for size, keep, how in [(400, "200MiB", "the parser was stopped"), (80, "0", "No space left")]:
        disk = base / f"disk{size}"
        disk.mkdir()
        subprocess.run(["mount", "-t", "tmpfs", "-o", f"size={size}m", "tmpfs", disk], check=True)
        try:
            call(pounce, "--foreground", "--source", src, "--parse", "--min-free-space", keep, "--out", disk, code=6)
            v = os.statvfs(disk)
            assert v.f_bavail * v.f_frsize > size - 20 << 20, "the half timeline is still there"
            good(disk, "failed", how)
            print(f"full   {status(disk)['parse']['error']}")
        finally:
            subprocess.run(["umount", disk], check=True)


root = not WINDOWS and os.geteuid() == 0
tree(20_000)
for part in (same, parser, pounce_killed, stop, *([full_disk] if root else []), *([live] if sys.argv[4:] == ["--live"] else [])):
    t = time.time()
    if part is parser:
        tree(200_000)  # long enough to be met at work
    part()
    print(f"== {part.__name__} passed in {time.time() - t:.1f} s", flush=True)
