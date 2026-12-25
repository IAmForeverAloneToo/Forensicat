#!/usr/bin/env python3
"""Times two builds of forensicat on the same public samples and compares what they wrote.

usage: python3 -I tools/speed.py <old forensicat> <new forensicat> <samples> <new work dir> [--copies N] [--runs N]

<samples> is what scripts/fetch_samples.py makes of tests/fixtures/samples.lock. The input is N
copies of its largest $MFT (default 24) and three of its event logs, so most of the time goes
into what is made from the timeline. Runs alternate between the two builds. Prints the seconds
each step was finished after, the CPU time and the peak memory. Exit status 1 when any output
differs (tools/compare_runs.py).
"""
import argparse
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

ap = argparse.ArgumentParser()
for a in ("old", "new", "samples", "work"):
    ap.add_argument(a, type=Path)
ap.add_argument("--copies", type=int, default=24)
ap.add_argument("--runs", type=int, default=2)
a = ap.parse_args()

a.work.mkdir()
tree = a.work / "input"
mft = max(a.samples.glob("omerbenamram-mft/**/*"), key=lambda p: p.stat().st_size if p.is_file() else 0)
for i in range(a.copies):
    d = tree / f"H{i + 1:02}" / "C"
    d.mkdir(parents=True)
    shutil.copyfile(mft, d / "$MFT")
for i in range(3):
    shutil.copytree(a.samples / "omerbenamram-evtx", tree / f"L{i + 1}")
print(f"input: {sum(p.stat().st_size for p in tree.rglob('*') if p.is_file()) / 1e6:.0f} MB, {os.cpu_count()} cores")

for run in range(a.runs):
    for name, exe in (("old", a.old), ("new", a.new)):
        out = a.work / name
        shutil.rmtree(out, ignore_errors=True)
        t0 = time.time()
        pid = subprocess.Popen([exe.resolve(), "timeline", tree, "--out", out], stderr=subprocess.DEVNULL).pid
        _, status, used = os.wait4(pid, 0)
        took = time.time() - t0
        code = os.waitstatus_to_exitcode(status)
        if code not in (0, 3):
            sys.exit(f"{exe}: exit {code}")
        steps = ", ".join(
            f"{f} after {(out / f).stat().st_mtime - t0:.0f} s"
            for f in ("timeline.jsonl", "timeline.l2t.csv", "pivots/logon.jsonl")
        )
        print(f"{name}: {took:.0f} s ({steps}), CPU {used.ru_utime + used.ru_stime:.0f} s, {used.ru_maxrss // 1024} MiB", flush=True)
with open(a.work / "new" / "timeline.jsonl", "rb") as f:
    print(f"{sum(1 for _ in f)} events")
sys.exit(subprocess.run([sys.executable, "-I", Path(__file__).with_name("compare_runs.py"), a.work / "old", a.work / "new"]).returncode)
