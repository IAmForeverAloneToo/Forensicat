#!/usr/bin/env python3
"""Test tooling for .github/workflows/memory.yml: check what pounce took of
the memory against what plant.ps1 planted.

  check.py <unpacked collection> <planted.json> <image> [--image-only]

Volatility 3 must find the marker process in the image and the marker in that
process's memory. The dumps must be those the rules ask for."""

import json
import mmap
import subprocess
import sys
from pathlib import Path

root, planted, image = (Path(a) for a in sys.argv[1:4])
image_only = "--image-only" in sys.argv
want = json.loads(planted.read_text("utf-8-sig"))
manifest = json.loads((root / "manifest.json").read_text("utf-8"))
failures = []
# what the "vol" program that pip installs runs
VOL = "import sys; sys.argv[0] = 'vol'; from volatility3.cli import main; main()"


def check(ok, what):
    print(("ok    " if ok else "FAIL  ") + what)
    if not ok:
        failures.append(what)


def holds(path, text):
    with path.open("rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as m:
        return m.find(text.encode()) >= 0


def vol(*args):
    cmd = [sys.executable, "-I", "-c", VOL, "-q", "-r", "json", "-f", str(image), *args]
    r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", timeout=1200)
    if r.returncode:
        print(r.stdout[-2000:], r.stderr[-4000:])
        raise SystemExit(f"Volatility failed: {args}")
    return json.loads(r.stdout[r.stdout.index("[") :])


targets = {t["id"]: t for t in manifest["targets"]}
files = {f["path"]: f for f in manifest["files"]}
for t in targets.values():
    if t["id"].startswith("memory"):
        print(f"      {t['id']}: {t['status']} {t.get('notes')}")

check(targets["memory.image"]["status"] == "collected", "the image target is collected")
print(f"      image: {image.stat().st_size} bytes")

if not image_only:
    about = json.loads((root / "12_Memory/physical_memory.json").read_text("utf-8"))
    print("      " + json.dumps({k: v for k, v in about.items() if k not in ("unreadable", "tool")}))
    print("      first unreadable:", about["unreadable"][:12])
    last = about["ranges"][-1]
    check(
        image.stat().st_size == about["size"] == last["start"] + last["length"],
        "the image ends where the last memory range does",
    )
    check(about["unreadable_bytes"] < about["memory_bytes"] // 50, "under 2% could not be read")

    dumps = {p.name: p for p in (root / "12_Memory/processes").glob("*.dmp")}
    print("      dumps:", {n: p.stat().st_size for n, p in dumps.items()})
    for key, name in [
        ("marker", "fcat-marker.exe"),
        ("gone", "fcat-gone.exe"),
        ("connected", "powershell.exe"),
    ]:
        n = f"{name}_{want[key + '_pid']}.dmp"
        ok = n in dumps
        check(ok, f"{n} was dumped")
        if ok:
            check(dumps[n].read_bytes()[:4] == b"MDMP", f"{n} is a minidump")
            if key != "connected":
                check(holds(dumps[n], want[key]), f"{n} holds its marker")
    by = {
        "marker": "memory.process_unsigned",
        "gone": "memory.process_deleted_image",
        "connected": "memory.process_outside_connection",
    }
    for key, t in by.items():
        pid = f"({want[key + '_pid']})"
        check(any(pid in n for n in targets[t].get("notes") or []), f"{t} picked {key}")
    lsass = root / "12_Memory/lsass/lsass.dmp"
    check(lsass.is_file() and lsass.stat().st_size > 1 << 20, "lsass.exe was dumped, as asked")
    page = [p for p in (root / "12_Memory/files").glob("*/pagefile.sys")]
    check(bool(page), "a page file was taken")
    for p in page:
        with p.open("rb") as f:
            some = any(any(f.read(1 << 20)) for _ in range(64))
        check(some, f"{p.parent.name}: {p.stat().st_size} bytes, not all zeros")

info = {r["Variable"]: r["Value"] for r in vol("windows.info")}
print("      " + json.dumps(info))
if not image_only:
    check(int(info["Kernel Base"], 16) == int(about["kernel_base"], 16), "Volatility finds the kernel where the driver says")
pid = want["marker_pid"]
ps = vol("windows.pslist", "--pid", str(pid))
print("      ", ps)
check(any(p["ImageFileName"].startswith("fcat-marker") for p in ps), "Volatility lists the marker process")
hits = vol("windows.vadregexscan", "--pid", str(pid), "--pattern", want["marker"])
print("      hits:", len(hits))
check(bool(hits), "Volatility finds the marker in that process's memory")

print()
if failures:
    raise SystemExit(f"{len(failures)} check(s) failed")
print("all checks passed")
