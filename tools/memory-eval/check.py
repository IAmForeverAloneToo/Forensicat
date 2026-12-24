#!/usr/bin/env python3
"""Test tooling for .github/workflows/memory.yml: check what pounce took of
the memory against what plant.ps1 planted.

  check.py <unpacked collection> <planted.json> <image> [--image-only | --by-hand]

Volatility 3 must find the marker process in the image and the marker in that
process's memory. The dumps must be those the rules ask for.

--by-hand is for a run on a computer in use: made without --lsass, so there
must be no dump of it, and on a Windows that may refuse to delete a running
program, which leaves the rule for those unchecked."""

import json
import mmap
import re
import struct
import subprocess
import sys
from pathlib import Path

root, planted, image = (Path(a) for a in sys.argv[1:4])
image_only = "--image-only" in sys.argv
by_hand = "--by-hand" in sys.argv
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


def vol(*args, dtb=None, needed=True):
    """A plugin's rows. With `dtb`, Volatility is told where the System
    process's page tables are; without, it looks for them itself."""
    cmd = [sys.executable, "-I", "-c", VOL, "-vv", "-q", "-r", "json"]
    if dtb is None:
        cmd += ["-f", str(image)]
    else:
        layer = "kernel.layer_name"
        config = root / "volatility.json"
        config.write_text(json.dumps({
            f"{layer}.class": "volatility3.framework.layers.intel.WindowsIntel32e",
            f"{layer}.page_map_offset": dtb,
            f"{layer}.memory_layer.class": "volatility3.framework.layers.physical.FileLayer",
            f"{layer}.memory_layer.location": image.resolve().as_uri(),
        }))
        cmd += ["-c", str(config)]
    r = subprocess.run([*cmd, *args], capture_output=True, text=True, encoding="utf-8", timeout=1200)
    if r.returncode:
        if not needed:
            return None
        said = [x for x in r.stderr.splitlines() if re.search("automagic|ERROR|WARNING|Unsatisfied", x)]
        print(r.stdout[-2000:], "\n".join(said[-60:]))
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
        if key == "gone" and by_hand and not want["gone_deleted"]:
            print(f"SKIPPED  {t}: Windows refused to delete the running program")
            continue
        pid = f"({want[key + '_pid']})"
        check(any(pid in n for n in targets[t].get("notes") or []), f"{t} picked {key}")
    lsass = root / "12_Memory/lsass/lsass.dmp"
    if by_hand:
        check(not lsass.exists(), "lsass.exe was not dumped, as nobody asked for it")
    else:
        check(lsass.is_file() and lsass.stat().st_size > 1 << 20, "lsass.exe was dumped, as asked")
    # what is in them, pagefile.py checks
    page = {p.parent.name: p.stat().st_size for p in (root / "12_Memory/files").glob("*/pagefile.sys")}
    check(bool(page), f"a page file was taken: {page}")

# where the System process's page tables are, and where the kernel is
if image_only:
    said = (root / "12_Memory/memory_tool_output.txt").read_text("utf-8")
    cr3, base = (int(re.search(rf"\b{k}: (0x[0-9a-f]+)", said)[1], 16) for k in ("CR3", "KernelBase"))
else:
    cr3, base = int(about["cr3"], 16), int(about["kernel_base"], 16)
cr3 &= ~0xFFF
with image.open("rb") as f:
    f.seek(cr3)
    tables = struct.unpack("<512Q", f.read(4096))
selves = [i for i, e in enumerate(tables) if e & 1 and e & 0xFFFFFFFFFF000 == cr3]
check(len(selves) == 1, f"the page tables at {cr3:#x} are in the image and name themselves: {selves}")

# a page that repeats the one before it: a driver that maps page after page at
# one address must not give the page it had there before
repeats = pages = 0
with image.open("rb") as f:
    last = b""
    while block := f.read(1 << 22):
        for i in range(0, len(block), 4096):
            page = block[i : i + 4096]
            if page != page[:8] * 512:
                pages += 1
                repeats += page == last
            last = page
print(f"      {repeats} of {pages} pages with content repeat the page before them")
check(repeats * 100 <= pages, "under 1% of the pages repeat the page before them")


class Lost(Exception):
    """An address that the image does not lead to."""


def follow(top, address, say=True, table_only=False):
    """Where `address` is in physical memory, by the page tables at `top`, as
    the processor looks it up (Intel SDM volume 3, 4-level paging). A page
    that Windows only marked as in transition is still in its place. With
    `table_only`, where the last table is."""
    lost = [] if image_only else [(r["start"], r["start"] + r["length"]) for r in about["unreadable"]]
    table = top & 0xFFFFFFFFFF000
    with image.open("rb") as f:
        for level, shift in (("PML4", 39), ("PDPT", 30), ("PD", 21), ("PT", 12)):
            where = f"{level} at {table:#x}"
            if table_only and shift == 12:
                return table
            if any(a <= table < b for a, b in lost):
                raise Lost(f"{where} is in a range that could not be read")
            f.seek(table)
            page = f.read(4096)
            if not any(page):
                raise Lost(f"{where} is all zeros")
            index = address >> shift & 511
            entry = struct.unpack_from("<Q", page, index * 8)[0]
            if say:
                print(f"        {where}: entry {index} is {entry:#x}")
            in_transition = shift == 12 and entry & 0xC00 == 0x800
            if not entry & 1 and not in_transition:
                raise Lost(f"{where}: entry {index} is {entry:#x}, not present")
            table = entry & 0xFFFFFFFFFF000
            if shift in (30, 21) and entry & 0x80:
                break
        size = 1 << shift
        found = (table & ~(size - 1)) + (address & size - 1)
        if any(a <= found < b for a, b in lost):
            raise Lost(f"the page at {found & ~0xFFF:#x} is in a range that could not be read")
        return found


def read(top, address, size, say=False):
    """`size` bytes at `address`, each page looked up for itself: two pages in
    a row are often far apart in physical memory."""
    out = b""
    with image.open("rb") as f:
        while len(out) < size:
            f.seek(follow(top, address + len(out), say))
            out += f.read(min(size - len(out), 4096 - (address + len(out)) % 4096))
    return out


def explain(process):
    """Without Volatility: does the image lead to the marker, and if not,
    where does the way end?"""
    try:
        # _KPROCESS.DirectoryTableBase is at 0x28 in every 64-bit Windows
        top = struct.unpack("<Q", read(cr3, process + 0x28, 8))[0]
        print(f"      process at {process:#x}, its page tables at {top:#x}, marker at {want['marker_at']:#x}")
        there = read(top, want["marker_at"], len(want["marker"]), say=True) == want["marker"].encode()
        print(f"      where the tables lead, the marker {'is' if there else 'is NOT'}")
        return there
    except Lost as e:
        print(f"      the way to the marker ends: {e}")
        return False


def where_is(text):
    """Every place in the image that holds `text`."""
    found = []
    with image.open("rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as m:
        at = -1
        while len(found) < 20 and (at := m.find(text.encode(), at + 1)) >= 0:
            found.append(hex(at))
    return found


def numbered(process):
    """The numbered pages of pages.cs, each looked up and compared whole: how
    many there are, how many could not be read, how many are not where the
    page tables say, and the mixed ones, which start right and go on wrong."""
    top = struct.unpack("<Q", read(cr3, process + 0x28, 8))[0]
    lost = [] if image_only else about["unreadable"]
    lost = {p for r in lost for p in range(r["start"], r["start"] + r["length"], 4096)}
    first, size = want["pages_at"], want["pages_size"]
    seed = struct.pack("<q", want["pages_seed"])
    unread, moved, mixed, table, at_table = 0, 0, [], None, None
    with image.open("rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as m:
        for address in range(first, first + size, 4096):
            if address >> 21 != at_table:
                at_table = address >> 21
                try:
                    table = follow(top, address, say=False, table_only=True)
                    table = None if table in lost else struct.unpack("<512Q", m[table : table + 4096])
                except Lost as e:
                    if "could not be read" not in str(e):
                        raise
                    table = None
            entry = table[address >> 12 & 511] if table else 0
            at = entry & 0xFFFFFFFFFF000
            number = seed + struct.pack("<Q", address)
            if not table or at in lost:
                unread += 1
            elif not entry & 1 or m[at : at + 16] != number:
                moved += 1
            elif m[at : at + 4096] != number * 256:
                mixed.append(f"{address:#x} at {at:#x}")
    return size // 4096, unread, moved, mixed


# Volatility 3 looks for page tables in a few ranges of addresses only, which
# those of the System process may miss. Told where they are, it has to work.
alone = vol("windows.info", needed=False)
print("      Volatility finds the page tables by itself:", "yes" if alone else "no")
info = {r["Variable"]: r["Value"] for r in vol("windows.info", dtb=cr3)}
print("      " + json.dumps(info))
# it leaves out the address's upper 16 bits
check(int(info["Kernel Base"], 16) == base & (1 << 48) - 1, "Volatility finds the kernel where the driver says")
LISTED = "Volatility lists the marker process"
FOUND = "Volatility finds the marker in that process's memory"
pid = want["marker_pid"]
ps = vol("windows.pslist", "--pid", str(pid), dtb=cr3)
print("      ", ps)
check(any(p["ImageFileName"].startswith("fcat-marker") for p in ps), LISTED)
hits = vol("windows.vadregexscan", "--pid", str(pid), "--pattern", want["marker"], dtb=cr3)
print("      hits:", len(hits))
leads = explain(ps[0]["Offset(V)"]) if ps else False
if not hits or not leads:
    print("      the marker is in the image at:", where_is(want["marker"]) or "no place")
    areas = vol("windows.vadinfo", "--pid", str(pid), dtb=cr3)
    print(
        f"      Volatility lists {len(areas)} memory areas of the process, with the marker's address in",
        [f"{a['Start VPN']:#x}-{a['End VPN']:#x}" for a in areas if a["Start VPN"] <= want["marker_at"] <= a["End VPN"]],
    )
check(bool(hits), FOUND)

# Windows can move many pages while an image is taken, and then a process may be
# lost in it whoever reads. The numbered pages tell that from a reading fault
MANY = 1000
ps = vol("windows.pslist", "--pid", str(want["pages_pid"]), dtb=cr3)
try:
    pages, unread, moved, mixed = numbered(ps[0]["Offset(V)"]) if ps else (0, 0, 0, [])
except Lost as e:
    print(f"      the way to the numbered pages ends: {e}")
    pages, unread, moved, mixed = 0, 0, 0, []
print(f"      of {pages} numbered pages {unread} could not be read, {moved} are not in their place, {len(mixed)} are mixed: {mixed[:8]}")
if image_only:
    # how WinPmem's own program reads is not pounce's doing
    print("      mixed pages are not judged: the tool read this image, not pounce")
else:
    check(not mixed, "no numbered page goes on with another page's content")
    check(unread < 1 + pages // 50, "under 2% of the numbered pages could not be read")
if not pages or (moved >= MANY and set(failures) & {LISTED, FOUND}):
    if not set(failures) - {LISTED, FOUND}:
        print("\nUNDECIDED: Windows moved memory while this image was taken. This is not a pass: take another")
        raise SystemExit(3)

print()
if failures:
    raise SystemExit(f"{len(failures)} check(s) failed")
print("all checks passed")
