#!/usr/bin/env python3
"""Check the memory in a collection against what marker.c says is where:

  check_memory.py <folder with one collection> --planted <folder> [--image] [--dumps]
  check_memory.py <folder with one collection> --blocked <text>

<planted> holds what guest.sh wrote: marker.1 and marker.2 (each page's address before and
after the run), gone.1, iomem.txt, kernel.txt and the process IDs. --image checks the image of physical memory,
--dumps the core files of the planted processes. With --blocked the image must be missing and
reported as failed, with <text> as the reason. Exits 1 if anything is not as it should be.
"""
import argparse, json, pathlib, struct, subprocess, sys, tarfile

ap = argparse.ArgumentParser()
ap.add_argument("folder", type=pathlib.Path)
ap.add_argument("--planted", type=pathlib.Path)
ap.add_argument("--image", action="store_true")
ap.add_argument("--dumps", action="store_true")
ap.add_argument("--blocked")
a = ap.parse_args()
PAGE, MASK, bad = 4096, (1 << 64) - 1, []


def ok(cond, what):
    print(("ok         " if cond else "NOT OK     ") + what)
    if not cond:
        bad.append(what)
    return cond


def marker(name):
    """pid, and (virtual, physical, the page's bytes) of each page."""
    lines = (a.planted / name).read_text().splitlines()
    pid, seed = lines[0].split()
    seed, out = int(seed, 16), []
    for i, l in enumerate(lines[1:]):
        v, p = (int(x, 16) for x in l.split())
        words = [((seed ^ w) * 0x9E3779B97F4A7C15) & MASK for w in range(i * 512, i * 512 + 512)]
        out.append((v, p, struct.pack("<512Q", *words)))
    return int(pid), out


def exactly(f, n):
    b = f.read(n)
    if len(b) != n:
        raise SystemExit(f"the image ends early: {len(b)} of {n} bytes")
    return b


def image(f, size, want, banner):
    """Read a LiME image once. Returns its ranges, how many of `want` (address to page) are
    right, wrong and not there, and whether `banner` is in it."""
    ranges, good, wrong, seen, tail, left = [], 0, [], False, b"", size
    while left:
        magic, version, start, last, zero = struct.unpack("<IIQQQ", exactly(f, 32))
        assert (magic, version, zero) == (0x4C694D45, 1, 0), "a LiME header"
        ranges.append((start, last))
        at, left, tail = start, left - 32, b""
        while at <= last:
            b = exactly(f, min(1 << 20, last + 1 - at))
            seen = seen or banner in tail + b
            tail = b[-len(banner):]
            for p in range((at + PAGE - 1) // PAGE * PAGE, at + len(b) - PAGE + 1, PAGE):
                page = want.get(p)
                if page is not None:
                    if b[p - at:p - at + PAGE] == page:
                        good += 1
                    else:
                        wrong.append(p)
            at += len(b)
            left -= len(b)
    return ranges, good, wrong, seen


def core(b):
    """The memory in an ELF core file: (address, file offset, size), and its notes' types."""
    assert b[:7] == b"\x7fELF\x02\x01\x01" and struct.unpack_from("<H", b, 16)[0] == 4, "a core file"
    at, n = struct.unpack_from("<Q", b, 32)[0], struct.unpack_from("<H", b, 56)[0]
    load, notes = [], []
    for i in range(n):
        kind, _, off, v, _, size, _, _ = struct.unpack_from("<IIQQQQQQ", b, at + i * 56)
        if kind == 1:
            load.append((v, off, size))
        elif kind == 4:
            p = off
            while p < off + size:
                n1, n2, t = struct.unpack_from("<III", b, p)
                notes.append(t)
                p += 12 + (n1 + 3) // 4 * 4 + (n2 + 3) // 4 * 4
    return load, notes


[mf] = a.folder.glob("*.manifest.json")
m = json.loads(mf.read_text())
targets = {t["id"]: t for t in m["targets"]}
img = targets["memory.image"]
files = {f["path"]: f for f in m["files"]}
if a.blocked is not None:
    ok(img["status"] == "failed", f"the image is reported as {img['status']}")
    ok(any("memory capture blocked: " in n and a.blocked in n for n in img["notes"]), f"and why: {img['notes']}")
    ok(not any("physical_memory" in p for p in files), "there is no image that could be taken for one")
    sys.exit(bool(bad))

want = {}
if a.image:
    ok(img["status"] == "collected", f"the image is reported as {img['status']}: {img['notes']}")
    before, after = marker("marker.1")[1], marker("marker.2")[1]
    want = {x[1]: x[2] for x, y in zip(before, after) if x[1] and x[1] == y[1]}
    # of the others nothing can be said: the kernel moved them while the image was taken
    ok(len(want) >= len(before) / 4, f"{len(want)} of {len(before)} numbered pages were at one place all the time")
planted = {p.stem: p.read_text().strip() for p in a.planted.glob("*.pid")}
dumped = {}
[col] = a.folder.glob("*.tar.zst")
z = subprocess.Popen(["zstd", "-dcq", "--long=31", str(col)], stdout=subprocess.PIPE)
with tarfile.open(fileobj=z.stdout, mode="r|") as t:
    for e in t:
        if a.image and e.name == "12_Memory/physical_memory.lime":
            banner = b"Linux version " + (a.planted / "kernel.txt").read_text().strip().encode() + b" ("
            ranges, good, wrong, seen = image(t.extractfile(e), e.size, want, banner)
            ok(good == len(want) and not wrong,
               f"numbered pages at their physical address: {good} right, {len(wrong)} wrong, {len(want) - good - len(wrong)} not in the image")
            iomem = [l.split(" : ")[0].split("-") for l in (a.planted / "iomem.txt").read_text().splitlines()
                     if l.endswith(" : System RAM") and l[0] != " "]
            iomem, joined = [(int(x, 16), int(y, 16)) for x, y in iomem], []
            borders = {x // PAGE * PAGE for r in iomem for x in (r[0], r[1] + 1) if x % PAGE}
            for x, y in iomem:
                if joined and joined[-1][1] + 1 == x:
                    joined[-1] = (joined[-1][0], y)
                else:
                    joined.append((x, y))
            ok(ranges == joined, f"it holds the {len(ranges)} ranges that /proc/iomem lists, {sum(y - x + 1 for x, y in ranges) >> 20} MiB")
            ok(seen, "the kernel's own version text is in it")
        elif a.image and e.name == "12_Memory/physical_memory.json":
            about = json.load(t.extractfile(e))
            # UEFI firmware can have the kernel list its memory in parts that end inside a page. /proc/kcore has whole ones only
            gone = {r["start"] + i for r in about["not_in_source"] for i in range(0, r["length"], PAGE)}
            ok(about["unreadable_bytes"] == 0 and gone <= borders,
               f"nothing is missing from it but {len(gone)} pages where /proc/iomem has a border inside the page, says physical_memory.json")
            print("          ", {k: about[k] for k in ("source", "refused", "lockdown", "kernel_release", "started_utc", "finished_utc")})
        elif e.name.startswith("12_Memory/processes/") and e.name.endswith(".core") and e.size < 1 << 28:
            dumped[e.name.rsplit("_", 1)[1][:-5]] = (e.name, t.extractfile(e).read())
if z.wait():
    ok(False, "zstd could not read the collection")
if a.dumps:
    for name, pid in planted.items():
        if not ok(pid in dumped, f"the process {name} ({pid}) is dumped"):
            continue
        where, b = dumped[pid]
        load, notes = core(b)
        ok(files[where]["status"] == "complete" and notes[0] == 1 and notes[-3:] == [3, 6, 0x46494C45], f"  {where}: {files[where]['status']}, notes {notes}")
        if (a.planted / f"{name}.1").exists():
            _, pages = marker(f"{name}.1")
            right = sum(any(v <= x[0] < v + n and b[off + x[0] - v:off + x[0] - v + PAGE] == x[2] for v, off, n in load) for x in pages)
            ok(right == len(pages), f"  numbered pages at their address in it: {right} of {len(pages)}")
    for i in ("memory.process_deleted_image", "memory.process_open_folder", "memory.process_outside_connection"):
        ok(targets[i]["status"] == "collected", f"{i}: {targets[i]['status']} {targets[i]['notes']}")
print("memory OK" if not bad else f"{len(bad)} NOT OK")
sys.exit(bool(bad))
