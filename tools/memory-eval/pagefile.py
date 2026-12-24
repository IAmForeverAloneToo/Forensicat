#!/usr/bin/env python3
"""Test tooling for .github/workflows/memory.yml: compare the page files
pounce took with what an NTFS reader that is not pounce's (dissect.ntfs) finds
on the disk, page by page. Run it as administrator.

  pagefile.py fill <file>                   take memory until Windows has put
                                            over 500 MiB in its page files,
                                            write <file>, and hold it
  pagefile.py compare <unpacked collection> the comparison

A page file nobody needed yet holds only zeros, so "not all zeros" says nothing
about pounce, and equal zeros say little: `compare` wants pages in use."""

import io
import json
import os
import subprocess
import sys
import time
from pathlib import Path

MIB = 1 << 20
PAGE = 4096
USED = 500  # MiB


class Volume(io.RawIOBase):
    """A volume device, which Windows lets be read in whole sectors only."""

    def __init__(self, drive):
        self.disk = open(rf"\\.\{drive}:", "rb", buffering=0)
        self.pos, self.at, self.block = 0, -1, b""

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self.pos

    def seek(self, to, whence=io.SEEK_SET):
        if whence == io.SEEK_END:
            raise io.UnsupportedOperation("the end of a volume")
        self.pos = to if whence == io.SEEK_SET else self.pos + to
        return self.pos

    def readinto(self, out):
        at = self.pos // MIB * MIB
        if at != self.at:
            self.disk.seek(at)
            self.block, self.at = self.disk.read(MIB), at
        part = self.block[self.pos - at :][: len(out)]
        out[: len(part)] = part
        self.pos += len(part)
        return len(part)

    def read(self, n=-1):
        got = bytearray()
        while len(got) < n:
            part = bytearray(n - len(got))
            if not (k := self.readinto(part)):
                break
            got += part[:k]
        return bytes(got)


def in_use():
    """MiB Windows says are in use in each page file."""
    ps = "ConvertTo-Json @(Get-CimInstance Win32_PageFileUsage | Select-Object Name, CurrentUsage)"
    r = subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True, text=True, check=True)
    return {f["Name"]: f["CurrentUsage"] for f in json.loads(r.stdout)}


def fill(ready):
    held = []
    while sum((used := in_use()).values()) < USED:
        if len(held) >= 400:
            raise SystemExit(f"no page file in use after {len(held) * 100} MiB: {used}")
        # random, so that no two pages are alike
        held += [os.urandom(100 * MIB) for _ in range(5)]
    print(f"      holding {len(held) * 100} MiB, page files (MiB in use): {used}", flush=True)
    ready.write_text("ready")
    time.sleep(3600)


def compare(root):
    from dissect.ntfs import NTFS

    failures = used = 0
    taken = sorted((root / "12_Memory/files").glob("*/pagefile.sys"))
    for copy in taken:
        drive = copy.parent.name
        disk = NTFS(Volume(drive)).mft.get("pagefile.sys").open()
        pages = zeros = same = 0
        with copy.open("rb") as f:
            while ours := f.read(MIB):
                theirs = disk.read(len(ours))
                for i in range(0, len(ours), PAGE):
                    page = ours[i : i + PAGE]
                    if not any(page):
                        zeros += 1
                    else:
                        pages += 1
                        same += page == theirs[i : i + PAGE]
        used += pages
        # Windows goes on writing to it, so not every page is still the same
        ok = same * 2 >= pages
        failures += not ok
        print(
            f"{'ok   ' if ok else 'FAIL '} {drive}: {copy.stat().st_size} bytes, {zeros} pages of zeros;"
            f" {same} of the {pages} others are on the disk at the same place"
        )
    ok = used * PAGE >= 100 * MIB
    failures += not ok
    print(f"{'ok   ' if ok else 'FAIL '} {len(taken)} page file(s) with {used} pages in use")
    if failures:
        raise SystemExit(f"{failures} check(s) failed")


if sys.argv[1] == "fill":
    fill(Path(sys.argv[2]))
else:
    compare(Path(sys.argv[2]))
