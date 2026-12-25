"""The folder indexes of an NTFS volume as Forensicat puts them in one file, built with The Sleuth Kit (test tooling only).

Forensicat reads the `$I30` index of every folder of a disk image as one made-up
file, <volume>/$I30 (docs/ntfs-deep.md). volume_file() builds the same file from
`fls` (the allocated folders), `istat` (which of them have an
$INDEX_ALLOCATION attribute named $I30) and `icat` (its bytes), so its SHA-256
can be compared with the one in Forensicat's manifest:

  for each folder, in order of its $MFT record number
    16 bytes   "forensicat i30" 1A 01
    8 bytes    the folder's record number, little-endian
    8 bytes    the length of its index, little-endian
    ...        the index ($INDEX_ALLOCATION:$I30)
    8 bytes    how many of those bytes could be read, little-endian

An index whose clusters are allocated but whose size is 0 (Windows makes
$Extend/$Deleted like that) holds no names, and Forensicat's image reader leaves
it out. istat prints the allocated size for it, and "init_size: 0".

Used by reference_tree.py and tsk_check.py.
"""
import re
import struct
import subprocess
from concurrent.futures import ThreadPoolExecutor

MAGIC = b"forensicat i30\x1a\x01"
ROOT = 5  # the root folder's record, which fls does not list


def run(*args):
    return subprocess.run(args, check=True, capture_output=True).stdout


def volume_file(img, offset_sectors):
    """The bytes of <volume>/$I30, or None when no folder outgrew its $MFT record."""
    off = ["-o", str(offset_sectors)]
    folders = {ROOT}
    for line in run("fls", "-r", "-D", "-u", "-p", *off, img).decode("utf-8", "surrogateescape").splitlines():
        m = re.match(r"(\S)/d (\*?) ?(\d+)-144-", line)
        if m and not m.group(2):
            folders.add(int(m.group(3)))

    def index(folder):
        text = run("istat", *off, img, str(folder)).decode("utf-8", "replace")
        m = re.search(r"^Type: \$INDEX_ALLOCATION \((160-\d+)\)\s+Name: \$I30\s.*init_size: (\d+)", text, re.M)
        return run("icat", *off, img, "%d-%s" % (folder, m.group(1))) if m and int(m.group(2)) else None

    out = []
    order = sorted(folders)
    with ThreadPoolExecutor(8) as pool:
        for folder, data in zip(order, pool.map(index, order)):
            if data is not None:
                n = len(data)
                out.append(MAGIC + struct.pack("<QQ", folder, n) + data + struct.pack("<Q", n))
    return b"".join(out) or None
