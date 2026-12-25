"""Make the inputs a fuzzing run starts from (docs/hostile-input.md, test only).

usage: python -I fuzz/seeds.py <samples> <corpus> [--pounce <program>] [reader ...]
       python -I fuzz/seeds.py --sets     the sample sets it needs

<samples> holds one folder per lock file of tests/fixtures (samples, shell-samples, ...),
filled by scripts/fetch-samples.sh. A sample set that is not there is an error, so that no
reader is fuzzed from nothing unnoticed. Writes <corpus>/<reader>/<name>. What the keys of
readers.json mean:

  files, input   the files the input becomes, and the one given as the input
  seeds          sample files that are the first of them, as patterns below <samples>
  beside         where the others lie, by the first one's path ({}) or folder ({dir})
  cut            a larger sample gives its start; without it, a larger one is left out
  texts, hex     inputs written out here
  made, lz4, packed, zip, image, live, collection, collection_file   made here
  program        what reads it: parser (when there is none) or pounce
"""
import gzip
import io
import json
import lzma
import os
import struct
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
MOST = 60  # seeds of one reader, spread over those there are


def pack(parts):
    return b"".join(struct.pack("<I", len(p)) for p in parts[:-1]) + b"".join(parts)


def found(samples, pattern):
    if pattern.startswith("Forensicat/"):  # this repository
        samples, pattern = HERE.parent, pattern[len("Forensicat/"):]
    root = samples / pattern.split("/")[0]
    if not root.is_dir():
        sys.exit(f"{root}: not there; fetch it with scripts/fetch-samples.sh")
    # a pattern with [ or ] in it is not used, and $ is an ordinary character
    return sorted(p for p in samples.glob(pattern) if p.is_file() and p.stat().st_size)


def zstd(data):
    return subprocess.run(["zstd", "-qc"], input=data, stdout=subprocess.PIPE, check=True).stdout


def sh(*args, **kw):
    subprocess.run([str(a) for a in args], check=True, stdout=subprocess.DEVNULL, **kw)


def volume(kind, dir):
    """A small volume with a few files on it, made without mounting it."""
    p = dir / f"{kind}.raw"
    size = {"ntfs": 2 << 20, "fat": 256 << 10, "exfat": 1 << 20}[kind]
    p.write_bytes(bytes(size))
    f = dir / "f"
    f.write_bytes(b"01/02/2024 03:04:05 a\r\n")
    if kind == "ntfs":
        sh("mkntfs", "-q", "-F", "-Q", "-c", "512", p, stderr=subprocess.DEVNULL)
        for name in ("a.lnk", "PcaAppLaunchDic.txt"):
            sh("ntfscp", "-f", "-q", p, f, name, stderr=subprocess.DEVNULL)
    elif kind == "fat":
        sh("mkfs.fat", p)
        sh("mcopy", "-i", p, f, "::PcaAppLaunchDic.txt")
        sh("mmd", "-i", p, "::Prefetch")
        sh("mcopy", "-i", p, f, "::Prefetch/A long name of a file.pf")
    else:
        sh("mkfs.exfat", "-b", "4K", p)
    return p


def image(kind, dir):
    if kind in ("ntfs", "fat", "exfat"):
        return volume(kind, dir).read_bytes()
    raw = dir / "disk.raw"
    fat = volume("fat", dir).read_bytes()
    raw.write_bytes(bytes(1 << 20) + fat + bytes(1 << 20))
    sh("sfdisk", "-q", raw, input=b"label: gpt\nstart=2048, size=%d\n" % (len(fat) // 512))
    if kind == "gpt":
        return raw.read_bytes()
    out = dir / f"disk.{kind}"
    how = {"vhd": ["vpc", "-o", "force_size=on"], "vhdx": ["vhdx", "-o", "log_size=1M,block_size=1M"]}
    sh("qemu-img", "convert", "-f", "raw", "-O", *how.get(kind, [kind]), raw, out)
    return out.read_bytes()


def pickle(*fields):
    """A Chromium pickle: numbers of 4 or 8 bytes, bytes, and text of 16-bit characters."""
    out = b""
    for f in fields:
        if isinstance(f, int):
            out += struct.pack("<I" if f < 1 << 32 else "<Q", f)
        else:
            part = f if isinstance(f, bytes) else f.encode("utf-16-le")
            out += struct.pack("<I", len(f)) + part + bytes(-len(part) % 4)
    return struct.pack("<I", len(out)) + out


def session():
    """A Chromium session file with two pages of a tab and a closed one."""
    t = 13350000000000000
    page = lambda n: pickle(5, n, b"https://a/%d" % n, "Eins", b"", 1, 0, b"https://b/", 0, b"https://a/", 0, t, "", 200)
    commands = [(6, page(0)), (6, page(1)), (7, struct.pack("<II", 5, 1)), (16, struct.pack("<IIQ", 5, 0, t))]
    return b"SNSS\3\0\0\0" + b"".join(struct.pack("<HB", len(b) + 1, i) + b for i, b in commands)


def lz4(text):
    """Text as Firefox packs it: a block without any copies."""
    n = len(text)
    assert n > 15 + 255
    long = b"\xff" * ((n - 15) // 255) + bytes([(n - 15) % 255])
    return b"mozLz40\0" + struct.pack("<I", n) + b"\xf0" + long + text


def lastlog():
    """Logins of user 0 and 2, in the 292-byte records of glibc on 64-bit PCs."""
    one = lambda t: struct.pack("<i32s256s", t, b"pts/0", b"10.0.0.1")
    return one(1700000000) + bytes(292) + one(1700000001)


def program():
    """The smallest 64-bit program with a version resource."""
    def node(key, value=b"", size=None, text=1, children=()):
        b = bytearray(struct.pack("<HHH", 0, len(value) if size is None else size, text))
        b += key.encode("utf-16-le") + b"\0\0"
        for c in (value, *children):
            b += bytes(-len(b) % 4) + c
        b[:2] = struct.pack("<H", len(b))
        return bytes(b)

    def words(key, value):
        return node(key, (value + "\0").encode("utf-16-le"), len(value) + 1)

    fixed = struct.pack("<IIII", 0xFEEF04BD, 0x10000, 0xA0000, 0x303902A6) + bytes(36)
    table = node("040904B0", children=[words("CompanyName", "A"), words("FileVersion", "1.2")])
    res = node("VS_VERSION_INFO", fixed, text=0, children=[
        node("StringFileInfo", children=[table]),
        node("VarFileInfo", children=[node("Translation", b"\x09\x04\xb0\x04", text=0)])])
    b = bytearray(0x200)
    b[:2], b[60], b[64:68], b[70], b[84] = b"MZ", 64, b"PE\0\0", 1, 136
    b[88:90], b[196] = b"\x0b\x02", 3
    b[216:221] = struct.pack("<IB", 0x1000, 1)
    b[236:248] = struct.pack("<III", 0x1000, 0x1000, 0x200)
    for id, to in ((16, 0x80000018), (1, 0x80000030), (0x409, 0x48)):
        b += struct.pack("<12xHHII", 0, 1, id, to)
    return bytes(b + struct.pack("<II8x", 0x1058, len(res)) + res)


def tar():
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w", format=tarfile.GNU_FORMAT) as t:
        for name in ("a/b.txt", "long/" * 30 + "c"):
            i = tarfile.TarInfo(name)
            i.size = 5
            t.addfile(i, io.BytesIO(b"hello"))
        i = tarfile.TarInfo("again")
        i.type, i.linkname = tarfile.LNKTYPE, "a/b.txt"
        t.addfile(i)
    return b.getvalue()


MADE = {"session": session, "lastlog": lastlog, "program": program, "tar": tar}


TAKEN = "2026-12-23T12:00:00.0000001Z"
LIVE = {
    "process": [{"pid": 4, "name": "System"},
                {"pid": 99, "parent_pid": 4, "name": "a.exe", "image_path": "C:\\a.exe", "command_line": "a -b",
                 "start_utc": "2026-12-23T11:00:00.1234567Z", "user": "A\\b", "logon_id": "0x3e7"}],
    "socket": [{"protocol": "tcp", "family": "ipv4", "local_address": "127.0.0.1", "local_port": 80,
                "remote_address": "10.0.0.1", "remote_port": 443, "state": "established", "pid": 99}],
    "file": [{"path": "C:\\a.exe", "named_by": ["process"], "size_bytes": 5, "sha1": "ab" * 20,
              "created_utc": "2026-12-01T00:00:00Z"}],
}


def live(name):
    """A list as docs/live-data-format.md has it."""
    head = {"record": "header", "format": "forensicat.live/1", "list": name, "platform": "windows", "host": "A",
            "taken_utc": TAKEN, "boot_utc": "2026-12-20T00:00:00.0000000Z",
            "collector": {"name": "pounce", "version": "0", "pid": 9}, "collected_as": {"elevated": True},
            "method": "test"}
    rows = [{"record": name, **r} for r in LIVE[name]]
    end = {"record": "end", "records": len(rows), "problems": 0, "finished_utc": TAKEN}
    return "".join(json.dumps(x) + "\n" for x in (head, *rows, end)).encode()


def collection(kind, dir, pounce, only=None):
    """A real collection of a few small files, by pounce; or one file of it."""
    src = dir / "src"
    for rel, data in (("etc/passwd", b"root:x:0:0:root:/root:/bin/sh\n"), ("etc/hostname", b"a\n"),
                      ("etc/os-release", b"ID=debian\n"), ("var/log/dpkg.log", b"2024-01-02 03:04:05 startup\n")):
        (src / rel).parent.mkdir(parents=True, exist_ok=True)
        (src / rel).write_bytes(data)
    out = dir / "out"
    # the manifest names the collection, and the name holds the host and the time
    sh("faketime", "-f", "@2024-01-02 03:04:05", pounce, "--foreground", "--source", src, "--os", "linux", "--profile", "quick", "--out", out,
       "--compression", {"zst": "zstd"}.get(kind, kind))
    if only:
        return next(out.glob("*." + only)).read_bytes()
    data = out / f"pounce_a_20240102T030405Z.tar.{kind}"
    return pack([data.read_bytes(), next(out.glob("*.manifest.json")).read_bytes()])


def seeds(r, samples, dir, pounce):
    n = len(r.get("files", "1"))
    fill = lambda parts: pack(parts + [b""] * (n - len(parts)))
    for pattern in r.get("seeds", []):
        for p in found(samples, pattern):
            if r["max"] < p.stat().st_size and not r.get("cut"):
                continue
            with p.open("rb") as f:
                parts = [f.read(r["max"])]
            for b in r.get("beside", []):
                q = Path(b.replace("{}", str(p)).replace("{dir}", str(p.parent)))
                parts.append(q.read_bytes() if q.is_file() else b"")
            yield fill(parts)
    for t in r.get("texts", []):
        parts = [t.encode()]
        yield fill([b"{}"] * (n - 1) + parts if n > 1 and r["files"][-1].endswith(".log") else parts)
    for h in r.get("hex", []):
        yield fill([bytes.fromhex(h)])
    if "made" in r:
        yield fill([MADE[r["made"]]()])
    if "lz4" in r:
        texts = json.loads((HERE / "readers.json").read_text())[r["lz4"]]["texts"]
        yield fill([lz4(t.encode()) for t in texts])
    if "packed" in r:
        kind, pattern = r["packed"]
        how = {"gz": lambda b: gzip.compress(b, mtime=0), "xz": lzma.compress, "zst": zstd}[kind]
        for p in found(samples, pattern):
            yield fill([how(p.read_bytes())])
    if "zip" in r:
        for method in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
            b = io.BytesIO()
            with zipfile.ZipFile(b, "w", method) as z:
                for pattern in r["zip"]:
                    for p in found(samples, pattern):
                        z.writestr(zipfile.ZipInfo(f"C/{p.name}"), p.read_bytes(), method)
            yield b.getvalue()
    for kind in r.get("image", []):
        yield image(kind, dir)
    if "live" in r:
        yield pack([live(x) for x in r["live"]])
    if "collection" in r or "collection_file" in r:
        if not pounce:
            sys.exit("--pounce names the program that makes the collection")
        yield collection(r.get("collection", "zst"), dir, pounce, r.get("collection_file"))


def main():
    args = sys.argv[1:]
    readers = json.loads((HERE / "readers.json").read_text())
    if args == ["--sets"]:
        patterns = [p for r in readers.values() for p in r.get("seeds", []) + r.get("zip", []) + r.get("packed", [])[1:]]
        print(*sorted({p.split("/")[0] for p in patterns} - {"Forensicat"}), sep="\n")
        return
    pounce = None
    if "--pounce" in args:
        i = args.index("--pounce")
        pounce = os.path.abspath(args[i + 1])
        del args[i:i + 2]
    samples, corpus, names = Path(args[0]), Path(args[1]), args[2:]
    for name in names or readers:
        r = readers[name]
        with tempfile.TemporaryDirectory() as d:
            made = sorted({s for s in seeds(r, samples, Path(d), pounce) if len(s) <= r["max"]}, key=len)
        if not made:
            sys.exit(f"{name}: no seed of at most {r['max']} bytes")
        made = made[:: max(1, len(made) // MOST)]
        out = corpus / name
        out.mkdir(parents=True, exist_ok=True)
        for i, s in enumerate(made):
            (out / f"seed-{i:03}").write_bytes(s)
        print(f"{name}: {len(made)} seeds, {len(made[0])} to {len(made[-1])} bytes")


if __name__ == "__main__":
    main()
