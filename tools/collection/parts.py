#!/usr/bin/env python3
"""parts.py <pounce> <any file of a collection> [<private key file>]: what a
lost or damaged part costs, worked out without Forensicat and compared with
what `pounce verify` says.

The parts are opened with the real age and zstd, joined, and every file in
them is read with Python's tarfile and hashed. Then each part is taken away,
and each has one byte changed (at up to 40 of them, spread evenly). verify has
to name that part, and exactly the files that zstd and tarfile no longer give
back whole, with the files that are links to those.

The collection must be whole and zstd. It is as it was afterwards.
"""
import hashlib
import io
import json
import pathlib
import subprocess
import sys
import tarfile

import zstandard  # requirements.txt

pounce = str(pathlib.Path(sys.argv[1]).resolve())
given = pathlib.Path(sys.argv[2]).resolve()
key = sys.argv[3:4]
stem = given.name[: given.name.index(".tar.zst")]
AGE = b"age-encryption.org/v1\n"


def sha(b):
    return hashlib.sha256(b).hexdigest()


def command(*args, **more):
    return subprocess.run(args, check=True, capture_output=True, **more).stdout


def plain(p):
    b = p.read_bytes()
    assert b.startswith(AGE) == bool(key), f"{p.name}: encrypted or not?"
    if key:
        b = command("age", "-d", "-i", key[0], str(p))
    return b


def verify():
    p = subprocess.run([pounce, "verify", str(given), *(["--identity", key[0]] if key else [])],
                       capture_output=True, text=True, encoding="utf-8", timeout=600)
    return p.returncode, json.loads(p.stdout[: p.stdout.rindex("\n}") + 2])


status = json.loads((given.parent / f"{stem}.status.json").read_text(encoding="utf-8"))
manifest = json.loads(plain(given.parent / f"{stem}.manifest.json{'.age' if key else ''}"))
parts = status["parts"]
files = [given.parent / p["file_name"] for p in parts]
assert sorted(files) == sorted(given.parent.glob(f"{stem}.tar.zst.*")), files

# ---- the whole collection, read with other people's tools ----
joined = b""
for p, f in zip(parts, files):
    b = plain(f)
    assert (len(joined), len(b)) == (p["offset"], p["length"]), (p, len(joined), len(b))
    assert (f.stat().st_size, sha(f.read_bytes())) == (p["size"], p["sha256"]), p
    joined += b
end = manifest["final_segment_offset"]
segments = [(s["offset"], s["length"]) for s in manifest["segments"]] + [(end, len(joined) - end)]
where, target, hashes = {}, {}, {}


def entries(tar_data):
    """The hash of each whole file in a segment's tar data; the target of a link."""
    out = {}
    try:
        # a segment alone has no end-of-archive marker, which tarfile does not mind
        with tarfile.open(fileobj=io.BytesIO(tar_data)) as tar:
            for m in tar:
                out[m.name] = ("->", m.linkname) if m.islnk() else sha(tar.extractfile(m).read())
    except (tarfile.TarError, EOFError):
        pass
    return out


def salvage(data):
    """What a damaged segment gives up to where it stops making sense. The
    zstd command would keep the last blocks before that to itself."""
    def feed(*pieces):
        z = zstandard.ZstdDecompressor().decompressobj()
        out, at = [], 0
        try:
            for size, end in pieces:
                while at < min(end, len(data)):
                    out.append(z.decompress(data[at : at + size]))
                    at += size
                    if z.eof:  # the end of a frame, and there may be another
                        at = min(at, len(data)) - len(z.unused_data)
                        z = zstandard.ZstdDecompressor().decompressobj()
            return b"".join(out), None
        except zstandard.ZstdError:
            return b"".join(out), at

    got, stopped = feed((4096, len(data)))
    if stopped is not None:  # and now byte by byte to where it stopped
        got, _ = feed((4096, stopped), (1, stopped + 4096))
    return got


for i, (at, n) in enumerate(segments):
    for name, h in entries(command("zstd", "-dc", input=joined[at : at + n])).items():
        where[name] = i
        if h[0] == "->":
            target[name] = h[1]
        else:
            hashes[name] = h
stored = {f["path"]: f for f in manifest["files"] if f["status"] != "failed"}
assert set(stored) == set(where) - {"collection.log", "manifest.json"}
for path, f in stored.items():
    assert hashes[target.get(path, path)] == f["sha256"], path
    assert target.get(path) == f.get("same_as"), path
code, r = verify()
assert code in (0, 3) and not r["problems"] and not r["files_affected"], r["problems"]
print(f"{len(files)} parts, {len(segments)} segments, {len(stored)} files, {len(target)} of them links: whole")


# ---- a part gone, a byte changed ----
def lost(a, b, now):
    """The files that do not come out whole when the bytes from a up to b are
    `now`: other ones, or not there."""
    whole = set(where)
    for i, (at, n) in enumerate(segments):
        if at < b and at + n > a:
            left = joined[at : max(a, at)] + now
            if now:
                left += joined[b : at + n]
            got = entries(salvage(left))
            whole -= {p for p in where if where[p] == i
                      and got.get(p) != (("->", target[p]) if p in target else hashes[p])}
    return {p for p in stored if p not in whole or target.get(p, p) not in whole}


def check(i, what, a, b, now=b""):
    code, r = verify()
    assert code == 2, (what, code)
    bad = {p["index"]: p["state"] for p in r["parts"] if p["state"] not in ("good", "as_written")}
    assert bad == {parts[i]["index"]: "missing" if what == "missing" else "damaged"}, (what, bad)
    assert any(p["path"] == files[i].name for p in r["problems"]), r["problems"]
    want, got = lost(a, b, now), set(r["files_affected"])
    assert got == want, (files[i].name, what, "not named", sorted(want - got)[:5], "wrongly", sorted(got - want)[:5])
    return len(got)


step = max(1, -(-len(files) // 40))
for i in range(0, len(files), step):
    f, p = files[i], parts[i]
    good = f.read_bytes()
    a, b = p["offset"], p["offset"] + p["length"]
    said = []
    try:
        f.unlink()
        said.append(check(i, "missing", a, b))
        at = len(good) // 3
        spots = [at]
        if key:
            # age-encryption.org/v1: a header, a 16 byte nonce, then chunks of
            # 64 KiB with 16 bytes added to each. What is wrong in the header
            # takes the whole part.
            head = len(good) - p["length"] - 16 * max(1, -(-p["length"] // 65536))
            assert 100 < head < 20000, head
            spots.append(40)
        for at in spots:
            f.write_bytes(good[:at] + bytes([good[at] ^ 4]) + good[at + 1 :])
            now = b""
            if not key:
                x, y, now = a + at, a + at + 1, bytes([good[at] ^ 4])
            elif at < head:
                x, y = a, b
            else:
                x = a + (at - head) // 65552 * 65536
                y = min(x + 65536, b)
            said.append(check(i, "damaged", x, y, now))
    finally:
        f.write_bytes(good)
    print(f"{f.name[len(stem):]}: files named when missing, and with one byte changed: {said}")
code, r = verify()
assert code in (0, 3) and not r["problems"], r["problems"]
print("every part named with exactly its files")
