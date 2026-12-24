#!/usr/bin/env python3
"""Build and check the release packages of forensicat and pounce.

  package_release.py build --package <name> --exe <program> --licenses THIRD-PARTY-LICENSES.txt \\
      --build-info BUILD-INFO.txt --timestamp <UTC> --out-dir dist
  package_release.py check <package file> [--extract <dir>]
  package_release.py check-dir <extracted-folder>

The packages (PACKAGES below): forensicat and pounce, each for Windows x64 and for Linux on
x86_64 and aarch64. build writes dist/<product>-<version>-<platform>.zip (or
.tar.gz for Linux) and a .sha256 file beside it (`<hash>  <file name>`, the format of sha256sum
and of Get-FileHash's hash). A package holds one folder, <product>-<version>-<platform>/, with
the program, README.md, LICENSE, docs/*.md, THIRD-PARTY-LICENSES.txt, BUILD-INFO.txt and
SHA256SUMS.txt (the SHA-256 of every other file in the folder). Entries are sorted and carry
the commit's time, so the same inputs give the same bytes.

check verifies a package against its .sha256 file, that it holds exactly that layout (one
program, for the system its name says; no libraries or installers), that SHA256SUMS.txt matches
every file (the smoke tests run the program); with --extract it also unpacks it. check-dir
re-checks an already extracted folder (for example one unpacked by Windows' own Expand-Archive,
or by GNU tar) against its SHA256SUMS.txt. Python standard library only.
"""
import argparse
import gzip
import hashlib
import io
import os
import re
import struct
import sys
import tarfile
import zipfile
from datetime import datetime, timezone

# name -> (the program's file name, the archive's extension, the machine in the program's header)
PACKAGES = {
    "forensicat-windows-x64": ("forensicat.exe", ".zip", "PE x64"),
    "forensicat-linux-x86_64": ("forensicat", ".tar.gz", "ELF x86_64"),
    "forensicat-linux-aarch64": ("forensicat", ".tar.gz", "ELF aarch64"),
    "pounce-windows-x64": ("pounce.exe", ".zip", "PE x64"),
    "pounce-linux-x86_64": ("pounce", ".tar.gz", "ELF x86_64"),
    "pounce-linux-aarch64": ("pounce", ".tar.gz", "ELF aarch64"),
}
FOLDER = re.compile(r"(forensicat|pounce)-(\d+\.\d+\.\d+)-([a-z]+-[a-z0-9_]+)")
DOCS = ["README.md", "LICENSE"]  # plus every docs/*.md
SUMS = "SHA256SUMS.txt"


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def version(repo):
    m = re.search(r'(?m)^version\s*=\s*"([^"]+)"', open(os.path.join(repo, "Cargo.toml"), encoding="utf-8").read())
    return m.group(1)


def package_of(folder):
    """The package a top folder's name stands for, and its version."""
    m = FOLDER.fullmatch(folder)
    if not m or f"{m[1]}-{m[3]}" not in PACKAGES:
        raise SystemExit(f"package_release: unexpected top folder {folder!r}")
    return f"{m[1]}-{m[3]}", m[2]


def machine(program):
    """What system and processor a program's header says it is for."""
    if program[:4] == b"\x7fELF" and len(program) > 20:
        return "ELF " + {62: "x86_64", 183: "aarch64"}.get(struct.unpack_from("<H", program, 18)[0], "other")
    if program[:2] == b"MZ" and len(program) > 0x40:
        pe = struct.unpack_from("<I", program, 0x3C)[0]
        if program[pe:pe + 4] == b"PE\0\0":
            return "PE " + {0x8664: "x64"}.get(struct.unpack_from("<H", program, pe + 4)[0], "other")
    return "no program"


def write_zip(path, folder, files, when):
    # zip times are local-time fields with 2 s resolution; use the commit's UTC time
    t = when.timetuple()[:6]
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for n in sorted(files):
            zi = zipfile.ZipInfo(f"{folder}/{n}", date_time=t)
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.external_attr = 0o644 << 16
            zi.create_system = 0  # MS-DOS: no Unix permissions for Windows tools to misread
            z.writestr(zi, files[n])


def write_tar(path, folder, files, when, program):
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.USTAR_FORMAT) as t:
        for n in sorted(files):
            ti = tarfile.TarInfo(f"{folder}/{n}")
            ti.size = len(files[n])
            ti.mtime = int(when.timestamp())
            ti.mode = 0o755 if n == program else 0o644
            ti.uname = ti.gname = "root"
            t.addfile(ti, io.BytesIO(files[n]))
    with open(path, "wb") as f, gzip.GzipFile(filename="", mode="wb", fileobj=f, compresslevel=9, mtime=int(when.timestamp())) as g:
        g.write(raw.getvalue())


def build(a):
    repo = os.path.abspath(a.repo)
    program, ext, wants = PACKAGES[a.package]
    product, platform = a.package.split("-", 1)
    folder = f"{product}-{version(repo)}-{platform}"
    files = {program: open(a.exe, "rb").read()}
    if machine(files[program]) != wants and not a.stand_in:
        sys.exit(f"package_release: --exe is {machine(files[program])}, not {wants}")
    for d in DOCS:
        files[d] = open(os.path.join(repo, d), "rb").read()
    for name in sorted(os.listdir(os.path.join(repo, "docs"))):
        if name.endswith(".md"):
            files["docs/" + name] = open(os.path.join(repo, "docs", name), "rb").read()
    files["THIRD-PARTY-LICENSES.txt"] = open(a.licenses, "rb").read()
    files["BUILD-INFO.txt"] = open(a.build_info, "rb").read()
    files[SUMS] = "".join(f"{sha256(files[n])}  {n}\n" for n in sorted(files)).encode()
    when = datetime.strptime(a.timestamp, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    os.makedirs(a.out_dir, exist_ok=True)
    path = os.path.join(a.out_dir, folder + ext)
    if ext == ".zip":
        write_zip(path, folder, files, when)
    else:
        write_tar(path, folder, files, when, program)
    data = open(path, "rb").read()
    with open(path + ".sha256", "w", encoding="ascii", newline="\n") as f:
        f.write(f"{sha256(data)}  {folder}{ext}\n")
    print(f"package_release: {path} {len(data)} bytes sha256 {sha256(data)}")
    print(f"package_release: {program} {len(files[program])} bytes sha256 {sha256(files[program])}")
    for n in sorted(files):
        print(f"  {folder}/{n}  {len(files[n])}")
    check_package(path, None, a.stand_in)


def check_sums(folder, read):
    """read(name) -> bytes or None. Returns the checked names."""
    raw = read(SUMS)
    if raw is None:
        raise SystemExit(f"package_release: {SUMS} missing")
    names = []
    for line in raw.decode("ascii").splitlines():
        h, n = line.split("  ", 1)
        b = read(n)
        if b is None:
            raise SystemExit(f"package_release: {n} listed in {SUMS} is missing")
        if sha256(b) != h:
            raise SystemExit(f"package_release: {n}: SHA-256 {sha256(b)} != {h} in {SUMS}")
        names.append(n)
    return names


def check_layout(folder, names, read, stand_in=False):
    package, ver = package_of(folder)
    program, _, wants = PACKAGES[package]
    want = {program, "README.md", "LICENSE", "THIRD-PARTY-LICENSES.txt", "BUILD-INFO.txt"}
    got = set(names)
    if not want <= got:
        raise SystemExit(f"package_release: missing {sorted(want - got)}")
    extra = [n for n in got - want if not re.fullmatch(r"docs/[A-Za-z0-9_.\-]+\.md", n)]
    if extra:
        raise SystemExit(f"package_release: unexpected files {sorted(extra)}")
    if not any(n.startswith("docs/") for n in got):
        raise SystemExit("package_release: no docs")
    if machine(read(program)) != wants and not stand_in:
        raise SystemExit(f"package_release: {program} is {machine(read(program))}, not {wants}")
    return program, ver


def entries_of(path, data):
    """Every entry of a package as name -> bytes; only plain files, each once."""
    out = {}
    if path.endswith(".zip"):
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            found = [(i.filename, z.read(i), None) for i in z.infolist()]
    else:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as t:
            found = []
            for i in t:
                if not i.isreg():
                    raise SystemExit(f"package_release: {i.name} is not a plain file")
                found.append((i.name, t.extractfile(i).read(), i.mode))
    for name, body, mode in found:
        if name in out:
            raise SystemExit(f"package_release: {name} is there twice")
        if mode is not None and mode != (0o755 if name.count("/") == 1 and name.endswith(("/pounce", "/forensicat")) else 0o644):
            raise SystemExit(f"package_release: {name} has mode {mode:o}")
        out[name] = body
    return out


def check_package(path, extract, stand_in=False):
    data = open(path, "rb").read()
    side = path + ".sha256"
    want = open(side, encoding="ascii").read().split()
    if want[1:] != [os.path.basename(path)] or want[0] != sha256(data):
        raise SystemExit(f"package_release: {path} SHA-256 {sha256(data)} does not match {side}: {want}")
    entries = entries_of(path, data)
    tops = {e.split("/", 1)[0] for e in entries}
    if len(tops) != 1:
        raise SystemExit(f"package_release: a package must hold one folder, has {sorted(tops)}")
    folder = tops.pop()
    if folder + PACKAGES[package_of(folder)[0]][1] != os.path.basename(path):
        raise SystemExit(f"package_release: {path} holds {folder}/")
    inner = {e[len(folder) + 1:]: b for e, b in entries.items()}
    names = check_sums(folder, inner.get)
    if sorted(set(inner) - {SUMS}) != sorted(names):
        raise SystemExit(f"package_release: files not covered by {SUMS}: {sorted(set(inner) - {SUMS} - set(names))}")
    program, ver = check_layout(folder, names, inner.get, stand_in)
    if extract:
        if path.endswith(".zip"):
            zipfile.ZipFile(path).extractall(extract)
        else:
            with tarfile.open(path) as t:
                t.extractall(extract, filter="data")
    print(f"package_release: ok {path}: sha256 {want[0]} matches; {folder}/ holds {len(names)} files "
          f"+ {SUMS}, all hashes match; one program ({program}); version {ver}")
    return folder


def check_dir(path):
    path = os.path.abspath(path)
    folder = os.path.basename(path)

    def read(n):
        p = os.path.join(path, *n.split("/"))
        return open(p, "rb").read() if os.path.isfile(p) else None
    names = check_sums(folder, read)
    on_disk = []
    for root, _, fs in os.walk(path):
        for f in fs:
            on_disk.append(os.path.relpath(os.path.join(root, f), path).replace(os.sep, "/"))
    if sorted(set(on_disk) - {SUMS}) != sorted(names):
        raise SystemExit(f"package_release: unexpected files in {path}: {sorted(set(on_disk) - {SUMS} - set(names))}")
    _, ver = check_layout(folder, names, read)
    print(f"package_release: ok {path}: {len(names)} files match {SUMS}; version {ver}")


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build")
    b.add_argument("--repo", default=".")
    b.add_argument("--package", required=True, choices=sorted(PACKAGES))
    b.add_argument("--exe", required=True)
    b.add_argument("--licenses", required=True)
    b.add_argument("--build-info", required=True)
    b.add_argument("--timestamp", required=True, help="UTC time for the entries, YYYY-MM-DDTHH:MM:SSZ")
    b.add_argument("--out-dir", required=True)
    b.add_argument("--stand-in", action="store_true", help="--exe is a stand-in: test the documents only")
    c = sub.add_parser("check")
    c.add_argument("file")
    c.add_argument("--extract")
    d = sub.add_parser("check-dir")
    d.add_argument("folder")
    a = ap.parse_args()
    if a.cmd == "build":
        build(a)
    elif a.cmd == "check":
        check_package(a.file, a.extract)
    else:
        check_dir(a.folder)


if __name__ == "__main__":
    main()
