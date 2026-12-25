#!/usr/bin/env python3
"""Fetch the pinned samples of one lock file (called by scripts/fetch-samples.sh).

usage: python3 -I scripts/fetch_samples.py <dest> <lock-file>

The lock format is described in scripts/fetch-samples.sh. A file that is already
in <dest> is hashed and kept only when its SHA-256 is the pinned one. Missing files
are downloaded by one curl process, 16 at a time, checked, unpacked where the lock
says so and checked again. What the server refuses twice is taken with git. Exit status 1
when any file is not present with its pinned hash.
"""
import gzip
import hashlib
import io
import lzma
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.parse
import zipfile
from concurrent.futures import ThreadPoolExecutor

ATTEMPTS = 6


def sha256(path):
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for block in iter(lambda: f.read(1 << 20), b""):
                h.update(block)
    except OSError:
        return "missing"
    return h.hexdigest()


class Row:
    def __init__(self, line):
        c = line.split("\t")
        self.local, self.repo, self.commit, self.path, _, self.want = c[:6]
        unpack = c[6] if len(c) > 6 else ""
        self.kind, self.member, self.final = "", "", self.want
        if unpack.startswith("gz:"):
            self.kind, self.final = "gz", unpack[3:]
        elif unpack.startswith("zst:"):
            self.kind, self.final = "zst", unpack[4:]
        elif unpack.startswith(("zip:", "7z:")):
            self.kind, rest = unpack.split(":", 1)
            self.member, self.final = rest.rsplit("|", 1)
        elif unpack:
            self.kind, self.final = "xz", unpack

    def url(self):
        path = urllib.parse.quote(self.path)
        if self.repo.startswith("lfs:"):
            return f"https://media.githubusercontent.com/media/{self.repo[4:]}/{self.commit}/{path}"
        return f"https://raw.githubusercontent.com/{self.repo}/{self.commit}/{path}"


def from_git(rows, work):
    """Take the files of these rows out of their repositories with git, which asks another server
    of GitHub's than curl does. Only the wanted files are fetched, not the repository."""
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0")
    repos = {}
    for r in rows:
        if not r.repo.startswith("lfs:"):
            repos.setdefault((r.repo, r.commit), []).append(r)
    for (repo, commit), files in repos.items():
        # not in the samples: Windows does not delete git's files, which are read-only
        d = tempfile.mkdtemp(prefix="fetch-samples-")
        git = ["git", "-C", d]
        try:
            for a in (["init", "-q"], ["remote", "add", "origin", f"https://github.com/{repo}"],
                      ["config", "remote.origin.promisor", "true"],
                      ["config", "remote.origin.partialclonefilter", "blob:none"],
                      ["fetch", "-q", "--depth", "1", "--filter=blob:none", "origin", commit]):
                subprocess.run(git + a, check=True, env=env, timeout=120)
            for r in files:
                with open(os.path.join(work, r.want), "wb") as o:
                    subprocess.run(git + ["cat-file", "blob", f"{commit}:{r.path}"], stdout=o, check=True, env=env, timeout=120)
        except (OSError, subprocess.SubprocessError) as e:
            print(f"fetch-samples: git, {repo}: {e}", file=sys.stderr)
        shutil.rmtree(d, ignore_errors=True)


def download(rows, work):
    """Download the files of the rows into work/<sha256>, 16 at a time, and return the
    hashes that did not arrive intact after every attempt."""
    row = {r.want: r for r in rows}
    todo = {want: r.url() for want, r in row.items()}
    for attempt in range(ATTEMPTS):
        config = os.path.join(work, "curl.cfg")
        with open(config, "w", encoding="utf-8", newline="\n") as f:
            for want, url in todo.items():
                out = os.path.join(work, want).replace("\\", "/")
                f.write(f'url = "{url}"\noutput = "{out}"\n')
        subprocess.run(["curl", "-fsSL", "--parallel", "--parallel-max", "16", "--retry", "2",
                        "--connect-timeout", "20", "--speed-limit", "1000", "--speed-time", "30",
                        "--config", config])
        if attempt:  # curl was refused before: the server says 503 for minutes at times
            from_git([row[want] for want in todo if sha256(os.path.join(work, want)) != want], work)
        got = {want: sha256(os.path.join(work, want)) for want in todo}
        bad = {want: url for want, url in todo.items() if got[want] != want}
        if not bad:
            return {}
        if attempt + 1 < ATTEMPTS:
            print(f"fetch-samples: {len(bad)} of {len(todo)} downloads to repeat", file=sys.stderr)
            time.sleep(5 * 2 ** attempt)
        todo = bad
    for want, url in todo.items():
        print(f"HASH MISMATCH: got {got[want]} want {want} ({url})", file=sys.stderr)
    return todo


def unpack(row, src, out):
    if row.kind == "":
        shutil.copyfile(src, out)
    elif row.kind == "gz":
        with gzip.open(src) as i, open(out, "wb") as o:
            shutil.copyfileobj(i, o)
    elif row.kind == "xz":
        with lzma.open(src) as i, open(out, "wb") as o:
            shutil.copyfileobj(i, o)
    elif row.kind == "zst":
        with open(src, "rb") as i, open(out, "wb") as o:
            subprocess.run(["zstd", "-dqc"], stdin=i, stdout=o)
    elif row.kind == "zip":
        with zipfile.ZipFile(src) as z, z.open(row.member) as i, open(out, "wb") as o:
            shutil.copyfileobj(i, o)
    elif row.kind == "7z":
        with open(out, "wb") as o:
            subprocess.run(["7z", "x", "-so", src, row.member], stdout=o, stderr=subprocess.DEVNULL)


def main():
    dest, lock = sys.argv[1:]
    with io.open(lock, encoding="utf-8", newline="") as f:
        rows = [Row(l) for l in f.read().split("\n") if l.strip() and not l.startswith("#")]
    os.makedirs(dest, exist_ok=True)
    target = lambda r: os.path.join(dest, *r.local.split("/"))

    with ThreadPoolExecutor(os.cpu_count() or 4) as pool:
        have = list(pool.map(lambda r: sha256(target(r)) == r.final, rows))
    missing = [r for r, ok in zip(rows, have) if not ok]
    if any(r.kind == "7z" for r in missing) and not shutil.which("7z"):
        sys.exit("fetch-samples: a sample is inside a 7-Zip archive upstream and needs the 7z command")
    if any(r.kind == "zst" for r in missing) and not shutil.which("zstd"):
        sys.exit("fetch-samples: a sample is Zstandard-compressed upstream and needs the zstd command")
    failed = 0
    if missing:
        work = os.path.join(dest, ".fetch")
        os.makedirs(work, exist_ok=True)
        try:
            lost = download(missing, work)
            for r in missing:
                if r.want in lost:
                    failed += 1
                    continue
                out = target(r)
                os.makedirs(os.path.dirname(out), exist_ok=True)
                unpack(r, os.path.join(work, r.want), out + ".tmp")
                got = sha256(out + ".tmp")
                if got != r.final:
                    print(f"HASH MISMATCH {r.local} (unpacked): got {got} want {r.final}", file=sys.stderr)
                    os.remove(out + ".tmp")
                    failed += 1
                    continue
                os.replace(out + ".tmp", out)
        finally:
            shutil.rmtree(work, ignore_errors=True)
    if failed:
        sys.exit(f"fetch-samples: FAILED ({failed} of {len(rows)} samples)")
    print(f"fetch-samples: {len(rows)} samples present in {dest} with matching SHA-256 "
          f"({len(rows) - len(missing)} already there, {len(missing)} downloaded)")


if __name__ == "__main__":
    main()
