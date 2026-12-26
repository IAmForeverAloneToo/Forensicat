#!/usr/bin/env python3
"""Use the released programs the way a responder does, and check what they say.

  release_smoke.py collect <pounce> <version> <out dir> [--profile P] [--parse] [--container IMAGE]
      collects this machine (full profile without the memory image, in the foreground) and
      verifies the collection. No target may have failed.
      With --parse, forensicat lies beside pounce and makes the timeline in the same run.
      With --container, pounce runs in a new container of that Debian image instead (Linux).
  release_smoke.py parse <forensicat> <version> <collection> <out dir> [--made]
      verifies a collection with forensicat, and makes its timeline. With --made the timeline is
      there already, from `collect --parse`, and is only checked.

The collection must hold what every such machine has, be intact for both programs, name the
very program that was run (by SHA-256), and leave no snapshot behind; the timeline must have
events, and reconcile with its manifest. Python standard library only.
"""
import argparse
import collections
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

# what every profile finds on any machine of the system
NEEDED = {
    "windows": ["$MFT", "SYSTEM", "SOFTWARE", "Security.evtx", "live/processes.jsonl"],
    "linux": ["rootfs/etc/passwd", "live/processes.jsonl"],
}


def run(argv, ok):
    print("+", *argv, flush=True)
    r = subprocess.run([str(x) for x in argv], capture_output=True, encoding="utf-8", errors="replace")
    print(r.stdout[-3000:], r.stderr[-3000:], f"exit status {r.returncode}", sep="\n", flush=True)
    if r.returncode not in ok:
        sys.exit(f"release_smoke: exit status {r.returncode}, expected one of {ok}")
    return r.stdout


def need(what, truth):
    print(("ok      " if truth else "FAILED  ") + what, flush=True)
    if not truth:
        sys.exit(f"release_smoke: {what}: no")


def is_version(program, name, version):
    said = run([program, "--version"], (0,))
    need(f"{name} says it is version {version}", said.startswith(f"{name} {version} "))


def collect(a):
    pounce = Path(a.pounce).resolve()
    out = Path(a.out).resolve()
    out.mkdir(parents=True)
    is_version(pounce, "pounce", a.version)
    options = ["--foreground", *(["--parse"] if a.parse else []), "--profile", a.profile, "--memory", "targeted", "--case", "release-check", "--operator", "ci", "--out"]
    if a.container:
        # a new Debian container has no log with an entry in it; removing a package writes one
        run(["docker", "run", "--rm", "--network", "none", "-v", f"{pounce.parent}:/pkg:ro", "-v", f"{out}:/out", a.container,
             "sh", "-c", 'dpkg --purge tzdata && exec /pkg/pounce "$@"', "sh", *options, "/out"], (0, 3))
    else:
        run([pounce, *options, out], (0, 3))
    found = sorted(out.glob("pounce_*.tar.zst"))
    need("one collection was written", len(found) == 1)
    said = json.loads(run([pounce, "verify", found[0]], (0, 3)))
    need("pounce finds it intact", said["problems"] == [] and said["contents_checked"] and said["entries_checked"] > 0)
    m = json.loads(Path(str(found[0])[:-len(".tar.zst")] + ".manifest.json").read_text(encoding="utf-8"))
    if a.parse:
        st = json.loads(Path(str(found[0])[:-len(".tar.zst")] + ".status.json").read_text(encoding="utf-8"))
        x = st["parse"]
        need("the timeline was made, by a forensicat of this version",
             x["state"].startswith("complete") and x["version"] == a.version)
        need("and is where the status file says", (Path(x["output"]) / "timeline.jsonl").stat().st_size > 0)
    system = "windows" if os.name == "nt" else "linux"
    print("host:", m["host"]["os"])
    need("the manifest names the program that ran, by SHA-256",
         m["collector"]["binary_sha256"] == hashlib.sha256(pounce.read_bytes()).hexdigest()
         and m["collector"]["version"] == a.version)
    done = [f for f in m["files"] if f["status"] == "complete"]
    print(f"{len(done)} files complete, {len(m['files']) - len(done)} partial or failed")
    for f in [f for f in m["files"] if f["status"] != "complete"][:20]:
        print("  ", f["status"], f["path"], f.get("error"))
    targets = collections.Counter(t["status"] for t in m["targets"])
    print("targets:", ", ".join(f"{k} {n}" for k, n in targets.most_common()))
    for t in [t for t in m["targets"] if t["status"] in ("partial", "failed")]:
        print("  ", t["status"], t["id"], str(t["notes"])[:600])
    need("no target failed", targets["failed"] == 0)
    for n in NEEDED[system]:
        need(f"it holds {n}", any(f["path"] == n or f["path"].endswith("/" + n) for f in done))
    if system == "windows":
        w = sys.getwindowsversion()  # product_type 1: not a server
        eleven = w.product_type == 1 and w.build >= 22000
        need("the manifest calls Windows 11 by its name", ("Windows 11" in m["host"]["os"]) == eleven)
        need("a snapshot was used, and none is left",
             m["snapshots"] and all(s["state"] == "removed" for s in m["snapshots"]))


def parse(a):
    is_version(a.forensicat, "forensicat", a.version)
    run([a.forensicat, "verify", a.collection], (0, 3))
    if not a.made:
        run([a.forensicat, "timeline", a.collection, "--out", a.out], (0, 3))
    m = json.loads((Path(a.out) / "manifest.json").read_text(encoding="utf-8"))
    c = m["input"]["collection"]
    print("from:", c["host"], c["os"], "by", c["collector"])
    need("the collection is intact", m["input"]["verify"]["intact"] is True)
    need(f"pounce {a.version} made it, for this check", c["collector"] == f"pounce {a.version}" and c["case"] == "release-check")
    need("the run is complete", m["status"] == "complete")
    print("files:", dict(collections.Counter(f["disposition"] for f in m["files"])))
    problems = [json.loads(x) for x in (Path(a.out) / "errors.jsonl").read_text(encoding="utf-8").splitlines()]
    print("problems:", dict(collections.Counter(f"{e['severity']} {e['code']}" for e in problems)))
    lines = 0
    kinds = {}
    with open(Path(a.out) / "timeline.jsonl", encoding="utf-8") as f:
        for line in f:
            lines += 1
            kind = json.loads(line)["source"]["artifact"]
            kinds[kind] = kinds.get(kind, 0) + 1
    print(f"{lines} events:", ", ".join(f"{k} {n}" for k, n in sorted(kinds.items(), key=lambda x: -x[1])))
    need("the timeline has as many events as its manifest says", lines == m["outputs"]["timeline.jsonl"]["lines"])
    need("it has live processes", kinds.get("live_data", 0) > 0)
    need("the programs that ran are listed", m["outputs"]["programs/programs.jsonl"]["lines"] > 0)
    need("and records from files", len(kinds) > 1)


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("collect")
    c.add_argument("pounce")
    c.add_argument("version")
    c.add_argument("out")
    c.add_argument("--profile", default="full")
    c.add_argument("--parse", action="store_true")
    c.add_argument("--container")
    p = sub.add_parser("parse")
    p.add_argument("forensicat")
    p.add_argument("version")
    p.add_argument("collection")
    p.add_argument("out")
    p.add_argument("--made", action="store_true")
    a = ap.parse_args()
    collect(a) if a.cmd == "collect" else parse(a)
    print("release_smoke: passed")


main()
