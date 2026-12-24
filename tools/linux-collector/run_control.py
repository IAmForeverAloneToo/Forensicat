#!/usr/bin/env python3
"""run_control.py <pounce> <results folder>: stop, kill and starve pounce on
purpose, and check what it says and leaves (docs/pounce.md, Interrupted runs).

  clock     a time server of our own, ahead, behind, and not there
  pace      the priority of the running process, as the kernel tells it
  kill      killed at every write of its status file, once each
  parts     the same for a collection in parts and encrypted: what was
            finished opens with the real age and zstd
  command   stopped and killed while a program of the host runs: it ends too
  space     a small disk with a reserve, and one that really fills up

Needs root (for the small disk), strace, util-linux, zstd and age.
"""
import json
import os
import pathlib
import socket
import struct
import subprocess
import sys
import threading
import time

NTP = 2208988800  # RFC 4330 section 3: seconds from 1900 to 1970
pounce, base = os.path.realpath(sys.argv[1]), pathlib.Path(sys.argv[2]).resolve() / "control"
base.mkdir()


def run(*args, code=None, **kw):
    p = subprocess.run([pounce, *map(str, args)], capture_output=True, text=True, timeout=300, **kw)
    if code is not None and p.returncode not in (code if isinstance(code, tuple) else (code,)):
        sys.exit(f"pounce {args}: exit {p.returncode}, not {code}\n{p.stdout}{p.stderr}")
    return p


def one(folder, end):
    v = [p for p in folder.iterdir() if p.name.endswith(end)]
    assert len(v) <= 1, v
    return v[0] if v else None


def load(folder, end):
    return json.loads(one(folder, end).read_text())


def no_leftovers(folder):
    left = [p.name for p in folder.iterdir() if p.name.endswith((".work", ".tmp"))]
    assert not left, left


def collection(folder):
    """The files of the collection, in order."""
    return sorted(p for p in folder.iterdir() if ".tar.zst" in p.name)


def unfinished_but_whole(folder, key=None):
    """verify refuses the collection as such, and finds nothing wrong with
    what the status file lists."""
    v = collection(folder)
    p = run("verify", v[0], *(["--identity", key] if key else []), code=2)
    out = p.stdout + p.stderr
    assert "collection.unfinished" in out and not any(x in out for x in ('"segment.', '"part.')), out
    # an independent reader agrees: each listed segment is a whole zstd file
    data = b""
    for i, c in enumerate(v):
        if key:
            # the last one is cut off; age gives what comes before that
            t = subprocess.run(["age", "-d", "-i", str(key), str(c)], capture_output=True)
            assert t.returncode == 0 or i + 1 == len(v), (c, t.stderr)
            data += t.stdout
        else:
            data += c.read_bytes()
    for s in load(folder, ".status.json")["segments"]:
        part = data[s["offset"] : s["offset"] + s["length"]]
        t = subprocess.run(["zstd", "-dc"], input=part, capture_output=True)
        assert t.returncode == 0 and len(t.stdout) == s["tar_bytes"], (s, t.stderr)


def clock():
    offset = 0

    def serve(sock):
        while True:
            q, who = sock.recvfrom(512)
            now = struct.pack(">Q", int((time.time() + offset + NTP) * 2**32))
            # server, version 4, stratum 2; the client's transmit time comes back as originate
            sock.sendto(bytes([0x24, 2, 0, 0xEC]) + bytes(12) + now + q[40:48] + now + now, who)

    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    threading.Thread(target=serve, args=(s,), daemon=True).start()
    at = f"127.0.0.1:{s.getsockname()[1]}"
    dead = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    dead.bind(("127.0.0.1", 0))  # it never answers
    silent = f"127.0.0.1:{dead.getsockname()[1]}"
    for n, (server, offset) in enumerate([(at, 90), (at, -3600.5), (silent, None)]):
        out = base / f"clock{n}"
        run("--foreground", "--profile", "quick", "--time-server", server, "--out", out, code=(0, 3))
        c = load(out, ".manifest.json")["clock"]
        k = c["check"]
        if offset is None:
            assert k["error"] and k.get("offset_ms") is None, k
            assert any("clock check" in w for w in load(out, ".manifest.json")["warnings"])
        else:
            assert abs(k["offset_ms"] - offset * 1000) < 100 and not k.get("error"), k
        print("clock ", server, "really", offset, "s off; pounce:", k)
    # the boot time, against the kernel's own
    btime = next(int(x.split()[1]) for x in open("/proc/stat") if x.startswith("btime"))
    boot = subprocess.run(["date", "-ud", c["boot_utc"], "+%s"], capture_output=True, text=True)
    assert abs(int(boot.stdout) - btime) <= 2, (c, btime)
    assert c["utc_offset_minutes"] * 60 == time.localtime().tm_gmtoff


def tree(big=0):
    src = base / "src"
    if not src.exists():
        for d, n in [("etc", 40), ("var/log", 40), ("root", 5), ("home/ann", 5), ("proc/net", 5)]:
            (src / d).mkdir(parents=True)
            for i in range(n):
                (src / d / f"f{i}.log").write_bytes(os.urandom(5000))
        (src / "etc/passwd").write_text("root:x:0:0::/root:/bin/sh\nann:x:1000:1000::/home/ann:/bin/sh\n")
        (src / "root/.bash_history").write_text("id\n")
    b = src / "var/log/big.log"
    b.unlink(missing_ok=True)
    if big:
        with open(b, "wb") as f:
            for _ in range(big >> 20):
                f.write(os.urandom(1 << 20))
    return src


def pace():
    src = tree(big=200 << 20)
    for more, nice, io in [([], 19, "idle"), (["--priority"], 0, "none")]:
        out = base / ("pace" + "-".join(more))
        out.mkdir()
        # xz, so that it lasts; only a run of the host itself sets its pace
        p = subprocess.Popen(
            [pounce, "--foreground", "--compression", "xz", "--out", str(out), *more],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        while not (s := one(out, ".status.json")) or not json.loads(s.read_text()).get("phase"):
            assert p.poll() is None
            time.sleep(0.02)
        got = os.getpriority(os.PRIO_PROCESS, p.pid)
        cls = subprocess.run(["ionice", "-p", str(p.pid)], capture_output=True, text=True).stdout
        p.terminate()
        assert p.wait(30) == 1
        assert load(out, ".status.json")["state"] == "interrupted"
        no_leftovers(out)
        assert got == nice and cls.startswith(io), (more, got, cls)
        print("pace  ", more or "default", "nice", got, "io", cls.strip())
    tree()


def parts():
    key = base / "key.txt"
    subprocess.run(["age-keygen", "-o", str(key)], check=True, capture_output=True)
    public = subprocess.run(["age-keygen", "-y", str(key)], check=True, capture_output=True, text=True).stdout.strip()
    kill(tree(big=4 << 20), "parts", ["--part-size", "1MiB", "--encrypt-to", public], key)


def kill(src=None, name="kill", options=(), key=None):
    src = src or tree()
    most = 0
    n = 0
    while True:
        n += 1
        out = base / f"{name}{n}"
        out.mkdir()
        p = subprocess.run(
            ["strace", "-qq", "-o", "/dev/null", "-e", "trace=rename,renameat,renameat2",
             "-e", f"inject=rename,renameat,renameat2:signal=SIGKILL:when={n}",
             pounce, "--foreground", "--source", str(src), "--out", str(out), *options],
            capture_output=True, timeout=120)
        if p.returncode in (0, 3):
            break  # it has no more than n - 1
        assert p.returncode in (-9, 137), p
        st = load(out, ".status.json") if one(out, ".status.json") else None
        if st:
            assert st["state"] == "running", st
            s = run("status", one(out, ".status.json"), code=1)
            assert '"state": "interrupted"' in s.stdout, s.stdout
            most = max(most, len(st["parts"]))
            if one(out, ".manifest.json.age" if key else ".manifest.json"):
                run("verify", collection(out)[0], *(["--identity", key] if key else []), code=0)
            elif collection(out):
                unfinished_but_whole(out, key)
        run("cleanup", out, code=0)
        no_leftovers(out)
        if st:
            assert load(out, ".status.json")["state"] == "interrupted"
        print(f"{name:6} at status write {n}: phase {st and st['phase']}, "
              f"{len(st['segments']) if st else 0} segment(s) whole, "
              f"{len(collection(out))} file(s)")
    assert not key or most >= 4, "never got to a later part"
    assert n > 12, "too few to have been in every phase"
    assert load(out, ".status.json")["state"].startswith("complete")


def command():
    targets = base / "targets.yaml"
    targets.write_text("""targets:
  - id: slow
    phase: commands
    scope: host
    kind: command
    profiles: [quick]
    timeout_secs: 250
    dest: 09_LiveData
    runs:
      - {file: sleep.txt, any: ["sleep 247.25"]}
""")

    def asleep():
        return subprocess.run(["pgrep", "-f", "^[^ ]*sleep 247.25$"], capture_output=True, text=True).stdout.split()

    for how, code in [("terminate", 1), ("kill", -9)]:
        out = base / f"command-{how}"
        out.mkdir()
        p = subprocess.Popen([pounce, "--foreground", "--profile", "quick", "--targets", str(targets),
                              "--out", str(out)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        while not asleep():
            assert p.poll() is None, p.returncode
            time.sleep(0.02)
        t = time.time()
        getattr(p, how)()
        assert p.wait(30) == code, p.returncode
        time.sleep(0.2)
        assert not asleep(), "the program outlived the run"
        run("cleanup", one(out, ".status.json"), code=0)
        no_leftovers(out)
        assert load(out, ".status.json")["state"] == "interrupted"
        print(f"command {how}: over after {time.time() - t:.1f} s, and the program with it")


def space():
    src = tree(big=60 << 20)
    disk = base / "disk"
    disk.mkdir()
    subprocess.run(["mount", "-t", "tmpfs", "-o", "size=48m", "pounce-test", str(disk)], check=True)
    try:
        def free():
            v = os.statvfs(disk)
            return v.f_bavail * v.f_frsize >> 20

        out = disk / "kept"
        run("--foreground", "--source", src, "--min-free-space", "24MiB", "--out", out, code=3)
        m = load(out, ".manifest.json")
        big = [f for f in m["files"] if f["source"].endswith("big.log")]
        assert big and all(f["status"] == "partial" and "must stay free" in f["error"] for f in big), big
        later = [t["id"] for t in m["targets"] if any("must stay free" in x for x in t["notes"])]
        assert later, "nothing after it was refused"
        run("verify", one(out, ".tar.zst"), code=(0, 3))
        # eight more megabytes may have been read before the look that stopped it
        assert free() >= 14, free()
        print(f"space  reserve of 24 MiB: {free()} MiB left, {len(later)} target(s) not begun")
        run("cleanup", one(out, ".status.json"), "--output", code=0)
        assert not list(out.iterdir())

        out = disk / "full"
        run("--foreground", "--source", src, "--min-free-space", "0", "--out", out, code=1)
        st = load(out, ".status.json")
        assert st["state"] == "failed" and "No space left" in st["error"], st
        assert st["segments"], st
        no_leftovers(out)
        unfinished_but_whole(out)
        print(f"space  full disk: {st['error']}; {len(st['segments'])} part(s) whole")
        run("cleanup", one(out, ".status.json"), "--output", "--force", code=0)
        assert not list(out.iterdir())
    finally:
        subprocess.run(["umount", str(disk)], check=True)


for part in (clock, pace, kill, parts, command, space):
    t = time.time()
    part()
    print(f"== {part.__name__} passed in {time.time() - t:.1f} s", flush=True)
