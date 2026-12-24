#!/usr/bin/env python3
"""Check what guest.sh brought out of a virtual machine:

  check_vm.py <out folder> --forensicat <program> --facts <JSON> [--memory-only]

The memory of the machine and of its processes is checked by check_memory.py. The collections themselves are checked by ../linux-collector/check.py, against the
machine's own find and sha256sum. Exits 1 if anything is not as it should be.
"""
import argparse, collections, datetime, json, pathlib, subprocess, sys

MEMORY = pathlib.Path(__file__).resolve().parent / "check_memory.py"
CHECK = pathlib.Path(__file__).resolve().parent.parent / "linux-collector" / "check.py"
ap = argparse.ArgumentParser()
ap.add_argument("out", type=pathlib.Path)
ap.add_argument("--forensicat", required=True)
ap.add_argument("--facts", type=json.loads, required=True)
ap.add_argument("--memory-only", action="store_true", help="guest.sh ran only its memory step")
a = ap.parse_args()
out, facts, bad = a.out, a.facts, []
text = lambda n: (out / n).read_text(encoding="utf-8", errors="surrogateescape")
code = lambda n: int(text(n))


def ok(cond, what):
    print(("ok         " if cond else "NOT OK     ") + what)
    if not cond:
        bad.append(what)


def manifest(folder):
    [m] = (out / folder).glob("*.manifest.json")
    return json.loads(m.read_text())


def check(folder, *args):
    print(f"== {folder}", flush=True)
    ok(subprocess.run([sys.executable, CHECK, out / folder, *args]).returncode == 0, f"check.py {folder}")


def end():
    print("OK" if not bad else f"{len(bad)} NOT OK: {bad}")
    sys.exit(bool(bad))


def memory(folder, *args):
    print(f"== {folder}: the memory", flush=True)
    ok(subprocess.run([sys.executable, MEMORY, out / folder, *args]).returncode == 0, f"check_memory.py {folder}")


memory("memory", "--planted", out / "planted", "--image", "--dumps")
ok(code("memory.rc") == 0, f"exit code with memory is {code('memory.rc')}")
check("memory")
unit = set(text("memory-refused.txt").split())
memory("refused", "--blocked", "this process has no CAP_SYS_RAWIO")
ok("ExecMainStatus=3" in unit, f"a service that may not read the memory: {sorted(unit)}")
if "confidentiality" in facts["lockdown"]:
    memory("locked", "--blocked", "the kernel is locked down (confidentiality)")
    ok(code("locked.rc") == 3, f"exit code with the kernel locked down is {code('locked.rc')}")
else:
    print(f"--         this kernel cannot be locked down against reading its memory: {facts['lockdown']}")
ok(not text("memory-denied.txt").strip(), f"SELinux and AppArmor refused pounce nothing here {text('memory-denied.txt')[:500]}")
[col] = (out / "memory").glob("*.tar.zst")
r = subprocess.run([a.forensicat, "timeline", col, "--out", out / "timeline-memory"], capture_output=True, text=True)
told = [l for l in (out / "timeline-memory" / "errors.jsonl").read_text().splitlines() if "12_Memory" in l] if r.returncode in (0, 3) else None
ok(told == [], f"forensicat timeline of it: exit {r.returncode}, about the memory files: {(told or [])[:3]} {r.stderr[-300:] if told is None else ''}")
if a.memory_only:
    end()

# written to all the time on a running system
MOVES = [x for p in ("/etc/mtab", "/var/log", "/out", "/var/lib/cloud", "/var/lib/systemd", "/var/lib/NetworkManager",
                     "/var/cache", "/var/lib/chrony") for x in ("--allow-change", p)]
getcap = ["--getcap", out / "getcap.txt"] if (out / "getcap.txt").exists() else []
check("root", "--reference", out / "reference", "--after", out / "after", "--planted",
      "--not-planted", "/var/lib/lastlog/lastlog2.db-wal", *getcap, *MOVES)
ok(code("root.rc") == 0, f"exit code as root is {code('root.rc')}")
m = manifest("root")
files = {f["source"]: f for f in m["files"] if f["status"] == "complete"}

ok(f"/proc/{text('gone.pid').strip()}/exe" in files, "the deleted program of a running process")
ok(facts["kernel"] in m["host"]["os"], f"the manifest names the running kernel: {m['host']['os']}")
sparse = files.get("/var/log/sparse.bin", {})
ok(sparse.get("size", 1 << 40) < 1 << 26 and sparse.get("sparse"), "the sparse file is stored as its data")

before, after = text("atime-before.txt").splitlines(), text("atime-after.txt").splitlines()
moved = [l for l in before if l not in set(after)]
taken = sum(1 for l in before if l.split(" ", 1)[1] in files)
ok(not moved and taken > 20, f"access times: {len(before)} files on file systems that record each read, {taken} of them collected, {len(moved)} moved {moved[:3]}")

cat = [l for l in text("atime-cat.txt").splitlines() if l not in set(after)]
ok(len(cat) == 1 and cat[0].endswith("/cmd.jsp"), "reading a file the ordinary way does move its access time here")

births = dict((l.split(" ", 1)[1], int(l.split(" ", 1)[0])) for l in text("birth.txt").splitlines() if l[0] not in "?-0")
sec = lambda t: int(datetime.datetime.fromisoformat(t[:19] + "+00:00").timestamp())
got = {p: files[p]["created_utc"] for p in births if p in files}
wrong = [p for p, t in got.items() if not t or sec(t) != births[p]]
if not births:
    print("--         birth times: this system's stat knows none, so nothing to compare")
else:
    ok(got and not wrong, f"birth times: {len(got)} the same as stat's, {len(wrong)} not {wrong[:3]}")
if facts["kernel"].startswith("3.10."):
    ok(not any(f["created_utc"] for f in files.values()), "no birth times on a kernel without statx")

devices = {f["unix"]["device"] for f in files.values() if f.get("unix") and f["source"].startswith(("/data/", "/home/ann/", "/etc/"))}
ok(len(devices) >= (3 if facts["homes"] == "btrfs" else 2), f"files from several disks: {sorted(devices)}")

check("detached")
ok(code("detached.rc") == 0, f"detached, its SSH session closed: status ends with {code('detached.rc')}")
check("service")
started = lambda n: {"SubState=exited", "ExecMainStatus=0"} <= set(text(n + ".txt").split())
ok(started("pounce-test"), "as a systemd service: " + text("pounce-test.txt").replace("\n", " "))
check("user", "--partial-ok")
ok(code("user.rc") == 3, f"exit code as an ordinary user is {code('user.rc')}")

[walk] = [t for t in manifest("user")["targets"] if t["id"] == "filesystem.walk"]
for at in text("autofs.txt").split():
    ok(any("nothing is mounted there" in n and at in n for n in walk["notes"]) and not text("automounted.txt").strip(),
       f"{at}, which is mounted on first use, was left unmounted, and the manifest says so")

ok(not text("left.txt").strip(), "no pounce process is left")
denied = text("denied.txt").splitlines()
planned = [l for l in denied if "refused-copy" in l]
if facts["selinux"] == "Enforcing" and facts["kernel"].startswith("3.10."):
    ok(started("refused-test"), "CentOS 7's policy lets a service start a program in /tmp")
elif facts["selinux"] == "Enforcing":
    ok(planned and not started("refused-test"),
       "SELinux keeps a service from starting a program in /tmp, and the log says so")
    ok(started("labelled-test"), "with the label bin_t it starts")
ours = [l for l in denied if "pounce" in l and l not in planned]
ok(not ours, f"SELinux and AppArmor refused pounce nothing ({len(denied)} refusals of other programs)")
for l in ours[:5]:
    print("  ", l)

print("== forensicat")
[col] = (out / "root").glob("*.tar.zst")
r = subprocess.run([a.forensicat, "verify", col], capture_output=True, text=True)
ok(r.returncode == 0, f"forensicat verify: exit {r.returncode} {r.stderr[-500:]}")
r = subprocess.run([a.forensicat, "timeline", col, "--out", out / "timeline"], capture_output=True, text=True)
print("  ", r.stderr.strip()[-1500:])
errors = [json.loads(l) for l in (out / "timeline" / "errors.jsonl").read_text().splitlines()] if r.returncode in (0, 3) else None
# plant.sh writes one file that only calls itself a journal
other = [e for e in errors or [] if (e["source"] or {}).get("relative_path") != "rootfs/run/log/journal/0123/system.journal"]


def changing(e):
    """The two warnings that a sound collection of a running system may have. A process ended
    while the list was made. Or journald wrote an entry while its open journal was being copied,
    so the newest entries are not in the chain or the count yet."""
    if e["severity"] != "warning":
        return False
    if e["code"] == "live.not_read":
        return "the process list" in e["message"] and e["message"].endswith(": ended before it was read")
    if e["code"] not in ("journal.entry_count", "journal.entries_recovered"):
        return False
    path = (e["source"] or {}).get("relative_path", "")
    if not path.endswith(f"/{facts['machine_id']}/system.journal"):
        return False
    [f] = [f for f in run["files"] if f["relative_path"] == path]
    j = f["details"]["journal"]
    return 0 < j["entries"] - j["header_entries"] + j["entries_recovered"] <= 5


if other:
    run = json.loads((out / "timeline" / "manifest.json").read_text())
    for e in filter(changing, other):
        print(f"--         changed during the collection: {(e['source'] or {}).get('relative_path')}: {e['message']}")
    other = [(e["code"], (e["source"] or {}).get("relative_path"), e["message"]) for e in other if not changing(e)]
ok(errors is not None and not other, f"forensicat timeline: exit {r.returncode}, errors in files that are not made up: {other[:5]}")
seen = collections.Counter()
if errors is not None:
    for l in (out / "timeline" / "timeline.jsonl").open(encoding="utf-8"):
        e = json.loads(l)
        kind = e["source"]["artifact"]
        body = e.get(kind) or {}
        if kind == "systemd_journal" and "Accepted publickey for ann " in l:
            seen["journal: login of ann"] += 1
        elif kind in ("linux_login_records", "linux_login_database"):
            seen[f"{kind}: {body.get('kind')} {body.get('user') or ''}".strip()] += 1
        elif kind.startswith("linux_") or kind in ("package_log", "shell_history"):
            seen[kind] += 1
print("   events:", dict(seen))
ok(seen["journal: login of ann"], "the real login of ann over SSH is on the timeline, from the systemd journal")
logins = sum(1 for l in text("last.txt").splitlines() if l.startswith("ann "))
if logins:
    have_logins = [n for k, n in seen.items() if k in ("linux_login_records: login ann", "linux_login_database: login ann")]
    ok(sum(have_logins) >= logins, f"last has {logins} login(s) of ann, the timeline {sum(have_logins)}")
    ok(any(": boot" in k for k in seen), "the start of the system is on the timeline, from the login records")
else:
    print("--         this system has no `last`, or keeps no wtmp")
if facts["auditd"] == "active":
    ok(seen["linux_audit"], f"events from auditd's log: {seen['linux_audit']}")

end()
