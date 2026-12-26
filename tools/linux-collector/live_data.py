#!/usr/bin/env python3
"""Plant processes, sockets, files and containers on this very system, collect
its live data with pounce, and compare every list with what ps, ss, lsof, lsmod,
systemctl, the package manager and the container engines say before and after.

  live_data.py <pounce> <new results folder> [--containers] [--podman-user <name>]

Needs root, bash, python3, procps, iproute2, lsof, strace and util-linux. For a CI
runner or another machine that is thrown away afterwards. What this machine
cannot show (no systemd, no Docker) is printed as NOT TESTED, never as passed;
--require <list,...> makes that a failure.

What the tools list both before and after, pounce must have with the same
values. What only pounce has must be new or gone, or be explained."""
import argparse, collections, ctypes, glob, json, os, pathlib, platform, pwd, re, shutil, socket, struct, subprocess, sys, time

# another word than plant.sh's: container engines write their containers' variables to the journal
CANARY = "POUNCE_LISTS_SECRET"
PLANT = "/tmp/pounce-planted"

# ------------------------------------------------------------- what is planted


def bpf_program():
    """Load 'return 0' as a socket filter with the bpf system call."""
    nr = {"x86_64": 321, "aarch64": 280}[platform.machine()]
    code = struct.pack("<BBhi", 0xB7, 0, 0, 0) + struct.pack("<BBhi", 0x95, 0, 0, 0)
    ins, lic = ctypes.create_string_buffer(code), ctypes.create_string_buffer(b"GPL")
    attr = struct.pack("<IIQQIIQII16s", 1, 2, ctypes.addressof(ins), ctypes.addressof(lic), 0, 0, 0, 0, 0, b"planted_prog")
    buf = ctypes.create_string_buffer(attr.ljust(120, b"\0"))
    libc = ctypes.CDLL(None, use_errno=True)
    fd = libc.syscall(nr, 5, buf, 120)
    return fd, os.strerror(ctypes.get_errno()) if fd < 0 else ""


def holder(state):
    """One process of ann's that holds one of everything."""
    out, keep = {}, []
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)); s.bind(("lo", 0)); keep.append(s)
    keep.append(socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP))
    fd, why = bpf_program()
    out["bpf_fd"], out["bpf_error"] = fd, why
    f = open("/tmp/pounce-gone.log", "w+"); f.write("kept only by its descriptor\n" * 100); f.flush()
    os.unlink("/tmp/pounce-gone.log"); keep.append(f)
    os.setgroups([]); os.setresgid(4001, 4001, 4001); os.setresuid(4001, 4001, 4001)
    out["pidfd"] = os.pidfd_open(os.getpid())
    a = socket.create_server(("127.0.0.1", 0)); keep.append(a)
    c = socket.create_connection(a.getsockname()); keep += [c, a.accept()[0]]
    try:
        b = socket.create_server(("::1", 0), family=socket.AF_INET6); keep.append(b)
        out["tcp6"] = b.getsockname()[1]
    except OSError as e:
        out["tcp6_error"] = str(e)
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind(("127.0.0.1", 0)); keep.append(u)
    x = socket.socket(socket.AF_UNIX); x.bind("\0pounce-abstract"); x.listen(); keep.append(x)
    y = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM); y.bind(PLANT + "/dgram.sock"); keep.append(y)
    out.update(tcp=a.getsockname()[1], client=c.getsockname()[1], udp=u.getsockname()[1], pid=os.getpid())
    json.dump(out, open(state + ".tmp", "w")); os.rename(state + ".tmp", state)
    time.sleep(3600)


def wait_for(what, test):
    for _ in range(200):
        try:
            v = test()
            if v:
                return v
        except (OSError, ValueError):
            pass
        time.sleep(0.05)
    sys.exit(f"planting: {what} did not come up")


def exe(pid):
    return os.readlink(f"/proc/{pid}/exe")


def plant(p):
    shutil.rmtree(PLANT, ignore_errors=True); os.mkdir(PLANT); os.chmod(PLANT, 0o777)
    os.makedirs("/home/ann", exist_ok=True)
    d = dict(stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    # bash, reading from a pipe that says nothing: sleep is a script or part of a
    # larger program on some systems
    sh = os.path.realpath(shutil.which("bash"))
    wait = lambda n: ["-c", f"read -t {n}"]
    lib = next(l.split()[-1] for l in open("/proc/self/maps") if "libm.so" in l or "libc.so" in l)
    start = lambda name, args, **k: p.__setitem__(name, subprocess.Popen(args, **{**d, **k}))
    start("holder", [sys.executable, os.path.abspath(__file__), "--holder", PLANT + "/holder.json"])
    # arguments with spaces and a line break, a secret in the environment
    env = {"PATH": "/usr/bin:/bin", "PLANTED_TOKEN": CANARY + "-environment", "LANG": "C"}
    start("odd", ["bash", "-c", 'exec -a "odd  name" sleep 3600', "x"], env=env)
    start("args", [sys.executable, "-c", "import time; time.sleep(3600)", "two words", "", "line\nbreak"], env=env, cwd=PLANT)
    # a library slipped in, whose file is gone
    shutil.copy(lib, PLANT + "/evil.so")
    start("preload", [sh, *wait(3601)], stdin=subprocess.PIPE, env={**env, "LD_PRELOAD": PLANT + "/evil.so"})
    wait_for("the preloaded library", lambda: "evil.so" in open(f"/proc/{p['preload'].pid}/maps").read())
    os.unlink(PLANT + "/evil.so")
    # a program whose file is gone, and one that never had one
    shutil.copy(sh, PLANT + "/gone")
    start("gone", [PLANT + "/gone", *wait(3602)], stdin=subprocess.PIPE, env=env)
    wait_for("the deleted program", lambda: exe(p["gone"].pid) == PLANT + "/gone")
    os.unlink(PLANT + "/gone")
    fd = os.memfd_create("planted", 0); os.write(fd, open(sh, "rb").read())
    start("memfd", ["[kworker/9:9]", *wait(3603)], stdin=subprocess.PIPE, executable=f"/proc/self/fd/{fd}", pass_fds=[fd], env=env)
    wait_for("the program in memory", lambda: "memfd:planted" in exe(p["memfd"].pid)); os.close(fd)
    # replaced since the start: the path has another program now
    shutil.copy(sh, PLANT + "/swapped")
    start("swapped", [PLANT + "/swapped", *wait(3604)], stdin=subprocess.PIPE, env=env)
    wait_for("the replaced program", lambda: exe(p["swapped"].pid) == PLANT + "/swapped")
    os.rename(shutil.copy(sys.executable, PLANT + "/new"), PLANT + "/swapped")
    # traced, and in a network namespace of its own with a listener ss does not show
    start("traced", ["strace", "-qq", "-o", "/dev/null", sh, *wait(3605)], stdin=subprocess.PIPE, env=env)
    start("netns", ["unshare", "-n", sys.executable, "-c",
                    "import socket, time; s = socket.create_server(('0.0.0.0', 4444)); time.sleep(3600)"], env=env)
    # code in memory that no file is behind
    start("injected", [sys.executable, "-c", "import mmap, time; m = mmap.mmap(-1, 8192, mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS, 7); time.sleep(3600)"], env=env)
    # ann's, by way of root, as sudo does it: real and effective user differ
    start("effective", [sys.executable, "-c", "import os, time; os.setresuid(0, 4001, 0); time.sleep(3600)"], env=env)
    h = wait_for("the holder", lambda: json.load(open(PLANT + "/holder.json")))
    wait_for("the listener in the namespace", lambda: ":115C" in open(f"/proc/{p['netns'].pid}/net/tcp").read())
    wait_for("the code in memory", lambda: "rwxp" in open(f"/proc/{p['injected'].pid}/maps").read())
    wait_for("the traced program", lambda: subprocess.run(["pgrep", "-P", str(p["traced"].pid), "-x", "bash"], capture_output=True).stdout)
    return h


def plant_containers(user):
    """Running, privileged, paused, ended and never started ones, in every engine."""
    made = []
    engines = [("docker", None)] if subprocess.run(["docker", "info"], capture_output=True).returncode == 0 else []
    if shutil.which("podman"):
        engines += [("podman", None)] + ([("podman", user)] if user else [])
    image = PLANT + "/image.tar"
    if engines[:1] == [("docker", None)]:
        out("docker", "pull", "-q", "busybox"); out("docker", "save", "-o", image, "busybox"); os.chmod(image, 0o644)
    for e, u in engines:
        if e == "podman":
            out(e, "load", "-q", "-i", image, user=u)
        run = lambda *x: made.append((e, u, out(e, *x, user=u).split()[-1]))
        base = ["--network", "none"] if e == "podman" else []
        run("run", "-d", "--name", "planted-plain", "-e", "TOKEN=" + CANARY + "-container", "-v", PLANT + ":/seen:ro", "--cap-add", "SYS_PTRACE", *base, "busybox", "sleep", "3610")
        run("run", "-d", "--name", "planted-ended", *base, "busybox", "sh", "-c", "exit 3")
        run("create", "--name", "planted-created", *base, "busybox", "true")
        if not u:
            run("run", "-d", "--name", "planted-privileged", "--privileged", "--pid", "host", "--restart", "always", *(["-p", "127.0.0.1:18080:80"] if e == "docker" else base), "busybox", "sleep", "3611")
            run("run", "-d", "--name", "planted-paused", *base, "busybox", "sleep", "3612"); out(e, "pause", made[-1][2])
        wait_for("the ended container", lambda: "exited" in out(e, "inspect", "-f", "{{.State.Status}}", "planted-ended", user=u))
    if has_containerd() and os.path.exists(image):
        # beside Docker's, which are containerd's too
        out("ctr", "images", "import", image)
        out("ctr", "run", "-d", "--cap-add", "CAP_SYS_PTRACE", "docker.io/library/busybox:latest", "planted-ctr", "sleep", "3614")
        made.append(("ctr", None, "planted-ctr"))
    return made


def has_containerd():
    return bool(shutil.which("ctr")) and os.path.exists("/run/containerd/containerd.sock")


# ------------------------------------------------------------- the references


def out(*cmd, user=None, ok=(0,)):
    if user:
        # nothing of whoever started this script: a CI runner has its own XDG_CONFIG_HOME
        home = "HOME=" + pwd.getpwnam(user).pw_dir
        cmd = ("runuser", "-u", user, "--", "env", "-i", "-C", "/", home, "USER=" + user, "PATH=" + os.environ["PATH"]) + cmd
    r = subprocess.run(cmd, capture_output=True)
    if ok is not None and r.returncode not in ok:
        sys.exit(f"reference {cmd}: exit {r.returncode}: {r.stderr.decode(errors='replace')[:300]}")
    return r.stdout.decode("utf-8", "surrogateescape")


def ref_ps():
    f = "pid,ppid,euid,ruid,egid,nlwp,pgid,etimes,stat,tty,comm:64"
    rows = {}
    for l in out("ps", "-eww", "--no-headers", "-o", f).splitlines():
        v = l.split(None, 10)
        try:
            raw = open(f"/proc/{v[0]}/cmdline", "rb").read()
        except OSError:
            continue
        rows[int(v[0])] = dict(ppid=int(v[1]), euid=int(v[2]), ruid=int(v[3]), egid=int(v[4]), threads=int(v[5]), pgid=int(v[6]),
                               start=time.time() - int(v[7]), stat=v[8], tty=v[9], comm=v[10], raw=raw)
    return rows


def ref_ss():
    rows = {}
    for l in out("ss", "-HtuwanpeO").splitlines():
        v = l.split()
        ino = re.search(r"\bino:(\d+)", l)
        if not ino or ino[1] == "0":
            continue
        rows[int(ino[1])] = dict(protocol={"???": "raw", "icmp6": "icmp"}.get(v[0], v[0]), word=v[0], state=v[1], local=v[4], peer=v[5],
                                 pids=set(map(int, re.findall(r"pid=(\d+)", l))),
                                 uid=int((re.search(r"\buid:(\d+)", l) or [0, 0])[1]))
    return rows


def ref_unix():
    rows = {}
    for l in out("ss", "-HxanpO").splitlines():
        v = l.split()
        rows[int(v[5])] = dict(type=v[0], state=v[1], path=v[4], pids=set(map(int, re.findall(r"pid=(\d+)", l))))
    return rows


def ref_packet():
    rows = {}
    for l in out("ss", "-H0anpeO").splitlines():
        ino = int(re.search(r"\bino:(\d+)", l)[1])
        rows[ino] = dict(text=l.split()[4], pids=set(map(int, re.findall(r"pid=(\d+)", l))))
    return rows


def ref_lsof():
    files, pid, cur = {}, None, {}
    for l in out("lsof", "-nPw", "-F", "pftan0i", ok=(0, 1)).splitlines():
        cur = {x[0]: x[1:] for x in l.split("\0") if x}
        if "p" in cur:
            pid = int(cur["p"])
        elif cur.get("f", "").isdigit():
            files[pid, int(cur["f"])] = cur
    return files


def ref_maps():
    """What each process has mapped to run: its program and libraries."""
    rows = {}
    for pid in filter(str.isdigit, os.listdir("/proc")):
        try:
            maps = [l.split(None, 5) for l in open(f"/proc/{pid}/maps")]
        except OSError:
            continue
        rows[int(pid)] = {l[5].strip().removesuffix(" (deleted)") for l in maps if "x" in l[1] and len(l) > 5 and l[5].startswith("/")}
    return rows


def ref_modules():
    return {v[0]: (int(v[1]), int(v[2])) for v in (l.split() for l in open("/proc/modules"))} if os.path.exists("/proc/modules") else None


def ref_services():
    if os.path.basename(os.path.realpath("/proc/1/exe")) != "systemd":
        return None
    rows = {}
    for b in out("systemctl", "show", "--type=service", "--all", "--property=Id,ActiveState,SubState,MainPID,User,FragmentPath,UnitFileState,LoadState", "*").split("\n\n"):
        v = dict(l.split("=", 1) for l in b.splitlines() if "=" in l)
        if v.get("Id", "").endswith(".service"):
            rows[v["Id"]] = v
    return rows


def ref_software():
    if shutil.which("dpkg-query"):
        return "dpkg", set(out("dpkg-query", "-W", "-f", "${Package}\t${Version}\t${Architecture}\n").splitlines())
    if shutil.which("rpm"):
        return "rpm", set(out("rpm", "-qa", "--qf", "%{NAME}\t%|EPOCH?{%{EPOCH}:}:{}|%{VERSION}-%{RELEASE}\t%{ARCH}\n").splitlines())
    return None, set()


def ref_containers(podman_user):
    rows = {}
    def add(engine, user, *cmd):
        ids = out(*cmd, "ps", "-aq", "--no-trunc", user=user).split()
        for c in json.loads(out(*cmd, "inspect", *ids, user=user)) if ids else []:
            rows[c["Id"]] = (engine, user, c)
    done = []
    if shutil.which("docker") and subprocess.run(["docker", "info"], capture_output=True).returncode == 0:
        add("docker", None, "docker"); done.append("docker")
    if shutil.which("podman"):
        add("podman", None, "podman"); done.append("podman")
        if podman_user:
            add("podman", podman_user, "podman"); done.append("rootless podman")
    ctr = {}
    if has_containerd():
        done.append("containerd")
        tasks = {l.split()[0]: int(l.split()[1]) for l in out("ctr", "tasks", "ls").splitlines()[1:]}
        for i in out("ctr", "containers", "ls", "-q").split():
            ctr[i] = (tasks.get(i), json.loads(out("ctr", "containers", "info", i))["Spec"])
    return done, rows, ctr


def references(podman_user):
    return dict(ps=ref_ps(), ss=ref_ss(), unix=ref_unix(), packet=ref_packet(), lsof=ref_lsof(), maps=ref_maps(), modules=ref_modules(),
                services=ref_services(), software=ref_software(), containers=ref_containers(podman_user))


# -------------------------------------------------------------- the comparison

bad, untested = [], []


def fail(what):
    bad.append(what)


def report(name, text, fails):
    print(f"{name}: {text}")
    for f in fails[:12]:
        print("  DIFFERENT", f)
    if len(fails) > 12:
        print("  and", len(fails) - 12, "more")
    bad.extend(f"{name}: {f}" for f in fails)


def expect(what, row, /, **want):
    for k, v in want.items():
        got = row.get(k) if row else None
        if got != v:
            fail(f"planted {what}: {k} is {got!r}, not {v!r}")


def read(folder, name):
    p = pathlib.Path(folder) / f"{name}.jsonl"
    if not p.exists():
        return None, []
    lines = [json.loads(x) for x in open(p, encoding="utf-8")]
    h, e = lines[0], lines[-1]
    rows = [x for x in lines[1:-1] if x["record"] == h["list"]]
    probs = [x for x in lines[1:-1] if x["record"] == "problem"]
    if h["record"] != "header" or h["format"] != "forensicat.live/1" or e["record"] != "end" or (len(rows), len(probs)) != (e["records"], e["problems"]):
        fail(f"{name}: not a whole list")
    for m, n in collections.Counter(x["message"] for x in probs).most_common(5):
        print(f"  {name}: {n} problem(s): {m}")
    return rows, probs


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("pounce"); ap.add_argument("results")
    ap.add_argument("--podman-user"); ap.add_argument("--containers", action="store_true", help="plant some")
    ap.add_argument("--require", default="")
    a = ap.parse_args()
    for k in [k for k in os.environ if k.startswith("XDG_")]:
        del os.environ[k]
    os.environ["HOME"] = "/root"
    res = os.path.abspath(a.results)
    os.makedirs(res)
    planted, made = {}, []
    try:
        h = plant(planted)
        if a.containers:
            made += plant_containers(a.podman_user)
        before = references(a.podman_user)
        r = subprocess.run([a.pounce, "--foreground", "--out", res + "/col", "--profile", "quick"], capture_output=True, text=True)
        after = references(a.podman_user)
        tarball = glob.glob(res + "/col/*.tar.zst")
        if not tarball:
            sys.exit(f"no collection: exit {r.returncode}\n{r.stdout}{r.stderr}")
        os.mkdir(res + "/x")
        subprocess.run(["tar", "--zstd", "-xf", tarball[0], "-C", res + "/x"], check=True)
        compare(res + "/x/09_LiveData/live", before, after, planted, h, a)
        g = subprocess.run(["grep", "-rlaE", CANARY + "-(environment|container)", res + "/x/09_LiveData"], capture_output=True, text=True).stdout.split()
        for f in g:
            fail(f"a made-up secret is in {f[len(res) + 3:]}")
        m = json.load(open(glob.glob(res + "/col/*.manifest.json")[0]))
        gone = {f["link_target"] for f in m["files"] if f["target"] == "live.deleted_programs"}
        for want in (PLANT + "/gone (deleted)", PLANT + "/swapped (deleted)", "/memfd:planted (deleted)"):
            if want not in gone:
                fail(f"no copy of {want}: {sorted(gone)}")
        print(f"pounce: exit {r.returncode}, targets", dict(collections.Counter(t["status"] for t in m["targets"])))
        for t in m["targets"]:
            if t["status"] in ("partial", "failed"):
                print("  ", t["id"], t["status"], t["notes"])
    finally:
        for p in planted.values():
            p.kill()
        for p in planted.values():
            p.wait()
        subprocess.run(["pkill", "-f", "read -t 3605"])
        for e, u, i in made:
            if e == "ctr":
                out("ctr", "tasks", "kill", "-s", "KILL", i, ok=None); time.sleep(1)
                out("ctr", "tasks", "rm", i, ok=None); out("ctr", "containers", "rm", i, ok=None)
                continue
            out(e, "rm", "-f", i, user=u, ok=None)
        shutil.rmtree(PLANT, ignore_errors=True)
    for u in untested:
        print("NOT TESTED", u)
        if u.split(":")[0] in a.require.split(","):
            fail("required and not tested: " + u)
    for b in bad:
        print("DIFFERENT", b)
    print("OK" if not bad else f"{len(bad)} difference(s)")
    sys.exit(bool(bad))


def compare(live, before, after, planted, h, a):
    b, c = before["ps"], after["ps"]
    procs, _ = read(live, "processes")
    by = {p["pid"]: p for p in procs}
    own = next(p["pid"] for p in procs if p["name"] == "pounce" and p["parent"]["pid"] == os.getpid())
    # a process that lived only in between, such as a udev worker, holds its parent's sockets too
    lasting = lambda pids, x: {i for i in pids if i in x["pids"] or i in b and i in c}
    fails, stable = [], 0
    for pid in b.keys() & c.keys():
        x, y, p = b[pid], c[pid], by.get(pid)
        if abs(x["start"] - y["start"]) > 1.5:
            continue  # another process with the same ID
        stable += 1
        if not p:
            fails.append(f"process {pid} {x['comm']} missing"); continue
        start = time.mktime(time.strptime(p["start_utc"][:19], "%Y-%m-%dT%H:%M:%S")) - time.timezone
        if abs(start - x["start"]) > 2.1:
            fails.append(f"{pid} started {p['start_utc']}, ps {x['start']}")
        got = dict(ppid=p["parent"]["pid"] if "parent" in p else 0, euid=p["user"]["uid"], ruid=p.get("real_user", p["user"])["uid"],
                   egid=p["group"]["gid"], pgid=p.get("process_group", 0), tty=p.get("terminal", "?"), comm=p["name"])
        for k, v in got.items():
            if k == "comm" and v.startswith("kworker/"):  # the kernel adds what each does just now
                v, x[k], y[k] = (z.split("-")[0].split("+")[0] for z in (v, x[k], y[k]))
            if v not in (x[k], y[k]):
                fails.append(f"{pid} {x['comm']} {k}: {v!r}, ps {x[k]!r}")
        lo, hi = sorted((x["threads"], y["threads"]))
        if not lo - 5 <= p["threads"] <= hi + 5:
            fails.append(f"{pid} {x['comm']} threads: {p['threads']}, ps {lo} to {hi}")
        if x["raw"] == y["raw"]:
            args = [z.decode("utf-8", "replace") for z in x["raw"].rstrip(b"\0").split(b"\0")] if x["raw"] else []
            want = " ".join(args)
            if p.get("command_line", "") != want and p.get("arguments") != args:
                fails.append(f"{pid} command line {p.get('command_line')!r}, not {want!r}")
        if (not x["raw"] and "Z" not in x["stat"]) != bool(p.get("kernel_thread")) and x["raw"] == y["raw"]:
            fails.append(f"{pid} {x['comm']} kernel thread: {p.get('kernel_thread')}")
        try:
            image, ns = exe(pid), {n: int(re.search(r"\d+", os.readlink(f"/proc/{pid}/ns/{n}"))[0]) for n in ("mnt", "net", "pid", "user")}
            wd = os.readlink(f"/proc/{pid}/cwd")
        except OSError:
            continue
        for k, want in (("image_path", image.removesuffix(" (deleted)")), ("namespaces", ns), ("working_directory", wd)):
            if p.get(k) != want:
                fails.append(f"{pid} {x['comm']} {k}: {p.get(k)!r}, not {want!r}")
    more = [p["pid"] for p in procs if p["pid"] not in b and p["pid"] not in c and p["pid"] != own]
    report("processes", f"{len(procs)}, of {stable} that ps lists before and after {stable - len(set(f.split()[0] for f in fails))} are the same; {len(more)} more that lived in between", fails)
    if len(more) > 20:
        fail(f"processes: {len(more)} that ps never saw")
    # the planted ones
    P = lambda n: by.get(planted[n].pid, {})
    bash = os.path.realpath(shutil.which("bash"))
    sha = lambda f: out("sha256sum", f).split()[0]
    expect("args", P("args"), arguments=[sys.executable, "-c", "import time; time.sleep(3600)", "two words", "", "line\nbreak"], working_directory=PLANT)
    if P("args").get("environment") != {"LANG": "C", "PATH": "/usr/bin:/bin"} or "PLANTED_TOKEN" not in P("args").get("environment_withheld", []):
        fail(f"planted args: environment {P('args').get('environment')} {P('args').get('environment_withheld')}")
    expect("preload", {**P("preload"), "LD_PRELOAD": P("preload").get("environment", {}).get("LD_PRELOAD")}, LD_PRELOAD=PLANT + "/evil.so")
    expect("gone", P("gone"), image_path=PLANT + "/gone", image_deleted=True, image_sha256=sha(bash))
    expect("memfd", P("memfd"), image_path="/memfd:planted", image_deleted=True, image_sha256=sha(bash), command_line="[kworker/9:9] -c read -t 3603", kernel_thread=None)
    expect("swapped", P("swapped"), image_path=PLANT + "/swapped", image_deleted=True, image_sha256=sha(bash))
    expect("effective", P("effective"), user={"uid": 4001, **({"name": "ann"} if "ann:" in open("/etc/passwd").read() else {})}, real_user={"uid": 0, "name": "root"})
    if [(r["size_bytes"], r["access"]) for r in P("injected").get("unbacked_code", [])] != [(8192, "rwx")]:
        fail(f"planted code in memory: {P('injected').get('unbacked_code')}")
    if P("args").get("unbacked_code"):
        fail(f"code in memory where there is none: {P('args')['unbacked_code']}")
    print("  with code that no file is behind:", sum("unbacked_code" in p for p in procs))
    kid = [p for p in procs if p.get("parent", {}).get("pid") == planted["traced"].pid]
    if len(kid) != 1 or kid[0].get("traced_by") != planted["traced"].pid:
        fail(f"planted traced: {kid}")

    s, t = before["ss"], after["ss"]
    rows, _ = read(live, "sockets")
    mine = P("args")["namespaces"]["net"]
    here = {r["inode"]: r for r in rows if r.get("inode") and r.get("network_namespace") == mine}
    fails = []
    states = {"LISTEN": "listen", "ESTAB": "established", "UNCONN": None, "SYN-SENT": "syn_sent", "SYN-RECV": "syn_received", "CLOSE-WAIT": "close_wait",
              "FIN-WAIT-1": "fin_wait_1", "FIN-WAIT-2": "fin_wait_2", "LAST-ACK": "last_ack", "CLOSING": "closing", "TIME-WAIT": "time_wait"}
    for ino in s.keys() & t.keys():
        r, x = here.get(ino), s[ino]
        if not r:
            fails.append(f"socket {ino} {x['protocol']} {x['local']} missing"); continue
        ip = r["local_address"].split("%")[0]
        want = x["local"].rsplit(":", 1)
        port = 0 if want[1] == "*" else want[1]
        wip = re.sub(r"%[^\]]*", "", want[0]).strip("[]")
        same_ip = wip == ip or wip == "*" and ip in ("0.0.0.0", "::") or wip == "::ffff:" + ip or "::ffff:" + wip == ip
        pids = ({r["pid"]} if "pid" in r else set()) | set(r.get("other_pids", []))
        if x["protocol"] in ("tcp", "udp") and (not same_ip or r["local_port"] != int(port)):
            fails.append(f"socket {ino} is {r['local_address']} {r['local_port']}, ss {x['local']}")
        # ss calls both kinds of ICMPv6 socket icmp6: ping's, and a raw one that receives ICMPv6
        raw6 = x["word"] == "icmp6" and r["protocol"] == "raw" and r.get("ip_protocol") == 58
        if r["protocol"] != x["protocol"] and not raw6:
            fails.append(f"socket {ino} is {r['protocol']}, ss {x['protocol']}")
        if x["protocol"] == "tcp" and x["state"] == t[ino]["state"] and r["state"] != states[x["state"]]:
            fails.append(f"socket {ino} is {r['state']}, ss {x['state']}")
        if x["pids"] == t[ino]["pids"] and lasting(pids, x) != x["pids"]:
            fails.append(f"socket {ino} {x['local']} is held by {pids}, ss {x['pids']}")
        if r["user"]["uid"] != x["uid"]:
            fails.append(f"socket {ino} is of {r['user']}, ss {x['uid']}")
    report("sockets", f"{len(rows)}, {len(s.keys() & t.keys())} compared with ss", fails)
    port = lambda proto, p, **k: [r for r in rows if r["protocol"] == proto and r["local_port"] == p and all(r.get(x) == v for x, v in k.items())]
    for what, got in (("TCP listener", port("tcp", h["tcp"], state="listen", pid=h["pid"])), ("TCP connection", port("tcp", h["client"], state="established", remote_port=h["tcp"])),
                      *([("IPv6 listener", port("tcp", h["tcp6"], family="ipv6", local_address="::1"))] if "tcp6" in h else []), ("UDP", port("udp", h["udp"], pid=h["pid"])),
                      ("raw ICMP", [r for r in rows if r["protocol"] == "raw" and r.get("pid") == h["pid"] and r.get("ip_protocol") == 1]),
                      ("listener in another namespace", port("tcp", 4444, pid=planted["netns"].pid, network_namespace=P("netns")["namespaces"]["net"]))):
        if len(got) != 1:
            fail(f"planted {what}: {got}")

    if "tcp6" not in h:
        untested.append("ipv6: " + h["tcp6_error"])

    rows, _ = read(live, "unix_sockets")
    here = {r["inode"]: r for r in rows if r["network_namespace"] == mine}
    s, t, fails = before["unix"], after["unix"], []
    kinds = {"u_str": "stream", "u_dgr": "datagram", "u_seq": "seqpacket"}
    for ino in s.keys() & t.keys():
        r, x = here.get(ino), s[ino]
        if not r:
            fails.append(f"{ino} {x['path']} missing"); continue
        pids = ({r["pid"]} if "pid" in r else set()) | set(r.get("other_pids", []))
        if r["socket_type"] != kinds[x["type"]] or (r.get("path", "*").split() or [""])[0] != x["path"] or x["pids"] == t[ino]["pids"] and lasting(pids, x) != x["pids"]:
            fails.append(f"{ino}: {r}, ss {x}")
    report("unix_sockets", f"{len(rows)}, {len(s.keys() & t.keys())} compared with ss", fails)
    for path in ("@pounce-abstract", PLANT + "/dgram.sock"):
        if not any(r.get("path") == path and r.get("pid") == h["pid"] for r in rows):
            fail(f"planted unix socket {path} missing")
    rows, _ = read(live, "packet_sockets")
    here = {r["inode"]: r for r in rows}
    fails = [f"{i} {x} missing or of another process" for i, x in before["packet"].items() if i in after["packet"]
             and (i not in here or here[i].get("pid") not in x["pids"] | {None})]
    report("packet_sockets", f"{len(rows)}, {len(before['packet'])} compared with ss", fails)
    if not any(r.get("pid") == h["pid"] and r["interface"] == "lo" and r["protocol"] == "0x0003" and r["socket_type"] == "raw" for r in rows):
        fail(f"planted packet socket missing: {rows}")

    rows, _ = read(live, "open_files")
    f0, f1 = before["lsof"], after["lsof"]
    here, fails, n = {(r["pid"], r["fd"]): r for r in rows}, [], 0
    kinds = {"REG": ("file", "memory"), "DIR": ("file",), "CHR": ("file",), "FIFO": ("pipe", "file"), "IPv4": ("socket",), "IPv6": ("socket",), "unix": ("socket",), "sock": ("socket",), "a_inode": ("kernel",)}
    again = 0
    for k in f0.keys() & f1.keys():
        x = f0[k]
        if x.get("n") != f1[k].get("n") or x.get("t") != f1[k].get("t"):
            continue
        n += 1
        r = here.get(k)
        if not r and x["n"].startswith("[pidfd:"):
            # one that was closed and one opened later look the same to lsof, so this proves nothing.
            # The planted one stays open and must be there
            again += 1; continue
        if not r:
            fails.append(f"{k} {x} missing"); continue
        if r["kind"] in ("net", "mnt", "pid", "user", "uts", "ipc", "cgroup", "time"):
            continue  # a namespace, which lsof calls a regular file
        if "access" not in r and x.get("a") == "u":
            flags = int(re.search(r"flags:\s*(\d+)", open(f"/proc/{k[0]}/fdinfo/{k[1]}").read())[1], 8)
            if flags & 0o10000000:
                continue  # O_PATH: open for neither, and lsof says both
        if x["t"] in kinds and r["kind"] not in kinds[x["t"]]:
            fails.append(f"{k} is {r['kind']}, lsof {x['t']} {x['n']}")
        if x["t"] in ("REG", "DIR", "CHR") and x["n"].removesuffix(" (deleted)").split(" (")[0] != r["path"].split(" (")[0]:
            fails.append(f"{k} is {r['path']!r}, lsof {x['n']!r}")
        if x.get("a", " ") in "rwu" and r.get("access") != {"r": "read", "w": "write", "u": "read_write"}[x["a"]]:
            fails.append(f"{k} {x['n']} access {r.get('access')}, lsof {x['a']}")
    if not any(r["pid"] == h["pid"] and r["fd"] == h["pidfd"] and r["kind"] == "kernel" for r in rows):
        fails.append("the planted pidfd is missing")
    if again > 3:
        fails.append(f"{again} pidfds that lsof saw before and after are missing")
    report("open_files", f"{len(rows)}, {n} compared with lsof" + (f", {again} pidfd(s) open before and after, not in between" if again else ""), fails)
    if not any(r["pid"] == h["pid"] and r["path"] == "/tmp/pounce-gone.log" and r.get("deleted") and r.get("size_bytes") == 2800 for r in rows):
        fail("planted deleted open file missing: " + str([r for r in rows if r["pid"] == h["pid"]]))

    rows, _ = read(live, "modules")
    has = {(r["pid"], r["path"]) for r in rows}
    # a program that runs meanwhile loads libraries: only what was there both times must be in the list
    x, y = before["maps"], after["maps"]
    fails, n, late = [], 0, 0
    for pid in b.keys() & c.keys() & x.keys() & y.keys():
        n += len(x[pid] & y[pid])
        late += len(x[pid] ^ y[pid])
        fails += [f"{pid} {f} missing" for f in x[pid] & y[pid] if (pid, f) not in has]
        fails += [f"{pid} {f} is not mapped" for p, f in has if p == pid and f not in x[pid] | y[pid]]
    report("modules", f"{len(rows)}, {n} compared with the maps" + (f", {late} loaded or unloaded meanwhile" if late else ""), fails)
    if not any(r["pid"] == planted["preload"].pid and r["path"] == PLANT + "/evil.so" and r.get("deleted") for r in rows):
        fail("planted preloaded library missing")

    rows, _ = read(live, "bpf_programs")
    if h["bpf_fd"] < 0:
        untested.append("bpf: the kernel refused a program: " + h["bpf_error"])
    else:
        info = dict(l.split(":\t") for l in open(f"/proc/{h['pid']}/fdinfo/{h['bpf_fd']}").read().splitlines() if ":\t" in l)
        got = [r for r in rows or [] if r["id"] == int(info["prog_id"])]
        if len(got) != 1:
            fail(f"planted BPF program missing: {info}")
        else:
            expect("BPF program", got[0], tag=info["prog_tag"], name="planted_prog", program_type="socket_filter", pids=[h["pid"]])
        print(f"bpf_programs: {len(rows)}")

    x, y = before["modules"], after["modules"]
    rows, _ = read(live, "kernel_modules")
    if not x:
        untested.append("kernel_modules: this kernel has none")
    else:
        here = {r["name"]: r for r in rows}
        fails = [f"{m} missing" for m in x.keys() & y.keys() if m not in here]
        for m in x.keys() & y.keys() & here.keys():
            r = here[m]
            if r["size_bytes"] != x[m][0]:
                fails.append(f"{m} has {r['size_bytes']} bytes, lsmod {x[m][0]}")
            f = subprocess.run(["modinfo", "-F", "filename", m], capture_output=True, text=True).stdout.strip()
            if f.startswith("/") and os.path.realpath(r.get("path", "-")) != os.path.realpath(f):
                fails.append(f"{m} is {r.get('path')}, modinfo {f}")
            elif f.startswith("/") and r.get("image_sha256") != sha(f):
                fails.append(f"{m}: another SHA-256 than sha256sum's")
        fails += [f"{r['name']} hidden?" for r in rows if r.get("listed") is False]
        report("kernel_modules", f"{len(rows)}, {len(x)} compared with /proc/modules and modinfo", fails)

    x, y = before["services"], after["services"]
    rows, _ = read(live, "services")
    if x is None:
        untested.append("services: systemd does not run here")
    else:
        here = {r["name"]: r for r in rows}
        words = {"active": "running", "inactive": "stopped", "failed": "failed", "activating": "start_pending", "deactivating": "stop_pending", "reloading": "running"}
        fails = []
        for n in x.keys() & y.keys():
            u, r = x[n], here.get(n)
            if u["LoadState"] in ("not-found", "error"):
                continue
            if not r:
                fails.append(f"{n} missing"); continue
            if u["MainPID"] == y[n]["MainPID"] and str(r.get("pid", 0)) != u["MainPID"]:
                fails.append(f"{n} pid {r.get('pid')}, systemctl {u['MainPID']}")
            want = "exited" if u["SubState"] == "exited" else words.get(u["ActiveState"], u["ActiveState"])
            if u["SubState"] == y[n]["SubState"] and r["state"] != want:
                fails.append(f"{n} {r['state']}, systemctl {u['ActiveState']}")
            if r.get("unit_file", "") != u["FragmentPath"] or r.get("account", "") not in (u["User"], "root" if not u["User"] else ""):
                fails.append(f"{n}: {r}, systemctl {u}")
        report("services", f"{len(rows)}, {len(x)} compared with systemctl", fails)

    manager, want = before["software"]
    rows, _ = read(live, "software")
    if not manager:
        untested.append("software: no dpkg or rpm here")
    else:
        got = {f"{r['name']}\t{r['version']}\t{r.get('architecture', '(none)')}" for r in rows if r["source"] == manager}
        diff = sorted(want ^ got)
        report("software", f"{len(rows)}, {len(want)} compared with {manager}", diff)

    (done, x, ctr), (_, y, _) = before["containers"], after["containers"]
    rows, _ = read(live, "containers")
    for e in ("docker", "podman", "rootless podman", "containerd"):
        if e not in done:
            untested.append(f"{e}: not here")
    here, fails = {r["id"]: r for r in rows}, []
    for i in x.keys() & y.keys():
        engine, user, d = x[i]
        r = here.get(i)
        if not r:
            fails.append(f"{engine} {user or ''} {d['Name']} missing"); continue
        hc = d["HostConfig"]
        got = dict(engine=r["engine"], user=r.get("user", {}).get("name"), name=r["name"].lstrip("/"), state=r["state"], pid=r.get("pid", 0),
                   privileged=bool(r.get("privileged")), created=r["created_utc"][:19], image=r["image"], exit=r.get("exit_code", 0),
                   mounts=sorted(m.rsplit(":", 1)[0] for m in r.get("mounts", [])), caps=sorted(z.removeprefix("CAP_") for z in r.get("capabilities_added", [])))
        ref = dict(engine=engine, user=user, name=d["Name"].lstrip("/"), state=d["State"]["Status"], pid=d["State"]["Pid"],
                   privileged=hc["Privileged"], created=time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(when(d["Created"]))),
                   image=d["Config"]["Image"] if engine == "docker" else d["ImageName"], exit=d["State"]["ExitCode"],
                   mounts=sorted(f"{m['Source']}:{m['Destination']}" for m in d["Mounts"]), caps=sorted(z.removeprefix("CAP_") for z in hc["CapAdd"] or []))
        if engine == "podman" and ref["state"] == "exited":
            # only Podman's database, which is collected, knows how it ended
            ref.update(state="not_running", exit=0)
        if engine == "podman" and 0 <= when(r["created_utc"]) - when(d["Created"]) < 10:
            # Podman notes the time, then has its storage library make the container, which notes its own
            ref["created"] = got["created"]
        fails += [f"{engine} {ref['name']} {k}: {got[k]!r}, inspect {ref[k]!r}" for k in ref if got[k] != ref[k]]
        if ref["pid"] and by.get(ref["pid"], {}).get("container_id") != i:
            fails.append(f"{engine} {ref['name']}: its process has container_id {by.get(ref['pid'], {}).get('container_id')}")
    fails += [f"{r['engine']} {r['id'][:12]} is not known to the engine" for r in rows if r["id"] not in x and r["id"] not in y and r["engine"] in ("docker", "podman")]
    for i, (pid, spec) in ctr.items():
        r = here.get(i, {})
        want = dict(engine="containerd", pid=pid, state="running", command=" ".join(spec["process"]["args"]))
        # one that does not run is only in containerd's database
        fails += [f"containerd {i} {k}: {r.get(k)!r}, ctr {v!r}" for k, v in want.items() if pid and r.get(k) != v]
        if pid and by.get(pid, {}).get("container_id") != i:
            fails.append(f"containerd {i}: its process has container_id {by.get(pid, {}).get('container_id')}")
    if "containerd" in done and a.containers and here.get("planted-ctr", {}).get("capabilities_added") != ["CAP_SYS_PTRACE"]:
        fails.append(f"planted-ctr: {here.get('planted-ctr')}")
    if a.containers and done and (len(x) < 5 or not any(by.get(r.get("pid"), {}).get("container_id") == r["id"] for r in rows)):
        fail(f"planted containers missing: {len(x)}")
    report("containers", f"{len(rows)}, {len(x) + len(ctr)} compared with inspect ({', '.join(done)})", fails)


def when(t):
    import datetime
    t = re.sub(r"(\.\d{6})\d*", r"\1", t)
    return datetime.datetime.fromisoformat(t.replace("Z", "+00:00")).timestamp()


if __name__ == "__main__":
    if sys.argv[1:2] == ["--holder"]:
        holder(sys.argv[2])
    main()
