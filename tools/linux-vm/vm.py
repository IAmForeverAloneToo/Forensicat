#!/usr/bin/env python3
"""Boot real Linux systems in QEMU and test pounce inside each.

  vm.py fetch <images folder> [name ...]
  vm.py run <images folder> <pounce> <forensicat> <results folder>
            [--only name,name] [--repeat N] [--jobs N] [--keep]
  vm.py list

images.json names each system's image, its SHA-256, and what the booted system
has to be (kernel, root file system, SELinux state), so that a run cannot pass on
a system that is not the one it claims. Each run starts from the untouched image:
the machine writes to an overlay that is deleted afterwards.

Uses KVM when /dev/kvm can be opened, else QEMU's own emulation, which is ten to
twenty times slower. Needs qemu-system-x86_64, qemu-img, genisoimage, ssh,
mkfs.xfs, mkfs.btrfs, GNU tar and zstd. Nothing here needs root.
"""
import argparse, concurrent.futures, hashlib, json, os, pathlib, re, shutil, socket, subprocess, sys, time, urllib.request

HERE = pathlib.Path(__file__).resolve().parent
COLLECTOR = HERE.parent / "linux-collector"
IMAGES = json.loads((HERE / "images.json").read_text())
KVM = os.access("/dev/kvm", os.R_OK | os.W_OK)
SLOW = 1 if KVM else 12  # how much longer to wait without KVM


class Failed(Exception):
    pass


def get(url):
    with urllib.request.urlopen(url, timeout=60) as r:
        return r.read().decode()


def successor(im):
    """URL and hash of the publisher's current image, from its own list of hashes."""
    sums = im["when_gone"]["sums"]
    for line in get(sums).splitlines():
        name = re.search(rf"(?<![\w.-]){im['when_gone']['file']}(?![\w.-])", line)
        digest = re.search(r"\b([0-9a-f]{128}|[0-9a-f]{64})\b", line)
        if name and digest:
            return sums.rsplit("/", 1)[0] + "/" + name[0], digest[1]
    raise Failed(f"no image in {sums}")


def fetch(folder, name):
    """The image, downloaded once and checked against its hash every time. A publisher
    that replaces its images takes the pinned one away: then the current one, against the
    publisher's own hash. Returns the file and what to say about it."""
    im = IMAGES[name]
    url, want, note = im["url"], im["sha256"], ""
    for attempt in range(4):
        p = folder / url.rsplit("/", 1)[1]
        if not p.exists():
            part = p.with_name(p.name + ".part")
            try:
                with urllib.request.urlopen(url, timeout=60) as r, open(part, "wb") as f:
                    shutil.copyfileobj(r, f, 1 << 20)
            except OSError as e:
                print(f"{name}: attempt {attempt + 1}: {e}", file=sys.stderr, flush=True)
                if getattr(e, "code", 0) in (404, 410) and not note and "when_gone" in im:
                    try:
                        url, want = successor(im)
                    except OSError as e2:
                        print(f"{name}: {e2}", file=sys.stderr, flush=True)
                        continue
                    note = f"NOT THE PINNED IMAGE, which is gone, but {url}, {want}"
                time.sleep(5 * (attempt + 1))
                continue
            part.rename(p)
        with open(p, "rb") as f:
            got = hashlib.file_digest(f, "sha512" if len(want) == 128 else "sha256").hexdigest()
        if got == want:
            return p, note
        print(f"{name}: the hash is {got}, not {want}", file=sys.stderr, flush=True)
        p.unlink()
    raise Failed(f"{name}: no good copy of {url}")


def sh(*cmd, **kw):
    r = subprocess.run([str(c) for c in cmd], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace", **kw)
    if r.returncode:
        raise Failed(f"{' '.join(str(c) for c in cmd)[:200]}: exit {r.returncode}\n{r.stdout[-3000:]}")
    return r.stdout


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Machine:
    """One boot of one image."""

    def __init__(self, name, image, work):
        self.name, self.work = name, work
        self.port = free_port()
        self.key = work / "key"
        sh("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "vm-test", "-f", self.key)
        self.pub = (work / "key.pub").read_text().strip()
        sh("qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", image.resolve(), work / "root.qcow2",
           IMAGES[name].get("disk", "12G"))
        seed = work / "seed"
        seed.mkdir()
        (seed / "meta-data").write_text(f"instance-id: {name}\nlocal-hostname: vm-{name}\n")
        # JSON is YAML
        (seed / "user-data").write_text("#cloud-config\n" + json.dumps({
            "users": [{"name": "tester", "sudo": "ALL=(ALL) NOPASSWD:ALL", "shell": "/bin/bash",
                       "lock_passwd": True, "ssh_authorized_keys": [self.pub]}],
            "ssh_deletekeys": True, "package_update": False, "package_upgrade": False}) + "\n")
        sh("genisoimage", "-quiet", "-output", work / "seed.iso", "-volid", "cidata", "-joliet", "-rock",
           seed / "user-data", seed / "meta-data")
        # Two more disks. The oldest kernel here is 3.10: leave out what it cannot mount.
        for disk in ("xfs", "btrfs"):
            with open(work / f"{disk}.img", "wb") as f:
                f.truncate(1 << 30)
        sh("mkfs.xfs", "-q", "-L", "data", "-m", "crc=1,finobt=1,rmapbt=0,reflink=0,bigtime=0,inobtcount=0",
           "-i", "sparse=0,nrext64=0", work / "xfs.img")
        sh("mkfs.btrfs", "-q", "-L", "homes", "-O", "^no-holes,^free-space-tree,^block-group-tree", work / "btrfs.img")
        drive = lambda f, kind: ["-drive", f"file={f},format={kind},if=virtio,cache=unsafe"]
        self.log = open(work / "qemu.txt", "wb")
        self.proc = subprocess.Popen(
            ["qemu-system-x86_64", "-machine", "q35", "-accel", "kvm" if KVM else "tcg,thread=multi",
             "-cpu", "host" if KVM else "max,la57=off", "-smp", "2", "-m", "2048", "-display", "none", "-no-reboot",
             *drive(work / "root.qcow2", "qcow2"), *drive(work / "seed.iso", "raw"),
             *drive(work / "xfs.img", "raw"), *drive(work / "btrfs.img", "raw"),
             "-serial", f"file:{work / 'console.txt'}", "-device", "virtio-rng-pci",
             "-netdev", f"user,id=n,hostfwd=tcp:127.0.0.1:{self.port}-:22", "-device", "virtio-net-pci,netdev=n"],
            stdin=subprocess.DEVNULL, stdout=self.log, stderr=self.log)

    def ssh_args(self, user="tester"):
        return ["-i", str(self.key), "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
                "-o", "LogLevel=ERROR", "-o", "ConnectTimeout=10", "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
                "-o", "ServerAliveInterval=15", "-o", f"User={user}"]

    def ssh(self, command, user="tester", timeout=600, **kw):
        try:
            return subprocess.run(["ssh", *kw.pop("options", []), *self.ssh_args(user), "-p", str(self.port), "127.0.0.1", command],
                                  stdin=kw.pop("stdin", subprocess.DEVNULL), stdout=kw.pop("stdout", subprocess.PIPE),
                                  stderr=subprocess.PIPE, timeout=timeout * SLOW, **kw)
        except subprocess.TimeoutExpired:
            raise Failed(f"no end after {timeout * SLOW} s: {command[:200]}")

    def do(self, command, **kw):
        """Run it, and stop the test when it fails."""
        r = self.ssh(command, **kw)
        out = (r.stdout or b"").decode("utf-8", "replace")
        if r.returncode:
            raise Failed(f"{command[:200]}: exit {r.returncode}\n{out[-3000:]}\n{r.stderr.decode('utf-8', 'replace')[-3000:]}")
        return out

    def wait(self, limit=300):
        end = time.monotonic() + limit * SLOW
        while time.monotonic() < end:
            if self.proc.poll() is not None:
                raise Failed(f"qemu ended with {self.proc.returncode}: {(self.work / 'qemu.txt').read_text()[-2000:]}")
            try:
                if self.ssh("true", timeout=30).returncode == 0:
                    return
            except Failed:
                pass
            time.sleep(2)
        raise Failed(f"no SSH login after {limit * SLOW} s; console.txt ends with\n"
                     + (self.work / "console.txt").read_text(errors="replace")[-2500:])

    def stop(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(20)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        self.log.close()


def test(name, image, pounce, forensicat, res, keep):
    """Everything on one system. Returns the lines of its report."""
    im = IMAGES[name]
    res.mkdir(parents=True)
    work = res / "machine"
    work.mkdir()
    lines, t0 = [], time.monotonic()
    say = lambda s: lines.append(f"[{time.monotonic() - t0:5.0f} s] {s}")
    vm = Machine(name, image, work)
    try:
        vm.wait()
        say("SSH answers")
        tar = subprocess.Popen(["tar", "-cf", "-", "--owner=0", "--group=0", "--mode=755", "-C", str(COLLECTOR.parent),
                                "linux-collector/plant.sh", "linux-collector/reference.sh", "linux-vm/guest.sh",
                                "-C", str(pounce.parent), pounce.name], stdout=subprocess.PIPE)
        vm.do("mkdir -p t && tar -xf - -C t", stdin=tar.stdout)
        if tar.wait():
            raise Failed("tar failed")
        guest = "sudo sh /home/tester/t/linux-vm/guest.sh "
        facts = json.loads(vm.do(guest + f"prepare /home/tester/t/{pounce.name} '{vm.pub}'").splitlines()[-1])
        say("facts: " + json.dumps(facts))
        for k, want in im["expect"].items():
            if not str(facts[k]).startswith(want):
                raise Failed(f"this is not the system it should be: {k} is {facts[k]!r}, not {want!r}")

        # a real login of the planted user, for wtmp and the journal
        # with a terminal, or it is not in wtmp
        who = vm.do("id -un", user="ann", options=["-tt"]).split()[-1]
        if who != "ann":
            raise Failed(f"logged in as {who}")
        vm.do(guest + "reference", timeout=300)
        say("evidence planted, reference made")

        vm.do(guest + "root", timeout=600)
        say("collected as root")
        # detached: the SSH session that starts it ends at once
        vm.do("sudo /usr/local/bin/pounce --out /out/detached --profile quick", timeout=60)
        vm.do(guest + "service", timeout=300)
        vm.do(guest + "user", timeout=300)
        vm.do(guest + "finish", timeout=300)
        say("collected detached, as a service and as an ordinary user")
        with open(res / "out.tar", "wb") as f:
            vm.do("sudo tar -cf - -C / out", stdout=f, timeout=300)
        vm.ssh("sudo poweroff", timeout=30)
        sh("tar", "-xf", res / "out.tar", "-C", res, "--no-same-owner", "--no-same-permissions", "--mode=u+rwX")
        (res / "out.tar").unlink()
        say("results copied")
    except (Failed, OSError, ValueError) as e:
        say(f"FAILED {e}")
        (res / "report.txt").write_text("\n".join(lines) + "\n")
        raise Failed("\n".join(lines))
    finally:
        vm.stop()
        shutil.copy(work / "console.txt", res / "console.txt") if (work / "console.txt").exists() else None
        if not keep:
            shutil.rmtree(work)
    r = subprocess.run([sys.executable, HERE / "check_vm.py", res / "out", "--forensicat", forensicat, "--facts", json.dumps(facts)],
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    lines += r.stdout.splitlines()
    say("checked" if r.returncode == 0 else f"FAILED: the check ended with {r.returncode}")
    (res / "report.txt").write_text("\n".join(lines) + "\n")
    if r.returncode:
        raise Failed("\n".join(lines))
    return lines


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list")
    f = sub.add_parser("fetch")
    f.add_argument("images", type=pathlib.Path)
    f.add_argument("names", nargs="*")
    r = sub.add_parser("run")
    for x in ("images", "pounce", "forensicat", "results"):
        r.add_argument(x, type=pathlib.Path)
    r.add_argument("--only", default="", help="names, with commas")
    r.add_argument("--repeat", type=int, default=1, help="boot each system this many times")
    r.add_argument("--jobs", type=int, default=2, help="machines at once (2 processors and 2 GiB each)")
    r.add_argument("--keep", action="store_true", help="keep the machines' disks and the collections")
    a = ap.parse_args()
    if a.cmd == "list":
        for n, im in IMAGES.items():
            print(f"{n:12} {im['title']}: {im['expect']}")
        return 0
    names = a.names if a.cmd == "fetch" else [x for x in a.only.split(",") if x]
    names = names or list(IMAGES)
    unknown = set(names) - set(IMAGES)
    if unknown:
        ap.error(f"unknown: {sorted(unknown)}")
    a.images.mkdir(parents=True, exist_ok=True)
    paths, bad = {}, 0
    with concurrent.futures.ThreadPoolExecutor(4) as ex:
        for n, f in [(n, ex.submit(fetch, a.images, n)) for n in names]:
            try:
                paths[n], note = f.result()
                print(f"{n:12} {'image as pinned' if not note else note}", flush=True)
            except (Failed, OSError) as e:
                bad += 1
                print(f"FAILED  {n}: no image: {e}", flush=True)
    if a.cmd == "fetch":
        return 1 if bad else 0

    a.results.mkdir(parents=True, exist_ok=True)
    pounce, forensicat = a.pounce.resolve(), a.forensicat.resolve()
    print(f"{'KVM' if KVM else 'no KVM: emulated, slow'}; {a.jobs} machines at once", flush=True)
    todo = [(n, i) for i in range(1, a.repeat + 1) for n in paths]
    good = {n: 0 for n in names}
    with concurrent.futures.ThreadPoolExecutor(a.jobs) as ex:
        runs = {ex.submit(test, n, paths[n], pounce, forensicat, a.results.resolve() / f"{n}-{i}", a.keep): (n, i) for n, i in todo}
        for done in concurrent.futures.as_completed(runs):
            n, i = runs[done]
            try:
                lines = done.result()
                good[n] += 1
                print(f"::group::passed  {n} run {i}: {lines[-1]}", *lines, "::endgroup::", sep="\n", flush=True)
                if not a.keep:
                    shutil.rmtree(a.results / f"{n}-{i}" / "out")
            except Failed as e:
                bad += 1
                print(f"FAILED  {n} run {i}\n{e}", flush=True)
    print("\nsystem        passed")
    for n in names:
        print(f"{n:12}  {good[n]} of {a.repeat}   {IMAGES[n]['title']}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
