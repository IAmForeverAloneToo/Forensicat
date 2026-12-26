#!/usr/bin/env python3
"""Check a pounce collection of a Linux host against what find and sha256sum
said about it (reference.sh), and against its own rules.

  check.py <collection folder> [--reference <folder>] [--planted] [--partial-ok]

Needs GNU tar and zstd. Prints what differs and exits 1 if anything does.
"""
import argparse, collections, csv, hashlib, io, json, os, pathlib, re, subprocess, sys, tarfile

ap = argparse.ArgumentParser()
ap.add_argument("folder", type=pathlib.Path)
ap.add_argument("--reference", type=pathlib.Path)
ap.add_argument("--after", type=pathlib.Path,
                help="reference.sh run again after pounce: what changed between the two is not held against it")
ap.add_argument("--planted", action="store_true", help="plant.sh ran on the host")
ap.add_argument("--not-planted", action="append", default=[], help="a planted file that was taken away again")
ap.add_argument("--partial-ok", action="store_true", help="failures are expected (not root)")
ap.add_argument("--allow-change", action="append", default=[], help="path prefix that may change between the two")
ap.add_argument("--getcap", type=pathlib.Path, help="what getcap -r /usr /opt /home /root printed on the host")
ap.add_argument("--again", action="append", default=[], metavar="SECOND=FIRST",
                help="a folder that is mounted at both: its names must be listed under FIRST only")
a = ap.parse_args()
bad = []

manifests = sorted(a.folder.glob("*.manifest.json"))
if len(manifests) != 1:
    sys.exit(f"{len(manifests)} manifests in {a.folder}")
m = json.loads(manifests[0].read_text())
col = a.folder / m["file_name"]
left = [p.name for p in a.folder.iterdir() if p.name.startswith(m["collection"]) and p.name.endswith((".work", ".tmp"))]
if left:
    bad.append(f"left behind: {left}")

# every stored file, read by GNU tar, against the manifest
data, shas = {}, {}
p = subprocess.Popen(["tar", "--zstd", "-xf", col, "--to-command",
                      "printf '%s\\0' \"$TAR_FILENAME\"; sha256sum | cut -c1-64 | tr '\\n' '\\0'"],
                     stdout=subprocess.PIPE)
out = p.communicate()[0].split(b"\0")
if p.returncode:
    sys.exit(f"tar exit {p.returncode}")
for name, sha in zip(out[::2], out[1::2]):
    shas[name.decode()] = sha.decode()
# a file with the content of an earlier one is a link to it, which tar hands to no command
first_copy = {}
z = subprocess.Popen(["zstd", "-dcq", col], stdout=subprocess.PIPE)
with tarfile.open(fileobj=z.stdout, mode="r|", encoding="utf-8") as t:
    for e in t:
        if e.islnk():
            first_copy[e.name] = e.linkname
            shas[e.name] = shas[e.linkname]
if first_copy != {f["path"]: f["same_as"] for f in m["files"] if f.get("same_as")}:
    bad.append("the links in the archive are not the manifest's")


def member(name):
    name = first_copy.get(name, name)
    return subprocess.run(["tar", "--zstd", "-xOf", col, name], capture_output=True, check=True).stdout


stored = [f for f in m["files"] if f["status"] != "failed"]
for f in stored:
    if shas.get(f["path"]) != f["sha256"]:
        bad.append(f"stored bytes differ from the manifest: {f['path']}")
extra = set(shas) - {f["path"] for f in stored}
if len(extra) != 2:  # the log and the manifest itself
    bad.append(f"entries the manifest does not list: {sorted(extra)[:5]}")

states = collections.Counter(t["status"] for t in m["targets"])
for t in m["targets"]:
    if t["status"] in ("absent", "partial", "failed", "skipped") and not t["notes"]:
        bad.append(f"target {t['id']} is {t['status']} with no reason")
    if t["status"] in ("partial", "failed") and not a.partial_ok:
        bad.append(f"target {t['id']} is {t['status']}: {t['notes']}")
for f in m["files"]:
    if f["status"] != "complete" and not a.partial_ok:
        bad.append(f"{f['source']} is {f['status']}: {f['error']}")

def whole(f, sparse):
    """The SHA-256 of a sparse file as it reads on the host, from the data that was stored of it."""
    h, at, data = hashlib.sha256(), 0, io.BytesIO(member(f["path"]))
    zeros = lambda n: [h.update(bytes(min(n - i, 1 << 24))) for i in range(0, n, 1 << 24)]
    for start, length in sparse["extents"]:
        zeros(start - at)
        h.update(data.read(length))
        at = start + length
    zeros(sparse["logical_size"] - at)
    return h.hexdigest()


have = collections.defaultdict(set)
for f in stored:
    sparse = f.get("sparse")
    have[f["source"]].add(whole(f, sparse) if sparse else f["sha256"])
secret = {s["source"]: s["sha256"] for s in m.get("sensitive_files", [])}
links = {l["source"] for l in m.get("links", [])}

if a.reference:
    n = same = 0
    recs = lambda name, at=a.reference: [r for r in (at / name).read_bytes().split(b"\0") if r] if at else []
    shown = lambda b: b.decode("utf-8", "surrogateescape").encode("utf-8", "backslashreplace").decode()
    later = {shown(r[66:]): r[:64].decode() for r in recs("files", a.after)}
    moved = 0
    for r in recs("files"):
        sha, path = r[:64].decode(), shown(r[66:])
        n += 1
        got = have.get(path) or ({secret[path]} if path in secret else set())
        if sha in got:
            same += 1
        elif a.after and later.get(path) != sha:
            moved += 1
        elif not any(path.startswith(x) for x in a.allow_change):
            bad.append(f"{path}: " + ("not collected" if not got else "different content"))
    for r in recs("links"):
        if shown(r) not in links:
            bad.append(f"{shown(r)}: link not recorded")
    print(f"reference: {same} of {n} files have the same SHA-256, {len(recs('links'))} links recorded"
          + (f"; {moved} changed meanwhile" if a.after else ""))
    if n < 20:
        bad.append("the reference is nearly empty")
    walk = [t for t in m["targets"] if t["id"] == "filesystem.walk"][0]
    if walk["status"] == "collected":
        lines = member("01_FileSystem/bodyfile.txt").decode().splitlines()
        body = set()
        for l in lines:
            f = l.split("|")
            if len(f) != 11:
                bad.append(f"body file line with {len(f)} fields: {l[:80]}")
            name = f[1].split(" -> ")[0] if f[3].startswith("l") else f[1]
            body.add(name.replace("\\x7C", "|").replace("\\x0A", "\n"))
        want = {shown(r) for r in recs("names")}
        then = {shown(r) for r in recs("names", a.after)} if a.after else want
        skip = tuple(["/tmp/", "/out", "/dev/shm", "/var/tmp/"] + a.allow_change)
        # find does not go into a second mount of a folder it is in, and goes into others
        said = "".join(n.split(": ", 1)[1] for n in walk["notes"] if n.startswith("mounted a second time"))
        pairs = re.findall(r"(/.*?) \((/.*?)\)(?:, |$| and )", said)
        bad += [f"not named as mounted a second time: {x}" for x in a.again if tuple(x.split("=")) not in pairs]
        for second, first in pairs:
            at_first = lambda x: (first.rstrip("/") + x[len(second):]) or "/"
            below = lambda names: {x for x in names if (x + "/").startswith(second + "/")}
            # a folder mounted on itself covers nothing
            table = [l.split()[2:5] for l in (a.reference / "mountinfo").read_text().splitlines()]
            itself = [[dev, "/"] for dev, root, at in table if at == "/" and root == "/"]
            mounts = [at + "/" for dev, root, at in table if at == "/" or root != at or [dev, "/"] not in itself]
            out = ["/proc/", "/sys/", "/dev/", "/run/", "/var/run/", "/var/lock/"] + [
                m for m in mounts if m.startswith(first.rstrip("/") + "/") and m.strip("/") != first.strip("/")]
            again = below(body)
            twice = sorted(x for x in again if not any((at_first(x) + "/").startswith(m) for m in out))
            print(f"{second}: find lists {len(below(want))} names in it, pounce {len(again)}, {len(twice)} of them at {first} too")
            bad += [f"listed twice: {x}" for x in twice[:10]]
            lost = sorted(x for x in below(want & then) - body if at_first(x) not in body and not x.startswith(skip))
            bad += [f"neither at {second} nor at {first}: {x}" for x in lost[:10]]
            want, then, body = want - below(want), then - below(then), body - again
        miss = sorted(x for x in (want & then) - body if not x.startswith(skip))
        more = sorted(x for x in body - want - then if not x.startswith(skip))
        print(f"body file: {len(body)} names, find has {len(want)}; {len(miss)} missing, {len(more)} more")
        bad += [f"find has it, the body file does not: {x}" for x in miss[:10]]
        bad += [f"the body file has it, find does not: {x}" for x in more[:10]]

if a.planted:
    want = {}
    for h in ("/root", "/home/ann"):
        for f in (".bash_history", ".zsh_history", ".python_history", ".local/share/fish/fish_history", ".bashrc",
                  ".ssh/authorized_keys", ".ssh/known_hosts", ".ssh/id_ed25519.pub", ".gnupg/pubring.kbx",
                  ".config/systemd/user/evil.service", ".config/autostart/evil.desktop",
                  ".local/share/recently-used.xbel", ".mozilla/firefox/ab12.default/places.sqlite",
                  ".mozilla/firefox/ab12.default/places.sqlite-wal", ".config/google-chrome/Local State",
                  ".config/google-chrome/Default/History", ".config/google-chrome/Default/History-wal",
                  ".config/google-chrome/Default/Network/Cookies", ".config/google-chrome/Profile 1/Bookmarks",
                  ".mozilla/firefox/ab12.default/logins.db", ".config/google-chrome/Default/DIPS",
                  ".config/google-chrome/Default/Secure Preferences",
                  ".vscode-server/data/logs/20261223T000000/remoteagent.log",
                  ".vscode-server/extensions/extensions.json", ".vscode/cli/code_tunnel.json",
                  ".config/gh/config.yml", ".claude/settings.json", ".claude/hooks/pre/run.sh",
                  ".claude/projects/-src/0001.jsonl", ".codex/config.toml", ".codex/sessions/2026/12/23/rollout-1.jsonl",
                  ".npm/_logs/2026-12-23T00_00_00_000Z-debug-0.log", ".local/share/Trash/info/x.sh.trashinfo",
                  ".local/share/Trash/files/x.sh", ".config/Code/User/History/-1a2b/entries.json",
                  ".config/Code/User/globalStorage/state.vscdb", ".ipython/profile_default/history.sqlite",
                  ".jupyter/jupyter_server_config.py", *(f".local/share/containers/storage/overlay-containers/{f}" for f in (
                      "containers.json", "fedcba/userdata/config.json", "fedcba/userdata/ctr.log"))):
            want[f"{h}/{f}"] = "file"
        for f in (".ssh/id_ed25519", ".aws/credentials", ".kube/config", ".docker/config.json",
                  ".config/gcloud/credentials.db", ".netrc", ".gitconfig", ".gnupg/private-keys-v1.d/ABC.key",
                  ".vscode/cli/token.json", ".config/gh/hosts.yml", ".pypirc", ".terraform.d/credentials.tfrc.json",
                  ".config/ngrok/ngrok.yml", ".claude/.credentials.json", ".claude.json", ".codex/auth.json",
                  ".gemini/oauth_creds.json"):
            want[f"{h}/{f}"] = "secret"
    for f in ("/etc/cron.d/evil", "/etc/app/odd|name", "/etc/app/dev-disk\\x2duuid.swap", "/var/spool/cron/ann",
              "/var/spool/at/a0001", "/var/log/wtmp.1", "/var/lib/lastlog/lastlog2.db",
              "/var/lib/lastlog/lastlog2.db-wal", "/run/log/journal/0123/system.journal",
              "/run/systemd/system/runtime.service", "/run/systemd/transient/run-u1.service",
              "/usr/local/lib/systemd/system/local.service", "/usr/lib/systemd/system/planted.service",
              "/usr/lib/systemd/system-generators/planted", "/var/www/html/index.php", "/var/www/html/up/SHELL.PHP",
              "/var/www/html/.htaccess", "/data/site/cmd.jsp", "/var/lib/docker/containers/abc/config.v2.json",
              "/var/lib/docker/containers/abc/abc-json.log", "/var/lib/cloud/instance/user-data.txt",
              "/var/lib/containers/storage/overlay-containers/containers.json",
              "/var/lib/containers/storage/overlay-containers/abcdef/userdata/config.json",
              "/var/lib/containers/storage/overlay-containers/abcdef/userdata/ctr.log", "/var/lib/kubelet/config.yaml",
              "/var/lib/rancher/k3s/server/manifests/evil.yaml", "/var/lib/waagent/run-command/download/0/script.sh",
              "/var/lib/amazon/ssm/i-1/document/orchestration/c-1/awsrunShellScript/0.awsrunShellScript/stdout",
              "/proc/net/tcp", "/proc/mounts"):
        want[f] = "file"
    for f in ("/etc/shadow", "/etc/NetworkManager/system-connections/wifi.nmconnection",
              "/etc/ssh/ssh_host_made_up_key", "/etc/app/deploy.conf", "/var/lib/cloud/instances/i-1/obj.pkl",
              "/var/lib/kubelet/pki/kubelet-client-current.pem", "/var/lib/rancher/k3s/server/token",
              "/var/lib/amazon/ssm/Vault/Store/RegistrationKey", "/tmp/krb5cc_4001", "/var/lib/sss/db/cache_made.up.ldb"):
        want[f] = "secret"
    # a folder on the way can be a link: /var/lib/cloud/instance is, after a real boot
    at = a.reference / "real" if a.reference else None
    pairs = at.read_text().split("\0") if at else []
    real = dict(zip(pairs[::2], pairs[1::2]))
    for f in a.not_planted:
        del want[f]
    for f, kind in want.items():
        if kind == "file" and f not in have and real.get(f) not in have:
            bad.append(f"planted file not collected: {f}")
        if kind == "secret" and (f not in secret or f in have or not secret[f]):
            bad.append(f"planted secret not recorded as one: {f}")
    if "/var/www/html/logo.png" in have:
        bad.append("logo.png is not a script and was taken")
    r = subprocess.run(["tar", "--zstd", "-xf", col, "--to-command",
                        'if grep -a POUNCE_CANARY > /dev/null; then printf "%s\\n" "$TAR_FILENAME"; fi'],
                       capture_output=True, text=True, check=True)
    bad += [f"a made-up secret is in the collection: {f}" for f in r.stdout.splitlines()]
    listing = lambda n: list(csv.DictReader(io.StringIO(member(f"01_FileSystem/{n}").decode("utf-8-sig"), newline="")))
    for n, f in (("suid_sgid.csv", "/usr/local/bin/suid-cat"), ("world_writable.csv", "/tmp/dropped"),
                 ("owner_not_in_passwd.csv", "/tmp/nobodys"), ("recent_binaries.csv", "/usr/local/bin/suid-cat")):
        if f not in {r["FullName"] for r in listing(n)}:
            bad.append(f"{n} does not list {f}")

if a.getcap:
    want = {}
    for l in a.getcap.read_text().splitlines():
        path, caps = l.replace(" = ", " ").rsplit(" ", 1)
        want[path] = set(re.split("[=+]", caps)[0].split(","))
    got = {r["FullName"]: set(re.split("[ ,]", r["Permitted"].lower()))
           for r in csv.DictReader(io.StringIO(member("01_FileSystem/capabilities.csv").decode("utf-8-sig"), newline=""))
           if r["FullName"].startswith(("/usr/", "/opt/", "/home/", "/root/"))}
    print(f"file capabilities: getcap {len(want)}, pounce {len(got)}")
    if want != got or "/usr/local/bin/cap-cat" not in got:
        bad.append(f"file capabilities differ: {sorted(set(want) ^ set(got)) or (want, got)}")

# the lists pounce reads from the running system, and what the host's own programs said
lists = {}
for f in stored:
    if f["path"].startswith("09_LiveData/live/"):
        name = f["path"][17:-6]
        lines = [json.loads(l) for l in member(f["path"]).decode().splitlines()]
        h, e = lines[0], lines[-1]
        lists[name] = [l for l in lines if l["record"] == h["list"]]
        n = sum(l["record"] == "problem" for l in lines)
        if (h["record"], h["format"], e["record"], e["records"], e["problems"]) != ("header", "forensicat.live/1", "end", len(lists[name]), n):
            bad.append(f"{f['path']} is not a whole list")
notes = {t["id"]: "; ".join(t["notes"]) for t in m["targets"]}
taken = {t["id"] for t in m["targets"] if t["status"] != "skipped"}
if "live.processes" in taken:
    for name in ("processes", "sockets", "unix_sockets", "packet_sockets", "open_files", "modules"):
        if name not in lists:
            bad.append(f"no list of {name}: {notes['live.' + name]}")
    me = [p for p in lists.get("processes", []) if p["name"] == "pounce" and p.get("image_sha256")]
    if not me:
        bad.append("pounce is not in its own list of processes")
    said = sorted(f["path"] for f in stored if f["target"].startswith(("commands.", "packages.")))
    print("live: " + ", ".join(f"{len(v)} {k}" for k, v in sorted(lists.items())))
    print(f"commands: {len(said)} answered; " + "; ".join(sorted(re.findall(r"not on this host: ([^;]*)", " ; ".join(notes.values())))))
if a.reference and (a.reference / "packages").exists() and "software" in lists:
    want = set((a.reference / "packages").read_text().split())
    got = {f"{p['name']}={p['version']}" for p in lists["software"]}
    print(f"packages: {len(got)}, the package manager lists {len(want)}")
    bad += [f"package only the package manager has: {p}" for p in sorted(want - got)[:10]]
    bad += [f"package only pounce has: {p}" for p in sorted(got - want)[:10]]
if a.reference and (a.reference / "processes").exists() and "processes" in lists:
    got = {p["pid"]: p.get("command_line", "") for p in lists["processes"]}
    for l in (a.reference / "processes").read_bytes().decode("utf-8", "replace").splitlines():
        pid, _, line = l.partition(" ")
        if got.get(int(pid), "").split() != line.split():
            bad.append(f"process {pid} {line!r}: {got.get(int(pid))!r}")

print(f"{m['host']['os']}: {len(stored)} files, {len(secret)} secrets recorded, {len(links)} links, "
      f"{len(first_copy)} with the content of another, targets {dict(states)}")
for b in bad[:60]:
    print("DIFFERENT", b)
print("OK" if not bad else f"{len(bad)} difference(s)")
sys.exit(bool(bad))
