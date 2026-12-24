#!/usr/bin/env python3
"""Compare a pounce collection with one made by the old shell script on the
same host, right before it: compare_old.py <old folder> <folder of pounce's>
[<folder both wrote to, as the host saw it>, /out by default].

The old script is run with --no-compress. Every file it stored, the members of
its nested archives included, is looked for by SHA-256 in what pounce stored or
recorded. Every listing is compared name by name. Differences that
docs/pounce.md explains are counted by reason; the rest are printed, exit 1.
"""
import collections, csv, datetime, hashlib, io, json, pathlib, re, subprocess, sys, tarfile

old, folder = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
m = json.loads(next(folder.glob("*.manifest.json")).read_text())
col = folder / m["file_name"]
why, bad = collections.Counter(), []


# a file with the content of an earlier one is a link to it, and has none of its own
same = {f["path"]: f["same_as"] for f in m["files"] if f.get("same_as")}


def member(name):
    name = same.get(name, name)
    return subprocess.run(["tar", "--zstd", "-xOf", col, name], capture_output=True, check=True).stdout.decode("utf-8-sig", "replace")


def rows(name):
    try:
        return list(csv.DictReader(io.StringIO(member(name))))
    except subprocess.CalledProcessError:
        return []


stored = {f["sha256"] for f in m["files"] if f["status"] == "complete"}
recorded = {f["sha256"] for f in m["sensitive_files"]}
sources = {f["source"] for f in m["files"]} | {f["source"] for f in m["sensitive_files"]}
links = {l["source"] for l in m["links"]} | {f["source"] for f in m["files"] if f.get("link_target")}

names_there = {f["path"] for f in m["files"]}
notes = {t["id"]: "; ".join(t["notes"]) for t in m["targets"]}
live = {f["path"][17:-6]: [json.loads(l) for l in member(f["path"]).splitlines()]
        for f in m["files"] if f["path"].startswith("09_LiveData/live/")}
# what a program printed for the script -> what has it here: a file, or a list pounce reads itself (live:)
COMMANDS = [(re.compile(k), v) for k, v in {
    r"01_FileSystem/(findmnt|mount)\.txt": "01_FileSystem/findmnt.txt", r"01_FileSystem/(df|lsblk|blkid|fdisk)\.txt": r"01_FileSystem/\1.txt",
    r"01_FileSystem/swapon\.txt": "rootfs/proc/swaps", r"01_FileSystem/lvm_(pv|vg|lv).*": r"01_FileSystem/lvm_\1s.txt",
    r"02_SystemConfig/sysctl\.txt": "02_SystemConfig/sysctl.txt", r"02_SystemConfig/selinux.*": "02_SystemConfig/selinux.txt",
    r"02_SystemConfig/apparmor.*": "02_SystemConfig/apparmor.txt", r"02_SystemConfig/os_release\.txt": "rootfs/usr/lib/os-release",
    r"02_SystemConfig/proc_version\.txt": "rootfs/proc/version", r"09_LiveData/proc_modules\.txt": "rootfs/proc/modules",
    r"03_Logs/journal_boots\.txt": "07_Persistence/journal_boots.txt", r"03_Logs/auditctl_rules\.txt": "02_SystemConfig/audit_rules.txt",
    r"04_Execution/atq\.txt": "07_Persistence/atq.txt",
    r"07_Persistence/systemd/list-unit-files\.txt": "07_Persistence/systemd_unit_files.txt", r"07_Persistence/systemd/list-timers\.txt": "07_Persistence/systemd_timers.txt",
    r"07_Persistence/systemd/(list-units|failed)\.txt": "07_Persistence/systemd_units.txt",
    r"07_Persistence/init_rc_status\.txt": "07_Persistence/openrc_status.txt", r"07_Persistence/init_rc_update\.txt": "07_Persistence/openrc_runlevels.txt",
    r"07_Persistence/init_sysv_chkconfig\.txt": "07_Persistence/chkconfig.txt",
    r"08_Network/(ip_addr|ip_link|ip_route|ip_neigh|iptables|ip6tables)\.txt": r"08_Network/\1.txt",
    r"08_Network/ifconfig\.txt": "08_Network/ip_addr.txt", r"08_Network/route\.txt": "08_Network/ip_route.txt", r"08_Network/arp\.txt": "08_Network/ip_neigh.txt",
    r"08_Network/(ss|netstat)\.txt": "08_Network/sockets.txt", r"08_Network/ss_summary\.txt": "08_Network/socket_summary.txt",
    r"08_Network/ufw\.txt": "08_Network/ufw_status.txt", r"08_Network/nft.*": "08_Network/nft_ruleset.txt", r"08_Network/firewalld.*": "08_Network/firewalld_zones.txt", r"08_Network/resolvectl\.txt": "08_Network/resolvectl_status.txt",
    r"09_LiveData/(processes_.*|process_tree|deleted_executables)\.txt": "live:processes", r"09_LiveData/lsof\.txt": "live:open_files",
    r"09_LiveData/lsof_net\.txt": "live:sockets", r"09_LiveData/lsmod\.txt": "live:kernel_modules", r"09_LiveData/packages_(rpm|dpkg|pacman|apk)\.txt": "live:software",
    r"09_LiveData/(docker|podman|lxc).*\.txt": "live:containers", r"09_LiveData/(who|w)\.txt": r"09_LiveData/\1.txt",
    r"09_LiveData/(dmesg|uname|lscpu|lspci|lsusb|dmidecode)\.txt": r"02_SystemConfig/\1.txt", r"09_LiveData/timedatectl\.txt": "02_SystemConfig/time.txt",
    r"09_LiveData/uptime\.txt": "rootfs/proc/uptime", r"09_LiveData/(meminfo|free)\.txt": "rootfs/proc/meminfo",
    r"09_LiveData/verify_(\w+)\.txt": r"04_Execution/package_checks/", r"09_LiveData/packages_(snap|flatpak)\.txt": r"04_Execution/\1_list.txt",
    r"09_LiveData/(getent_passwd|getent_group|passwd_anomalies)\.txt": "rootfs/etc/passwd", r"09_LiveData/getent_shadow\.txt": "02_SystemConfig/accounts.csv",
}.items()]
# left out on purpose; docs/pounce-linux.md says why
DROPPED = {r"09_LiveData/(last|lastb|lastlog|lastlog2)\.txt": "last, lastb and lastlog: their files are collected",
           r"03_Logs/journal_(kernel|full|recent)\.txt": "journalctl's text: the journal files are collected",
           r"01_FileSystem/superblock_.*": "dumpe2fs: reads the raw disk", r"09_LiveData/sudo.*": "sudo -l: writes to the log it asks about",
           r"07_Persistence/init_service.*": "service --status-all: runs every init script",
           r"09_LiveData/hostnamectl\.txt": "hostnamectl: its parts are in other files",
           r"(00_.*|collection\.log|manifest_.*|collection_metadata\.json|09_LiveData/collector_id\.txt)": "the script's own records",
           r"07_Persistence/cron/user_crontabs/.*": "crontab -l: the same as the files in /var/spool/cron"}


def command(rel, text):
    """True when the file is what a program printed."""
    g = re.fullmatch(r"09_LiveData/proc/(\d+)/(\w+)\.txt", rel)
    if g:
        p = next((p for p in live["processes"] if p.get("pid") == int(g[1])), None)
        if not p:
            why["a process that ended between the two runs"] += 1
        elif g[2] == "cmdline" and " ".join(text.replace("\0", " ").split()) != " ".join(p.get("command_line", "").split()):
            bad.append(f"{rel}: {text!r}, here {p.get('command_line')!r}")
        elif g[2] == "exe" and text.strip().removesuffix(" (deleted)") != p.get("image_path", ""):
            bad.append(f"{rel}: {text!r}, here {p.get('image_path')!r}")
        elif g[2] == "environ" and {x.split("=")[0] for x in re.split(r"[\0\n]", text) if "=" in x} != set(p.get("environment", {})) | set(p.get("environment_withheld", [])):
            bad.append(f"{rel}: other variables than {p.get('environment')} {p.get('environment_withheld')}")
        elif g[2] not in ("cmdline", "exe", "environ", "cwd", "fd", "maps", "status", "root", "cgroup", "comm"):
            bad.append(f"{rel}: nothing here has this")
        else:
            why["/proc/<pid>: in the lists pounce reads itself"] += 1
        return True
    for k, reason in DROPPED.items():
        if re.fullmatch(k, rel):
            why["left out on purpose, " + reason] += 1
            return True
    for k, v in COMMANDS:
        g = k.fullmatch(rel)
        if g:
            v = g.expand(v)
            if v.startswith("live:"):
                there = v[5:] in live
            else:
                there = any(n.startswith(v) for n in names_there)
            if rel.startswith("09_LiveData/packages_rpm"):
                want = set(text.split())
                got = {re.sub(r"\.None$", "", f"{p['name']}-{p['version'].split(':')[-1]}.{p.get('architecture')}") for p in live["software"][1:-1]}
                bad.extend(f"package only in one: {x}" for x in sorted(want ^ got))
            if there:
                why["what a program printed: the same program's output, or a list pounce reads itself"] += 1
            elif re.search(r"^(\S*: )?(command )?not (found|available)|cannot|could not|failed|unavailable", text, re.I) or not text.strip():
                why["a program that had no answer for the script either"] += 1
            else:
                bad.append(f"{rel}: {v} is not in pounce's collection")
            return True
    return False


# compared name by name below
LISTS = re.compile(r"(_listing[^/]*|filesystem_bodyfile|suid_sgid|world_writable|unowned|capabilities|recent_binaries|webroots_discovered|webroot_scripts_list)\.txt$")


def content(name, data, path=None):
    sha = hashlib.sha256(data).hexdigest()
    if sha in stored:
        why["same bytes"] += 1
    elif sha in recorded:
        why["a secret: recorded with the same SHA-256, contents left out"] += 1
    elif path in sources and re.match(r"/proc/|/var/log/|/run/", path or ""):
        why["changed between the two runs"] += 1
    elif re.search(r"journal/\w+/\w+\.journal$|/proc_net/", name):
        why["changed between the two runs"] += 1
    elif re.search(r"/proc_(mounts|partitions|cmdline)\.txt$", name):
        why["changed between the two runs"] += 1
    else:
        bad.append(f"not in pounce's collection: {name}")


for p in sorted(old.rglob("*")):
    rel = str(p.relative_to(old))
    if p.is_symlink():
        why["link copied by the old script"] += 1
    elif p.is_file():
        if command(rel, p.read_text(errors="replace")):
            pass
        elif LISTS.search(rel):
            why["a listing, compared below"] += 1
        elif rel.endswith((".tar.gz", ".tar.zst")):
            with tarfile.open(p) as t:
                for e in t:
                    path = "/" + e.name.lstrip("./")
                    if e.isfile():
                        content(f"{rel}: {e.name}", t.extractfile(e).read(), path)
                    elif e.issym():
                        if path in links:
                            why["link recorded in the manifest"] += 1
                        else:
                            bad.append(f"link not recorded: {path}")
        else:
            content(rel, p.read_bytes())


def end():
    for k, v in why.most_common():
        print(f"{v:6} {k}")
    for x in bad[:60]:
        print("DIFFERS:", x)
    print(f"{len(bad)} unexplained" if bad else "every difference is explained")
    sys.exit(bool(bad))


def names(rel, pick):
    f = old / rel
    if not f.exists():
        return None
    return {pick(l) for l in f.read_text(errors="replace").splitlines() if l.strip()} - {None}


def both(what, a, b, explain=lambda side, x: None):
    if a is None:
        print(f"{what}: the old script has none, pounce {len(b)}")
        return
    print(f"{what}: old {len(a)}, pounce {len(b)}, both {len(a & b)}")
    for side, xs in (("old", a - b), ("pounce", b - a)):
        for x in sorted(xs):
            r = explain(side, x)
            if r:
                why[r] += 1
            else:
                bad.append(f"{what}: only {side}: {x}")


OUT = sys.argv[3] if len(sys.argv) > 3 else "/out"
start = min(int(p.stat().st_mtime) for p in old.rglob("*") if p.is_file() and p.name.endswith(".txt") and p.parent.name == "09_LiveData")
remote = tuple(f[1] + "/" for f in map(str.split, (old / "01_FileSystem/proc_mounts.txt").read_text().splitlines())
               if f[2].startswith("fuse."))


def moved(side, x):
    if side == "old" and (x + "/").startswith(remote):
        return "a network mount of a kind the old script does not know"
    if x == OUT or x.startswith(OUT + "/"):
        return "the two output folders"
    if side == "pounce" and x.startswith("/dev/shm"):
        return "/dev/shm: the old script leaves out all of /dev"
    if side == "pounce" and x.startswith("/run"):
        return "/run: the old script leaves it out"


# body file: every field but the access time, which the old script's own reads move
def body(text):
    d = {}
    for l in text.splitlines():
        f = l.split("|")
        if len(f) == 11:
            d[re.sub(r"\\x[0-9A-F]{2}|\ufffd", "?", f[1].split(" -> ")[0])] = f
    return d


if not (old / "01_FileSystem/filesystem_bodyfile.txt").exists():
    print("the old script ran with --quick: names and listings are not compared")
    end()
a = body((old / "01_FileSystem/filesystem_bodyfile.txt").read_text(errors="replace"))
b = body(member("01_FileSystem/bodyfile.txt"))
both("body file", set(a), set(b), moved)
FIELDS = ["md5", "name", "inode", "mode", "uid", "gid", "size", "atime", "mtime", "ctime", "crtime"]
for n in set(a) & set(b):
    for i in (2, 3, 4, 5, 6, 8, 9):
        if a[n][i] != b[n][i]:
            if any(int(b[n][t]) >= start for t in (8, 9)):  # written since the old script started
                why["changed between the two runs"] += 1
            else:
                bad.append(f"body file: {n}: {FIELDS[i]} {a[n][i]} / {b[n][i]}")
print("birth times: old", sum(f[10] != "0" for f in a.values()), "pounce", sum(f[10] != "0" for f in b.values()))


# listings: path -> (minute of the modification time, mode, size), owners by name
def listing(files):
    d = {}
    for f in files:
        for l in f.read_text(errors="replace").splitlines():
            g = re.match(r"(\S{10} \S{5})\+0000 (\S+) (\S+) (\S+) +(\d+) (/.*)$", l)
            if g:
                d[g[6]] = g.groups()[:5]
            elif l.strip():
                bad.append(f"listing line not understood: {l[:80]}")
    return d


def ours(rs):
    return {r["FullName"]:
            (r["LastWriteTimeUtc"][:16].replace("T", " "), r["Attributes"], r["User"] or r["Uid"],
             r["Group"] or r["Gid"], r["Length"]) for r in rs}


mine = [f["path"] for f in m["files"] if f["path"].endswith(".csv")]
PAIRS = [
    ("SUID and SGID files", ["04_Execution/suid_sgid.txt"], "01_FileSystem/suid_sgid.csv"),
    ("world-writable files", ["04_Execution/world_writable.txt"], "01_FileSystem/world_writable.csv"),
    ("unowned files", ["04_Execution/unowned.txt"], "01_FileSystem/owner_not_in_passwd.csv"),
    ("recent programs", ["04_Execution/recent_binaries.txt"], "01_FileSystem/recent_binaries.csv"),
    ("temporary folders", [f"04_Execution/{x}_listing.txt" for x in ("tmp", "var_tmp", "dev_shm")], "04_Execution/temp_listing.csv"),
    ("/opt and /srv", ["04_Execution/webcontent/appdir_listing_*.txt"], "04_Execution/app_listing.csv"),
    ("web roots", ["04_Execution/webcontent/webroot_listing.txt"], "04_Execution/webcontent/webroot_listing.csv"),
    ("home folders", ["05_UserData/*/home_listing.txt"], "05_UserData/*/home_listing.csv"),
    ("Desktop and Downloads", ["05_UserData/*/D*_listing.txt"], "05_UserData/*/D*_listing.csv"),
]
real = {}  # /bin -> usr/bin and the like, from the body files
for n, f in {**a, **b}.items():
    if " -> " in f[1]:
        real[n] = f[1].split(" -> ")[1]


def folder_link(x):
    top = re.match(r"/s?bin/", x)
    return x if not top or top[0][:-1] not in real else "/usr" + x


for what, theirs, csvs in PAIRS:
    o = listing(f for g in theirs for f in old.glob(g))
    o = {folder_link(k): v for k, v in o.items()}
    n = ours(r for c in mine if pathlib.PurePath(c).match(csvs) for r in rows(c))
    both(what, set(o), set(n), moved)
    for k in set(o) & set(n):
        x, y = list(o[k]), list(n[k])
        if x[1][0] in "dl":  # pounce gives a size for files only
            x[4] = y[4] = ""
        if x != y:
            if datetime.datetime.fromisoformat(y[0] + "+00:00").timestamp() >= start - 60:
                why["changed between the two runs"] += 1
            else:
                bad.append(f"{what}: {k}: {x} / {y}")

f = old / "04_Execution/capabilities.txt"
if f.exists():
    theirs = {l.rsplit(" ", 1)[0].removesuffix(" ="): l.rsplit(" ", 1)[1] for l in f.read_text().splitlines()
              if l.startswith("/")}
    caps = {r["FullName"]: r["Permitted"].replace(" ", ",").lower() for r in rows("01_FileSystem/capabilities.csv")}
    both("file capabilities", set(theirs), set(caps), moved)
    for k in set(theirs) & set(caps):
        if re.split(r"[=+]", theirs[k])[0] != caps[k]:
            bad.append(f"file capabilities: {k}: {theirs[k]} / {caps[k]}")
f = old / "04_Execution/webcontent/webroot_scripts_list.txt"
if f.exists():
    want = {"/" + l for l in f.read_text().splitlines()}
    got = {x["source"] for x in m["files"] if x["target"] == "web.scripts"} | (want & sources)
    both("web scripts", want, got)

end()
