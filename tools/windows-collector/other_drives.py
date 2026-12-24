#!/usr/bin/env python3
"""other_drives.py setup|check|remove ...: drives besides C:, for a live run of
pounce to read (docs/pounce.md, Other drives). As an administrator, on a
machine that is thrown away afterwards.

  setup <work folder>
        makes three virtual disks: N: with NTFS, R: with a Dev Drive (ReFS)
        and X: with exFAT, and a letter S: that `subst` makes. Puts files on
        them, one of which stays open so that nobody else can read it but
        through a snapshot, deletes one into N:'s Recycle Bin, and registers
        a user profile that lies on R:.
  check <work folder> <collection folder> [<forensicat output>]
        what a standard run took from them, against what was put there
  remove <work folder>
        takes the drives, their files and the profile away again
"""
import csv
import ctypes
import hashlib
import io
import json
import os
import pathlib
import re
import subprocess
import sys
import time

SID = "S-1-5-21-1111111111-2222222222-3333333333-1001"
KEY = rf"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\{SID}"
# letter: size in MB. A Dev Drive needs 50 GB; the files grow as they are used
DISKS = {"N": 4096, "R": 61440, "X": 512}
FORMAT = {"N": "-FileSystem NTFS", "R": "-DevDrive", "X": "-FileSystem exFAT"}
LOG = r"inetpub\logs\LogFiles\W3SVC1\u_ex261201.log"


def cmd(*args, ok=(0,), text=None):
    p = subprocess.run(list(map(str, args)), input=text, capture_output=True, text=True,
                       encoding="utf-8", errors="replace", timeout=600)
    print(f"> {' '.join(map(str, args))[:300]}\n  exit {p.returncode}\n  "
          + (p.stdout + p.stderr).strip().replace("\n", "\n  "), flush=True)
    if ok is not None and p.returncode not in ok:
        sys.exit("that failed")
    return p


def powershell(s, **k):
    return cmd("powershell", "-NoProfile", "-Command", "$ErrorActionPreference='Stop'; " + s, **k)


def diskpart(work, *lines, **k):
    f = work / "diskpart.txt"
    f.write_text("\n".join(lines) + "\n", encoding="ascii")
    return cmd("diskpart", "/s", f, **k)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def shadows():
    p = subprocess.run(["vssadmin", "list", "shadows"], capture_output=True, text=True)
    return sorted(set(re.findall(r"Shadow Copy ID: (\{[-0-9a-fA-F]+\})", p.stdout)))


def content(letter, what):
    """Different on each drive, and long enough not to lie in the $MFT."""
    return f"{what} on {letter}:\n".encode() * 2000


def setup(work):
    work.mkdir(parents=True)
    for letter, mb in DISKS.items():
        diskpart(work, f'create vdisk file="{work / letter}.vhdx" maximum={mb} type=expandable',
                 "attach vdisk", "convert gpt", "create partition primary", f"assign letter={letter}")
        powershell(f"Format-Volume -DriveLetter {letter} {FORMAT[letter]} -NewFileSystemLabel test{letter}"
                   " -Confirm:$false | Format-List DriveLetter,FileSystem,FileSystemLabel,Size")
    cmd("fsutil", "devdrv", "query", "R:")
    for letter in "NR":
        cmd("fsutil", "usn", "createjournal", "m=33554432", "a=4194304", f"{letter}:", ok=None)
    for letter in DISKS:
        for name in (LOG, r"work\a\b\c\report.txt"):
            p = pathlib.Path(f"{letter}:\\") / name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(content(letter, pathlib.PureWindowsPath(name).name))
    cmd("cmd", "/c", "mklink", "/J", r"N:\work\link", r"N:\inetpub")
    (work / "subst").mkdir()
    cmd("subst", "S:", work / "subst")
    pathlib.Path(r"N:\deleted.txt").write_bytes(content("N", "deleted"))
    powershell("Add-Type -AssemblyName Microsoft.VisualBasic; [Microsoft.VisualBasic.FileIO.FileSystem]"
               r"::DeleteFile('N:\deleted.txt','OnlyErrorDialogs','SendToRecycleBin')")
    # a profile that was moved to the Dev Drive
    os.makedirs(r"R:\Users\moved\.ssh")
    cmd("reg", "save", r"HKCU\Environment", r"R:\Users\moved\NTUSER.DAT")
    pathlib.Path(r"R:\Users\moved\.ssh\id_moved").write_bytes(b"not a real key: a CI marker on R:")
    cmd("reg", "add", KEY, "/v", "ProfileImagePath", "/t", "REG_EXPAND_SZ", "/d", r"R:\Users\moved", "/f")
    # its own process, for as long as the run takes; `remove` ends it
    holder = subprocess.Popen([sys.executable, "-I", __file__, "hold", str(work)],
                              stdin=subprocess.DEVNULL, stdout=open(work / "hold.txt", "w"),
                              stderr=subprocess.STDOUT,
                              creationflags=subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.DETACHED_PROCESS)
    end = time.time() + 30
    while "held" not in (work / "hold.txt").read_text():
        assert time.time() < end and holder.poll() is None, (work / "hold.txt").read_text()
        time.sleep(0.2)
    for letter in "NRX":
        try:
            open(f"{letter}:\\{LOG}", "rb").close()
            sys.exit(f"{letter}: the held file opens")
        except PermissionError:
            pass
    (work / "state.json").write_text(json.dumps({"holder": holder.pid, "shadows": shadows()}))


def hold():
    """Keep one file on each drive open and share it with nobody."""
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.CreateFileW.restype = ctypes.c_void_p
    k.CreateFileW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p,
                              ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p]
    for letter in DISKS:
        h = k.CreateFileW(f"{letter}:\\{LOG}", 0x80000000, 0, None, 3, 0, None)
        assert h not in (None, ctypes.c_void_p(-1).value), ctypes.get_last_error()
    print("held", flush=True)
    time.sleep(3 * 3600)


def check(work, folder, timeline):
    state = json.loads((work / "state.json").read_text())
    path = next(folder.glob("*.manifest.json"))
    m = json.loads(path.read_text(encoding="utf-8"))
    log = next(folder.glob("*.log")).read_text(encoding="utf-8")
    files = {f["path"]: f for f in m["files"]}
    targets = {t["id"]: t for t in m["targets"]}
    print("\n".join(x for x in log.splitlines() if "other_volumes" in x or re.search(r"\b[NRSX]:", x)))
    for t in targets.values():
        if t["id"].startswith("other_volumes."):
            print(f"{t['status']:<10} {t['id']} {t['files']} file(s) {t['notes']}")
    bad = []

    def expect(what, ok, more=""):
        print("ok  " if ok else "BAD ", what, "" if ok else more)
        if not ok:
            bad.append(what)

    # every drive that can have one had a snapshot of its own, and none is left
    snaps = [(s["volume"], s["state"]) for s in m["snapshots"]]
    expect("a snapshot each of C:, N: and the Dev Drive, removed again",
           {("C:", "removed"), ("N:", "removed"), ("R:", "removed"), ("X:", "not created")} <= set(snaps)
           and all(s == "removed" for v, s in snaps if v != "X:"), snaps)
    expect("no snapshot is left on the host", shadows() == state["shadows"], shadows())

    def got(name, data=None, origin=None):
        f = files.get(name)
        if not f:
            return expect(name, False, "not in the collection")
        ok = f["status"] == "complete" and (data is None or f["sha256"] == sha(data))
        expect(name, ok and (origin is None or f["origin"] == origin), f)

    for letter in "NR":
        # held open by another program: only a snapshot gives it
        got(f"11_OtherVolumes/{letter}/IIS/" + LOG.replace("\\", "/"),
            content(letter, "u_ex261201.log"), "snapshot")
    x = files.get("11_OtherVolumes/X/IIS/" + LOG.replace("\\", "/"))
    expect("the held file on X:, which has no snapshots, is a failure with its reason",
           x is not None and x["status"] == "failed" and x.get("error"), x)
    for letter in DISKS:
        for name in ("_volume_info.csv", "fsutil_volumeinfo.txt", f"listing_{letter}.csv"):
            got(f"11_OtherVolumes/{letter}/{name}")
    for name in ("$MFT", "$Boot", "$LogFile", "$UsnJrnl", "fsutil_ntfsinfo.txt", "_RecycleBin_listing.csv"):
        got(f"11_OtherVolumes/N/{name}")
    for name in ("fsutil_refs.txt", "UsnJrnl_fsutil.csv"):
        got(f"11_OtherVolumes/R/{name}")
    deleted = [f for p, f in files.items() if p.startswith("11_OtherVolumes/N/_RecycleBin/")]
    expect("the deleted file, with its $I record",
           any(f["sha256"] == sha(content("N", "deleted")) for f in deleted)
           and any("/$I" in f["path"] for f in deleted), deleted)
    expect("nothing from the letter subst made",
           not any(p.startswith("11_OtherVolumes/S") for p in files) and re.search(r"\bS:", log))
    # the profile on R:, through R:'s snapshot
    got("02_Registry/Users/moved/NTUSER.DAT", origin="snapshot")
    keys = [s for s in m["sensitive_files"] if s["source"].endswith("id_moved")]
    expect("the moved profile's key is recorded, not stored",
           len(keys) == 1 and keys[0]["stored_as"] is None
           and keys[0]["sha256"] == sha(b"not a real key: a CI marker on R:"), keys)

    # what is in the files pounce made
    z = subprocess.Popen(["zstd", "-dc", str(next(folder.glob("*.tar.zst")))], stdout=subprocess.PIPE)
    import tarfile
    text = {}
    with tarfile.open(fileobj=z.stdout, mode="r|") as tar:
        for e in tar:
            if e.name.endswith((".csv", ".txt")) and e.size < 1 << 26:
                # a link when an earlier file has the same content
                text[e.name] = text.get(e.linkname, b"") if e.islnk() else tar.extractfile(e).read()
    z.wait()
    read = {k: v.decode("utf-8-sig", "replace") for k, v in text.items()}
    for letter, fs in (("N", "NTFS"), ("R", "ReFS"), ("X", "exFAT")):
        row = list(csv.DictReader(io.StringIO(read.get(f"11_OtherVolumes/{letter}/_volume_info.csv", ""))))
        expect(f"{letter}: is described as {fs}", len(row) == 1 and row[0]["FileSystem"] == fs
               and row[0]["Label"] == f"test{letter}", row)
        rows = {r["FullName"]: r["LinkTarget"] for r in
                csv.DictReader(io.StringIO(read.get(f"11_OtherVolumes/{letter}/listing_{letter}.csv", "")))}
        expect(f"{letter}: is listed", rf"{letter}:\work\a\b\c\report.txt" in rows, sorted(rows)[:20])
        if letter == "N":
            link = [(k, v) for k, v in rows.items() if k.startswith(r"N:\work\link")]
            expect("N:'s junction is listed with where it leads, and not followed",
                   len(link) == 1 and link[0][1].endswith("inetpub"), link)
    refs = read.get("11_OtherVolumes/R/fsutil_refs.txt", "")
    print(refs)
    expect("fsutil calls R: a Dev Drive", "developer volume" in refs.lower())
    usn = read.get("11_OtherVolumes/R/UsnJrnl_fsutil.csv", "")
    print(usn[:1500])
    expect("the Dev Drive's change journal names the files put there", "report.txt" in usn)

    if timeline:
        seen = set()
        with open(timeline / "timeline.jsonl", encoding="utf-8") as f:
            for line in f:
                if "11_OtherVolumes/N/" in line and "report.txt" in line:
                    seen.update(x for x in ("$MFT", "$UsnJrnl") if f"11_OtherVolumes/N/{x}" in line)
        expect("forensicat puts N:'s $MFT and change journal on the timeline",
               seen == {"$MFT", "$UsnJrnl"}, seen)
    if bad:
        sys.exit(f"{len(bad)} wrong: {bad}")


def remove(work):
    try:
        cmd("taskkill", "/f", "/pid", json.loads((work / "state.json").read_text())["holder"], ok=None)
    except OSError:
        pass  # setup did not get that far
    cmd("reg", "delete", KEY, "/f", ok=None)
    cmd("subst", "S:", "/d", ok=None)
    for letter in DISKS:
        disk = work / f"{letter}.vhdx"
        if disk.exists():
            diskpart(work, f'select vdisk file="{disk}"', "detach vdisk", ok=None)
            disk.unlink()
    left = [letter for letter in [*DISKS, "S"] if os.path.exists(f"{letter}:\\")]
    assert not left, left


what, at = sys.argv[1], pathlib.Path(sys.argv[2]).absolute()
if what == "setup":
    setup(at)
elif what == "hold":
    hold()
elif what == "check":
    check(at, pathlib.Path(sys.argv[3]), pathlib.Path(sys.argv[4]) if len(sys.argv) > 4 else None)
elif what == "remove":
    remove(at)
else:
    sys.exit(__doc__)
