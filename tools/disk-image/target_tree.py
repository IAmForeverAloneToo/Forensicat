"""Make a folder with something for every file target of pounce's Windows list (test only).

usage: python -I tools/disk-image/target_tree.py <windows.yaml> <new-or-empty-folder> [--other]

The folder is laid out like a Windows system drive, or with --other like another drive: for
every target of kind file, dir or recycle_bin, whichever profile it is in, each way its path
can be written gets a file, for two users and with the sidecars it names. Beside them lie
files that no target takes, a file with two names (a hard link), profiles that belong to
Windows, one outside Users, and on Windows a junction. What each file holds is its own path,
so a file read in place of another shows in its hash.

Which of them pounce and forensicat pick is for them to say: pick_check.py compares the two.
Needs PyYAML.
"""
import os
import re
import sys
from pathlib import Path

import yaml

SIDECARS = {"hive_logs": [".LOG", ".LOG1", ".LOG2"], "sqlite": ["-wal", "-shm", "-journal"]}
SIZES = {"MiB": 1 << 20, "GiB": 1 << 30}
VARS = {
    "windir": "Windows",
    "crash_dump": "Windows/MEMORY.DMP",
    "minidump_dir": "Windows/Minidump",
}
USERS = ["Users/alice", "Users/bob"]


def braces(text):
    """a{b,c}d as abd and acd."""
    m = re.search(r"\{([^{}]*)\}", text)
    if not m:
        return [text]
    return [x for alt in m[1].split(",") for x in braces(text[: m.start()] + alt + text[m.end():])]


def spelled(pattern):
    """Paths that a pattern matches: ** as no folder and as two."""
    out = []
    for p in braces(pattern):
        for deep in ["", "deep/er/"] if "**/" in p else [""]:
            q = p.replace("**/", deep)
            assert "**" not in q, pattern
            out.append(q.replace("*", "s1").replace("?", "1"))
    return out


def paths(t):
    """The paths below its scope's folder that a target can name."""
    for root in (t.get("roots") or {"": ""}).values():
        for item in t.get("items") or [""]:
            p = str(t.get("path", "")).replace("{item}", str(item)).replace("{root}", str(root))
            for k, v in VARS.items():
                p = p.replace("{%s}" % k, v)
            folders = [p]
            m = re.search(r"\{userfolder:([^}]*)\}", p)
            if m:
                folders = [p.replace(m[0], f) for f in (m[1], f"OneDrive - Example/{m[1]}")]
            for f in folders:
                yield from spelled(f)


def files(t):
    kind = t["kind"]
    for p in paths(t):
        if kind == "file":
            yield p
            yield from (p + s for s in SIDECARS.get(t.get("sidecars"), []))
        elif kind == "dir":
            yield from (f"{p}/{n}" for n in ("first.bin", "sub/second.txt", "sub/id_key", "sub/a.log"))
            for x in t.get("exclude") or []:
                for name in spelled(x):
                    yield from (f"{p}/{name}", f"{p}/{name}/in.bin", f"{p}/sub/{name}/in.bin")
        else:
            sid = f"{p}/S-1-5-21-1-2-3-1001"
            yield from (f"{sid}/$IABC123.txt", f"{sid}/$RABC123.txt", f"{sid}/$RDEF456/in.txt")


def main():
    args = [a for a in sys.argv[1:] if a != "--other"]
    other = "--other" in sys.argv
    targets = yaml.safe_load(Path(args[0]).read_text(encoding="utf-8"))["targets"]
    root = Path(args[1])
    root.mkdir(parents=True, exist_ok=True)
    made = set()
    spelling = {}

    def put(rel, size=None):
        # the list spells some folders in two ways, which Windows takes for one
        parts, so_far = [], ""
        for part in rel.split("/"):
            so_far += "/" + part.lower()
            parts.append(spelling.setdefault(so_far, part))
        rel = "/".join(parts)
        f = root / rel
        # a name can be a folder in one target and a file in the next
        if rel.lower() in made or f.is_dir() or any((root / p).is_file() for p in Path(rel).parents):
            return
        made.add(rel.lower())
        f.parent.mkdir(parents=True, exist_ok=True)
        text = rel.encode()
        f.write_bytes(text if size is None else text.ljust(size, b"."))

    bases = {
        "system": [""],
        "user": USERS,
        "windows_old": ["Windows.old/"],
        "windows_old_user": ["Windows.old/Users/carol"],
        "other_volume": [""],
    }
    for t in targets:
        if t["kind"] not in ("file", "dir", "recycle_bin"):
            continue
        if other and t["scope"] not in ("other_volume", "user"):
            continue
        for base in bases[t["scope"]]:
            for p in files(t):
                put(f"{base.rstrip('/')}/{p}".lstrip("/"))
            limit = str(t.get("max_file_bytes", ""))
            if limit[-3:] in SIZES and int(limit[:-3]) * SIZES[limit[-3:]] <= 20 << 20:
                size = int(limit[:-3]) * SIZES[limit[-3:]]
                for n, p in enumerate(p for p in paths(t) if p.endswith(("s1", ".md", ".wsb"))):
                    if n < 2:
                        put(f"{base}/{Path(p).parent.as_posix()}/big-{n}{Path(p).suffix}", size + 1)

    # a key where none is expected: pounce records such a file instead of taking it
    key = root / "Users/alice/.claude/projects/key.md"
    if not other:
        key.write_text("-----BEGIN PRIVATE KEY-----\nnot one\n-----END PRIVATE KEY-----\n")
    # what no target takes, some of it read from an image all the same
    for rel in (
        "Users/alice/Downloads/photo.jpg",
        "Users/alice/Downloads/Old.lnk",
        "Backup/Security.evtx",
        "Backup/config/SYSTEM",
        "pagefile.sys",
        "Temp/tool.exe",
    ):
        put(rel)
    if not other:
        for rel in (
            "Users/Public/AppData/Local/IconCache.db",
            "Users/Default/NTUSER.DAT",
            "Windows/System32/notepad.exe",
            "Windows/ServiceProfiles/LocalService/NTUSER.DAT",
        ):
            put(rel)
        put("Windows/WinSxS/x/lmhosts.sam")
        # Windows links many of the files it brings along
        two = root / "Windows/System32/drivers/etc/lmhosts.sam"
        two.unlink()
        os.link(root / "Windows/WinSxS/x/lmhosts.sam", two)
        if os.name == "nt":
            import _winapi

            (root / "Elsewhere").mkdir()
            put("Elsewhere/Tasks/Behind")
            _winapi.CreateJunction(str(root / "Elsewhere"), str(root / "Windows/System32/Tasks/Linked"))
    print(f"{len(made)} files in {root}")


if __name__ == "__main__":
    main()
