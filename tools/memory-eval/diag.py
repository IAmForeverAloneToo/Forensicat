"""Temporary: is every numbered page in pounce's image where it belongs?"""
import bisect, json, mmap, os, re, shutil, struct, subprocess, sys, time
from collections import Counter
from pathlib import Path
HERE = Path(__file__).parent
src = (HERE / "check.py").read_text("utf-8")
def cut(a, b): return src[src.index(a):src.index(b)]


def load(x, image, about):
    g = dict(json=json, mmap=mmap, re=re, struct=struct, subprocess=subprocess, sys=sys, root=x, image=image,
             image_only=False, about=about, cr3=int(about["cr3"], 16) & ~0xFFF)
    exec(cut("# what the \"vol\" program", "def check("), g)
    exec(cut("def vol(", "targets = {"), g)
    exec(cut("class Lost(", "# Volatility 3 looks"), g)
    return g


def survey(m, top, start, size, seed, lost):
    """How each page of a region came out."""
    n, bad, tables = Counter(), [], {}
    begins = [a for a, _ in lost]
    def unread(p):
        i = bisect.bisect_right(begins, p) - 1
        return i >= 0 and p < sum(lost[i])
    def entries(level, va):
        # the table that holds the entry for va at this level, or why not
        key = (level, va >> (12 + 9 * level))
        if key not in tables:
            if level == 4: t = top & 0xFFFFFFFFFF000
            else:
                up = entries(level + 1, va)
                if isinstance(up, str): t = up
                else:
                    e = up[va >> (12 + 9 * level) & 511]
                    t = f"level {level + 1} entry not present" if not e & 1 else e & 0xFFFFFFFFFF000
            if isinstance(t, int):
                t = f"level {level} table unreadable" if unread(t) else struct.unpack("<512Q", m[t:t + 4096])
            tables[key] = t
        return tables[key]
    for va in range(start, start + size, 4096):
        t = entries(1, va)
        if isinstance(t, str): how = t; e = 0
        else:
            e = t[va >> 12 & 511]; p = e & 0xFFFFFFFFFF000
            if not e & 1 and e & 0xC00 != 0x800: how = "entry all zeros" if not e else "entry not present"
            elif unread(p): how = "page unreadable"
            else:
                got = m[p:p + 4096]
                if got == struct.pack("<qQ", seed, va) * 256: how = "right"
                elif not any(got): how = "page zeros, not reported as unreadable"
                elif got[:8] == struct.pack("<q", seed): how = "another numbered page, or a mix"
                else: how = "page holds something else"
        n[how] += 1
        if how != "right" and len(bad) < 100000: bad.append((va, e, how))
    return n, bad


def places(m, seed):
    """Every numbered page of the image: its number and where it is."""
    s, found = struct.pack("<q", seed), {}
    for p in range(0, len(m), 4096):
        if m[p:p + 8] == s: found.setdefault(struct.unpack_from("<Q", m, p + 8)[0], []).append(p)
    return found


def report(name, m, n, bad, found):
    print(f"   {name}: " + ", ".join(f"{k} {v}" for k, v in n.most_common()), flush=True)
    if bad:
        print("      of those not right, whole elsewhere in the image:", sum(va in found for va, _, _ in bad), "of", len(bad))
        for va, e, how in bad[:12]:
            page = m[e & 0xFFFFFFFFFF000:(e & 0xFFFFFFFFFF000) + 4096]
            runs = []
            for o in range(0, 4096, 16):
                v = page[o:o + 16]
                if v[:8] != page[:8] or o == 0 or v != page[o - 16:o]:
                    runs.append((o, hex(struct.unpack("<Q", v[8:])[0])))
            print("        from offset, page number:", runs[:4], len(runs))
            print(f"      {va:#x} entry {e:#x}: {how}; elsewhere at {[hex(p) for p in found.get(va, [])]}", flush=True)


def main():
    T, csc = Path(r"D:\fcat"), r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
    os.makedirs(T / "planted", exist_ok=True)
    exe = {}
    for k in ("marker", "pages"):
        exe[k] = str(T / "planted" / f"fcat-{k}.exe")
        subprocess.run([csc, "/nologo", "/platform:x64", "/out:" + exe[k], str(HERE / f"{k}.cs")], check=True)
    MB, N, t0 = 2560, 5, time.time(); sums = {}
    for r in range(int(sys.argv[1])):
        if time.time() - t0 > 60 * 42: break
        for d in ("one", "x"): shutil.rmtree(T / d, ignore_errors=True)
        f = T / "planted" / f"p{r}.txt"
        big = subprocess.Popen([exe["pages"], str(f), str(MB)])
        while not f.exists():
            if big.poll() is not None: sys.exit("the numbered pages did not start")
            time.sleep(.2)
        seed, *at = map(int, f.read_text().split())
        procs = [(subprocess.Popen([exe["marker"], str(T / "planted" / f"m{r}_{i}.txt")]), T / "planted" / f"m{r}_{i}.txt") for i in range(N)]
        marks = {}
        for p, f in procs:
            while not f.exists(): time.sleep(.1)
            marks[p.pid] = (f.read_text(), int(Path(str(f) + ".at").read_text()))
        arm = "as before" if r % 3 == 2 else "one processor"
        env = {**os.environ, **({"POUNCE_DIAG_UNPINNED": "1"} if arm == "as before" else {})}
        c = subprocess.run([str(T / "bin" / "pounce.exe"), "--foreground", "--profile", "quick", "--skip", "live_data", "--out", str(T / "one")], capture_output=True, env=env)
        alive = big.poll() is None and all(p.poll() is None for p, _ in procs)
        for p, _ in procs: p.kill()
        big.kill()
        x = T / "x"; os.makedirs(x)
        subprocess.run([r"C:\Program Files\Git\bin\bash.exe", "-c", "cd /d/fcat/x && zstd -dc ../one/*.tar.zst | tar -xf - --wildcards '12_Memory/physical_memory*'"], check=True)
        shutil.rmtree(T / "one")
        image = x / "12_Memory/physical_memory.raw"
        about = json.loads((x / "12_Memory/physical_memory.json").read_text("utf-8"))
        g = load(x, image, about); dtb = g["cr3"]
        lost = [(u["start"], u["length"]) for u in about["unreadable"]]
        print(f"##### round {r}, {arm}: pounce {c.returncode}, all programs alive {alive}, {about['started_utc']} to {about['finished_utc']}, {len(lost)} unreadable ranges, {about['unreadable_bytes']} bytes", flush=True)
        ps = {p["PID"]: p for p in g["vol"]("windows.pslist", dtb=dtb)}
        good = 0
        for pid, (text, where) in marks.items():
            try:
                top = struct.unpack("<Q", g["read"](dtb, ps[pid]["Offset(V)"] + 0x28, 8))[0]
                assert g["read"](top, where, 69) == text.encode(), "something else is there"
                good += 1
            except (KeyError, AssertionError, g["Lost"]) as e:
                print(f"   marker process {pid}: {type(e).__name__} {e}; in the image at", g["where_is"](text))
        print(f"   markers right: {good} of {N}")
        top = struct.unpack("<Q", g["read"](dtb, ps[big.pid]["Offset(V)"] + 0x28, 8))[0]
        with image.open("rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as m:
            found = None
            for name, a in zip(("locked", "not locked"), at):
                n, bad = survey(m, top, a, MB << 20, seed, lost)
                if bad and found is None: found = places(m, seed)
                report(name, m, n, bad, found)
                k = sums.setdefault(arm, [set(), 0, 0]); k[0].add(r); k[1] += sum(n.values()); k[2] += len(bad)
        print("   so far:", {k: f"{len(v[0])} images, {v[1]} pages, {v[2]} wrong" for k, v in sums.items()})
        print(f"   {int(time.time() - t0)} s", flush=True)


if __name__ == "__main__":
    main()
