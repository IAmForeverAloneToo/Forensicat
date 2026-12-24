"""Temporary: many markers in several images, to catch one that is lost."""
import json, mmap, os, re, struct, subprocess, sys, time, shutil, glob
from pathlib import Path
T = Path(r"D:\fcat"); HERE = Path(__file__).parent
src = (HERE / "check.py").read_text("utf-8")
def cut(a, b): return src[src.index(a):src.index(b)]
exe = str(T / "planted" / "fcat-marker.exe"); os.makedirs(T / "planted", exist_ok=True)
subprocess.run([r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe", "/nologo", "/out:" + exe, str(HERE / "marker.cs")], check=True)
bash = r"C:\Program Files\Git\bin\bash.exe"
N, ROUNDS = 40, int(sys.argv[1]); total = bad = 0; t0 = time.time()
for r in range(ROUNDS):
    if time.time() - t0 > 60 * 42: break
    for d in ("one", "x"): shutil.rmtree(T / d, ignore_errors=True)
    procs = []
    for i in range(N):
        f = T / "planted" / f"m{r}_{i}.txt"; procs.append((subprocess.Popen([exe, str(f)]), f))
    marks = {}
    for p, f in procs:
        while not f.exists(): time.sleep(.1)
        marks[p.pid] = (f.read_text(), int(Path(str(f) + ".at").read_text()))
    time.sleep(3)
    c = subprocess.run([str(T / "bin" / "pounce.exe"), "--foreground", "--profile", "quick", "--skip", "live_data", "--out", str(T / "one")], capture_output=True)
    os.makedirs(T / "x")
    subprocess.run([bash, "-c", "cd /d/fcat/x && zstd -dc ../one/*.tar.zst | tar -xf - --wildcards '12_Memory/physical_memory*'"], check=True)
    for p, f in procs: p.kill()
    shutil.rmtree(T / "one")
    image = T / "x/12_Memory/physical_memory.raw"
    about = json.loads((T / "x/12_Memory/physical_memory.json").read_text("utf-8"))
    g = dict(json=json, mmap=mmap, re=re, struct=struct, subprocess=subprocess, sys=sys, root=T / "x", image=image, image_only=False, about=about, cr3=int(about["cr3"], 16) & ~0xFFF)
    exec(cut("# what the \"vol\" program", "def check("), g); exec(cut("def vol(", "targets = {"), g); exec(cut("class Lost(", "# Volatility 3 looks"), g)
    vol = g["vol"]; dtb = g["cr3"]
    print(f"##### round {r}: pounce {c.returncode}, {about['started_utc']} to {about['finished_utc']}, {len(about['unreadable'])} unreadable ranges, {about['unreadable_bytes']} bytes", flush=True)
    ps = {p["PID"]: p for p in vol("windows.pslist", dtb=dtb)}
    hits = vol("windows.vadregexscan", "--pid", *map(str, marks), "--pattern", "fcat-[0-9a-f]{64}", dtb=dtb)
    n = {}
    for h in hits: n[h["PID"]] = n.get(h["PID"], 0) + 1
    print("   hits per process:", sorted(n.values()), "processes listed", sum(p in ps for p in marks))
    areas = None
    for pid, (text, at) in marks.items():
        total += 1; g["want"] = {"marker": text, "marker_at": at}
        if pid not in ps: print("  NOT LISTED", pid); bad += 1; print("   in the image at", g["where_is"](text)); continue
        import io, contextlib
        o = io.StringIO()
        with contextlib.redirect_stdout(o): ok = g["explain"](ps[pid]["Offset(V)"])
        if ok and n.get(pid): continue
        bad += 1
        print(f"  LOST {pid}: volatility hits {n.get(pid, 0)}, walk {ok}\n" + o.getvalue().rstrip())
        print("      in the image at", g["where_is"](text) or "no place")
        if areas is None: areas = vol("windows.vadinfo", "--pid", *map(str, marks), dtb=dtb)
        mine = [a for a in areas if a["PID"] == pid]
        usual = sorted(sum(a["PID"] == q for a in areas) for q in marks)
        print(f"      memory areas {len(mine)} (all processes: {usual[0]} to {usual[-1]}, middle {usual[N // 2]}), marker in", [(hex(a["Start VPN"]), hex(a["End VPN"])) for a in mine if a["Start VPN"] <= at <= a["End VPN"]], flush=True)
    print(f"   so far {bad} of {total}, {int(time.time() - t0)} s", flush=True)
