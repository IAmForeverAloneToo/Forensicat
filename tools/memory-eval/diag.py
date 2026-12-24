import glob, io, subprocess, sys, tarfile, os, ctypes, json, time
from dissect.ntfs import NTFS
M = 1 << 20
class Vol(io.RawIOBase):
    def __init__(s, p): s.f = open(p, "rb", buffering=0); s.p = 0; s.at = -1; s.b = b""
    def readable(s): return True
    def seekable(s): return True
    def tell(s): return s.p
    def seek(s, o, w=0): s.p = o if w == 0 else s.p + o; return s.p
    def read(s, n=-1):
        out = []
        while n > 0:
            a = s.p // M * M
            if a != s.at: s.f.seek(a); s.b = s.f.read(M); s.at = a
            c = s.b[s.p - a:s.p - a + n]
            if not c: break
            out.append(c); s.p += len(c); n -= len(c)
        return b"".join(out)
    def readinto(s, b): d = s.read(len(b)); b[:len(d)] = d; return len(d)
def rec(p):
    v = Vol(p); n = NTFS(v); r = n.mft.get("pagefile.sys")
    out = []
    for a in r.attributes[0x80]:
        h = a.header.header.Form.Nonresident
        out.append({k: int(getattr(h, k)) for k in ("LowestVcn","HighestVcn","AllocatedLength","FileSize","ValidDataLength")})
        print("   ", p, "segment", r.segment, out[-1], "runs", a.header.dataruns()[:6], "of", len(a.header.dataruns()))
    return v, n, r
def scan(fh, size, what):
    nz = []; i = 0; k = 0
    fh.seek(0)
    while True:
        d = fh.read(M)
        if not d: break
        if any(d): nz.append(i)
        i += 1
    print("   ", what, i, "MiB,", len(nz), "not zero, first", nz[:8]); return nz
def look(p):
    try: v, n, r = rec(p)
    except Exception as e: print("   ", p, type(e).__name__, e); return
    # the runs, whatever the valid data length says
    scan(r.open(), 0, p)
def ps(c): print(subprocess.run(["powershell","-NoProfile","-Command",c],capture_output=True,text=True).stdout.strip(), flush=True)
def once(tag):
    print("#####", tag, flush=True)
    ps("Get-CimInstance Win32_PageFileUsage | Format-Table Name,AllocatedBaseSize,CurrentUsage,PeakUsage,TempPageFile; (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToString('o'); Get-Date -Format o")
    ps("fsutil file layout C:\\pagefile.sys | select -first 60")
    for d in "CD": look(rf"\\.\{d}:")
    q = subprocess.run(["powershell","-NoProfile","-Command","$r=Invoke-CimMethod Win32_ShadowCopy -MethodName Create -Arguments @{Volume='C:\\';Context='ClientAccessible'}; (Get-CimInstance Win32_ShadowCopy | ? ID -eq $r.ShadowID).DeviceObject; $r.ShadowID"],capture_output=True,text=True).stdout.split()
    print("  shadow", q, flush=True)
    if q:
        look(q[0].replace("\\\\?\\", "\\\\.\\"))
        subprocess.run(["vssadmin","delete","shadows",f"/shadow={q[1]}","/quiet"],capture_output=True)
    out = rf"D:\diag{tag}"
    r = subprocess.run([r"target\release\pounce.exe","--foreground","--profile","quick","--memory","none","--include","pagefile","--out",out],capture_output=True,text=True,encoding="utf-8",errors="replace")
    print("  pounce", r.returncode)
    for l in glob.glob(out + r"\*.log"):
        print("\n".join(x for x in open(l,encoding="utf-8") if "pagefile" in x or "WARN" in x or "ERROR" in x or "napshot" in x))
    os.makedirs(out + r"\x")
    subprocess.run([r"C:\Program Files\Git\bin\bash.exe","-c",f"cd /d/diag{tag} && zstd -dc *.tar.zst | tar -xf - -C x --wildcards '12_Memory/*' manifest.json"])
    m = json.load(open(out + r"\x\manifest.json", encoding="utf-8"))
    print([f for f in m["files"] if "pagefile" in json.dumps(f)][:4] if "files" in m else list(m))
    for p in glob.glob(out + r"\x\12_Memory\files\*\pagefile.sys"):
        d = p.split("\\")[-2][0]
        nz = scan(open(p, "rb"), 0, p)
        v, n, r = rec(rf"\\.\{d}:")
        a = open(p, "rb"); b = r.open(); same = diff = 0
        while True:
            x = a.read(M); y = b.read(M)
            if not x: break
            for o in range(0, len(x), 4096):
                if x[o:o+4096] == y[o:o+4096]: same += 1
                else: diff += 1
        print("    pages the same as on the disk now:", same, "different:", diff, flush=True)
    subprocess.run(["cmd","/c","rd","/s","/q",out])
once("1")
if not os.path.exists(r"C:\pagefile.sys"):
    print("creating a page file on C:")
    adv, nt, k = ctypes.WinDLL("advapi32",use_last_error=True), ctypes.WinDLL("ntdll"), ctypes.WinDLL("kernel32",use_last_error=True)
    k.GetCurrentProcess.restype = ctypes.c_void_p
    old = ctypes.c_ubyte()
    print("privilege", hex(nt.RtlAdjustPrivilege(15, 1, 0, ctypes.byref(old)) & 0xffffffff))
    class US(ctypes.Structure): _fields_=[("L",ctypes.c_ushort),("M",ctypes.c_ushort),("B",ctypes.c_wchar_p)]
    s = r"\??\C:\pagefile.sys"; u = US(len(s)*2, len(s)*2+2, s); z = ctypes.c_longlong(2<<30)
    print("NtCreatePagingFile", hex(nt.NtCreatePagingFile(ctypes.byref(u), ctypes.byref(z), ctypes.byref(z), 0) & 0xffffffff))
    once("2")
# more memory than there is, so that pages have to go out
code = "import os,time\nb=[]\ntry:\n  for i in range(int(%d)): b.append(bytearray(os.urandom(4096)*25600))\nexcept MemoryError: print('full at',len(b))\nprint(len(b)*100,'MiB',flush=True); time.sleep(600)"
class MS(ctypes.Structure): _fields_=[("l",ctypes.c_ulong),("p",ctypes.c_ulong)]+[(c,ctypes.c_ulonglong) for c in "abcdefg"]
ms = MS(); ms.l = ctypes.sizeof(ms); ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(ms))
print("physical", ms.a >> 20, "available", ms.b >> 20, "commit left", ms.d >> 20, flush=True)
n = min((ms.b >> 20) + 700, (ms.d >> 20) - 800) // 100
h = subprocess.Popen([sys.executable, "-c", code % n]); time.sleep(45)
once("3"); h.kill()
