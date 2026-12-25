"""Give inputs of the fuzzing to the finished program (docs/hostile-input.md, test only).

usage: python -I fuzz/try.py <forensicat> <work folder> <reader> <input> ... [--show]

Makes the files each input stands for, runs `forensicat timeline` on them and prints the exit
code, the time and memory it took and what each file was read as.
"""
import json
import os
import shutil
import struct
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent


def unpack(data, names, into):
    """The files that fuzz_targets/parser.rs makes of an input."""
    n = len(names) - 1
    if len(data) < 4 * n:
        return False
    lens = struct.unpack(f"<{n}I", data[: 4 * n])
    data = data[4 * n:]
    for i, name in enumerate(names):
        part = data[: lens[i]] if i < n else data
        data = data[len(part):]
        if i and not part:
            continue
        p = into / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(part)
    return True


def main():
    args = [a for a in sys.argv[1:] if a != "--show"]
    program, work, reader = args[0], Path(args[1]), args[2]
    r = json.loads((HERE / "readers.json").read_text())[reader]
    names = r.get("files") or [r["input"]]
    for f in args[3:]:
        for d in ("in", "out"):
            shutil.rmtree(work / d, ignore_errors=True)
        if not unpack(Path(f).read_bytes(), names, work / "in"):
            print(f"{Path(f).name}: too short to stand for any file")
            continue
        t = time.monotonic()
        p = subprocess.Popen([program, "timeline", work / "in" / r.get("input", ""), "--out", work / "out",
                              "--workers", "1"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        said = p.stdout.read().decode(errors="replace").strip()
        _, status, use = os.wait4(p.pid, 0)
        code = os.waitstatus_to_exitcode(status)
        print(f"{Path(f).name}: exit {code}, {time.monotonic() - t:.2f} s, {use.ru_maxrss // 1024} MiB")
        m = work / "out" / "manifest.json"
        if code in (0, 3) and m.is_file():
            for x in json.loads(m.read_bytes())["files"]:
                print(f"  {x['relative_path']}: {x['disposition']} as {x['artifact']}, {x['events']} events, {x['errors']} errors")
        if code not in (0, 3) or "--show" in sys.argv:
            print("  " + said.replace("\n", "\n  "))
        if "--show" in sys.argv and (work / "out/errors.jsonl").is_file():
            for line in (work / "out/errors.jsonl").read_text().splitlines()[:20]:
                e = json.loads(line)
                print("  ", e["severity"], e["code"], e["message"][:300])


if __name__ == "__main__":
    main()
