#!/usr/bin/env python3
"""Checks scope.py's reading of the path filters, and what the real workflows skip."""
import re
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ALL = {"ci", "etl", "disk-image", "collector", "tasks-bits", "journal", "linux-logs", "live-data", "memory",
       "linux-collector", "app-logs", "windb", "browser-files", "docs"}
# docs.yml runs both programs, as the documents do
COLLECTOR = {"collector", "live-data", "memory", "linux-collector", "docs"}
# the collector on Windows only: nothing of the parser, its samples or scripts
WINDOWS = {"live-data", "memory"}


def table(*changed):
    """The exit status, and which of the regular workflows are skipped."""
    with tempfile.NamedTemporaryFile("w", suffix=".txt", encoding="utf-8") as f:
        f.write("\n".join(changed))
        f.flush()
        r = subprocess.run([sys.executable, "-I", HERE / "scope.py", f.name], capture_output=True, text=True, cwd=HERE.parents[1])
    left = {m[1] for m in re.finditer(r"^\| ([\w-]+) \| .* \| \*\*skipped, not run\*\* \|$", r.stdout, re.M)}
    runs = {m[1] for m in re.finditer(r"^\| ([\w-]+) \| .* \| runs \(.*\) \|$", r.stdout, re.M)}
    assert not left & runs and left | runs, r.stdout + r.stderr
    return r.returncode, left & ALL


CASES = [
    # the parser, what it is built from, its samples, tools and scripts: everything runs
    (["src/mft_source.rs"], {"memory"}),
    (["Cargo.lock"], set()),
    (["crates/forensicat-core/src/lib.rs"], set()),
    (["vendor/notatin/src/lib.rs"], set()),
    (["tests/fixtures/samples.lock"], WINDOWS),
    (["scripts/ci/par.sh"], WINDOWS),
    (["scripts/ci/scope.py"], ALL),
    (["a-new-top-level-file"], set()),
    # one file left in is enough
    (["crates/pounce/src/main.rs", "src/run.rs"], set()),
    (["crates/pounce/src/main.rs", "docs/pounce.md"], ALL - COLLECTOR),
    # forensicat takes the files these name out of disk images
    (["crates/pounce/targets/windows.yaml"], ALL - COLLECTOR - {"disk-image"}),
    (["crates/pounce/src/engine.rs"], ALL - COLLECTOR - {"disk-image"}),
    (["docs/pivots.md"], ALL - {"ci", "docs"}),
    (["docs/live-data-format.md"], ALL - {"live-data", "docs"}),
    (["docs/usn.md", "README.md"], ALL - {"docs"}),
    (["docs/artifacts/prefetch.md"], ALL - {"docs"}),
    ([".github/workflows/etl.yml"], ALL - {"etl"}),
    ([".github/workflows/ci.yml"], ALL - {"ci"}),
    # the tools only one workflow uses
    (["tools/applog-eval/run.sh"], ALL - {"app-logs"}),
    (["tools/windb-eval/run.sh"], ALL - {"windb", "browser-files"}),  # browser-eval uses its common.py
    (["tools/ese-log-eval/make_dirty.py"], ALL),  # ese-logs.yml, which names the sources it reads, runs it
    (["tools/etl-eval/compare_dissect.py"], ALL - {"etl"}),
    (["tools/live-eval/compare.py"], ALL - {"live-data"}),
    (["tools/memory-eval/check.py"], ALL - {"memory"}),
    (["tools/task-bits-eval/compare_windows.py"], ALL - {"tasks-bits"}),
    (["tools/journal-eval/a.py"], ALL - {"journal"}),
    (["tools/linux-eval/a.py"], ALL - {"linux-logs"}),
    (["tools/linux-collector/check.py"], ALL - {"linux-collector"}),
    (["tools/collection/parts.py"], ALL - {"collector", "linux-collector"}),
    (["tools/disk-image/a.py"], ALL - {"disk-image"}),
    (["tools/linux-vm/vm.py"], ALL),  # linux-vm.yml, which names what it reads, runs it
    (["fuzz/run.sh"], ALL - {"ci"}),  # fuzz.yml runs it; a test of ci.yml reads readers.json
    (["tools/docs-check/examples.yaml"], ALL - {"docs"}),
    # shared tools, and new ones nobody has named yet
    (["tools/verify_output.py"], WINDOWS),
    (["tools/export-eval/a.py"], WINDOWS),
    (["tools/a-new-eval/a.py"], WINDOWS),
]
for changed, want in CASES:
    code, left = table(*changed)
    assert code == 0 and left == want, (changed, code, left, want)
docs = [f"docs/{i}.md" for i in range(300)]
assert table(*docs) == (0, ALL - {"docs"})
assert table(*docs, "src/run.rs") == (1, {"memory"})  # GitHub reads 300 files and may miss the last
assert table(*docs[1:], "src/run.rs") == (0, {"memory"})
# no workflow skips a tool or script that it, or a script it calls, names
named = 0
for f in sorted(Path(".github/workflows").glob("*.yml")):
    text = f.read_text(encoding="utf-8")
    if f"name: {f.stem}\n" not in text or f.stem not in ALL:
        continue
    lists = re.search(r"^    paths:\n((?:      .*\n)+)", text, re.M)
    todo, seen = [text.replace(lists[0], "")], set()
    while todo:
        body = re.sub(r"^\s*#.*$", "", todo.pop(), flags=re.M)
        for path in set(re.findall(r"\b(?:tools|scripts|tests|crates|vendor)/[\w./-]*\w", body)) - seen:
            seen.add(path)
            code, left = table(path + "/x" if Path(path).is_dir() else path)
            assert f.stem not in left, f"{f.name} uses {path} but skips a change to it"
            named += 1
            if path.startswith("scripts/") and Path(path).is_file():
                todo.append(Path(path).read_text(encoding="utf-8"))
print(f"scope.py: {named} files and folders that the workflows name are not skipped by them")
print(f"scope.py: {len(CASES) + 3} cases as expected")
