#!/usr/bin/env python3
"""Checks scope.py's reading of the path filters, and what the real workflows skip."""
import re
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ALL = {"ci", "etl", "disk-image", "collector", "live-data"}
PARSER = {"ci", "etl", "disk-image", "collector"}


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
    (["src/mft_source.rs"], {"live-data"}),
    (["Cargo.lock"], set()),
    (["crates/forensicat-core/src/lib.rs"], set()),
    (["vendor/notatin/src/lib.rs"], set()),
    (["tests/fixtures/samples.lock"], {"live-data"}),
    (["scripts/ci/par.sh"], {"live-data"}),
    (["scripts/ci/scope.py"], ALL),
    (["a-new-top-level-file"], set()),
    # one file left in is enough
    (["crates/pounce/src/main.rs", "src/run.rs"], set()),
    (["crates/pounce/src/main.rs", "docs/pounce.md"], {"ci", "etl", "disk-image"}),
    (["docs/pivots.md"], ALL - {"ci"}),
    (["docs/live-data-format.md"], PARSER),
    (["docs/usn.md", "README.md"], ALL),
    ([".github/workflows/etl.yml"], ALL - {"etl"}),
    ([".github/workflows/ci.yml"], ALL - {"ci"}),
    (["tools/etl-eval/compare_dissect.py"], {"ci", "live-data"}),
    (["tools/live-eval/compare.py"], set()),
]
for changed, want in CASES:
    code, left = table(*changed)
    assert code == 0 and left == want, (changed, code, left, want)
docs = [f"docs/{i}.md" for i in range(300)]
assert table(*docs) == (0, ALL)
assert table(*docs, "src/run.rs") == (1, {"live-data"})  # GitHub reads 300 files and may miss the last
assert table(*docs[1:], "src/run.rs") == (0, {"live-data"})
print(f"scope.py: {len(CASES) + 3} cases as expected")
