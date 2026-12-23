#!/usr/bin/env python3
"""Checks scope.py's reading of the path filters, and what the real workflows skip."""
import re
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent


def table(*changed):
    """The exit status, and which of the four regular workflows are skipped."""
    with tempfile.NamedTemporaryFile("w", suffix=".txt", encoding="utf-8") as f:
        f.write("\n".join(changed))
        f.flush()
        r = subprocess.run([sys.executable, "-I", HERE / "scope.py", f.name], capture_output=True, text=True, cwd=HERE.parents[1])
    left = {m[1] for m in re.finditer(r"^\| ([\w-]+) \| .* \| \*\*skipped, not run\*\* \|$", r.stdout, re.M)}
    runs = {m[1] for m in re.finditer(r"^\| ([\w-]+) \| .* \| runs \(.*\) \|$", r.stdout, re.M)}
    assert not left & runs and left | runs, r.stdout + r.stderr
    return r.returncode, left & {"ci", "etl", "disk-image", "collector"}


CASES = [
    # the parser, what it is built from, its samples, tools and scripts: everything runs
    (["src/mft_source.rs"], set()),
    (["Cargo.lock"], set()),
    (["crates/forensicat-core/src/lib.rs"], set()),
    (["vendor/notatin/src/lib.rs"], set()),
    (["tests/fixtures/samples.lock"], set()),
    (["scripts/ci/par.sh"], set()),
    (["a-new-top-level-file"], set()),
    # one file left in is enough
    (["crates/pounce/src/main.rs", "src/run.rs"], set()),
    (["crates/pounce/src/main.rs", "docs/pounce.md"], {"ci", "etl", "disk-image"}),
    (["docs/pivots.md"], {"etl", "disk-image", "collector"}),
    (["docs/usn.md", "README.md"], {"ci", "etl", "disk-image", "collector"}),
    ([".github/workflows/etl.yml"], {"ci", "disk-image", "collector"}),
    ([".github/workflows/ci.yml"], {"etl", "disk-image", "collector"}),
    (["tools/etl-eval/compare_dissect.py"], {"ci"}),
]
for changed, want in CASES:
    code, left = table(*changed)
    assert code == 0 and left == want, (changed, code, left, want)
docs = [f"docs/{i}.md" for i in range(300)]
assert table(*docs) == (0, {"ci", "etl", "disk-image", "collector"})
assert table(*docs, "src/run.rs") == (1, set())  # GitHub reads 300 files and may miss the last
assert table(*docs[1:], "src/run.rs") == (0, set())
print(f"scope.py: {len(CASES) + 3} cases as expected")
