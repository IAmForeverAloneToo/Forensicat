#!/usr/bin/env python3
"""List which checks a pull request runs and, by name, which it skips.

usage: python3 -I scripts/ci/scope.py <changed-files> [<skipped-names>]

<skipped-names> gets the skipped checks, one "workflow / check" per line.

GitHub decides from `on.pull_request.paths` of each workflow whether it runs. This reads
the same lists, applies them to the changed files the way GitHub documents it (the last
pattern that matches a file decides, and one file left in is enough), and prints a table
of every workflow with its jobs. <changed-files> has one path per line.

The regular checks are the workflows that run on every push to main. Their list must start
with ** and take away what they do not read, so that a new or unclear path runs them: exit
status 1 when one names what it reads instead. Other workflows (the release, the dependency
evaluation) are listed only when they run.

GitHub looks at the first 300 changed files only. Exit status 1 when 300 or more of the
changed files do not count for a workflow that should run, as GitHub may then leave it out.
"""
import re
import sys
from pathlib import Path

import yaml


def regex(pattern):
    """A GitHub path filter as a regular expression (* stops at a slash, ** does not)."""
    out, i = "", 0
    while i < len(pattern):
        if pattern.startswith("**/", i):
            out, i = out + "(?:.*/)?", i + 3
        elif pattern.startswith("**", i):
            out, i = out + ".*", i + 2
        elif pattern[i] == "*":
            out, i = out + "[^/]*", i + 1
        elif pattern[i] in "?+[]":
            raise SystemExit(f"scope.py does not know {pattern[i]!r} in {pattern!r}")
        else:
            out, i = out + re.escape(pattern[i]), i + 1
    return re.compile(out)


def included(path, patterns):
    keep = False
    for p in patterns:
        if regex(p.lstrip("!")).fullmatch(path):
            keep = not p.startswith("!")
    return keep


def main():
    changed = [x for x in Path(sys.argv[1]).read_text(encoding="utf-8").splitlines() if x]
    if not changed:
        raise SystemExit("no changed files given")
    files = sorted(Path(".github/workflows").glob("*.yml"))
    unsure = []
    skipped = []
    rows = []
    for f in files:
        flow = yaml.safe_load(f.read_text(encoding="utf-8"))
        on = flow[True]  # YAML reads the key `on` as true
        if "pull_request" not in on:
            continue
        how = on["pull_request"] or {}
        unknown = set(how) - {"paths"}
        if unknown:
            raise SystemExit(f"{f}: scope.py does not know {sorted(unknown)}")
        paths = how.get("paths", ["**"])
        hits = [c for c in changed if included(c, paths)]
        push = on.get("push", {}) if isinstance(on, dict) else {}
        regular = "main" in (push or {}).get("branches", []) and "paths" not in push
        if regular and paths[0] != "**":
            raise SystemExit(f"{f}: start `paths` with '**' and take away what the checks do not read, as etl.yml does")
        if regular and "github.sha" not in str(flow.get("concurrency", {"group": "github.sha"})):
            raise SystemExit(f"{f}: end the concurrency group with github.sha as etl.yml does, or a newer merge replaces a waiting run on main")
        if not hits and not regular:
            continue
        if hits and len(changed) - len(hits) >= 300:
            unsure.append(flow["name"])
        for key, job in flow["jobs"].items():
            name = re.sub(r"\$\{\{ matrix\.(\w+) \}\}", r"[each \1]", job.get("name", key))
            if not hits:
                skipped.append(f"{flow['name']} / {name}")
            rows.append(f"| {flow['name']} | {name} | {f'runs ({hits[0]})' if hits else '**skipped, not run**'} |")
    print(f"{len(changed)} changed files, {len(rows)} checks, {len(skipped)} of them skipped. A skipped check has not passed: it")
    print("did not run, because it reads nothing this change touches. Every check runs on `main`")
    print("after the merge, and a release waits for all of them.\n")
    print("| Workflow | Check | This change |\n|---|---|---|")
    print("\n".join(rows))
    if len(sys.argv) > 2:
        Path(sys.argv[2]).write_text("".join(x + "\n" for x in skipped), encoding="utf-8")
    if unsure:
        raise SystemExit(f"GitHub reads 300 changed files only and may have left out: {', '.join(unsure)}")


main()
