#!/usr/bin/env python3
"""Wait until every check of one commit has finished, and fail unless all of them passed.

usage: release_gate.py <commit> <table.md> [--trial]

The checks are the workflows that run on pushes to main (read from .github/workflows, so a new
one counts from the day it is added); the release workflow itself is left out. For each, the
newest run on <commit> must have finished with every job passed: a job that was skipped or
cancelled is not a pass. A workflow without a run on the commit fails, after ten minutes'
grace: start it by hand on main, or merge again.

--trial is for a commit that is not on main: there, pull request runs count too, and a workflow
that did not run is named and left out.

<table.md> gets a table of the runs. The run IDs go to $GITHUB_OUTPUT as <workflow>=<id>, with -
in a name written _. Needs `gh` with GH_TOKEN, and GITHUB_REPOSITORY.
"""
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import yaml

GRACE = 600
PAUSE = 60


def api(path):
    for wait in (5, 20, 60, 0):
        r = subprocess.run(["gh", "api", f"repos/{os.environ['GITHUB_REPOSITORY']}/{path}"], capture_output=True, text=True)
        if r.returncode == 0:
            return json.loads(r.stdout)
        print(f"release_gate: {path}: {r.stderr.strip()}", flush=True)
        if wait:
            time.sleep(wait)
    raise SystemExit("release_gate: GitHub does not answer")


def workflows():
    """(name, file) of every workflow that checks main."""
    out = []
    for f in sorted(Path(".github/workflows").glob("*.yml")):
        flow = yaml.safe_load(f.read_text(encoding="utf-8"))
        on = flow[True]  # YAML reads the key `on` as true
        push = on.get("push") if isinstance(on, dict) else None
        if push and "main" in push.get("branches", []) and f.name != "release.yml":
            out.append((flow["name"], f.name))
    return out


def newest(file, commit, events):
    runs = api(f"actions/workflows/{file}/runs?head_sha={commit}&per_page=100")["workflow_runs"]
    runs = [r for r in runs if r["head_sha"] == commit and r["event"] in events]
    return max(runs, key=lambda r: r["run_number"], default=None)


def jobs_of(run):
    jobs, page = [], 1
    while True:
        got = api(f"actions/runs/{run['id']}/jobs?per_page=100&page={page}")
        jobs += got["jobs"]
        if len(jobs) >= got["total_count"] or not got["jobs"]:
            return jobs
        page += 1


def main():
    commit, table = sys.argv[1], Path(sys.argv[2])
    trial = "--trial" in sys.argv[3:]
    events = {"push", "workflow_dispatch"} | ({"pull_request"} if trial else set())
    todo = workflows()
    if not todo:
        raise SystemExit("release_gate: no workflows found")
    began, said = time.time(), None
    while True:
        runs = {name: newest(file, commit, events) for name, file in todo}
        bad = [n for n, r in runs.items() if r and r["status"] == "completed" and r["conclusion"] != "success"]
        if bad:
            raise SystemExit("::error::not passed: " + ", ".join(f"{n} ({runs[n]['conclusion']}, {runs[n]['html_url']})" for n in bad))
        missing = [n for n, r in runs.items() if r is None]
        waiting = [n for n, r in runs.items() if r and r["status"] != "completed"]
        if (missing, waiting) != said:
            said = (missing, waiting)
            print(f"{time.strftime('%H:%M:%S', time.gmtime())} passed {len(todo) - len(missing) - len(waiting)}, "
                  f"waiting for {waiting}, no run yet {missing}", flush=True)
        if missing and time.time() - began > GRACE and not trial:
            raise SystemExit(f"::error::no run on {commit}: {', '.join(missing)}. Start it by hand on main, then run this again")
        if not waiting and (not missing or trial):
            break
        time.sleep(PAUSE)

    rows, total, out = [], 0, []
    for name, _ in todo:
        run = runs[name]
        if run is None:
            rows.append(f"| {name} | did not run on this commit |")
            continue
        jobs = jobs_of(run)
        off = [j["name"] for j in jobs if j["conclusion"] != "success"]
        if off or not jobs:
            raise SystemExit(f"::error::{name}: jobs that did not pass: {off or 'there are none'}")
        total += len(jobs)
        rows.append(f"| [{name}]({run['html_url']}) | {len(jobs)} passed |")
        out.append(f"{name.replace('-', '_')}={run['id']}")
    text = "| Workflow | Checks |\n|---|---|\n" + "\n".join(rows) + "\n"
    table.write_text(text, encoding="utf-8")
    print(f"\n{total} checks of {len(todo)} workflows on {commit}\n\n{text}")
    if os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as f:
            f.write("".join(x + "\n" for x in out) + f"total={total}\n")


main()
