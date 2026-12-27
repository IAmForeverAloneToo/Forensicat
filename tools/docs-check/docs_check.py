#!/usr/bin/env python3
"""Checks the user documentation: every command in it is run and its output compared.

  docs_check.py static [--update]
      links and headings, one page for every artifact, the tables of what pounce takes, and that
      every command of every document is run by one of the ways below or has a reason not to be.
  docs_check.py examples <forensicat> <samples folder> <new work folder> [--update] [--only <page>]
      fetches the public samples (scripts/fetch-samples.sh), makes the timelines the pages of
      docs/artifacts read from, runs each page's command and compares what it prints.
  docs_check.py guide <document> <new work folder> [--packages <folder>] [--update] [--with "<command>"]
      runs every command of a guide in order in one shell: `sh` with bash, `powershell` with
      Windows PowerShell. What the guide shows must be what comes out, but for what differs from
      one computer and one day to the next (see `shape`). While the version that it names is not
      published, it downloads the packages of --packages, which packages.sh makes of this commit.
      --with names another way to run the script, such as in a container.
  docs_check.py reference <folder with forensicat and pounce> <samples folder> <new work folder>
                          [--host] [--only <start of a block>]
      runs the commands of the other documents as commands.yaml says, and compares the options the
      programs name in their help with those the documents have.
  docs_check.py reference-windows <work folder>
      the same for those that need Windows, with the packages that lie in the folder.
  docs_check.py published
      exit status 0 when the version in Cargo.toml has a release, else 1.

--update writes the tables and the outputs into the documents in place of comparing them.
Needs PyYAML; examples also needs jq. Nothing here is a stand-in for the programs.
"""
import argparse
import concurrent.futures
import functools
import http.server
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import urllib.error
import urllib.request
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
PAGES = REPO / "docs" / "artifacts"
# their commands are all run: by `guide`, and by `examples` for the pages
GUIDES = ["docs/quick-start-linux.md", "docs/quick-start-windows.md"]
PROBLEMS = []


def problem(where, what):
    PROBLEMS.append(f"{where}: {what}")
    print(f"PROBLEM {where}: {what}", flush=True)


def settings(name):
    return yaml.safe_load((HERE / name).read_text(encoding="utf-8"))


# ---------------------------------------------------------------- documents


class Block:
    """A fenced block: its language, its lines without the list's indent, where it is, and the
    HTML comment on the line above it."""

    def __init__(self, lang, lines, first, last, indent, note):
        self.lang, self.lines, self.first, self.last, self.indent, self.note = lang, lines, first, last, indent, note

    text = property(lambda self: "\n".join(self.lines))


def blocks(text):
    lines, out, i = text.split("\n"), [], 0
    while i < len(lines):
        m = re.fullmatch(r"( *)```([a-z]*)", lines[i])
        if not m:
            i += 1
            continue
        end = next(j for j in range(i + 1, len(lines)) if lines[j].strip() == "```")
        note = re.fullmatch(r"\s*<!-- (.*) -->", lines[i - 1]) if i else None
        n = len(m[1])
        out.append(Block(m[2], [x[n:] for x in lines[i + 1 : end]], i, end, m[1], note[1] if note else None))
        i = end + 1
    return out


def documents():
    names = subprocess.run(["git", "ls-files", "-co", "--exclude-standard", "*.md"], cwd=REPO, capture_output=True, text=True, check=True).stdout.split()
    return [n for n in names if (n.startswith("docs/") or n == "README.md") and (REPO / n).exists()]


def prose(text):
    """The text without its fenced blocks."""
    lines = text.split("\n")
    for b in blocks(text):
        for i in range(b.first, b.last + 1):
            lines[i] = ""
    return "\n".join(lines)


def anchors(text):
    """The names GitHub gives a document's headings."""
    seen, out = {}, set()
    for line in prose(text).split("\n"):
        m = re.match(r"#{1,6} +(.*?)\s*#*$", line)
        if m:
            t = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", m[1])
            t = re.sub(r"[^\w\- ]", "", t.replace("`", "").lower()).replace(" ", "-")
            n = seen.get(t, 0)
            seen[t] = n + 1
            out.add(t if n == 0 else f"{t}-{n}")
    out.update(re.findall(r'<a id="([^"]+)"></a>', text))
    return out


def links(names):
    texts = {n: (REPO / n).read_text(encoding="utf-8") for n in names}
    heads = {n: anchors(t) for n, t in texts.items()}
    count = 0
    for n, t in texts.items():
        for m in re.finditer(r"\]\(([^)\s]+)\)", re.sub(r"`[^`\n]*`", "``", prose(t))):
            to = m[1]
            if re.match(r"[a-z]+:", to):
                continue
            count += 1
            path, _, head = to.partition("#")
            target = (REPO / n).parent / path if path else REPO / n
            if not target.exists():
                problem(n, f"link to {to}, which is not there")
                continue
            rel = os.path.relpath(target, REPO)
            if head and rel in heads and head not in heads[rel]:
                problem(n, f"link to {to}: no such heading")
    print(f"{count} links between documents and to files of the repository")


# ---------------------------------------------------------------- what pounce takes


def targets():
    out = {}
    for system in ("windows", "linux"):
        for t in yaml.safe_load((REPO / f"crates/pounce/targets/{system}.yaml").read_text(encoding="utf-8"))["targets"]:
            out[(system, t["id"])] = t
    return out


def target_rows(directive, known):
    """The table rows for `<system>:<id>` or `<system>:<id>[item, item]`, or `[=file]` for one of the
    files of the NTFS targets."""
    m = re.fullmatch(r"(windows|linux):([\w.]+)(?:\[(.*)\])?", directive)
    if not m:
        raise SystemExit(f"docs_check: cannot read {directive!r}")
    system, tid, chosen = m.groups()
    t = known[(system, tid)]
    scope, kind = t["scope"], t["kind"]
    profiles = t.get("profiles", ["standard", "full"])
    takes = ", ".join(profiles)
    if t.get("opt_in"):
        takes = f"full, or `--include {t['opt_in']}`"
    elif kind == "memory_image":
        raise SystemExit(f"docs_check: {tid} depends on the memory level")
    if kind in ("live", "command", "commands"):
        return [(f"{system.capitalize()}: {t['description']}", t["dest"], takes)]
    if kind == "ntfs_metadata":
        shown = {"$MFT": "$MFT", "$LogFile": "$LogFile", "$UsnJrnl": "$Extend\\$UsnJrnl:$J"}[chosen[1:]]
        drive = "<drive>:" if scope == "other_volume" else "C:"
        return [(f"`{drive}\\{shown}`", t["dest"].replace("{volume_letter}", "<drive>") + "/" + chosen[1:], takes)]
    path = t.get("path") or "{item}"
    items = [None]
    if "{item}" in path:
        items = t.get("items", [None])
        if chosen:
            want = [x.strip() for x in re.split(r",\s*(?![^{]*\})", chosen)]
            missing = [w for w in want if w not in items]
            if missing:
                raise SystemExit(f"docs_check: {tid} has no item {missing}")
            items = want
    base = {"system": "", "host": "", "user": "~/", "other_volume": "", "windows_old": "Windows.old/", "windows_old_user": "Windows.old/~/"}[scope]
    rows = []
    for item in items:
        p = base + path.replace("{item}", item or "{item}").replace("{windir}", "Windows")
        # one browser stands for all that keep their profiles alike: the pages say so
        name, root = next(iter(t.get("roots", {}).items()), ("", ""))
        p = re.sub(r"\{Default,Profile \*[^}]*\}|(?<=Profiles/)\*|(?<=\{root\}/)\*\.\*", "<profile>", p).replace("{root}", root)
        p = re.sub(r"\{userfolder:(\w+)\}", r"\1", p)
        dest = t["dest"].replace("{root_name}", name)
        if dest == "rootfs/{path}":
            dest = "rootfs" + ("/" + p if scope == "system" else p.replace("~", "/home/<user>", 1))
        dest = dest.replace("{item}", (item or "{item}").replace(":", "_")).replace("{user}", "<user>").replace("{volume_letter}", "<drive>")
        dest = dest.replace("{1}", "<profile>") if tid.startswith("browser.") else dest
        dest = dest.replace("{name}", "<name>").replace("{1}", "<folder>").replace("{rel}", "...").replace("{userfolder_label}", "")
        if system == "windows":
            drive = "<drive>:\\" if scope == "other_volume" else "C:\\"
            p = drive + p.replace("~/", "Users/<user>/").replace("/", "\\")
        else:
            p = p if p.startswith("~") else "/" + p
        rows.append((f"`{p}`", dest, takes))
    return rows


def target_table(note, known):
    rows = []
    for d in re.split(r";\s*", note):
        rows += target_rows(d.strip(), known)
    lines = ["| On the computer | In a pounce collection | Profiles |", "|---|---|---|"]
    return lines + [f"| {a.replace('|', chr(92) + '|')} | `{b}` | {c} |" for a, b, c in rows]


def tables(names, update):
    known, count = targets(), 0
    for n in names:
        text = (REPO / n).read_text(encoding="utf-8")

        def put(m):
            nonlocal count
            count += 1
            want = "\n".join(target_table(m[1], known))
            if m[2].strip("\n") != want and not update:
                problem(n, f"the table of {m[1]} is not what pounce's target list says; run docs_check.py static --update")
            return f"<!-- targets: {m[1]} -->\n{want}\n<!-- /targets -->"

        new = re.sub(r"<!-- targets: (.*?) -->\n(.*?)<!-- /targets -->", put, text, flags=re.S)
        if update and new != text:
            (REPO / n).write_text(new, encoding="utf-8", newline="\n")
    print(f"{count} tables of what pounce takes")


# ---------------------------------------------------------------- one page for every artifact


def artifact_names():
    """Every name an event's `source.artifact` can have, from the parser's source."""
    skip = set(settings("pages.yaml")["not_artifacts"])
    names = {"evtx", "mft", "usn"}
    for f in (REPO / "src").rglob("*.rs"):
        names |= set(re.findall(r'^pub const [A-Z_0-9]+: &str = "([a-z][a-z_0-9]*)";', f.read_text(encoding="utf-8"), re.M))
    unused = skip - names
    if unused:
        problem("pages.yaml", f"not_artifacts names what is not in the source: {sorted(unused)}")
    events = set(re.findall(r'"((?:appcompatcache|amcache|bam|userassist|autostart|shellbag|usb|app_permission)_\w+|service)"', (REPO / "docs/registry-artifacts.md").read_text(encoding="utf-8").replace("`", '"')))
    return (names - skip - {"registry_hive"}) | {f"registry_hive:{e}" for e in events | {"key_last_write"}}


def covered():
    """What each page of docs/artifacts says it covers."""
    out = {}
    for p in sorted(PAGES.glob("*.md")):
        m = re.search(r"^<!-- covers: (.*) -->$", p.read_text(encoding="utf-8"), re.M)
        out[p.name] = m[1].split() if m else []
    return out


def coverage():
    want, pages = artifact_names(), covered()
    where = {}
    for page, names in pages.items():
        if not names and page != "README.md":
            problem(page, "no `covers` comment")
        text = (PAGES / page).read_text(encoding="utf-8")
        for a in names:
            where.setdefault(a, []).append(page)
            if f"`{a.split(':')[-1]}`" not in text:
                problem(page, f"does not name `{a.split(':')[-1]}`")
    for a in sorted(want - set(where)):
        problem("docs/artifacts", f"no page for {a}")
    for a in sorted(set(where) - want):
        problem(where[a][0], f"covers {a}, which the parser does not write")
    for a, on in where.items():
        if len(on) > 1:
            problem("docs/artifacts", f"{a} is on {on}")
    index = (PAGES / "README.md").read_text(encoding="utf-8")
    for page in pages:
        if page != "README.md" and f"]({page})" not in index:
            problem("docs/artifacts/README.md", f"does not list {page}")
    print(f"{len(pages) - 1} pages for {len(want)} artifacts")


# ---------------------------------------------------------------- commands and who runs them


def commands(names):
    """Every block with commands is in a guide or on a page, or in commands.yaml."""
    listed = settings("commands.yaml")
    used, count = set(), {}
    guides = {x for g in GUIDES for b in blocks((REPO / g).read_text(encoding="utf-8")) for x in b.lines}
    for n in names:
        for b in blocks((REPO / n).read_text(encoding="utf-8")):
            if n == "README.md":  # only what a guide has too, where it is run
                for line in b.lines:
                    if line and line not in guides:
                        problem(n, f"line {b.first + 1}: no guide has the line {line!r}")
                continue
            if n in GUIDES or n.startswith("docs/artifacts/"):
                if b.lang not in ("sh", "powershell", "text"):
                    problem(n, f"line {b.first + 1}: say `sh`, `powershell` or `text` after the fence")
                count["run as part of a guide or page"] = count.get("run as part of a guide or page", 0) + (b.lang != "text")
                if n in GUIDES or b.lang != "powershell":
                    continue
            entry = [i for i, e in enumerate(listed) if e["doc"] == n and b.text.lstrip().startswith(e["starts"])]
            if len(entry) > 1:
                problem(n, f"line {b.first + 1}: {len(entry)} entries of commands.yaml fit")
            if entry:
                used.add(entry[0])
                e = listed[entry[0]]
                how = next(k for k in ("run", "windows", "checked_by", "not_run", "no_command") if k in e)
                count[how] = count.get(how, 0) + 1
                for c in e.get("checked_by", []):
                    checked_by(n, c)
            elif b.lang in ("json", "toml", "xml", "yaml"):
                continue
            else:
                problem(n, f"line {b.first + 1}: this block is not in tools/docs-check/commands.yaml")
    for i, e in enumerate(listed):
        if i not in used:
            problem("commands.yaml", f"no block of {e['doc']} starts with {e['starts']!r}")
    print("blocks:", ", ".join(f"{v} {k}" for k, v in sorted(count.items())))


def checked_by(doc, c):
    """The step of a workflow that is named has to be there and run what it is named for."""
    f = REPO / ".github/workflows" / c["workflow"]
    flow = yaml.safe_load(f.read_text(encoding="utf-8")) if f.exists() else {"jobs": {}}
    steps = [s for j in flow["jobs"].values() for s in j.get("steps", []) if s.get("name") == c["step"]]
    if not steps:
        problem("commands.yaml", f"{doc}: {c['workflow']} has no step {c['step']!r}")
        return
    body = "\n".join(s.get("run", "") for s in steps)
    for extra in c.get("files", []):
        body += (REPO / extra).read_text(encoding="utf-8")
    for need in c["runs"]:
        if need not in body:
            problem("commands.yaml", f"{doc}: the step {c['step']!r} does not have {need!r}")


def static(a):
    names = documents()
    tables(names, a.update)
    links(names)
    coverage()
    commands(names)
    for n in names:
        for i, line in enumerate((REPO / n).read_text(encoding="utf-8").split("\n"), 1):
            if "\u2014" in line or "\u2013" in line:
                problem(n, f"line {i}: a long dash")


# ---------------------------------------------------------------- the pages' examples


def run(argv, ok=(0,), **kw):
    r = subprocess.run([str(x) for x in argv], capture_output=True, encoding="utf-8", errors="replace", **kw)
    if r.returncode not in ok:
        raise SystemExit(f"docs_check: {argv} gave exit status {r.returncode}\n{r.stdout[-3000:]}\n{r.stderr[-3000:]}")
    return r.stdout


def make_timeline(name, case, forensicat, samples, work):
    folder = work / name
    folder.mkdir()
    if "made" in case:
        source = work / "made" / name
        argv = [x.format(out=source, samples=samples, repo=REPO) for x in case["made"]]
        run([sys.executable, "-I", REPO / argv[0], *argv[1:]])
        source = source / case.get("input", "")
    else:
        source = samples / case["samples"] / case["input"]
    run([forensicat, "timeline", source, "--out", folder / "out"], ok=(case.get("status", 0),))
    kinds = {}
    with open(folder / "out" / "timeline.jsonl", encoding="utf-8") as f:
        for line in f:
            e = json.loads(line)
            a = e["source"]["artifact"]
            if a == "registry_hive":
                a, kind = f"registry_hive:{e['registry']['event_type']}", None
            else:
                b = e.get(a) if isinstance(e.get(a), dict) else {}
                kind = b.get("kind") or b.get("event") or b.get("operation")
            kinds.setdefault(a, set()).add(kind)
    return kinds


def examples(a):
    conf = settings("examples.yaml")
    work, samples = Path(a.work).resolve(), Path(a.samples).resolve()
    (work / "made").mkdir(parents=True)
    pages = {}
    for p in sorted(PAGES.glob("*.md")):
        if a.only and p.stem != a.only:
            continue
        for b in blocks(p.read_text(encoding="utf-8")):
            m = re.fullmatch(r"example: ([\w-]+)", b.note or "")
            if m:
                pages.setdefault(p, set()).add(m[1])
    cases = {c: conf["cases"][c] for c in sorted(set().union(*pages.values()))}
    for lock in sorted({c["samples"] for c in cases.values() if "samples" in c} | {x for c in cases.values() for x in c.get("needs", [])}):
        run(["bash", REPO / "scripts/fetch-samples.sh", samples / lock, REPO / f"tests/fixtures/{lock}.lock"])
        print(f"samples of {lock}.lock are there", flush=True)
    seen = {}
    with concurrent.futures.ThreadPoolExecutor(os.cpu_count()) as pool:
        jobs = {n: pool.submit(make_timeline, n, c, Path(a.forensicat).resolve(), samples, work) for n, c in cases.items()}
        for n, j in jobs.items():
            for artifact, kinds in j.result().items():
                seen.setdefault(artifact, set()).update(kinds)
            print(f"timeline of {n}", flush=True)
    covers = covered()
    count = 0
    for p in pages:
        text = p.read_text(encoding="utf-8")
        for artifact in covers[p.name]:
            for kind in sorted(k for k in seen.get(artifact, ()) if k):
                if f"`{kind}`" not in text:
                    problem(p.name, f"does not name `{kind}`, which the samples have")
        done = 0
        while True:  # an output that is replaced moves the blocks behind it
            all_blocks = blocks(text)
            todo = [i for i, b in enumerate(all_blocks) if b.lang == "sh"]
            if done >= len(todo):
                break
            i = todo[done]
            b = all_blocks[i]
            done += 1
            m = re.fullmatch(r"example: ([\w-]+)", b.note or "")
            if not m or i + 1 >= len(all_blocks) or all_blocks[i + 1].lang != "text":
                problem(p.name, f"line {b.first + 1}: a command here needs `<!-- example: ... -->` above it and its output below")
                continue
            got = run(["bash", "-c", b.text], cwd=work / m[1]).rstrip("\n").split("\n")
            got = [x.rstrip() for x in got]
            count += 1
            shown = all_blocks[i + 1]
            if not any(got):
                problem(p.name, f"line {b.first + 1}: the command prints nothing")
            elif got != shown.lines:
                if a.update:
                    lines = text.split("\n")
                    lines[shown.first + 1 : shown.last] = got
                    text = "\n".join(lines)
                else:
                    problem(p.name, f"line {b.first + 1}: prints\n" + "\n".join(got) + "\nand the page shows\n" + shown.text)
        if a.update:
            p.write_text(text, encoding="utf-8", newline="\n")
    print(f"{count} example commands of {len(pages)} pages, on {len(cases)} timelines")


# ---------------------------------------------------------------- the quick starts


DOWNLOADS = "https://github.com/IAmForeverAloneToo/Forensicat/releases/download/v"


def published():
    """Whether the version in Cargo.toml has a release. The change that makes a release names it in
    the guides, so until it is out they run with packages of that very commit."""
    this = re.search(r'^version = "(.+)"$', (REPO / "Cargo.toml").read_text(encoding="utf-8"), re.M)[1]
    try:
        urllib.request.urlopen(f"{DOWNLOADS}{this}/pounce-{this}-linux-x86_64.tar.gz.sha256", timeout=60).close()
        return True
    except urllib.error.HTTPError as e:
        if e.code != 404:
            raise
    print(f"NOTE: {this} is not published yet. The commands need packages of this commit.", flush=True)
    return False


def serve(folder):
    """The address of a web server on this computer that has the folder's files."""
    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=str(folder))
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return f"http://127.0.0.1:{server.server_port}"


def shape(line):
    """A line without what differs between computers and days: names of runs, folders, hashes,
    numbers, and whether the collector could read everything."""
    line = re.sub(r"\S*[/\\](?=(?:pounce|forensicat)[-_.])", "", line)
    line = re.sub(r"pounce_[\w-]+_\d{8}T\d{6}Z", "<run>", line)
    line = re.sub(r"\b[0-9a-fA-F]{64}\b", "<hash>", line)
    line = re.sub(r"complete_with_problems|CompleteWithProblems|\bcomplete\b|\bComplete\b|\bRunning\b", "<state>", line)
    line = re.sub(r"\d+", "<n>", line)
    return re.sub(r"\s+", " ", line).strip()


def kind_of(line):
    """What a line of a list begins with: a time, a number or a word."""
    first = line.split()[0]
    if re.match(r"\d{4}-\d\d-\d\dT|\d\d/\d\d/\d{4}", first):
        return "a time"
    return "a number" if first.isdigit() else "a word"


def guide_script(todo, powershell):
    """The guide's commands as one script that says where each begins and how it ended."""
    out = ["$ProgressPreference = 'SilentlyContinue'", "[Console]::OutputEncoding = [Text.Encoding]::UTF8"] if powershell else []
    for i, b in enumerate(todo):
        until = re.fullmatch(r"until: (.*)", b.note or "")
        if powershell:
            out.append(f"Write-Output '@@begin {i}'\n$global:LASTEXITCODE = 0")
            if until:
                out.append(f"for ($docsTry = 0; $docsTry -lt 240; $docsTry++) {{\n$docsOut = & {{\n{b.text}\n}} | Out-String\nif ($docsOut -match '{until[1]}') {{ break }}\nStart-Sleep 5\n}}\n$docsOut")
            else:
                out.append(b.text)
            out.append(f"Write-Output \"@@end {i} $LASTEXITCODE\"")
        else:
            out.append(f"echo '@@begin {i}'")
            if until:
                out.append(f"for docs_try in $(seq 240); do\n{{\n{b.text}\n}} > docs-check-out.txt 2>&1\ngrep -Pq '{until[1]}' docs-check-out.txt && break\nsleep 5\ndone\ncat docs-check-out.txt; rm docs-check-out.txt; true")
            else:
                out.append(b.text)
            out.append(f"echo \"@@end {i} $?\"")
    return "\n".join(out) + "\n"


def guide(a):
    doc = REPO / a.document
    text = doc.read_text(encoding="utf-8")
    run_as = text
    if not published():
        if a.update:
            raise SystemExit("docs_check: outputs are taken from a published version")
        if not a.packages:
            raise SystemExit("docs_check: --packages is needed, see packages.sh")
        if DOWNLOADS + "$version" not in text:
            raise SystemExit(f"docs_check: {a.document} downloads nothing from {DOWNLOADS}$version")
        run_as = text.replace(DOWNLOADS + "$version", serve(Path(a.packages).resolve()))
    all_blocks = blocks(run_as)
    todo = [b for b in all_blocks if b.lang in ("sh", "powershell")]
    powershell = todo[0].lang == "powershell"
    if len({b.lang for b in todo}) != 1:
        raise SystemExit("docs_check: a guide is for one shell")
    work = Path(a.work).resolve()
    work.mkdir(parents=True)
    script = work.parent / (work.name + (".ps1" if powershell else ".sh"))
    script.write_text(guide_script(todo, powershell), encoding="utf-8-sig" if powershell else "utf-8", newline="\n")
    if getattr(a, "with"):
        cmd = getattr(a, "with").split() + [str(script)]
    elif powershell:
        cmd = ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script)]
    else:
        cmd = ["bash", str(script)]
    got = ""
    with subprocess.Popen(cmd, cwd=work, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as p:
        for line in p.stdout:  # shown as it comes, so that a run that is stopped says how far it got
            line = line.decode("utf-8", "replace").replace("\r", "")
            print(line, end="", flush=True)
            got += line
    outs = {int(m[1]): (m[2].rstrip("\n").split("\n"), int(m[3])) for m in re.finditer(r"@@begin (\d+)\n(.*?)@@end \1 (-?\d+)\n", got, re.S)}
    lines, moved = text.split("\n"), 0
    for i, b in enumerate(todo):
        at = f"line {b.first + 1}"
        if i not in outs:
            problem(a.document, f"{at}: the script did not get to this command or past it")
            continue
        out, status = [x.rstrip() for x in outs[i][0]], outs[i][1]
        out = [x for x in out if x]
        if status not in ((0, 3) if re.search(r"pounce|forensicat", b.text) else (0,)):
            problem(a.document, f"{at}: exit status {status}")
        until = re.fullmatch(r"until: (.*)", b.note or "")
        if until and not re.search(until[1], "\n".join(out)):
            problem(a.document, f"{at}: never printed {until[1]}")
        k = all_blocks.index(b) + 1
        shown = all_blocks[k] if k < len(all_blocks) and all_blocks[k].lang == "text" else None
        if not shown:
            if out:
                problem(a.document, f"{at}: prints what the guide does not show:\n" + "\n".join(out))
            continue
        want = [x.rstrip() for x in shown.lines if x.strip()]
        if a.update:
            lines[shown.first + 1 + moved : shown.last + moved] = out
            moved += len(out) - (shown.last - shown.first - 1)
        elif shown.note == "output: list":  # as many and such things as the computer has
            if not out or {kind_of(x) for x in out} - {kind_of(x) for x in want}:
                problem(a.document, f"{at}: prints no such list:\n" + "\n".join(out))
        elif shown.note == "output: shape":
            if [shape(x) for x in out] != [shape(x) for x in want]:
                problem(a.document, f"{at}: prints\n" + "\n".join(out) + "\nand the guide shows\n" + "\n".join(want))
        elif out != want:
            problem(a.document, f"{at}: prints\n" + "\n".join(out) + "\nand the guide shows\n" + "\n".join(want))
    if a.update:
        doc.write_text("\n".join(lines), encoding="utf-8", newline="\n")
    print(f"{len(todo)} commands of {a.document}")


# ---------------------------------------------------------------- the other documents

# Bash in which the blocks run. made_host makes a small copy of a computer to collect from, with a
# log large enough for a second part.
PRELUDE = r"""
set -euo pipefail
FORENSICAT=$PROGRAMS/forensicat
POUNCE=$PROGRAMS/pounce
made_host() {
  if [ "$1" = windows ]; then
    mkdir -p host/Windows/System32/winevt/Logs host/Windows/System32/config
    cp "$SAMPLES/samples/omerbenamram-evtx/security.evtx" host/Windows/System32/winevt/Logs/security.evtx
    head -c 3000000 /dev/urandom > host/Windows/System32/winevt/Logs/noise.evtx
  fi
  echo "$1" > host-is
}
pounce() {
  case "${1:-}" in
    status|verify|cleanup|send|targets) "$POUNCE" "$@" || test $? -eq 3; return ;;
  esac
  case " $* " in
    *" --out "*) ;;
    *) set -- "$@" --out collected ;;
  esac
  sleep 1.1  # a run is named by its second
  "$POUNCE" "$@" --source host --os "$(cat host-is)" --foreground || test $? -eq 3
}
pounce.exe() { pounce "$@"; }
forensicat() { "$FORENSICAT" "$@" || test $? -eq 3; }
"""


def entries(kind):
    for e in settings("commands.yaml"):
        if kind in e:
            for b in blocks((REPO / e["doc"]).read_text(encoding="utf-8")):
                if b.text.lstrip().startswith(e["starts"]):
                    yield e, b


def options(text):
    return set(re.findall(r"(?<![\w-])--[a-z][\w-]*", text))


def reference(a):
    programs, samples, work = Path(a.programs).resolve(), Path(a.samples).resolve(), Path(a.work).resolve()
    work.mkdir(parents=True)
    todo = [(e, b) for e, b in entries("run") if e["starts"].startswith(a.only or "")]
    for lock in sorted({"samples"} | {x for e, _ in todo for x in e["run"].get("samples", [])}):
        run(["bash", REPO / "scripts/fetch-samples.sh", samples / lock, REPO / f"tests/fixtures/{lock}.lock"])

    def one(i, e, b):
        r, at = e["run"], work / str(i)
        at.mkdir()
        text = b.text
        for old, new in r.get("replace", {}).items():
            if old not in text:
                return 1, f"the block has no {old}"
            text = text.replace(old, new)
        if r.get("python"):
            text = f"python3 -I - <<'EOF' | tee printed.txt\n{text}\nEOF"
        go = f"cd {REPO}\n" if r.get("repo") else ""
        script = "\n".join([PRELUDE, r.get("setup", ""), "set -x", go, text, r.get("then", "")])
        env = os.environ | {"PROGRAMS": str(programs), "SAMPLES": str(samples), "WORK": str(at)}
        p = subprocess.run(["bash", "-c", script], cwd=at, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        return p.returncode, p.stdout.decode("utf-8", "replace")

    left = [f"{e['doc']}: {e['starts']}" for e, _ in todo if e["run"].get("host") and not a.host]
    todo = [(e, b) for e, b in todo if a.host or not e["run"].get("host")]
    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        for (e, b), (status, out) in zip(todo, pool.map(lambda x: one(x[0], *x[1]), enumerate(todo))):
            print(f"---- {e['doc']}, line {b.first + 1}: exit status {status}\n{out[-3000:]}", flush=True)
            if status:
                problem(e["doc"], f"line {b.first + 1}: exit status {status}")
    print(f"{len(todo)} blocks run")
    for x in left:
        print(f"NOT RUN, it collects this computer (--host): {x}")
    if a.only:
        return
    for doc, program in (("docs/forensicat.md", "forensicat"), ("docs/pounce.md", "pounce")):
        text = subprocess.run([programs / program, "--help"], capture_output=True, text=True).stdout
        have, want = options((REPO / doc).read_text(encoding="utf-8")), options(text)
        if not want:
            problem(doc, f"{program} --help names no options")
        if want - have:
            problem(doc, f"does not have the options {sorted(want - have)} of {program} --help")
        print(f"{doc} has the {len(want)} options of {program} --help")
    for e, b in entries("not_run"):
        what = f"{e['doc']}, line {b.first + 1}: not run: {e['not_run']}"
        if "options" in e:
            tool = e["options"].split()
            if shutil.which(tool[0]):
                p = subprocess.run(tool, stdin=subprocess.DEVNULL, capture_output=True, text=True, env=os.environ | {"PAGER": "cat"})
                missing = options(b.text) - options(p.stdout + p.stderr)
                if missing:
                    problem(e["doc"], f"line {b.first + 1}: {e['options']} does not name {sorted(missing)}")
                what += f"; its options are in `{e['options']}`"
            else:
                what += f"; its options are not checked either, {tool[0]} is not here"
        print(what)


def reference_windows(a):
    work = Path(a.work).resolve()
    out = ["$ErrorActionPreference = 'Stop'", "$ProgressPreference = 'SilentlyContinue'"]
    todo = list(entries("windows"))
    for i, (e, b) in enumerate(todo):
        out += [f"Write-Output '@@begin {i}'", e["windows"].get("setup", ""), b.text, f"Write-Output '@@end {i}'"]
    script = work.parent / "reference.ps1"
    script.write_text("\n".join(out) + "\n", encoding="utf-8-sig", newline="\n")
    p = subprocess.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script)], cwd=work, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    got = p.stdout.decode("utf-8", "replace").replace("\r", "")
    print("\n".join(got.split("\n")[-200:]), flush=True)
    for i, (e, b) in enumerate(todo):
        m = re.search(rf"@@begin {i}\n(.*?)@@end {i}\n", got, re.S)
        if not m:
            problem(e["doc"], f"line {b.first + 1}: did not run to its end")
        elif e["windows"].get("prints", "") not in m[1]:
            problem(e["doc"], f"line {b.first + 1}: does not print {e['windows']['prints']}")
    print(f"{len(todo)} blocks run")


def main():
    for stream in sys.stdout, sys.stderr:
        stream.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="what", required=True)
    s = sub.add_parser("static")
    s.add_argument("--update", action="store_true")
    s.set_defaults(go=static)
    s = sub.add_parser("examples")
    s.add_argument("forensicat")
    s.add_argument("samples")
    s.add_argument("work")
    s.add_argument("--update", action="store_true")
    s.add_argument("--only")
    s.set_defaults(go=examples)
    s = sub.add_parser("guide")
    s.add_argument("document")
    s.add_argument("work")
    s.add_argument("--with")
    s.add_argument("--packages")
    s.add_argument("--update", action="store_true")
    s.set_defaults(go=guide)
    s = sub.add_parser("reference")
    s.add_argument("programs")
    s.add_argument("samples")
    s.add_argument("work")
    s.add_argument("--host", action="store_true")
    s.add_argument("--only")
    s.set_defaults(go=reference)
    s = sub.add_parser("reference-windows")
    s.add_argument("work")
    s.set_defaults(go=reference_windows)
    s = sub.add_parser("published")
    s.set_defaults(go=lambda a: sys.exit(not published()))
    a = ap.parse_args()
    a.go(a)
    if PROBLEMS:
        raise SystemExit(f"docs_check: {len(PROBLEMS)} problems")
    print(f"docs_check: {a.what} ok")


if __name__ == "__main__":
    main()
