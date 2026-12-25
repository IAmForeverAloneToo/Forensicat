#!/usr/bin/env python3
"""Write THIRD-PARTY-LICENSES.txt for a release of forensicat or pounce.

Usage: python3 -I tools/third_party_licenses.py <cargo-metadata.json> <target triple> <out.txt>

The metadata is `cargo metadata --format-version 1 --locked --filter-platform <target triple>`,
for pounce with `--manifest-path crates/pounce/Cargo.toml`: the package it was made for is the
program. Every crate reachable from the program by
normal (non-dev, non-build) dependencies is listed with its version, source,
license expression and the license, copying, notice and copyright files it
ships, verbatim. A crate from a git checkout that ships none in its own
directory gets the files at the root of its repository checkout. A crate that
ships no license file at all is listed with its authors and license
expression, and the standard text of each license it names is included once
at the end, taken verbatim from another crate in the list; the run fails if
no such text is available, or if any crate's license expression names a
license outside the permissive set below.

Tables in Forensicat's own source that come from other projects, and the C library a static
Linux program links, follow the crates (MATERIAL below, from docs/licensing.md), with the
texts in LICENSES/.
"""
import json
import os
import re
import sys

# Crates that compile C source they bundle into the program: the C code's own notice,
# copied verbatim from the source file (the crate's license file covers only the
# Rust crate). SQLite is in the public domain (https://www.sqlite.org/copyright.html);
# its amalgamation carries the author's disclaimer in place of a license.
BUNDLED_C = {"libsqlite3-sys": "sqlite3/sqlite3.c"}
# Crates that compile bundled C whose license files sit in the bundled tree rather
# than at the crate root: copied verbatim. liblzma is 0BSD (xz/COPYING says so);
# zstd's BSD text is zstd/LICENSE (zstd is dual BSD-3-Clause or GPLv2; the crate
# declares the BSD side). mimalloc is MIT.
BUNDLED_C_FILES = {"liblzma-sys": ["xz/COPYING", "xz/COPYING.0BSD"], "zstd-sys": ["zstd/LICENSE"],
                   "libmimalloc-sys": ["mimalloc/LICENSE"]}

# What is no crate: in which program (or for which target), what, from where, terms, text in LICENSES/.
# docs/licensing.md lists the same parts and why they fit AGPL-3.0-only.
MATERIAL = [
    ("forensicat", "Shell folder and known folder names (src/registry/artifacts/folders.rs)",
     "winshl-kb by Joachim Metz, https://github.com/libyal/winshl-kb", "Apache-2.0", "Apache-2.0.txt"),
    ("forensicat", "Source names, time descriptions and message forms (src/export/row.rs)",
     "Plaso by the Plaso authors, https://github.com/log2timeline/plaso", "Apache-2.0", "Apache-2.0.txt"),
    ("forensicat", "Sigma log source, event ID and field name tables (src/sigma/logsource.rs, src/sigma/rule.rs)",
     "pySigma, pySigma-pipeline-windows and pySigma-pipeline-sysmon by Thomas Patzke, frack113 and\n"
     "        contributors, https://github.com/SigmaHQ",
     "GPL-3.0-only (published under LGPL-2.1-only; section 3 of that license allows this)", "GPL-3.0-only.txt"),
    ("forensicat", "System call names and numbers (src/linux/syscalls.tsv)",
     "audit by Red Hat and Steve Grubb, https://github.com/linux-audit/audit-userspace",
     "GPL-3.0-only (published under LGPL-2.1-or-later; section 3 of LGPL-2.1 allows this)", "GPL-3.0-only.txt"),
    ("forensicat", "The layouts and the order of recovery of ESE's transaction logs (src/ese_log)",
     "Extensible-Storage-Engine by Microsoft, https://github.com/microsoft/Extensible-Storage-Engine",
     "MIT", "MIT-ESE.txt"),
    ("pounce", "Some collection paths (the targets in crates/pounce/targets/windows.yaml whose upstream names KapeFiles)",
     "KapeFiles by Eric Zimmerman and contributors, https://github.com/EricZimmerman/KapeFiles",
     "MIT", "MIT-KapeFiles.txt"),
    ("pounce", "Some collection paths (the targets in crates/pounce/targets/linux.yaml whose upstream names UAC)",
     "UAC (Unix-like Artifacts Collector) by Thiago Canozzo Lahr and contributors, https://github.com/tclahr/uac",
     "Apache-2.0", "Apache-2.0.txt"),
    ("linux-musl", "The C library, linked statically (musl 1.2.5, as Rust ships it for this target)",
     "musl by Rich Felker and contributors, https://musl.libc.org", "MIT", "MIT-musl.txt"),
]

# LICENSE*, COPYING*, ... and also <name>-LICENSE (yaml-rust2 ships MIT-LICENSE and Apache-LICENSE)
LICENSE_FILE = re.compile(r"^(licen[cs]e|copying|notice|copyright|unlicense)|^[A-Za-z0-9.]+-licen[cs]e(\.[a-z]+)?$", re.I)
PERMISSIVE = {"MIT", "Apache-2.0", "Unlicense", "BSD-2-Clause", "BSD-3-Clause", "Zlib", "BSL-1.0",
              "CC0-1.0", "MIT-0", "Unicode-3.0", "LLVM-exception", "0BSD", "ISC",
              "CDLA-Permissive-2.0"}  # for data: docs/licensing.md


def license_files(d):
    out = []
    for name in sorted(os.listdir(d)):
        p = os.path.join(d, name)
        if LICENSE_FILE.match(name) and os.path.isfile(p):
            out.append(p)
    return out


def git_root(d):
    """Root of a cargo git checkout (the directory that holds .git or .cargo-ok)."""
    cur = d
    while True:
        if os.path.exists(os.path.join(cur, ".git")) or os.path.exists(os.path.join(cur, ".cargo-ok")):
            return cur
        up = os.path.dirname(cur)
        if up == cur:
            return None
        cur = up


def bundled_notice(path, problems, p):
    """The version line and the first disclaimer comment of a bundled C amalgamation, verbatim."""
    try:
        lines = open(path, encoding="utf-8", errors="replace").read().split("\n")
    except OSError as e:
        problems.append(f"{p['name']} {p['version']}: cannot read bundled source {path}: {e}")
        return ""
    head = next((i for i, x in enumerate(lines[:20]) if "amalgamation of many separate C source files" in x), None)
    start = next((i for i, x in enumerate(lines) if "The author disclaims copyright" in x), None)
    if head is None or start is None:
        problems.append(f"{p['name']} {p['version']}: no notice found in bundled source {path}")
        return ""
    end = next(i for i in range(start, len(lines)) if lines[i].startswith("****"))
    ver = re.search(r"version (\d+\.\d+\.\d+)", " ".join(lines[head:head + 3]))
    rel = os.path.relpath(path, os.path.dirname(os.path.dirname(path)))
    return (f"\n----- bundled C source {rel}: SQLite {ver.group(1) if ver else '(version not found)'}, "
            "compiled into the program; its notice, verbatim -----\n\n" + "\n".join(lines[start - 2:end]).rstrip() + "\n")


def ids(expr):
    return set(re.findall(r"[A-Za-z0-9.\-]+", (expr or "").replace("/", " OR "))) - {"OR", "AND", "WITH"}


def allowed(expr):
    """Whether an SPDX expression can be met with permissive licenses alone: of `A OR B` one is enough."""
    words = re.findall(r"[()]|[A-Za-z0-9.\-]+", (expr or "").replace("/", " OR "))
    known = {"OR": "or", "AND": "and", "WITH": "and", "(": "(", ")": ")"}
    return bool(words) and eval(" ".join(known.get(w) or str(w in PERMISSIVE) for w in words), {})


def main():
    meta = json.load(open(sys.argv[1], encoding="utf-8"))
    pk = {p["id"]: p for p in meta["packages"]}
    nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
    root = meta["resolve"]["root"]
    triple = sys.argv[2]
    crate = pk[root]["name"]
    program = crate + (".exe" if "windows" in triple else "")
    material_here = [m[1:] for m in MATERIAL if m[0] == crate or triple.endswith(m[0])]
    seen, stack = set(), [root]
    while stack:
        i = stack.pop()
        if i in seen:
            continue
        seen.add(i)
        for d in nodes[i]["deps"]:
            if any(k["kind"] is None for k in d["dep_kinds"]):
                stack.append(d["pkg"])
    seen.discard(root)
    # the workspace's own crates (forensicat-core) are Forensicat's own, not third-party
    seen -= set(meta.get("workspace_members", []))
    crates = sorted((pk[i] for i in seen), key=lambda p: (p["name"], p["version"]))

    problems, sections, missing = [], [], []
    texts = {}  # license id -> (crate, path) of a verbatim standard text
    for p in crates:
        expr = p["license"] or ""
        bad = ids(expr) - PERMISSIVE
        if not allowed(expr):
            problems.append(f"{p['name']} {p['version']}: license {expr!r} not in the permissive set ({sorted(bad)})")
        d = os.path.dirname(p["manifest_path"])
        files = license_files(d)
        if p.get("license_file"):
            lf = os.path.join(d, p["license_file"])
            if lf not in files:
                files.append(lf)
        where = "crate"
        if not files and (p["source"] or "").startswith("git+"):
            r = git_root(d)
            if r and r != d:
                files = license_files(r)
                where = "repository root of the git checkout"
        for f in files:
            n = os.path.basename(f).upper()
            if "APACHE" in n and "LLVM" not in n and "A2LLVM" not in n:
                texts.setdefault("Apache-2.0", (p, f))
            elif re.search(r"MIT(?!0)", n) and "MIT0" not in n:
                texts.setdefault("MIT", (p, f))
        src = p["source"] or "local"
        head = f"{p['name']} {p['version']}\n  source: {src}\n  license: {expr}\n"
        if p.get("authors"):
            head += "  authors: " + "; ".join(p["authors"]) + "\n"
        if p.get("repository"):
            head += f"  repository: {p['repository']}\n"
        if files:
            body = "".join(
                f"\n----- {os.path.basename(f)} ({where}) -----\n\n"
                + open(f, encoding="utf-8", errors="replace").read().rstrip() + "\n"
                for f in files)
        else:
            missing.append(p)
            body = ("\n  This crate ships no license file. It is licensed under the license(s) named above;\n"
                    "  their standard texts are reproduced in STANDARD LICENSE TEXTS at the end of this file.\n")
        for rel in BUNDLED_C_FILES.get(p["name"], []):
            f = os.path.join(d, rel)
            try:
                text = open(f, encoding="utf-8", errors="replace").read().rstrip()
            except OSError as e:
                problems.append(f"{p['name']} {p['version']}: cannot read bundled license {rel}: {e}")
                continue
            body += f"\n----- bundled C source license {rel}, compiled into the program; verbatim -----\n\n{text}\n"
        if p["name"] in BUNDLED_C:
            body += bundled_notice(os.path.join(d, BUNDLED_C[p["name"]]), problems, p)
        sections.append(head + body)

    std = []
    for p in missing:
        # an OR expression needs one of its licenses; take every one we have, require at least one
        have = [x for x in sorted(ids(p["license"])) if x in texts]
        if not have:
            problems.append(f"{p['name']} {p['version']}: no license file and no standard text for {p['license']!r}")
    for lid in sorted({x for p in missing for x in ids(p["license"]) if x in texts}):
        src_p, f = texts[lid]
        std.append(f"===== {lid} (verbatim from {src_p['name']} {src_p['version']}, {os.path.basename(f)}) =====\n\n"
                   + open(f, encoding="utf-8", errors="replace").read().rstrip() + "\n")

    material = f"MATERIAL IN {program} FROM OTHER PROJECTS THAT IS NOT A CRATE\n"
    for what, source, terms, _ in material_here:
        material += f"\n{what}\n  source: {source}\n  license: {terms}\n"
    for name in sorted({m[3] for m in material_here}):
        f = os.path.join(meta["workspace_root"], "LICENSES", name)
        try:
            material += f"\n===== {name[:-4]} =====\n\n" + open(f, encoding="utf-8").read().rstrip() + "\n"
        except OSError as e:
            problems.append(f"cannot read {f}: {e}")

    if problems:
        for x in problems:
            print("third_party_licenses: " + x, file=sys.stderr)
        sys.exit(1)

    rule = "\n" + "=" * 78 + "\n\n"
    out = (f"THIRD-PARTY SOFTWARE IN {program} ({triple})\n\n"
           f"{program} statically links the {len(crates)} Rust crates below (every crate reachable from {crate}\n"
           f"by normal dependencies for {triple}, from Cargo.lock), and the Rust standard\n"
           "library (MIT OR Apache-2.0, https://github.com/rust-lang/rust). Each entry gives the crate's\n"
           "license expression and the license, notice and copyright files it ships, verbatim.\n"
           "What was taken from other projects follows the crates. Forensicat itself is AGPL-3.0-only: see LICENSE.\n"
           "Generated by tools/third_party_licenses.py.\n"
           + rule + rule.join(sections + [material])
           + (rule + "STANDARD LICENSE TEXTS\n\n" + "\n".join(std) if std else ""))
    with open(sys.argv[3], "w", encoding="utf-8", newline="\n") as fh:
        fh.write(out)
    print(f"third_party_licenses: {len(crates)} crates, {len(missing)} without a license file "
          f"({', '.join(p['name'] + ' ' + p['version'] for p in missing) or 'none'}), "
          f"{len(material_here)} parts from other projects, {len(out)} bytes")


if __name__ == "__main__":
    main()
