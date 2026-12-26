#!/usr/bin/env python3
"""Checks that a change updates the docs that it affects, or says why not.

  scripts/docs_gate.py [BASE [HEAD]]

BASE defaults to origin/main and HEAD to HEAD. The change is the diff from their merge base to HEAD. Each rule below
maps code paths to the docs that the code usually needs. For each rule that the change hits, each expected doc must
change too, or a commit message in the range or the pull request body (env PR_BODY) must give a reason:

  Docs-skip: <doc or rule>: <reason>
  Docs-skip: all: <reason>

Exit 0: every expected doc changed or has a reason. Exit 1: a doc is missing. Exit 2: wrong use, or git failed.
"""

import os
import re
import subprocess
import sys
from functools import cache
from typing import NamedTuple


class Rule(NamedTuple):
    name: str
    paths: tuple[str, ...]  # globs: * stays in one folder, ** crosses folders, {a,b} is either
    docs: tuple[str, ...]  # a path, or a folder that ends in /; "a | b" accepts a change to either
    added: bool = False  # only files that the change adds
    lines: str = ""  # only when an added or removed line of the files matches this regex


# The guide rule of AGENTS.md: a change to a concept, a table, a flow, an interface or a crate updates its guide page,
# and a change of behavior updates spec/.
RULES = (
    Rule("flow-rules", ("rust/flows/*/src/**",), ("spec/",)),
    Rule("new-flow", ("rust/flows/*/src/**",), ("docs/guide/flows.md",), added=True),
    # The public functions and types of a flow, and the core types that flows take and return.
    Rule("flow-api", ("rust/flows/*/src/**",
                     "rust/formats/core/src/{proof,method,ceremony,owner,carry,device_code}.rs"),
         ("docs/guide/flows.md | docs/guide/concepts.md",), lines=r"^\s*pub (fn|struct|enum|const)\b"),
    Rule("limits-and-refusals", ("rust/formats/core/src/{config,policy,error}.rs", "rust/adapters/axum/src/error.rs"),
         ("spec/",)),
    Rule("tables", ("rust/formats/core/src/{rows,row}.rs", "schema/**"), ("docs/guide/data.md",)),
    Rule("storage", ("rust/formats/core/src/{schema,sql,store}.rs", "schema/**"), ("spec/10-storage.md",)),
    Rule("routes", ("rust/adapters/axum/src/**",), ("docs/guide/flows.md | docs/recipes/",), lines=r"\.route\("),
    Rule("interfaces", ("rust/**.rs",), ("docs/guide/interfaces.md",),
         lines=r"^\s*pub trait \w|impl\b.*\bFromRequestParts\b"),
    Rule("new-crate", ("rust/**/Cargo.toml",), ("docs/guide/map.md",), added=True),
    Rule("js-client", ("js/client/src/**", "rust/adapters/axum/js/auth-chad.js"), ("docs/guide/js-client.md",)),
    Rule("python-client", ("python/client/src/**",), ("python/client/README.md | docs/recipes/devices.md",)),
    Rule("loco", ("rust/loco/adapter/src/**",), ("docs/loco.md",)),
)

# Tests and fixtures need no docs, also inside the folders above.
IGNORE = ("**/tests/**", "**/tests.rs", "**/test/**", "**/e2e/**", "rust/flow-tests/**", "rust/testing/**")

SKIP = re.compile(r"^[ \t>*-]*Docs-skip:[ \t]*([^:\n]*?)[ \t]*:[ \t]*(\S[^\n]*?)[ \t]*$", re.M | re.I)


@cache
def glob_regex(glob):
    out, i = "", 0
    while i < len(glob):
        if glob.startswith("**/", i):
            out, i = out + "(?:.*/)?", i + 3
        elif glob.startswith("**", i):
            out, i = out + ".*", i + 2
        elif glob[i] == "*":
            out, i = out + "[^/]*", i + 1
        elif glob[i] == "{":
            end = glob.index("}", i)
            out, i = out + "(?:" + "|".join(map(re.escape, glob[i + 1:end].split(","))) + ")", end + 1
        else:
            out, i = out + re.escape(glob[i]), i + 1
    return re.compile(out + r"\Z")


def matches(path, globs):
    return any(glob_regex(g).match(path) for g in globs)


def parse_reasons(text):
    """The Docs-skip lines of commit messages or a pull request body: {key: reason}."""
    return {norm(key): reason for key, reason in SKIP.findall(text.replace("\r", ""))}


def norm(key):
    return key.strip().strip("`").rstrip("/").lower()


def changed(entry, files):
    """The files that satisfy one expected doc, such as "spec/" or "docs/guide/flows.md | docs/recipes/"."""
    options = [o.strip() for o in entry.split("|")]
    return [f for f in files if any(f == o or (o.endswith("/") and f.startswith(o)) for o in options)]


def reason_for(rule, entry, reasons):
    keys = ["all", rule.name] + [o.strip() for o in entry.split("|")] + [entry]
    return next((reasons[norm(k)] for k in keys if norm(k) in reasons), None)


def evaluate(changes, reasons, diff_lines, rules=RULES):
    """changes: {path: git status letter}. diff_lines(files) gives the added and removed lines of those files.
    Returns [(rule, trigger files, [(doc, changed files, reason)])] for each rule that the change hits."""
    code = {p: s for p, s in changes.items() if not matches(p, IGNORE)}
    results = []
    for rule in rules:
        hit = sorted(p for p, s in code.items() if matches(p, rule.paths) and (s == "A" or not rule.added))
        if hit and rule.lines:
            hit = hit if any(re.search(rule.lines, line) for line in diff_lines(hit)) else []
        if hit:
            results.append((rule, hit, [(d, changed(d, changes), reason_for(rule, d, reasons)) for d in rule.docs]))
    return results


def report(results):
    """Prints the gauge and the result. Returns the number of missing docs."""
    if not results:
        print("docs gate: the change hits no rule; it needs no docs.")
        return 0
    missing = []
    for rule, hit, docs in results:
        more = f" and {len(hit) - 2} more" if len(hit) > 2 else ""
        print(f"rule {rule.name}: {', '.join(hit[:2])}{more}")
        for doc, files, reason in docs:
            if files:
                print(f"  ok       {doc}  (changed: {', '.join(files[:2])})")
            elif reason:
                print(f"  skipped  {doc}  (reason: {reason})")
            else:
                print(f"  MISSING  {doc}")
                missing.append((rule, doc))
    if missing:
        print(f"\ndocs gate: {len(missing)} expected doc(s) did not change. Update each one if the change makes it")
        print("wrong or incomplete. Otherwise add a line to a commit message or the pull request body:")
        for rule, doc in missing:
            print(f"  Docs-skip: {doc.split(' | ')[0]}: <why the doc stays right>")
        print("Use the rule name in place of the doc to cover the whole rule, or 'all' to cover every rule.")
    else:
        print("\ndocs gate: ok")
    return len(missing)


def git(*args):
    done = subprocess.run(["git", *args], capture_output=True, text=True)
    if done.returncode != 0:
        error = (done.stderr.strip().splitlines() or ["no output"])[0]
        print(f"docs gate: git {' '.join(args)} failed: {error}", file=sys.stderr)
        sys.exit(2)
    return done.stdout


def main(argv):
    if len(argv) > 2 or any(a.startswith("-") for a in argv):
        print(__doc__, file=sys.stderr)
        return 2
    base, head = (argv + ["origin/main", "HEAD"][len(argv):])[:2]
    changes = {}
    for line in git("diff", "--name-status", "-M", f"{base}...{head}").splitlines():
        status, *paths = line.split("\t")
        changes[paths[-1]] = status[0]
        if status[0] == "R":
            changes[paths[0]] = "D"
    text = git("log", "--format=%B", f"{base}..{head}") + "\n" + os.environ.get("PR_BODY", "")

    def diff_lines(files):
        out = git("diff", "-U0", f"{base}...{head}", "--", *files)
        return [l[1:] for l in out.splitlines() if l[:1] in "+-" and not l.startswith(("+++", "---"))]

    print(f"docs gate: {len(changes)} changed file(s) in {base}...{head}")
    return 1 if report(evaluate(changes, parse_reasons(text), diff_lines)) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
