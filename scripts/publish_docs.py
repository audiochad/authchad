"""Build main at / and one snapshot per minor release at /<tag>/."""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
APP = ROOT / "docs"
STAGED = ["docs", "spec", "THREATS.md"]
RELEASE = re.compile(r"^v(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?$")


def git(*args):
    return subprocess.run(["git", "-C", str(ROOT), *args], check=True, capture_output=True, text=True).stdout


def order(tag):
    major, minor, patch, pre = RELEASE.match(tag).groups()
    ids = tuple((0, int(p), "") if p.isdigit() else (1, 0, p) for p in pre.split(".")) if pre else ()
    return (int(major), int(minor), int(patch), 0 if pre else 1, ids)


def releases():
    """The tags to publish, newest first, and the one for /."""
    tags = [t for t in git("tag", "--list", "v*").split() if RELEASE.match(t)]
    tags = [t for t in tags if git("ls-tree", "--name-only", t, "docs/wiki/SUMMARY.md", "docs/guide/index.md").strip()]
    if not tags:
        sys.exit("no release tag has documentation")
    kept = {}
    for tag in tags:
        minor = order(tag)[:2]
        if minor not in kept or order(tag) > order(kept[minor]):
            kept[minor] = tag
    kept = sorted(kept.values(), key=order, reverse=True)
    stable = [t for t in kept if "-" not in t]
    return kept, (stable or kept)[0]


def export(tag, into):
    into.mkdir(parents=True)
    paths = [p for p in STAGED if subprocess.run(["git", "-C", str(ROOT), "cat-file", "-e", f"{tag}:{p}"],
                                                  capture_output=True).returncode == 0]
    archive = subprocess.run(["git", "-C", str(ROOT), "archive", tag, *paths], check=True, capture_output=True).stdout
    subprocess.run(["tar", "-x", "-C", str(into)], input=archive, check=True)



def build():
    kept, newest = releases()
    versions = [{"version": "main", "path": "/", "prerelease": False}]
    versions += [{"version": tag, "path": f"/{tag}/", "prerelease": "-" in tag} for tag in kept]
    output = APP / "release"
    shutil.rmtree(output, ignore_errors=True)
    site = dict(DOCS_VERSIONS=json.dumps(versions), DOCS_SITE="https://authchad.com")
    # main builds from the checkout, without DOCS_REF, so its links are checked.
    run(dict(os.environ, DOCS_BASE="/", DOCS_ROOT=str(ROOT), **site), output)
    with tempfile.TemporaryDirectory() as work:
        for tag in kept:
            src = Path(work) / tag
            export(tag, src)
            run(dict(os.environ, DOCS_BASE=f"/{tag}/", DOCS_ROOT=str(src), DOCS_REF=tag, **site), output / tag)
    (output / "versions.json").write_text(json.dumps(dict(newest=newest, versions=versions)))


def run(env, into):
    subprocess.run(["bun", "run", "build"], cwd=APP, env=env, check=True)
    shutil.copytree(APP / "dist", into)


if __name__ == "__main__":
    build()
