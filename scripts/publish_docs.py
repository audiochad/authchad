"""Build the newest stable release at / and one snapshot per minor release."""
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
    versions = [{"version": tag, "path": "/" if tag == newest else f"/{tag}/",
                 "prerelease": "-" in tag} for tag in kept]
    output = APP / "release"
    shutil.rmtree(output, ignore_errors=True)
    with tempfile.TemporaryDirectory() as work:
        builds = [(newest, "/")] + [(tag, f"/{tag}/") for tag in kept]
        for tag, base in builds:
            src = Path(work) / tag
            if not src.exists():
                export(tag, src)
            env = dict(os.environ, DOCS_BASE=base, DOCS_ROOT=str(src), DOCS_REF=tag,
                       DOCS_VERSIONS=json.dumps(versions), DOCS_SITE="https://docs.authchad.com")
            subprocess.run(["bun", "run", "build"], cwd=APP, env=env, check=True)
            shutil.copytree(APP / "dist", output if base == "/" else output / tag)
    (output / "versions.json").write_text(json.dumps(dict(newest=newest, versions=versions)))


if __name__ == "__main__":
    build()
