#!/usr/bin/env python3
"""Builds and checks the wiki.

  scripts/wiki.py build [--open]   site in rust/target/wiki (needs mdbook, and npx + Chromium for pictures)
  scripts/wiki.py check            crates in map.md, traits in interfaces.md, headers, index, links
"""

import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
import webbrowser
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WIKI = ROOT / "docs" / "wiki"
TARGET = ROOT / "rust" / "target"
SITE = TARGET / "wiki"
STAGE = TARGET / "wiki-src"
PICTURES = TARGET / "wiki-pictures"
REPO = "https://github.com/audiochad/auth-chad/blob/main"
MERMAID_CLI = "@mermaid-js/mermaid-cli@12.2.0"
STAGED = ["docs", "spec", "THREATS.md"]
TITLE = "auth-chad"

BOOK = f"""[book]
title = "{TITLE}"
language = "en"
src = "."

[output.html]
default-theme = "light"
preferred-dark-theme = "navy"
additional-css = ["extra.css"]
no-section-label = true

[output.html.playground]
runnable = false

[output.html.search]
enable = true
"""

CSS = """img.picture { display: block; max-width: 100%; margin: 1em auto; background: #fff; padding: 12px; border-radius: 8px; }
blockquote { font-size: 0.95em; }
"""

LINK = re.compile(r"\]\(([^)#\s]+)(#[^)\s]*)?\)")
FENCE = re.compile(r"^```mermaid\n(.*?)^```\n", re.S | re.M)


def summary_pages():
    text = (WIKI / "SUMMARY.md").read_text()
    return {m.group(1) for m in LINK.finditer(text)}


def browser():
    for name in (os.environ.get("CHROMIUM"), "chromium", "google-chrome", "chromium-browser"):
        if name and shutil.which(name):
            return shutil.which(name)
    sys.exit("pictures need Chromium: set CHROMIUM")


def render(source, chrome):
    digest = hashlib.sha256(source.encode()).hexdigest()[:16]
    out = PICTURES / f"{digest}.svg"
    if not out.exists():
        PICTURES.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory() as tmp:
            src, cfg = Path(tmp, "in.mmd"), Path(tmp, "puppeteer.json")
            src.write_text(source)
            cfg.write_text(f'{{"executablePath": "{chrome}"}}')
            env = dict(os.environ, PUPPETEER_SKIP_DOWNLOAD="1")
            cmd = ["npx", "-y", MERMAID_CLI, "-q", "-i", str(src), "-o", str(out), "-b", "transparent", "-t", "neutral",
                   "-p", str(cfg)]
            done = subprocess.run(cmd, env=env, capture_output=True, text=True)
            if done.returncode != 0:
                sys.exit(f"mermaid failed for:\n{source}\n{done.stderr[-2000:]}")
    return digest


def stage_page(path, rendered, pages, chrome):
    rel = path.relative_to(STAGE)
    up = "../" * (len(rel.parts) - 1)
    text = path.read_text()

    def picture(m):
        digest = render(m.group(1), chrome)
        shutil.copy(PICTURES / f"{digest}.svg", STAGE / "pictures" / f"{digest}.svg")
        rendered.add(digest)
        return (f'<img class="picture" src="{up}pictures/{digest}.svg" alt="diagram">\n\n'
                f"<details><summary>The picture as text</summary>\n\n```text\n{m.group(1)}```\n\n</details>\n")

    def link(m):
        target, anchor = m.group(1), m.group(2) or ""
        if "://" in target or target.startswith("mailto:"):
            return m.group(0)
        resolved = os.path.normpath(os.path.join(os.path.dirname(str(rel)), target))
        if resolved in pages:
            return m.group(0)
        return f"]({REPO}/{resolved}{anchor})"

    text = FENCE.sub(picture, text)
    path.write_text(LINK.sub(link, text))


def build(open_it):
    if not shutil.which("mdbook"):
        sys.exit("needs mdbook 0.5.4: cargo install --locked mdbook@0.5.4")
    shutil.rmtree(STAGE, ignore_errors=True)
    STAGE.mkdir(parents=True)
    for name in STAGED:
        src = ROOT / name
        (shutil.copytree if src.is_dir() else shutil.copy)(src, STAGE / name)
    shutil.copy(WIKI / "SUMMARY.md", STAGE / "SUMMARY.md")
    (STAGE / "book.toml").write_text(BOOK)
    (STAGE / "extra.css").write_text(CSS)
    (STAGE / "pictures").mkdir()
    pages, rendered, chrome = summary_pages(), set(), None
    for path in sorted(STAGE.rglob("*.md")):
        if path.name != "SUMMARY.md":
            if chrome is None and "```mermaid" in path.read_text():
                chrome = browser()
            stage_page(path, rendered, pages, chrome)
    shutil.rmtree(SITE, ignore_errors=True)
    subprocess.run(["mdbook", "build", str(STAGE), "-d", str(SITE)], check=True)
    print(f"{SITE / 'index.html'} ({len(rendered)} pictures)")
    if open_it:
        webbrowser.open((SITE / "index.html").as_uri())


def crates():
    for toml in sorted((ROOT / "rust").rglob("Cargo.toml")):
        if "target" in toml.parts:
            continue
        m = re.search(r'^\[package\][^\[]*?^name\s*=\s*"([^"]+)"', toml.read_text(), re.M | re.S)
        if m:
            yield m.group(1)


def traits():
    for rs in sorted((ROOT / "rust").rglob("*.rs")):
        if "target" in rs.parts or "tests" in rs.parts or "examples" in rs.parts:
            continue
        yield from re.findall(r"^pub trait (\w+)", rs.read_text(), re.M)


def check():
    errors = []
    read = lambda name: (WIKI / name).read_text()
    for crate in crates():
        if f"`{crate}`" not in read("map.md"):
            errors.append(f"map.md: crate `{crate}` is missing")
    for trait in sorted(set(traits())):
        if f"`{trait}`" not in read("interfaces.md"):
            errors.append(f"interfaces.md: trait `{trait}` is missing")
    pages = summary_pages()
    index = read("INDEX.md")
    recipes_lib = (ROOT / "rust" / "recipes" / "src" / "lib.rs").read_text()
    for page in sorted(WIKI.glob("*.md")):
        if page.name in ("SUMMARY.md", "INDEX.md"):
            continue
        text = page.read_text()
        rel = f"docs/wiki/{page.name}"
        if not text.split("\n", 3)[2].startswith("> **Summary:**"):
            errors.append(f"{rel}: the header must start with '> **Summary:**' on line 3")
        for part in ("## In plain words", "## For developers"):
            if part not in text:
                errors.append(f"{rel}: '{part}' is missing")
        if f"({page.name})" not in index:
            errors.append(f"INDEX.md: {page.name} is missing")
        if rel not in pages:
            errors.append(f"SUMMARY.md: {rel} is missing")
        if "```rust" in text and f'"../../../docs/wiki/{page.name}"' not in recipes_lib:
            errors.append(f"rust/recipes/src/lib.rs: {rel} has Rust code but is not compiled")
    sources = [ROOT / "README.md", ROOT / "AGENTS.md", ROOT / "THREATS.md"]
    for folder in ("docs", "spec", "skills"):
        sources += sorted((ROOT / folder).rglob("*.md"))
    for src in sources:
        for m in LINK.finditer(src.read_text()):
            target = m.group(1)
            if "://" in target or target.startswith("mailto:") or src.name == "SUMMARY.md" or "{" in target:
                continue
            if not (src.parent / target).exists():
                errors.append(f"{src.relative_to(ROOT)}: broken link {target}")
    for e in errors:
        print(e)
    sys.exit(1 if errors else 0)


if __name__ == "__main__":
    args = sys.argv[1:]
    if args[:1] == ["build"]:
        build("--open" in args)
    elif args[:1] == ["check"]:
        check()
    else:
        sys.exit(__doc__)
