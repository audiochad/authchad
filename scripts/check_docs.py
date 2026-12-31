import os
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
GUIDE = ROOT / 'docs/guide'
THEME = 'docs/src/brand'
DESIGN = os.environ.get("DESIGN_SOURCE")
VENDORED = ["tokens.css", "assets/geist-pixel.woff2", "assets/geist-mono.woff2", "assets/font-license.txt"]

def design_drift():
    """With DESIGN_SOURCE, the folder of the design files: they are the same as the copies here."""
    if not DESIGN:
        return []
    return [f"{THEME}/{name}: differs from $DESIGN_SOURCE/{name}: copy it again" for name in VENDORED
            if Path(DESIGN, name).read_bytes() != (ROOT / THEME / name).read_bytes()]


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
    errors = design_drift()
    map_md = (GUIDE / "map.md").read_text()
    interfaces_md = (GUIDE / "interfaces.md").read_text()
    for crate in crates():
        if f"`{crate}`" not in map_md:
            errors.append(f"map.md: crate `{crate}` is missing")
    for trait in sorted(set(traits())):
        if f"`{trait}`" not in interfaces_md:
            errors.append(f"interfaces.md: trait `{trait}` is missing")

    recipes = (ROOT / "rust/recipes/src/lib.rs").read_text()
    for page in [*GUIDE.glob("*.md"), *(ROOT / "docs/recipes").glob("*.md"), ROOT / "docs/loco.md"]:
        if "```rust" in page.read_text() and str(page.relative_to(ROOT)) not in recipes:
            errors.append(f"{page}: include Rust examples in rust/recipes")
    for page in [ROOT / "README.md", ROOT / "AGENTS.md", *(ROOT / "skills").rglob("*.md")]:
        for link in re.findall(r"\]\(([^)# ]+)", page.read_text()):
            if "://" not in link and not link.startswith(("mailto:", "/")) and not (page.parent / link).exists():
                errors.append(f"{page}: missing {link}")
    if errors:
        raise SystemExit("\n".join(errors))


if __name__ == "__main__":
    check()
