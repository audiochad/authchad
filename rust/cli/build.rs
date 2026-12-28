use std::fmt::Write as _;
use std::io::Write as _;
use std::path::{Path, PathBuf};

fn markdown(dir: &Path, skip: &str) -> std::io::Result<Vec<PathBuf>> {
    let mut found: Vec<PathBuf> = std::fs::read_dir(dir)?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e == "md") && p.file_stem().is_some_and(|s| s != skip))
        .collect();
    found.sort();
    Ok(found)
}

fn stem(path: &Path) -> String {
    path.file_stem().map_or_else(String::new, |s| s.to_string_lossy().into_owned())
}

fn files(dir: &Path, out: &mut Vec<PathBuf>) -> std::io::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() { files(&path, out)? } else { out.push(path) }
    }
    Ok(())
}

fn main() -> std::io::Result<()> {
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").map_err(std::io::Error::other)?);
    let root = manifest.join("../..").canonicalize()?;
    let docs = root.join("docs");
    let site = docs.join("dist");
    let mut pages = Vec::new();
    for path in markdown(&docs.join("guide"), "")? {
        let name = stem(&path);
        // Keep "recovery" for the original recipe.
        pages.push((if name == "recovery" { "lost-devices".into() } else { name }, path));
    }
    for path in markdown(&docs.join("recipes"), "README")?.into_iter().chain([docs.join("loco.md")]) {
        pages.push((stem(&path), path));
    }
    pages.push(("decisions".into(), docs.join("decisions/README.md")));
    for path in markdown(&docs.join("decisions"), "README")? {
        pages.push((stem(&path), path));
    }
    for path in markdown(&root.join("spec"), "")? {
        let name = stem(&path);
        pages.push((if name == "README" { "spec".into() } else { name }, path));
    }
    pages.push(("threats".into(), root.join("THREATS.md")));
    let mut code = String::from("pub const PAGES: &[(&str, &str)] = &[\n");
    for (name, path) in &pages {
        writeln!(code, "    ({name:?}, include_str!({:?})),", path.display()).map_err(std::io::Error::other)?;
    }
    code.push_str("];\npub const SITE: &[(&str, &[u8])] = &[\n");
    let mut built = Vec::new();
    if site.join("index.html").exists() {
        files(&site, &mut built)?;
        built.sort();
    }
    for path in &built {
        let rel = path.strip_prefix(&site).map_err(std::io::Error::other)?;
        writeln!(code, "    ({:?}, include_bytes!({:?})),", rel.to_string_lossy().replace('\\', "/"), path.display())
            .map_err(std::io::Error::other)?;
    }
    code.push_str("];\n");
    let out = PathBuf::from(std::env::var("OUT_DIR").map_err(std::io::Error::other)?).join("docs.rs");
    std::fs::write(out, code)?;
    let mut stdout = std::io::stdout();
    for dir in [
        docs.clone(),
        docs.join("guide"),
        docs.join("recipes"),
        docs.join("decisions"),
        root.join("spec"),
        root.join("THREATS.md"),
    ] {
        writeln!(stdout, "cargo::rerun-if-changed={}", dir.display())?;
    }
    if site.exists() {
        writeln!(stdout, "cargo::rerun-if-changed={}", site.display())?;
    }
    Ok(())
}
