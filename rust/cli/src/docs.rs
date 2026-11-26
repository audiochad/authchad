use std::fmt::Write as _;
use std::path::PathBuf;

include!(concat!(env!("OUT_DIR"), "/docs.rs"));

fn summary(text: &str) -> &str {
    let line = text.lines().find_map(|l| l.strip_prefix("> **Summary:** "));
    line.or_else(|| text.lines().find_map(|l| l.strip_prefix("# "))).map_or("", |s| s.trim_end_matches('\\'))
}

pub fn list() -> String {
    let mut out =
        String::from("auth-chad docs <page>    print a page\nauth-chad docs --open    open the wiki in a browser\n\n");
    for (name, text) in PAGES {
        writeln!(out, "{name:<26} {}", summary(text)).ok();
    }
    out
}

pub fn page(name: &str) -> Result<String, String> {
    PAGES
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, text)| (*text).to_owned())
        .ok_or_else(|| format!("no page {name}: `auth-chad docs` lists them"))
}

pub fn open() -> Result<String, String> {
    if SITE.is_empty() {
        return Err("this build has no site: run scripts/wiki.py build, then build the CLI again".into());
    }
    let dir = std::env::temp_dir().join(concat!("auth-chad-docs-", env!("CARGO_PKG_VERSION")));
    for (path, bytes) in SITE {
        let file: PathBuf = dir.join(path);
        if let Some(parent) = file.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        std::fs::write(&file, bytes).map_err(|e| e.to_string())?;
    }
    let index = dir.join("index.html");
    let opener = if cfg!(target_os = "macos") {
        "open"
    } else if cfg!(windows) {
        "explorer"
    } else {
        "xdg-open"
    };
    std::process::Command::new(opener).arg(&index).spawn().map_err(|e| format!("{opener}: {e}"))?;
    Ok(index.display().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_page_has_a_name_and_text() {
        let text = list();
        for name in ["concepts", "interfaces", "start", "devices", "loco", "decisions", "001-authentication-only"] {
            assert!(text.contains(name), "{name}");
            assert!(!page(name).unwrap().is_empty(), "{name}");
        }
        assert!(text.contains("the model behind auth-chad"), "summaries come from the header");
        assert!(page("nothing").is_err());
    }
}
