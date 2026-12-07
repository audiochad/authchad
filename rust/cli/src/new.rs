use std::fmt::Write as _;
use std::io::Write as _;
use std::path::Path;

const TAG: &str = concat!("v", env!("CARGO_PKG_VERSION"));
const CARGO: &str = include_str!("../template/Cargo.toml.in");
const SQLITE: &str = include_str!("../template/main-sqlite.rs");
const POSTGRES: &str = include_str!("../template/main-postgres.rs");
const PAGE: &str = include_str!("../template/index.html");
const README: &str = include_str!("../template/README.md");
const IGNORE: &str = include_str!("../template/gitignore");
const POSTGRES_STEP: &str = "
   Point `DATABASE_URL` at an empty PostgreSQL database:

   ```sh
   export DATABASE_URL=postgres://localhost/@@NAME@@
   ```
";

/// A lower-case name that is a package name and a namespace: letters, digits and dashes.
fn name_ok(name: &str) -> bool {
    let b = name.as_bytes();
    b.first().is_some_and(u8::is_ascii_lowercase)
        && b.len() <= 40
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

/// The files of a new application: path and text.
pub fn files(name: &str, postgres: bool) -> Result<Vec<(&'static str, String)>, String> {
    if !name_ok(name) {
        return Err(format!("{name}: name the directory with lower-case letters, digits and dashes, at most 40"));
    }
    let (store, database, step, main) =
        if postgres { ("postgres", "PostgreSQL", POSTGRES_STEP, POSTGRES) } else { ("sqlite", "SQLite", "", SQLITE) };
    let fill = |text: &str| {
        text.replace("@@DATABASE_STEP@@", step)
            .replace("@@DATABASE@@", database)
            .replace("@@STORE@@", store)
            .replace("@@TAG@@", TAG)
            .replace("@@NAME@@", name)
    };
    Ok(vec![
        ("Cargo.toml", fill(CARGO)),
        ("src/main.rs", fill(main)),
        ("src/index.html", fill(PAGE)),
        ("README.md", fill(README)),
        (".gitignore", IGNORE.to_owned()),
    ])
}

fn empty(dir: &Path) -> Result<bool, String> {
    match std::fs::read_dir(dir) {
        Ok(mut entries) => Ok(entries.next().is_none()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(true),
        Err(e) => Err(format!("{}: {e}", dir.display())),
    }
}

/// Writes the files of [`files`] into `dir`. Refuses a directory with anything in it, and never replaces a file.
pub fn write(dir: &Path, postgres: bool) -> Result<String, String> {
    let name = dir.file_name().and_then(|n| n.to_str()).unwrap_or_default();
    let made = files(name, postgres)?;
    if !empty(dir)? {
        return Err(format!("{}: the directory is not empty", dir.display()));
    }
    let mut out = String::new();
    for (path, text) in &made {
        let file = dir.join(path);
        if let Some(parent) = file.parent() {
            std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
        }
        let mut handle = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&file)
            .map_err(|e| format!("{}: {e}", file.display()))?;
        handle.write_all(text.as_bytes()).map_err(|e| format!("{}: {e}", file.display()))?;
        writeln!(out, "wrote {}", file.display()).ok();
    }
    writeln!(out, "\nnext: cd {} and follow README.md", dir.display()).ok();
    Ok(out)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("auth-chad-new-{}", std::process::id())).join(name);
        std::fs::remove_dir_all(&dir).ok();
        dir
    }

    fn listed(dir: &Path) -> Vec<String> {
        let mut found = Vec::new();
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                found.extend(listed(&path));
            } else {
                found.push(path.display().to_string());
            }
        }
        found
    }

    #[test]
    fn writes_every_file_with_the_placeholders_filled() {
        for (postgres, store) in [(false, "\"sqlite\""), (true, "\"postgres\"")] {
            let dir = scratch(if postgres { "shop-pg" } else { "shop" });
            write(&dir, postgres).unwrap();
            let mut found: Vec<String> = listed(&dir)
                .iter()
                .map(|p| p.strip_prefix(&format!("{}/", dir.display())).unwrap().to_owned())
                .collect();
            found.sort();
            assert_eq!(found, [".gitignore", "Cargo.toml", "README.md", "src/index.html", "src/main.rs"]);
            for file in &found {
                let text = std::fs::read_to_string(dir.join(file)).unwrap();
                assert!(!text.contains("@@"), "{file}");
            }
            let cargo = std::fs::read_to_string(dir.join("Cargo.toml")).unwrap();
            assert!(cargo.contains(&format!("tag = \"{TAG}\"")) && cargo.contains(store));
            let main = std::fs::read_to_string(dir.join("src/main.rs")).unwrap();
            assert!(main.contains("AUTH_CHAD_MASTER") && main.contains("\"migrate\""));
            assert_eq!(main.contains("DATABASE_URL"), postgres);
            assert!(write(&dir, postgres).unwrap_err().contains("not empty"));
            std::fs::remove_dir_all(&dir).unwrap();
        }
    }

    #[test]
    fn refuses_a_full_directory_and_a_bad_name() {
        let dir = scratch("full");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("notes.txt"), "mine").unwrap();
        assert!(write(&dir, false).is_err());
        assert_eq!(std::fs::read_to_string(dir.join("notes.txt")).unwrap(), "mine");
        assert_eq!(listed(&dir).len(), 1);
        std::fs::remove_dir_all(&dir).unwrap();
        for bad in ["", "Shop", "my_shop", "1shop", "shop.rs", &"a".repeat(41)] {
            assert!(files(bad, false).is_err(), "{bad}");
        }
    }

    /// Builds a new application against this workspace: `AUTH_CHAD_CHECK_NEW=1 cargo test -p auth-chad-cli`.
    #[test]
    fn a_new_application_builds() {
        if std::env::var_os("AUTH_CHAD_CHECK_NEW").is_none() {
            return;
        }
        let workspace = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..").canonicalize().unwrap();
        for postgres in [false, true] {
            let dir = scratch(if postgres { "built-pg" } else { "built" });
            write(&dir, postgres).unwrap();
            let cargo = std::fs::read_to_string(dir.join("Cargo.toml")).unwrap();
            let git = format!("git = \"https://github.com/audiochad/auth-chad\", tag = \"{TAG}\"");
            let local = format!("path = \"{}\"", workspace.join("auth-chad").display());
            std::fs::write(dir.join("Cargo.toml"), cargo.replace(&git, &local)).unwrap();
            let status = std::process::Command::new(env!("CARGO"))
                .args(["check", "--quiet"])
                .current_dir(&dir)
                .env("CARGO_TARGET_DIR", workspace.join("target/new-check"))
                .status()
                .unwrap();
            assert!(status.success(), "cargo check in {}", dir.display());
            std::fs::remove_dir_all(&dir).unwrap();
        }
    }
}
