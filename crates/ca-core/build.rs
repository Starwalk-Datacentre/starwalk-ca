//! Embeds the shipped templates (templates/ at the repository root), so the `ca`
//! binary carries them and needs no files next to it.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::{env, fs};

fn collect(dir: &Path, base: &Path, out: &mut Vec<(String, PathBuf)>) -> std::io::Result<()> {
    let mut entries: Vec<_> = fs::read_dir(dir)?.collect::<Result<_, _>>()?;
    entries.sort_by_key(fs::DirEntry::file_name);
    for e in entries {
        // hidden files are never templates (Bash's globs skip them too)
        if e.file_name().to_string_lossy().starts_with('.') {
            continue;
        }
        let p = e.path();
        if e.file_type()?.is_dir() {
            collect(&p, base, out)?;
        } else if let Ok(rel) = p.strip_prefix(base) {
            out.push((rel.to_string_lossy().replace('\\', "/"), p));
        }
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let root = PathBuf::from(env::var("CARGO_MANIFEST_DIR")?).join("../..");
    let templates = root.join("templates");
    println!("cargo::rerun-if-changed={}", templates.display());

    let mut files = Vec::new();
    collect(&templates, &templates, &mut files)?;
    let mut src = String::from(
        "/// The templates shipped with this release: (path under templates/, content).\npub static SHIPPED: &[(&str, &str)] = &[\n",
    );
    for (rel, path) in &files {
        writeln!(
            src,
            "    ({rel:?}, include_str!({:?})),",
            fs::canonicalize(path)?.display()
        )?;
    }
    src.push_str("];\n\n");
    fs::write(PathBuf::from(env::var("OUT_DIR")?).join("embedded.rs"), src)?;
    Ok(())
}
