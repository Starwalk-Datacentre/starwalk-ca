//! Embeds the node agent that this `ca` installs on nodes (`ca node add`,
//! `ca node upgrade`, `ca node bundle`), when the build is given it:
//!
//!   CA_AGENT_EMBED=<dir>   with <dir>/<arch>/ca-agent and <dir>/<arch>/ca-agent-priv
//!                          for x86_64 and/or aarch64 (static builds, release-agent profile)
//!
//! Release builds always set it (.github/workflows/rust.yml). Without it the
//! binary carries no agent, and those commands say so.

use std::fmt::Write as _;
use std::path::PathBuf;
use std::{env, fs};

const ARCHES: &[&str] = &["x86_64", "aarch64"];

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo::rerun-if-env-changed=CA_AGENT_EMBED");
    let mut src = String::from(
        "/// The node agent for each architecture: (uname -m, ca-agent, ca-agent-priv).\n\
         pub(crate) static AGENTS: &[(&str, &[u8], &[u8])] = &[\n",
    );
    if let Some(dir) = env::var_os("CA_AGENT_EMBED").filter(|d| !d.is_empty()) {
        let dir = PathBuf::from(dir);
        let mut found = 0;
        for arch in ARCHES {
            let agent = dir.join(arch).join("ca-agent");
            let helper = dir.join(arch).join("ca-agent-priv");
            println!("cargo::rerun-if-changed={}", agent.display());
            println!("cargo::rerun-if-changed={}", helper.display());
            if !agent.is_file() && !helper.is_file() {
                continue;
            }
            let (a, h) = (fs::canonicalize(&agent)?, fs::canonicalize(&helper)?);
            writeln!(
                src,
                "    ({arch:?}, include_bytes!({:?}), include_bytes!({:?})),",
                a.display(),
                h.display()
            )?;
            found += 1;
        }
        if found == 0 {
            return Err(format!(
                "CA_AGENT_EMBED={}: no <arch>/ca-agent and <arch>/ca-agent-priv (arch: {})",
                dir.display(),
                ARCHES.join(", ")
            )
            .into());
        }
    }
    src.push_str("];\n");
    fs::write(PathBuf::from(env::var("OUT_DIR")?).join("agents.rs"), src)?;
    Ok(())
}
