//! The node agent bundle (lib/agent.sh `agent_release`, `agent_bundle`).
//!
//! A bundle is node/agent/install-agent.sh with the agent files in front of
//! it as a base64 tar.gz (`_ca_payload`); on the node it runs as root with
//! `bash`. In 2.0 the files are the native agent for every architecture this
//! `ca` carries (`bin/<uname -m>/ca-agent`, `ca-agent-priv`; install-agent.sh
//! picks the node's), activate.sh, the service templates and `VERSION`.
//!
//! The release is `<version>+<hash>`: this ca's version and the first eight
//! hex digits of a SHA-256 over every file the bundle carries, so a changed
//! template (shipped or overridden here) also shows as an update.

use std::borrow::Cow;
use std::collections::BTreeMap;

use ca_core::archive::{self, Entry, Tree};
use ca_core::paths::Paths;
use ca_core::time::{Utc, now};
use ca_core::{VERSION, b64};

include!(concat!(env!("OUT_DIR"), "/agents.rs"));

const INSTALL_AGENT: &str = include_str!("../../../node/agent/install-agent.sh");
const ACTIVATE_SH: &str = include_str!("../../../lib/remote/activate.sh");

/// One architecture's agent: (uname -m, ca-agent, ca-agent-priv).
type Arch = (String, Cow<'static, [u8]>, Cow<'static, [u8]>);

/// The agents this ca can install, by architecture.
fn agents() -> Result<Vec<Arch>, String> {
    let v: Vec<Arch> = AGENTS
        .iter()
        .map(|(a, x, p)| ((*a).to_owned(), Cow::Borrowed(*x), Cow::Borrowed(*p)))
        .collect();
    #[cfg(feature = "test-backend")]
    let v = if v.is_empty() { test_agent()? } else { v };
    if v.is_empty() {
        return Err(
            "This ca was built without the node agent (CA_AGENT_EMBED) — use a release build"
                .into(),
        );
    }
    Ok(v)
}

/// Test builds: `CA_AGENT_DIR=<dir>` (target/debug), the agent for this machine.
#[cfg(feature = "test-backend")]
fn test_agent() -> Result<Vec<Arch>, String> {
    let Some(dir) = std::env::var_os("CA_AGENT_DIR").filter(|d| !d.is_empty()) else {
        return Ok(Vec::new());
    };
    let dir = std::path::PathBuf::from(dir);
    let read = |n: &str| std::fs::read(dir.join(n)).map_err(|e| format!("{n}: {e}"));
    Ok(vec![(
        std::env::consts::ARCH.to_owned(),
        Cow::Owned(read("ca-agent")?),
        Cow::Owned(read("ca-agent-priv")?),
    )])
}

/// `agent_template_files`: the service templates that travel with the agent,
/// as (file name, content): the shipped ones, each replaced by an override of
/// the same name here, then the overrides. (A node's own
/// /etc/ca-agent/services/ still wins over all of them.)
fn template_files(paths: &Paths) -> Vec<(String, Vec<u8>)> {
    let over = paths.template_dir.join("services");
    let mut files = Vec::new();
    for (rel, text) in ca_core::embedded::SHIPPED {
        let Some(name) = rel.strip_prefix("services/") else {
            continue;
        };
        if name.contains('/') || !name.ends_with(".conf") || over.join(name).is_file() {
            continue;
        }
        files.push((name.to_owned(), text.as_bytes().to_vec()));
    }
    let mut local: Vec<(String, Vec<u8>)> = std::fs::read_dir(&over)
        .map(|rd| {
            rd.flatten()
                .filter_map(|e| {
                    let name = e.file_name().to_string_lossy().into_owned();
                    let p = e.path();
                    (!name.starts_with('.') && name.ends_with(".conf") && p.is_file())
                        .then(|| std::fs::read(&p).ok().map(|d| (name, d)))
                        .flatten()
                })
                .collect()
        })
        .unwrap_or_default();
    local.sort_by(|a, b| a.0.cmp(&b.0));
    files.extend(local);
    files
}

/// Everything a bundle carries, by path in its payload (but `VERSION`).
fn contents(paths: &Paths) -> Result<BTreeMap<String, (u32, Vec<u8>)>, String> {
    let mut m = BTreeMap::new();
    for (arch, agent, helper) in agents()? {
        m.insert(format!("bin/{arch}/ca-agent"), (0o755, agent.into_owned()));
        m.insert(
            format!("bin/{arch}/ca-agent-priv"),
            (0o755, helper.into_owned()),
        );
    }
    m.insert(
        "activate.sh".into(),
        (0o644, ACTIVATE_SH.as_bytes().to_vec()),
    );
    for (name, data) in template_files(paths) {
        m.insert(format!("templates/services/{name}"), (0o644, data));
    }
    Ok(m)
}

fn release_of(files: &BTreeMap<String, (u32, Vec<u8>)>) -> String {
    let mut all = Vec::with_capacity(files.values().map(|(_, d)| d.len() + 64).sum());
    for (path, (_, data)) in files {
        all.extend_from_slice(path.as_bytes());
        all.push(b'\n');
        all.extend_from_slice(data);
    }
    all.extend_from_slice(b"install-agent.sh\n");
    all.extend_from_slice(INSTALL_AGENT.as_bytes());
    let hex = ca_pki::keys::sha256_hex(&all).to_ascii_lowercase();
    format!("{VERSION}+{}", hex.get(..8).unwrap_or(&hex))
}

/// `agent_release`: what a node should run.
pub(crate) fn release(paths: &Paths) -> Result<String, String> {
    contents(paths).map(|f| release_of(&f))
}

/// A built bundle.
#[derive(Debug)]
pub(crate) struct Bundle {
    pub release: String,
    pub script: Vec<u8>,
}

/// `agent_bundle`: the self-installing script for this release.
pub(crate) fn build(paths: &Paths) -> Result<Bundle, String> {
    let files = contents(paths)?;
    let release = release_of(&files);
    let t = now();
    let dir = || Entry {
        dir: true,
        mode: 0o755,
        mtime: t,
        data: Vec::new(),
    };
    let mut tree = Tree::new();
    for (path, (mode, data)) in files {
        // every directory above the file
        let mut at = 0;
        while let Some(i) = path.get(at..).and_then(|r| r.find('/')) {
            tree.insert(path.get(..at + i).unwrap_or_default().to_owned(), dir());
            at += i + 1;
        }
        tree.insert(
            path,
            Entry {
                dir: false,
                mode,
                mtime: t,
                data,
            },
        );
    }
    tree.insert(
        "VERSION".into(),
        Entry {
            dir: false,
            mode: 0o644,
            mtime: t,
            data: format!("{release}\n").into_bytes(),
        },
    );
    let tgz = archive::gzip(&archive::tar(&tree, 0o755, t, (0, 0)));
    let b64 = b64::encode(&tgz, true);
    let mut s = String::with_capacity(b64.len() + b64.len() / 76 + INSTALL_AGENT.len() + 512);
    s.push_str("#!/bin/bash\n");
    s.push_str(&format!(
        "# ca-agent {release} bundle — built by ca {VERSION} on {}\n",
        Utc::from_unix(t).iso()
    ));
    s.push_str(
        "#   on the node, as root:  bash <this file>      (updates the agent; keys and config stay)\n",
    );
    s.push_str("_ca_payload() { base64 -d <<'__CA_AGENT_PAYLOAD__'\n");
    let bytes = b64.as_bytes();
    for line in bytes.chunks(76) {
        s.push_str(std::str::from_utf8(line).unwrap_or_default());
        s.push('\n');
    }
    s.push_str("__CA_AGENT_PAYLOAD__\n}\n");
    s.push_str(INSTALL_AGENT);
    Ok(Bundle {
        release,
        script: s.into_bytes(),
    })
}
