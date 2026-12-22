//! Where everything lives. Mirrors `core_resolve_layout` in lib/core.sh,
//! including every environment override (tests and packaging rely on them).
//!
//! Layouts:
//! - `fhs`: `/etc/ca` (config), `/var/lib/ca` (data), `/run/ca` (runtime)
//! - `legacy`: `/opt/ca`, a v0.1/0.2 install, until `ca migrate --layout`
//! - `single`: everything under `$CA_HOME` (tests and development)

use std::path::{Path, PathBuf};

/// Which layout this host uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Layout {
    Fhs,
    Legacy,
    Single,
}

impl Layout {
    pub fn as_str(self) -> &'static str {
        match self {
            Layout::Fhs => "fhs",
            Layout::Legacy => "legacy",
            Layout::Single => "single",
        }
    }
}

/// Every path a command may need.
#[derive(Debug, Clone)]
pub struct Paths {
    pub layout: Layout,
    pub ca_user: String,
    pub etc_dir: PathBuf,
    pub state_dir: PathBuf,
    pub legacy_dir: PathBuf,
    pub home: Option<PathBuf>,
    pub config_dir: PathBuf,
    pub data_dir: PathBuf,
    pub run_dir: PathBuf,
    pub registry: PathBuf,
    pub known_hosts: PathBuf,
    pub registry_lock: PathBuf,
    pub renew_lock: PathBuf,
    pub state_file: PathBuf,
    pub state_lock: PathBuf,
    pub template_dir: PathBuf,
    pub conf: PathBuf,
    pub local_conf: PathBuf,
    pub keys_dir: PathBuf,
    pub credstore: PathBuf,
    /// where this release is installed (`CA_CODE_DIR`): the shipped templates
    /// are shown under `<code_dir>/templates`
    pub code_dir: PathBuf,
    pub ha_dir: PathBuf,
    pub audit_file: PathBuf,
}

impl Paths {
    /// Resolve from the process environment.
    pub fn from_env() -> Self {
        Self::resolve(&|k| std::env::var(k).ok(), &|p| p.is_file())
    }

    /// Resolve with an explicit environment and file test (for tests).
    /// Like Bash's `${VAR:=default}`, an empty variable counts as unset.
    pub fn resolve(env: &dyn Fn(&str) -> Option<String>, is_file: &dyn Fn(&Path) -> bool) -> Self {
        let get = |k: &str| env(k).filter(|v| !v.is_empty());
        let path_or = |k: &str, default: PathBuf| get(k).map_or(default, PathBuf::from);

        let etc_dir = path_or("CA_ETC_DIR", "/etc/ca".into());
        let state_dir = path_or("CA_STATE_DIR", "/var/lib/ca".into());
        let legacy_dir = path_or("CA_LEGACY_DIR", "/opt/ca".into());
        let ca_user = get("CA_USER").unwrap_or_else(|| "ca".into());

        let mut home = get("CA_HOME").map(PathBuf::from);
        let layout = if home.is_some() {
            Layout::Single
        } else if is_file(&etc_dir.join("ca.conf")) {
            Layout::Fhs
        } else if is_file(&legacy_dir.join("config/ca.conf")) {
            home = Some(legacy_dir.clone());
            Layout::Legacy
        } else {
            Layout::Fhs
        };

        let (config_dir, data_dir, run_dir);
        let (registry, known_hosts, registry_lock, renew_lock, state_file, state_lock);
        match (&layout, &home) {
            (Layout::Single | Layout::Legacy, Some(h)) => {
                config_dir = path_or("CA_CONFIG_DIR", h.join("config"));
                data_dir = path_or("CA_DATA_DIR", h.clone());
                run_dir = path_or("CA_RUN_DIR", h.join("run"));
                registry = path_or("REGISTRY", config_dir.join("nodes.json"));
                known_hosts = path_or("CA_KNOWN_HOSTS", config_dir.join("known_hosts"));
                registry_lock = path_or("CA_REGISTRY_LOCK", config_dir.join(".registry.lock"));
                renew_lock = path_or("CA_RENEW_LOCK", config_dir.join(".renew.lock"));
                state_file = path_or("CA_STATE_FILE", config_dir.join("state.json"));
                state_lock = path_or("CA_STATE_LOCK", config_dir.join(".state.lock"));
            }
            _ => {
                config_dir = path_or("CA_CONFIG_DIR", etc_dir.clone());
                data_dir = path_or("CA_DATA_DIR", state_dir.clone());
                run_dir = path_or("CA_RUN_DIR", "/run/ca".into());
                registry = path_or("REGISTRY", data_dir.join("registry.json"));
                known_hosts = path_or("CA_KNOWN_HOSTS", data_dir.join("known_hosts"));
                registry_lock = path_or("CA_REGISTRY_LOCK", run_dir.join("registry.lock"));
                renew_lock = path_or("CA_RENEW_LOCK", run_dir.join("renew.lock"));
                state_file = path_or("CA_STATE_FILE", data_dir.join("state.json"));
                state_lock = path_or("CA_STATE_LOCK", run_dir.join("state.lock"));
            }
        }
        // REGISTRY_LOCK, when set, wins over CA_REGISTRY_LOCK (lib/core.sh)
        let registry_lock = path_or("REGISTRY_LOCK", registry_lock);
        let template_dir = path_or("CA_TEMPLATE_DIR", config_dir.join("templates"));
        let conf = path_or("CA_CONF", config_dir.join("ca.conf"));
        let local_conf = path_or("CA_LOCAL_CONF", config_dir.join("ca.local.conf"));
        let keys_dir = path_or("CA_KEYS_DIR", data_dir.join("keys"));
        let credstore = path_or("CA_CREDSTORE", config_dir.join("credstore/ca-pass.cred"));
        let code_dir = path_or("CA_CODE_DIR", exe_dir());
        // not overridable from the environment: whoever can set it could move the HA role or the
        // audit log out of sight of the people who read them
        let ha_dir = data_dir.join("ha");
        let audit_file = data_dir.join("audit.jsonl");

        Self {
            layout,
            ca_user,
            etc_dir,
            state_dir,
            legacy_dir,
            home,
            config_dir,
            data_dir,
            run_dir,
            registry,
            known_hosts,
            registry_lock,
            renew_lock,
            state_file,
            state_lock,
            template_dir,
            conf,
            local_conf,
            keys_dir,
            credstore,
            code_dir,
            ha_dir,
            audit_file,
        }
    }
}

/// The directory of the running binary, symlinks resolved (a release lives in
/// `/opt/starwalk-ca/releases/<version>/`, with `/usr/local/bin/ca` linking to it).
fn exe_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| std::fs::canonicalize(p).ok())
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from("/usr/local/lib/ca"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn with(vars: &[(&str, &str)], files: &[&str]) -> Paths {
        let env: HashMap<String, String> = vars
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        let files: Vec<PathBuf> = files.iter().map(PathBuf::from).collect();
        Paths::resolve(&|k| env.get(k).cloned(), &|p| files.iter().any(|f| f == p))
    }

    #[test]
    fn fresh_host_is_fhs() {
        let p = with(&[], &[]);
        assert_eq!(p.layout, Layout::Fhs);
        assert_eq!(p.registry, PathBuf::from("/var/lib/ca/registry.json"));
        assert_eq!(p.registry_lock, PathBuf::from("/run/ca/registry.lock"));
        assert_eq!(p.template_dir, PathBuf::from("/etc/ca/templates"));
        assert_eq!(p.credstore, PathBuf::from("/etc/ca/credstore/ca-pass.cred"));
    }

    #[test]
    fn ca_home_is_single_and_empty_counts_as_unset() {
        let p = with(&[("CA_HOME", "/t/ca"), ("CA_CONFIG_DIR", "")], &[]);
        assert_eq!(p.layout, Layout::Single);
        assert_eq!(p.registry, PathBuf::from("/t/ca/config/nodes.json"));
        assert_eq!(p.state_lock, PathBuf::from("/t/ca/config/.state.lock"));
        assert_eq!(p.keys_dir, PathBuf::from("/t/ca/keys"));
        assert!(with(&[("CA_HOME", "")], &[]).layout == Layout::Fhs);
    }

    #[test]
    fn legacy_install_and_overrides() {
        let p = with(&[], &["/opt/ca/config/ca.conf"]);
        assert_eq!(p.layout, Layout::Legacy);
        assert_eq!(p.conf, PathBuf::from("/opt/ca/config/ca.conf"));
        let p = with(
            &[("REGISTRY_LOCK", "/x.lock")],
            &["/etc/ca/ca.conf", "/opt/ca/config/ca.conf"],
        );
        assert_eq!(p.layout, Layout::Fhs);
        assert_eq!(p.registry_lock, PathBuf::from("/x.lock"));
    }
}
