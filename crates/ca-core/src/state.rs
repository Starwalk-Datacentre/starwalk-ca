//! Observed state (`state.json`, lib/state.sh): what renewals and node checks
//! actually saw. A missing or unreadable file, or one without
//! `schema: 1`, reads as the empty state — losing it loses history, never config.

use serde_json::{Value, json};

use crate::json::get;
use crate::out::Out;
use crate::paths::Paths;
use crate::store::{self, Lock};

/// An empty state file as `ca init` writes it (`STATE_EMPTY`).
pub const EMPTY: &str = r#"{"schema":1,"certs":{},"nodes":{},"last_run":null}"#;
#[derive(Debug, Clone)]
pub struct State {
    pub doc: Value,
}

impl State {
    /// `state_json`
    pub fn load(paths: &Paths) -> Self {
        let doc = std::fs::read(&paths.state_file)
            .ok()
            .and_then(|b| crate::json::parse(&String::from_utf8_lossy(&b)))
            .filter(|d| get(d, "schema").is_some_and(|s| crate::json::eq(s, &json!(1))))
            .unwrap_or_else(|| json!({"schema": 1, "certs": {}, "nodes": {}, "last_run": null}));
        Self { doc }
    }

    /// `.certs` (null if absent).
    pub fn certs(&self) -> Value {
        get(&self.doc, "certs").cloned().unwrap_or(Value::Null)
    }

    /// `.certs[$id] // null`
    pub fn cert(&self, id: &Value) -> Value {
        let Some(id) = id.as_str() else {
            return Value::Null;
        };
        get(&self.doc, "certs")
            .and_then(|c| get(c, id))
            .filter(|v| crate::json::truthy(Some(v)))
            .cloned()
            .unwrap_or(Value::Null)
    }

    /// `.nodes // {}`
    pub fn nodes(&self) -> Value {
        match get(&self.doc, "nodes") {
            Some(v) if crate::json::truthy(Some(v)) => v.clone(),
            _ => json!({}),
        }
    }

    pub fn get(&self, key: &str) -> Value {
        get(&self.doc, key).cloned().unwrap_or(Value::Null)
    }
}

/// `state_write`: change state.json under its own lock, atomically. Never fails
/// the caller: a problem is reported as a warning. Does nothing under
/// `--dry-run`, and on a control plane that must not change anything (a standby, a fenced one,
/// one whose HA role file is damaged).
pub fn write(paths: &Paths, out: &Out, dry_run: bool, change: impl FnOnce(&mut Value)) {
    if dry_run {
        return;
    }
    if std::env::var_os("CA_HA_BYPASS").is_none_or(|v| v.is_empty()) {
        let role = crate::ha::role(paths);
        if crate::ha::blocks_changes(&role) {
            return;
        }
    }
    write_unchecked(paths, out, change);
}

/// Like [`write`], but never refused for a standby or fenced role: HA's own
/// takeover (`CA_HA_BYPASS=1 state_write` in lib/ha.sh), which is exactly how
/// a standby stops being one.
pub fn write_unchecked(paths: &Paths, out: &Out, change: impl FnOnce(&mut Value)) {
    let Ok(_lock) = Lock::acquire(&paths.state_lock, std::time::Duration::from_secs(30)) else {
        out.warn(&format!(
            "state: could not lock {} — result not recorded",
            paths.state_lock.display()
        ));
        return;
    };
    let mut doc = State::load(paths).doc;
    change(&mut doc);
    let ok_schema = get(&doc, "schema").is_some_and(|s| crate::json::eq(s, &json!(1)));
    let text = format!("{}\n", crate::json::compact(&doc));
    let staged = if ok_schema {
        store::stage(&paths.state_file, ".state.json.", text.as_bytes()).ok()
    } else {
        None
    };
    let Some(tmp) = staged else {
        out.warn(&format!(
            "state: update failed — {} left unchanged",
            paths.state_file.display()
        ));
        return;
    };
    if store::is_root() && !store::chown_like(&tmp, &paths.state_file) {
        store::chown_like(&tmp, &paths.registry);
    }
    if std::fs::rename(&tmp, &paths.state_file).is_err() {
        let _ = std::fs::remove_file(&tmp);
        out.warn(&format!(
            "state: update failed — {} left unchanged",
            paths.state_file.display()
        ));
    }
}

/// `.certs[$id]` removed (`del(.certs[$id])`).
pub fn forget_cert(doc: &mut Value, id: &str) {
    if let Some(c) = doc.get_mut("certs").and_then(Value::as_object_mut) {
        c.shift_remove(id);
    }
}
