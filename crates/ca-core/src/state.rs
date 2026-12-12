//! Observed state (`state.json`, lib/state.sh): what renewals and node checks
//! actually saw. Read-only here. A missing or unreadable file, or one without
//! `schema: 1`, reads as the empty state — losing it loses history, never config.

use serde_json::{Value, json};

use crate::json::get;
use crate::paths::Paths;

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
