//! What this control plane knows about its HA role (lib/ha.sh, read side).

use serde_json::{Value, json};

use crate::conf::Config;
use crate::json::{get, tostring};
use crate::paths::Paths;

fn read_json(p: &std::path::Path) -> Option<Value> {
    std::fs::read(p)
        .ok()
        .and_then(|b| crate::json::parse(&String::from_utf8_lossy(&b)))
}

/// `ha_role`: standalone, primary, standby or fenced (whatever role.json says).
pub fn role(paths: &Paths) -> String {
    let f = paths.ha_dir.join("role.json");
    match std::fs::read(&f) {
        Err(_) => "standalone".into(),
        Ok(b) => match crate::json::parse(&String::from_utf8_lossy(&b)) {
            None => "standalone".into(),
            Some(v) => match get(&v, "role") {
                Some(r) if crate::json::truthy(Some(r)) => tostring(r),
                _ => "standalone".into(),
            },
        },
    }
}

/// `ha_role_json`: role.json if it is an object, else {}.
pub fn role_json(paths: &Paths) -> Value {
    read_json(&paths.ha_dir.join("role.json"))
        .filter(Value::is_object)
        .unwrap_or_else(|| json!({}))
}

/// `ha_registry_epoch`: `.epoch // 1` of the registry, 0 if unreadable.
pub fn registry_epoch(paths: &Paths) -> Value {
    match read_json(&paths.registry) {
        Some(r) => match get(&r, "epoch") {
            Some(e) if crate::json::truthy(Some(e)) => e.clone(),
            _ => json!(1),
        },
        None => json!(0),
    }
}

/// sync.json or heartbeat.json of the HA directory (null if missing or unreadable).
pub fn ha_file(paths: &Paths, name: &str) -> Value {
    read_json(&paths.ha_dir.join(name)).unwrap_or(Value::Null)
}

fn minutes(conf: &Config, key: &str, default: i64) -> i64 {
    let v = conf.get(key);
    if !v.is_empty() && v.chars().all(|c| c.is_ascii_digit()) {
        v.parse().unwrap_or(default)
    } else {
        default
    }
}

/// `ha_stale_minutes`
pub fn stale_minutes(conf: &Config) -> i64 {
    minutes(conf, "HA_STALE_MINUTES", 10)
}

/// `ha_promote_minutes`
pub fn promote_minutes(conf: &Config) -> i64 {
    minutes(conf, "HA_PROMOTE_AFTER_MINUTES", 30)
}

/// `ha_heartbeat_age`: seconds since the last heartbeat (or since becoming standby).
pub fn heartbeat_age(paths: &Paths, now: i64) -> i64 {
    let at = get(&ha_file(paths, "heartbeat.json"), "received_at")
        .filter(|v| crate::json::truthy(Some(v)))
        .map(tostring)
        .or_else(|| {
            get(&role_json(paths), "since")
                .filter(|v| crate::json::truthy(Some(v)))
                .map(tostring)
        });
    match at {
        None => 0,
        Some(a) => now - crate::time::parse_iso(&a).unwrap_or(now),
    }
}
