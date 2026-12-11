//! What this control plane knows about its HA role, and the small bits of
//! state it writes (lib/ha.sh).

use serde_json::{Value, json};

use crate::conf::Config;
use crate::json::{get, tostring};
use crate::paths::{Layout, Paths};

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

// ── Writing (`ha_write`, `_ha_own`) ─────────────────────────────────────────

/// `_ha_own <path>...`: root writing for the `ca` user must not lock it out.
pub fn own(paths: &Paths, path: &std::path::Path) {
    if !(crate::store::is_root() && paths.layout == Layout::Fhs) {
        return;
    }
    if let Some((uid, gid)) = crate::audit::account(&paths.ca_user) {
        crate::store::chown_ids(path, uid, gid);
    }
}

fn chown_tree(p: &std::path::Path, uid: u32, gid: u32) {
    let _ = rustix::fs::chownat(
        rustix::fs::CWD,
        p,
        Some(rustix::fs::Uid::from_raw(uid)),
        Some(rustix::fs::Gid::from_raw(gid)),
        rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
    );
    if std::fs::symlink_metadata(p).is_ok_and(|m| m.is_dir())
        && let Ok(rd) = std::fs::read_dir(p)
    {
        for e in rd.flatten() {
            chown_tree(&e.path(), uid, gid);
        }
    }
}

/// `_ha_own_tree <path>`: recursively.
pub fn own_tree(paths: &Paths, path: &std::path::Path) {
    if !(crate::store::is_root() && paths.layout == Layout::Fhs) {
        return;
    }
    if let Some((uid, gid)) = crate::audit::account(&paths.ca_user) {
        chown_tree(path, uid, gid);
    }
}

/// `ha_write <file> <json>`: atomic write in the ha dir, owned by the `ca` user.
pub fn write_json(paths: &Paths, name: &str, v: &Value) -> bool {
    let _ = std::fs::create_dir_all(&paths.ha_dir);
    let target = paths.ha_dir.join(name);
    let text = format!("{}\n", crate::json::compact(v));
    let Ok(tmp) = crate::store::stage(&target, ".w.", text.as_bytes()) else {
        return false;
    };
    if std::fs::rename(&tmp, &target).is_err() {
        let _ = std::fs::remove_file(&tmp);
        return false;
    }
    own(paths, &paths.ha_dir);
    own(paths, &target);
    true
}

/// `ha_set_role <role> [extra]`: `. + {role, since} + extra` of role.json —
/// extra's fields win, so it can also clear one (`"peer": null`).
pub fn set_role(paths: &Paths, role: &str, extra: &Value) -> bool {
    let mut obj = role_json(paths).as_object().cloned().unwrap_or_default();
    obj.insert("role".into(), Value::String(role.to_owned()));
    obj.insert(
        "since".into(),
        Value::String(crate::time::Utc::from_unix(crate::time::now()).iso()),
    );
    if let Some(e) = extra.as_object() {
        for (k, v) in e {
            obj.insert(k.clone(), v.clone());
        }
    }
    write_json(paths, "role.json", &Value::Object(obj))
}

/// `ha_clear_role`
pub fn clear_role(paths: &Paths) {
    for f in ["role.json", "heartbeat.json", "sync.json"] {
        let _ = std::fs::remove_file(paths.ha_dir.join(f));
    }
}

/// `_ha_heartbeat <epoch> <seq> <sha> <files>`
pub fn write_heartbeat(paths: &Paths, from_epoch: i64, seq: i64, sha: &str, files: i64) -> bool {
    let v = json!({
        "received_at": crate::time::Utc::from_unix(crate::time::now()).iso(),
        "from_epoch": from_epoch, "seq": seq, "sha": sha, "files": files,
    });
    write_json(paths, "heartbeat.json", &v)
}

/// Does this role have a peer configured (`ha_peer_fields | head -1`, truthy)?
pub fn has_peer(paths: &Paths) -> bool {
    let rj = role_json(paths);
    let peer = get(&rj, "peer").cloned().unwrap_or(Value::Null);
    !crate::json::get_or(&peer, "host", "").is_empty()
}

// ── The payload's manifest (`ha_manifest`, `HA_NAME_RE`) ────────────────────

/// One thing that is replicated: its logical name in the payload, where it
/// lives on this host, and whether it is a directory.
#[derive(Debug)]
pub struct Manifest {
    pub logical: &'static str,
    pub path: std::path::PathBuf,
    pub dir: bool,
}

/// `ha_manifest`: everything the payload carries, in the order 1.2.x lists it.
pub fn manifest(paths: &Paths) -> Vec<Manifest> {
    let m = |logical, path, dir| Manifest { logical, path, dir };
    vec![
        m("registry.json", paths.registry.clone(), false),
        m("state.json", paths.state_file.clone(), false),
        m("known_hosts", paths.known_hosts.clone(), false),
        m("ca.conf", paths.conf.clone(), false),
        m("keys", paths.keys_dir.clone(), true),
        m("pki", paths.data_dir.join("pki"), true),
        m("templates", paths.template_dir.clone(), true),
    ]
}

/// `HA_NAME_RE`: a path a received payload may hold — one of the four fixed
/// file names, or `keys`, `pki` or `templates`, alone or with segments of
/// `[A-Za-z0-9._@=+-]` under it. The path must already be normalized
/// (`archive::norm_path`): no `..`, no absolute path, no control character.
pub fn allowed_entry(path: &str) -> bool {
    if matches!(
        path,
        "registry.json" | "state.json" | "known_hosts" | "ca.conf"
    ) {
        return true;
    }
    let (top, rest) = path.split_once('/').unwrap_or((path, ""));
    if !matches!(top, "keys" | "pki" | "templates") {
        return false;
    }
    let seg_ok = |s: &str| {
        !s.is_empty()
            && s.bytes().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'@' | b'=' | b'+' | b'-')
            })
    };
    rest.is_empty() || rest.split('/').all(seg_ok)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowed_entry_matches_the_bash_regex() {
        for ok in [
            "registry.json",
            "state.json",
            "known_hosts",
            "ca.conf",
            "keys",
            "keys/outreach-01_ed25519",
            "pki/certs/root_ca.crt",
            "templates/snippets/nginx/outreach.tmpl",
            "templates/profiles/mine.conf",
        ] {
            assert!(allowed_entry(ok), "{ok}");
        }
        // ".." as a whole path component (an escape attempt) is refused one
        // layer up, before a name ever reaches this check — by
        // `archive::norm_path` for a path this control plane builds, and by
        // the HA payload's own extra substring check for one that arrives
        // over the wire (`HA_NAME_RE`'s charset allows a lone "..", same as
        // here); this function only judges the fixed set of names.
        for bad in [
            "shadow",
            "../escape",
            "etc/passwd",
            "keysx",
            "keys/with space",
            "",
        ] {
            assert!(!allowed_entry(bad), "{bad}");
        }
    }
}
