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

/// How `role.json` reads. A file that is not there is a host that never joined HA: standalone.
/// A file that is there but cannot be read, parsed or names no role is not the same thing as no
/// file: it is damaged, and a host with a damaged role changes nothing until someone repairs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RoleFile {
    Missing,
    Valid(String),
    Damaged,
}

/// Read `role.json` (see [`RoleFile`]).
pub fn role_file(paths: &Paths) -> RoleFile {
    let f = paths.ha_dir.join("role.json");
    match std::fs::read(&f) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => RoleFile::Missing,
        Err(_) => RoleFile::Damaged,
        Ok(b) => match crate::json::parse(&String::from_utf8_lossy(&b)) {
            None => RoleFile::Damaged,
            Some(v) => match get(&v, "role") {
                Some(r) if crate::json::truthy(Some(r)) && !tostring(r).is_empty() => {
                    RoleFile::Valid(tostring(r))
                }
                _ => RoleFile::Damaged,
            },
        },
    }
}

/// `ha_role`: standalone, primary, standby or fenced (whatever role.json says), or `damaged`
/// when the file is there and cannot be read as a role. No file is standalone.
pub fn role(paths: &Paths) -> String {
    match role_file(paths) {
        RoleFile::Missing => "standalone".into(),
        RoleFile::Valid(r) => r,
        RoleFile::Damaged => "damaged".into(),
    }
}

/// May a control plane in this role change anything? Only a standalone one and a primary may.
/// A standby, a fenced one, one whose role file is damaged and one with a role this release does
/// not know all refuse: when in doubt a host that might be a copy of the CA does not act as one.
pub fn blocks_changes(role: &str) -> bool {
    !matches!(role, "standalone" | "primary")
}

/// Was this host released as a standby: fenced, with its CA keys and passphrase shredded?
pub fn released(paths: &Paths) -> bool {
    get(&role_json(paths), "released").is_some_and(|v| crate::json::truthy(Some(v)))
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

    /// A `Paths` for a CA_HOME at `dir`: its HA directory is `dir/ha`, and nothing else matters here.
    fn paths_with_ha_dir(dir: &std::path::Path) -> Paths {
        let home = dir.display().to_string();
        Paths::resolve(&|k| (k == "CA_HOME").then(|| home.clone()), &|_| false)
    }

    fn scratch(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("ca-ha-role-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("ha")).expect("scratch dir");
        d
    }

    #[test]
    fn a_missing_role_file_is_standalone_and_a_damaged_one_is_not() {
        let d = scratch("roles");
        let p = paths_with_ha_dir(&d);
        assert_eq!(role_file(&p), RoleFile::Missing);
        assert_eq!(role(&p), "standalone");

        let write =
            |text: &str| std::fs::write(d.join("ha").join("role.json"), text).expect("write");
        write(r#"{"role":"standby","since":"x"}"#);
        assert_eq!(role_file(&p), RoleFile::Valid("standby".into()));
        assert_eq!(role(&p), "standby");

        // there, but not a role: none of these is "no HA"
        for bad in [
            "",
            "{ not json",
            "[]",
            "{}",
            r#"{"role":""}"#,
            r#"{"role":null}"#,
        ] {
            write(bad);
            assert_eq!(role_file(&p), RoleFile::Damaged, "{bad:?}");
            assert_eq!(role(&p), "damaged", "{bad:?}");
        }
        // unreadable: a directory where the file should be
        std::fs::remove_file(d.join("ha").join("role.json")).expect("rm");
        std::fs::create_dir(d.join("ha").join("role.json")).expect("mkdir");
        assert_eq!(role_file(&p), RoleFile::Damaged);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn only_a_standalone_host_and_a_primary_may_change_things() {
        for ok in ["standalone", "primary"] {
            assert!(!blocks_changes(ok), "{ok}");
        }
        for no in ["standby", "fenced", "damaged", "", "primary2", "Standby"] {
            assert!(blocks_changes(no), "{no:?}");
        }
    }

    #[test]
    fn released_is_a_mark_on_the_role_file() {
        let d = scratch("released");
        let p = paths_with_ha_dir(&d);
        assert!(!released(&p));
        std::fs::write(
            d.join("ha").join("role.json"),
            r#"{"role":"fenced","fenced_by":"x"}"#,
        )
        .expect("w");
        assert!(!released(&p));
        std::fs::write(
            d.join("ha").join("role.json"),
            r#"{"role":"fenced","released":true}"#,
        )
        .expect("w");
        assert!(released(&p));
        let _ = std::fs::remove_dir_all(&d);
    }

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
