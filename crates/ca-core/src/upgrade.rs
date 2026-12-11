//! Registry schema 1 → 2 (lib/registry.sh `registry_upgrade_v1`), done on
//! first use by any command, as 1.2.x does it.
//!
//! v1 kept `services[].certs` / `.domains` that were never issued; they become
//! standalone certs with `enabled: false`, so the upgrade itself issues
//! nothing. Reload commands equivalent to the service template are dropped,
//! others are kept as a per-service override. Route timestamps seed
//! state.json. The v1 file is kept as `<registry>.v1-<time>.bak`.

use std::sync::Mutex;

use serde_json::{Map, Value, json};

use crate::Fail;
use crate::exit;
use crate::json::{get, tostring, truthy};
use crate::out::Out;
use crate::paths::Paths;
use crate::registry::{Registry, WriteOpts};

/// How this run prints, and whether it may write: set by the command line
/// once its flags are parsed (`CA_DRY_RUN`, the output flags).
static CONTEXT: Mutex<Option<(Out, bool)>> = Mutex::new(None);

pub fn set_context(out: &Out, dry_run: bool) {
    if let Ok(mut c) = CONTEXT.lock() {
        *c = Some((out.clone(), dry_run));
    }
}

fn context() -> (Out, bool) {
    CONTEXT
        .lock()
        .ok()
        .and_then(|c| c.clone())
        .unwrap_or_else(|| (Out::default(), false))
}

/// `sub("^sudo +(-n +)?"; "")`
fn plain_reload(s: &str) -> String {
    let Some(rest) = s.strip_prefix("sudo ") else {
        return s.to_owned();
    };
    let rest = rest.trim_start_matches(' ');
    match rest.strip_prefix("-n ") {
        Some(r) => r.trim_start_matches(' ').to_owned(),
        None => rest.to_owned(),
    }
}

/// `test("^(sudo +)?(/usr/bin/|/bin/)?systemctl +reload +<name>$")`
fn default_reload(s: &str, name: &str) -> bool {
    let mut r = s;
    if let Some(x) = r.strip_prefix("sudo ") {
        r = x.trim_start_matches(' ');
    }
    for p in ["/usr/bin/", "/bin/"] {
        if let Some(x) = r.strip_prefix(p) {
            r = x;
            break;
        }
    }
    let Some(r) = r.strip_prefix("systemctl ") else {
        return false;
    };
    let Some(r) = r.trim_start_matches(' ').strip_prefix("reload ") else {
        return false;
    };
    r.trim_start_matches(' ') == name
}

fn list<'a>(v: &'a Value, k: &str) -> &'a [Value] {
    get(v, k)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

/// `REGISTRY_V1_TO_V2`
pub fn v1_to_v2(v1: &Value, templates: &[String]) -> Value {
    let tmpl = |n: &str| {
        if templates.iter().any(|t| t == n) {
            n.to_owned()
        } else {
            "generic".to_owned()
        }
    };
    let nodes: Vec<Value> = list(v1, "nodes")
        .iter()
        .map(|n| {
            let mut n = n.as_object().cloned().unwrap_or_default();
            n.shift_remove("last_renewed");
            let services: Vec<Value> = n
                .get("services")
                .and_then(Value::as_array)
                .map_or(&[][..], Vec::as_slice)
                .iter()
                .map(|s| {
                    let name = tostring(get(s, "name").unwrap_or(&Value::Null));
                    let t = tmpl(&name);
                    let mut o = Map::new();
                    o.insert(
                        "name".into(),
                        get(s, "name").cloned().unwrap_or(Value::Null),
                    );
                    o.insert("template".into(), Value::from(t.clone()));
                    let rc = get(s, "reload_cmd")
                        .filter(|v| truthy(Some(v)))
                        .map(tostring)
                        .unwrap_or_default();
                    if !rc.is_empty() && !(t != "generic" && default_reload(&rc, &name)) {
                        o.insert("reload".into(), Value::from(plain_reload(&rc)));
                    }
                    Value::Object(o)
                })
                .collect();
            n.insert("services".into(), Value::Array(services));
            Value::Object(n)
        })
        .collect();
    let routes: Vec<Value> = list(v1, "routes")
        .iter()
        .map(|r| {
            let mut o = Map::new();
            o.insert("service".into(), json!("nginx"));
            o.insert("profile".into(), json!("default"));
            for (k, v) in r.as_object().into_iter().flatten() {
                if k != "last_renewed" {
                    o.insert(k.clone(), v.clone());
                }
            }
            Value::Object(o)
        })
        .collect();
    let mut certs: Vec<Value> = Vec::new();
    for n in list(v1, "nodes") {
        for s in list(n, "services") {
            let (node, svc) = (
                get(n, "name").cloned().unwrap_or(Value::Null),
                get(s, "name").cloned().unwrap_or(Value::Null),
            );
            for c in list(s, "certs") {
                let d = get(c, "domain").cloned().unwrap_or(Value::Null);
                let alt = |k: &str, dflt: Value| {
                    get(c, k)
                        .filter(|v| truthy(Some(v)))
                        .cloned()
                        .unwrap_or(dflt)
                };
                certs.push(json!({
                    "id": d, "node": node, "service": svc, "type": alt("type", json!("server")),
                    "cn": d, "sans": alt("sans", json!([d])), "peers": alt("peers", json!([])),
                    "profile": "default", "enabled": false, "created_at": null,
                }));
            }
            for d in list(s, "domains") {
                certs.push(json!({
                    "id": d, "node": node, "service": svc, "type": "server",
                    "cn": d, "sans": [d], "peers": [], "profile": "default",
                    "enabled": false, "created_at": null,
                }));
            }
        }
    }
    // unique_by(.id): sorted by id, the first of each
    let null = Value::Null;
    certs.sort_by(|a, b| {
        crate::json::cmp(get(a, "id").unwrap_or(&null), get(b, "id").unwrap_or(&null))
    });
    certs.dedup_by(|b, a| {
        crate::json::eq(get(a, "id").unwrap_or(&null), get(b, "id").unwrap_or(&null))
    });
    json!({"schema": 2, "nodes": nodes, "routes": routes, "certs": certs})
}

/// `{(outreach_cert): last_renewed}, {(app_cert_name): last_renewed}` of each route.
fn seeds(v1: &Value) -> Vec<(String, Value)> {
    let mut out: Vec<(String, Value)> = Vec::new();
    for r in list(v1, "routes") {
        let Some(t) = get(r, "last_renewed").filter(|v| !v.is_null()) else {
            continue;
        };
        for k in ["outreach_cert", "app_cert_name"] {
            if let Some(id) = get(r, k).and_then(Value::as_str) {
                match out.iter_mut().find(|(i, _)| i == id) {
                    Some(slot) => slot.1 = t.clone(),
                    None => out.push((id.to_owned(), t.clone())),
                }
            }
        }
    }
    out
}

/// The schema 1 registry `doc`, upgraded: written (with a backup and the
/// state seeds) or, under `--dry-run`, only in memory.
pub(crate) fn upgrade(paths: &Paths, doc: Value) -> Result<Registry, Fail> {
    let (out, dry_run) = context();
    let templates = crate::templates::Templates::new(paths).names("services");
    if dry_run {
        out.warn(
            "[dry-run] registry is schema 1 — showing changes against its schema 2 upgrade (not written)",
        );
        return Ok(Registry {
            doc: v1_to_v2(&doc, &templates),
        });
    }
    let held = crate::registry::lock(paths)?;
    // under the lock: another ca may have upgraded it meanwhile
    let current = std::fs::read(&paths.registry)
        .ok()
        .and_then(|b| crate::json::parse(&String::from_utf8_lossy(&b)))
        .unwrap_or(doc);
    let schema = get(&current, "schema").map_or_else(|| "1".to_owned(), tostring);
    if schema != "1" {
        return Ok(Registry { doc: current });
    }
    let t = crate::time::Utc::from_unix(crate::time::now());
    let stamp = format!(
        "{}T{:02}{:02}{:02}Z",
        t.ymd_compact(),
        t.hour,
        t.minute,
        t.second
    );
    let mut backup = paths.registry.as_os_str().to_owned();
    backup.push(format!(".v1-{stamp}.bak"));
    let backup = std::path::PathBuf::from(backup);
    let _ = crate::store::backup_copy(&paths.registry, &backup);
    let new = v1_to_v2(&current, &templates);
    let mut reg = Registry {
        doc: current.clone(),
    };
    let w = WriteOpts {
        paths,
        out: &out,
        dry_run: false,
    };
    reg.write(&w, Some(&held), new).map_err(|f| {
        if f.code == exit::FAIL {
            Fail::new(
                exit::PRECOND,
                "Registry upgrade to schema 2 failed (registry unchanged)".into(),
            )
        } else {
            f
        }
    })?;
    let seeds = seeds(&current);
    crate::state::write(paths, &out, false, move |st| {
        let mut certs = Map::new();
        for (id, t) in seeds {
            certs.insert(id, json!({"last_success": t, "failures": 0}));
        }
        if let Some(old) = get(st, "certs").and_then(Value::as_object) {
            for (k, v) in old {
                certs.insert(k.clone(), v.clone());
            }
        }
        if let Some(o) = st.as_object_mut() {
            o.insert("certs".into(), Value::Object(certs));
        }
    });
    out.info(&format!(
        "Registry upgraded to schema 2 (backup: {})",
        backup.display()
    ));
    let n = list(&reg.doc, "certs")
        .iter()
        .filter(|c| matches!(get(c, "enabled"), Some(Value::Bool(false))))
        .count();
    if n > 0 {
        out.warn(&format!(
            "{n} cert definition(s) from v1 were never issued; they are disabled — enable with: ca cert enable <id>"
        ));
    }
    Ok(reg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reloads() {
        assert_eq!(
            plain_reload("sudo -n  docker restart x"),
            "docker restart x"
        );
        assert_eq!(plain_reload("sudo docker restart x"), "docker restart x");
        assert_eq!(plain_reload("docker restart x"), "docker restart x");
        assert!(default_reload(
            "sudo /usr/bin/systemctl reload nginx",
            "nginx"
        ));
        assert!(default_reload("systemctl  reload  nginx", "nginx"));
        assert!(!default_reload("systemctl restart nginx", "nginx"));
        assert!(!default_reload("systemctl reload nginx2", "nginx"));
    }
}
