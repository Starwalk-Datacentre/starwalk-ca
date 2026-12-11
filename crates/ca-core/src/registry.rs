//! The registry (`registry.json`, schema 2): desired state — nodes, routes and
//! standalone certs. Reading only, for now; lib/registry.sh is the reference.
//!
//! A route expands into certs (one client cert per outreach member, one server
//! cert per app member); `all_certs` is the one place that expansion happens,
//! with the same fields, defaults and key order as the jq in `REG_DEFS`.

use serde_json::{Map, Value, json};

use crate::json::{alt, get, tostring, truthy};
use crate::paths::Paths;
use crate::{Fail, VERSION, exit};

/// A loaded, schema-2 registry.
#[derive(Debug, Clone)]
pub struct Registry {
    pub doc: Value,
}

static EMPTY: Vec<Value> = Vec::new();

/// `.key[]?` of an array field (nothing for a missing or non-array value).
fn items<'a>(v: &'a Value, key: &str) -> &'a [Value] {
    get(v, key)
        .and_then(Value::as_array)
        .map_or(&EMPTY, Vec::as_slice)
}

/// `registry_require`: the file exists, is a JSON object and has schema 2.
pub fn require(paths: &Paths) -> Result<Registry, Fail> {
    let r = paths.registry.display();
    if !paths.registry.is_file() {
        return Err(Fail::new(
            exit::PRECOND,
            format!("Registry not found: {r} — create the CA first: sudo ca init"),
        ));
    }
    let doc = std::fs::read(&paths.registry)
        .ok()
        .and_then(|b| crate::json::parse(&String::from_utf8_lossy(&b)))
        .filter(Value::is_object)
        .ok_or_else(|| {
            Fail::new(
                exit::PRECOND,
                format!("Registry is not valid JSON: {r} (backup: {r}.bak)"),
            )
        })?;
    let one = json!(1);
    let schema = tostring(alt(get(&doc, "schema"), &one));
    match schema.as_str() {
        "2" => Ok(Registry { doc }),
        // the upgrade writes the registry and state: it moves over with the
        // commands that write (phase 2); 1.2.x does it on any command
        "1" => Err(Fail::new(
            exit::PRECOND,
            "Registry is schema 1: run any command with ca 1.2 once to upgrade it, then use this ca".into(),
        )),
        s => Err(Fail::new(
            exit::PRECOND,
            format!("Registry schema {s} is newer than this ca ({VERSION}) understands — upgrade ca"),
        )),
    }
}

impl Registry {
    pub fn nodes(&self) -> &[Value] {
        items(&self.doc, "nodes")
    }

    pub fn routes(&self) -> &[Value] {
        items(&self.doc, "routes")
    }

    /// The registry entry of a node.
    pub fn node(&self, name: &str) -> Option<&Value> {
        self.nodes()
            .iter()
            .find(|n| get(n, "name").and_then(Value::as_str) == Some(name))
    }

    /// The route with this name.
    pub fn route(&self, name: &str) -> Option<&Value> {
        self.routes()
            .iter()
            .find(|r| get(r, "name").and_then(Value::as_str) == Some(name))
    }

    /// `.nodes[]?.ip` of the first node with this name (`nip`), or null.
    fn node_ip(&self, name: &Value) -> Value {
        self.nodes()
            .iter()
            .find(|n| get(n, "name").is_some_and(|x| crate::json::eq(x, name)))
            .and_then(|n| get(n, "ip"))
            .filter(|ip| truthy(Some(ip)))
            .cloned()
            .unwrap_or(Value::Null)
    }

    /// Every cert: route certs first (route order), then the standalone ones.
    pub fn all_certs(&self) -> Vec<Value> {
        let mut out = Vec::new();
        for r in self.routes() {
            out.extend(self.route_certs(r));
        }
        for c in items(&self.doc, "certs") {
            let base = json!({"route": null, "role": null, "group": null, "enabled": true, "profile": "default"});
            out.push(crate::json::merge_values(&base, c));
        }
        out
    }

    /// The certs one route issues (`route_certs`).
    pub fn route_certs(&self, r: &Value) -> Vec<Value> {
        let outs = route_outreach(r);
        let apps = route_apps(r);
        let null = Value::Null;
        let domain = get(r, "domain").unwrap_or(&null);
        let app_cn = get(r, "app_cert_name").unwrap_or(&null);
        let mut certs = Vec::new();
        for m in &outs {
            let node = get(m, "node").unwrap_or(&null);
            let sans: Vec<Value> = [domain.clone(), self.node_ip(node)]
                .into_iter()
                .filter(|v| !v.is_null())
                .collect();
            certs.push(json!({
                "id": get(m, "cert").unwrap_or(&null), "node": node, "type": "client",
                "cn": domain, "role": "outreach", "sans": sans,
            }));
        }
        for m in &apps {
            let node = get(m, "node").unwrap_or(&null);
            let ip = match get(m, "ip") {
                Some(ip) if truthy(Some(ip)) => ip.clone(),
                _ => self.node_ip(node),
            };
            certs.push(json!({
                "id": get(m, "cert").unwrap_or(&null), "node": node, "type": "server",
                "cn": app_cn, "role": "app", "sans": [app_cn, ip],
            }));
        }
        let nginx = json!("nginx");
        let default = json!("default");
        let enabled = !matches!(get(r, "enabled"), Some(Value::Bool(false)));
        let name = get(r, "name").unwrap_or(&null);
        certs
            .into_iter()
            .map(|c| {
                let role = get(&c, "role").and_then(Value::as_str).unwrap_or("");
                let pool =
                    (role == "outreach" && outs.len() > 1) || (role == "app" && apps.len() > 1);
                let group = match get(r, "group") {
                    Some(g) if truthy(Some(g)) => g.clone(),
                    _ if pool => Value::String(format!("{}/{role}", tostring(name))),
                    _ => Value::Null,
                };
                let extra = json!({
                    "service": alt(get(r, "service"), &nginx),
                    "profile": alt(get(r, "profile"), &default),
                    "enabled": enabled, "route": name, "group": group,
                });
                crate::json::merge_values(&c, &extra)
            })
            .collect()
    }

    /// Routes that use a node, as outreach or app member (`route_uses`).
    pub fn routes_using(&self, node: &str) -> Vec<&Value> {
        self.routes()
            .iter()
            .filter(|r| route_uses(r, node))
            .collect()
    }
}

/// `route_outreach`: the outreach pool (old routes name a single member).
pub fn route_outreach(r: &Value) -> Vec<Value> {
    match get(r, "outreach_members") {
        Some(Value::Array(a)) => a.clone(),
        Some(v) if truthy(Some(v)) => Vec::new(),
        _ => {
            let null = Value::Null;
            vec![json!({"node": get(r, "outreach_node").unwrap_or(&null),
                        "cert": get(r, "outreach_cert").unwrap_or(&null)})]
        }
    }
}

/// `route_apps`: the app pool.
pub fn route_apps(r: &Value) -> Vec<Value> {
    match get(r, "app_members") {
        Some(Value::Array(a)) => a.clone(),
        Some(v) if truthy(Some(v)) => Vec::new(),
        _ => {
            let null = Value::Null;
            vec![json!({"node": get(r, "app_node").unwrap_or(&null),
                        "cert": get(r, "app_cert_name").unwrap_or(&null),
                        "ip": get(r, "app_ip").unwrap_or(&null)})]
        }
    }
}

fn member_has(members: &[Value], node: &str) -> bool {
    members
        .iter()
        .any(|m| get(m, "node").and_then(Value::as_str) == Some(node))
}

/// `route_uses`
pub fn route_uses(r: &Value, node: &str) -> bool {
    member_has(&route_outreach(r), node) || member_has(&route_apps(r), node)
}

/// The roles a node has in a route: "outreach", "app" or "outreach + app".
pub fn route_roles(r: &Value, node: &str) -> String {
    let mut roles = Vec::new();
    if member_has(&route_outreach(r), node) {
        roles.push("outreach");
    }
    if member_has(&route_apps(r), node) {
        roles.push("app");
    }
    roles.join(" + ")
}

/// A route with its pools filled in (`route_materialize`).
pub fn route_materialize(r: &Value) -> Value {
    let extra = json!({"outreach_members": route_outreach(r), "app_members": route_apps(r)});
    crate::json::merge_values(r, &extra)
}

/// `obj + {key: value}` for an object value.
pub fn with(v: &Value, key: &str, val: Value) -> Value {
    let mut m: Map<String, Value> = v.as_object().cloned().unwrap_or_default();
    m.insert(key.to_owned(), val);
    Value::Object(m)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::compact;

    fn reg(doc: Value) -> Registry {
        Registry { doc }
    }

    #[test]
    fn route_expansion_matches_reg_defs() {
        let r = reg(json!({"schema": 2,
            "nodes": [{"name": "n1", "ip": "10.0.0.1"}, {"name": "n2", "ip": "10.0.0.2"}],
            "routes": [{"name": "web", "domain": "web.test", "outreach_node": "n1", "app_node": "n2",
                        "app_ip": "10.0.0.2", "app_cert_name": "app_web", "outreach_cert": "out_web"}],
            "certs": [{"id": "api", "node": "n2", "service": "nginx", "type": "server"}]}));
        let c = r.all_certs();
        assert_eq!(
            compact(&c[0]),
            r#"{"id":"out_web","node":"n1","type":"client","cn":"web.test","role":"outreach","sans":["web.test","10.0.0.1"],"service":"nginx","profile":"default","enabled":true,"route":"web","group":null}"#
        );
        assert_eq!(
            compact(&c[1]),
            r#"{"id":"app_web","node":"n2","type":"server","cn":"app_web","role":"app","sans":["app_web","10.0.0.2"],"service":"nginx","profile":"default","enabled":true,"route":"web","group":null}"#
        );
        assert_eq!(
            compact(&c[2]),
            r#"{"route":null,"role":null,"group":null,"enabled":true,"profile":"default","id":"api","node":"n2","service":"nginx","type":"server"}"#
        );
    }

    #[test]
    fn pools_are_groups() {
        let r = reg(json!({"nodes": [], "routes": [{"name": "w", "domain": "d",
            "outreach_members": [{"node": "a", "cert": "c1"}, {"node": "b", "cert": "c2"}],
            "app_members": [{"node": "c", "cert": "c3", "ip": "1.2.3.4"}], "app_cert_name": "x"}]}));
        let c = r.all_certs();
        assert_eq!(c[0]["group"], json!("w/outreach"));
        assert_eq!(c[0]["sans"], json!(["d"]));
        assert_eq!(c[2]["group"], Value::Null);
        assert_eq!(route_roles(&r.routes()[0], "a"), "outreach");
    }
}
