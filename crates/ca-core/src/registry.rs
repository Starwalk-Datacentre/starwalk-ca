//! The registry (`registry.json`, schema 2): desired state — nodes, routes and
//! standalone certs; lib/registry.sh is the reference.
//!
//! A route expands into certs (one client cert per outreach member, one server
//! cert per app member); `all_certs` is the one place that expansion happens,
//! with the same fields, defaults and key order as the jq in `REG_DEFS`.

use serde_json::{Map, Value, json};

use crate::json::{alt, get, tostring, truthy};
use crate::out::Out;
use crate::paths::Paths;
use crate::store::{self, Lock, LockError};
use crate::{Fail, VERSION, exit};

/// What `Registry::not_found` is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Node,
    Cert,
    Route,
}

fn get_name(v: &Value, key: &str) -> String {
    get(v, key).and_then(Value::as_str).unwrap_or("").to_owned()
}

/// How many single-character edits turn `a` into `b` (insert, delete, change).
fn distance(a: &str, b: &str) -> usize {
    let b: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.chars().enumerate() {
        let mut cur = vec![i + 1];
        for (j, cb) in b.iter().enumerate() {
            let sub = prev.get(j).copied().unwrap_or(0) + usize::from(ca != *cb);
            let del = prev.get(j + 1).copied().unwrap_or(0) + 1;
            let ins = cur.get(j).copied().unwrap_or(0) + 1;
            cur.push(sub.min(del).min(ins));
        }
        prev = cur;
    }
    prev.last().copied().unwrap_or(0)
}

/// The name in `known` closest to `name`: a couple of typos away, or the one name it is the
/// start of (`web` for `web-01`). `None` when nothing is close, or several names are equally so.
fn nearest(name: &str, known: &[String]) -> Option<String> {
    let lower = name.to_lowercase();
    if lower.is_empty() {
        return None;
    }
    let mut best: Option<(usize, &String)> = None;
    let mut tie = false;
    for k in known.iter().filter(|k| !k.is_empty()) {
        let kl = k.to_lowercase();
        let d = if lower.len() >= 3 && (kl.starts_with(&lower) || lower.starts_with(&kl)) {
            1
        } else {
            distance(&lower, &kl)
        };
        if d > 2 || d >= lower.chars().count() {
            continue;
        }
        match best {
            Some((bd, _)) if d > bd => {}
            Some((bd, _)) if d == bd => tie = true,
            _ => {
                best = Some((d, k));
                tie = false;
            }
        }
    }
    best.filter(|_| !tie).map(|(_, k)| k.clone())
}

/// The registry lock, held (`registry_lock`).
#[derive(Debug)]
pub struct RegLock(#[allow(dead_code)] Lock);

/// `registry_lock`: wait up to 30 s for other ca processes (Bash ones too).
pub fn lock(paths: &Paths) -> Result<RegLock, Fail> {
    match Lock::acquire(&paths.registry_lock, std::time::Duration::from_secs(30)) {
        Ok(l) => Ok(RegLock(l)),
        Err(LockError::Busy) => Err(Fail::new(
            exit::PRECOND,
            "Registry is locked by another ca process (waited 30s)".into(),
        )),
        Err(LockError::Open(e)) => Err(Fail::new(
            exit::PRECOND,
            format!(
                "Cannot open the registry lock {}: {e}",
                paths.registry_lock.display()
            ),
        )),
    }
}

/// How a write is done: where, what to print, and whether only to show it.
#[derive(Debug, Clone, Copy)]
pub struct WriteOpts<'a> {
    pub paths: &'a Paths,
    pub out: &'a Out,
    pub dry_run: bool,
}

/// `ha_refuse`: a standby or fenced control plane changes nothing.
pub fn ha_refuse(paths: &Paths, role: &str) -> Fail {
    if role == "fenced" && crate::ha::released(paths) {
        return Fail::new(
            exit::PRECOND,
            "This host was released as a standby: its CA keys and passphrase are gone and it changes nothing. To use it as a standby again, enroll it from a primary: ca ha standby add --host <this host>".into(),
        );
    }
    if role == "fenced" {
        return Fail::new(
            exit::PRECOND,
            format!(
                "This control plane was fenced: a newer one took over (epoch {} is out of date). It changes nothing. Re-adopt it as a standby from the new primary: ca ha standby add --host <this host> --force",
                tostring(&crate::ha::registry_epoch(paths))
            ),
        );
    }
    if role == "damaged" {
        return Fail::new(
            exit::PRECOND,
            format!(
                "{} is there but cannot be read as a role, so this control plane cannot tell whether it is a primary or a copy of one. It changes nothing until that is settled. A standby copy: sudo ca ha standby leave --force. A primary or a lone CA: restore the file from a backup, or remove it on purpose",
                paths.ha_dir.join("role.json").display()
            ),
        );
    }
    if role != "standby" {
        return Fail::new(
            exit::PRECOND,
            format!(
                "This control plane has the HA role '{role}', which this release does not know. It changes nothing: use the release that set it"
            ),
        );
    }
    let rj = crate::ha::role_json(paths);
    let primary = crate::json::get_or(&rj, "primary_host", "the primary");
    Fail::new(
        exit::PRECOND,
        format!(
            "This control plane is a standby of {primary} — it changes nothing. Make the change on the primary, or take over: ca ha promote"
        ),
    )
}

/// A loaded, schema-2 registry.
#[derive(Debug, Clone)]
pub struct Registry {
    pub doc: Value,
}

static EMPTY_LIST: Vec<Value> = Vec::new();

/// An empty registry as `ca init` writes it (`REGISTRY_EMPTY`).
pub const EMPTY: &str = r#"{"schema":2,"nodes":[],"routes":[],"certs":[]}"#;

/// `.key[]?` of an array field (nothing for a missing or non-array value).
fn items<'a>(v: &'a Value, key: &str) -> &'a [Value] {
    get(v, key)
        .and_then(Value::as_array)
        .map_or(&EMPTY_LIST, Vec::as_slice)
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
        // upgraded on first use, by any command (as 1.2.x does)
        "1" => crate::upgrade::upgrade(paths, doc),
        s => Err(Fail::new(
            exit::PRECOND,
            format!(
                "Registry schema {s} is newer than this ca ({VERSION}) understands — upgrade ca"
            ),
        )),
    }
}

impl Registry {
    /// `registry_write`: replace the registry with `new` — atomically, keeping
    /// `registry.json.bak`, under the lock (taken here if `held` is None). With
    /// `--dry-run` only the change is shown, as `diff -u` of the sorted JSON.
    pub fn write(
        &mut self,
        w: &WriteOpts<'_>,
        held: Option<&RegLock>,
        new: Value,
    ) -> Result<(), Fail> {
        if std::env::var_os("CA_HA_BYPASS").is_none_or(|v| v.is_empty()) {
            let role = crate::ha::role(w.paths);
            if crate::ha::blocks_changes(&role) {
                return Err(ha_refuse(w.paths, &role));
            }
        }
        self.write_unchecked(w, held, new)
    }

    /// Like [`Registry::write`], but never refused for a standby or fenced
    /// role: HA's own takeover (`CA_HA_BYPASS=1 registry_write` in
    /// lib/ha.sh), which is exactly how a standby stops being one.
    pub fn write_unchecked(
        &mut self,
        w: &WriteOpts<'_>,
        held: Option<&RegLock>,
        new: Value,
    ) -> Result<(), Fail> {
        let _own = match held {
            Some(_) => None,
            None => Some(lock(w.paths)?),
        };
        let failed = || {
            Fail::new(
                exit::FAIL,
                "Registry update failed — registry left unchanged".into(),
            )
        };
        if !new.is_object() {
            return Err(failed());
        }
        if w.dry_run {
            w.out.say("[dry-run] registry change:");
            let d = crate::diff::unified(
                &crate::json::pretty_sorted(&self.doc),
                &crate::json::pretty_sorted(&new),
                "nodes.json",
                "nodes.json (proposed)",
            );
            let indented: String = d.lines().map(|l| format!("    {l}\n")).collect();
            w.out.stderr(&indented);
            return Ok(());
        }
        let reg = &w.paths.registry;
        let tmp = store::stage(reg, ".registry.json.", crate::json::pretty(&new).as_bytes())
            .map_err(|_| failed())?;
        if store::is_root() {
            store::chown_like(&tmp, reg);
        }
        let mut bak = reg.as_os_str().to_owned();
        bak.push(".bak");
        let _ = store::backup_copy(reg, std::path::Path::new(&bak));
        std::fs::rename(&tmp, reg).map_err(|_| {
            let _ = std::fs::remove_file(&tmp);
            failed()
        })?;
        self.doc = new;
        Ok(())
    }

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

    /// The error text for a name that is not in the registry: what is missing, the closest name
    /// that exists (when one is close), and the command that lists them.
    #[must_use]
    pub fn not_found(&self, kind: Kind, name: &str) -> String {
        let (word, list) = match kind {
            Kind::Node => ("Node", "ca node ls"),
            Kind::Cert => ("Cert", "ca cert ls"),
            Kind::Route => ("Route", "ca route ls"),
        };
        let known: Vec<String> = match kind {
            Kind::Node => self.nodes().iter().map(|n| get_name(n, "name")).collect(),
            Kind::Route => self.routes().iter().map(|r| get_name(r, "name")).collect(),
            Kind::Cert => self.all_certs().iter().map(|c| get_name(c, "id")).collect(),
        };
        match nearest(name, &known) {
            Some(near) => {
                format!("{word} '{name}' not found — did you mean '{near}'? (see: {list})")
            }
            None => format!("{word} '{name}' not found (see: {list})"),
        }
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
    fn a_missing_name_says_what_exists_and_the_closest_one() {
        let r = reg(json!({"schema": 2,
            "nodes": [{"name": "web-01", "ip": "10.0.0.1"}, {"name": "db-01", "ip": "10.0.0.2"},
                      {"name": "db-02", "ip": "10.0.0.3"}],
            "routes": [{"name": "shop", "domain": "shop.test", "outreach_node": "web-01",
                        "app_node": "db-01", "app_ip": "10.0.0.2", "app_cert_name": "app_shop",
                        "outreach_cert": "out_shop"}],
            "certs": []}));
        // a typo, and the start of a name
        assert_eq!(
            r.not_found(Kind::Node, "web-1"),
            "Node 'web-1' not found — did you mean 'web-01'? (see: ca node ls)"
        );
        assert!(
            r.not_found(Kind::Node, "web")
                .contains("did you mean 'web-01'")
        );
        assert!(
            r.not_found(Kind::Node, "WEB-01")
                .contains("did you mean 'web-01'")
        );
        // two names are as close: no guess
        assert_eq!(
            r.not_found(Kind::Node, "db-03"),
            "Node 'db-03' not found (see: ca node ls)"
        );
        // nothing is close
        assert_eq!(
            r.not_found(Kind::Node, "nope"),
            "Node 'nope' not found (see: ca node ls)"
        );
        // routes and certs (route certs included) have their own list command
        assert!(
            r.not_found(Kind::Route, "shpo")
                .contains("did you mean 'shop'? (see: ca route ls)")
        );
        assert!(
            r.not_found(Kind::Cert, "app_shp")
                .contains("did you mean 'app_shop'? (see: ca cert ls)")
        );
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

    use crate::out::Out;
    use crate::paths::Paths;
    use crate::testutil::Dir;

    fn opts<'a>(paths: &'a Paths, out: &'a Out, dry_run: bool) -> WriteOpts<'a> {
        WriteOpts {
            paths,
            out,
            dry_run,
        }
    }

    fn files_like(dir: &std::path::Path, prefix: &str) -> usize {
        std::fs::read_dir(dir).map_or(0, |d| {
            d.flatten()
                .filter(|e| e.file_name().to_string_lossy().starts_with(prefix))
                .count()
        })
    }

    /// A made registry file in a private install, and the loaded registry.
    fn fresh() -> (Dir, Paths, Registry) {
        let d = Dir::new("registry");
        let paths = d.paths();
        std::fs::write(&paths.registry, EMPTY).ok();
        let r = require(&paths).expect("a fresh registry loads");
        (d, paths, r)
    }

    #[test]
    fn a_write_replaces_the_file_and_keeps_a_backup() {
        let (_d, paths, mut r) = fresh();
        let out = Out::default();
        let new = json!({"schema": 2, "nodes": [{"name": "a"}], "routes": [], "certs": []});
        r.write(&opts(&paths, &out, false), None, new.clone())
            .expect("written");
        assert_eq!(require(&paths).expect("reloads").doc, new);
        let bak = std::fs::read_to_string(format!("{}.bak", paths.registry.display()))
            .expect("a backup of what was there");
        assert_eq!(crate::json::parse(&bak), crate::json::parse(EMPTY));
        // no half-written temp file is left behind
        let dir = paths.registry.parent().expect("a directory");
        assert_eq!(files_like(dir, ".registry.json."), 0);
    }

    #[test]
    fn values_are_data_never_code() {
        let (_d, paths, mut r) = fresh();
        let out = Out::default();
        let name = "\"; .nodes = [] | \"";
        let new = json!({"schema": 2, "nodes": [{"name": name}], "routes": [], "certs": []});
        r.write(&opts(&paths, &out, false), None, new)
            .expect("written");
        assert_eq!(
            require(&paths).expect("reloads").doc["nodes"][0]["name"],
            json!(name)
        );
    }

    #[test]
    fn something_that_is_not_an_object_is_refused_and_nothing_changes() {
        let (_d, paths, mut r) = fresh();
        let out = Out::default();
        let before = std::fs::read(&paths.registry).expect("reads");
        for bad in [json!([]), json!(null), json!("x"), json!(3)] {
            let e = r
                .write(&opts(&paths, &out, false), None, bad)
                .expect_err("refused");
            assert_eq!(e.code, exit::FAIL);
        }
        assert_eq!(std::fs::read(&paths.registry).expect("reads"), before);
        assert_eq!(
            files_like(paths.registry.parent().expect("dir"), ".registry.json."),
            0
        );
    }

    #[test]
    fn a_dry_run_writes_nothing() {
        let (_d, paths, mut r) = fresh();
        let out = Out::default();
        let before = std::fs::read(&paths.registry).expect("reads");
        let new = json!({"schema": 2, "nodes": [{"name": "x"}], "routes": [], "certs": []});
        r.write(&opts(&paths, &out, true), None, new)
            .expect("shown");
        assert_eq!(std::fs::read(&paths.registry).expect("reads"), before);
        assert!(!std::path::Path::new(&format!("{}.bak", paths.registry.display())).exists());
    }

    #[test]
    fn many_writers_lose_no_update() {
        let (_d, paths, _r) = fresh();
        std::thread::scope(|s| {
            for i in 0..12 {
                let paths = &paths;
                s.spawn(move || {
                    let out = Out::default();
                    // what every command does: lock, read, change, write while holding the lock.
                    // It waits far longer than a command does (30 s): writers on a machine that is
                    // busy with something else must not time out in a test
                    let held = RegLock(
                        Lock::acquire(&paths.registry_lock, std::time::Duration::from_secs(300))
                            .expect("the lock"),
                    );
                    let mut r = require(paths).expect("reads");
                    let mut doc = r.doc.clone();
                    if let Some(a) = doc["nodes"].as_array_mut() {
                        a.push(json!({"name": format!("n{i}")}));
                    }
                    r.write(&opts(paths, &out, false), Some(&held), doc)
                        .expect("written");
                });
            }
        });
        let doc = require(&paths).expect("still valid JSON").doc;
        let mut names: Vec<String> = doc["nodes"]
            .as_array()
            .expect("nodes")
            .iter()
            .filter_map(|n| n["name"].as_str().map(str::to_owned))
            .collect();
        names.sort();
        names.dedup();
        assert_eq!(names.len(), 12, "an update was lost");
    }

    #[test]
    fn a_missing_corrupt_or_newer_registry_is_exit_3() {
        let d = Dir::new("registry-bad");
        let paths = d.paths();
        let e = require(&paths).expect_err("no file");
        assert_eq!(e.code, exit::PRECOND);
        assert!(e.msg.contains("Registry not found"), "{}", e.msg);
        for (text, want) in [
            ("{\"nodes\": [", "not valid JSON"),
            ("", "not valid JSON"),
            ("[]", "not valid JSON"),
            ("null", "not valid JSON"),
            ("{\"schema\": 99, \"nodes\": []}", "newer than this ca"),
        ] {
            std::fs::write(&paths.registry, text).ok();
            let e = require(&paths).expect_err(text);
            assert_eq!(e.code, exit::PRECOND, "{text}");
            assert!(e.msg.contains(want), "{text}: {}", e.msg);
        }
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
