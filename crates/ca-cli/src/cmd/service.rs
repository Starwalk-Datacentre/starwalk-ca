//! `ca service add|set|rm|ls` (commands/service.sh).

use ca_core::json::{self, Value, get, json, tostring};
use ca_core::registry::Kind;
use ca_core::registry::Registry;
use ca_core::render::{Cell, Column, Table, Tone};
use ca_core::templates::Templates;
use ca_core::{Fail, exit};

use super::view::{self, Listing};
use super::{confirm, die, print_json, require_locked, templates, usage, wopts};
use crate::Ctx;
use crate::spec::{CommandSpec, Parsed};

fn node_has_service(reg: &Registry, node: &str, svc: &str) -> bool {
    reg.nodes().iter().any(|n| {
        get(n, "name").and_then(Value::as_str) == Some(node)
            && get(n, "services")
                .and_then(Value::as_array)
                .is_some_and(|a| {
                    a.iter()
                        .any(|s| get(s, "name").and_then(Value::as_str) == Some(svc))
                })
    })
}

/// `service_exists`
pub(super) fn exists(reg: &Registry, node: &str, svc: &str) -> bool {
    node_has_service(reg, node, svc)
}

/// The registry with `f` applied to the `.services` array of every node named `node`.
pub(super) fn with_services(
    reg: &Registry,
    node: &str,
    f: impl Fn(Vec<Value>) -> Vec<Value>,
) -> Value {
    let mut doc = reg.doc.clone();
    if let Some(nodes) = doc.get_mut("nodes").and_then(Value::as_array_mut) {
        for n in nodes
            .iter_mut()
            .filter(|n| get(n, "name").and_then(Value::as_str) == Some(node))
        {
            let cur = match get(n, "services") {
                Some(Value::Array(a)) => a.clone(),
                _ => Vec::new(),
            };
            if let Some(o) = n.as_object_mut() {
                o.insert("services".into(), Value::Array(f(cur)));
            }
        }
    }
    doc
}

/// The registry with service `name` added to `node` from its own template
/// (what `route add` and `route member add` do for members that lack it).
pub(super) fn add_plain(reg: &Registry, node: &str, name: &str) -> Value {
    with_services(reg, node, |mut s| {
        s.push(json!({"name": name, "template": name}));
        s
    })
}

/// `service_json`: the registry entry merged over its template, or the error line(s).
pub(crate) fn service_json(
    reg: &Registry,
    tpl: &Templates,
    node: &str,
    svc: &str,
) -> Result<Value, String> {
    let entry = reg
        .nodes()
        .iter()
        .filter(|n| get(n, "name").and_then(Value::as_str) == Some(node))
        .flat_map(|n| get(n, "services").and_then(Value::as_array).cloned().unwrap_or_default())
        .find(|s| get(s, "name").and_then(Value::as_str) == Some(svc))
        .ok_or_else(|| format!("Service '{svc}' is not registered on node '{node}' — add it: ca service add {svc} --node {node}"))?;
    let tname = json::get_or(&entry, "template", &json::get_or(&entry, "name", ""));
    let t = tpl.service(&tname)?;
    let mut extra = json!({"name": get(&entry, "name").cloned().unwrap_or(Value::Null),
                           "template": get(&t, "name").cloned().unwrap_or(Value::Null)});
    let reload = json::get_or(&entry, "reload", "");
    if !reload.is_empty()
        && let Some(o) = extra.as_object_mut()
    {
        o.insert("reload".into(), json!(reload));
    }
    Ok(json::merge_values(&t, &extra))
}

/// `_service_reload_norm`: one plain command line; a leading `sudo [-n]` is dropped.
fn reload_norm(cmd: &str) -> Result<String, Fail> {
    if cmd.contains('\n') {
        return Err(die(exit::USAGE, "--reload must be a single line"));
    }
    let mut c = cmd;
    if let Some(r) = c.strip_prefix("sudo ") {
        let r = r.trim_start_matches(' ');
        c = match r.strip_prefix("-n ") {
            Some(x) => x.trim_start_matches(' '),
            None => r,
        };
    }
    let safe = c
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || " ._:/=,@+-".contains(ch));
    if !safe || c.is_empty() {
        return Err(die(
            exit::USAGE,
            "--reload must be a plain command (no ; | & $ quotes or redirects); it runs via 'sudo -n' when the node allows it",
        ));
    }
    Ok(c.to_owned())
}

/// `service_add`
pub(super) fn add(ctx: &mut Ctx, p: &Parsed) -> Result<u8, Fail> {
    let tpl = templates(ctx);
    let (svc, node) = (p.get("SERVICE"), p.get("NODE"));
    let template = if p.get("TEMPLATE").is_empty() {
        svc.to_owned()
    } else {
        p.get("TEMPLATE").to_owned()
    };
    if tpl.find("services", &template).is_none() {
        return Err(die(
            exit::PRECOND,
            format!(
                "No service template '{template}' — pick one with --template ({}), e.g. --template generic --reload '<cmd>'",
                tpl.names("services").join(" ")
            ),
        ));
    }
    let t = tpl.service(&template).map_err(|e| die(exit::PRECOND, e))?;
    let reload = if p.get("RELOAD_CMD").is_empty() {
        String::new()
    } else {
        reload_norm(p.get("RELOAD_CMD"))?
    };
    if reload.is_empty() && json::get_or(&t, "reload", "").is_empty() {
        return Err(die(
            exit::USAGE,
            format!("Template '{template}' has no reload command — give one with --reload '<cmd>'"),
        ));
    }
    let (mut reg, lock) = require_locked(ctx)?;
    if reg.node(node).is_none() {
        return Err(die(
            exit::PRECOND,
            format!(
                "{}. Not enrolled yet? ca node add <name> ...",
                reg.not_found(Kind::Node, node)
            ),
        ));
    }
    if exists(&reg, node, svc) {
        return Err(die(
            exit::FAIL,
            format!("Service '{svc}' already exists on '{node}' (change it with: ca service set)"),
        ));
    }
    let mut entry = json!({"name": svc, "template": template});
    if !reload.is_empty()
        && let Some(o) = entry.as_object_mut()
    {
        o.insert("reload".into(), json!(reload));
    }
    let new = with_services(&reg, node, |mut s| {
        s.push(entry.clone());
        s
    });
    reg.write(&wopts(ctx, p), Some(&lock), new)?;
    if p.dry_run {
        return Ok(exit::OK);
    }
    if ctx.out.json {
        let sj = service_json(&reg, &tpl, node, svc).map_err(|e| die(exit::FAIL, e))?;
        print_json(ctx, &json!({"ok": true, "node": node, "service": sj}));
        return Ok(exit::OK);
    }
    ctx.out.ok(&format!(
        "Service '{svc}' added to '{node}' (template: {template})"
    ));
    ctx.out.say(&format!(
        "    Next: ca route add <route> --outreach <node> --app {node} ...   or   ca cert add <id> --node {node} --service {svc} ..."
    ));
    Ok(exit::OK)
}

/// `service_set`
pub(super) fn set(ctx: &mut Ctx, spec: &CommandSpec, p: &Parsed) -> Result<u8, Fail> {
    let tpl = templates(ctx);
    let (svc, node, template, reload_in) = (
        p.get("SERVICE"),
        p.get("NODE"),
        p.get("TEMPLATE"),
        p.get("RELOAD_CMD"),
    );
    let clear = super::flag(p, "CLEAR");
    if template.is_empty() && reload_in.is_empty() && !clear {
        return Err(usage(
            ctx,
            spec,
            "Nothing to change: give --template, --reload or --clear-reload",
        ));
    }
    if !reload_in.is_empty() && clear {
        return Err(usage(ctx, spec, "--reload and --clear-reload conflict"));
    }
    if !template.is_empty() {
        tpl.service(template).map_err(|e| die(exit::USAGE, e))?;
    }
    let reload = if reload_in.is_empty() {
        String::new()
    } else {
        reload_norm(reload_in)?
    };
    let (mut reg, lock) = require_locked(ctx)?;
    if !exists(&reg, node, svc) {
        return Err(die(
            exit::PRECOND,
            format!("Service '{svc}' not found on '{node}'"),
        ));
    }
    let new = with_services(&reg, node, |s| {
        s.into_iter()
            .map(|mut e| {
                if get(&e, "name").and_then(Value::as_str) == Some(svc)
                    && let Some(o) = e.as_object_mut()
                {
                    if !template.is_empty() {
                        o.insert("template".into(), json!(template));
                    }
                    if clear {
                        o.shift_remove("reload");
                    } else if !reload.is_empty() {
                        o.insert("reload".into(), json!(reload));
                    }
                }
                e
            })
            .collect()
    });
    reg.write(&wopts(ctx, p), Some(&lock), new)?;
    if p.dry_run {
        return Ok(exit::OK);
    }
    let merged = match service_json(&reg, &tpl, node, svc) {
        Ok(m) => m,
        Err(e) => {
            ctx.out.err(&e);
            return Err(die(
                exit::PRECOND,
                format!(
                    "Service '{svc}' on '{node}' is now unusable — fix it with: ca service set"
                ),
            ));
        }
    };
    if json::get_or(&merged, "reload", "").is_empty() {
        ctx.out.warn(&format!(
            "Service '{svc}' on '{node}' has no reload command — renew will fail until you set --reload"
        ));
    }
    if ctx.out.json {
        print_json(ctx, &json!({"ok": true, "node": node, "service": merged}));
        return Ok(exit::OK);
    }
    ctx.out.ok(&format!(
        "Service '{svc}' on '{node}' updated (template: {}, reload: {})",
        tostring(get(&merged, "template").unwrap_or(&Value::Null)),
        tostring(get(&merged, "reload").unwrap_or(&Value::Null))
    ));
    Ok(exit::OK)
}

/// `service_rm`
pub(super) fn rm(ctx: &mut Ctx, p: &Parsed) -> Result<u8, Fail> {
    let (svc, node) = (p.get("SERVICE"), p.get("NODE"));
    let (mut reg, lock) = require_locked(ctx)?;
    if !exists(&reg, node, svc) {
        return Err(die(
            exit::PRECOND,
            format!("Service '{svc}' not found on '{node}'"),
        ));
    }
    let mut users: Vec<String> = reg
        .all_certs()
        .iter()
        .filter(|c| {
            get(c, "node").and_then(Value::as_str) == Some(node)
                && get(c, "service").and_then(Value::as_str) == Some(svc)
        })
        .map(|c| {
            if json::truthy(get(c, "route")) {
                format!(
                    "route {}",
                    tostring(get(c, "route").unwrap_or(&Value::Null))
                )
            } else {
                format!("cert {}", tostring(get(c, "id").unwrap_or(&Value::Null)))
            }
        })
        .collect();
    users.sort();
    users.dedup();
    if !users.is_empty() {
        return Err(die(
            exit::FAIL,
            format!(
                "Service '{svc}' on '{node}' is used by: {} — remove those first",
                users.join(", ")
            ),
        ));
    }
    if !p.dry_run && !confirm(ctx, p, &format!("Remove service '{svc}' from '{node}'?"))? {
        ctx.out.say("Aborted.");
        return Ok(exit::OK);
    }
    let new = with_services(&reg, node, |s| {
        s.into_iter()
            .filter(|e| get(e, "name").and_then(Value::as_str) != Some(svc))
            .collect()
    });
    reg.write(&wopts(ctx, p), Some(&lock), new)?;
    if p.dry_run {
        return Ok(exit::OK);
    }
    if ctx.out.json {
        print_json(ctx, &json!({"ok": true, "node": node, "removed": svc}));
        return Ok(exit::OK);
    }
    ctx.out
        .ok(&format!("Service '{svc}' removed from '{node}'"));
    Ok(exit::OK)
}

/// `service_ls`
pub(super) fn ls(ctx: &mut Ctx, p: &Parsed) -> Result<u8, Fail> {
    let listing = Listing::from(p)?;
    let reg = ca_core::registry::require(&ctx.paths)?;
    let tpl = templates(ctx);
    let only = p.get("NODE");
    if !only.is_empty() && reg.node(only).is_none() {
        return Err(die(exit::PRECOND, reg.not_found(Kind::Node, only)));
    }
    let certs = reg.all_certs();
    let mut all = Vec::new();
    for n in reg.nodes() {
        let name = tostring(get(n, "name").unwrap_or(&Value::Null));
        if !only.is_empty() && name != only {
            continue;
        }
        for s in get(n, "services")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
        {
            let sname = tostring(get(&s, "name").unwrap_or(&Value::Null));
            let head = json!({"node": name});
            let mut v = match service_json(&reg, &tpl, &name, &sname) {
                Ok(j) => json::merge_values(&head, &j),
                Err(_) => {
                    json!({"node": name, "name": sname, "template": "?", "error": "template missing or invalid"})
                }
            };
            let ids: Vec<Value> = certs
                .iter()
                .filter(|c| {
                    get(c, "node").and_then(Value::as_str) == Some(name.as_str())
                        && get(c, "service").is_some_and(|x| json::eq(x, &json!(sname)))
                })
                .map(|c| get(c, "id").cloned().unwrap_or(Value::Null))
                .collect();
            v = ca_core::registry::with(&v, "certs", Value::Array(ids));
            all.push(v);
        }
    }
    if ctx.out.json {
        print_json(ctx, &Value::Array(all));
        return Ok(exit::OK);
    }
    if all.is_empty() {
        listing.empty(ctx, "No services registered — see: ca service add --help");
        return Ok(exit::OK);
    }
    let mut t = Table::new(vec![
        Column::new("NODE", 10).keep().shrink(),
        Column::new("SERVICE", 10).keep(),
        Column::new("TEMPLATE", 5),
        Column::new("CERTS", 6),
        Column::new("RELOAD", 4).shrink(),
        Column::new("VALIDATE", 1).wide(),
    ]);
    for s in &all {
        let null = Value::Null;
        let f = |k: &str| tostring(get(s, k).unwrap_or(&null));
        let validate = json::get_or(s, "validate", "");
        let reload = json::get_or(s, "reload", "");
        t.row(vec![
            f("node").into(),
            f("name").into(),
            f("template").into(),
            view::count(
                get(s, "certs")
                    .and_then(Value::as_array)
                    .map_or(0, Vec::len),
            ),
            if reload.is_empty() {
                Cell::toned("none set", Tone::Attention)
            } else {
                Cell::plain(reload)
            },
            if validate.is_empty() {
                Cell::none()
            } else {
                Cell::plain(validate)
            },
        ]);
    }
    listing.print(ctx, &t, 1);
    Ok(exit::OK)
}
