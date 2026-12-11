//! `ca cert add|rm|enable|disable` (commands/cert.sh). `cert revoke` issues a
//! new cert and comes with the renewal engine.

use ca_core::json::{self, Value, get, json, tostring};
use ca_core::{Fail, exit, valid};

use super::service::exists as service_exists;
use super::{
    cert_get, confirm, die, print_json, require_locked, state_write, templates, valid_cert_id,
    wopts,
};
use crate::Ctx;
use crate::spec::Parsed;

/// `cert_add`
pub(super) fn add(ctx: &mut Ctx, p: &Parsed) -> Result<u8, Fail> {
    let (id, node, service, ty) = (p.get("ID"), p.get("NODE"), p.get("SERVICE"), p.get("TYPE"));
    let (profile, group) = (p.get("PROFILE"), p.get("GROUP"));
    if !matches!(ty, "server" | "client" | "both") {
        return Err(die(
            exit::USAGE,
            "--type must be one of: server, client, both",
        ));
    }
    if !valid_cert_id(id) {
        return Err(die(
            exit::USAGE,
            format!("Cert id '{id}' is not usable as a file name"),
        ));
    }
    let mut sans: Vec<String> = p.list("SANS").to_vec();
    for s in &sans {
        if !valid::host(s) {
            return Err(die(
                exit::USAGE,
                format!("--san: '{s}' is not a valid IP or hostname"),
            ));
        }
    }
    for s in p.list("PEERS") {
        if !valid::name(s) {
            return Err(die(
                exit::USAGE,
                format!("--peer: '{s}' is not a valid node name"),
            ));
        }
    }
    let mut cn = p.get("CN").to_owned();
    if cn.is_empty() {
        cn = sans
            .iter()
            .find(|s| s.chars().any(|c| c.is_ascii_alphabetic()) && !s.contains(':'))
            .cloned()
            .unwrap_or_else(|| id.to_owned());
    }
    if sans.is_empty() {
        sans.push(cn.clone());
    }
    let prof = templates(ctx)
        .profile(profile)
        .map_err(|e| die(exit::USAGE, e))?;
    let mut names = vec![cn.clone()];
    names.extend(sans.iter().cloned());
    ca_core::templates::names_check(&prof, &names).map_err(|e| die(exit::USAGE, e))?;

    let (mut reg, lock) = require_locked(ctx)?;
    if reg.node(node).is_none() {
        return Err(die(exit::FAIL, format!("Node '{node}' not found")));
    }
    if !service_exists(&reg, node, service) {
        return Err(die(
            exit::FAIL,
            format!(
                "Service '{service}' not found on '{node}' — add it: ca service add {service} --node {node}"
            ),
        ));
    }
    if reg
        .all_certs()
        .iter()
        .any(|c| get(c, "id").and_then(Value::as_str) == Some(id))
    {
        return Err(die(
            exit::FAIL,
            format!("Cert '{id}' already exists (see: ca cert show {id})"),
        ));
    }
    let mut cert = json!({
        "id": id, "node": node, "service": service, "type": ty, "cn": cn, "sans": sans,
        "peers": p.list("PEERS"), "profile": profile, "enabled": true,
        "created_at": ca_core::time::Utc::from_unix(ca_core::time::now()).iso(),
    });
    if !group.is_empty()
        && let Some(o) = cert.as_object_mut()
    {
        o.insert("group".into(), json!(group));
    }
    let mut certs = match get(&reg.doc, "certs") {
        Some(v) if json::truthy(Some(v)) => v.as_array().cloned().unwrap_or_default(),
        _ => Vec::new(),
    };
    certs.push(cert.clone());
    let new = ca_core::registry::with(&reg.doc, "certs", Value::Array(certs));
    reg.write(&wopts(ctx, p), Some(&lock), new)?;
    if p.dry_run {
        return Ok(exit::OK);
    }
    if ctx.out.json {
        print_json(ctx, &json!({"ok": true, "cert": cert}));
        return Ok(exit::OK);
    }
    ctx.out.ok(&format!(
        "Cert '{id}' added: {node} → {service}  type={ty}  cn={cn}  sans={}  profile={profile}",
        sans.join(",")
    ));
    ctx.out.say(&format!("    Issue now: ca renew --cert {id}"));
    Ok(exit::OK)
}

/// `.certs |= map(select(.id != $id))`
fn without_cert(doc: &Value, id: &str) -> Value {
    let certs: Vec<Value> = get(doc, "certs")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter(|c| get(c, "id").and_then(Value::as_str) != Some(id))
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    ca_core::registry::with(doc, "certs", Value::Array(certs))
}

/// `cert_rm`
pub(super) fn rm(ctx: &mut Ctx, p: &Parsed) -> Result<u8, Fail> {
    let id = p.get("ID");
    let (mut reg, lock) = require_locked(ctx)?;
    let c = cert_get(&reg, id)?;
    let route = json::get_or(&c, "route", "");
    if !route.is_empty() {
        return Err(die(
            exit::FAIL,
            format!(
                "Cert '{id}' belongs to route '{route}' — remove the route instead: ca route rm {route}"
            ),
        ));
    }
    let q = format!(
        "Remove cert '{id}' ({} → {})?",
        tostring(get(&c, "node").unwrap_or(&Value::Null)),
        tostring(get(&c, "service").unwrap_or(&Value::Null))
    );
    if !p.dry_run && !confirm(ctx, p, &q)? {
        ctx.out.say("Aborted.");
        return Ok(exit::OK);
    }
    let new = without_cert(&reg.doc, id);
    reg.write(&wopts(ctx, p), Some(&lock), new)?;
    if p.dry_run {
        return Ok(exit::OK);
    }
    state_write(ctx, p, |st| ca_core::state::forget_cert(st, id));
    if ctx.out.json {
        print_json(ctx, &json!({"ok": true, "removed": id}));
        return Ok(exit::OK);
    }
    ctx.out.ok(&format!("Cert '{id}' removed"));
    Ok(exit::OK)
}

/// `_cert_set_enabled` (cert enable / cert disable)
pub(super) fn set_enabled(ctx: &mut Ctx, p: &Parsed, on: bool) -> Result<u8, Fail> {
    let id = p.get("ID");
    let (mut reg, lock) = require_locked(ctx)?;
    let c = cert_get(&reg, id)?;
    let route = json::get_or(&c, "route", "");
    let mut doc = reg.doc.clone();
    if route.is_empty() {
        if let Some(certs) = doc.get_mut("certs").and_then(Value::as_array_mut) {
            for c in certs
                .iter_mut()
                .filter(|c| get(c, "id").and_then(Value::as_str) == Some(id))
            {
                if let Some(o) = c.as_object_mut() {
                    o.insert("enabled".into(), json!(on));
                }
            }
        }
    } else if let Some(routes) = doc.get_mut("routes").and_then(Value::as_array_mut) {
        for r in routes
            .iter_mut()
            .filter(|r| get(r, "name").and_then(Value::as_str) == Some(route.as_str()))
        {
            if let Some(o) = r.as_object_mut() {
                if on {
                    o.shift_remove("enabled");
                } else {
                    o.insert("enabled".into(), json!(false));
                }
            }
        }
    }
    reg.write(&wopts(ctx, p), Some(&lock), doc)?;
    if p.dry_run {
        return Ok(exit::OK);
    }
    if ctx.out.json {
        print_json(
            ctx,
            &json!({"ok": true, "id": id, "enabled": on, "route": route}),
        );
        return Ok(exit::OK);
    }
    let what = if route.is_empty() {
        format!("Cert '{id}'")
    } else {
        format!("Route '{route}' (both of its certs)")
    };
    if on {
        ctx.out.ok(&format!("{what} enabled for renewals"));
    } else {
        ctx.out.ok(&format!("{what} disabled — renew skips it"));
    }
    Ok(exit::OK)
}
