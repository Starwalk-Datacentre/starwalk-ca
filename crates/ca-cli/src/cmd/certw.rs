//! `ca cert add|rm|enable|disable|revoke` (commands/cert.sh).

use ca_core::json::{self, Value, get, json, tostring};
use ca_core::registry::Kind;
use ca_core::{Fail, exit, valid};

use super::service::exists as service_exists;
use super::{
    cert_get, confirm, die, print_json, profile_arg, require_locked, state_write, templates,
    valid_cert_id, wopts,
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
    let prof = profile_arg(&templates(ctx), profile)?;
    let mut names = vec![cn.clone()];
    names.extend(sans.iter().cloned());
    ca_core::templates::names_check(&prof, &names).map_err(|e| die(exit::USAGE, e))?;

    let (mut reg, lock) = require_locked(ctx)?;
    if reg.node(node).is_none() {
        return Err(die(exit::PRECOND, reg.not_found(Kind::Node, node)));
    }
    if !service_exists(&reg, node, service) {
        return Err(die(
            exit::PRECOND,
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
    let mut revoked_n = 0;
    if !p.dry_run {
        // removing a cert revokes what was issued for it that has not expired
        revoked_n =
            super::ledger::revoke(ctx, &[id.to_owned()], None, "cert rm", None).map_err(|e| {
                die(
                    exit::FAIL,
                    format!("Nothing was removed: the ledger refused: {e}"),
                )
            })?;
    }
    let new = without_cert(&reg.doc, id);
    reg.write(&wopts(ctx, p), Some(&lock), new)?;
    if p.dry_run {
        return Ok(exit::OK);
    }
    state_write(ctx, p, |st| ca_core::state::forget_cert(st, id));
    if revoked_n > 0 {
        super::ledger::refresh_list(ctx);
    }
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

// ── revoke ──────────────────────────────────────────────────────────────────
// There is no OCSP, and only a service that checks the revocation list refuses the old cert
// (short lifetimes are the revocation for the rest). Revoking replaces the cert at once with a new key made on the node,
// records the old serial (in state.json and in the ledger the list is built from), and with
// --remove takes a standalone cert off the node and out of the registry altogether.

/// `.certs[$id].<key> // ""` of state.json.
fn state_fact(ctx: &Ctx, id: &str, key: &str) -> String {
    let st = ca_core::state::State::load(&ctx.paths);
    get(&st.doc, "certs")
        .and_then(|c| get(c, id))
        .and_then(|c| get(c, key))
        .filter(|v| json::truthy(Some(v)))
        .map(tostring)
        .unwrap_or_default()
}

/// `cert_revoke`
pub(super) fn revoke(ctx: &mut Ctx, p: &Parsed) -> Result<u8, Fail> {
    let (id, reason, remove) = (p.get("ID"), p.get("REASON"), super::flag(p, "REMOVE"));
    if reason.chars().any(char::is_control) {
        return Err(die(
            exit::USAGE,
            "--reason may not contain control characters",
        ));
    }
    let reg = ca_core::registry::require(&ctx.paths)?;
    let c = cert_get(&reg, id)?;
    let route = json::get_or(&c, "route", "");
    let enabled = get(&c, "enabled") != Some(&Value::Bool(false));
    let node = tostring(get(&c, "node").unwrap_or(&Value::Null));
    if !route.is_empty() && remove {
        return Err(die(
            exit::USAGE,
            format!(
                "Cert '{id}' belongs to route '{route}': revoke it without --remove, or take its node out of the route (ca route member rm) or remove the route"
            ),
        ));
    }
    if !enabled && !remove {
        return Err(die(
            exit::PRECOND,
            format!(
                "Cert '{id}' is disabled: enable it first (ca cert enable {id}) to replace it, or use --remove"
            ),
        ));
    }
    let old_serial = state_fact(ctx, id, "serial");
    let old_until = state_fact(ctx, id, "not_after");

    let o = &ctx.out;
    o.say("");
    let in_route = if route.is_empty() {
        String::new()
    } else {
        format!(", route {route}")
    };
    o.say(&format!("  Revoke {id} ({node}{in_route})"));
    let until = if old_until.is_empty() {
        String::new()
    } else {
        format!("  (valid until {old_until})")
    };
    let shown = if old_serial.is_empty() {
        "none issued yet"
    } else {
        &old_serial
    };
    o.say(&format!("    old serial:  {shown}{until}"));
    if remove {
        o.say(&format!(
            "    then:        delete its files on {node} and remove it from the registry"
        ));
    } else {
        o.say(&format!(
            "    then:        issue a new cert with a new key on {node}, right now"
        ));
    }
    if !old_serial.is_empty() {
        o.say("    note:        the CA puts the old serial on its revocation list (ca crl show), which goes now to the nodes of routes that check it (ca route set), and to each other node with its next renewal (all of them now: ca trust push --all). A service that does not check the list accepts the old certificate until it expires, and so anyone holding its key can use it there until then");
    }
    o.say("");
    if p.dry_run {
        o.say("[dry-run] nothing changed");
        return Ok(exit::OK);
    }
    if !confirm(ctx, p, &format!("Revoke {id}?"))? {
        ctx.out.say("Aborted.");
        return Ok(exit::OK);
    }

    // written down before anything else happens: what follows can fail half way, and a revocation
    // that was asked for must not be missing from the ledger. Every certificate of the id that has
    // not expired is revoked, not only the current one (or just --serial)
    let serial = p.get("SERIAL");
    let revoked_n = super::ledger::revoke(
        ctx,
        &[id.to_owned()],
        (!serial.is_empty()).then_some(serial),
        "cert revoke",
        (!reason.is_empty()).then_some(reason),
    )
    .map_err(|e| {
        die(
            exit::FAIL,
            format!("Nothing was revoked: the ledger refused: {e}"),
        )
    })?;

    let mut rc: i32 = 0;
    let (mut replaced, mut removed) = (false, false);
    let mut new_serial = String::new();
    if remove {
        let entry = reg.node(&node).cloned().unwrap_or(Value::Null);
        let is_agent = json::truthy(get(&entry, "agent"))
            && !tostring(get(&entry, "agent").unwrap_or(&Value::Null)).is_empty();
        if is_agent {
            crate::remote::prepare(&ctx.paths);
            let opts = crate::remote::options(&ctx.paths);
            let link =
                crate::remote::Link::node(&node, &entry, &opts, &crate::remote::epoch(&reg.doc));
            let r = crate::remote::agent_raw(&link, &["remove", id], b"");
            link.close();
            for (is_err, m) in &r.notes {
                if *is_err {
                    ctx.out.err(m);
                } else {
                    ctx.out.warn(m);
                }
            }
            if r.code == 0 {
                removed = true;
            } else {
                ctx.out.err(&format!(
                    "Could not delete {id} on {node} — remove /etc/certs/{id}.* there by hand"
                ));
                rc = i32::from(exit::FAIL);
            }
        } else {
            ctx.out.warn(&format!(
                "{node} runs no agent: delete its files for {id} by hand (ca node upgrade {node} installs the agent)"
            ));
        }
        let (mut reg, lock) = require_locked(ctx)?;
        let new = without_cert(&reg.doc, id);
        reg.write(&wopts(ctx, p), Some(&lock), new)?;
        state_write(ctx, p, |st| ca_core::state::forget_cert(st, id));
    } else {
        rc = super::renew_child(ctx, id);
        new_serial = state_fact(ctx, id, "serial");
        replaced = rc == 0 && !new_serial.is_empty() && new_serial != old_serial;
    }

    if !old_serial.is_empty() {
        let opt = |s: &str| {
            if s.is_empty() {
                Value::Null
            } else {
                Value::from(s)
            }
        };
        let rec = json!({
            "id": id, "serial": old_serial, "not_after": opt(&old_until),
            "at": ca_core::time::Utc::from_unix(ca_core::time::now()).iso(),
            "reason": opt(reason), "replaced_by": opt(if replaced { &new_serial } else { "" }),
            "removed": removed,
        });
        state_write(ctx, p, |st| {
            if let Some(o) = st.as_object_mut() {
                let list = o
                    .entry("revoked")
                    .or_insert_with(|| Value::Array(Vec::new()));
                if !list.is_array() {
                    // (`.revoked // []`: false and null start a new list)
                    *list = Value::Array(Vec::new());
                }
                if let Some(a) = list.as_array_mut() {
                    a.push(rec);
                }
            }
        });
    }

    // a revocation is only worth something once it is on the list: make it now, not at the next run
    // (and on the nodes whose services read it: the one the certificate was for has its new one now)
    let mut without_list = Vec::new();
    if (revoked_n > 0 || !old_serial.is_empty())
        && let Ok(conf) = ca_core::conf::Config::load(&ctx.paths, &|w| ctx.out.warn(w))
    {
        super::crl_keep_current(ctx, &conf, None);
        without_list = super::crl::deliver_now(ctx, &conf);
    }
    let opt = |s: &str| {
        if s.is_empty() {
            Value::Null
        } else {
            Value::from(s)
        }
    };
    if ctx.out.json {
        print_json(
            ctx,
            &json!({"ok": rc == 0, "id": id, "old_serial": opt(&old_serial),
                    "new_serial": opt(&new_serial), "replaced": replaced, "removed": removed,
                    "old_valid_until": opt(&old_until), "serials_revoked": revoked_n,
                    "nodes_without_list": without_list}),
        );
    } else if remove {
        if rc == 0 {
            ctx.out.ok(&format!("Cert '{id}' revoked and removed"));
        }
    } else if replaced {
        let old = if old_serial.is_empty() {
            String::new()
        } else {
            format!("; the old one ({old_serial}) expires {old_until}")
        };
        ctx.out.ok(&format!(
            "Cert '{id}' replaced: serial {new_serial} (new key on {node}){old}"
        ));
    } else {
        ctx.out.err(&format!(
            "Cert '{id}' was NOT replaced — the renewal above failed; the old cert is still in use"
        ));
    }
    Ok(u8::try_from(rc).unwrap_or(exit::FAIL))
}
