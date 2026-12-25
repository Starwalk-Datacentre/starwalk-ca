//! `ca node rm` (commands/node.sh). The verbs that talk to a node (add, pin,
//! set, upgrade) come with the SSH client.

use std::io::Write as _;
use std::path::Path;

use ca_core::json::{self, Value, get, json, tostring};
use ca_core::registry::Kind;
use ca_core::registry::{route_apps, route_materialize, route_outreach, route_uses, with};
use ca_core::{Fail, exit};

use super::{confirm, die, flag, print_json, require_locked, wopts};
use crate::Ctx;
use crate::spec::Parsed;

/// `shred -u`: overwrite, flush, then unlink (falls back to a plain unlink).
fn shred(p: &Path) {
    if let Ok(meta) = std::fs::metadata(p)
        && let Ok(mut f) = std::fs::OpenOptions::new().write(true).open(p)
    {
        let len = usize::try_from(meta.len()).unwrap_or(0);
        let mut buf = vec![0u8; len];
        let _ = rustix::rand::getrandom(&mut buf, rustix::rand::GetRandomFlags::empty());
        let _ = f.write_all(&buf).and_then(|()| f.sync_all());
    }
    let _ = std::fs::remove_file(p);
}

/// `node_rm`
#[allow(clippy::too_many_lines)]
pub(super) fn rm(ctx: &mut Ctx, p: &Parsed) -> Result<u8, Fail> {
    let name = p.get("NAME");
    let (purge, with_routes) = (flag(p, "PURGE"), flag(p, "WITH_ROUTES"));
    let (mut reg, lock) = require_locked(ctx)?;
    let Some(node) = reg.node(name).cloned() else {
        return Err(die(exit::PRECOND, reg.not_found(Kind::Node, name)));
    };
    let key = json::get_or(&node, "key", "");
    let ip = tostring(get(&node, "ip").unwrap_or(&Value::Null));
    let port = json::get_or(&node, "ssh_port", "22");
    let routes: Vec<String> = reg
        .routes_using(name)
        .iter()
        .map(|r| tostring(get(r, "name").unwrap_or(&Value::Null)))
        .collect();
    let certs: Vec<String> = get(&reg.doc, "certs")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter(|c| get(c, "node").and_then(Value::as_str) == Some(name))
                .map(|c| tostring(get(c, "id").unwrap_or(&Value::Null)))
                .collect()
        })
        .unwrap_or_default();
    if routes.len() + certs.len() > 0 && !with_routes {
        if !routes.is_empty() {
            ctx.out.err(&format!(
                "Node '{name}' is used by {} route(s): {}",
                routes.len(),
                routes.join(" ")
            ));
        }
        if !certs.is_empty() {
            ctx.out.err(&format!(
                "Node '{name}' has {} cert(s): {}",
                certs.len(),
                certs.join(" ")
            ));
        }
        ctx.out
            .err("  Removing it would leave those failing on every renewal.");
        return Err(die(
            exit::FAIL,
            "  Re-run with --with-routes to remove them too.",
        ));
    }
    let o = &ctx.out;
    o.say("");
    o.say(&format!("  Node to remove:   {name} ({ip})"));
    if !routes.is_empty() {
        o.say(&format!(
            "  Routes using it:  {} (removed if it is the only member of a pool, otherwise just left)",
            routes.join(" ")
        ));
    }
    if !certs.is_empty() {
        o.say(&format!("  Certs to remove:  {}", certs.join(" ")));
    }
    if purge {
        o.say(&format!("  Keypair will be shredded: {key}"));
    }
    o.say("");
    if !p.dry_run && !confirm(ctx, p, &format!("Remove node '{name}'?"))? {
        ctx.out.say("Aborted.");
        return Ok(exit::OK);
    }
    let mut revoked_n = 0;
    if !p.dry_run && !certs.is_empty() {
        // removing a node revokes what was issued for its certs that has not expired
        revoked_n = super::ledger::revoke(ctx, &certs, None, "node rm", None).map_err(|e| {
            die(
                exit::FAIL,
                format!("Nothing was removed: the ledger refused: {e}"),
            )
        })?;
    }

    // a route loses the node from its pools, and goes away only if that empties a pool
    let keep_node = |v: &Value| get(v, "node").and_then(Value::as_str) != Some(name);
    let nodes: Vec<Value> = reg
        .nodes()
        .iter()
        .filter(|n| get(n, "name").and_then(Value::as_str) != Some(name))
        .cloned()
        .collect();
    let routes_new: Vec<Value> = reg
        .routes()
        .iter()
        .filter_map(|r| {
            if !route_uses(r, name) {
                return Some(r.clone());
            }
            let r = route_materialize(r);
            let outs: Vec<Value> = route_outreach(&r).into_iter().filter(keep_node).collect();
            let apps: Vec<Value> = route_apps(&r).into_iter().filter(keep_node).collect();
            if outs.is_empty() || apps.is_empty() {
                return None;
            }
            let f = |v: &[Value], k: &str| {
                v.first()
                    .and_then(|m| get(m, k))
                    .cloned()
                    .unwrap_or(Value::Null)
            };
            let mut r = with(&r, "outreach_members", Value::Array(outs.clone()));
            r = with(&r, "app_members", Value::Array(apps.clone()));
            r = with(&r, "outreach_node", f(&outs, "node"));
            r = with(&r, "outreach_cert", f(&outs, "cert"));
            r = with(&r, "app_node", f(&apps, "node"));
            Some(with(&r, "app_ip", f(&apps, "ip")))
        })
        .collect();
    let certs_new: Vec<Value> = get(&reg.doc, "certs")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter(|c| keep_node(c)).cloned().collect())
        .unwrap_or_default();
    let mut doc = with(&reg.doc, "nodes", Value::Array(nodes));
    doc = with(&doc, "routes", Value::Array(routes_new));
    doc = with(&doc, "certs", Value::Array(certs_new));
    reg.write(&wopts(ctx, p), Some(&lock), doc)?;
    if p.dry_run {
        ctx.out.say("[dry-run] nothing removed");
        return Ok(exit::OK);
    }
    // a node of that name that is added later has not been sent the revocation list
    let gone = name.to_owned();
    crate::notifier::state_write(&ctx.paths, &ctx.out, false, move |st| {
        if let Some(n) = st.get_mut("nodes").and_then(|n| n.get_mut(&gone)) {
            n.as_object_mut().map(|o| o.shift_remove("crl"));
        }
    });
    if revoked_n > 0 {
        super::ledger::refresh_list(ctx);
    }
    ctx.out.ok(&format!("'{name}' removed from registry"));
    if !routes.is_empty() {
        ctx.out
            .ok(&format!("Routes updated or removed: {}", routes.join(" ")));
    }
    // drop the host key pin unless another node still uses that address
    let shared = reg.nodes().iter().any(|n| {
        get(n, "ip").is_some_and(|x| json::eq(x, &json!(ip)))
            && json::get_or(n, "ssh_port", "22") == port
    });
    if !shared {
        let pattern = ca_ssh::known_hosts::host_pattern(&ip, &port);
        let _ = ca_ssh::known_hosts::unpin(&ctx.paths.known_hosts, &pattern);
    }
    if purge && !key.is_empty() && Path::new(&key).is_file() {
        shred(Path::new(&key));
        shred(Path::new(&format!("{key}.pub")));
        ctx.out.ok(&format!("Keypair shredded: {key}"));
    }
    if ctx.out.json {
        print_json(
            ctx,
            &json!({"ok": true, "removed": name, "routes_removed": routes, "purged": purge}),
        );
        return Ok(exit::OK);
    }
    ctx.out.say("");
    ctx.out
        .say("  The node itself is untouched — certs and the cert user stay");
    ctx.out.say("  on it until you clean them up there.");
    Ok(exit::OK)
}
