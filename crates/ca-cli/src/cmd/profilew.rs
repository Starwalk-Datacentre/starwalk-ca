//! `ca profile new|set|rm|reset|apply` (commands/profile.sh). `apply --renew`
//! re-issues certs and comes with the renewal engine.

use ca_core::json::{self, Value, get, json, tostring};
use ca_core::render::Mark;
use ca_core::store::{self, Lock};
use ca_core::templates::Templates;
use ca_core::{Fail, exit};

use super::{cert_get, confirm, die, flag, print_json, profile_arg, templates, wopts};
use crate::Ctx;
use crate::spec::Parsed;

/// `.key` (null if missing)
fn at<'a>(v: &'a Value, k: &str) -> &'a Value {
    static NULL: Value = Value::Null;
    get(v, k).unwrap_or(&NULL)
}

/// `_profile_usage_error`
fn profile_usage(ctx: &Ctx, msg: &str) -> Fail {
    ctx.out.err(msg);
    ctx.out.stderr("    Run: ca profile <verb> --help\n");
    Fail::quiet(exit::USAGE)
}

/// `_profile_merge`: the base profile's file values with the given flags on top.
fn merge(base: &Value, p: &Parsed) -> Value {
    let pats: Vec<String> = get(base, "san_patterns")
        .and_then(Value::as_array)
        .map(|a| a.iter().map(tostring).collect())
        .unwrap_or_default();
    let b = |k: &str| get(base, k).cloned().unwrap_or(Value::Null);
    let mut v = json!({
        "description": json::get_or(base, "description", ""), "lifetime": b("lifetime"),
        "renew_before": b("renew_before"), "key_type": b("key_type"), "eku": b("eku"),
        "san_patterns": pats.join(", "),
    });
    let changes = [
        ("lifetime", p.get("LIFETIME").to_owned()),
        ("renew_before", p.get("RENEW_BEFORE").to_owned()),
        ("key_type", p.get("KEY_TYPE").to_owned()),
        ("eku", p.get("EKU").to_owned()),
        ("description", p.get("DESCRIPTION").to_owned()),
        ("san_patterns", p.list("SAN_PATTERNS").join(",")),
    ];
    if let Some(o) = v.as_object_mut() {
        for (k, val) in changes {
            if !val.is_empty() {
                o.insert(k.into(), json!(val));
            }
        }
        if flag(p, "CLEAR_SAN") {
            o.insert("san_patterns".into(), json!(""));
        }
    }
    v
}

/// `_profile_render`: the profile as it would be written (for --dry-run).
fn render_preview(v: &Value) -> String {
    let g = |k: &str| json::get_or(v, k, "");
    let mut t = String::new();
    if !g("description").is_empty() {
        t.push_str(&format!("    description = {}\n", g("description")));
    }
    t.push_str(&format!("    lifetime = {}\n", tostring(&v["lifetime"])));
    t.push_str(&format!(
        "    renew_before = {}\n",
        tostring(&v["renew_before"])
    ));
    t.push_str(&format!("    key_type = {}\n", tostring(&v["key_type"])));
    t.push_str(&format!("    eku = {}\n", tostring(&v["eku"])));
    if !g("san_patterns").is_empty() {
        t.push_str(&format!("    san_patterns = {}\n", g("san_patterns")));
    }
    t
}

fn template_lock(ctx: &Ctx) -> Result<Lock, Fail> {
    let _ = std::fs::create_dir_all(&ctx.paths.run_dir);
    Lock::acquire(
        &Templates::lock_path(&ctx.paths),
        std::time::Duration::from_secs(30),
    )
    .map_err(|_| {
        die(
            exit::FAIL,
            "Templates are locked by another ca process (waited 30s)",
        )
    })
}

fn ca_ids(ctx: &Ctx) -> Option<(u32, u32)> {
    ca_core::audit::account(&ctx.paths.ca_user)
}

/// `tpl_profile_write`: render, validate as renew would read it, move into place
/// under the template lock. Fails without touching the old file.
fn write_profile(ctx: &Ctx, name: &str, values: &Value) -> Result<(), Fail> {
    use std::os::unix::fs::PermissionsExt;
    let fail = || {
        die(
            exit::FAIL,
            format!("Could not write profile '{name}' — the old one is still in place"),
        )
    };
    if !ca_core::templates::plain_name(name) {
        ctx.out.err(&format!("Invalid profile name '{name}'"));
        return Err(fail());
    }
    let dir = ctx.paths.template_dir.join("profiles");
    let _ = std::fs::create_dir_all(&dir);
    let fhs_root = store::is_root() && ctx.paths.layout == ca_core::paths::Layout::Fhs;
    if fhs_root {
        // renewals read profiles as the ca user: root:ca 750, whatever the umask was
        if let Some((_, gid)) = ca_ids(ctx) {
            for d in [&ctx.paths.template_dir, &dir] {
                store::chown_ids(d, 0, gid);
                let _ = std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o750));
            }
        }
    }
    let fin = dir.join(format!("{name}.conf"));
    let _lock = template_lock(ctx)
        .inspect_err(|f| ctx.out.err(&f.msg))
        .map_err(|_| fail())?;
    let text = ca_core::templates::profile_file_text(name, values);
    let tmp = store::stage(&fin, &format!(".{name}.conf."), text.as_bytes()).map_err(|_| {
        ctx.out
            .err(&format!("Profile '{name}': could not render the override"));
        fail()
    })?;
    if let Err(e) = ca_core::templates::profile_check_text(&tmp.to_string_lossy(), &text) {
        ctx.out.err(&format!("Profile '{name}' failed validation:"));
        ctx.out
            .stderr(&format!("{} {e}\n", ctx.out.mark(Mark::Error)));
        let _ = std::fs::remove_file(&tmp);
        return Err(fail());
    }
    let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o640));
    if fin.exists() {
        store::chown_like(&tmp, &fin);
    }
    if fhs_root && let Some((_, gid)) = ca_ids(ctx) {
        store::chown_ids(&tmp, 0, gid);
    }
    std::fs::rename(&tmp, &fin).map_err(|_| {
        let _ = std::fs::remove_file(&tmp);
        fail()
    })
}

/// `profile_new`
pub(super) fn new(ctx: &mut Ctx, p: &Parsed) -> Result<u8, Fail> {
    let tpl = templates(ctx);
    let (name, from) = (p.get("NAME"), p.get("FROM"));
    if tpl.find("profiles", from).is_none() {
        return Err(die(
            exit::PRECOND,
            format!("No profile '{from}' to copy from (see: ca profile ls)"),
        ));
    }
    if tpl.find("profiles", name).is_some() {
        return Err(die(
            exit::USAGE,
            format!("Profile '{name}' already exists — change it with: ca profile set {name} ..."),
        ));
    }
    let base = tpl.profile(from).map_err(|e| die(exit::USAGE, e))?;
    let merged = merge(&base, p);
    if p.dry_run {
        ctx.out.say(&format!(
            "[dry-run] would write {}/profiles/{name}.conf:",
            ctx.paths.template_dir.display()
        ));
        ctx.out.data(&render_preview(&merged));
        return Ok(exit::OK);
    }
    write_profile(ctx, name, &merged)?;
    if ctx.out.json {
        let v = templates(ctx).profile(name).unwrap_or(Value::Null);
        print_json(ctx, &json!({"ok": true, "profile": name, "values": v}));
        return Ok(exit::OK);
    }
    ctx.out.ok(&format!(
        "Profile '{name}' created (from '{from}', lifetime {}, renew at {} left)",
        tostring(at(&merged, "lifetime")),
        tostring(at(&merged, "renew_before"))
    ));
    ctx.out.say(&format!(
        "    Use it: ca cert add <id> --node <n> --service <s> --profile {name}   or   ca route add ... --profile {name}"
    ));
    Ok(exit::OK)
}

/// `profile_set`
pub(super) fn set(ctx: &mut Ctx, p: &Parsed) -> Result<u8, Fail> {
    let any = ["LIFETIME", "RENEW_BEFORE", "KEY_TYPE", "EKU", "DESCRIPTION"]
        .iter()
        .any(|k| !p.get(k).is_empty())
        || !p.list("SAN_PATTERNS").is_empty()
        || flag(p, "CLEAR_SAN");
    if !any {
        return Err(profile_usage(
            ctx,
            "Nothing to change: give --lifetime, --renew-before, --key-type, --eku, --description, --san-patterns or --clear-san-patterns",
        ));
    }
    let tpl = templates(ctx);
    let name = p.get("NAME");
    if tpl.find("profiles", name).is_none() {
        return Err(die(
            exit::PRECOND,
            format!("No cert profile '{name}' (see: ca profile ls)"),
        ));
    }
    let base = tpl.profile(name).map_err(|e| die(exit::USAGE, e))?;
    let merged = merge(&base, p);
    if p.dry_run {
        ctx.out.say(&format!(
            "[dry-run] would update {}/profiles/{name}.conf:",
            ctx.paths.template_dir.display()
        ));
        ctx.out.data(&render_preview(&merged));
        return Ok(exit::OK);
    }
    write_profile(ctx, name, &merged)?;
    if ctx.out.json {
        let v = templates(ctx).profile(name).unwrap_or(Value::Null);
        print_json(ctx, &json!({"ok": true, "profile": name, "values": v}));
        return Ok(exit::OK);
    }
    ctx.out.ok(&format!(
        "Profile '{name}' updated: lifetime {}, renew at {} left, {}",
        tostring(at(&merged, "lifetime")),
        tostring(at(&merged, "renew_before")),
        tostring(at(&merged, "key_type"))
    ));
    ctx.out.say(&format!(
        "    Note: certs already issued keep their current validity; they are re-issued with the new profile at their next renewal (now: ca profile apply {name} --all --renew)"
    ));
    Ok(exit::OK)
}

/// `_profile_drop` (profile rm / profile reset)
pub(super) fn drop(ctx: &mut Ctx, p: &Parsed, verb: &str) -> Result<u8, Fail> {
    let tpl = templates(ctx);
    let name = p.get("NAME");
    let Some(f) = tpl.override_path("profiles", name) else {
        return Err(die(
            exit::PRECOND,
            format!(
                "No local override for profile '{name}' to {verb} — it ships unmodified (ca profile ls marks overrides with *)"
            ),
        ));
    };
    let shipped = tpl.shipped_path("profiles", name);
    if shipped.is_none()
        && ctx.paths.registry.is_file()
        && let Ok(reg) = ca_core::registry::require(&ctx.paths)
    {
        let mut users: Vec<String> = reg
            .all_certs()
            .iter()
            .filter(|c| get(c, "profile").and_then(Value::as_str) == Some(name))
            .map(|c| {
                if json::truthy(get(c, "route")) {
                    format!("route {}", tostring(&c["route"]))
                } else {
                    format!("cert {}", tostring(&c["id"]))
                }
            })
            .collect();
        users.sort();
        users.dedup();
        if !users.is_empty() {
            return Err(die(
                exit::FAIL,
                format!(
                    "Profile '{name}' exists only as a local override and is used by: {} — re-point them first: ca profile apply <other> ...",
                    users.join(", ")
                ),
            ));
        }
    }
    if p.dry_run {
        let tail = if shipped.is_some() {
            " — the shipped profile takes over"
        } else {
            ""
        };
        ctx.out
            .say(&format!("[dry-run] would remove {}{tail}", f.display()));
        return Ok(exit::OK);
    }
    let q = if verb == "reset" {
        format!("Reset profile '{name}' (back to the shipped one)?")
    } else if shipped.is_some() {
        format!("Remove the local override for profile '{name}' (back to the shipped one)?")
    } else {
        format!("Remove profile '{name}' entirely (it exists only as a local override)?")
    };
    if !confirm(ctx, p, &q)? {
        ctx.out.say("Aborted.");
        return Ok(exit::OK);
    }
    let lock = template_lock(ctx)?;
    let _ = std::fs::remove_file(&f);
    std::mem::drop(lock);
    if ctx.out.json {
        print_json(
            ctx,
            &json!({"ok": true, "profile": name, "removed_override": f.to_string_lossy(), "falls_back_to": shipped}),
        );
        return Ok(exit::OK);
    }
    if shipped.is_some() {
        ctx.out
            .ok(&format!("Profile '{name}' restored to the shipped one"));
    } else {
        ctx.out.ok(&format!("Profile '{name}' removed"));
    }
    Ok(exit::OK)
}

/// `profile_reset`
pub(super) fn reset(ctx: &mut Ctx, p: &Parsed) -> Result<u8, Fail> {
    let name = p.get("NAME");
    if templates(ctx).shipped_path("profiles", name).is_none() {
        return Err(die(
            exit::PRECOND,
            format!(
                "Profile '{name}' has no shipped version to reset to — remove it entirely with: ca profile rm {name}"
            ),
        ));
    }
    drop(ctx, p, "reset")
}

/// `profile_apply`
#[allow(clippy::too_many_lines)]
pub(super) fn apply(ctx: &mut Ctx, p: &Parsed) -> Result<u8, Fail> {
    let name = p.get("NAME");
    let certs_sel: Vec<String> = p.list("CERTS").to_vec();
    let routes_sel: Vec<String> = p.list("ROUTES").to_vec();
    let all = flag(p, "ALL");
    let renew = flag(p, "RENEW");
    let selectors = usize::from(!certs_sel.join(" ").is_empty())
        + usize::from(!routes_sel.join(" ").is_empty())
        + usize::from(all);
    if selectors > 1 {
        return Err(profile_usage(ctx, "Give one of --cert, --route and --all"));
    }
    if renew && selectors == 0 {
        return Err(profile_usage(
            ctx,
            "--renew goes with --cert, --route or --all",
        ));
    }
    let tpl = templates(ctx);
    let prof = profile_arg(&tpl, name)?;
    let mut reg = ca_core::registry::require(&ctx.paths)?;
    for id in &certs_sel {
        let c = cert_get(&reg, id)?;
        let route = json::get_or(&c, "route", "");
        if !route.is_empty() {
            return Err(die(
                exit::USAGE,
                format!(
                    "Cert '{id}' belongs to route '{route}' — re-point the route: ca profile apply {name} --route {route}"
                ),
            ));
        }
    }
    for r in &routes_sel {
        if reg.route(r).is_none() {
            return Err(die(
                exit::PRECOND,
                format!("Route '{r}' not found (see: ca route ls)"),
            ));
        }
    }
    let pick_all = selectors == 0 || all;
    let affected: Vec<Value> = reg
        .all_certs()
        .into_iter()
        .filter(|c| {
            let route = get(c, "route").filter(|r| !r.is_null());
            let id = tostring(get(c, "id").unwrap_or(&Value::Null));
            (pick_all
                || route.is_some_and(|r| routes_sel.iter().any(|x| json::eq(r, &json!(x))))
                || (route.is_none() && certs_sel.contains(&id)))
                && get(c, "profile").is_none_or(|pr| !json::eq(pr, &json!(name)))
        })
        .collect();

    if selectors == 0 {
        if ctx.out.json {
            print_json(
                ctx,
                &json!({"profile": name, "lifetime": tostring(at(&prof, "lifetime")),
                        "renew_before": tostring(at(&prof, "renew_before")), "affected": affected}),
            );
            return Ok(exit::OK);
        }
        let o = &ctx.out;
        o.say(&format!(
            "  Profile {name}: lifetime {}, renew at {} left",
            tostring(at(&prof, "lifetime")),
            tostring(at(&prof, "renew_before"))
        ));
        if affected.is_empty() {
            o.say(&format!(
                "  No certs or routes use a different profile — everything is already on '{name}'."
            ));
        } else {
            o.say(&format!("  Would re-point {} cert(s):", affected.len()));
            let mut t = String::new();
            for c in &affected {
                let f = |k: &str| tostring(get(c, k).unwrap_or(&Value::Null));
                let route = if json::truthy(get(c, "route")) {
                    format!("  [route {}]", f("route"))
                } else {
                    String::new()
                };
                t.push_str(&format!(
                    "    {}  ({}/{}){route}  {} → {name}\n",
                    f("id"),
                    f("node"),
                    f("service"),
                    f("profile")
                ));
            }
            o.data(&t);
            o.say(&format!("  Apply it: ca profile apply {name} --all   (or --cert <id> / --route <name> to pick)"));
        }
        return Ok(exit::OK);
    }

    // the target profile must allow every name these certs carry
    for c in &affected {
        let mut names = vec![get(c, "cn").cloned().unwrap_or(Value::Null)];
        names.extend(
            get(c, "sans")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default(),
        );
        let names: Vec<String> = names
            .iter()
            .filter(|v| !v.is_null())
            .map(tostring)
            .filter(|s| !s.is_empty())
            .collect();
        ca_core::templates::names_check(&prof, &names).map_err(|e| die(exit::USAGE, e))?;
    }
    if affected.is_empty() {
        ctx.out.say(&format!(
            "  Nothing to change — every selected cert/route is already on '{name}'."
        ));
        return Ok(exit::OK);
    }
    let set_profile = |items: Option<&Value>, key: &str, sel: &[String]| -> Value {
        match items {
            Some(Value::Array(a)) => Value::Array(
                a.iter()
                    .map(|x| {
                        let k = get(x, key).cloned().unwrap_or(Value::Null);
                        if all || sel.iter().any(|s| json::eq(&k, &json!(s))) {
                            ca_core::registry::with(x, "profile", json!(name))
                        } else {
                            x.clone()
                        }
                    })
                    .collect(),
            ),
            other => other.cloned().unwrap_or(Value::Null),
        }
    };
    let mut doc = reg.doc.clone();
    let routes = set_profile(get(&reg.doc, "routes"), "name", &routes_sel);
    let certs = set_profile(get(&reg.doc, "certs"), "id", &certs_sel);
    if routes.is_null() || certs.is_null() {
        // `.routes |= map(...)` on a missing array fails in jq
        return Err(die(
            exit::FAIL,
            "Registry update failed — registry left unchanged",
        ));
    }
    doc = ca_core::registry::with(&doc, "routes", routes);
    doc = ca_core::registry::with(&doc, "certs", certs);
    reg.write(&wopts(ctx, p), None, doc)?;
    if p.dry_run {
        return Ok(exit::OK);
    }
    let (mut n_renewed, mut n_failed, mut n_skipped) = (0usize, 0usize, 0usize);
    if renew {
        for c in &affected {
            if get(c, "enabled") == Some(&Value::Bool(false)) {
                n_skipped += 1;
                continue;
            }
            let id = tostring(get(c, "id").unwrap_or(&Value::Null));
            if super::renew_child(ctx, &id) == 0 {
                n_renewed += 1;
            } else {
                n_failed += 1;
            }
        }
    }
    let code = if n_failed == 0 { exit::OK } else { exit::FAIL };
    if ctx.out.json {
        print_json(
            ctx,
            &json!({"ok": n_failed == 0, "profile": name, "re_pointed": affected.len(),
                    "renewed": n_renewed, "failed": n_failed, "skipped_disabled": n_skipped}),
        );
        return Ok(code);
    }
    ctx.out.ok(&format!(
        "Re-pointed {} cert(s) to profile '{name}'",
        affected.len()
    ));
    if renew {
        if n_renewed > 0 {
            ctx.out
                .ok(&format!("{n_renewed} re-issued under the new profile"));
        }
        if n_failed > 0 {
            ctx.out.err(&format!(
                "{n_failed} could not be re-issued — see above; they keep their old cert until the next renewal"
            ));
        }
        if n_skipped > 0 {
            ctx.out.say(&format!(
                "  {n_skipped} disabled cert(s) skipped — ca cert enable <id> to renew them"
            ));
        }
    } else {
        ctx.out.say(&format!(
            "    They are re-issued at their next renewal, or now: ca profile apply {name} --all --renew"
        ));
    }
    Ok(code)
}
