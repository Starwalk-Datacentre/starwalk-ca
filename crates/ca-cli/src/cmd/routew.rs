//! `ca route add|rm|member add|rm|snippet` (commands/route.sh). Installing
//! snippets on the nodes (`--install`) needs the SSH client (phase 4).

use ca_core::conf::Config;
use ca_core::json::{self, Value, get, json, tostring};
use ca_core::registry::{Registry, route_materialize, with};
use ca_core::{Fail, exit, valid};

use super::service::{add_plain, exists as service_exists};
use super::{
    confirm, die, flag, not_ported, print_json, require_locked, state_write, templates, usage,
    valid_cert_id, wopts,
};
use crate::Ctx;
use crate::spec::{CommandSpec, Parsed};

fn node_ip(reg: &Registry, n: &str) -> String {
    // jq -r '.nodes[] | select(.name == $n) | .ip': "null" when missing
    reg.nodes()
        .iter()
        .filter(|x| get(x, "name").and_then(Value::as_str) == Some(n))
        .map(|x| tostring(get(x, "ip").unwrap_or(&Value::Null)))
        .collect::<Vec<_>>()
        .join("\n")
}

fn domain_taken(reg: &Registry, d: &str) -> bool {
    reg.routes()
        .iter()
        .any(|r| get(r, "domain").and_then(Value::as_str) == Some(d))
}

fn cert_taken(reg: &Registry, id: &str) -> bool {
    reg.all_certs()
        .iter()
        .any(|c| get(c, "id").and_then(Value::as_str) == Some(id))
}

/// `route_add`
#[allow(clippy::too_many_lines)]
pub(super) fn add(ctx: &mut Ctx, p: &Parsed) -> Result<u8, Fail> {
    let (name, domain) = (p.get("NAME"), p.get("DOMAIN"));
    let app_cert = if p.get("APP_CERT_NAME").is_empty() {
        format!("app_{name}")
    } else {
        p.get("APP_CERT_NAME").to_owned()
    };
    let outreach_cert = format!("outreach_{domain}");
    let (service, profile, group, app_ip_flag) = (
        p.get("SERVICE"),
        p.get("PROFILE"),
        p.get("GROUP"),
        p.get("APP_IP"),
    );
    let app_port: u64 = p
        .get("APP_PORT")
        .trim_start_matches('0')
        .parse()
        .unwrap_or(0);
    if !valid_cert_id(&app_cert) {
        return Err(die(
            exit::USAGE,
            format!("--app-cert-name '{app_cert}' is not usable as a file name"),
        ));
    }
    if !valid_cert_id(&outreach_cert) {
        return Err(die(
            exit::USAGE,
            format!("--domain '{domain}' does not give a usable cert file name"),
        ));
    }
    let tpl = templates(ctx);
    let prof = tpl.profile(profile).map_err(|e| die(exit::USAGE, e))?;

    let (mut reg, lock) = require_locked(ctx)?;
    if reg.route(name).is_some() {
        return Err(die(exit::FAIL, format!("Route '{name}' already exists")));
    }
    if domain_taken(&reg, domain) {
        return Err(die(
            exit::FAIL,
            format!("Domain '{domain}' already has a route"),
        ));
    }
    let mut seen: Vec<String> = Vec::new();
    let mut outs = Vec::new();
    for (i, o) in p.list("OUTREACH").iter().enumerate() {
        if !valid::name(o) {
            return Err(die(
                exit::USAGE,
                format!("--outreach: '{o}' is not a valid node name"),
            ));
        }
        if reg.node(o).is_none() {
            return Err(die(
                exit::FAIL,
                format!("Outreach node '{o}' not enrolled — run: ca node add {o} ..."),
            ));
        }
        if seen.contains(&format!("out:{o}")) {
            return Err(die(
                exit::USAGE,
                format!("Outreach node '{o}' is listed twice"),
            ));
        }
        seen.push(format!("out:{o}"));
        let id = if i == 0 {
            outreach_cert.clone()
        } else {
            format!("{outreach_cert}-{o}")
        };
        if !valid_cert_id(&id) {
            return Err(die(
                exit::USAGE,
                format!("'{id}' is not usable as a file name"),
            ));
        }
        outs.push(json!({"node": o, "cert": id}));
    }
    let mut apps = Vec::new();
    for (i, a) in p.list("APP").iter().enumerate() {
        let (n, mut ip) = match a.split_once(':') {
            Some((n, ip)) => (n.to_owned(), ip.to_owned()),
            None => (a.clone(), String::new()),
        };
        if i == 0 && !app_ip_flag.is_empty() {
            ip = app_ip_flag.to_owned();
        }
        if !valid::name(&n) {
            return Err(die(
                exit::USAGE,
                format!("--app: '{n}' is not a valid node name"),
            ));
        }
        if reg.node(&n).is_none() {
            return Err(die(
                exit::FAIL,
                format!("App node '{n}' not enrolled — run: ca node add {n} ..."),
            ));
        }
        if seen.contains(&format!("app:{n}")) {
            return Err(die(exit::USAGE, format!("App node '{n}' is listed twice")));
        }
        seen.push(format!("app:{n}"));
        if ip.is_empty() {
            ip = node_ip(&reg, &n);
        }
        if !valid::host(&ip) {
            return Err(die(
                exit::USAGE,
                format!("'{ip}' is not a valid address for app node '{n}' (give name:ip)"),
            ));
        }
        let id = if i == 0 {
            app_cert.clone()
        } else {
            format!("{app_cert}-{n}")
        };
        if !valid_cert_id(&id) {
            return Err(die(
                exit::USAGE,
                format!("'{id}' is not usable as a file name"),
            ));
        }
        apps.push(json!({"node": n, "cert": id, "ip": ip}));
    }
    for m in outs.iter().chain(apps.iter()) {
        let c = tostring(get(m, "cert").unwrap_or(&Value::Null));
        if cert_taken(&reg, &c) {
            return Err(die(
                exit::FAIL,
                format!(
                    "A cert named '{c}' already exists — pick another --app-cert-name / --domain"
                ),
            ));
        }
    }
    // the profile must allow every name these certs will carry
    let probe = json!({"name": name, "domain": domain, "app_cert_name": app_cert,
                       "outreach_members": outs, "app_members": apps});
    let mut names: Vec<String> = reg
        .route_certs(&probe)
        .iter()
        .flat_map(|c| {
            let mut v = vec![get(c, "cn").cloned().unwrap_or(Value::Null)];
            v.extend(
                get(c, "sans")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default(),
            );
            v
        })
        .filter(|v| !v.is_null())
        .map(|v| tostring(&v))
        .collect();
    names.sort();
    names.dedup();
    ca_core::templates::names_check(&prof, &names).map_err(|e| die(exit::USAGE, e))?;

    // the service must exist on every member; register it from its template if not
    let mut added: Vec<String> = Vec::new();
    let members: Vec<String> = outs
        .iter()
        .chain(apps.iter())
        .map(|m| tostring(get(m, "node").unwrap_or(&Value::Null)))
        .collect();
    for nn in &members {
        if service_exists(&reg, nn, service) {
            continue;
        }
        if tpl.find("services", service).is_none() {
            return Err(die(
                exit::FAIL,
                format!(
                    "Service '{service}' is not registered on '{nn}' and has no template — add it: ca service add {service} --node {nn} --template generic --reload '<cmd>'"
                ),
            ));
        }
        let new = add_plain(&reg, nn, service);
        reg.write(&wopts(ctx, p), Some(&lock), new)?;
        added.push(nn.clone());
    }

    let first = |v: &[Value], k: &str| {
        v.first()
            .and_then(|m| get(m, k))
            .cloned()
            .unwrap_or(Value::Null)
    };
    let mut route = json!({
        "name": name, "domain": domain,
        "outreach_node": first(&outs, "node"), "app_node": first(&apps, "node"), "app_ip": first(&apps, "ip"),
        "app_port": app_port, "app_cert_name": app_cert, "outreach_cert": first(&outs, "cert"),
        "outreach_members": outs, "app_members": apps, "service": service, "profile": profile,
        "created_at": ca_core::time::Utc::from_unix(ca_core::time::now()).iso(),
    });
    if !group.is_empty() {
        route = with(&route, "group", json!(group));
    }
    let mut routes = match get(&reg.doc, "routes") {
        Some(v) if json::truthy(Some(v)) => v.as_array().cloned().unwrap_or_default(),
        _ => Vec::new(),
    };
    routes.push(route);
    let new = with(&reg.doc, "routes", Value::Array(routes));
    reg.write(&wopts(ctx, p), Some(&lock), new)?;
    if p.dry_run {
        return Ok(exit::OK);
    }
    if ctx.out.json {
        let r = reg.route(name).cloned().unwrap_or(Value::Null);
        let certs: Vec<Value> = reg
            .all_certs()
            .into_iter()
            .filter(|c| get(c, "route").and_then(Value::as_str) == Some(name))
            .collect();
        print_json(ctx, &json!({"ok": true, "route": r, "certs": certs}));
        return Ok(exit::OK);
    }
    if ctx.out.quiet {
        return Ok(exit::OK);
    }
    let o = &ctx.out;
    if !added.is_empty() {
        o.ok(&format!(
            "Registered service '{service}' on: {} (template: {service})",
            added.join(" ")
        ));
    }
    o.say(&format!("[✓] Route '{name}' registered"));
    o.say("");
    o.say(&format!("  Domain:    {domain}"));
    let r = reg.route(name).cloned().unwrap_or(Value::Null);
    let mut t = String::new();
    for m in get(&r, "outreach_members")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
    {
        let f = |k: &str| tostring(get(&m, k).unwrap_or(&Value::Null));
        t.push_str(&format!(
            "  Outreach:  {}  → client cert {}\n",
            f("node"),
            f("cert")
        ));
    }
    let app_list = get(&r, "app_members")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    for m in &app_list {
        let f = |k: &str| tostring(get(m, k).unwrap_or(&Value::Null));
        t.push_str(&format!(
            "  App:       {} ({}:{app_port})  → server cert {}\n",
            f("node"),
            f("ip"),
            f("cert")
        ));
    }
    o.data(&t);
    o.say(&format!("  Service:   {service}   Profile: {profile}"));
    let n_out = get(&r, "outreach_members")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    if n_out > 1 || app_list.len() > 1 {
        o.say("  Pools renew one node at a time; a failing member halts the rest of its pool.");
    }
    o.say("");
    o.say(&format!("  Issue now:       ca renew --route {name}"));
    o.say(&format!("  Config to paste: ca route snippet {name}"));
    Ok(exit::OK)
}

/// The registry with route `name` replaced by `f(route)`.
fn with_route(reg: &Registry, name: &str, f: impl Fn(Value) -> Value) -> Value {
    let routes: Vec<Value> = reg
        .routes()
        .iter()
        .map(|r| {
            if get(r, "name").and_then(Value::as_str) == Some(name) {
                f(r.clone())
            } else {
                r.clone()
            }
        })
        .collect();
    with(&reg.doc, "routes", Value::Array(routes))
}

/// `route_member add|rm`
#[allow(clippy::too_many_lines)]
pub(super) fn member(
    ctx: &mut Ctx,
    spec: &CommandSpec,
    p: &Parsed,
    adding: bool,
) -> Result<u8, Fail> {
    let (name, outreach, app) = (p.get("NAME"), p.get("OUTREACH"), p.get("APP"));
    if outreach.is_empty() && app.is_empty() {
        return Err(usage(ctx, spec, "Give --outreach <node> or --app <node>"));
    }
    if !outreach.is_empty() && !app.is_empty() {
        return Err(usage(
            ctx,
            spec,
            "Give one of --outreach and --app, not both",
        ));
    }
    let (mut reg, lock) = require_locked(ctx)?;
    let Some(r) = reg.route(name).cloned() else {
        return Err(die(exit::FAIL, format!("Route '{name}' not found")));
    };
    let (role, raw) = if app.is_empty() {
        ("outreach", outreach)
    } else {
        ("app", app)
    };
    let (node, mut ip) = match raw.split_once(':') {
        Some((n, i)) => (n.to_owned(), i.to_owned()),
        None => (raw.to_owned(), String::new()),
    };
    if !valid::name(&node) {
        return Err(die(
            exit::USAGE,
            format!("'{node}' is not a valid node name"),
        ));
    }
    let route = route_materialize(&r);
    let key = format!("{role}_members");
    let pool: Vec<Value> = get(&route, &key)
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let in_pool = pool
        .iter()
        .any(|m| get(m, "node").and_then(Value::as_str) == Some(node.as_str()));
    if adding {
        if reg.node(&node).is_none() {
            return Err(die(
                exit::FAIL,
                format!("Node '{node}' not enrolled — run: ca node add {node} ..."),
            ));
        }
        if in_pool {
            return Err(die(
                exit::FAIL,
                format!("'{node}' is already in the {role} pool of route '{name}'"),
            ));
        }
        let base = if role == "outreach" {
            format!(
                "outreach_{}",
                tostring(get(&route, "domain").unwrap_or(&Value::Null))
            )
        } else {
            tostring(get(&route, "app_cert_name").unwrap_or(&Value::Null))
        };
        let id = format!("{base}-{node}");
        if !valid_cert_id(&id) {
            return Err(die(
                exit::USAGE,
                format!("'{id}' is not usable as a file name"),
            ));
        }
        if cert_taken(&reg, &id) {
            return Err(die(
                exit::FAIL,
                format!("A cert named '{id}' already exists"),
            ));
        }
        if role == "app" && ip.is_empty() {
            ip = node_ip(&reg, &node);
        }
        let pname = json::get_or(&route, "profile", "default");
        let mprof = templates(ctx)
            .profile(&pname)
            .map_err(|e| die(exit::USAGE, e))?;
        let mnames = if role == "outreach" {
            let nip = reg
                .node(&node)
                .map_or(String::new(), |n| json::get_or(n, "ip", ""));
            vec![tostring(get(&route, "domain").unwrap_or(&Value::Null)), nip]
        } else {
            vec![
                tostring(get(&route, "app_cert_name").unwrap_or(&Value::Null)),
                ip.clone(),
            ]
        };
        ca_core::templates::names_check(&mprof, &mnames).map_err(|e| die(exit::USAGE, e))?;
        if role == "app" && !valid::host(&ip) {
            return Err(die(
                exit::USAGE,
                format!("'{ip}' is not a valid address for '{node}' (give name:ip)"),
            ));
        }
        let service = json::get_or(&route, "service", "nginx");
        if !service_exists(&reg, &node, &service) {
            if templates(ctx).find("services", &service).is_none() {
                return Err(die(
                    exit::FAIL,
                    format!(
                        "Service '{service}' is not registered on '{node}' and has no template — ca service add {service} --node {node} ..."
                    ),
                ));
            }
            let new = add_plain(&reg, &node, &service);
            reg.write(&wopts(ctx, p), Some(&lock), new)?;
        }
        let mut m = json!({"node": node, "cert": id});
        if role == "app" {
            m = with(&m, "ip", json!(ip));
        }
        let new = with_route(&reg, name, |r| {
            let mut r = route_materialize(&r);
            let mut pool = get(&r, &key)
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            pool.push(m.clone());
            r = with(&r, &key, Value::Array(pool));
            r
        });
        reg.write(&wopts(ctx, p), Some(&lock), new)?;
        if p.dry_run {
            return Ok(exit::OK);
        }
        if ctx.out.json {
            print_json(
                ctx,
                &json!({"ok": true, "route": name, "role": role, "node": node, "cert": id}),
            );
            return Ok(exit::OK);
        }
        ctx.out.ok(&format!(
            "'{node}' joined the {role} pool of '{name}' (cert {id})"
        ));
        ctx.out
            .say(&format!("    Issue now:       ca renew --cert {id}"));
        ctx.out.say(&format!(
            "    Config to paste: ca route snippet {name} --node {node}   (and refresh the other end's snippet)"
        ));
        return Ok(exit::OK);
    }
    if !in_pool {
        return Err(die(
            exit::FAIL,
            format!("'{node}' is not in the {role} pool of route '{name}'"),
        ));
    }
    if pool.len() <= 1 {
        return Err(die(
            exit::FAIL,
            format!(
                "'{node}' is the only {role} node of route '{name}' — remove the route instead: ca route rm {name}"
            ),
        ));
    }
    let cert: Vec<String> = pool
        .iter()
        .filter(|m| get(m, "node").and_then(Value::as_str) == Some(node.as_str()))
        .map(|m| tostring(get(m, "cert").unwrap_or(&Value::Null)))
        .collect();
    let cert = cert.join("\n");
    if !p.dry_run
        && !confirm(
            ctx,
            p,
            &format!("Take '{node}' out of the {role} pool of '{name}'?"),
        )?
    {
        ctx.out.say("Aborted.");
        return Ok(exit::OK);
    }
    let new = with_route(&reg, name, |r| {
        let mut r = route_materialize(&r);
        let pool: Vec<Value> = get(&r, &key)
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter(|m| get(m, "node").and_then(Value::as_str) != Some(node.as_str()))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        r = with(&r, &key, Value::Array(pool));
        let first = |r: &Value, k: &str, f: &str| {
            get(r, k)
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .and_then(|m| get(m, f))
                .cloned()
                .unwrap_or(Value::Null)
        };
        let (on, oc) = (
            first(&r, "outreach_members", "node"),
            first(&r, "outreach_members", "cert"),
        );
        let (an, ai) = (
            first(&r, "app_members", "node"),
            first(&r, "app_members", "ip"),
        );
        r = with(&r, "outreach_node", on);
        r = with(&r, "outreach_cert", oc);
        r = with(&r, "app_node", an);
        with(&r, "app_ip", ai)
    });
    reg.write(&wopts(ctx, p), Some(&lock), new)?;
    if p.dry_run {
        return Ok(exit::OK);
    }
    state_write(ctx, p, |st| ca_core::state::forget_cert(st, &cert));
    if ctx.out.json {
        print_json(
            ctx,
            &json!({"ok": true, "route": name, "role": role, "node": node, "removed_cert": cert}),
        );
        return Ok(exit::OK);
    }
    ctx.out
        .ok(&format!("'{node}' left the {role} pool of '{name}'"));
    ctx.out.say(&format!(
        "    Its cert '{cert}' stays on the node until removed by hand; take it out of the proxy config first."
    ));
    Ok(exit::OK)
}

/// `route_rm`
pub(super) fn rm(ctx: &mut Ctx, p: &Parsed) -> Result<u8, Fail> {
    let name = p.get("NAME");
    let (mut reg, lock) = require_locked(ctx)?;
    if reg.route(name).is_none() {
        return Err(die(exit::FAIL, format!("Route '{name}' not found")));
    }
    if !p.dry_run && !confirm(ctx, p, &format!("Remove route '{name}'?"))? {
        ctx.out.say("Aborted.");
        return Ok(exit::OK);
    }
    let ids: Vec<String> = reg
        .all_certs()
        .iter()
        .filter(|c| get(c, "route").and_then(Value::as_str) == Some(name))
        .map(|c| tostring(get(c, "id").unwrap_or(&Value::Null)))
        .collect();
    let routes: Vec<Value> = reg
        .routes()
        .iter()
        .filter(|r| get(r, "name").and_then(Value::as_str) != Some(name))
        .cloned()
        .collect();
    let new = with(&reg.doc, "routes", Value::Array(routes));
    reg.write(&wopts(ctx, p), Some(&lock), new)?;
    if p.dry_run {
        return Ok(exit::OK);
    }
    state_write(ctx, p, |st| {
        for id in &ids {
            ca_core::state::forget_cert(st, id);
        }
    });
    if ctx.out.json {
        print_json(ctx, &json!({"ok": true, "removed": name}));
        return Ok(exit::OK);
    }
    ctx.out.ok(&format!("Route '{name}' removed"));
    Ok(exit::OK)
}

/// `route_snippet` (rendering; `--install` comes with the SSH client)
pub(super) fn snippet(ctx: &mut Ctx, spec: &CommandSpec, p: &Parsed) -> Result<u8, Fail> {
    let (name, role, only) = (p.get("NAME"), p.get("ROLE"), p.get("NODE"));
    if !role.is_empty() && role != "outreach" && role != "app" {
        return Err(usage(ctx, spec, "--role must be outreach or app"));
    }
    let reg = ca_core::registry::require(&ctx.paths)?;
    let Some(r) = reg.route(name) else {
        return Err(die(exit::FAIL, format!("Route '{name}' not found")));
    };
    // REMOTE_CERT_DIR="/etc/certs" first, then ca.conf may say otherwise
    let mut base_conf = Config::from_env();
    base_conf.set("REMOTE_CERT_DIR", "/etc/certs");
    let conf = if ctx.paths.conf.is_file() {
        Config::load_over(&ctx.paths, &|w| ctx.out.warn(w), base_conf)?
    } else {
        base_conf
    };
    let route = route_materialize(r);
    let service = json::get_or(&route, "service", "nginx");
    let roles: Vec<&str> = if role.is_empty() {
        vec!["outreach", "app"]
    } else {
        vec![role]
    };
    let members = |k: &str| {
        get(&route, k)
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
    };
    let (outs, apps) = (members("outreach_members"), members("app_members"));
    if !only.is_empty()
        && !outs
            .iter()
            .chain(apps.iter())
            .any(|m| get(m, "node").and_then(Value::as_str) == Some(only))
    {
        return Err(die(
            exit::PRECOND,
            format!("'{only}' is not part of route '{name}'"),
        ));
    }
    let nodes = |ms: &[Value]| {
        ms.iter()
            .map(|m| tostring(get(m, "node").unwrap_or(&Value::Null)))
            .collect::<Vec<_>>()
            .join(",")
    };
    let first = |ms: &[Value], k: &str| {
        ms.first()
            .and_then(|m| get(m, k))
            .cloned()
            .unwrap_or(Value::Null)
    };
    let rf = |k: &str| get(&route, k).cloned().unwrap_or(Value::Null);
    let app_target = if apps.len() > 1 {
        format!("{}_app", tostring(&rf("name")))
    } else {
        format!(
            "{}:{}",
            tostring(&first(&apps, "ip")),
            tostring(&rf("app_port"))
        )
    };
    let base = json!({
        "route": rf("name"), "domain": rf("domain"), "app_port": tostring(&rf("app_port")),
        "app_cert": rf("app_cert_name"), "cert_dir": conf.get("REMOTE_CERT_DIR"), "ca_file": "root_ca.crt",
        "outreach_node": nodes(&outs), "app_node": nodes(&apps),
        "outreach_cert": first(&outs, "cert"), "app_cert_file": first(&apps, "cert"), "app_ip": first(&apps, "ip"),
        "app_count": apps.len(), "outreach_members": outs, "app_members": apps, "app_target": app_target,
    });
    if flag(p, "INSTALL") {
        return Err(not_ported("route snippet --install"));
    }
    let tpl = templates(ctx);
    let mut out = Vec::new();
    for r in roles {
        let f = tpl.find("snippets", &format!("{service}/{r}")).ok_or_else(|| {
            die(
                exit::PRECOND,
                format!(
                    "No snippet template for service '{service}' role '{r}' — add {}/snippets/{service}/{r}.tmpl",
                    ctx.paths.template_dir.display()
                ),
            )
        })?;
        let pool = if r == "outreach" { &outs } else { &apps };
        for m in pool {
            let mnode = tostring(get(m, "node").unwrap_or(&Value::Null));
            if !only.is_empty() && only != mnode {
                continue;
            }
            let g = |k: &str| get(m, k).cloned().unwrap_or(Value::Null);
            let extra = if r == "outreach" {
                json!({"outreach_node": g("node"), "outreach_cert": g("cert")})
            } else {
                json!({"app_node": g("node"), "app_cert_file": g("cert"), "app_ip": g("ip")})
            };
            let vars = json::merge_values(&base, &extra);
            let rendered =
                ca_core::templates::render(&f, &vars).map_err(|e| die(exit::PRECOND, e))?;
            // $(...) drops trailing newlines
            let rendered = rendered.trim_end_matches('\n').to_owned();
            out.push(json!({"role": r, "node": mnode, "cert": tostring(&g("cert")), "template": f.path, "snippet": rendered}));
        }
    }
    if ctx.out.json {
        print_json(
            ctx,
            &json!({"route": name, "service": service, "snippets": out}),
        );
        return Ok(exit::OK);
    }
    let text: Vec<String> = out
        .iter()
        .map(|o| format!("{}\n", tostring(&o["snippet"])))
        .collect();
    ctx.out.data(&text.join("\n"));
    Ok(exit::OK)
}
