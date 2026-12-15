//! `ca list`, `ca node ls|show`, `ca cert ls|show`, `ca route ls|show`
//! (commands/list.sh, node.sh, cert.sh, route.sh).

use ca_core::conf::Config;
use ca_core::json::{self, Value, get, get_or, json, tostring, truthy, tsv};
use ca_core::registry::{Registry, route_apps, route_outreach, route_roles, with};
use ca_core::state::State;
use ca_core::table::{column, header};
use ca_core::{Fail, exit};
use ca_pki::x509::Cert;

use super::{load, print_json, templates, with_state};
use crate::Ctx;
use crate::spec::Parsed;

const DIVIDER: &str =
    "────────────────────────────────────────────────────────────────────────────────";

/// `cmd_list`
pub(super) fn list(ctx: &mut Ctx) -> Result<u8, Fail> {
    let (reg, st) = load(ctx)?;
    if ctx.out.json {
        let v = json!({"nodes": reg.nodes(), "routes": reg.routes(), "certs": reg.all_certs()});
        print_json(ctx, &v);
        return Ok(exit::OK);
    }
    let o = &ctx.out;
    o.say("");
    o.say(DIVIDER);
    o.say(&format!("  NODES ({})", reg.nodes().len()));
    o.say(DIVIDER);
    node_table(ctx, &reg);
    o.say("");
    o.say(DIVIDER);
    o.say(&format!("  ROUTES ({})", reg.routes().len()));
    o.say(DIVIDER);
    route_table(ctx, &routes_with_state(reg.routes(), &st));
    o.say("");
    o.say(DIVIDER);
    let certs = reg.all_certs();
    o.say(&format!("  CERTS ({})", certs.len()));
    o.say(DIVIDER);
    cert_table(ctx, &with_state(certs, &st));
    o.say(DIVIDER);
    Ok(exit::OK)
}

/// `node_ls`
pub(super) fn node_ls(ctx: &mut Ctx) -> Result<u8, Fail> {
    let (reg, _) = load(ctx)?;
    if ctx.out.json {
        let nodes: Vec<Value> = reg
            .nodes()
            .iter()
            .map(|n| {
                let name = get(n, "name").and_then(Value::as_str).unwrap_or("");
                let routes: Vec<Value> = reg
                    .routes_using(name)
                    .iter()
                    .map(|r| get(r, "name").cloned().unwrap_or(Value::Null))
                    .collect();
                with(n, "routes", Value::Array(routes))
            })
            .collect();
        print_json(ctx, &Value::Array(nodes));
        return Ok(exit::OK);
    }
    node_table(ctx, &reg);
    Ok(exit::OK)
}

fn node_table(ctx: &Ctx, reg: &Registry) {
    if reg.nodes().is_empty() {
        ctx.out
            .say("  No nodes enrolled yet — see: ca node add --help");
        return;
    }
    let certs = reg.all_certs();
    let mut rows = vec![header(
        "NAME\tIP\tSSH\tDISTRO\tAGENT\tSERVICES\tROUTES\tCERTS\tENROLLED",
    )];
    for n in reg.nodes() {
        let name = get(n, "name").and_then(Value::as_str).unwrap_or("");
        let services: Vec<String> = get(n, "services")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .map(|s| get(s, "name").map_or(String::new(), tostring))
                    .collect()
            })
            .unwrap_or_default();
        let services = services.join(",");
        let ncerts = certs
            .iter()
            .filter(|c| get(c, "node").and_then(Value::as_str) == Some(name))
            .count();
        rows.push(vec![
            tsv(get(n, "name").unwrap_or(&Value::Null)),
            tsv(get(n, "ip").unwrap_or(&Value::Null)),
            json::tsv_str(&get_or(n, "ssh_port", "22")),
            json::tsv_str(&get_or(n, "distro_family", "-")),
            json::tsv_str(&get_or(n, "agent", "legacy")),
            json::tsv_str(if services.is_empty() { "-" } else { &services }),
            reg.routes_using(name).len().to_string(),
            ncerts.to_string(),
            json::tsv_str(&get_or(n, "enrolled_at", "-")),
        ]);
    }
    ctx.out.data(&column(&rows));
}

/// `node_show`
pub(super) fn node_show(ctx: &mut Ctx, p: &Parsed) -> Result<u8, Fail> {
    let (reg, st) = load(ctx)?;
    let name = p.get("NAME");
    let node = reg
        .node(name)
        .ok_or_else(|| Fail::new(exit::PRECOND, format!("Node '{name}' not found")))?;
    let ip = tostring(get(node, "ip").unwrap_or(&Value::Null));
    let port = get_or(node, "ssh_port", "22");
    let pinned = ca_ssh::known_hosts::pinned_fingerprints(&ctx.paths.known_hosts, &ip, &port);
    let certs: Vec<Value> = reg
        .all_certs()
        .into_iter()
        .filter(|c| get(c, "node").and_then(Value::as_str) == Some(name))
        .collect();
    let certs = with_state(certs, &st);
    let routes = reg.routes_using(name);

    if ctx.out.json {
        let mut v = with(
            node,
            "routes",
            Value::Array(routes.iter().map(|r| (*r).clone()).collect()),
        );
        v = with(&v, "certs", Value::Array(certs));
        v = with(&v, "pinned_host_keys", json!(pinned));
        print_json(ctx, &v);
        return Ok(exit::OK);
    }

    let g = |k: &str, d: &str| get_or(node, k, d);
    let nm = tostring(get(node, "name").unwrap_or(&Value::Null));
    let mut t = String::new();
    let mut line = |s: String| {
        t.push_str(&s);
        t.push('\n');
    };
    line(format!(
        "  {nm}  [{ip}:{}]  distro: {}",
        g("ssh_port", "22"),
        g("distro_family", "-")
    ));
    line(format!("  cert user:    {}", g("cert_user", "cert")));
    line(format!(
        "  agent:        {}",
        g(
            "agent",
            &format!(
                "none (legacy node: CA keys are made on the control plane) — run: ca node upgrade {nm}"
            )
        )
    ));
    line(format!(
        "  key:          {}  ({})",
        tostring(get(node, "key").unwrap_or(&Value::Null)),
        g("fingerprint", "-")
    ));
    line(format!("  enrolled:     {}", g("enrolled_at", "-")));
    line(String::new());
    line("  services:".into());
    let services = get(node, "services")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if services.is_empty() {
        line("    none".into());
    }
    for s in &services {
        let sname = tostring(get(s, "name").unwrap_or(&Value::Null));
        let tpl = get_or(s, "template", &sname);
        let reload = if truthy(get(s, "reload")) {
            format!(
                "    reload: {}",
                tostring(get(s, "reload").unwrap_or(&Value::Null))
            )
        } else {
            String::new()
        };
        line(format!("    {sname}    template: {tpl}{reload}"));
    }
    line(String::new());
    line("  certs:".into());
    if certs.is_empty() {
        line("    none".into());
    }
    for c in &certs {
        let f = |k: &str| tostring(get(c, k).unwrap_or(&Value::Null));
        let route = if truthy(get(c, "route")) {
            format!("  route={}", f("route"))
        } else {
            String::new()
        };
        let disabled = if matches!(get(c, "enabled"), Some(Value::Bool(false))) {
            "  (disabled)"
        } else {
            ""
        };
        let renewed =
            get(c, "state").map_or("never".into(), |s| get_or(s, "last_success", "never"));
        line(format!(
            "    {}  {}  {}  profile={}{route}{disabled}  renewed: {renewed}",
            f("id"),
            f("service"),
            f("type"),
            f("profile")
        ));
    }
    line(String::new());
    line("  routes:".into());
    if routes.is_empty() {
        line("    none".into());
    }
    for r in &routes {
        line(format!(
            "    {}  {}  ({})",
            tostring(get(r, "name").unwrap_or(&Value::Null)),
            tostring(get(r, "domain").unwrap_or(&Value::Null)),
            route_roles(r, name)
        ));
    }
    ctx.out.data(&t);
    ctx.out.say("");
    let pinned = if pinned.is_empty() {
        format!("NOT PINNED (pinned on next contact, or run: ca node pin {name})")
    } else {
        pinned.join(" ")
    };
    ctx.out.say(&format!("  pinned host key: {pinned}"));
    Ok(exit::OK)
}

/// `cert_ls`
pub(super) fn cert_ls(ctx: &mut Ctx, p: &Parsed) -> Result<u8, Fail> {
    let (reg, st) = load(ctx)?;
    let (node, service) = (p.get("NODE"), p.get("SERVICE"));
    let certs: Vec<Value> = reg
        .all_certs()
        .into_iter()
        .filter(|c| {
            (node.is_empty() || get(c, "node").and_then(Value::as_str) == Some(node))
                && (service.is_empty()
                    || get(c, "service").and_then(Value::as_str) == Some(service))
        })
        .collect();
    let certs = with_state(certs, &st);
    if ctx.out.json {
        print_json(ctx, &Value::Array(certs));
        return Ok(exit::OK);
    }
    cert_table(ctx, &certs);
    Ok(exit::OK)
}

fn cert_table(ctx: &Ctx, certs: &[Value]) {
    if certs.is_empty() {
        ctx.out
            .say("  No certs — see: ca cert add --help, ca route add --help");
        return;
    }
    let mut rows = vec![header(
        "ID\tNODE\tSERVICE\tTYPE\tPROFILE\tROUTE\tGROUP\tRENEWED\tEXPIRES",
    )];
    for c in certs {
        let f = |k: &str| tostring(get(c, k).unwrap_or(&Value::Null));
        let null = Value::Null;
        let s = get(c, "state").unwrap_or(&null);
        let disabled = if truthy(get(c, "enabled")) {
            ""
        } else {
            " (disabled)"
        };
        let failing = if truthy(get(s, "last_error")) {
            format!(
                "  ✗ {}x failed",
                tostring(get(s, "failures").unwrap_or(&null))
            )
        } else {
            String::new()
        };
        rows.push(vec![
            json::tsv_str(&format!("{}{disabled}", f("id"))),
            tsv(get(c, "node").unwrap_or(&null)),
            tsv(get(c, "service").unwrap_or(&null)),
            tsv(get(c, "type").unwrap_or(&null)),
            tsv(get(c, "profile").unwrap_or(&null)),
            json::tsv_str(&get_or(c, "route", "-")),
            json::tsv_str(&get_or(c, "group", "-")),
            json::tsv_str(&get_or(s, "last_success", "never")),
            json::tsv_str(&format!("{}{failing}", get_or(s, "not_after", "-"))),
        ]);
    }
    ctx.out.data(&column(&rows));
}

/// `cert_show`
pub(super) fn cert_show(ctx: &mut Ctx, p: &Parsed) -> Result<u8, Fail> {
    let (reg, st) = load(ctx)?;
    let id = p.get("ID");
    let c = reg
        .all_certs()
        .into_iter()
        .find(|c| get(c, "id").and_then(Value::as_str) == Some(id))
        .ok_or_else(|| {
            Fail::new(
                exit::PRECOND,
                format!("Cert '{id}' not found (see: ca cert ls)"),
            )
        })?;
    let pname = tostring(get(&c, "profile").unwrap_or(&Value::Null));
    let profile = templates(ctx).profile(&pname).unwrap_or(Value::Null);
    let state = st.cert(&json!(id));
    let revs: Vec<Value> = match get(&st.doc, "revoked") {
        Some(Value::Array(a)) => a
            .iter()
            .filter(|r| get(r, "id").and_then(Value::as_str) == Some(id))
            .cloned()
            .collect(),
        _ => Vec::new(),
    };
    // [[ -f $CA_CONF ]] && core_load_config 2>/dev/null || true: a broken config ends the
    // command quietly with exit 3; no config leaves LOCAL_CERT_DIR to the environment
    let conf = if ctx.paths.conf.is_file() {
        Config::load(&ctx.paths, &|_| {}).map_err(|f| Fail::quiet(f.code))?
    } else {
        Config::from_env()
    };
    let dir = conf.get("LOCAL_CERT_DIR");
    let file = format!("{dir}/{id}.crt");
    let issued = if dir.is_empty() {
        None
    } else {
        Cert::load(std::path::Path::new(&file))
    };
    let issued_lines = issued.as_ref().map(|cert| {
        let mut l = vec![
            format!("subject={}", cert.subject()),
            format!("issuer={}", cert.issuer()),
            format!("serial={}", cert.serial_hex()),
            format!(
                "notBefore={}",
                ca_core::time::Utc::from_unix(cert.not_before()).openssl()
            ),
            format!(
                "notAfter={}",
                ca_core::time::Utc::from_unix(cert.not_after()).openssl()
            ),
        ];
        l.extend(cert.san_eku_lines());
        l
    });

    if ctx.out.json {
        let mut v = with(&c, "profile_detail", profile);
        v = with(&v, "state", state);
        v = with(&v, "revocations", Value::Array(revs));
        v = with(
            &v,
            "issued_file",
            if issued.is_some() {
                json!(file)
            } else {
                Value::Null
            },
        );
        print_json(ctx, &v);
        return Ok(exit::OK);
    }
    let null = Value::Null;
    let f = |k: &str| tostring(get(&c, k).unwrap_or(&null));
    let sans: Vec<String> = get(&c, "sans")
        .and_then(Value::as_array)
        .map(|a| a.iter().map(tostring).collect())
        .unwrap_or_default();
    let mut t = String::new();
    let mut line = |s: String| {
        t.push_str(&s);
        t.push('\n');
    };
    let disabled = if truthy(get(&c, "enabled")) {
        ""
    } else {
        "  (disabled)"
    };
    line(format!("  {}{disabled}", f("id")));
    line(format!("  node/service: {} → {}", f("node"), f("service")));
    line(format!("  type:         {}    cn: {}", f("type"), f("cn")));
    line(format!("  sans:         {}", sans.join(", ")));
    let route = if truthy(get(&c, "route")) {
        format!("{} ({})", f("route"), f("role"))
    } else {
        "-".into()
    };
    line(format!("  route:        {route}"));
    line(format!("  group:        {}", get_or(&c, "group", "-")));
    let pdesc = if truthy(Some(&profile)) {
        let pf = |k: &str| tostring(get(&profile, k).unwrap_or(&null));
        format!(
            "  ({} lifetime, renew at {} left, {})",
            pf("lifetime"),
            pf("renew_before"),
            pf("key_type")
        )
    } else {
        "  (missing!)".into()
    };
    line(format!("  profile:      {}{pdesc}", f("profile")));
    line(String::new());
    line(format!(
        "  last success: {}",
        get_or(&state, "last_success", "never")
    ));
    line(format!(
        "  last attempt: {}",
        get_or(&state, "last_attempt", "never")
    ));
    let sf = |k: &str| tostring(get(&state, k).unwrap_or(&null));
    if truthy(get(&state, "last_error")) {
        line(format!(
            "  last error:   {}  ({} consecutive)",
            sf("last_error"),
            sf("failures")
        ));
    }
    if truthy(get(&state, "serial")) {
        line(format!("  serial:       {}", sf("serial")));
        line(format!(
            "  valid:        {} → {}",
            sf("not_before"),
            sf("not_after")
        ));
    }
    for r in &revs {
        let rf = |k: &str| tostring(get(r, k).unwrap_or(&null));
        let reason = if truthy(get(r, "reason")) {
            format!(" — {}", rf("reason"))
        } else {
            String::new()
        };
        let until = if truthy(get(r, "not_after")) {
            format!(" (valid until {})", rf("not_after"))
        } else {
            String::new()
        };
        line(format!(
            "  revoked:      {} at {}{reason}{until}",
            rf("serial"),
            rf("at")
        ));
    }
    ctx.out.data(&t);
    if let Some(lines) = issued_lines {
        ctx.out.say("");
        ctx.out.say(&format!("  issued file ({file}):"));
        let body: Vec<String> = lines
            .iter()
            .map(|l| format!("      {}", l.trim_start()))
            .collect();
        ctx.out.say(&body.join("\n"));
    }
    Ok(exit::OK)
}

/// `_routes_with_state`: pools as node lists, and the older of the certs' last successes.
fn routes_with_state(routes: &[Value], st: &State) -> Vec<Value> {
    routes
        .iter()
        .map(|r| {
            let outs = route_outreach(r);
            let apps = route_apps(r);
            let times: Vec<Value> = outs
                .iter()
                .chain(apps.iter())
                .map(|m| {
                    let s = st.cert(get(m, "cert").unwrap_or(&Value::Null));
                    match get(&s, "last_success") {
                        Some(v) if truthy(Some(v)) => v.clone(),
                        _ => Value::Null,
                    }
                })
                .collect();
            let last = if times.iter().any(Value::is_null) {
                Value::Null
            } else {
                times
                    .iter()
                    .min_by(|a, b| json::cmp(a, b))
                    .cloned()
                    .unwrap_or(Value::Null)
            };
            let nodes = |ms: &[Value]| -> Value {
                Value::Array(
                    ms.iter()
                        .map(|m| get(m, "node").cloned().unwrap_or(Value::Null))
                        .collect(),
                )
            };
            let mut v = with(r, "outreach_nodes", nodes(&outs));
            v = with(&v, "app_nodes", nodes(&apps));
            with(&v, "last_renewed", last)
        })
        .collect()
}

fn join_nodes(v: &Value, key: &str, sep: &str) -> String {
    get(v, key)
        .and_then(Value::as_array)
        .map(|a| a.iter().map(tostring).collect::<Vec<_>>().join(sep))
        .unwrap_or_default()
}

/// `route_ls`
pub(super) fn route_ls(ctx: &mut Ctx) -> Result<u8, Fail> {
    let (reg, st) = load(ctx)?;
    let routes = routes_with_state(reg.routes(), &st);
    if ctx.out.json {
        print_json(ctx, &Value::Array(routes));
        return Ok(exit::OK);
    }
    route_table(ctx, &routes);
    Ok(exit::OK)
}

fn route_table(ctx: &Ctx, routes: &[Value]) {
    if routes.is_empty() {
        ctx.out.say("  No routes yet — see: ca route add --help");
        return;
    }
    let mut rows = vec![header(
        "NAME\tDOMAIN\tOUTREACH\tAPP\tSERVICE\tPROFILE\tLAST RENEWED",
    )];
    for r in routes {
        let null = Value::Null;
        let disabled = if matches!(get(r, "enabled"), Some(Value::Bool(false))) {
            " (disabled)"
        } else {
            ""
        };
        rows.push(vec![
            json::tsv_str(&format!(
                "{}{disabled}",
                tostring(get(r, "name").unwrap_or(&null))
            )),
            tsv(get(r, "domain").unwrap_or(&null)),
            json::tsv_str(&join_nodes(r, "outreach_nodes", ",")),
            json::tsv_str(&format!(
                "{} (:{})",
                join_nodes(r, "app_nodes", ","),
                tostring(get(r, "app_port").unwrap_or(&null))
            )),
            json::tsv_str(&get_or(r, "service", "nginx")),
            json::tsv_str(&get_or(r, "profile", "default")),
            json::tsv_str(&get_or(r, "last_renewed", "never")),
        ]);
    }
    ctx.out.data(&column(&rows));
}

/// jq's `(. + "        ")[0:n]`: pad with spaces, then cut to n characters.
fn pad_cut(s: &str, pad: usize, n: usize) -> String {
    let mut t = s.to_owned();
    t.extend(std::iter::repeat_n(' ', pad));
    t.chars().take(n).collect()
}

/// `route_show`
pub(super) fn route_show(ctx: &mut Ctx, p: &Parsed) -> Result<u8, Fail> {
    let (reg, st) = load(ctx)?;
    let name = p.get("NAME");
    let r = reg
        .route(name)
        .ok_or_else(|| Fail::new(exit::PRECOND, format!("Route '{name}' not found")))?;
    let route = routes_with_state(std::slice::from_ref(r), &st)
        .into_iter()
        .next()
        .unwrap_or(Value::Null);
    let certs: Vec<Value> = reg
        .all_certs()
        .into_iter()
        .filter(|c| get(c, "route").and_then(Value::as_str) == Some(name))
        .collect();
    let certs = with_state(certs, &st);
    if ctx.out.json {
        print_json(ctx, &with(&route, "certs", Value::Array(certs)));
        return Ok(exit::OK);
    }
    let null = Value::Null;
    let f = |k: &str| tostring(get(&route, k).unwrap_or(&null));
    let mut t = String::new();
    let mut line = |s: String| {
        t.push_str(&s);
        t.push('\n');
    };
    let disabled = if matches!(get(&route, "enabled"), Some(Value::Bool(false))) {
        "   (disabled)"
    } else {
        ""
    };
    line(format!("  {}  →  {}{disabled}", f("name"), f("domain")));
    line(format!(
        "  outreach pool: {}    app pool: {}  (port {})",
        join_nodes(&route, "outreach_nodes", ", "),
        join_nodes(&route, "app_nodes", ", "),
        f("app_port")
    ));
    line(format!(
        "  service: {}   profile: {}   created: {}",
        get_or(&route, "service", "nginx"),
        get_or(&route, "profile", "default"),
        get_or(&route, "created_at", "-")
    ));
    line(String::new());
    for c in &certs {
        let cf = |k: &str| tostring(get(c, k).unwrap_or(&null));
        let s = get(c, "state").unwrap_or(&null);
        let sans: Vec<String> = get(c, "sans")
            .and_then(Value::as_array)
            .map(|a| a.iter().map(tostring).collect())
            .unwrap_or_default();
        line(format!(
            "  {} {} {}  ({}; sans {})",
            pad_cut(&cf("role"), 8, 9),
            pad_cut(&cf("node"), 16, 16),
            cf("id"),
            cf("type"),
            sans.join(",")
        ));
        let err = if truthy(get(s, "last_error")) {
            format!(
                "\n            ✗ last error: {}",
                tostring(get(s, "last_error").unwrap_or(&null))
            )
        } else {
            String::new()
        };
        line(format!(
            "            last success: {}   expires: {}{err}",
            get_or(s, "last_success", "never"),
            get_or(s, "not_after", "-")
        ));
    }
    line(String::new());
    line(format!(
        "  Config for both ends: ca route snippet {}",
        f("name")
    ));
    ctx.out.data(&t);
    Ok(exit::OK)
}
