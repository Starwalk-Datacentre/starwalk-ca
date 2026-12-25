//! `ca list`, `ca node ls|show`, `ca cert ls|show`, `ca route ls|show`
//! (commands/list.sh, node.sh, cert.sh, route.sh).

use ca_core::conf::Config;
use ca_core::json::{self, Value, get, get_or, json, tostring, truthy};
use ca_core::registry::Kind;
use ca_core::registry::{Registry, route_apps, route_outreach, route_roles, with};
use ca_core::render::{Block, Cell, Column, Mark, Status, Style, Table, Tone, relative, shorten};
use ca_core::state::State;
use ca_core::{Fail, exit};
use ca_pki::x509::Cert;

use super::view::{self, Listing};
use super::{classify, load, print_json, templates, with_state};
use crate::Ctx;
use crate::spec::Parsed;

/// `cmd_list`: the inventory. A summary line, then the certs, the nodes and the routes as the
/// same tables `ca cert ls`, `ca node ls` and `ca route ls` print, and what needs attention.
pub(super) fn list(ctx: &mut Ctx) -> Result<u8, Fail> {
    let (reg, st) = load(ctx)?;
    if ctx.out.json {
        let v = json!({"nodes": reg.nodes(), "routes": reg.routes(), "certs": reg.all_certs()});
        print_json(ctx, &v);
        return Ok(exit::OK);
    }
    let now = ca_core::time::now();
    let certs = reg.all_certs();
    let classified = classify(&certs, &st, &templates(ctx), now);
    let listing = Listing::table();
    let style = view::style(ctx);

    let name = Config::load(&ctx.paths, &|_| {})
        .map(|c| c.get("CA_NAME").to_owned())
        .ok()
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| "CA".to_owned());
    let plural = |n: usize, one: &str| format!("{n} {one}{}", if n == 1 { "" } else { "s" });
    let o = &ctx.out;
    o.say("");
    let summary = format!(
        "{name} · {} · {}, {}, {}",
        ca_core::ha::role(&ctx.paths),
        plural(certs.len(), "cert"),
        plural(reg.nodes().len(), "node"),
        plural(reg.routes().len(), "route")
    );
    o.say(&style.paint(Tone::Structure, &summary));

    o.say("");
    cert_table(ctx, &classified, &listing);
    // the tables are the answer, so the space between them stays with --quiet
    ctx.out.data("\n");
    node_table(ctx, &reg, &st, &listing);
    ctx.out.data("\n");
    route_table(
        ctx,
        &routes_with_state(reg.routes(), &st),
        &classified,
        &listing,
    );

    let seen = st.nodes();
    let unreachable: Vec<String> = reg
        .nodes()
        .iter()
        .map(|n| tostring(get(n, "name").unwrap_or(&Value::Null)))
        .filter(|name| node_status(&seen, name) == Status::Unreachable)
        .collect();
    let needs = attention(&classified, &unreachable, now, &style);
    let o = &ctx.out;
    if !needs.is_empty() {
        o.say("");
        let shown: Vec<&str> = needs
            .iter()
            .take(MAX_ATTENTION)
            .map(String::as_str)
            .collect();
        let more = needs.len().saturating_sub(MAX_ATTENTION);
        o.say(&format!(
            "{} {} need{} attention: {}{}",
            style.mark(Mark::Warning),
            needs.len(),
            if needs.len() == 1 { "s" } else { "" },
            shown.join(", "),
            if more > 0 {
                format!(" and {more} more (ca status has them all)")
            } else {
                String::new()
            }
        ));
    } else if !certs.is_empty() {
        o.say("");
        o.say(&format!(
            "{} nothing needs attention",
            style.mark(Mark::Success)
        ));
    }
    Ok(exit::OK)
}

/// How many things `ca list` names before it says "and N more".
const MAX_ATTENTION: usize = 5;

/// What needs a person: certs that are expired, failing, close to expiry or never issued, and
/// nodes that could not be reached, each with the reason, worst first.
pub(super) fn attention(
    certs: &[Value],
    unreachable: &[String],
    now: i64,
    style: &Style,
) -> Vec<String> {
    let mut found: Vec<(Status, String)> = Vec::new();
    let mut never = Vec::new();
    for c in certs {
        let id = tostring(get(c, "id").unwrap_or(&Value::Null));
        let when = |key: &str| {
            get(c, key)
                .and_then(Value::as_str)
                .and_then(ca_core::time::parse_iso)
                .map(|t| relative(t - now))
        };
        let status = view::cert_status(c);
        let text = match status {
            Status::Expired => format!("{id} expired {}", when("not_after").unwrap_or_default()),
            Status::Failing => {
                let why = tostring(get(c, "last_error").unwrap_or(&Value::Null));
                format!("{id} fails to renew ({})", shorten(&why, 40, style))
            }
            Status::Expiring => format!("{id} expires {}", when("not_after").unwrap_or_default()),
            // a new datacentre has all of them: one line, not one each
            Status::NeverIssued => {
                never.push(id);
                continue;
            }
            _ => continue,
        };
        found.push((status, text));
    }
    match never.as_slice() {
        [] => {}
        [one] => found.push((Status::NeverIssued, format!("{one} was never issued"))),
        many => found.push((
            Status::NeverIssued,
            format!("{} certs were never issued (ca renew --all)", many.len()),
        )),
    }
    for name in unreachable {
        found.push((Status::Unreachable, format!("node {name} is unreachable")));
    }
    found.sort_by_key(|f| f.0);
    found.into_iter().map(|(_, text)| text).collect()
}

/// `node_ls`
pub(super) fn node_ls(ctx: &mut Ctx, p: &Parsed) -> Result<u8, Fail> {
    let listing = Listing::from(p)?;
    let (reg, st) = load(ctx)?;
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
    node_table(ctx, &reg, &st, &listing);
    Ok(exit::OK)
}

/// What the control plane last learned about a node: reachable, not, or never asked.
fn node_status(st: &Value, name: &str) -> Status {
    match get(st, name).and_then(|n| get(n, "reachable")) {
        Some(Value::Bool(true)) => Status::Ok,
        Some(Value::Bool(false)) => Status::Unreachable,
        _ => Status::Unchecked,
    }
}

fn node_table(ctx: &Ctx, reg: &Registry, st: &State, listing: &Listing) {
    if reg.nodes().is_empty() {
        listing.empty(ctx, "No nodes enrolled yet — see: ca node add --help");
        return;
    }
    let certs = reg.all_certs();
    let seen = st.nodes();
    let mut t = Table::new(vec![
        Column::new("STATUS", 10).keep(),
        Column::new("NODE", 10).keep().shrink(),
        Column::new("ADDRESS", 8),
        Column::new("AGENT", 5),
        Column::new("CERTS", 6),
        Column::new("DISTRO", 1).wide(),
        Column::new("SERVICES", 1).wide(),
        Column::new("ROUTES", 1).wide(),
        Column::new("ENROLLED", 1).wide(),
    ]);
    let mut nodes: Vec<(Status, &Value)> = reg
        .nodes()
        .iter()
        .map(|n| {
            let name = get(n, "name").and_then(Value::as_str).unwrap_or("");
            (node_status(&seen, name), n)
        })
        .collect();
    nodes.sort_by(|a, b| {
        a.0.cmp(&b.0).then_with(|| {
            tostring(get(a.1, "name").unwrap_or(&Value::Null))
                .cmp(&tostring(get(b.1, "name").unwrap_or(&Value::Null)))
        })
    });
    for (status, n) in nodes {
        let name = get(n, "name").and_then(Value::as_str).unwrap_or("");
        let services: Vec<String> = get(n, "services")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .map(|s| get(s, "name").map_or(String::new(), tostring))
                    .collect()
            })
            .unwrap_or_default();
        let ncerts = certs
            .iter()
            .filter(|c| get(c, "node").and_then(Value::as_str) == Some(name))
            .count();
        let or_dash = |s: String| {
            if s.is_empty() {
                Cell::none()
            } else {
                Cell::plain(s)
            }
        };
        t.row(vec![
            status.cell(),
            name.into(),
            format!(
                "{}:{}",
                tostring(get(n, "ip").unwrap_or(&Value::Null)),
                get_or(n, "ssh_port", "22")
            )
            .into(),
            Cell::plain(get_or(n, "agent", "legacy")),
            view::count(ncerts),
            or_dash(get_or(n, "distro_family", "")),
            or_dash(services.join(",")),
            view::count(reg.routes_using(name).len()),
            or_dash(get_or(n, "enrolled_at", "")),
        ]);
    }
    listing.print(ctx, &t, 1);
}

/// `node_show`
pub(super) fn node_show(ctx: &mut Ctx, p: &Parsed) -> Result<u8, Fail> {
    let (reg, st) = load(ctx)?;
    let name = p.get("NAME");
    let node = reg
        .node(name)
        .ok_or_else(|| Fail::new(exit::PRECOND, reg.not_found(Kind::Node, name)))?;
    let ip = tostring(get(node, "ip").unwrap_or(&Value::Null));
    let port = get_or(node, "ssh_port", "22");
    let pinned = ca_ssh::known_hosts::pinned_fingerprints(&ctx.paths.known_hosts, &ip, &port);
    let certs: Vec<Value> = reg
        .all_certs()
        .into_iter()
        .filter(|c| get(c, "node").and_then(Value::as_str) == Some(name))
        .collect();
    let raw_certs = certs.clone();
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

    let now = ca_core::time::now();
    let seen = st.nodes();
    let nm = tostring(get(node, "name").unwrap_or(&Value::Null));
    let g = |k: &str, d: &str| get_or(node, k, d);
    let mut b = Block::new().title(nm.clone());
    let nstate = get(&seen, name).cloned().unwrap_or(Value::Null);
    b = b.pair(
        "status",
        std::iter::once(node_status(&seen, name).cell())
            .chain(
                get(&nstate, "last_seen")
                    .filter(|v| truthy(Some(v)))
                    .map(|v| Cell::plain(format!("last seen {}", view::when(Some(v), now).text))),
            )
            .collect(),
    );
    b = b
        .text("address", format!("{ip}:{}", g("ssh_port", "22")))
        .text("distro", g("distro_family", "-"))
        .text("cert user", g("cert_user", "cert"));
    b = match get(node, "agent").filter(|v| truthy(Some(v))) {
        Some(v) => b.text("agent", tostring(v)),
        None => b.pair(
            "agent",
            vec![
                Cell::toned("none", Tone::Attention),
                Cell::plain(format!(
                    "legacy node: its keys are made on the control plane; run: ca node upgrade {nm}"
                )),
            ],
        ),
    };
    b = b
        .text(
            "key",
            format!(
                "{}  ({})",
                tostring(get(node, "key").unwrap_or(&Value::Null)),
                g("fingerprint", "-")
            ),
        )
        .pair("enrolled", view::moment(get(node, "enrolled_at"), now));
    b = if pinned.is_empty() {
        b.pair(
            "host key",
            vec![
                Cell::toned("NOT PINNED", Tone::Attention),
                Cell::plain(format!(
                    "pinned on next contact, or run: ca node pin {name}"
                )),
            ],
        )
    } else {
        b.text("host key", format!("pinned {}", pinned.join(" ")))
    };
    view::show(ctx, &b);

    let services = get(node, "services")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    ctx.out.data("\n");
    ctx.out.data(&view::heading(ctx, "Services"));
    if services.is_empty() {
        ctx.out.data("none\n");
    } else {
        let mut t = Table::new(vec![
            Column::new("SERVICE", 10).keep(),
            Column::new("TEMPLATE", 8),
            Column::new("RELOAD", 5).shrink(),
        ]);
        for s in &services {
            let sname = tostring(get(s, "name").unwrap_or(&Value::Null));
            t.row(vec![
                sname.clone().into(),
                Cell::plain(get_or(s, "template", &sname)),
                match get(s, "reload").filter(|v| truthy(Some(v))) {
                    Some(v) => Cell::plain(tostring(v)),
                    None => Cell::none(),
                },
            ]);
        }
        view::table(ctx, &t);
    }

    ctx.out.data("\n");
    ctx.out.data(&view::heading(ctx, "Certs"));
    if raw_certs.is_empty() {
        ctx.out.data("none\n");
    } else {
        let classified = classify(&raw_certs, &st, &templates(ctx), now);
        let mut t = Table::new(view::columns(
            "CERT",
            &[
                ("SERVICE", 6),
                ("TYPE", 3),
                ("EXPIRES", 9),
                ("RENEWED", 5),
                ("ROUTE", 4),
            ],
        ));
        for (status, c) in cert_rows(&classified) {
            let f = |k: &str| {
                get(c, k)
                    .filter(|v| !v.is_null())
                    .map(tostring)
                    .unwrap_or_default()
            };
            t.row(vec![
                status.cell(),
                f("id").into(),
                f("service").into(),
                f("type").into(),
                if status == Status::Disabled {
                    Cell::none()
                } else {
                    view::when(get(c, "not_after"), now)
                },
                match get(c, "last_success").filter(|v| truthy(Some(v))) {
                    Some(v) => view::when(Some(v), now),
                    None => Cell::toned("never", Tone::Secondary),
                },
                if f("route").is_empty() {
                    Cell::none()
                } else {
                    f("route").into()
                },
            ]);
        }
        view::table(ctx, &t);
    }

    ctx.out.data("\n");
    ctx.out.data(&view::heading(ctx, "Routes"));
    if routes.is_empty() {
        ctx.out.data("none\n");
    } else {
        let mut t = Table::new(vec![
            Column::new("ROUTE", 10).keep().shrink(),
            Column::new("DOMAIN", 8).shrink(),
            Column::new("ROLE", 6),
        ]);
        for r in &routes {
            t.row(vec![
                tostring(get(r, "name").unwrap_or(&Value::Null)).into(),
                tostring(get(r, "domain").unwrap_or(&Value::Null)).into(),
                route_roles(r, name).into(),
            ]);
        }
        view::table(ctx, &t);
    }
    Ok(exit::OK)
}

/// `cert_ls`
pub(super) fn cert_ls(ctx: &mut Ctx, p: &Parsed) -> Result<u8, Fail> {
    let listing = Listing::from(p)?;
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
    if ctx.out.json {
        print_json(ctx, &Value::Array(with_state(certs, &st)));
        return Ok(exit::OK);
    }
    let shown = classify(&certs, &st, &templates(ctx), ca_core::time::now());
    cert_table(ctx, &shown, &listing);
    Ok(exit::OK)
}

/// The certs, worst first, then the ones that expire soonest.
fn cert_rows(certs: &[Value]) -> Vec<(Status, &Value)> {
    let mut rows: Vec<(Status, &Value)> = certs.iter().map(|c| (view::cert_status(c), c)).collect();
    rows.sort_by_key(|(status, c)| {
        (
            *status,
            get(c, "hours_left")
                .and_then(Value::as_i64)
                .unwrap_or(i64::MAX),
            tostring(get(c, "id").unwrap_or(&Value::Null)),
        )
    });
    rows
}

/// `certs` are classified (`classify`: stored facts, `status`, `hours_left`).
pub(super) fn cert_table(ctx: &Ctx, certs: &[Value], listing: &Listing) {
    if certs.is_empty() {
        listing.empty(
            ctx,
            "No certs yet — see: ca cert add --help, ca route add --help",
        );
        return;
    }
    let now = ca_core::time::now();
    let mut t = Table::new(vec![
        Column::new("STATUS", 10).keep(),
        Column::new("CERT", 10).keep().shrink(),
        Column::new("NODE/SERVICE", 8),
        Column::new("EXPIRES", 9),
        Column::new("RENEWED", 6),
        Column::new("TYPE", 1).wide(),
        Column::new("PROFILE", 1).wide(),
        Column::new("ROUTE", 1).wide(),
        Column::new("GROUP", 1).wide(),
        Column::new("FAILS", 1).wide(),
        Column::new("NOT AFTER", 1).wide(),
        Column::new("LAST RENEWED", 1).wide(),
        Column::new("LAST ERROR", 1).wide(),
    ]);
    for (status, c) in cert_rows(certs) {
        let f = |k: &str| {
            get(c, k)
                .filter(|v| !v.is_null())
                .map(tostring)
                .unwrap_or_default()
        };
        let or_dash = |v: String| {
            if v.is_empty() {
                Cell::none()
            } else {
                Cell::plain(v)
            }
        };
        let fails = get(c, "failures").and_then(Value::as_i64).unwrap_or(0);
        t.row(vec![
            status.cell(),
            f("id").into(),
            format!("{}/{}", f("node"), f("service")).into(),
            if status == Status::Disabled {
                Cell::none()
            } else {
                view::when(get(c, "not_after"), now)
            },
            match get(c, "last_success").filter(|v| truthy(Some(v))) {
                Some(v) => view::when(Some(v), now),
                None => Cell::toned("never", Tone::Secondary),
            },
            f("type").into(),
            f("profile").into(),
            or_dash(f("route")),
            or_dash(f("group")),
            view::count(usize::try_from(fails).unwrap_or(0)),
            view::exact(get(c, "not_after")),
            view::exact(get(c, "last_success")),
            or_dash(f("last_error")),
        ]);
    }
    listing.print(ctx, &t, 1);
}

/// `cert_show`
pub(super) fn cert_show(ctx: &mut Ctx, p: &Parsed) -> Result<u8, Fail> {
    let (reg, st) = load(ctx)?;
    let id = p.get("ID");
    let c = reg
        .all_certs()
        .into_iter()
        .find(|c| get(c, "id").and_then(Value::as_str) == Some(id))
        .ok_or_else(|| Fail::new(exit::PRECOND, reg.not_found(Kind::Cert, id)))?;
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
    let now = ca_core::time::now();
    let classified = classify(std::slice::from_ref(&c), &st, &templates(ctx), now);
    let shown = classified.first().cloned().unwrap_or(Value::Null);
    let status = view::cert_status(&shown);
    let null = Value::Null;
    let f = |k: &str| tostring(get(&c, k).unwrap_or(&null));
    let sans: Vec<String> = get(&c, "sans")
        .and_then(Value::as_array)
        .map(|a| a.iter().map(tostring).collect())
        .unwrap_or_default();
    let sf = |k: &str| tostring(get(&state, k).unwrap_or(&null));

    let mut b = Block::new().title(f("id"));
    // the status word, then how long is left (or how long ago it ended)
    let mut st_cells = vec![status.cell()];
    if status != Status::Disabled
        && let Some(na) = get(&state, "not_after").filter(|v| truthy(Some(v)))
    {
        let left = view::when(Some(na), now);
        st_cells.push(Cell::plain(if left.text.ends_with("ago") {
            format!("ended {}", left.text)
        } else {
            format!("expires {}", left.text)
        }));
    }
    b = b
        .pair("status", st_cells)
        .text("node", f("node"))
        .text("service", f("service"))
        .text("type", f("type"))
        .text("cn", f("cn"))
        .text("sans", sans.join(", "));
    b = if truthy(get(&c, "route")) {
        b.text("route", format!("{} ({})", f("route"), f("role")))
    } else {
        b.none("route")
    };
    b = match get(&c, "group").filter(|v| truthy(Some(v))) {
        Some(g) => b.text("group", tostring(g)),
        None => b.none("group"),
    };
    b = if truthy(Some(&profile)) {
        let pf = |k: &str| tostring(get(&profile, k).unwrap_or(&null));
        b.text(
            "profile",
            format!(
                "{}  ({} lifetime, renew at {} left, {})",
                f("profile"),
                pf("lifetime"),
                pf("renew_before"),
                pf("key_type")
            ),
        )
    } else {
        b.pair(
            "profile",
            vec![
                Cell::plain(f("profile")),
                Cell::toned("missing!", Tone::Broken),
            ],
        )
    };
    b = b
        .gap()
        .pair(
            "last renewed",
            view::moment(get(&state, "last_success"), now),
        )
        .pair(
            "last attempt",
            view::moment(get(&state, "last_attempt"), now),
        );
    if truthy(get(&state, "last_error")) {
        b = b.pair(
            "last error",
            vec![
                Cell::toned(sf("last_error"), Tone::Broken),
                Cell::plain(format!("({} in a row)", sf("failures"))),
            ],
        );
    }
    if truthy(get(&state, "serial")) {
        b = b.text("serial", sf("serial")).text(
            "valid",
            format!("{} to {}", sf("not_before"), sf("not_after")),
        );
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
        b = b.pair(
            "revoked",
            vec![Cell::toned(
                format!("{} at {}{reason}{until}", rf("serial"), rf("at")),
                Tone::Attention,
            )],
        );
    }
    view::show(ctx, &b);

    // what is in the certificate file on this host
    if let Some(lines) = issued_lines {
        ctx.out.data("\n");
        let mut fb = Block::new().title(format!("Issued file {file}"));
        let mut it = lines.iter();
        while let Some(l) = it.next() {
            if let Some(name) = l
                .strip_prefix("X509v3 Subject Alternative Name:")
                .map(|_| "alt names")
                .or_else(|| {
                    l.strip_prefix("X509v3 Extended Key Usage:")
                        .map(|_| "key usage")
                })
            {
                fb = fb.text(
                    name,
                    it.next().map_or(String::new(), |v| v.trim().to_owned()),
                );
            } else if let Some((k, v)) = l.split_once('=') {
                let key = match k {
                    "notBefore" => "not before",
                    "notAfter" => "not after",
                    other => other,
                };
                fb = fb.text(key, v);
            } else {
                fb = fb.text("note", l.trim());
            }
        }
        view::show(ctx, &fb);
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
pub(super) fn route_ls(ctx: &mut Ctx, p: &Parsed) -> Result<u8, Fail> {
    let listing = Listing::from(p)?;
    let (reg, st) = load(ctx)?;
    let routes = routes_with_state(reg.routes(), &st);
    if ctx.out.json {
        print_json(ctx, &Value::Array(routes));
        return Ok(exit::OK);
    }
    let classified = classify(&reg.all_certs(), &st, &templates(ctx), ca_core::time::now());
    route_table(ctx, &routes, &classified, &listing);
    Ok(exit::OK)
}

/// A route is as well as its worst cert; a route that is switched off is disabled.
fn route_status(r: &Value, certs: &[Value]) -> Status {
    if matches!(get(r, "enabled"), Some(Value::Bool(false))) {
        return Status::Disabled;
    }
    let name = tostring(get(r, "name").unwrap_or(&Value::Null));
    view::worst(
        certs
            .iter()
            .filter(|c| tostring(get(c, "route").unwrap_or(&Value::Null)) == name)
            .map(view::cert_status),
    )
}

/// `certs` are classified (`classify`), for the status of each route.
fn route_table(ctx: &Ctx, routes: &[Value], certs: &[Value], listing: &Listing) {
    if routes.is_empty() {
        listing.empty(ctx, "No routes yet — see: ca route add --help");
        return;
    }
    let now = ca_core::time::now();
    let mut t = Table::new(vec![
        Column::new("STATUS", 10).keep(),
        Column::new("ROUTE", 10).keep().shrink(),
        Column::new("DOMAIN", 8).shrink(),
        Column::new("OUTREACH", 7),
        Column::new("APP", 7),
        Column::new("RENEWED", 6),
        Column::new("SERVICE", 1).wide(),
        Column::new("PROFILE", 1).wide(),
        Column::new("LAST RENEWED", 1).wide(),
    ]);
    let mut rows: Vec<(Status, &Value)> =
        routes.iter().map(|r| (route_status(r, certs), r)).collect();
    rows.sort_by(|a, b| {
        a.0.cmp(&b.0).then_with(|| {
            tostring(get(a.1, "name").unwrap_or(&Value::Null))
                .cmp(&tostring(get(b.1, "name").unwrap_or(&Value::Null)))
        })
    });
    for (status, r) in rows {
        let null = Value::Null;
        let port = tostring(get(r, "app_port").unwrap_or(&null));
        t.row(vec![
            status.cell(),
            tostring(get(r, "name").unwrap_or(&null)).into(),
            tostring(get(r, "domain").unwrap_or(&null)).into(),
            join_nodes(r, "outreach_nodes", ",").into(),
            format!("{}:{port}", join_nodes(r, "app_nodes", ",")).into(),
            view::when(get(r, "last_renewed"), now),
            Cell::plain(get_or(r, "service", "nginx")),
            Cell::plain(get_or(r, "profile", "default")),
            view::exact(get(r, "last_renewed")),
        ]);
    }
    listing.print(ctx, &t, 1);
}

/// `route_show`
pub(super) fn route_show(ctx: &mut Ctx, p: &Parsed) -> Result<u8, Fail> {
    let (reg, st) = load(ctx)?;
    let name = p.get("NAME");
    let r = reg
        .route(name)
        .ok_or_else(|| Fail::new(exit::PRECOND, reg.not_found(Kind::Route, name)))?;
    let route = routes_with_state(std::slice::from_ref(r), &st)
        .into_iter()
        .next()
        .unwrap_or(Value::Null);
    let certs: Vec<Value> = reg
        .all_certs()
        .into_iter()
        .filter(|c| get(c, "route").and_then(Value::as_str) == Some(name))
        .collect();
    let certs_raw = certs.clone();
    let certs = with_state(certs, &st);
    if ctx.out.json {
        print_json(ctx, &with(&route, "certs", Value::Array(certs)));
        return Ok(exit::OK);
    }
    let now = ca_core::time::now();
    let classified = classify(&certs_raw, &st, &templates(ctx), now);
    let null = Value::Null;
    let f = |k: &str| tostring(get(&route, k).unwrap_or(&null));
    let status = route_status(&route, &classified);
    let b = Block::new()
        .title(f("name"))
        .pair("status", vec![status.cell()])
        .text("domain", f("domain"))
        .text("outreach", join_nodes(&route, "outreach_nodes", ", "))
        .text(
            "app",
            format!(
                "{}:{}",
                join_nodes(&route, "app_nodes", ", "),
                f("app_port")
            ),
        )
        .text("app cert name", f("app_cert_name"))
        .text("service", get_or(&route, "service", "nginx"))
        .text("profile", get_or(&route, "profile", "default"))
        .text(
            "revocation",
            if truthy(get(&route, "check_revocation")) {
                "checked on both ends"
            } else {
                "not checked"
            },
        )
        .pair("created", view::moment(get(&route, "created_at"), now))
        .pair(
            "last renewed",
            view::moment(get(&route, "last_renewed"), now),
        );
    view::show(ctx, &b);

    ctx.out.data("\n");
    ctx.out.data(&view::heading(ctx, "Certs"));
    let mut t = Table::new(view::columns(
        "CERT",
        &[
            ("ROLE", 6),
            ("NODE", 8),
            ("TYPE", 3),
            ("EXPIRES", 9),
            ("RENEWED", 5),
        ],
    ));
    let mut problems = Vec::new();
    for (status, c) in cert_rows(&classified) {
        let cf = |k: &str| {
            get(c, k)
                .filter(|v| !v.is_null())
                .map(tostring)
                .unwrap_or_default()
        };
        t.row(vec![
            status.cell(),
            cf("id").into(),
            cf("role").into(),
            cf("node").into(),
            cf("type").into(),
            if status == Status::Disabled {
                Cell::none()
            } else {
                view::when(get(c, "not_after"), now)
            },
            match get(c, "last_success").filter(|v| truthy(Some(v))) {
                Some(v) => view::when(Some(v), now),
                None => Cell::toned("never", Tone::Secondary),
            },
        ]);
        if truthy(get(c, "last_error")) {
            problems.push(format!("{}: {}", cf("id"), cf("last_error")));
        }
    }
    view::table(ctx, &t);
    let style = view::style(ctx);
    for p in problems {
        ctx.out.data(&format!("{} {p}\n", style.mark(Mark::Error)));
    }
    ctx.out.say("");
    let app_name = f("app_cert_name");
    if !app_name.is_empty() {
        ctx.out.say(&format!(
            "The proxy must verify the app as {app_name} (nginx: proxy_ssl_name, HAProxy: verifyhost)."
        ));
    }
    ctx.out.say(&format!(
        "Config for both ends: ca route snippet {}",
        f("name")
    ));
    Ok(exit::OK)
}
