//! `ca status` (stored state, or with `--live` every node asked now: see
//! live.rs) and `ca metrics` (commands/status.sh, metrics.sh, lib/report.sh).

use std::collections::BTreeMap;
use std::io::Write as _;

use ca_core::conf::Config;
use ca_core::json::{self, Value, get, get_or, json, tostring, truthy};
use ca_core::registry::Kind;
use ca_core::render::{Cell, Column, Layout, Mark, Status, Style, Table, Tone};
use ca_core::state::State;
use ca_core::time::{Utc, now, parse_iso};
use ca_core::{Fail, VERSION, exit};
use ca_pki::x509::Cert;

use super::inventory;
use super::view::{self, Listing};
use super::{classify, flag, live, load, print_json, templates};
use crate::Ctx;
use crate::spec::Parsed;

/// `[[ -f $CA_CONF ]] && core_load_config`: a broken config stops the command.
fn optional_config(ctx: &Ctx) -> Result<Config, Fail> {
    if ctx.paths.conf.is_file() {
        Config::load(&ctx.paths, &|w| ctx.out.warn(w))
    } else {
        Ok(Config::from_env())
    }
}

/// `cmd_status`
pub(super) fn status(ctx: &mut Ctx, p: &Parsed) -> Result<u8, Fail> {
    let (reg, st) = load(ctx)?;
    let conf = optional_config(ctx)?;
    let (node_f, route_f) = (p.get("NODE"), p.get("ROUTE"));
    let all = reg.all_certs();
    let (nodes, certs): (Vec<String>, Vec<Value>) = if !route_f.is_empty() {
        if reg.route(route_f).is_none() {
            return Err(Fail::new(
                exit::PRECOND,
                reg.not_found(Kind::Route, route_f),
            ));
        }
        let certs: Vec<Value> = all
            .into_iter()
            .filter(|c| get(c, "route").and_then(Value::as_str) == Some(route_f))
            .collect();
        let mut nodes: Vec<String> = certs
            .iter()
            .map(|c| tostring(get(c, "node").unwrap_or(&Value::Null)))
            .collect();
        nodes.sort();
        nodes.dedup();
        (nodes, certs)
    } else if !node_f.is_empty() {
        if reg.node(node_f).is_none() {
            return Err(Fail::new(exit::PRECOND, reg.not_found(Kind::Node, node_f)));
        }
        let certs = all
            .into_iter()
            .filter(|c| get(c, "node").and_then(Value::as_str) == Some(node_f))
            .collect();
        (vec![node_f.to_owned()], certs)
    } else {
        let nodes = reg
            .nodes()
            .iter()
            .map(|n| tostring(get(n, "name").unwrap_or(&Value::Null)))
            .collect();
        (nodes, all)
    };
    let is_live = flag(p, "LIVE");
    let t = now();
    let mut classified = classify(&certs, &st, &templates(ctx), t);
    let (node_rows, drift) = if is_live {
        let rows = live::probe_all(ctx, &reg, &conf, &nodes);
        let ids: Vec<Value> = reg
            .all_certs()
            .iter()
            .map(|c| get(c, "id").cloned().unwrap_or(Value::Null))
            .collect();
        let release = crate::bundle::release(&ctx.paths).ok();
        let drift = live::drift(&classified, &rows, &ids, release.as_deref());
        live::join(&mut classified, &rows);
        (rows, drift)
    } else {
        (stored_nodes(ctx, &reg, &st, &nodes), Vec::new())
    };

    let routes: Vec<Value> = reg
        .routes()
        .iter()
        .filter(|r| route_f.is_empty() || get(r, "name").and_then(Value::as_str) == Some(route_f))
        .filter_map(|r| {
            let null = Value::Null;
            let f = |k: &str| get(r, k).cloned().unwrap_or(Value::Null);
            let rname = get(r, "name").unwrap_or(&null);
            let rc: Vec<Value> = classified
                .iter()
                .filter(|c| get(c, "route").is_some_and(|x| json::eq(x, rname)))
                .cloned()
                .collect();
            let times: Vec<&Value> = rc.iter().map(|c| get(c, "last_success").unwrap_or(&null)).collect();
            let last = if times.is_empty() || times.iter().any(|v| v.is_null()) {
                Value::Null
            } else {
                times.iter().min_by(|a, b| json::cmp(a, b)).map_or(Value::Null, |v| (*v).clone())
            };
            let keep = node_f.is_empty()
                || get(r, "outreach_node").and_then(Value::as_str) == Some(node_f)
                || get(r, "app_node").and_then(Value::as_str) == Some(node_f);
            keep.then(|| {
                json!({"name": f("name"), "domain": f("domain"), "outreach_node": f("outreach_node"),
                       "app_node": f("app_node"), "certs": rc, "last_renewed": last})
            })
        })
        .collect();

    // summary: counts by status (sorted, as group_by does), then nodes
    let mut by_status: BTreeMap<String, usize> = BTreeMap::new();
    for c in &classified {
        *by_status
            .entry(tostring(get(c, "status").unwrap_or(&Value::Null)))
            .or_default() += 1;
    }
    let mut cert_counts = serde_json::Map::new();
    for (k, v) in &by_status {
        cert_counts.insert(k.clone(), json!(v));
    }
    cert_counts.insert("total".into(), json!(classified.len()));
    let reach = |n: &Value| get(n, "reachable").cloned().unwrap_or(Value::Null);
    let ssh_false = |n: &Value| matches!(get(n, "ssh_ok"), Some(Value::Bool(false)));
    let reachable = node_rows
        .iter()
        .filter(|n| reach(n) == json!(true) && !ssh_false(n))
        .count();
    let unreachable = node_rows
        .iter()
        .filter(|n| reach(n) == json!(false) || ssh_false(n))
        .count();
    let unknown = node_rows.iter().filter(|n| reach(n).is_null()).count();
    let sev = |s: &str| {
        drift
            .iter()
            .filter(|d| get(d, "severity").and_then(Value::as_str) == Some(s))
            .count()
    };
    let summary = json!({
        "live": is_live, "certs": cert_counts,
        "nodes": {"total": node_rows.len(), "reachable": reachable, "unreachable": unreachable, "unknown": unknown},
        "drift": {"total": drift.len(), "critical": sev("critical"), "warning": sev("warning")},
    });
    let problems = classified
        .iter()
        .filter(|c| {
            matches!(
                get(c, "status").and_then(Value::as_str),
                Some("expired" | "expiring")
            ) || !get(c, "last_error").is_none_or(Value::is_null)
        })
        .count()
        + unreachable
        + drift
            .iter()
            .filter(|d| {
                get(d, "severity").and_then(Value::as_str) != Some("info")
                    && get(d, "type").and_then(Value::as_str) != Some("node_unreachable")
            })
            .count();

    if ctx.out.json {
        let v = json!({"generated": Utc::from_unix(t).iso(), "ca_name": conf.get("CA_NAME"), "live": is_live, "summary": summary,
                       "problems": problems, "nodes": node_rows, "certs": classified,
                       "routes": routes, "drift": drift});
        print_json(ctx, &v);
    } else {
        print_status(ctx, &classified, &node_rows, &drift, &summary, t);
    }
    if flag(p, "CHECK") && problems > 0 {
        return Ok(exit::FAIL);
    }
    Ok(exit::OK)
}

/// `_status_nodes_stored`: registry facts plus what state.json last saw.
fn stored_nodes(
    ctx: &Ctx,
    reg: &ca_core::registry::Registry,
    st: &State,
    names: &[String],
) -> Vec<Value> {
    let snodes = st.nodes();
    let mut out = Vec::new();
    for n in names {
        let Some(j) = reg.node(n) else {
            ctx.out.err(&format!("Node '{n}' not found in registry"));
            continue;
        };
        let null = Value::Null;
        let s = get(&snodes, n).cloned().unwrap_or(Value::Null);
        let sv = |k: &str| match get(&s, k) {
            Some(v) if truthy(Some(v)) => v.clone(),
            _ => Value::Null,
        };
        let port = match get(j, "ssh_port") {
            Some(v) if truthy(Some(v)) => v.clone(),
            _ => json!(22),
        };
        let agent = match get(j, "agent") {
            Some(v) if truthy(Some(v)) => v.clone(),
            _ => Value::Null,
        };
        out.push(json!({
            "name": get(j, "name").unwrap_or(&null), "ip": get(j, "ip").unwrap_or(&null), "port": port,
            "distro": get_or(j, "distro_family", "-"), "agent": agent,
            "reachable": get(&s, "reachable").cloned().unwrap_or(Value::Null),
            "last_seen": sv("last_seen"), "last_check": sv("last_check"), "error": sv("last_error"),
            "clock_skew_s": sv("clock_skew_s"), "services": [], "certs": [],
        }));
    }
    out
}

/// The status word of a node row of `ca status`: what was last learned, or just now with `--live`.
pub(super) fn node_row_status(n: &Value) -> Status {
    let reachable = get(n, "reachable").cloned().unwrap_or(Value::Null);
    let ssh_failed = matches!(get(n, "ssh_ok"), Some(Value::Bool(false)));
    if reachable == json!(false) {
        Status::Unreachable
    } else if reachable == json!(true) && ssh_failed {
        Status::Failing
    } else if reachable == json!(true) {
        Status::Ok
    } else {
        Status::Unchecked
    }
}

/// How many of each status, worst first, each count in the colour of its status:
/// `1 failing, 2 ok, 1 disabled`.
fn counts(style: &Style, statuses: &[Status]) -> String {
    Status::ALL
        .iter()
        .filter_map(|s| {
            let n = statuses.iter().filter(|x| *x == s).count();
            (n > 0).then(|| style.paint(s.tone(), &format!("{n} {}", s.word())))
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn print_status(
    ctx: &Ctx,
    classified: &[Value],
    nodes: &[Value],
    drift: &[Value],
    summary: &Value,
    t: i64,
) {
    let o = &ctx.out;
    let style = view::style(ctx);
    let is_live = get(summary, "live") == Some(&Value::Bool(true));
    let plural = |n: usize, one: &str| format!("{n} {one}{}", if n == 1 { "" } else { "s" });
    o.say("");
    o.say(&style.paint(
        Tone::Structure,
        &format!(
            "CA status · {} · {}",
            Utc::from_unix(t).minute_utc(),
            if is_live {
                "live: the nodes were asked just now"
            } else {
                "stored state; --live asks the nodes"
            }
        ),
    ));
    match ca_core::ha::role(&ctx.paths).as_str() {
        "primary" => {
            let rj = ca_core::ha::role_json(&ctx.paths);
            let host = get(&rj, "peer").map_or(String::new(), |p| get_or(p, "host", ""));
            o.say(&format!(
                "HA: primary at epoch {}, standby {host}",
                tostring(&ca_core::ha::registry_epoch(&ctx.paths))
            ));
        }
        "standby" => {
            let rj = ca_core::ha::role_json(&ctx.paths);
            o.say(&format!(
                "{} HA: STANDBY — this control plane changes nothing; the primary is {} (ca ha status)",
                style.mark(Mark::Warning),
                get_or(&rj, "primary_host", "?")
            ));
        }
        "fenced" if ca_core::ha::released(&ctx.paths) => o.say(&format!(
            "{} HA: RELEASED — this host was a standby; it holds no CA keys and changes nothing (ca ha status)",
            style.mark(Mark::Warning)
        )),
        "fenced" => o.say(&format!(
            "{} HA: FENCED — a newer control plane took over (ca ha status)",
            style.mark(Mark::Error)
        )),
        "damaged" => o.say(&format!(
            "{} HA: the role file cannot be read — this control plane changes nothing (ca ha status)",
            style.mark(Mark::Error)
        )),
        _ => {}
    }

    // the health in one line, then the tables
    let cert_statuses: Vec<Status> = classified.iter().map(view::cert_status).collect();
    let node_statuses: Vec<Status> = nodes.iter().map(node_row_status).collect();
    let mut line = format!(
        "{}{}   ·   {}{}",
        plural(classified.len(), "cert"),
        if cert_statuses.is_empty() {
            String::new()
        } else {
            format!(": {}", counts(&style, &cert_statuses))
        },
        plural(nodes.len(), "node"),
        if node_statuses.is_empty() {
            String::new()
        } else {
            format!(": {}", counts(&style, &node_statuses))
        }
    );
    if is_live {
        let d = get(summary, "drift").cloned().unwrap_or(Value::Null);
        let n = |k: &str| get(&d, k).and_then(Value::as_i64).unwrap_or(0);
        line.push_str(&format!(
            "   ·   drift: {} critical, {} warning",
            n("critical"),
            n("warning")
        ));
    }
    o.say("");
    o.say(&line);
    o.say("");
    inventory::cert_table(ctx, classified, &Listing::table());
    o.data("\n");
    node_table(ctx, nodes, &style);

    if is_live {
        o.say("");
        if drift.is_empty() {
            o.say(&format!(
                "{} no drift: every node holds what was issued",
                style.mark(Mark::Success)
            ));
        } else {
            o.say(&style.paint(Tone::Structure, "Drift"));
            let null = Value::Null;
            let mut text = String::new();
            for d in drift {
                let f = |k: &str| tostring(get(d, k).unwrap_or(&null));
                let mark = match get(d, "severity").and_then(Value::as_str) {
                    Some("critical") => style.mark(Mark::Error),
                    Some("warning") => style.mark(Mark::Warning),
                    _ => style.paint(Tone::Secondary, "·"),
                };
                let cert = match get(d, "cert") {
                    Some(c) if truthy(Some(c)) => format!("/{}", tostring(c)),
                    _ => String::new(),
                };
                text.push_str(&format!(
                    "{mark} {}  {}{cert}: {}\n",
                    f("type"),
                    f("node"),
                    f("detail")
                ));
            }
            o.data(&text);
        }
    }

    // what needs a person, one per line
    let unreachable: Vec<String> = nodes
        .iter()
        .filter(|n| node_row_status(n) == Status::Unreachable)
        .map(|n| tostring(get(n, "name").unwrap_or(&Value::Null)))
        .collect();
    let mut needs = inventory::attention(classified, &unreachable, t, &style);
    // drift that is more than information counts too (what `--check` exits 1 for); an unreachable
    // node is already there
    for d in drift {
        let severe = matches!(
            get(d, "severity").and_then(Value::as_str),
            Some("critical" | "warning")
        );
        if !severe || get(d, "type").and_then(Value::as_str) == Some("node_unreachable") {
            continue;
        }
        let f = |k: &str| tostring(get(d, k).unwrap_or(&Value::Null));
        let cert = match get(d, "cert") {
            Some(c) if truthy(Some(c)) => format!("/{}", tostring(c)),
            _ => String::new(),
        };
        needs.push(format!(
            "{} {}{cert}: {}",
            f("type"),
            f("node"),
            f("detail")
        ));
    }
    o.say("");
    if needs.is_empty() {
        o.say(&format!(
            "{} nothing needs attention",
            style.mark(Mark::Success)
        ));
    } else {
        o.say(&format!(
            "{} {} need{} attention",
            style.mark(Mark::Warning),
            needs.len(),
            if needs.len() == 1 { "s" } else { "" }
        ));
        for n in &needs {
            o.say(&format!("  {n}"));
        }
    }
    o.say("");
}

/// The nodes of `ca status`: the same table as `ca node ls`, with what was found (the error, the
/// clock) in a NOTE column.
fn node_table(ctx: &Ctx, nodes: &[Value], style: &Style) {
    if nodes.is_empty() {
        ctx.out
            .say("No nodes enrolled yet — see: ca node add --help");
        return;
    }
    let null = Value::Null;
    let mut t = Table::new(vec![
        Column::new("STATUS", 10).keep(),
        Column::new("NODE", 10).keep().shrink(),
        Column::new("ADDRESS", 8),
        Column::new("AGENT", 5),
        Column::new("NOTE", 7).shrink(),
    ]);
    let mut rows: Vec<(Status, &Value)> = nodes.iter().map(|n| (node_row_status(n), n)).collect();
    rows.sort_by(|a, b| {
        a.0.cmp(&b.0).then_with(|| {
            tostring(get(a.1, "name").unwrap_or(&null))
                .cmp(&tostring(get(b.1, "name").unwrap_or(&null)))
        })
    });
    for (status, n) in rows {
        let f = |k: &str| tostring(get(n, k).unwrap_or(&null));
        let agent = match (get(n, "agent_version"), get(n, "agent")) {
            (Some(v), _) if truthy(Some(v)) => tostring(v),
            (_, Some(v)) if truthy(Some(v)) => tostring(v),
            _ => "legacy".into(),
        };
        let reachable = get(n, "reachable").cloned().unwrap_or(Value::Null);
        let ssh_ok = get(n, "ssh_ok").cloned().unwrap_or(Value::Null);
        let note = if status == Status::Failing {
            // reachable, but the ssh login or the agent failed
            let why = get_or(n, "error", "");
            if why.is_empty() {
                "ssh/agent failed".to_owned()
            } else {
                format!("ssh/agent failed: {why}")
            }
        } else if reachable == json!(false) || ssh_ok == json!(false) {
            get_or(n, "error", "")
        } else if let Some(skew) = get(n, "clock_skew_s").filter(|v| !v.is_null()) {
            let plus = if skew.as_f64().is_some_and(|s| s >= 0.0) {
                "+"
            } else {
                ""
            };
            format!("clock {plus}{}s", tostring(skew))
        } else if !get(n, "last_seen").is_none_or(Value::is_null) && ssh_ok.is_null() {
            let seen = view::when(get(n, "last_seen"), now());
            format!("seen {}", seen.text)
        } else {
            String::new()
        };
        t.row(vec![
            status.cell(),
            f("name").into(),
            format!("{}:{}", f("ip"), f("port")).into(),
            agent.into(),
            if note.is_empty() {
                Cell::none()
            } else {
                Cell::plain(note)
            },
        ]);
    }
    ctx.out.data(&t.render(style, Layout::default()));
}

/// `cmd_metrics`
pub(super) fn metrics(ctx: &mut Ctx, p: &Parsed) -> Result<u8, Fail> {
    let (reg, st) = load(ctx)?;
    let conf = optional_config(ctx)?;
    if flag(p, "WRITE") {
        let file = conf.get("CA_METRICS_FILE").to_owned();
        if file.is_empty() {
            return Err(Fail::new(
                exit::PRECOND,
                format!("CA_METRICS_FILE is not set in {}", ctx.paths.conf.display()),
            ));
        }
        write_metrics(ctx, &file, &render_metrics(ctx, &reg, &st, &conf));
        ctx.out.ok(&format!("Wrote {file}"));
        return Ok(exit::OK);
    }
    ctx.out.data(&render_metrics(ctx, &reg, &st, &conf));
    Ok(exit::OK)
}

/// Prometheus label value escaping (`esc`).
fn esc(v: &Value) -> String {
    tostring(v)
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

fn labels(pairs: &[(&str, &Value)]) -> String {
    let inner: Vec<String> = pairs
        .iter()
        .map(|(k, v)| format!("{k}=\"{}\"", esc(v)))
        .collect();
    format!("{{{}}}", inner.join(","))
}

/// `report_metrics`
fn render_metrics(
    ctx: &Ctx,
    reg: &ca_core::registry::Registry,
    st: &State,
    conf: &Config,
) -> String {
    let enabled: Vec<Value> = reg
        .all_certs()
        .into_iter()
        .filter(|c| !matches!(get(c, "enabled"), Some(Value::Bool(false))))
        .collect();
    let certs = classify(&enabled, st, &templates(ctx), now());
    let mut out = String::new();
    let mut metric = |name: &str, help: &str, rows: Vec<(String, String)>| {
        if rows.is_empty() {
            return;
        }
        out.push_str(&format!("# HELP {name} {help}\n# TYPE {name} gauge\n"));
        for (l, v) in rows {
            out.push_str(&format!("{name}{l} {v}\n"));
        }
    };
    let ts = |v: &Value| {
        v.as_str()
            .and_then(parse_iso)
            .map_or("null".into(), |t| t.to_string())
    };
    let null = Value::Null;
    let cl = |c: &Value| {
        labels(&[
            ("cert", get(c, "id").unwrap_or(&null)),
            ("node", get(c, "node").unwrap_or(&null)),
            ("service", get(c, "service").unwrap_or(&null)),
        ])
    };
    let signing = if conf.get("CA_INTERMEDIATE_CERT").is_empty() {
        "root"
    } else {
        "intermediate"
    };
    metric(
        "ca_info",
        "Control plane version and signing CA",
        vec![(
            labels(&[("version", &json!(VERSION)), ("signing", &json!(signing))]),
            "1".into(),
        )],
    );
    let present = |c: &Value, k: &str| !get(c, k).is_none_or(Value::is_null);
    metric(
        "ca_cert_expiry_timestamp_seconds",
        "Expiry of the cert issued for this id",
        certs
            .iter()
            .filter(|c| present(c, "not_after"))
            .map(|c| (cl(c), ts(&c["not_after"])))
            .collect(),
    );
    metric(
        "ca_cert_last_success_timestamp_seconds",
        "Last successful renewal",
        certs
            .iter()
            .filter(|c| present(c, "last_success"))
            .map(|c| (cl(c), ts(&c["last_success"])))
            .collect(),
    );
    metric(
        "ca_cert_renew_failures",
        "Consecutive failed renewals",
        certs
            .iter()
            .map(|c| (cl(c), tostring(get(c, "failures").unwrap_or(&null))))
            .collect(),
    );
    metric(
        "ca_cert_status",
        "1 for the status each cert is in (ok, due, expiring, expired, never)",
        certs
            .iter()
            .map(|c| {
                let l = labels(&[
                    ("cert", get(c, "id").unwrap_or(&null)),
                    ("node", get(c, "node").unwrap_or(&null)),
                    ("service", get(c, "service").unwrap_or(&null)),
                    ("status", get(c, "status").unwrap_or(&null)),
                ]);
                (l, "1".into())
            })
            .collect(),
    );
    let sd = &st.doc;
    let top = |k: &str| get(sd, k).filter(|v| truthy(Some(v)));
    metric(
        "ca_renew_last_tick_timestamp_seconds",
        "Last time a renew run looked at the certs",
        top("last_tick")
            .map(|v| (String::new(), ts(v)))
            .into_iter()
            .collect(),
    );
    let last_run = top("last_run");
    metric(
        "ca_renew_last_run_timestamp_seconds",
        "Last renewal run that had work",
        last_run
            .map(|r| (String::new(), ts(get(r, "finished").unwrap_or(&null))))
            .into_iter()
            .collect(),
    );
    metric(
        "ca_renew_last_success_timestamp_seconds",
        "Last renewal run in which nothing failed",
        top("last_ok")
            .map(|v| (String::new(), ts(v)))
            .into_iter()
            .collect(),
    );
    metric(
        "ca_renew_last_run_certs",
        "Certs in the last renewal run by result",
        last_run
            .map(|r| {
                ["renewed", "failed", "halted"]
                    .iter()
                    .map(|k| {
                        let v = match get(r, k) {
                            Some(v) if truthy(Some(v)) => tostring(v),
                            _ => "0".into(),
                        };
                        (labels(&[("result", &json!(k))]), v)
                    })
                    .collect()
            })
            .unwrap_or_default(),
    );
    let snodes = st.nodes();
    // sorted by name: `status --live` probes nodes concurrently (both here and in
    // 1.2.x's own background subshells), so the order they land in state.json is a race;
    // a metric's label set carries no order by the format's own definition, so nothing
    // reads this as meaningful, and a stable order is easier to diff than a coin flip.
    let mut entries: Vec<(String, Value)> = snodes
        .as_object()
        .map(|o| o.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
        .unwrap_or_default();
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    let nl = |k: &String| labels(&[("node", &json!(k))]);
    metric(
        "ca_node_reachable",
        "1 if the last contact with the node worked",
        entries
            .iter()
            .filter(|(_, v)| present(v, "reachable"))
            .map(|(k, v)| {
                (
                    nl(k),
                    if truthy(get(v, "reachable")) {
                        "1"
                    } else {
                        "0"
                    }
                    .to_owned(),
                )
            })
            .collect(),
    );
    metric(
        "ca_node_last_seen_timestamp_seconds",
        "Last successful contact with the node",
        entries
            .iter()
            .filter(|(_, v)| present(v, "last_seen"))
            .map(|(k, v)| (nl(k), ts(&v["last_seen"])))
            .collect(),
    );
    metric(
        "ca_node_clock_skew_seconds",
        "Node clock minus control plane clock at the last live check",
        entries
            .iter()
            .filter(|(_, v)| present(v, "clock_skew_s"))
            .map(|(k, v)| (nl(k), tostring(&v["clock_skew_s"])))
            .collect(),
    );
    let mut ca_rows = Vec::new();
    for (role, key) in [
        ("root", "CA_CERT"),
        ("intermediate", "CA_INTERMEDIATE_CERT"),
    ] {
        let file = conf.get(key);
        if file.is_empty() {
            continue;
        }
        if let Some(c) = Cert::load(std::path::Path::new(file)) {
            ca_rows.push((labels(&[("role", &json!(role))]), c.not_after().to_string()));
        }
    }
    metric(
        "ca_ca_expiry_timestamp_seconds",
        "Expiry of the CA certificates",
        ca_rows,
    );
    // the revocation list, once there is one
    if let Some(h) = super::crl_health(ctx, conf, now()).filter(|h| h.next_update > 0) {
        metric(
            "ca_crl_number",
            "Number of the CRL the CA made last",
            vec![(String::new(), h.number.to_string())],
        );
        metric(
            "ca_crl_next_update_timestamp_seconds",
            "When the CRL has to be replaced",
            vec![(String::new(), h.next_update.to_string())],
        );
        metric(
            "ca_crl_entries",
            "Certificates on the CRL",
            vec![(String::new(), h.entries.to_string())],
        );
    }
    if let Some(h) = super::crl_root_health(ctx, conf, now()).filter(|h| h.next_update > 0) {
        metric(
            "ca_crl_root_next_update_timestamp_seconds",
            "When the root's own CRL has to be replaced",
            vec![(String::new(), h.next_update.to_string())],
        );
    }
    out
}

/// `report_metrics_write` after a renew run: nothing unless `CA_METRICS_FILE` is set.
pub(super) fn write_metrics_file(ctx: &Ctx, conf: &Config) {
    let file = conf.get("CA_METRICS_FILE");
    if file.is_empty() {
        return;
    }
    let Ok(reg) = ca_core::registry::require(&ctx.paths) else {
        return;
    };
    let st = State::load(&ctx.paths);
    write_metrics(ctx, file, &render_metrics(ctx, &reg, &st, conf));
}

/// `report_metrics_write`: atomically, readable by node_exporter. Never fails the caller.
fn write_metrics(ctx: &Ctx, file: &str, text: &str) {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let path = std::path::Path::new(file);
    let dir = path.parent().unwrap_or(std::path::Path::new("."));
    let mut tmp = None;
    for i in 0..100u32 {
        let candidate = dir.join(format!(".ca.prom.{}{i:02}", std::process::id()));
        if let Ok(f) = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&candidate)
        {
            tmp = Some((candidate, f));
            break;
        }
    }
    let Some((tmp, mut f)) = tmp else {
        ctx.out.warn(&format!(
            "metrics: cannot write in {} (see the note in lib/report.sh about ReadWritePaths)",
            dir.display()
        ));
        return;
    };
    let ok = f.write_all(text.as_bytes()).is_ok()
        && f.sync_all().is_ok()
        && std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644)).is_ok()
        && std::fs::rename(&tmp, path).is_ok();
    if !ok {
        let _ = std::fs::remove_file(&tmp);
        ctx.out.warn("metrics: could not render the metrics");
    }
}
