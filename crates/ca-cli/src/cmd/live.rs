//! `ca status --live`: every node asked now, and what it holds compared with
//! what was issued (commands/status.sh `_status_probe_all`, `_status_probe`,
//! `_status_join_live`, `_status_drift`).
//!
//! A node's reply is hostile input: a field that is not what it should be
//! makes the whole reply "unreadable", as 1.2.x's jq parse did.

use ca_core::conf::Config;
use ca_core::json::{self, Value, get, json, tostring, truthy};
use ca_core::registry::Registry;
use ca_core::time::now;
use ca_ssh::client::{HostKeys, Options, shell_quote};

use crate::Ctx;
use crate::remote::{self, Link, agent_raw, hello_json};

/// The legacy nodes' status script, run there with `bash -s`.
const STATUS_SH: &str = include_str!("../../../../lib/remote/status.sh");

/// How many nodes are asked at once.
const AT_ONCE: usize = 8;

/// `_status_probe_all`: every node's answer, in the order given, and what
/// each answered remembered in state.json.
pub(super) fn probe_all(ctx: &Ctx, reg: &Registry, conf: &Config, names: &[String]) -> Vec<Value> {
    remote::prepare(&ctx.paths);
    let opts = remote::options(&ctx.paths, HostKeys::AcceptNew);
    let epoch = remote::epoch(&reg.doc);
    let cert_dir = conf.get("REMOTE_CERT_DIR").to_owned();
    let mut rows: Vec<Value> = Vec::with_capacity(names.len());
    for chunk in names.chunks(AT_ONCE) {
        let got: Vec<Value> = std::thread::scope(|s| {
            let handles: Vec<_> = chunk
                .iter()
                .map(|name| {
                    let (opts, epoch, cert_dir) = (&opts, epoch.as_str(), cert_dir.as_str());
                    let node = reg.node(name).cloned().unwrap_or(Value::Null);
                    s.spawn(move || probe(name, &node, opts, epoch, cert_dir))
                })
                .collect();
            handles
                .into_iter()
                .zip(chunk)
                .map(|(h, name)| {
                    h.join().unwrap_or_else(|_| {
                        failed(&base(name, &Value::Null), true, "the probe failed")
                    })
                })
                .collect()
        });
        rows.extend(got);
    }
    for r in &rows {
        let ok = get(r, "reachable") == Some(&Value::Bool(true))
            && get(r, "ssh_ok") == Some(&Value::Bool(true));
        let err = get(r, "error")
            .filter(|v| !v.is_null())
            .map(tostring)
            .unwrap_or_default();
        let skew = get(r, "clock_skew_s").and_then(Value::as_i64);
        remote::node_seen(
            &ctx.paths,
            &ctx.out,
            &tostring(get(r, "name").unwrap_or(&Value::Null)),
            ok,
            &err,
            skew,
        );
    }
    rows
}

/// The registry facts every row starts with.
fn base(name: &str, j: &Value) -> Value {
    let port = match get(j, "ssh_port") {
        Some(v) if truthy(Some(v)) => tostring(v),
        _ => "22".into(),
    };
    // (--argjson p: the port as a number, whatever the registry stored)
    let port: Value = serde_json::from_str(&port).unwrap_or(Value::Null);
    let agent = match get(j, "agent") {
        Some(v) if truthy(Some(v)) && !tostring(v).is_empty() => Value::String(tostring(v)),
        _ => Value::Null,
    };
    json!({
        "name": name,
        "ip": get(j, "ip").map(tostring).unwrap_or_default(),
        "port": port,
        "distro": match get(j, "distro_family") {
            Some(v) if truthy(Some(v)) => tostring(v),
            _ => "-".into(),
        },
        "agent": agent,
    })
}

/// A row for a node that could not be read.
fn failed(base: &Value, reachable: bool, error: &str) -> Value {
    let mut v = base.clone();
    if let Some(o) = v.as_object_mut() {
        o.insert("reachable".into(), Value::Bool(reachable));
        o.insert("ssh_ok".into(), Value::Bool(false));
        o.insert("error".into(), Value::from(error));
        o.insert("services".into(), json!([]));
        o.insert("certs".into(), json!([]));
    }
    v
}

/// The last line with something on it (`grep -v '^[[:space:]]*$' | tail -1`).
pub(super) fn last_nonblank(text: &str) -> &str {
    text.lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("")
}

/// `_status_probe <node>`: one object describing the node as it answers now.
fn probe(name: &str, j: &Value, opts: &Options, epoch: &str, cert_dir: &str) -> Value {
    let b = base(name, j);
    let ip = get(j, "ip").map(tostring).unwrap_or_default();
    let port = tostring(get(&b, "port").unwrap_or(&Value::Null));
    if !remote::tcp_probe(&ip, &port, 3) {
        return failed(&b, false, "port not reachable");
    }
    let services: Vec<String> = get(j, "services")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|s| get(s, "name"))
                .filter(|v| !v.is_null())
                .map(tostring)
                .collect()
        })
        .unwrap_or_default();
    let link = Link::node(name, j, opts, epoch);
    let t0 = now();
    let (hello, out, ok) = if truthy(get(j, "agent")) {
        // agent_hello: its messages go nowhere; a failed hello is just {}
        let h = agent_raw(&link, &["hello"], b"");
        let hello = if h.code == 0 {
            hello_json(&h.stdout)
        } else {
            json!({})
        };
        let mut words = vec!["inventory"];
        words.extend(services.iter().map(String::as_str));
        let r = agent_raw(&link, &words, b"");
        // 2>&1: the reply, then agent_call's messages
        let mut out = r.stdout;
        if !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
        for (is_err, m) in &r.notes {
            out.push_str(if *is_err { "[✗] " } else { "[!] " });
            out.push_str(m);
            out.push('\n');
        }
        (hello, out, r.code == 0)
    } else {
        let mut args = vec![cert_dir.to_owned()];
        args.extend(services.iter().cloned());
        let quoted: Vec<String> = args.iter().map(|a| shell_quote(a)).collect();
        let o = link.exec(
            &format!("bash -s -- {}", quoted.join(" ")),
            STATUS_SH.as_bytes(),
        );
        let mut out = String::from_utf8_lossy(&o.stdout).into_owned();
        if !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
        out.push_str(&String::from_utf8_lossy(&o.stderr));
        (json!({}), out, o.code == 0)
    };
    link.close();
    let t1 = now();
    if !ok || !out.lines().any(|l| l == "END") {
        return failed(&b, true, last_nonblank(&out));
    }
    parse_reply(&b, &hello, &out, t0, t1)
        .unwrap_or_else(|| failed(&b, true, "the node sent an unreadable reply"))
}

/// jq `tonumber` on a field from a node: a finite number, or nothing.
fn number(s: &str) -> Option<Value> {
    if let Ok(i) = s.parse::<i64>() {
        return Some(Value::from(i));
    }
    let f = s.parse::<f64>().ok().filter(|f| f.is_finite())?;
    // jq prints a whole number without a fraction
    if f.fract() == 0.0 && f.abs() < 9.0e15 {
        #[allow(clippy::cast_possible_truncation)]
        return Some(Value::from(f as i64));
    }
    serde_json::Number::from_f64(f).map(Value::Number)
}

/// The SVC/CERT/TIME lines and the hello facts, as the row's live part.
fn parse_reply(b: &Value, hello: &Value, out: &str, t0: i64, t1: i64) -> Option<Value> {
    let lines: Vec<Vec<&str>> = out.lines().map(|l| l.split('|').collect()).collect();
    let field = |l: &Vec<&str>, i: usize| l.get(i).map_or(Value::Null, |s| Value::from(*s));
    let node_time = match lines.iter().find(|l| l.first() == Some(&"TIME")) {
        Some(l) => match l.get(1) {
            Some(s) => Some(number(s)?),
            None => None,
        },
        None => None,
    };
    let skew = match node_time {
        None => Value::Null,
        Some(nt) => {
            #[allow(clippy::cast_precision_loss)]
            let mid = (t0 + t1) as f64 / 2.0;
            let d = (nt.as_f64()? - mid).round();
            number(&format!("{d}"))?
        }
    };
    let epoch = match get(hello, "epoch") {
        None | Some(Value::Null) => Value::Null,
        Some(v) => number(&tostring(v))?,
    };
    let mut certs = Vec::new();
    for l in lines.iter().filter(|l| l.first() == Some(&"CERT")) {
        let hours = number(l.get(2)?)?;
        certs.push(json!({"name": field(l, 1), "hours_left": hours,
                          "not_after": field(l, 3), "serial": field(l, 4)}));
    }
    let services: Vec<Value> = lines
        .iter()
        .filter(|l| l.first() == Some(&"SVC"))
        .map(|l| json!({"name": field(l, 1), "state": field(l, 2)}))
        .collect();
    let mut v = b.clone();
    let o = v.as_object_mut()?;
    o.insert("reachable".into(), Value::Bool(true));
    o.insert("ssh_ok".into(), Value::Bool(true));
    o.insert("error".into(), Value::Null);
    o.insert(
        "agent_version".into(),
        get(hello, "version").cloned().unwrap_or(Value::Null),
    );
    o.insert("epoch".into(), epoch);
    o.insert("clock_skew_s".into(), skew);
    o.insert("services".into(), Value::Array(services));
    o.insert("certs".into(), Value::Array(certs));
    Some(v)
}

/// The cert a node holds under this id, if any.
fn on_node<'a>(node: &'a Value, id: &Value) -> Option<&'a Value> {
    get(node, "certs")?
        .as_array()?
        .iter()
        .find(|c| get(c, "name").is_some_and(|n| json::eq(n, id)))
}

/// `_status_join_live`: each cert with what its node actually holds.
pub(super) fn join(classified: &mut [Value], nodes: &[Value]) {
    for c in classified.iter_mut() {
        let nd = nodes
            .iter()
            .find(|n| get(n, "name").is_some_and(|x| Some(x) == get(c, "node")));
        let ssh_ok = nd.is_some_and(|n| truthy(get(n, "ssh_ok")));
        let add: Vec<(&str, Value)> = match nd {
            Some(n) if ssh_ok => {
                let id = get(c, "id").cloned().unwrap_or(Value::Null);
                match on_node(n, &id) {
                    None => vec![
                        ("live", Value::Bool(true)),
                        (
                            "missing",
                            Value::Bool(!get(c, "last_success").is_none_or(Value::is_null)),
                        ),
                    ],
                    Some(on) => vec![
                        ("live", Value::Bool(true)),
                        ("missing", Value::Bool(false)),
                        (
                            "node_hours_left",
                            get(on, "hours_left").cloned().unwrap_or(Value::Null),
                        ),
                        (
                            "node_serial",
                            get(on, "serial").cloned().unwrap_or(Value::Null),
                        ),
                    ],
                }
            }
            _ => vec![("live", Value::Bool(false))],
        };
        if let Some(o) = c.as_object_mut() {
            for (k, v) in add {
                o.insert(k.into(), v);
            }
        }
    }
}

/// jq string interpolation of a value: text as is, anything else as JSON.
fn interp(v: Option<&Value>) -> String {
    tostring(v.unwrap_or(&Value::Null))
}

/// `_status_drift`: what differs between what was issued and what the
/// nodes hold. `release` is what a node's agent should be (None: unknown).
pub(super) fn drift(
    certs: &[Value],
    nodes: &[Value],
    ids: &[Value],
    release: Option<&str>,
) -> Vec<Value> {
    let d = |ty: &str, sev: &str, node: &Value, cert: Value, detail: String| json!({"type": ty, "severity": sev, "node": node, "cert": cert, "detail": detail});
    let mut out = Vec::new();
    for n in nodes {
        let name = get(n, "name").cloned().unwrap_or(Value::Null);
        let error = get(n, "error").filter(|v| !v.is_null());
        if get(n, "reachable") != Some(&Value::Bool(true)) {
            let why = error.map_or_else(|| "no answer".to_owned(), tostring);
            out.push(d("node_unreachable", "critical", &name, Value::Null, why));
            continue;
        }
        if get(n, "ssh_ok") != Some(&Value::Bool(true)) {
            let e = error.map(tostring).unwrap_or_default();
            if e.contains("fenced") {
                out.push(d(
                    "fenced",
                    "critical",
                    &name,
                    Value::Null,
                    format!("the node follows a newer control plane and refuses this one: {e}"),
                ));
            } else {
                let e = error.map_or_else(|| "?".to_owned(), tostring);
                out.push(d(
                    "node_unreachable",
                    "critical",
                    &name,
                    Value::Null,
                    format!("ssh/agent failed: {e}"),
                ));
            }
            continue;
        }
        for c in certs {
            if get(c, "node") != Some(&name)
                || get(c, "enabled") == Some(&Value::Bool(false))
                || get(c, "last_success").is_none_or(Value::is_null)
            {
                continue;
            }
            let id = get(c, "id").cloned().unwrap_or(Value::Null);
            match on_node(n, &id) {
                None => out.push(d(
                    "missing",
                    "critical",
                    &name,
                    id,
                    format!("issued {}, not on the node", interp(get(c, "last_success"))),
                )),
                Some(on) => {
                    let hours = get(on, "hours_left").and_then(Value::as_f64).unwrap_or(0.0);
                    let (cs, ns) = (
                        get(c, "serial").filter(|v| !v.is_null()),
                        get(on, "serial").filter(|v| !v.is_null()),
                    );
                    if hours < 0.0 {
                        out.push(d(
                            "expired_on_node",
                            "critical",
                            &name,
                            id,
                            format!(
                                "the node holds a cert that expired {}",
                                interp(get(on, "not_after"))
                            ),
                        ));
                    } else if let (Some(cs), Some(ns)) = (cs, ns)
                        && cs != ns
                    {
                        out.push(d(
                            "serial_mismatch",
                            "warning",
                            &name,
                            id,
                            format!(
                                "node has serial {}, last issued was {}",
                                tostring(ns),
                                tostring(cs)
                            ),
                        ));
                    }
                }
            }
        }
        for s in get(n, "services")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if get(s, "state") != Some(&Value::from("active")) {
                out.push(d(
                    "service_down",
                    "critical",
                    &name,
                    Value::Null,
                    format!("{} is {}", interp(get(s, "name")), interp(get(s, "state"))),
                ));
            }
        }
        for c in get(n, "certs")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let cname = get(c, "name").cloned().unwrap_or(Value::Null);
            if !ids.iter().any(|i| json::eq(i, &cname)) {
                out.push(d(
                    "unmanaged_cert",
                    "info",
                    &name,
                    cname,
                    "on the node, not in the registry".into(),
                ));
            }
        }
        if let Some(skew) = get(n, "clock_skew_s").and_then(Value::as_f64) {
            let shown = interp(get(n, "clock_skew_s"));
            if skew.abs() > 300.0 {
                out.push(d(
                    "clock_skew",
                    "critical",
                    &name,
                    Value::Null,
                    format!("node clock is {shown}s off"),
                ));
            } else if skew.abs() > 60.0 {
                out.push(d(
                    "clock_skew",
                    "warning",
                    &name,
                    Value::Null,
                    format!("node clock is {shown}s off"),
                ));
            }
        }
        if let (Some(v), Some(rel)) = (get(n, "agent_version").filter(|v| !v.is_null()), release)
            && tostring(v) != rel
        {
            out.push(d(
                "agent_outdated",
                "info",
                &name,
                Value::Null,
                format!(
                    "agent {}, release {rel}: ca node upgrade {}",
                    tostring(v),
                    tostring(&name)
                ),
            ));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b() -> Value {
        base("n1", &json!({"ip": "10.0.0.1", "agent": "9.9.9"}))
    }

    #[test]
    fn a_healthy_reply_reads() {
        let out = "SVC|nginx|active\nCERT|app|100|Jan  1 00:00:00 2030 GMT|0A\nTIME|1010\nEND\n";
        let r = parse_reply(
            &b(),
            &json!({"version": "9.9.9", "epoch": "3"}),
            out,
            1000,
            1002,
        )
        .unwrap_or_default();
        assert_eq!(get(&r, "clock_skew_s"), Some(&json!(9)));
        assert_eq!(get(&r, "epoch"), Some(&json!(3)));
        assert_eq!(get(&r, "port"), Some(&json!(22)));
        assert_eq!(
            get(&r, "certs"),
            Some(&json!([{"name": "app", "hours_left": 100,
                          "not_after": "Jan  1 00:00:00 2030 GMT", "serial": "0A"}]))
        );
    }

    #[test]
    fn nonsense_is_unreadable() {
        for out in [
            "CERT|x|not-a-number|y|z\nTIME|1\nEND\n",
            "CERT|x\nEND\n",
            "TIME|soon\nEND\n",
            "CERT|x|inf|y\nEND\n",
        ] {
            assert!(parse_reply(&b(), &json!({}), out, 0, 0).is_none(), "{out}");
        }
        assert!(parse_reply(&b(), &json!({"epoch": "x"}), "END\n", 0, 0).is_none());
    }

    #[test]
    fn drift_kinds() {
        let certs = vec![
            json!({"id": "a", "node": "n1", "last_success": "t", "serial": "01"}),
            json!({"id": "b", "node": "n1", "last_success": "t", "serial": "02"}),
            json!({"id": "c", "node": "n1", "last_success": "t", "serial": "03"}),
        ];
        let node = json!({"name": "n1", "reachable": true, "ssh_ok": true, "agent_version": "1",
            "clock_skew_s": -90,
            "services": [{"name": "s", "state": "failed"}],
            "certs": [{"name": "b", "hours_left": -1, "not_after": "x", "serial": "02"},
                      {"name": "c", "hours_left": 5, "not_after": "x", "serial": "09"},
                      {"name": "z", "hours_left": 5, "not_after": "x", "serial": null}]});
        let ids = vec![json!("a"), json!("b"), json!("c")];
        let d = drift(&certs, &[node], &ids, Some("2"));
        let kinds: Vec<String> = d
            .iter()
            .map(|x| format!("{}:{}", tostring(&x["type"]), tostring(&x["severity"])))
            .collect();
        assert_eq!(
            kinds,
            [
                "missing:critical",
                "expired_on_node:critical",
                "serial_mismatch:warning",
                "service_down:critical",
                "unmanaged_cert:info",
                "clock_skew:warning",
                "agent_outdated:info"
            ]
        );
        assert_eq!(tostring(&d[5]["detail"]), "node clock is -90s off");
    }

    #[test]
    fn unreachable_and_fenced() {
        let nodes = [
            json!({"name": "a", "reachable": false, "ssh_ok": false, "error": "port not reachable"}),
            json!({"name": "b", "reachable": true, "ssh_ok": false, "error": "[✗] agent on b: fenced: epoch 9"}),
        ];
        let d = drift(&[], &nodes, &[], None);
        assert_eq!(tostring(&d[0]["type"]), "node_unreachable");
        assert_eq!(tostring(&d[1]["type"]), "fenced");
    }
}
