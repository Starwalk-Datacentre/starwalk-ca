//! `ca trust push [--node <n> | --all]` (commands/trust.sh): send the trust
//! bundle to agent nodes on its own (to roll in a second root before rotating
//! the first, or to fix a node whose bundle is out of date), and reload each
//! service that has certs there, so it reads the bundle. The revocation list goes
//! along to a node that lacks the current one, without waiting for its next renewal.

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::time::Duration;

use ca_core::conf::Config;
use ca_core::json::{Value, get, json, tostring, truthy};
use ca_core::registry::Kind;
use ca_core::registry::Registry;
use ca_core::store::{Lock, LockError};
use ca_core::templates::Templates;
use ca_core::{Fail, exit};

use super::{die, print_json, service_json, templates, usage};
use crate::Ctx;
use crate::remote::{self, Link, agent_raw};
use crate::spec::{CommandSpec, Parsed};

/// What one node's push prints, with `err`'s lines kept as `CA_ERRLOG` keeps them.
struct Log<'a> {
    ctx: &'a Ctx,
    /// keep the errors and print nothing: the caller has one line for the node
    quiet: bool,
    errs: RefCell<Vec<String>>,
}

impl Log<'_> {
    fn err(&self, m: &str) {
        if !self.quiet {
            self.ctx.out.err(m);
        }
        self.errs.borrow_mut().push(m.to_owned());
    }

    /// `agent_call`: the reply, or the exit code (its messages printed).
    fn call(&self, link: &Link, words: &[&str], payload: &[u8]) -> Result<String, i32> {
        let r = agent_raw(link, words, payload);
        for (is_err, m) in &r.notes {
            if *is_err {
                self.err(m);
            } else if !self.quiet {
                self.ctx.out.warn(m);
            }
        }
        if r.code == 0 {
            Ok(r.stdout)
        } else {
            Err(r.code)
        }
    }

    /// `retry_transient`: again, with growing pauses, after ssh trouble (255).
    fn retry(&self, mut f: impl FnMut() -> Result<String, i32>) -> Result<String, i32> {
        let num = |k: &str, d: u64| {
            std::env::var(k)
                .ok()
                .filter(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(d)
        };
        let (tries, mut delay) = (num("CA_RETRIES", 2), num("CA_RETRY_DELAY", 2));
        let mut n = 0;
        loop {
            match f() {
                Err(255) if n < tries => {
                    n += 1;
                    if !self.quiet {
                        self.ctx.out.warn(&format!(
                            "ssh trouble (exit 255) — retry {n}/{tries} in {delay}s"
                        ));
                    }
                    std::thread::sleep(Duration::from_secs(delay));
                    delay = delay.saturating_mul(3);
                }
                r => return r,
            }
        }
    }
}

/// `node_is_agent`
pub(super) fn is_agent(n: &Value) -> bool {
    truthy(get(n, "agent")) && !tostring(get(n, "agent").unwrap_or(&Value::Null)).is_empty()
}

/// `trust_push`
pub(super) fn push(ctx: &mut Ctx, spec: &CommandSpec, p: &Parsed) -> Result<u8, Fail> {
    let node_f = p.get("NODE").to_owned();
    let all = super::flag(p, "ALL");
    if node_f.is_empty() && !all {
        return Err(usage(ctx, spec, "Give --node <name> or --all"));
    }
    if !node_f.is_empty() && all {
        return Err(usage(ctx, spec, "--node and --all do not go together"));
    }
    let reg = ca_core::registry::require(&ctx.paths)?;
    if !node_f.is_empty() && reg.node(&node_f).is_none() {
        return Err(die(exit::PRECOND, reg.not_found(Kind::Node, &node_f)));
    }
    let nodes: Vec<&Value> = reg
        .nodes()
        .iter()
        .filter(|n| node_f.is_empty() || get(n, "name").and_then(Value::as_str) == Some(&node_f))
        .collect();
    if nodes.is_empty() {
        return Err(die(exit::PRECOND, "No nodes enrolled"));
    }
    let name = |n: &Value| tostring(get(n, "name").unwrap_or(&Value::Null));
    let agents: Vec<String> = nodes
        .iter()
        .filter(|n| is_agent(n))
        .map(|n| name(n))
        .collect();
    let legacy: Vec<String> = nodes
        .iter()
        .filter(|n| !is_agent(n))
        .map(|n| name(n))
        .collect();
    if !legacy.is_empty() {
        ctx.out.warn(&format!(
            "No agent on: {} — skipped (their next renewal sends the bundle; or: ca node upgrade <name>)",
            legacy.join(" ")
        ));
    }
    if agents.is_empty() {
        return Err(die(exit::PRECOND, "No agent nodes to push to"));
    }

    if p.dry_run {
        ctx.out.say(&format!(
            "[dry-run] would push the trust bundle to: {} and reload their services",
            agents.join(" ")
        ));
        if ctx.out.json {
            print_json(
                ctx,
                &json!({"dry_run": true, "nodes": agents, "skipped": legacy}),
            );
        }
        return Ok(exit::OK);
    }

    remote::prepare(&ctx.paths);
    let _lock = match Lock::acquire(&ctx.paths.renew_lock, Duration::ZERO) {
        Ok(l) => l,
        Err(LockError::Busy) => {
            return Err(die(
                exit::PRECOND,
                "A 'ca renew' is running — push the trust bundle when it is done",
            ));
        }
        Err(LockError::Open(e)) => {
            return Err(die(
                exit::FAIL,
                format!("cannot open {}: {e}", ctx.paths.renew_lock.display()),
            ));
        }
    };
    let conf = Config::load(&ctx.paths, &|w| ctx.out.warn(w))?;
    let chain_path = conf.get("CA_CHAIN");
    let chain = match std::fs::read(chain_path) {
        Ok(b) if std::path::Path::new(chain_path).is_file() => b,
        _ => {
            return Err(die(
                exit::PRECOND,
                format!("Trust bundle not found: {chain_path}"),
            ));
        }
    };

    let list = super::crl_sending(ctx, &conf);
    let opts = remote::options(&ctx.paths);
    let epoch = remote::epoch(&reg.doc);
    let tpl = templates(ctx);
    let all_certs = reg.all_certs();
    let mut results = Vec::new();
    let (mut ok_n, mut fail_n) = (0, 0);
    for n in &agents {
        ctx.out.say("");
        ctx.out.info(n);
        let log = Log {
            ctx,
            quiet: false,
            errs: RefCell::new(Vec::new()),
        };
        let Some(entry) = reg.node(n) else { continue };
        let link = Link::node(n, entry, &opts, &epoch);
        let ok = push_node(&log, &reg, &tpl, &all_certs, &link, &chain, list.as_ref()).is_ok();
        link.close();
        if ok {
            ok_n += 1;
            results.push(json!({"node": n, "ok": true}));
        } else {
            fail_n += 1;
            let e = log.errs.borrow().last().cloned().unwrap_or_default();
            results.push(json!({"node": n, "ok": false, "error": e}));
        }
    }
    ctx.out.say("");
    ctx.out.say(&format!(
        "=== trust bundle: {ok_n} node(s) updated, {fail_n} failed ==="
    ));
    if ctx.out.json {
        print_json(
            ctx,
            &json!({"updated": ok_n, "failed": fail_n, "nodes": results}),
        );
    }
    Ok(if fail_n == 0 {
        exit::OK
    } else if ok_n > 0 {
        exit::FAIL
    } else {
        exit::ALL_FAIL
    })
}

/// `_trust_push_node`: stage the bundle, then one trust-only activate per
/// service that has certs on the node (that is what makes it reload and read it).
/// An activate uses up what is staged, so the bundle is staged for each service.
fn push_node(
    log: &Log,
    reg: &Registry,
    tpl: &Templates,
    certs: &[Value],
    link: &Link,
    chain: &[u8],
    list: Option<&super::CrlSending>,
) -> Result<(), i32> {
    let node = &link.name;
    let out = &log.ctx.out;
    let hello = log.retry(|| log.call(link, &["hello"], b""))?;
    log.retry(|| log.call(link, &["trust"], chain))?;
    let facts = remote::hello_json(&hello);
    let mut has_list = super::crl::takes(&facts);
    if let Some(list) = list.filter(|l| l.wanted(&facts)) {
        // the bundle is what was asked for: a node that does not take the list still gets it
        let r = agent_raw(link, &["crl"], &list.payload);
        if r.code == 0 {
            out.say(&format!(
                "    [staged] the revocation list, number {}",
                list.number
            ));
        } else {
            has_list = false;
            let why = r.notes.last().map_or("", |(_, m)| m.as_str());
            out.warn(&format!("{node}: the revocation list was not taken: {why}"));
        }
    }
    let mut services: Vec<String> = certs
        .iter()
        .filter(|c| {
            get(c, "node").and_then(Value::as_str) == Some(node.as_str())
                && get(c, "enabled") != Some(&Value::Bool(false))
        })
        .map(|c| tostring(get(c, "service").unwrap_or(&Value::Null)))
        .collect();
    services.sort();
    services.dedup();
    for (i, svc) in services.iter().filter(|s| !s.is_empty()).enumerate() {
        if i > 0 {
            log.retry(|| log.call(link, &["trust"], chain))?;
        }
        activate_shared(log, reg, tpl, link, svc)?;
        out.ok(&format!("{node}/{svc} reloaded with the new trust bundle"));
    }
    if let Some(list) = list.filter(|_| has_list) {
        super::crl::pushed(log.ctx, node, &list.number, &services.into_iter().collect());
    }
    Ok(())
}

/// Put what is staged for every service of the node live, and reload this one, so it reads it.
fn activate_shared(
    log: &Log,
    reg: &Registry,
    tpl: &Templates,
    link: &Link,
    svc: &str,
) -> Result<(), i32> {
    let (node, out) = (&link.name, &log.ctx.out);
    let template = service_json(reg, tpl, node, svc)
        .ok()
        .and_then(|j| get(&j, "template").map(tostring))
        .unwrap_or_else(|| "null".into());
    // 2>&1: the reply, then agent_call's messages
    let r = agent_raw(link, &["activate", svc, &template], b"");
    let mut text = r.stdout.clone();
    if !text.is_empty() && !text.ends_with('\n') {
        text.push('\n');
    }
    for (is_err, m) in &r.notes {
        text.push_str(&format!("[{}] {m}\n", if *is_err { "✗" } else { "!" }));
    }
    for s in ca_proto::steps(&text).iter().filter(|_| !log.quiet) {
        let d = &s.detail;
        match s.result.as_str() {
            "ok" if d.is_empty() => out.say(&format!("    [{}] ok", s.step)),
            "ok" => out.say(&format!("    [{}] ok  {d}", s.step)),
            "skip" => out.say(&format!("    [{}] skipped: {d}", s.step)),
            "fail" => out.say(&format!("    [{}] FAILED: {d}", s.step)),
            _ => {}
        }
    }
    if r.code == 0 && text.lines().any(|l| l.starts_with("RESULT|ok|-")) {
        return Ok(());
    }
    if text.contains("no cert ids") {
        log.err(&format!(
            "{node}/{svc}: this agent predates trust push — update it: ca node upgrade {node}"
        ));
    } else {
        log.err(&format!(
            "{node}/{svc}: {}",
            super::live::last_nonblank(&text)
        ));
    }
    Err(1)
}

/// Send one node the revocation list and reload the services that read it (`crl::deliver`). Err: the
/// reason, in one line.
pub(super) fn send_list(
    ctx: &Ctx,
    reg: &Registry,
    node: &str,
    services: &BTreeSet<String>,
    list: &super::CrlSending,
) -> Result<(), String> {
    let update = format!("ca node upgrade {node}");
    let Some(entry) = reg.node(node).filter(|n| is_agent(n)) else {
        return Err(format!("it runs no agent ({update})"));
    };
    remote::prepare(&ctx.paths);
    let log = Log {
        ctx,
        quiet: true,
        errs: RefCell::new(Vec::new()),
    };
    let tpl = templates(ctx);
    let link = Link::node(
        node,
        entry,
        &remote::options(&ctx.paths),
        &remote::epoch(&reg.doc),
    );
    let sent = (|| {
        let hello = log.retry(|| log.call(&link, &["hello"], b""))?;
        if !super::crl::takes(&remote::hello_json(&hello)) {
            log.err(&format!("its agent does not take one ({update})"));
            return Err(1);
        }
        for svc in services {
            // (an activate uses up what is staged)
            log.retry(|| log.call(&link, &["crl"], &list.payload))?;
            activate_shared(&log, reg, &tpl, &link, svc)?;
        }
        Ok(())
    })();
    link.close();
    sent.map_err(|_| log.errs.borrow().last().cloned().unwrap_or_default())
}
