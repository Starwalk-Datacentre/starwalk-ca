//! `ca renew` (commands/renew.sh and lib/renew.sh): select certs, plan jobs,
//! run them (built-in SSH to the node agents), record every result in
//! state.json, notify, and report.
//! Exit codes: 0 all renewed · 1 some failed · 2 all failed · 3 precondition.

mod issue;
mod plan;
mod run;
pub(crate) mod signer;

use ca_core::registry::Kind;
use ca_core::render::Mark;
use std::collections::HashMap;

use ca_core::conf::Config;
use ca_core::json::{self, Value, json};
use ca_core::state::State;
use ca_core::store::{Lock, LockError};
use ca_core::templates::Templates;
use ca_core::time::{Utc, now};
use ca_core::{Fail, exit};

use crate::Ctx;
use crate::notifier::{Notifier, state_write};
use crate::spec::{CommandSpec, Parsed};
use plan::{group_by, s};

fn die(msg: impl Into<String>) -> Fail {
    Fail::new(exit::PRECOND, msg.into())
}

fn flag(p: &Parsed, var: &str) -> bool {
    p.get(var) == "true"
}

/// `cmd_renew`
pub(crate) fn renew(ctx: &mut Ctx, spec: &CommandSpec, p: &Parsed) -> Result<u8, Fail> {
    let (cert, route, node, service, domain) = (
        p.get("CERT").to_owned(),
        p.get("ROUTE").to_owned(),
        p.get("NODE").to_owned(),
        p.get("SERVICE").to_owned(),
        p.get("DOMAIN").to_owned(),
    );
    let due_only = flag(p, "DUE");
    let mut all = flag(p, "ALL");
    let mut selectors = [&cert, &route, &node, &domain]
        .iter()
        .filter(|v| !v.is_empty())
        .count()
        + usize::from(all);
    if due_only && selectors == 0 {
        // --due on its own: every enabled cert that is due
        all = true;
        selectors = 1;
    }
    let usage = |ctx: &Ctx, msg: &str| match crate::spec::usage_error(&ctx.out, spec, msg) {
        crate::spec::Stop::Exit(code) => Fail::quiet(code),
    };
    if selectors != 1 {
        return Err(usage(
            ctx,
            "Give exactly one of --due, --cert, --route, --node, --domain or --all",
        ));
    }
    if !service.is_empty() && node.is_empty() && !all {
        return Err(usage(ctx, "--service goes with --node or --all"));
    }
    let parallel = p
        .get("PARALLEL")
        .parse::<usize>()
        .ok()
        .filter(|n| (1..=32).contains(n));
    let Some(parallel) = parallel else {
        return Err(usage(ctx, "--parallel must be between 1 and 32"));
    };

    let reg = ca_core::registry::require(&ctx.paths)?;

    // ── Select certs ──
    if !cert.is_empty() && !reg.all_certs().iter().any(|c| s(c, "id") == cert) {
        return Err(die(reg.not_found(Kind::Cert, &cert)));
    }
    if !route.is_empty() && reg.route(&route).is_none() {
        return Err(die(reg.not_found(Kind::Route, &route)));
    }
    if !node.is_empty() && reg.node(&node).is_none() {
        return Err(die(reg.not_found(Kind::Node, &node)));
    }
    let selected: Vec<Value> =
        reg.all_certs()
            .into_iter()
            .filter(|c| {
                let is = |k: &str, v: &str| json::get(c, k).and_then(Value::as_str) == Some(v);
                let picked =
                    all || is("id", &cert)
                        || is("route", &route)
                        || is("node", &node)
                        || (!domain.is_empty()
                            && (is("cn", &domain)
                                || json::get(c, "sans").and_then(Value::as_array).is_some_and(
                                    |a| a.iter().any(|x| x.as_str() == Some(domain.as_str())),
                                )));
                picked && (service.is_empty() || is("service", &service))
            })
            .collect();
    if selected.is_empty() && !all {
        return Err(die("No certs match (see: ca cert ls)"));
    }
    let disabled = |c: &Value| matches!(json::get(c, "enabled"), Some(Value::Bool(false)));
    if !cert.is_empty() && selected.first().is_some_and(disabled) {
        return Err(die(format!(
            "Cert '{cert}' is disabled — enable it: ca cert enable {cert}"
        )));
    }
    let skipped = selected.iter().filter(|c| disabled(c)).count();
    let mut certs: Vec<Value> = selected.into_iter().filter(|c| !disabled(c)).collect();
    let order: Vec<String> = reg.nodes().iter().map(|n| s(n, "name")).collect();
    let targets: HashMap<String, String> = reg
        .nodes()
        .iter()
        .map(|n| {
            let or = |k: &str, d: &str| {
                json::get(n, k)
                    .filter(|v| json::truthy(Some(v)))
                    .map_or_else(|| d.to_owned(), json::tostring)
            };
            (
                s(n, "name"),
                format!(
                    "{}:{}:{}",
                    json::tostring(json::get(n, "ip").unwrap_or(&Value::Null)),
                    or("ssh_port", "22"),
                    or("cert_user", "cert")
                ),
            )
        })
        .collect();
    let tpl = Templates::new(&ctx.paths);

    if p.dry_run {
        if due_only {
            // a dry run reads the configuration only to see when the signing CA ends
            let ca_end = Config::load(&ctx.paths, &|_| {})
                .ok()
                .and_then(|c| signer::signing_end(&c));
            certs = plan::due(certs, &State::load(&ctx.paths), &tpl, now(), ca_end);
        }
        let jobs = plan::plan(&certs, &order, &targets);
        let (head, text, doc) = plan::dry_run(&jobs, skipped, parallel);
        ctx.out.say(&head);
        ctx.out.data(&text);
        if skipped > 0 {
            ctx.out
                .say(&format!("  ({skipped} disabled cert(s) skipped)"));
        }
        if ctx.out.json {
            ctx.out.stdout(&json::pretty(&doc));
        }
        return Ok(exit::OK);
    }

    // ── One renew at a time ──
    ctx.audit = Some(true);
    ensure_dir(&ctx.paths.run_dir, 0o700);
    let _lock = match Lock::acquire(&ctx.paths.renew_lock, std::time::Duration::ZERO) {
        Ok(l) => l,
        Err(LockError::Busy) if due_only => {
            // the timer fires every 15 minutes: a run that is still busy is not an error
            ctx.audit = Some(false);
            ctx.out
                .say("A previous 'ca renew' is still running — nothing to do");
            return Ok(exit::OK);
        }
        Err(LockError::Busy) => {
            return Err(die("Another 'ca renew' is already running — exiting"));
        }
        Err(LockError::Open(e)) => {
            return Err(Fail::new(
                exit::FAIL,
                format!("cannot open {}: {e}", ctx.paths.renew_lock.display()),
            ));
        }
    };

    let conf = Config::load(&ctx.paths, &|w| ctx.out.warn(w))?;
    let rdir = conf.get("REMOTE_CERT_DIR").to_owned();
    let rdir_ok = rdir.starts_with('/')
        && rdir
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._/-".contains(&b));
    if !rdir_ok {
        return Err(die(format!(
            "REMOTE_CERT_DIR must be an absolute path: {rdir}"
        )));
    }

    let started = Utc::from_unix(now()).iso();
    let empty_doc = |skipped: usize| {
        json!({"renewed": 0, "failed": 0, "halted": 0, "skipped": skipped,
               "certs": [], "routes": [], "groups": []})
    };
    if due_only {
        certs = plan::due(
            certs,
            &State::load(&ctx.paths),
            &tpl,
            now(),
            signer::signing_end(&conf),
        );
        if certs.is_empty() {
            ctx.audit = Some(false);
            // no certificate to renew, but the revocation list may be due
            if crate::cmd::crl_needs_signer(ctx, &conf) {
                crate::cmd::crl_keep_current(ctx, &conf, None);
            }
            crate::cmd::crl_deliver(ctx, &conf);
            housekeeping(ctx, &reg, &conf);
            ctx.out.info("Nothing is due for renewal");
            if ctx.out.json {
                ctx.out.stdout(&json::pretty(&empty_doc(skipped)));
            }
            return Ok(exit::OK);
        }
    } else if certs.is_empty() {
        housekeeping(ctx, &reg, &conf);
        ctx.out.info("No enabled certs to renew");
        if ctx.out.json {
            ctx.out.stdout(&json::pretty(&empty_doc(skipped)));
        }
        return Ok(exit::OK);
    }

    // only now: there is work, so decrypt the signing key (and only for this run)
    let local_dir = std::path::PathBuf::from(conf.get("LOCAL_CERT_DIR"));
    let _ = std::fs::create_dir_all(&local_dir);
    let signer = signer::setup(&ctx.paths, &conf, &ctx.out)?;

    let jobs = plan::plan(&certs, &order, &targets);
    let n_certs = plan::plan_certs(&jobs).count();
    ctx.out.say("");
    ctx.out.say(&format!(
        "=== ca renew - {} ===",
        Utc::from_unix(now())
            .iso()
            .replacen('T', " ", 1)
            .replace('Z', " UTC")
    ));
    let skipped_note = if skipped > 0 {
        format!(", {skipped} disabled skipped")
    } else {
        String::new()
    };
    ctx.out.info(&format!(
        "{n_certs} cert(s) in {} job(s), up to {parallel} node(s) at a time{skipped_note}",
        jobs.len()
    ));

    // the revocation list, with the key this run decrypted, and before the nodes are talked to: they
    // get it with their certificates, so what `ca cert revoke` just wrote down reaches the node now
    crate::cmd::crl_keep_current(ctx, &conf, Some(&signer));

    crate::remote::prepare(&ctx.paths);
    let env_num = |k: &str, d: u64| {
        std::env::var(k)
            .ok()
            .filter(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(d)
    };
    let env = run::Env {
        paths: &ctx.paths,
        conf: &conf,
        reg: &reg,
        out: &ctx.out,
        signer: &signer,
        epoch: crate::remote::epoch(&reg.doc),
        known: crate::cmd::ledger::known(&ctx.paths, &conf),
        crl: crate::cmd::crl_sending(ctx, &conf),
        local_cert_dir: local_dir,
        remote_cert_dir: rdir,
        ssh: crate::remote::options(&ctx.paths),
        retries: u32::try_from(env_num("CA_RETRIES", 2)).unwrap_or(2),
        retry_delay: env_num("CA_RETRY_DELAY", 2),
    };
    let done = run::run(&env, &jobs, parallel);

    // `renew_collect`: a cert whose job died before recording it failed
    let mut results: Vec<Value> = Vec::new();
    for (_, r) in &done {
        if let Some(r) = r {
            results.extend(r.results.iter().cloned());
        }
    }
    for c in plan::plan_certs(&jobs) {
        let id = s(c, "id");
        if !results.iter().any(|r| s(r, "id") == id) {
            let e = "worker stopped before this cert finished";
            let mut m = json::Map::new();
            for k in ["id", "node", "service", "route", "role", "group"] {
                m.insert(
                    k.to_owned(),
                    json::get(c, k).cloned().unwrap_or(Value::Null),
                );
            }
            m.insert("ok".into(), Value::Bool(false));
            m.insert("exit_code".into(), Value::from(1));
            m.insert("error".into(), Value::from(e));
            results.push(Value::Object(m));
            run::cert_fail(&env, &id, e, "stopped");
        }
    }
    drop(env);
    drop(signer);
    // the services that check revocation read the list now. After the renewals: a certificate that
    // was replaced because it was revoked is refused only once the new one is in use
    crate::cmd::crl_deliver(ctx, &conf);

    let report = report(&results, &started, skipped);
    let (ok_n, fail_n, halted_n) = (
        json::get(&report, "renewed")
            .unwrap_or(&Value::Null)
            .as_u64()
            .unwrap_or(0),
        json::get(&report, "failed")
            .unwrap_or(&Value::Null)
            .as_u64()
            .unwrap_or(0),
        json::get(&report, "halted")
            .unwrap_or(&Value::Null)
            .as_u64()
            .unwrap_or(0),
    );
    ctx.audit_detail = Some(json!({"renewed": ok_n, "failed": fail_n, "halted": halted_n}));
    let r = report.clone();
    state_write(&ctx.paths, &ctx.out, false, move |doc| {
        if let Some(o) = doc.as_object_mut() {
            let mut lr = json::Map::new();
            for k in [
                "started", "finished", "renewed", "failed", "halted", "skipped",
            ] {
                lr.insert(k.to_owned(), r.get(k).cloned().unwrap_or(Value::Null));
            }
            o.insert("last_run".into(), Value::Object(lr));
            if fail_n == 0 && halted_n == 0 {
                o.insert(
                    "last_ok".into(),
                    r.get("finished").cloned().unwrap_or(Value::Null),
                );
            }
        }
    });
    let ids: Vec<String> = reg.all_certs().iter().map(|c| s(c, "id")).collect();
    state_write(&ctx.paths, &ctx.out, false, move |doc| {
        if let Some(c) = doc.get_mut("certs").and_then(Value::as_object_mut) {
            c.retain(|k, _| ids.contains(k));
        }
    });
    notify_failures(ctx, &conf, &report);
    housekeeping(ctx, &reg, &conf);

    print_summary(ctx, &report);
    if ctx.out.json {
        ctx.out.stdout(&json::pretty(&report));
    }
    Ok(if fail_n == 0 && halted_n == 0 {
        exit::OK
    } else if ok_n > 0 {
        exit::FAIL
    } else {
        exit::ALL_FAIL
    })
}

fn ensure_dir(p: &std::path::Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt as _;
    let _ = std::fs::create_dir_all(p);
    let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode));
}

/// `renew_report`
fn report(results: &[Value], started: &str, skipped: usize) -> Value {
    let is_ok = |r: &Value| matches!(json::get(r, "ok"), Some(Value::Bool(true)));
    let halted = |r: &Value| json::truthy(json::get(r, "halted"));
    let null = Value::Null;
    let id_of = |r: &&Value| json::get(r, "id").unwrap_or(&null).clone();
    let routes: Vec<Value> = group_by(results, "route")
        .into_iter()
        .map(|(name, m)| {
            let all_ok = m.iter().all(|r| is_ok(r));
            let mut o = json!({"name": name, "ok": all_ok, "certs": m.iter().map(id_of).collect::<Vec<_>>()});
            if !all_ok
                && let Some(obj) = o.as_object_mut()
            {
                let e = m
                    .iter()
                    .find(|r| !is_ok(r))
                    .and_then(|r| json::get(r, "error"))
                    .cloned()
                    .unwrap_or(Value::Null);
                obj.insert("error".into(), e);
            }
            o
        })
        .collect();
    let groups: Vec<Value> = group_by(results, "group")
        .into_iter()
        .map(|(name, m)| {
            let all_ok = m.iter().all(|r| is_ok(r));
            let mut o = json!({"name": name, "ok": all_ok, "certs": m.iter().map(id_of).collect::<Vec<_>>()});
            if !all_ok
                && let Some(obj) = o.as_object_mut()
            {
                obj.insert("halted".into(), Value::Bool(m.iter().any(|r| halted(r))));
                let fnode = m
                    .iter()
                    .find(|r| !is_ok(r) && !halted(r))
                    .and_then(|r| json::get(r, "node"))
                    .cloned()
                    .unwrap_or(Value::Null);
                obj.insert("failed_node".into(), fnode);
            }
            o
        })
        .collect();
    json!({
        "started": started, "finished": Utc::from_unix(now()).iso(),
        "renewed": results.iter().filter(|r| is_ok(r)).count(),
        "failed": results.iter().filter(|r| !is_ok(r) && !halted(r)).count(),
        "halted": results.iter().filter(|r| halted(r)).count(),
        "skipped": skipped, "certs": results, "routes": routes, "groups": groups,
    })
}

/// `renew_print_summary`
fn print_summary(ctx: &Ctx, report: &Value) {
    let n = |k: &str| json::get(report, k).and_then(Value::as_u64).unwrap_or(0);
    let mut line = format!("{} renewed, {} failed", n("renewed"), n("failed"));
    if n("halted") > 0 {
        line.push_str(&format!(", {} halted", n("halted")));
    }
    if n("skipped") > 0 {
        line.push_str(&format!(", {} skipped (disabled)", n("skipped")));
    }
    ctx.out.say("");
    ctx.out.say(&format!("=== summary: {line} ==="));
    if ctx.out.quiet {
        return;
    }
    let mut text = String::new();
    for r in json::get(report, "certs")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice)
    {
        let (id, node, svc) = (s(r, "id"), s(r, "node"), s(r, "service"));
        if matches!(json::get(r, "ok"), Some(Value::Bool(true))) {
            let na = json::get(r, "not_after")
                .filter(|v| json::truthy(Some(v)))
                .map_or_else(|| "?".to_owned(), json::tostring);
            text.push_str(&format!(
                "    {} {id} ({node}/{svc}): valid until {na}\n",
                ctx.out.mark(Mark::Success)
            ));
        } else if json::truthy(json::get(r, "halted")) {
            text.push_str(&format!(
                "    {} {id} ({node}/{svc}): {}\n",
                ctx.out.mark(Mark::Warning),
                s(r, "error")
            ));
        } else {
            text.push_str(&format!(
                "    {} {id} ({node}/{svc}): {}\n",
                ctx.out.mark(Mark::Error),
                s(r, "error")
            ));
        }
    }
    ctx.out.data(&text);
}

fn notifier<'a>(ctx: &'a Ctx, conf: &'a Config) -> Notifier<'a> {
    Notifier {
        paths: &ctx.paths,
        conf,
        out: &ctx.out,
        dry_run: false,
    }
}

/// `_renew_notify_failures`: one message for the certs that newly failed (or
/// still fail and are due for a repeat), one for those that recovered.
fn notify_failures(ctx: &Ctx, conf: &Config, report: &Value) {
    let n = notifier(ctx, conf);
    if !n.configured() {
        return;
    }
    let warn = |m: &str| ctx.out.warn(m);
    let certs = json::get(report, "certs")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    let (mut lines, mut ids) = (Vec::new(), Vec::new());
    if n.event_enabled("renew_failed") {
        for r in certs {
            let failed = !matches!(json::get(r, "ok"), Some(Value::Bool(true)));
            if !failed || json::truthy(json::get(r, "halted")) {
                continue;
            }
            let id = s(r, "id");
            if !n.due(&format!("cert:{id}")) {
                continue;
            }
            lines.push(format!(
                "{id} ({}/{}): {}",
                s(r, "node"),
                s(r, "service"),
                s(r, "error")
            ));
            ids.push(id);
        }
    }
    if !ids.is_empty()
        && n.send(
            "renew_failed",
            "critical",
            &format!(
                "{} cert(s) failed to renew: {}",
                ids.len(),
                lines.join("; ")
            ),
            &json!({"certs": ids}),
            &warn,
        )
    {
        for id in &ids {
            n.mark(&format!("cert:{id}"), "renew_failed");
        }
    }
    let st = State::load(&ctx.paths);
    let keys: Vec<String> = st
        .get("notified")
        .as_object()
        .map(|m| {
            m.keys()
                .filter(|k| k.starts_with("cert:"))
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    let mut back = Vec::new();
    for k in keys {
        let id = k.trim_start_matches("cert:");
        let renewed = certs
            .iter()
            .any(|r| s(r, "id") == id && matches!(json::get(r, "ok"), Some(Value::Bool(true))));
        if renewed && n.clear(&k) {
            back.push(id.to_owned());
        }
    }
    if !back.is_empty() {
        n.send(
            "renew_recovered",
            "info",
            &format!("{} cert(s) renewed again: {}", back.len(), back.join(" ")),
            &json!({"certs": back}),
            &warn,
        );
    }
}

/// `_renew_notify_expiring`: certs with less than half their renewal window
/// left — renewal has been failing for long. State only, so every tick does it.
fn notify_expiring(ctx: &Ctx, reg: &ca_core::registry::Registry, conf: &Config) {
    let n = notifier(ctx, conf);
    if !n.configured() {
        return;
    }
    let warn = |m: &str| ctx.out.warn(m);
    let enabled: Vec<Value> = reg
        .all_certs()
        .into_iter()
        .filter(|c| !matches!(json::get(c, "enabled"), Some(Value::Bool(false))))
        .collect();
    let classified = crate::cmd::classify_certs(
        &enabled,
        &State::load(&ctx.paths),
        &Templates::new(&ctx.paths),
        now(),
    );
    let bad = |c: &Value| matches!(s(c, "status").as_str(), "expiring" | "expired");
    let (mut lines, mut ids, mut worst) = (Vec::new(), Vec::new(), "warning");
    if n.event_enabled("expiring_soon") {
        for c in classified.iter().filter(|c| bad(c)) {
            let hours = s(c, "hours_left");
            if hours.starts_with('-') || hours == "0" {
                worst = "critical";
            }
            let id = s(c, "id");
            if !n.due(&format!("expiring:{id}")) {
                continue;
            }
            lines.push(format!(
                "{id} ({}/{}): {hours}h left",
                s(c, "node"),
                s(c, "service")
            ));
            ids.push(id);
        }
    }
    if !ids.is_empty()
        && n.send(
            "expiring_soon",
            worst,
            &format!(
                "{} cert(s) close to expiry and not renewed: {}",
                ids.len(),
                lines.join("; ")
            ),
            &json!({"certs": ids}),
            &warn,
        )
    {
        for id in &ids {
            n.mark(&format!("expiring:{id}"), "expiring_soon");
        }
    }
    let keys: Vec<String> = State::load(&ctx.paths)
        .get("notified")
        .as_object()
        .map(|m| {
            m.keys()
                .filter(|k| k.starts_with("expiring:"))
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    for k in keys {
        let id = k.trim_start_matches("expiring:");
        if !classified.iter().any(|c| s(c, "id") == id && bad(c)) {
            n.clear(&k);
        }
    }
}

/// `renew_housekeeping`: every run, with work or not. Never fails the run.
fn housekeeping(ctx: &Ctx, reg: &ca_core::registry::Registry, conf: &Config) {
    let ts = Utc::from_unix(now()).iso();
    state_write(&ctx.paths, &ctx.out, false, move |doc| {
        if let Some(o) = doc.as_object_mut() {
            o.insert("last_tick".into(), Value::from(ts));
        }
    });
    let names: Vec<String> = reg.nodes().iter().map(|n| s(n, "name")).collect();
    state_write(&ctx.paths, &ctx.out, false, move |doc| {
        if let Some(n) = doc.get_mut("nodes").and_then(Value::as_object_mut) {
            n.retain(|k, _| names.contains(k));
        }
    });
    notify_expiring(ctx, reg, conf);
    crate::cmd::write_metrics_file(ctx, conf);
    // a ledger that has grown moves what no longer matters out of the file the sync carries
    crate::cmd::ledger::compact_if_due(ctx, conf);
    crate::cmd::ha_push_after_change(ctx);
}
