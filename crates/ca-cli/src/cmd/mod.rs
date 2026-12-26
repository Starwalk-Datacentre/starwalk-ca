//! The commands. Each one's doc comment names the 1.2.x function it was ported from.

mod audit;
mod backup;
mod certw;
mod crl;
mod doctor;
mod export;
mod ha;
mod init;
mod inventory;
pub(crate) mod ledger;
mod link;
mod live;
mod migrate;
mod nodeops;
mod nodew;
mod notify;
mod pki;
mod profilew;
mod routew;
mod service;
mod snapcheck;
mod snapshot;
mod status;
mod templates;
mod trust;
mod tui;
mod uninstall;
mod upgrade;
mod view;

use ca_core::json::{self, Value};
use ca_core::registry::Kind;
use ca_core::registry::Registry;
use ca_core::state::State;
use ca_core::templates::Templates;
use ca_core::{Fail, VERSION, exit};

use crate::Ctx;
use crate::spec::{CommandSpec, Parsed};

/// Run a ported command; None if `path` has no Rust implementation yet.
pub(crate) fn run(ctx: &mut Ctx, path: &str, spec: &CommandSpec, p: &Parsed) -> Option<u8> {
    let r = match path {
        "list" => inventory::list(ctx),
        "node ls" => inventory::node_ls(ctx, p),
        "node show" => inventory::node_show(ctx, p),
        "cert ls" => inventory::cert_ls(ctx, p),
        "cert show" => inventory::cert_show(ctx, p),
        "route ls" => inventory::route_ls(ctx, p),
        "route show" => inventory::route_show(ctx, p),
        "template ls" => templates::template_ls(ctx, p),
        "template show" => templates::template_show(ctx, spec, p),
        "profile ls" => templates::profile_ls(ctx, p),
        "profile show" => templates::profile_show(ctx, p),
        "status" => status::status(ctx, p),
        "doctor" => doctor::doctor(ctx, p),
        "metrics" => status::metrics(ctx, p),
        "audit" => audit::audit(ctx, p),
        "ledger show" => ledger::show(ctx, p),
        "ledger accept-loss" => ledger::accept_loss(ctx, p),
        "ledger compact" => ledger::compact(ctx, p),
        "ledger salvage" => ledger::salvage(ctx, p),
        "pki status" => pki::pki_status(ctx),
        "trust show" => pki::trust_show(ctx, p),
        "trust push" => trust::push(ctx, spec, p),
        "pki use-intermediate" => pki::use_intermediate(ctx, p),
        "pki root export" => pki::root_export(ctx, spec, p),
        "init" => init::init(ctx, spec, p),
        "backup" => backup::backup(ctx, p),
        "restore" => backup::restore(ctx, p),
        "ha status" => ha::ha_status(ctx, p),
        "ha standby add" => ha::standby_add(ctx, spec, p),
        "ha standby rm" => ha::standby_rm(ctx, p),
        "ha standby leave" => ha::standby_leave(ctx, p),
        "ha sync" => ha::sync(ctx, p),
        "ha check" => ha::check(ctx),
        "ha run" => ha::run(ctx),
        "ha promote" => ha::promote(ctx, p),
        "ha adopt" => ha::adopt(ctx, p),
        "migrate" => migrate::migrate(ctx, spec, p),
        "uninstall" => uninstall::uninstall(ctx, p),
        "upgrade" => upgrade::upgrade(ctx, spec, p),
        "update" => upgrade::update(ctx, spec, p),
        "tui" => tui::tui(ctx, p),
        "service ls" => service::ls(ctx, p),
        "service add" => service::add(ctx, p),
        "service set" => service::set(ctx, spec, p),
        "service rm" => service::rm(ctx, p),
        "cert add" => certw::add(ctx, p),
        "cert rm" => certw::rm(ctx, p),
        "cert revoke" => certw::revoke(ctx, p),
        "cert enable" => certw::set_enabled(ctx, p, true),
        "cert disable" => certw::set_enabled(ctx, p, false),
        "route add" => routew::add(ctx, p),
        "route set" => routew::set(ctx, spec, p),
        "route rm" => routew::rm(ctx, p),
        "route member add" => routew::member(ctx, spec, p, true),
        "route member rm" => routew::member(ctx, spec, p, false),
        "route snippet" => routew::snippet(ctx, spec, p),
        "route check" => routew::check(ctx, p),
        "profile new" => profilew::new(ctx, p),
        "profile set" => profilew::set(ctx, p),
        "profile rm" => profilew::drop(ctx, p, "remove"),
        "profile reset" => profilew::reset(ctx, p),
        "profile apply" => profilew::apply(ctx, p),
        "node rm" => nodew::rm(ctx, p),
        "node add" => nodeops::add(ctx, p),
        "node pin" => nodeops::pin(ctx, p),
        "node set" => nodeops::set(ctx, spec, p),
        "node bundle" => nodeops::bundle(ctx),
        "node upgrade" => nodeops::upgrade(ctx, spec, p),
        "notify show" => notify::show(ctx),
        "notify test" => notify::test(ctx, p),
        "export key" => export::key(ctx),
        "export snapshot" => snapshot::snapshot(ctx, p),
        "export verify" => snapcheck::verify(ctx, p),
        "link add" => link::add(ctx, spec, p),
        "link status" => link::status(ctx),
        "link send" => link::send(ctx, p),
        "link run" => link::run(ctx),
        "link rm" => link::rm(ctx, p),
        "crl show" => crl::show(ctx, p),
        "crl build" => crl::build(ctx, p),
        "renew" => crate::renew::renew(ctx, spec, p),
        _ => return None,
    };
    Some(match r {
        Ok(code) => code,
        Err(f) if f.code == NOT_PORTED => {
            ctx.not_ported = true;
            ctx.out.err(&f.msg);
            exit::USAGE
        }
        Err(f) => {
            if !f.msg.is_empty() {
                ctx.out.err(&f.msg);
            }
            f.code
        }
    })
}

pub(crate) use crl::{
    Sending as CrlSending, deliver as crl_deliver, health as crl_health,
    keep_current as crl_keep_current, needs_signer as crl_needs_signer, on_node as crl_on_node,
    read_on as crl_read_on, root_health as crl_root_health, sending as crl_sending,
};
pub(crate) use service::service_json;

/// `"$CA_CODE_DIR/ca" renew --cert <id> [-q] >&2`: this same binary, its
/// output on our stderr (`cert revoke`, `profile apply --renew`). A passphrase
/// root handed down goes to it on a pipe of its own (`CA_PASS_FD`), as 1.2.x
/// gave each such `ca renew` its own copy.
pub(crate) fn renew_child(ctx: &Ctx, id: &str) -> i32 {
    use std::io::Write as _;
    use std::os::fd::{AsFd as _, AsRawFd as _};
    let Ok(exe) = std::env::current_exe() else {
        return i32::from(exit::FAIL);
    };
    let mut cmd = std::process::Command::new(exe);
    cmd.args(["renew", "--cert", id]);
    if ctx.out.quiet {
        cmd.arg("-q");
    }
    for (k, v) in &ctx.child_env {
        cmd.env(k, v);
    }
    if let Ok(fd) = std::io::stderr().as_fd().try_clone_to_owned() {
        cmd.stdout(std::process::Stdio::from(fd));
    }
    // (read the pipe we may have been given once, so every child gets a copy)
    let pass = ca_core::secret::handed().or_else(|| {
        let fd = std::env::var("CA_PASS_FD").ok()?;
        if !fd.bytes().all(|b| b.is_ascii_digit()) || fd.is_empty() {
            return None;
        }
        let s = ca_core::secret::read_secret(std::path::Path::new(&format!("/dev/fd/{fd}")))?;
        ca_core::secret::hand_down(s.clone());
        Some(s)
    });
    // the read end stays open (and inherited) until the child has started
    let mut _pipe_read = None;
    if let Some(pass) = pass
        && let Ok((r, w)) = rustix::pipe::pipe()
    {
        let mut w = std::fs::File::from(w);
        let line = zeroize::Zeroizing::new(format!("{}\n", pass.as_str()));
        if w.write_all(line.as_bytes()).is_ok() {
            drop(w);
            cmd.env("CA_PASS_FD", r.as_raw_fd().to_string());
            _pipe_read = Some(r);
        }
    }
    let code = cmd
        .status()
        .ok()
        .and_then(|s| s.code())
        .unwrap_or(i32::from(exit::FAIL));
    drop(_pipe_read);
    code
}

/// `shred -u`
pub(crate) fn shred_file(p: &std::path::Path) {
    pki::shred(p);
}

/// `ha_recv`: the standby's forced command (`SSH_ORIGINAL_COMMAND`, not argv),
/// dispatched directly from `main.rs` — there is no spec entry for it.
pub(crate) fn ha_recv(ctx: &mut Ctx) -> u8 {
    ha::recv(ctx)
}

/// `ha_push_after_change`: best effort, after a command changed something.
pub(crate) fn ha_push_after_change(ctx: &Ctx) {
    ha::push_after_change(ctx);
}

/// `renew_classify` for the renewal engine's expiry notices.
pub(crate) fn classify_certs(certs: &[Value], st: &State, tpl: &Templates, now: i64) -> Vec<Value> {
    classify(certs, st, tpl, now)
}

/// `report_metrics_write`: when `CA_METRICS_FILE` is set.
pub(crate) fn write_metrics_file(ctx: &Ctx, conf: &ca_core::conf::Config) {
    status::write_metrics_file(ctx, conf);
}

/// Marks a `not_ported` failure (exit 64; not recorded in the audit log).
const NOT_PORTED: u8 = 200;

/// What a command that is not ported yet (or a flag of it) says.
pub(crate) fn not_ported(what: &str) -> Fail {
    Fail::new(
        NOT_PORTED,
        format!(
            "'ca {what}' is not available in the Rust build of ca yet (v{VERSION}); use the Bash ca for it"
        ),
    )
}

/// A flag's bool value.
fn flag(p: &Parsed, var: &str) -> bool {
    p.get(var) == "true"
}

/// The command's one JSON document (`json_print` / `json_out`).
fn print_json(ctx: &Ctx, v: &Value) {
    ctx.out.stdout(&json::pretty(v));
}

fn templates(ctx: &Ctx) -> Templates {
    Templates::new(&ctx.paths)
}

/// The cert profile the user named: exit 3 when there is none, 64 when the file is there but
/// does not validate.
fn profile_arg(tpl: &Templates, name: &str) -> Result<Value, Fail> {
    if tpl.find("profiles", name).is_none() {
        return Err(die(
            exit::PRECOND,
            format!("No cert profile '{name}' (see: ca profile ls)"),
        ));
    }
    tpl.profile(name).map_err(|e| die(exit::USAGE, e))
}

fn load(ctx: &Ctx) -> Result<(Registry, State), Fail> {
    let reg = ca_core::registry::require(&ctx.paths)?;
    Ok((reg, State::load(&ctx.paths)))
}

/// `$c + {state: ($st[.id] // null)}` for each cert.
fn with_state(certs: Vec<Value>, st: &State) -> Vec<Value> {
    certs
        .into_iter()
        .map(|c| {
            let s = st.cert(json::get(&c, "id").unwrap_or(&Value::Null));
            ca_core::registry::with(&c, "state", s)
        })
        .collect()
}

/// `renew_classify`: each cert with its stored facts and a status (ok, due,
/// expiring, expired, never, disabled).
fn classify(certs: &[Value], st: &State, tpl: &Templates, now: i64) -> Vec<Value> {
    use std::collections::HashMap;
    let mut profiles: HashMap<String, Option<f64>> = HashMap::new();
    certs
        .iter()
        .map(|c| {
            let null = Value::Null;
            let g = |k: &str| json::get(c, k).cloned().unwrap_or(Value::Null);
            let s = st.cert(json::get(c, "id").unwrap_or(&null));
            let sg = |k: &str| match json::get(&s, k) {
                Some(v) if json::truthy(Some(v)) => v.clone(),
                _ => Value::Null,
            };
            let pname = json::tostring(json::get(c, "profile").unwrap_or(&null));
            let rb = *profiles.entry(pname.clone()).or_insert_with(|| {
                tpl.profile(&pname)
                    .ok()
                    .and_then(|p| json::get(&p, "renew_before_s").and_then(Value::as_f64))
            });
            let na = sg("not_after");
            let left = na.as_str().and_then(ca_core::time::parse_iso).map(|t| t - now);
            let enabled_false = matches!(json::get(c, "enabled"), Some(Value::Bool(false)));
            #[allow(clippy::cast_precision_loss)]
            let status = if enabled_false {
                "disabled"
            } else if na.is_null() {
                "never"
            } else {
                match left {
                    Some(l) if l <= 0 => "expired",
                    Some(l) if rb.is_some_and(|rb| (l as f64) <= rb / 2.0) => "expiring",
                    Some(l) if rb.is_some_and(|rb| (l as f64) <= rb) => "due",
                    _ => "ok",
                }
            };
            let failures = match json::get(&s, "failures") {
                Some(v) if json::truthy(Some(v)) => v.clone(),
                _ => Value::from(0),
            };
            // an older release leaves the step of a failure behind when the next renewal works
            let failed_step = if sg("last_error").is_null() {
                Value::Null
            } else {
                sg("failed_step")
            };
            json::json!({
                "id": g("id"), "node": g("node"), "service": g("service"), "type": g("type"),
                "route": g("route"), "role": g("role"), "group": g("group"), "enabled": g("enabled"),
                "profile": g("profile"), "serial": sg("serial"), "signed_by": sg("signed_by"),
                "not_after": na, "hours_left": left.map_or(Value::Null, |l| Value::from(l.div_euclid(3600))),
                "last_success": sg("last_success"), "last_attempt": sg("last_attempt"),
                "last_error": sg("last_error"), "failed_step": failed_step, "failures": failures, "status": status,
            })
        })
        .collect()
}

/// How registry writes of this run are done.
fn wopts<'a>(ctx: &'a Ctx, p: &Parsed) -> ca_core::registry::WriteOpts<'a> {
    ca_core::registry::WriteOpts {
        paths: &ctx.paths,
        out: &ctx.out,
        dry_run: p.dry_run,
    }
}

/// `registry_require; registry_lock`, then the registry as it is under the lock.
fn require_locked(ctx: &Ctx) -> Result<(Registry, ca_core::registry::RegLock), Fail> {
    ca_core::registry::require(&ctx.paths)?;
    let lock = ca_core::registry::lock(&ctx.paths)?;
    Ok((ca_core::registry::require(&ctx.paths)?, lock))
}

/// `state_write` for this run.
fn state_write(ctx: &Ctx, p: &Parsed, change: impl FnOnce(&mut Value)) {
    ca_core::state::write(&ctx.paths, &ctx.out, p.dry_run, change);
}

/// `confirm`: --yes answers; without a terminal and without --yes, refuse.
fn confirm(ctx: &Ctx, p: &Parsed, question: &str) -> Result<bool, Fail> {
    use std::io::{BufRead, IsTerminal};
    if p.yes {
        return Ok(true);
    }
    if !std::io::stdin().is_terminal() {
        return Err(Fail::new(
            exit::USAGE,
            "Refusing to continue without confirmation: re-run with --yes".into(),
        ));
    }
    ctx.out.stderr(&format!("  {question} [y/N] "));
    let mut answer = String::new();
    let _ = std::io::stdin().lock().read_line(&mut answer);
    let a = answer.trim_end_matches('\n');
    Ok(matches!(
        a,
        "y" | "Y" | "yes" | "Yes" | "yEs" | "yeS" | "YEs" | "YeS" | "yES" | "YES"
    ))
}

/// `die`
fn die(code: u8, msg: impl Into<String>) -> Fail {
    Fail::new(code, msg.into())
}

/// The command's usage error (`_cli_usage_error`).
fn usage(ctx: &Ctx, spec: &CommandSpec, msg: &str) -> Fail {
    let crate::spec::Stop::Exit(code) = crate::spec::usage_error(&ctx.out, spec, msg);
    Fail::quiet(code)
}

/// The cert with this id (route-expanded), or die (`_cert_get`).
fn cert_get(reg: &Registry, id: &str) -> Result<Value, Fail> {
    reg.all_certs()
        .into_iter()
        .find(|c| json::get(c, "id").and_then(Value::as_str) == Some(id))
        .ok_or_else(|| die(exit::PRECOND, reg.not_found(Kind::Cert, id)))
}

/// `valid_cert_id`: also the file name on nodes.
fn valid_cert_id(id: &str) -> bool {
    ca_core::valid::name(id) && id != "root_ca" && !id.contains("..")
}
