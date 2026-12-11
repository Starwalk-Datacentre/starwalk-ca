//! The commands ported so far. Each one is a port of its Bash function (named
//! in its doc comment) and prints exactly what that function prints; the
//! golden recordings in tests/golden/expected/ hold them to it.

mod audit;
mod ha;
mod inventory;
mod pki;
mod status;
mod templates;

use ca_core::json::{self, Value};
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
        "node ls" => inventory::node_ls(ctx),
        "node show" => inventory::node_show(ctx, p),
        "cert ls" => inventory::cert_ls(ctx, p),
        "cert show" => inventory::cert_show(ctx, p),
        "route ls" => inventory::route_ls(ctx),
        "route show" => inventory::route_show(ctx, p),
        "template ls" => templates::template_ls(ctx),
        "template show" => templates::template_show(ctx, spec, p),
        "profile ls" => templates::profile_ls(ctx),
        "profile show" => templates::profile_show(ctx, p),
        "status" => status::status(ctx, p),
        "metrics" => status::metrics(ctx, p),
        "audit" => audit::audit(ctx, p),
        "pki status" => pki::pki_status(ctx),
        "trust show" => pki::trust_show(ctx),
        "ha status" => ha::ha_status(ctx, p),
        _ => return None,
    };
    Some(match r {
        Ok(code) => code,
        Err(f) => {
            if !f.msg.is_empty() {
                ctx.out.err(&f.msg);
            }
            f.code
        }
    })
}

/// What a command that is not ported yet (or a flag of it) says.
pub(crate) fn not_ported(what: &str) -> Fail {
    Fail::new(
        exit::USAGE,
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
            json::json!({
                "id": g("id"), "node": g("node"), "service": g("service"), "type": g("type"),
                "route": g("route"), "role": g("role"), "group": g("group"), "enabled": g("enabled"),
                "profile": g("profile"), "serial": sg("serial"), "signed_by": sg("signed_by"),
                "not_after": na, "hours_left": left.map_or(Value::Null, |l| Value::from(l.div_euclid(3600))),
                "last_success": sg("last_success"), "last_attempt": sg("last_attempt"),
                "last_error": sg("last_error"), "failures": failures, "status": status,
            })
        })
        .collect()
}
