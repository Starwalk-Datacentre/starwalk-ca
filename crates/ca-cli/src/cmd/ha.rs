//! `ca ha status` (commands/ha.sh). Asking the standby (`--live`) needs the
//! SSH client and comes with phase 5.

use ca_core::conf::Config;
use ca_core::ha;
use ca_core::json::{Value, get, get_or, json, tostring};
use ca_core::time::now;
use ca_core::{Fail, exit};

use super::{flag, not_ported, print_json};
use crate::Ctx;
use crate::spec::Parsed;

/// `ha_status`
pub(super) fn ha_status(ctx: &mut Ctx, p: &Parsed) -> Result<u8, Fail> {
    let conf = if ctx.paths.conf.is_file() {
        Config::load(&ctx.paths, &|w| ctx.out.warn(w))?
    } else {
        Config::from_env()
    };
    let role = ha::role(&ctx.paths);
    let epoch = ha::registry_epoch(&ctx.paths);
    let rj = ha::role_json(&ctx.paths);
    let sync = ha::ha_file(&ctx.paths, "sync.json");
    let hb = ha::ha_file(&ctx.paths, "heartbeat.json");
    let age = (role == "standby").then(|| ha::heartbeat_age(&ctx.paths, now()));
    let live = flag(p, "LIVE");
    if live && role == "primary" {
        return Err(not_ported("ha status --live"));
    }
    let null = Value::Null;
    let r = |k: &str| match get(&rj, k) {
        Some(v) if ca_core::json::truthy(Some(v)) => v.clone(),
        _ => Value::Null,
    };

    if ctx.out.json {
        let v = json!({
            "role": role, "epoch": epoch, "since": r("since"), "peer": r("peer"),
            "primary": r("primary_host"), "sync": sync, "heartbeat": hb,
            "heartbeat_age_s": age, "standby": null,
            "stale_minutes": ha::stale_minutes(&conf),
            "auto_promote": conf.get("HA_AUTO_PROMOTE") == "true",
            "promote_after_minutes": ha::promote_minutes(&conf),
        });
        print_json(ctx, &v);
        return Ok(exit::OK);
    }

    let o = &ctx.out;
    o.say("");
    match role.as_str() {
        "standalone" => o.say("  HA:        standalone (no standby) — add one: sudo ca ha standby add --host <standby>"),
        "primary" => {
            o.say(&format!("  HA:        primary at epoch {}", tostring(&epoch)));
            let peer = r("peer");
            if get_or(&peer, "host", "").is_empty() {
                o.say("  Standby:   none yet — add one: sudo ca ha standby add --host <standby>");
                let prev = get_or(&rj, "previous_primary", "");
                if !prev.is_empty() {
                    o.say(&format!(
                        "  Took over: {} from {prev}; re-adopt it: sudo ca ha standby add --host {prev} --force",
                        tostring(get(&rj, "promoted_at").unwrap_or(&null))
                    ));
                }
            } else {
                let pf = |k: &str| tostring(get(&peer, k).unwrap_or(&null));
                o.say(&format!("  Standby:   {}@{}:{}", pf("user"), pf("host"), pf("port")));
                let sf = |k: &str| tostring(get(&sync, k).unwrap_or(&null));
                if sync.is_null() {
                    o.say("  Last sync: never");
                } else if get(&sync, "ok") == Some(&json!(true)) {
                    o.say(&format!("  Last sync: {}  (seq {})", sf("at"), sf("seq")));
                } else {
                    o.say(&format!(
                        "  Last sync: FAILED {} — {} ({} in a row)",
                        get_or(&sync, "failed_at", "-"),
                        sf("error"),
                        sf("failures")
                    ));
                }
            }
        }
        "standby" => {
            o.say(&format!(
                "  HA:        standby of {} (epoch {})",
                get_or(&rj, "primary_host", "?"),
                tostring(&epoch)
            ));
            let when = if hb.is_null() {
                "none yet".to_owned()
            } else {
                tostring(get(&hb, "received_at").unwrap_or(&null))
            };
            o.say(&format!(
                "  Heartbeat: {when}  ({} min ago; alert after {} min)",
                age.unwrap_or(0) / 60,
                ha::stale_minutes(&conf)
            ));
            let failover = if conf.get("HA_AUTO_PROMOTE") == "true" {
                format!(
                    "automatic after {} min of silence, if the primary is also unreachable",
                    ha::promote_minutes(&conf)
                )
            } else {
                "manual: ca ha promote".into()
            };
            o.say(&format!("  Failover:  {failover} "));
        }
        "fenced" => {
            o.say(&format!(
                "  HA:        FENCED — a newer control plane took over: {}",
                get_or(&rj, "fenced_by", "?")
            ));
            o.say("             This one changes nothing. Re-adopt it from the new primary: ca ha standby add --host <this host> --force");
        }
        _ => {}
    }
    o.say("");
    Ok(exit::OK)
}
