//! `ca ha status | standby add|rm | sync | check | run | promote | recv | adopt`
//! (commands/ha.sh, lib/ha.sh): one primary, one standby, replicated over the
//! built-in SSH client — ssh and tar.gz only, no rsync, no daemon
//! (docs/ha.md). `ca ha recv`, the standby's forced command, is dispatched
//! directly from `main.rs` (it reads `SSH_ORIGINAL_COMMAND`, not argv).

use std::path::{Path, PathBuf};
use std::time::Duration;

use ca_core::archive::{self, Entry, Tree};
use ca_core::conf::Config;
use ca_core::ha;
use ca_core::json::{self, Value, get, get_or, json, tostring};
use ca_core::paths::Paths;
use ca_core::secret::{self, Secret};
use ca_core::time::{Utc, now};
use ca_core::{Fail, VERSION, exit};
use zeroize::Zeroizing;

use super::nodeops::{bootstrap_link, pub_path, ssh_pin};
use super::{confirm, die, flag, print_json, usage};
use crate::Ctx;
use crate::remote::{self, Link, agent_raw};
use crate::spec::{CommandSpec, Parsed};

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
    let mut remote_text = String::new();
    if live && role == "primary" {
        let reg_epoch = ca_core::registry::require(&ctx.paths)
            .map_or_else(|_| "1".to_owned(), |r| remote::epoch(&r.doc));
        let (code, out) = remote::peer_call(&ctx.paths, &rj, &reg_epoch, "status", b"");
        if code == 0 && out.lines().any(|l| l == "OK") {
            remote_text = out;
        }
    }
    let remote_json = ha_lines_json(&remote_text);
    let null = Value::Null;
    let r = |k: &str| match get(&rj, k) {
        Some(v) if json::truthy(Some(v)) => v.clone(),
        _ => Value::Null,
    };

    if ctx.out.json {
        let v = json!({
            "role": role, "epoch": epoch, "since": r("since"), "peer": r("peer"),
            "primary": r("primary_host"), "sync": sync, "heartbeat": hb,
            "heartbeat_age_s": age, "standby": remote_json,
            "stale_minutes": ha::stale_minutes(&conf),
            "auto_promote": conf.get("HA_AUTO_PROMOTE") == "true",
            "promote_after_minutes": ha::promote_minutes(&conf),
            "released": r("released"), "released_at": r("released_at"),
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
                if !remote_json.is_null() {
                    o.say(&format!(
                        "  Standby:   answers — version {}, role {}, epoch {}, last heartbeat {}",
                        get_or(&remote_json, "version", ""),
                        get_or(&remote_json, "role", ""),
                        get_or(&remote_json, "epoch", ""),
                        get_or(&remote_json, "heartbeat", "none"),
                    ));
                } else if live {
                    o.say("  Standby:   did not answer");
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
        "fenced" if ha::released(&ctx.paths) => {
            o.say(&format!(
                "  HA:        RELEASED — this host was a standby until {}",
                get_or(&rj, "released_at", "?")
            ));
            o.say("             Its CA keys and passphrase were shredded, its timers stopped, and it changes nothing. To use it as a standby again, enroll it from a primary: ca ha standby add --host <this host>");
        }
        "fenced" => {
            o.say(&format!(
                "  HA:        FENCED — a newer control plane took over: {}",
                get_or(&rj, "fenced_by", "?")
            ));
            o.say("             This one changes nothing. Re-adopt it from the new primary: ca ha standby add --host <this host> --force");
        }
        "damaged" => {
            o.say(&format!(
                "  HA:        {} cannot be read as a role",
                ctx.paths.ha_dir.join("role.json").display()
            ));
            o.say("             This control plane changes nothing until that is settled. A standby copy: sudo ca ha standby leave --force. A primary or a lone CA: restore the file from a backup, or remove it on purpose.");
        }
        other if ha::blocks_changes(other) && other != "standby" => {
            o.say(&format!(
                "  HA:        role '{other}', which this release does not know. This control plane changes nothing: use the release that set it"
            ));
        }
        _ => {}
    }
    o.say("");
    Ok(exit::OK)
}

/// `$r | split("\n") | map(select(startswith("HA|")) | split("|") | {(.[1]): .[2]}) | add // {} | . + {ok: true}`
/// — null if `text` is empty (nothing was asked, or it did not answer).
fn ha_lines_json(text: &str) -> Value {
    if text.is_empty() {
        return Value::Null;
    }
    let mut m = json::Map::new();
    for l in text.lines() {
        let parts: Vec<&str> = l.split('|').collect();
        if parts.first() == Some(&"HA")
            && let (Some(k), Some(v)) = (parts.get(1), parts.get(2))
        {
            m.insert((*k).to_owned(), Value::String((*v).to_owned()));
        }
    }
    m.insert("ok".into(), Value::Bool(true));
    Value::Object(m)
}

// ── standby add | rm (primary, root) ────────────────────────────────────────

/// `_init_fix_ownership`-style `-r` test (readable by this process).
fn readable(p: &str) -> bool {
    rustix::fs::access(Path::new(p), rustix::fs::Access::READ_OK).is_ok()
}

/// `hostname -I | awk '{print $1}'`: the address a connection leaving this
/// host would use, found the same way (asking the kernel to pick a route),
/// without sending anything — a UDP "connect" only binds a local address.
fn detect_primary_addr() -> String {
    use std::net::UdpSocket;
    let Ok(sock) = UdpSocket::bind("0.0.0.0:0") else {
        return String::new();
    };
    // a documentation-only address (RFC 5737): never actually reached
    if sock.connect("203.0.113.1:80").is_err() {
        return String::new();
    }
    sock.local_addr()
        .map(|a| a.ip().to_string())
        .unwrap_or_default()
}

/// `_ha_standby_add`
/// `_ha_standby_add`
pub(super) fn standby_add(ctx: &mut Ctx, spec: &CommandSpec, p: &Parsed) -> Result<u8, Fail> {
    let host = p.get("HOST").to_owned();
    let port = p.get("PORT").to_owned();
    let buser = p.get("BUSER").to_owned();
    let pass_file = p.get("PASS_FILE").to_owned();
    let identity = p.get("IDENTITY").to_owned();
    let host_fp = p.get("HOST_FP").to_owned();
    let mut primary_addr = p.get("PRIMARY_ADDR").to_owned();
    let primary_port = p.get("PRIMARY_PORT").to_owned();
    let force = flag(p, "FORCE");

    ca_core::registry::require(&ctx.paths)?;
    let conf = Config::load(&ctx.paths, &|w| ctx.out.warn(w))?;
    if buser != "root" {
        return Err(usage(
            ctx,
            spec,
            "The standby's forced command needs root: use --user root (the bootstrap login must be root)",
        ));
    }
    match ha::role(&ctx.paths).as_str() {
        "standalone" => {}
        "primary" => {
            if ha::has_peer(&ctx.paths) {
                let rj = ha::role_json(&ctx.paths);
                let peer = get(&rj, "peer").cloned().unwrap_or(Value::Null);
                return Err(die(
                    exit::PRECOND,
                    format!(
                        "This control plane already has a standby ({}) — remove it first: ca ha standby rm",
                        get_or(&peer, "host", "")
                    ),
                ));
            }
        }
        "standby" => return Err(die(exit::PRECOND, "This control plane is itself a standby")),
        "fenced" => {
            return Err(die(
                exit::PRECOND,
                "This control plane was fenced by a newer one — it cannot have a standby",
            ));
        }
        _ => {
            return Err(ca_core::registry::ha_refuse(
                &ctx.paths,
                &ha::role(&ctx.paths),
            ));
        }
    }
    if primary_addr.is_empty() {
        primary_addr = detect_primary_addr();
    }
    if primary_addr.is_empty() {
        return Err(die(
            exit::USAGE,
            "Cannot tell this host's address — give --primary-addr",
        ));
    }
    if !identity.is_empty() && !readable(&identity) {
        return Err(die(
            exit::USAGE,
            format!("Cannot read --identity {identity}"),
        ));
    }

    ctx.out.info(&format!("Checking {host}:{port} ..."));
    if !remote::tcp_probe(&host, &port, 5) {
        return Err(die(exit::FAIL, format!("Cannot reach {host}:{port}")));
    }
    if p.dry_run {
        let o = &ctx.out;
        o.say(&format!(
            "[dry-run] would pin the host key of {host}, check it runs ca {VERSION},"
        ));
        o.say("          hand over the CA passphrase to be sealed there, install the key as a forced command (ca ha recv),");
        o.say("          sync, and enable ca-ha.timer here. Nothing was changed.");
        return Ok(exit::OK);
    }

    // the bootstrap credential: a key, or a password that never touches argv
    let pass: Secret = if !identity.is_empty() {
        Zeroizing::new(String::new())
    } else if !pass_file.is_empty() {
        super::nodeops::pass_from_file(ctx, &pass_file)
            .ok_or_else(|| die(exit::USAGE, format!("Cannot read --pass-file {pass_file}")))?
    } else if let Some(v) = std::env::var("SSHPASS").ok().filter(|v| !v.is_empty()) {
        Zeroizing::new(v)
    } else {
        secret::prompt_hidden(&format!("  Password for {buser}@{host}: "), false)
            .unwrap_or_default()
    };
    if identity.is_empty() && pass.is_empty() {
        return Err(die(
            exit::USAGE,
            "No bootstrap credential: --identity, --pass-file, SSHPASS or a prompt",
        ));
    }

    ctx.out.info("Verifying the standby's host key...");
    if !ssh_pin(ctx, p, &host, &port, &host_fp, &[])? {
        return Err(Fail::quiet(exit::FAIL));
    }

    ctx.out
        .info("Checking the standby runs the same release...");
    let boot_identity = (!identity.is_empty()).then(|| Path::new(identity.as_str()));
    let boot = bootstrap_link(ctx, &host, &port, &buser, boot_identity, pass);
    let raw = boot.exec("ca version", b"");
    let mut remote_ver = String::from_utf8_lossy(&raw.stdout).into_owned();
    remote_ver.push_str(&String::from_utf8_lossy(&raw.stderr));
    let remote_ver = remote_ver.trim_end().to_owned();
    if raw.code != 0 {
        boot.close();
        return Err(die(
            exit::FAIL,
            version_check_failure(&host, raw.code, &remote_ver),
        ));
    }
    if remote_ver != format!("ca v{VERSION}") {
        boot.close();
        return Err(die(
            exit::PRECOND,
            format!(
                "The standby runs '{remote_ver}', this host runs 'ca v{VERSION}' — install the same release there first"
            ),
        ));
    }

    let key = ctx.paths.keys_dir.join("ha_ed25519");
    if !key.is_file() {
        super::init::mkdir_p(&ctx.paths.keys_dir)
            .map_err(|e| super::init::io_fail(&ctx.paths.keys_dir, &e))?;
        super::init::chmod(&ctx.paths.keys_dir, 0o700);
        let made = ca_ssh::keygen::ed25519("ca-ha").map_err(|e| die(exit::FAIL, e))?;
        super::init::write_new(&key, made.private_openssh.as_bytes(), 0o600)
            .map_err(|e| super::init::io_fail(&key, &e))?;
        let pp = pub_path(&key);
        super::init::write_new(&pp, format!("{}\n", made.public_line).as_bytes(), 0o644)
            .map_err(|e| super::init::io_fail(&pp, &e))?;
    }
    ha::own(&ctx.paths, &key);
    ha::own(&ctx.paths, &pub_path(&key));
    let pub_line = std::fs::read_to_string(pub_path(&key)).unwrap_or_default();

    ctx.out.info(&format!(
        "Adopting {host} as the standby (the passphrase is sealed on its side)..."
    ));
    let mut cmd = format!(
        "ca ha adopt --pubkey {} --primary-addr {} --primary-port {primary_port}",
        ca_ssh::client::shell_quote(pub_line.trim_end()),
        ca_ssh::client::shell_quote(&primary_addr),
    );
    if force {
        cmd.push_str(" --force");
    }
    let adopt_pass = secret::ca_passphrase(&ctx.paths, &conf, &ctx.out).ok_or_else(|| {
        die(
            exit::PRECOND,
            "The CA passphrase is not available here — the standby needs it to sign after a takeover",
        )
    })?;
    let line = Zeroizing::new(format!("{}\n", adopt_pass.as_str()));
    drop(adopt_pass);
    let out = boot.exec(&cmd, line.as_bytes());
    boot.close();
    let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&out.stderr));
    if out.code != 0 {
        return Err(die(
            exit::FAIL,
            format!("Adoption failed on the standby: {}", last_lines(&text, 3)),
        ));
    }
    let Some(adopted) = text.lines().find(|l| l.starts_with("ADOPTED|")) else {
        return Err(die(
            exit::FAIL,
            format!(
                "The standby did not confirm the adoption: {}",
                text.lines().last().unwrap_or("")
            ),
        ));
    };
    ctx.out.ok(&format!(
        "Standby adopted ({})",
        adopted.splitn(3, '|').nth(2).unwrap_or("")
    ));

    ha::set_role(
        &ctx.paths,
        "primary",
        &json!({"peer": {"host": host, "port": port.parse::<i64>().unwrap_or(22),
                          "user": "root", "key": key.display().to_string()}}),
    );
    ha::own(&ctx.paths, &ctx.paths.known_hosts);

    ctx.out.info("First sync...");
    if push(ctx, &conf, true).is_err() {
        ha::clear_role(&ctx.paths);
        return Err(die(
            exit::FAIL,
            "The standby was adopted but the first sync failed (above). Fix the link and run again with --force.",
        ));
    }
    ctx.out.ok("Standby has a copy of the CA");
    if ctx.paths.layout == ca_core::paths::Layout::Fhs && super::init::has_systemd() {
        if enable_timer("ca-ha.timer") {
            ctx.out
                .ok("ca-ha.timer enabled (sync every 2 minutes, and after every change)");
        } else {
            ctx.out
                .warn("Could not enable ca-ha.timer — run: systemctl enable --now ca-ha.timer");
        }
    }
    if ctx.out.json {
        print_json(
            ctx,
            &json!({"ok": true, "standby": host, "epoch": ha::registry_epoch(&ctx.paths)}),
        );
        return Ok(exit::OK);
    }
    ctx.out.say(&format!(
        "\n  Standby ready: {host}\n    sync:      every 2 minutes and after every change (ca ha status)\n    alerts:    the standby tells you when the primary goes quiet for {} minutes (NOTIFY_WEBHOOKS)\n    takeover:  on the standby: sudo -u ca ca ha promote     (automatic only with HA_AUTO_PROMOTE=true)",
        ha::stale_minutes(&conf)
    ));
    Ok(exit::OK)
}

/// What to tell the operator when `ca version` could not be read on the host that is about to
/// become the standby. ssh's own exit code (255) means the connection or the login failed: the
/// host never ran anything, so it says nothing about whether ca is installed there. Any other code
/// is the remote command's own, and keeps the question about ca.
fn version_check_failure(host: &str, code: i32, said: &str) -> String {
    if code != ca_ssh::client::EXIT_SSH {
        return format!(
            "Could not run 'ca version' on {host} — is ca installed there (and the bootstrap login a root one)? {said}"
        );
    }
    let hint = if said.contains("Connection closed by") {
        " sshd there may be refusing this address after earlier failed attempts (OpenSSH 9.8 and newer does that for up to 10 minutes). Wait a few minutes, or restart sshd on the standby, then run this again."
    } else if said.contains("Permission denied") {
        " Check the bootstrap user and its identity or password."
    } else {
        ""
    };
    let said = said.trim_end_matches('.');
    if said.is_empty() {
        format!("Could not connect or log in to {host}.{hint}")
    } else {
        format!("Could not connect or log in to {host}: {said}.{hint}")
    }
}

/// The last `n` non-blank lines, space-joined.
fn last_lines(text: &str, n: usize) -> String {
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    lines
        .get(lines.len().saturating_sub(n)..)
        .unwrap_or(&lines)
        .join(" ")
}

/// `systemctl daemon-reload` (ignored), then `enable --now <unit>`.
pub(super) fn enable_timer(unit: &str) -> bool {
    let _ = std::process::Command::new("systemctl")
        .arg("daemon-reload")
        .status();
    std::process::Command::new("systemctl")
        .args(["enable", "--now", unit])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

pub(super) fn standby_rm(ctx: &mut Ctx, p: &Parsed) -> Result<u8, Fail> {
    if ha::role(&ctx.paths) != "primary" {
        return Err(die(exit::PRECOND, "This control plane has no standby"));
    }
    let rj = ha::role_json(&ctx.paths);
    let peer = get(&rj, "peer").cloned().unwrap_or(Value::Null);
    let peer_display = get_or(&peer, "host", "");
    if !confirm(ctx, p, &format!("Release the standby {peer_display}?"))? {
        ctx.out.say("Aborted.");
        return Ok(exit::OK);
    }
    let reg_epoch = ca_core::registry::require(&ctx.paths)
        .map_or_else(|_| "1".to_owned(), |r| remote::epoch(&r.doc));
    let (code, out) = remote::peer_call(&ctx.paths, &rj, &reg_epoch, "release", b"");
    let confirmed = code == 0 && out.lines().any(|l| l == "OK");
    if !confirmed {
        let why = out
            .lines()
            .find_map(|l| l.strip_prefix("ERR "))
            .map(|m| format!(" ({m})"))
            .unwrap_or_default();
        ctx.out.warn(&format!(
            "The standby did not confirm{why}. It may still hold a copy of the CA keys: on it, run  sudo ca ha standby leave"
        ));
    }
    let key = ctx.paths.keys_dir.join("ha_ed25519");
    if key.is_file() {
        super::shred_file(&key);
        let _ = std::fs::remove_file(pub_path(&key));
    }
    ha::clear_role(&ctx.paths);
    if ctx.paths.layout == ca_core::paths::Layout::Fhs && super::init::has_systemd() {
        let _ = std::process::Command::new("systemctl")
            .args(["disable", "--now", "ca-ha.timer"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    }
    if confirmed {
        ctx.out
            .ok("Standby released: it is fenced and its CA keys and passphrase were shredded");
    } else {
        ctx.out
            .ok("Standby released on this side (it did not confirm: see above)");
    }
    if ctx.out.json {
        print_json(ctx, &json!({"ok": true, "confirmed": confirmed}));
    }
    Ok(exit::OK)
}

/// `ca ha standby leave` (on the standby, root): give up the CA keys and leave HA. What the
/// primary's `ca ha standby rm` does there for a standby it can reach; this is for one it could
/// not reach, and for a host that must stop being a copy of the CA for any other reason.
pub(super) fn standby_leave(ctx: &mut Ctx, p: &Parsed) -> Result<u8, Fail> {
    let role = ha::role(&ctx.paths);
    let force = flag(p, "FORCE");
    match role.as_str() {
        "standby" | "fenced" => {}
        "standalone" | "primary" => {
            return Err(die(
                exit::PRECOND,
                "This host holds the CA itself, not a copy of it: there is nothing to leave",
            ));
        }
        _ if force => {}
        _ => {
            return Err(die(
                exit::PRECOND,
                "ha/role.json cannot be read as a role, so this host cannot tell whether it is a standby. If it is a standby copy, run this again with --force; if it is a primary or a lone CA, do not: this shreds the CA keys",
            ));
        }
    }
    let already = role == "fenced" && ha::released(&ctx.paths);
    if !already
        && !confirm(
            ctx,
            p,
            "Leave HA and shred every CA key, node key and the sealed passphrase on this host? (the CA itself stays on the primary)",
        )?
    {
        ctx.out.say("Aborted.");
        return Ok(exit::OK);
    }
    release_local(ctx).map_err(|m| die(exit::FAIL, m))?;
    ctx.out.ok(if already {
        "Already released: this host holds no CA keys"
    } else {
        "Left HA: this host is fenced and holds no CA keys"
    });
    if !already {
        ctx.out.say(
            "  If the primary still lists this host as its standby, remove it there: sudo ca ha standby rm",
        );
    }
    if ctx.out.json {
        print_json(ctx, &json!({"ok": true}));
    }
    Ok(exit::OK)
}

/// What a standby does when it is released, by the primary or by `ca ha standby leave`: it stops
/// being a CA. Fenced first, so nothing can sign while the rest happens; the primary's key and the
/// timers go; then every private key and the sealed passphrase are shredded. The role file stays,
/// marked released, so the host refuses every change until it is enrolled again. Safe to run twice.
fn release_local(ctx: &Ctx) -> Result<(), String> {
    let at = Utc::from_unix(now()).iso();
    let extra = json!({
        "released": true, "released_at": at,
        "peer": Value::Null, "primary": Value::Null, "primary_host": Value::Null,
        "primary_port": Value::Null,
    });
    if !ha::set_role(&ctx.paths, "fenced", &extra) {
        return Err("could not write the fenced role, so nothing was changed".to_owned());
    }
    for f in ["heartbeat.json", "sync.json"] {
        let _ = std::fs::remove_file(ctx.paths.ha_dir.join(f));
    }
    if std::env::var_os("CA_HA_AUTHKEYS_OFF").is_none() {
        remove_authkey(&authkeys_path());
    }
    stop_timers(&ctx.paths);
    let left = wipe_key_material(&ctx.paths);
    if left.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "fenced, but these could not be removed: {}. Remove them by hand",
            left.join(", ")
        ))
    }
}

/// The units `ca ha standby add` enabled on the standby.
fn stop_timers(paths: &Paths) {
    if paths.layout == ca_core::paths::Layout::Fhs && super::init::has_systemd() {
        let _ = std::process::Command::new("systemctl")
            .args(["disable", "--now", "ca-renew.timer", "ca-ha.timer"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    }
}

/// Every regular file under `dir`, links not followed (a link is returned to be removed, never
/// opened).
fn files_under(dir: &Path, depth: u32, out: &mut Vec<PathBuf>) {
    if depth > 8 {
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for e in rd.flatten() {
        let path = e.path();
        match std::fs::symlink_metadata(&path) {
            Ok(m) if m.is_dir() => files_under(&path, depth + 1, out),
            Ok(_) => out.push(path),
            Err(_) => {}
        }
    }
}

/// Shred the private keys and the sealed passphrase this host holds (what `adopt` and the syncs put
/// there): everything in the keys directory, in `pki/secrets` and in `secrets`, and the systemd
/// credential. Only places named by this host's own layout: never a path read from the replicated
/// `ca.conf`, which a taken primary could aim at any file. A file is overwritten only when it is a
/// regular file; a link is removed, not followed. Returns what is still there afterwards.
fn wipe_key_material(paths: &Paths) -> Vec<String> {
    let mut files: Vec<PathBuf> = Vec::new();
    for dir in [
        paths.keys_dir.clone(),
        paths.data_dir.join("pki").join("secrets"),
        paths.data_dir.join("secrets"),
    ] {
        files_under(&dir, 0, &mut files);
    }
    files.push(paths.credstore.clone());
    for f in &files {
        match std::fs::symlink_metadata(f) {
            Ok(m) if m.is_file() => super::shred_file(f),
            Ok(_) => {
                let _ = std::fs::remove_file(f);
            }
            Err(_) => {}
        }
    }
    files
        .iter()
        .filter(|f| std::fs::symlink_metadata(f).is_ok())
        .map(|f| f.display().to_string())
        .collect()
}

// ── syncing (primary side) ───────────────────────────────────────────────────

fn dir_entry(mode: u32) -> Entry {
    Entry {
        dir: true,
        mode,
        mtime: 0,
        data: Vec::new(),
    }
}

fn mode_of(p: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p)
        .map(|m| m.permissions().mode() & 0o777)
        .unwrap_or(0o755)
}

/// `cp -rL "$path/." "$stage/$logical/"`: every file and directory under
/// `dir`, symlinks followed (a broken one, or anything that is not a
/// regular file or directory once followed, is left out).
fn collect_dir(dir: &Path, rel: &str, tree: &mut Tree) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<_> = rd.flatten().collect();
    entries.sort_by_key(std::fs::DirEntry::file_name);
    for e in entries {
        let name = e.file_name().to_string_lossy().into_owned();
        let r = format!("{rel}/{name}");
        let Ok(m) = std::fs::metadata(e.path()) else {
            continue;
        };
        let mode = mode_of(&e.path());
        if m.is_dir() {
            tree.insert(r.clone(), dir_entry(mode));
            collect_dir(&e.path(), &r, tree);
        } else if m.is_file()
            && let Ok(data) = std::fs::read(e.path())
        {
            tree.insert(
                r,
                Entry {
                    dir: false,
                    mode,
                    mtime: 0,
                    data,
                },
            );
        }
    }
}

/// `ha_payload`: the replicated state as a deterministic tar.gz — every
/// mtime zeroed (`tar --mtime='@0'`), so an unchanged state hashes the same
/// from one sync to the next, and `keys/ha_*` (the HA link's own key) left out.
fn build_payload(paths: &Paths) -> Option<Vec<u8>> {
    let mut tree = Tree::new();
    for m in ha::manifest(paths) {
        if m.dir {
            if m.path.is_dir() {
                tree.insert(m.logical.to_owned(), dir_entry(mode_of(&m.path)));
                collect_dir(&m.path, m.logical, &mut tree);
            }
        } else if m.path.is_file() {
            let data = std::fs::read(&m.path).ok()?;
            tree.insert(
                m.logical.to_owned(),
                Entry {
                    dir: false,
                    mode: 0o600,
                    mtime: 0,
                    data,
                },
            );
        }
    }
    tree.retain(|k, _| !k.starts_with("keys/ha_"));
    Some(archive::gzip(&archive::tar(&tree, 0o755, 0, (0, 0))))
}

/// `ha_push [force]`: push the state (or just a heartbeat if nothing
/// changed). `Err` carries the bash exit code (1 failed, 2 fenced); every
/// message it prints has already gone to `ctx.out`.
pub(super) fn push(ctx: &Ctx, conf: &Config, force: bool) -> Result<(), u8> {
    if ha::role(&ctx.paths) != "primary" {
        ctx.out.err("Not a primary — nothing to sync");
        return Err(1);
    }
    let reg_doc = ca_core::registry::require(&ctx.paths)
        .map(|r| r.doc)
        .unwrap_or_else(|_| json!({}));
    let epoch = remote::epoch(&reg_doc);
    let sync_prev = {
        let s = ha::ha_file(&ctx.paths, "sync.json");
        if s.is_null() { json!({}) } else { s }
    };
    let seq = get(&sync_prev, "seq").and_then(Value::as_i64).unwrap_or(0) + 1;
    let last_sha = get_or(&sync_prev, "sha", "");
    let Some(payload) = build_payload(&ctx.paths) else {
        ctx.out.err("Could not build the sync payload");
        return Err(1);
    };
    let sha = ca_pki::keys::sha256_hex(&payload).to_ascii_lowercase();
    let rj = ha::role_json(&ctx.paths);
    let (code, out) = if !force && sha == last_sha {
        remote::peer_call(&ctx.paths, &rj, &epoch, &format!("heartbeat {seq}"), b"")
    } else {
        remote::peer_call(
            &ctx.paths,
            &rj,
            &epoch,
            &format!("sync {seq} {sha}"),
            &payload,
        )
    };
    let notifier = crate::notifier::Notifier {
        paths: &ctx.paths,
        conf,
        out: &ctx.out,
        dry_run: false,
    };
    if code == 0 && out.lines().any(|l| l == "OK") {
        ha::write_json(
            &ctx.paths,
            "sync.json",
            &json!({"ok": true, "seq": seq, "sha": sha, "at": Utc::from_unix(now()).iso(), "failures": 0}),
        );
        let _ = notifier.clear("ha:sync");
        return Ok(());
    }
    let why = out
        .lines()
        .find_map(|l| l.strip_prefix("ERR "))
        .map(str::to_owned)
        .or_else(|| {
            out.lines()
                .rev()
                .find(|l| !l.trim().is_empty())
                .map(str::to_owned)
        })
        .unwrap_or_else(|| format!("no answer (ssh exit {code})"));
    let failures = get(&sync_prev, "failures")
        .and_then(Value::as_i64)
        .unwrap_or(0)
        + 1;
    let mut updated = sync_prev;
    if let Some(o) = updated.as_object_mut() {
        o.insert("ok".into(), Value::Bool(false));
        o.insert("error".into(), Value::String(why.clone()));
        o.insert(
            "failed_at".into(),
            Value::String(Utc::from_unix(now()).iso()),
        );
        o.insert("failures".into(), Value::from(failures));
    } else {
        updated = json!({"ok": false, "error": why, "failed_at": Utc::from_unix(now()).iso(), "failures": failures});
    }
    ha::write_json(&ctx.paths, "sync.json", &updated);
    if let Some(reason) = why.strip_prefix("fenced:") {
        let _ = reason;
        ha::set_role(&ctx.paths, "fenced", &json!({"fenced_by": why}));
        let _ = notifier.send(
            "ha_fenced",
            "critical",
            &format!("This control plane was fenced: {why}"),
            &Value::Null,
            &|w| ctx.out.warn(w),
        );
        ctx.out.err(&format!("Fenced by the standby: {why}"));
        // a timer run changes the role too: it is recorded here, whoever started the sync
        ca_core::audit::log(
            &ctx.paths,
            &ctx.out,
            2,
            &["ha".to_owned(), "sync".to_owned(), "fenced".to_owned()],
            None,
        );
        return Err(2);
    }
    ctx.out.err(&format!("HA sync failed: {why}"));
    if failures >= 3 {
        notifier.problem(
            "ha:sync",
            "ha_stale",
            "warning",
            &format!("The standby is not receiving syncs ({why})"),
            &Value::Null,
            &|w| ctx.out.warn(w),
        );
    }
    Err(1)
}

/// Best effort, after a command changed something (never fails the caller):
/// a primary hands every change to its standby right away.
pub(crate) fn push_after_change(ctx: &Ctx) {
    if ha::role(&ctx.paths) != "primary" || !ha::has_peer(&ctx.paths) {
        return;
    }
    let conf = if ctx.paths.conf.is_file() {
        match Config::load(&ctx.paths, &|_| {}) {
            Ok(c) => c,
            Err(_) => return,
        }
    } else {
        Config::from_env()
    };
    let _ = push(ctx, &conf, false);
}

/// `ha_sync`
pub(super) fn sync(ctx: &mut Ctx, p: &Parsed) -> Result<u8, Fail> {
    let force = flag(p, "FORCE");
    let conf = if ctx.paths.conf.is_file() {
        Config::load(&ctx.paths, &|w| ctx.out.warn(w))?
    } else {
        Config::from_env()
    };
    push(ctx, &conf, force).map_err(Fail::quiet)?;
    let seq = get(&ha::ha_file(&ctx.paths, "sync.json"), "seq")
        .cloned()
        .unwrap_or(json!(0));
    ctx.out
        .ok(&format!("Standby is up to date (seq {})", tostring(&seq)));
    Ok(exit::OK)
}

// ── watching the primary, taking over (standby side) ────────────────────────

/// `ha_watch`: is the primary still talking? Alerts, and promotes only if told to.
fn watch(ctx: &Ctx, conf: &Config) -> Result<(), Fail> {
    if ha::role(&ctx.paths) != "standby" {
        return Ok(());
    }
    let age = ha::heartbeat_age(&ctx.paths, now());
    let mins = age / 60;
    let stale = ha::stale_minutes(conf);
    let notifier = crate::notifier::Notifier {
        paths: &ctx.paths,
        conf,
        out: &ctx.out,
        dry_run: false,
    };
    if mins < stale {
        let _ = notifier.clear("ha:stale");
        return Ok(());
    }
    let rj = ha::role_json(&ctx.paths);
    let phost = get_or(&rj, "primary_host", "");
    let pport = get_or(&rj, "primary_port", "22");
    ctx.out
        .warn(&format!("The primary has been silent for {mins} minute(s)"));
    notifier.problem(
        "ha:stale",
        "ha_stale",
        "critical",
        &format!(
            "The primary ({phost}) has not synced for {mins} minute(s). Check it, or take over: ca ha promote"
        ),
        &json!({"silent_minutes": mins, "primary": phost}),
        &|w| ctx.out.warn(w),
    );
    // Failing over by itself is opt-in, and only when the primary also cannot be
    // reached from here: a broken sync link with a live primary would split the brain.
    if conf.get("HA_AUTO_PROMOTE") == "true" && mins >= ha::promote_minutes(conf) {
        if !phost.is_empty() && remote::tcp_probe(&phost, &pport, 5) {
            ctx.out.warn(&format!(
                "HA_AUTO_PROMOTE is on, but the primary still answers on {phost}:{pport} — not promoting (sync is broken, not the primary)"
            ));
            return Ok(());
        }
        let taken = takeover(ctx, true, false);
        ca_core::audit::log(
            &ctx.paths,
            &ctx.out,
            u8::from(taken.is_err()),
            &["ha".to_owned(), "promote".to_owned(), "--auto".to_owned()],
            None,
        );
        taken?;
    }
    Ok(())
}

/// `ca ha check`
pub(super) fn check(ctx: &mut Ctx) -> Result<u8, Fail> {
    let conf = if ctx.paths.conf.is_file() {
        Config::load(&ctx.paths, &|w| ctx.out.warn(w))?
    } else {
        Config::from_env()
    };
    if ha::role(&ctx.paths) != "standby" {
        return Err(die(exit::PRECOND, "Not a standby"));
    }
    watch(ctx, &conf)?;
    let age = ha::heartbeat_age(&ctx.paths, now());
    if age / 60 < ha::stale_minutes(&conf) {
        ctx.out.ok(&format!(
            "Primary last heard from {} minute(s) ago",
            age / 60
        ));
    }
    Ok(exit::OK)
}

/// `ca ha run`: what ca-ha.timer runs, every 2 minutes.
pub(super) fn run(ctx: &mut Ctx) -> Result<u8, Fail> {
    let conf = if ctx.paths.conf.is_file() {
        Config::load(&ctx.paths, &|w| ctx.out.warn(w))?
    } else {
        Config::from_env()
    };
    match ha::role(&ctx.paths).as_str() {
        "primary" => {
            let _ = push(ctx, &conf, false);
        }
        "standby" => watch(ctx, &conf)?,
        _ => {}
    }
    Ok(exit::OK)
}

/// `retry_transient agent_call "$n" hello`, output discarded (as the caller's
/// own `>/dev/null 2>&1` discards it): is the node reachable at the new epoch?
fn retry_hello(link: &Link) -> bool {
    let num = |k: &str, d: u64| {
        std::env::var(k)
            .ok()
            .filter(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|v| v.parse().ok())
            .unwrap_or(d)
    };
    let (tries, mut delay) = (num("CA_RETRIES", 2), num("CA_RETRY_DELAY", 2));
    let mut n = 0;
    loop {
        let r = agent_raw(link, &["hello"], b"");
        if r.code == 255 && n < tries {
            n += 1;
            std::thread::sleep(Duration::from_secs(delay));
            delay = delay.saturating_mul(3);
            continue;
        }
        return r.code == 0;
    }
}

/// `ha_takeover <auto> <force>`: become the primary — raise the epoch, take
/// the role, fence the nodes.
pub(super) fn takeover(ctx: &Ctx, auto: bool, force: bool) -> Result<(), Fail> {
    if ha::released(&ctx.paths) {
        return Err(die(
            exit::PRECOND,
            "This host was released as a standby: it holds no CA keys, so it cannot take over (not even with --force). Enroll it again first: ca ha standby add --host <this host> (from a primary)",
        ));
    }
    let role = ha::role(&ctx.paths);
    if role != "standby" && !force {
        return Err(die(
            exit::PRECOND,
            format!(
                "This control plane is a {role}, not a standby — nothing to promote (--force overrides)"
            ),
        ));
    }
    let mut epoch = tostring(&ha::registry_epoch(&ctx.paths))
        .parse::<i64>()
        .unwrap_or(0);
    let hb_epoch = get(&ha::ha_file(&ctx.paths, "heartbeat.json"), "from_epoch")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    if hb_epoch > epoch {
        epoch = hb_epoch;
    }
    let new_epoch = epoch + 1;
    let rj = ha::role_json(&ctx.paths);
    let prev = {
        let p = get_or(&rj, "primary_host", "");
        if !p.is_empty() {
            p
        } else {
            let peer = get(&rj, "peer").cloned().unwrap_or(Value::Null);
            let ph = get_or(&peer, "host", "");
            if ph.is_empty() {
                "unknown".to_owned()
            } else {
                ph
            }
        }
    };

    let mut reg = ca_core::registry::require(&ctx.paths)?;
    let new_doc = ca_core::registry::with(&reg.doc.clone(), "epoch", json!(new_epoch));
    let w = ca_core::registry::WriteOpts {
        paths: &ctx.paths,
        out: &ctx.out,
        dry_run: false,
    };
    reg.write_unchecked(&w, None, new_doc)
        .map_err(|_| die(exit::FAIL, "Could not raise the epoch"))?;
    ha::set_role(
        &ctx.paths,
        "primary",
        &json!({
            "promoted_at": Utc::from_unix(now()).iso(), "previous_primary": prev,
            "epoch": new_epoch, "auto": auto,
            "peer": Value::Null, "primary": Value::Null, "primary_host": Value::Null,
        }),
    );
    // this host writes the ledger now: its head is made from the one it received
    if let Err(e) = ca_pki::ledger::set_head_from_ledger(&ctx.paths) {
        ctx.out.warn(&format!(
            "The ledger received from the old primary does not verify, so nothing is signed until it is looked at (ca ledger show): {e}"
        ));
    }
    let (ts, prev2, ne) = (Utc::from_unix(now()).iso(), prev.clone(), new_epoch);
    ca_core::state::write_unchecked(&ctx.paths, &ctx.out, move |doc| {
        if let Some(o) = doc.as_object_mut() {
            o.insert(
                "ha".into(),
                json!({"promoted_at": ts, "epoch": ne, "previous_primary": prev2}),
            );
        }
    });
    ctx.out.ok(&format!(
        "Promoted to primary at epoch {new_epoch} (previous primary: {prev})"
    ));

    // Fence now rather than at the next renewal: the first hello at the new epoch
    // makes every node agent refuse the old primary from then on.
    let opts = remote::options(&ctx.paths);
    let epoch_str = new_epoch.to_string();
    let (mut fenced_n, mut total) = (0u32, 0u32);
    let mut down = Vec::new();
    for n in reg.nodes().to_vec() {
        let name = tostring(get(&n, "name").unwrap_or(&Value::Null));
        if name.is_empty() || !super::trust::is_agent(&n) {
            continue;
        }
        total += 1;
        let link = Link::node(&name, &n, &opts, &epoch_str);
        if retry_hello(&link) {
            fenced_n += 1;
        } else {
            down.push(name);
        }
        link.close();
    }
    ctx.out.ok(&format!(
        "{fenced_n} of {total} agent node(s) now follow epoch {new_epoch}"
    ));
    if !down.is_empty() {
        ctx.out.warn(&format!(
            "Not reached yet: {} — until they are, the old primary could still change them. They are fenced on first contact.",
            down.join(" ")
        ));
    }

    let conf = if ctx.paths.conf.is_file() {
        Config::load(&ctx.paths, &|w| ctx.out.warn(w)).unwrap_or_default()
    } else {
        Config::from_env()
    };
    let notifier = crate::notifier::Notifier {
        paths: &ctx.paths,
        conf: &conf,
        out: &ctx.out,
        dry_run: false,
    };
    let _ = notifier.send(
        "ha_promoted",
        "critical",
        &format!(
            "Control plane promoted to primary at epoch {new_epoch} (previous primary: {prev})"
        ),
        &json!({"epoch": new_epoch, "previous_primary": prev}),
        &|w| ctx.out.warn(w),
    );
    Ok(())
}

/// `ca ha promote`
pub(super) fn promote(ctx: &mut Ctx, p: &Parsed) -> Result<u8, Fail> {
    let force = flag(p, "FORCE");
    ca_core::registry::require(&ctx.paths)?;
    let conf = Config::load(&ctx.paths, &|w| ctx.out.warn(w))?;
    let role = ha::role(&ctx.paths);
    if role != "standby" && !force {
        return Err(die(
            exit::PRECOND,
            format!("This control plane is a {role}, not a standby"),
        ));
    }
    let mins = ha::heartbeat_age(&ctx.paths, now()) / 60;
    if mins < ha::stale_minutes(&conf) && !force {
        return Err(die(
            exit::PRECOND,
            format!(
                "The primary was heard from {mins} minute(s) ago — it seems to be alive. Two control planes at once is only safe for the nodes (they will refuse the old one), not for the registries. If you are sure: ca ha promote --force"
            ),
        ));
    }
    let epoch = tostring(&ha::registry_epoch(&ctx.paths))
        .parse::<i64>()
        .unwrap_or(0);
    let o = &ctx.out;
    o.say("");
    o.say("  Promoting this standby to primary.");
    o.say(&format!(
        "  Epoch:        {epoch} → {} (the nodes will refuse the old primary from then on)",
        epoch + 1
    ));
    o.say(&format!("  Last heard:   {mins} minute(s) ago"));
    o.say("  Afterwards:   re-adopt the old primary as the new standby: ca ha standby add --host <it> --force");
    o.say("");
    if !confirm(ctx, p, "Promote?")? {
        ctx.out.say("Aborted.");
        return Ok(exit::OK);
    }
    takeover(ctx, false, force)?;
    if ctx.out.json {
        print_json(
            ctx,
            &json!({"ok": true, "role": "primary", "epoch": ha::registry_epoch(&ctx.paths)}),
        );
    }
    Ok(exit::OK)
}

// ── recv (the standby's forced command) ─────────────────────────────────────

/// `ha_recv`: `SSH_ORIGINAL_COMMAND`, not argv (dispatched directly from
/// `main.rs`; nothing but protocol lines may reach stdout, since this is
/// what the primary parses).
pub(super) fn recv(ctx: &mut Ctx) -> u8 {
    let req = std::env::var("SSH_ORIGINAL_COMMAND").unwrap_or_default();
    serve(ctx, &req)
}

fn reply_err(ctx: &Ctx, msg: &str, code: u8) -> u8 {
    ctx.out.stdout(&format!("ERR {msg}\n"));
    code
}

/// `ha_serve`: one request from the primary.
fn serve(ctx: &mut Ctx, req: &str) -> u8 {
    let code = serve_one(ctx, req);
    // the timer's routine syncs and heartbeats are not recorded, but a refusal is: a fenced or
    // split-brain peer, a payload that does not check out, a release that failed
    let verb = req.split_whitespace().nth(1).unwrap_or("");
    if code != 0 && matches!(verb, "sync" | "heartbeat" | "release") {
        ca_core::audit::log(
            &ctx.paths,
            &ctx.out,
            code,
            &["ha".to_owned(), verb.to_owned(), "refused".to_owned()],
            None,
        );
    }
    code
}

fn serve_one(ctx: &mut Ctx, req: &str) -> u8 {
    if !req
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b' ' | b'.' | b'_' | b':' | b'-'))
    {
        return reply_err(ctx, "invalid characters in request", 64);
    }
    let argv: Vec<&str> = req.split_whitespace().collect();
    let epoch_s = argv.first().copied().unwrap_or("");
    let verb = argv.get(1).copied().unwrap_or("");
    if epoch_s.is_empty() || epoch_s.len() > 9 || !epoch_s.bytes().all(|b| b.is_ascii_digit()) {
        return reply_err(ctx, "request must start with the control plane epoch", 64);
    }
    let epoch: i64 = epoch_s.parse().unwrap_or(0);
    let role = ha::role(&ctx.paths);
    let local_epoch = tostring(&ha::registry_epoch(&ctx.paths))
        .parse::<i64>()
        .unwrap_or(0);

    // a second release of a host that is already released is not an error
    if verb == "release" && role == "fenced" && ha::released(&ctx.paths) {
        ctx.out.stdout("OK\n");
        return 0;
    }

    match verb {
        "hello" | "status" => {}
        "sync" | "heartbeat" | "release" => match role.as_str() {
            "standby" => {
                if epoch < local_epoch {
                    return reply_err(
                        ctx,
                        &format!(
                            "fenced: this standby already follows epoch {local_epoch}, your request had {epoch}"
                        ),
                        3,
                    );
                }
            }
            "primary" | "fenced" => {
                if epoch < local_epoch {
                    return reply_err(
                        ctx,
                        &format!(
                            "fenced: this host is the primary at epoch {local_epoch}, your request had {epoch}"
                        ),
                        3,
                    );
                }
                return reply_err(
                    ctx,
                    &format!(
                        "split-brain: this host is a {role} at epoch {local_epoch} and refuses to be a standby of epoch {epoch}"
                    ),
                    3,
                );
            }
            _ => {
                return reply_err(
                    ctx,
                    "this host has not been adopted as a standby (ca ha standby add on the primary)",
                    3,
                );
            }
        },
        _ => return reply_err(ctx, &format!("unknown verb '{verb}'"), 64),
    }

    match verb {
        "hello" => {
            let o = &ctx.out;
            o.stdout(&format!("HA|version|{VERSION}\n"));
            o.stdout(&format!("HA|role|{role}\n"));
            o.stdout(&format!("HA|epoch|{local_epoch}\n"));
            o.stdout(&format!("HA|host|{}\n", hostname()));
            o.stdout(&format!("HA|time|{}\n", now()));
            o.stdout("OK\n");
            0
        }
        "status" => {
            let o = &ctx.out;
            o.stdout(&format!("HA|version|{VERSION}\n"));
            o.stdout(&format!("HA|role|{role}\n"));
            o.stdout(&format!("HA|epoch|{local_epoch}\n"));
            let hb = ha::ha_file(&ctx.paths, "heartbeat.json");
            if !hb.is_null() {
                o.stdout(&format!(
                    "HA|heartbeat|{}\n",
                    tostring(get(&hb, "received_at").unwrap_or(&Value::Null))
                ));
                o.stdout(&format!("HA|sha|{}\n", get_or(&hb, "sha", "")));
                o.stdout(&format!("HA|seq|{}\n", get_or(&hb, "seq", "0")));
            }
            o.stdout("OK\n");
            0
        }
        "heartbeat" => {
            let seq = argv.get(2).copied().unwrap_or("0").parse().unwrap_or(0);
            let cur_sha = get_or(&ha::ha_file(&ctx.paths, "heartbeat.json"), "sha", "");
            ha::write_heartbeat(&ctx.paths, epoch, seq, &cur_sha, 0);
            ctx.out.stdout("OK\n");
            0
        }
        "release" => match release_local(ctx) {
            Ok(()) => {
                ca_core::audit::log(
                    &ctx.paths,
                    &ctx.out,
                    0,
                    &["ha".to_owned(), "release".to_owned()],
                    None,
                );
                ctx.out.stdout("OK\n");
                0
            }
            Err(msg) => reply_err(ctx, &msg, 1),
        },
        "sync" => {
            let seq = argv.get(2).copied().unwrap_or("");
            let want = argv.get(3).copied().unwrap_or("");
            match recv_sync(ctx, epoch, seq, want) {
                Ok(n) => {
                    ctx.out.stdout(&format!("HA|files|{n}\n"));
                    ctx.out.stdout("OK\n");
                    0
                }
                Err((msg, code)) => reply_err(ctx, &msg, code),
            }
        }
        _ => unreachable!(),
    }
}

/// `hostname 2>/dev/null || echo unknown`
pub(super) fn hostname() -> String {
    let n = rustix::system::uname()
        .nodename()
        .to_string_lossy()
        .into_owned();
    if n.is_empty() {
        "unknown".to_owned()
    } else {
        n
    }
}

/// `: "${CA_HA_AUTHKEYS:=/root/.ssh/authorized_keys}"`
fn authkeys_path() -> PathBuf {
    std::env::var("CA_HA_AUTHKEYS")
        .ok()
        .filter(|v| !v.is_empty())
        .map_or_else(
            || PathBuf::from("/root/.ssh/authorized_keys"),
            PathBuf::from,
        )
}

/// `_ha_remove_authkey`
fn remove_authkey(path: &Path) {
    let Ok(text) = std::fs::read_to_string(path) else {
        return;
    };
    let filtered: String = text
        .lines()
        .filter(|l| !l.ends_with(" ca-ha-primary"))
        .map(|l| format!("{l}\n"))
        .collect();
    let Ok(tmp) = ca_core::store::stage(path, ".ha-authkeys.", filtered.as_bytes()) else {
        return;
    };
    let mode = std::fs::metadata(path)
        .map(|m| {
            use std::os::unix::fs::PermissionsExt;
            m.permissions().mode() & 0o7777
        })
        .unwrap_or(0o600);
    let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode));
    let _ = std::fs::rename(&tmp, path);
}

use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};

fn perms(mode: u32) -> std::fs::Permissions {
    std::fs::Permissions::from_mode(mode)
}

fn remove_dir_all_ok(p: &Path) -> std::io::Result<()> {
    match std::fs::remove_dir_all(p) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// A payload's file-kind entry, written exactly as `install -m 600 ... &&
/// mv -f ...` would (ca.conf gets its own mode and owner afterward).
fn apply_file(paths: &Paths, logical: &str, data: &[u8], dest: &Path) -> std::io::Result<()> {
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = ca_core::store::stage(dest, ".ha-new.", data)?;
    std::fs::set_permissions(&tmp, perms(0o600))?;
    std::fs::rename(&tmp, dest).inspect_err(|_| {
        let _ = std::fs::remove_file(&tmp);
    })?;
    if logical == "ca.conf" {
        let _ = std::fs::set_permissions(dest, perms(0o640));
        if ca_core::store::is_root()
            && paths.layout == ca_core::paths::Layout::Fhs
            && let Some((_, gid)) = ca_core::audit::account(&paths.ca_user)
        {
            ca_core::store::chown_ids(dest, 0, gid);
        }
    } else {
        ha::own(paths, dest);
    }
    Ok(())
}

/// A payload's dir-kind entry: a full replace (`cp -a` of the tar's own tree,
/// so every file's mode travels with it), but this host's own `ha_*` files —
/// its HA link key, never part of a payload — survive it.
fn apply_dir(logical: &str, tree: &Tree, dest: &Path) -> std::io::Result<()> {
    let staged = PathBuf::from(format!("{}.ha-new", dest.display()));
    remove_dir_all_ok(&staged)?;
    std::fs::DirBuilder::new().mode(0o700).create(&staged)?;
    let prefix = format!("{logical}/");
    for (k, e) in tree {
        if k == logical || !k.starts_with(&prefix) {
            continue;
        }
        let rel = &k[prefix.len()..];
        let target = staged.join(rel);
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)?;
        }
        if e.dir {
            if !target.is_dir() {
                std::fs::DirBuilder::new().mode(0o700).create(&target)?;
            }
        } else {
            std::fs::write(&target, &e.data)?;
        }
        std::fs::set_permissions(&target, perms(e.mode))?;
    }
    if let Ok(rd) = std::fs::read_dir(dest) {
        for e in rd.flatten() {
            if e.file_name().to_string_lossy().starts_with("ha_") {
                let _ = super::backup::copy_tree(&e.path(), &staged.join(e.file_name()));
            }
        }
    }
    std::fs::set_permissions(&staged, perms(0o700))?;
    let old = PathBuf::from(format!("{}.ha-old", dest.display()));
    remove_dir_all_ok(&old)?;
    if dest.is_dir() {
        std::fs::rename(dest, &old)?;
    }
    std::fs::rename(&staged, dest)?;
    remove_dir_all_ok(&old)?;
    Ok(())
}

fn tree_has(tree: &Tree, logical: &str) -> bool {
    let prefix = format!("{logical}/");
    tree.contains_key(logical) || tree.keys().any(|k| k.starts_with(&prefix))
}

/// `_ha_recv_sync <epoch> <seq> <want-sha256>`: validate, then replace file
/// by file; the standby is left exactly as it was if anything fails. `Err`
/// carries the message and exit code `ha_reply_err` would use (default 1).
fn recv_sync(ctx: &Ctx, epoch: i64, seq: &str, want: &str) -> Result<usize, (String, u8)> {
    let bad = |m: &str| (m.to_owned(), 1);
    if !(want.len() == 64 && want.bytes().all(|b| b.is_ascii_hexdigit())) {
        return Err(("sync needs the payload's sha256".into(), 64));
    }
    if seq.is_empty() || seq.len() > 12 || !seq.bytes().all(|b| b.is_ascii_digit()) {
        return Err(("bad sequence".into(), 64));
    }
    // "head -c 67108864": 64 MiB is far more than any CA state
    let payload = read_stdin_capped(64 << 20);
    let got = ca_pki::keys::sha256_hex(&payload).to_ascii_lowercase();
    if got != want {
        return Err(bad("payload does not match its sha256 (truncated?)"));
    }
    let gz = archive::gunzip(&payload, 512 << 20)
        .map_err(|_| bad("payload is not a tar.gz").0)
        .map_err(|m| (m, 1))?;
    validate_payload_names(&gz)?;
    let tree = archive::untar(&gz, archive::Limits::default())
        .map_err(|_| bad("payload is not a tar.gz"))?;

    let Some(reg) = tree.get("registry.json") else {
        return Err(bad("payload has no registry"));
    };
    let reg_doc = json::parse(&String::from_utf8_lossy(&reg.data));
    let schema_2 = reg_doc
        .as_ref()
        .is_some_and(|d| get(d, "schema").is_some_and(|s| json::eq(s, &json!(2))));
    if !schema_2 {
        return Err(bad(&format!(
            "payload registry is not schema 2 (versions differ? this host: {VERSION})"
        )));
    }
    if let Some(st) = tree.get("state.json") {
        let parsed = json::parse(&String::from_utf8_lossy(&st.data));
        if !parsed.as_ref().is_some_and(Value::is_object) {
            return Err(bad("payload state is not valid JSON"));
        }
    }
    if let Some(cc) = tree.get("ca.conf")
        && !ca_core::conf::parses(&String::from_utf8_lossy(&cc.data))
    {
        return Err(bad("payload ca.conf does not parse"));
    }
    let payload_epoch = reg_doc
        .as_ref()
        .and_then(|d| get(d, "epoch"))
        .and_then(Value::as_i64)
        .unwrap_or(1);
    let local_epoch = tostring(&ha::registry_epoch(&ctx.paths))
        .parse::<i64>()
        .unwrap_or(0);
    if payload_epoch < local_epoch {
        return Err((
            "fenced: the payload carries an older epoch than this standby's".into(),
            3,
        ));
    }

    // the ledger: a standby never replaces its own with one that is behind it, that does not
    // verify, or that is another chain with no restart marked; and a payload with no ledger at all
    // (a primary that is older than this standby) must not take the standby's away
    let local_ledger = std::fs::read(ca_pki::ledger::ledger_path(&ctx.paths)).ok();
    let local_id = std::fs::read(ca_pki::ledger::id_path(&ctx.paths)).ok();
    let has_ledger = tree.contains_key("pki/ledger.jsonl");
    if let Some(e) = tree.get("pki/ledger.jsonl") {
        match ca_pki::ledger::accept_payload(&ctx.paths, &e.data) {
            Ok(ca_pki::ledger::Verdict::Apply) => {}
            Ok(ca_pki::ledger::Verdict::ApplyKeepingOld) => {
                let _ = ca_pki::ledger::put_aside_for_standby(&ctx.paths);
            }
            Err(m) => return Err((m, 3)),
        }
    }
    let mut n = 0usize;
    for m in ha::manifest(&ctx.paths) {
        if m.dir {
            if !tree_has(&tree, m.logical) {
                continue;
            }
            apply_dir(m.logical, &tree, &m.path)
                .map_err(|_| (format!("cannot write {}", m.path.display()), 1))?;
            // `ca ha recv` runs as root: what it lays down must belong to the `ca` user, or a
            // promoted standby cannot read the CA key or its node keys (lib/ha.sh `_ha_own_tree`)
            ha::own_tree(&ctx.paths, &m.path);
        } else {
            let Some(e) = tree.get(m.logical) else {
                continue;
            };
            apply_file(&ctx.paths, m.logical, &e.data, &m.path)
                .map_err(|_| (format!("cannot write {}", m.path.display()), 1))?;
        }
        n += 1;
    }
    if !has_ledger {
        for (bytes, dest) in [
            (local_ledger, ca_pki::ledger::ledger_path(&ctx.paths)),
            (local_id, ca_pki::ledger::id_path(&ctx.paths)),
        ] {
            if let Some(b) = bytes {
                let _ = apply_file(&ctx.paths, "", &b, &dest);
            }
        }
    }
    // a ledger this host kept from an earlier role: say once what it holds that the primary's lacks
    if let Some((file, revs, certs)) = ca_pki::ledger::report_replaced(&ctx.paths) {
        ctx.out.warn(&format!(
            "The ledger kept as {file} holds {revs} revocation(s) and {certs} certificate(s) the primary's does not. Copy it to the primary and run there: sudo ca ledger salvage --file <path>"
        ));
        ca_core::audit::log(
            &ctx.paths,
            &ctx.out,
            0,
            &["ha".to_owned(), "sync".to_owned(), "kept-ledger".to_owned()],
            Some(json!({"file": file, "revocations": revs, "certs": certs})),
        );
    }
    let seq_n = seq.parse().unwrap_or(0);
    ha::write_heartbeat(
        &ctx.paths,
        epoch,
        seq_n,
        want,
        i64::try_from(n).unwrap_or(0),
    );
    Ok(n)
}

/// `head -c <max>` of stdin.
fn read_stdin_capped(max: usize) -> Vec<u8> {
    use std::io::Read as _;
    let mut buf = Vec::new();
    let _ = std::io::stdin().take(max as u64).read_to_end(&mut buf);
    buf
}

/// The two checks `_ha_recv_sync` makes on the names before trusting
/// [`archive::untar`] with them: every entry a regular file or directory,
/// and under the fixed set of names ([`ha::allowed_entry`]).
fn validate_payload_names(gz: &[u8]) -> Result<(), (String, u8)> {
    let entries = archive::list(gz).map_err(|_| ("payload is not a tar.gz".to_owned(), 1))?;
    if entries.iter().any(|(_, k)| !matches!(k, b'0' | 0 | b'5')) {
        return Err((
            "payload holds something other than files and directories".into(),
            1,
        ));
    }
    for (raw, _) in &entries {
        let line = raw.strip_prefix("./").unwrap_or(raw);
        if line.is_empty() || line == "." {
            continue;
        }
        if line.contains("..") || !ha::allowed_entry(line.trim_end_matches('/')) {
            return Err((format!("payload holds an unexpected entry: {line}"), 1));
        }
    }
    Ok(())
}

// ── adopt (standby, root; called by the primary over the bootstrap login) ──

fn read_stdin_line() -> Option<Secret> {
    use std::io::Read as _;
    let mut buf = Zeroizing::new(Vec::new());
    let _ = std::io::stdin().take(1 << 20).read_to_end(&mut buf);
    secret::first_line(&buf)
}

/// `^ssh-ed25519\ [A-Za-z0-9+/=]+(\ [A-Za-z0-9._@:-]+)?$`
fn valid_ha_pubkey(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("ssh-ed25519 ") else {
        return false;
    };
    let (key, comment) = rest
        .split_once(' ')
        .map_or((rest, None), |(k, c)| (k, Some(c)));
    if key.is_empty()
        || !key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
    {
        return false;
    }
    match comment {
        None => true,
        Some(c) => {
            !c.is_empty()
                && c.bytes().all(|b| {
                    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'@' | b':' | b'-')
                })
        }
    }
}

/// `ha_adopt`
pub(super) fn adopt(ctx: &mut Ctx, p: &Parsed) -> Result<u8, Fail> {
    let pubkey = p.get("PUBKEY").to_owned();
    let paddr = p.get("PADDR").to_owned();
    let pport: i64 = p.get("PPORT").parse().unwrap_or(22);
    let force = flag(p, "FORCE");

    if !valid_ha_pubkey(&pubkey) {
        return Err(die(
            exit::USAGE,
            "--pubkey must be an ssh-ed25519 public key",
        ));
    }
    if !ca_core::valid::host(&paddr) {
        return Err(die(exit::USAGE, "--primary-addr is not an address"));
    }
    let Some(pass) = read_stdin_line().filter(|s| !s.is_empty()) else {
        return Err(die(exit::USAGE, "The CA passphrase must arrive on stdin"));
    };

    let mut initialised = std::fs::read_to_string(&ctx.paths.conf)
        .is_ok_and(|t| t.lines().any(|l| l.starts_with("CA_CERT=")));
    if ha::role(&ctx.paths) == "standby" || ha::released(&ctx.paths) {
        initialised = false; // re-adopting a standby is fine, and so is a released one (its keys are gone)
    }
    if initialised && !force {
        return Err(die(
            exit::PRECOND,
            format!(
                "This host already holds a CA ({}). Adopting it would overwrite that — run the enrollment again with --force to back it up first",
                ctx.paths.conf.display()
            ),
        ));
    }
    let now_dt = Utc::from_unix(now());
    let ts = format!(
        "{}T{}Z",
        now_dt.ymd_compact(),
        now_dt.iso().get(11..19).unwrap_or("").replace(':', "")
    );
    // a standby signs no exports, and the copy below must not keep the key either. Should this host be
    // promoted again, readers get a new key and start over
    super::export::forget(&ctx.paths);
    super::link::forget_all(ctx);
    if initialised {
        let data_aside = PathBuf::from(format!("{}.pre-adopt-{ts}", ctx.paths.data_dir.display()));
        let config_aside =
            PathBuf::from(format!("{}.pre-adopt-{ts}", ctx.paths.config_dir.display()));
        let _ = super::backup::copy_tree(&ctx.paths.data_dir, &data_aside);
        let _ = super::backup::copy_tree(&ctx.paths.config_dir, &config_aside);
        ctx.out.warn(&format!(
            "The existing CA was copied to {} and {}",
            data_aside.display(),
            config_aside.display()
        ));
    }

    for d in [
        &ctx.paths.config_dir,
        &ctx.paths.data_dir,
        &ctx.paths.run_dir,
        &ctx.paths.ha_dir,
    ] {
        super::init::mkdir_p(d).map_err(|e| super::init::io_fail(d, &e))?;
    }
    super::init::chmod(&ctx.paths.data_dir, 0o700);
    ha::clear_role(&ctx.paths);
    ha::set_role(
        &ctx.paths,
        "standby",
        &json!({"primary_host": paddr, "primary_port": pport}),
    );
    // A standby holds a replica of the ledger and writes none: its head goes, and a ledger it finds
    // is kept. Lines an old primary wrote that never reached the new one are certificates that may
    // still be in use, revocations among them.
    match ca_pki::ledger::put_aside_for_standby(&ctx.paths) {
        Ok(Some(r)) => ctx.out.warn(&format!(
            "The ledger found on this host was kept as {}/{}: {} record(s), the last #{}, {} of them revocation(s). Whatever it holds that the primary's ledger does not is a certificate that may still be in use",
            ca_pki::ledger::archive_dir(&ctx.paths).display(),
            r.file,
            r.records,
            r.last_seq,
            r.revocations
        )),
        Ok(None) => {}
        Err(e) => {
            return Err(die(
                exit::FAIL,
                format!("Could not put the ledger found here aside: {e}"),
            ));
        }
    }

    // how THIS host keeps the passphrase (never replicated)
    let systemd = ctx.paths.layout == ca_core::paths::Layout::Fhs && super::init::has_systemd();
    let store = if systemd && secret::have("systemd-creds") {
        "systemd-creds"
    } else {
        "file"
    };
    let mut local_conf =
        format!("# ca.local.conf — written by ca ha adopt {ts}; host-specific, never replicated\n");
    if store == "systemd-creds" {
        let cdir = ctx.paths.credstore.parent().unwrap_or(Path::new("/"));
        super::init::mkdir_p(cdir).map_err(|e| super::init::io_fail(cdir, &e))?;
        super::init::chmod(cdir, 0o700);
        if !secret::creds_encrypt(&pass, &ctx.paths.credstore) {
            return Err(die(exit::FAIL, "systemd-creds encrypt failed"));
        }
        super::init::chmod(&ctx.paths.credstore, 0o600);
        super::init::credential_dropin(&ctx.paths.credstore);
        local_conf.push_str("CA_PASS_STORE=\"systemd-creds\"\n");
    } else {
        let secrets = ctx.paths.data_dir.join("secrets");
        super::init::mkdir_p(&secrets).map_err(|e| super::init::io_fail(&secrets, &e))?;
        super::init::chmod(&secrets, 0o700);
        let pf = secrets.join("ca-pass");
        let line = Zeroizing::new(format!("{}\n", pass.as_str()));
        super::init::write_replace(&pf, line.as_bytes(), 0o600)
            .map_err(|e| super::init::io_fail(&pf, &e))?;
        ha::own(&ctx.paths, &secrets);
        ha::own(&ctx.paths, &pf);
        local_conf.push_str(&format!(
            "CA_PASS_STORE=\"file\"\nCA_PASS_FILE=\"{}\"\n",
            pf.display()
        ));
    }
    drop(pass);
    super::init::write_replace(
        &ctx.paths.local_conf,
        local_conf.as_bytes(),
        super::init::umask_mode(0o666),
    )
    .map_err(|e| super::init::io_fail(&ctx.paths.local_conf, &e))?;
    super::init::chmod(&ctx.paths.local_conf, 0o640);
    if ca_core::store::is_root()
        && ctx.paths.layout == ca_core::paths::Layout::Fhs
        && let Some((_, gid)) = ca_core::audit::account(&ctx.paths.ca_user)
    {
        ca_core::store::chown_ids(&ctx.paths.config_dir, 0, gid);
        ca_core::store::chown_ids(&ctx.paths.local_conf, 0, gid);
    }
    ha::own_tree(&ctx.paths, &ctx.paths.data_dir);

    // the primary's key: it may run `ca ha recv` here and nothing else
    let bin = ca_bin_path(&ctx.paths);
    let authkeys = authkeys_path();
    if let Some(d) = authkeys.parent() {
        let _ = super::init::mkdir_p(d);
        super::init::chmod(d, 0o700);
    }
    if !authkeys.is_file() {
        let _ = super::init::write_new(&authkeys, b"", 0o600);
    }
    super::init::chmod(&authkeys, 0o600);
    remove_authkey(&authkeys);
    let trimmed = pubkey
        .find(" ca-ha")
        .map_or(pubkey.as_str(), |i| &pubkey[..i]);
    let line = format!(
        "command=\"{} ha recv\",restrict {trimmed} ca-ha-primary\n",
        bin.display()
    );
    if let Ok(mut f) = std::fs::OpenOptions::new().append(true).open(&authkeys) {
        use std::io::Write as _;
        let _ = f.write_all(line.as_bytes());
    }

    if systemd {
        let _ = std::process::Command::new("systemctl")
            .arg("daemon-reload")
            .status();
        let ok = std::process::Command::new("systemctl")
            .args(["enable", "--now", "ca-ha.timer", "ca-renew.timer"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if !ok {
            ctx.out
                .warn("Could not enable ca-ha.timer / ca-renew.timer");
        }
    }
    ctx.out
        .stdout(&format!("ADOPTED|{VERSION}|passphrase in {store}\n"));
    Ok(exit::OK)
}

/// `local bin=/usr/bin/ca; [[ -x "$bin" ]] || bin="$CA_CODE_DIR/ca"`
fn ca_bin_path(paths: &Paths) -> PathBuf {
    let p = Path::new("/usr/bin/ca");
    if rustix::fs::access(p, rustix::fs::Access::EXEC_OK).is_ok() {
        p.to_path_buf()
    } else {
        paths.code_dir.join("ca")
    }
}

#[cfg(test)]
mod tests {
    use super::version_check_failure;

    const OLD_QUESTION: &str = "Could not run 'ca version' on h — is ca installed there (and the bootstrap login a root one)?";

    #[test]
    fn a_closed_connection_is_not_a_missing_ca() {
        let m = version_check_failure("h", 255, "Connection closed by 10.0.0.9 port 22");
        assert!(
            m.starts_with(
                "Could not connect or log in to h: Connection closed by 10.0.0.9 port 22."
            ),
            "{m}"
        );
        assert!(m.contains("may be refusing this address"), "{m}");
        assert!(m.contains("restart sshd on the standby"), "{m}");
        assert!(!m.contains("installed"), "{m}");
    }

    #[test]
    fn other_ssh_failures_say_what_ssh_said() {
        assert_eq!(
            version_check_failure(
                "h",
                255,
                "ssh: connect to host h port 22: Connection refused"
            ),
            "Could not connect or log in to h: ssh: connect to host h port 22: Connection refused."
        );
        assert_eq!(
            version_check_failure("h", 255, "root@h: Permission denied (publickey,password)."),
            "Could not connect or log in to h: root@h: Permission denied (publickey,password). Check the bootstrap user and its identity or password."
        );
        // a host key problem is not hinted at
        let m = version_check_failure("h", 255, "Host key verification failed.");
        assert_eq!(
            m,
            "Could not connect or log in to h: Host key verification failed."
        );
    }

    #[test]
    fn ssh_that_gives_no_reason_still_gives_a_sentence() {
        assert_eq!(
            version_check_failure("h", 255, ""),
            "Could not connect or log in to h."
        );
    }

    #[test]
    fn a_remote_command_that_failed_keeps_the_question_about_ca() {
        // not found, not executable, a failure of ca itself, and the command timeout: ssh got in
        for code in [1, 124, 126, 127] {
            let m = version_check_failure("h", code, "bash: ca: command not found");
            assert_eq!(m, format!("{OLD_QUESTION} bash: ca: command not found"));
        }
    }
}
