//! `ca doctor [--offline] [--strict]` (commands/doctor.sh): a read-only health
//! check of the whole setup, grouped by section. Each check is ok, warn, fail
//! or info, and every warn/fail says what to do. Exit 1 if anything failed
//! (`--strict`: also on warnings), so it works as a monitoring probe.
//!
//! One deliberate difference: the Tools section. 1.2.x checks for bash, jq,
//! ssh, openssl, step and friends; 2.0 needs none of them.

use ca_core::render::Mark;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use ca_core::conf::Config;
use ca_core::ha;
use ca_core::json::{self, Value, get, json, tostring, truthy};
use ca_core::paths::Layout;
use ca_core::registry::Registry;
use ca_core::state::State;
use ca_core::time::{now, parse_iso};
use ca_core::{Fail, VERSION, exit};
use ca_pki::x509::Cert;

use super::{classify, flag, live, nodeops, print_json, templates};
use crate::Ctx;
use crate::remote::{self, Link, agent_raw, hello_json};
use crate::spec::Parsed;

/// The checks so far, in order.
#[derive(Default)]
struct Checks(Vec<Value>);

impl Checks {
    /// `_dr <section> <ok|warn|fail|info> <id> <message> [hint]`
    fn add(&mut self, section: &str, status: &str, id: &str, msg: &str, hint: &str) {
        let hint = if hint.is_empty() {
            Value::Null
        } else {
            Value::from(hint)
        };
        self.0
            .push(json!({"section": section, "status": status, "id": id,
                           "message": msg, "hint": hint}));
    }
}

fn is_file(p: &str) -> bool {
    !p.is_empty() && Path::new(p).is_file()
}

/// `stat -c %a`
fn mode_of(p: &Path) -> Option<String> {
    std::fs::metadata(p)
        .ok()
        .map(|m| format!("{:o}", m.permissions().mode() & 0o7777))
}

/// `_dr_days <cert-file>`: days until it expires (negative if past).
fn days_left(file: &str) -> Option<i64> {
    let text = std::fs::read(file).ok()?;
    let cert = Cert::first_pem(&String::from_utf8_lossy(&text))?;
    Some((cert.not_after() - now()) / 86400)
}

/// `cmd_doctor`
pub(super) fn doctor(ctx: &mut Ctx, p: &Parsed) -> Result<u8, Fail> {
    let offline = flag(p, "OFFLINE");
    let mut c = Checks::default();
    tools(&mut c);
    let conf = config(ctx, &mut c);
    let config_ok = conf.is_some();
    let conf = conf.unwrap_or_else(Config::from_env);
    let registry_ok = ctx.paths.registry.is_file();
    if config_ok {
        pki(ctx, &conf, &mut c);
    }
    if registry_ok {
        registry_state(ctx, &mut c);
    }
    if registry_ok && config_ok {
        if offline {
            c.add("Nodes", "info", "nodes", "skipped (--offline)", "");
        } else {
            nodes(ctx, &mut c);
        }
    }
    scheduling(ctx, &conf, &mut c);
    ha_checks(ctx, &conf, offline, &mut c);
    host(ctx, &mut c);
    if config_ok {
        notifications(ctx, &conf, &mut c);
    }

    let count = |s: &str| {
        c.0.iter()
            .filter(|x| get(x, "status").and_then(Value::as_str) == Some(s))
            .count()
    };
    let (n_ok, warns, fails, infos) = (count("ok"), count("warn"), count("fail"), count("info"));
    let summary = json!({"ok": n_ok, "warn": warns, "fail": fails, "info": infos});
    if ctx.out.json {
        print_json(
            ctx,
            &json!({"ok": fails == 0, "summary": summary, "checks": c.0}),
        );
    } else {
        print(ctx, &c.0);
        let notes = if infos > 0 {
            format!(", {infos} note(s)")
        } else {
            String::new()
        };
        ctx.out.say(&format!(
            "  {n_ok} ok, {warns} warning(s), {fails} failed{notes}"
        ));
        ctx.out.say("");
    }
    if fails > 0 || (flag(p, "STRICT") && warns > 0) {
        return Ok(exit::FAIL);
    }
    Ok(exit::OK)
}

/// One check as a line: its mark, then its message. A message can carry the internal `[✗] ` or
/// `[!] ` prefix of an agent's note; it is dropped here, so the line has one mark. (`--json` keeps
/// the message as it is.)
pub(super) fn check_line(o: &ca_core::out::Out, status: &str, message: &str) -> String {
    let msg = message.replace("[✗] ", "").replace("[!] ", "");
    let mark = match status {
        "ok" => o.mark(Mark::Success),
        "warn" => o.mark(Mark::Warning),
        "fail" => o.mark(Mark::Error),
        _ => o.mark(Mark::Progress),
    };
    format!("    {mark} {msg}")
}

fn print(ctx: &Ctx, checks: &[Value]) {
    let o = &ctx.out;
    o.say("");
    let mut prev = String::new();
    for x in checks {
        // (each field went through @tsv and back with `read -r`)
        let f = |k: &str| json::tsv(get(x, k).unwrap_or(&Value::Null));
        let section = f("section");
        if section != prev {
            o.say(&format!("  {}{section}{}", o.bold(), o.reset()));
            prev = section;
        }
        o.say(&check_line(o, &f("status"), &f("message")));
        let hint = f("hint");
        if !hint.is_empty() && hint != "null" {
            o.say(&format!("        → {hint}"));
        }
    }
    o.say("");
}

// ── Tools ───────────────────────────────────────────────────────────────────

fn tools(c: &mut Checks) {
    c.add(
        "Tools",
        "ok",
        "binary",
        &format!("ca {VERSION}: one static binary — no jq, ssh, openssl or step needed"),
        "",
    );
}

// ── Config ──────────────────────────────────────────────────────────────────

fn config(ctx: &Ctx, c: &mut Checks) -> Option<Config> {
    let path = ctx.paths.conf.display().to_string();
    if !ctx.paths.conf.is_file() {
        c.add(
            "Config",
            "fail",
            "conf",
            &format!("no CA config at {path}"),
            "create the CA: sudo ca init --name <name>",
        );
        return None;
    }
    let warnings = std::cell::RefCell::new(Vec::new());
    let conf = match Config::load(&ctx.paths, &|w| warnings.borrow_mut().push(w.to_owned())) {
        Ok(conf) => conf,
        Err(f) => {
            c.add(
                "Config",
                "fail",
                "conf",
                &format!("{path} does not parse: [✗] {}", f.msg),
                "",
            );
            return None;
        }
    };
    for w in warnings.into_inner() {
        ctx.out.warn(&w);
    }
    let layout = ctx.paths.layout;
    c.add(
        "Config",
        "ok",
        "conf",
        &format!("{path} ({} layout)", layout.as_str()),
        "",
    );
    if let Some(m) = mode_of(&ctx.paths.conf)
        && !m.ends_with('0')
    {
        c.add(
            "Config",
            "warn",
            "conf_mode",
            &format!("{path} is readable by everyone (mode {m})"),
            &format!("chmod 640 {path}"),
        );
    }
    if layout == Layout::Fhs {
        let data = ctx.paths.data_dir.display().to_string();
        match mode_of(&ctx.paths.data_dir) {
            Some(m) if m == "700" => c.add(
                "Config",
                "ok",
                "data_dir",
                &format!("{data} is private (mode 700)"),
                "",
            ),
            Some(m) => c.add(
                "Config",
                "warn",
                "data_dir",
                &format!("{data} has mode {m} — it holds the CA keys"),
                &format!("chmod 700 {data}"),
            ),
            None => {}
        }
    }
    if layout == Layout::Legacy {
        c.add(
            "Config",
            "warn",
            "layout",
            "legacy /opt/ca layout",
            "sudo ca migrate --layout",
        );
    }
    Some(conf)
}

// ── PKI ─────────────────────────────────────────────────────────────────────

fn pki(ctx: &Ctx, conf: &Config, c: &mut Checks) {
    for (name, file) in [
        ("root", conf.get("CA_CERT")),
        ("intermediate", conf.get("CA_INTERMEDIATE_CERT")),
    ] {
        if file.is_empty() {
            continue;
        }
        let id = format!("{name}_cert");
        if !Path::new(file).is_file() {
            c.add(
                "PKI",
                "fail",
                &id,
                &format!("{name} certificate missing: {file}"),
                "",
            );
            continue;
        }
        match days_left(file) {
            None => c.add(
                "PKI",
                "fail",
                &id,
                &format!("{name} certificate unreadable: {file}"),
                "",
            ),
            Some(d) if d < 30 => c.add(
                "PKI",
                "fail",
                &id,
                &format!("{name} CA expires in {d} day(s)"),
                &format!("issue a new {name} CA before it expires — every cert chains to it"),
            ),
            Some(d) if d < 180 => c.add(
                "PKI",
                "warn",
                &id,
                &format!("{name} CA expires in {d} days"),
                "plan the CA rotation",
            ),
            Some(d) => c.add(
                "PKI",
                "ok",
                &id,
                &format!("{name} CA valid for {d} days"),
                "",
            ),
        }
    }
    let chain = conf.get("CA_CHAIN");
    if is_file(chain) {
        let text = std::fs::read(chain).unwrap_or_default();
        let n = String::from_utf8_lossy(&text)
            .lines()
            .filter(|l| l.contains("BEGIN CERTIFICATE"))
            .count();
        c.add(
            "PKI",
            "ok",
            "trust",
            &format!("trust bundle {chain} ({n} certificate(s))"),
            "",
        );
    } else {
        c.add(
            "PKI",
            "fail",
            "trust",
            &format!("trust bundle missing: {chain}"),
            "",
        );
    }

    let inter = conf.get("CA_INTERMEDIATE_CERT");
    let key_enc = conf.get("CA_KEY_ENC");
    if inter.is_empty() {
        c.add(
            "PKI",
            "warn",
            "signing",
            "certs are signed with the root key",
            "sudo ca pki use-intermediate",
        );
    } else {
        c.add(
            "PKI",
            "ok",
            "signing",
            "certs are signed by the intermediate CA",
            "",
        );
        if is_file(key_enc) {
            c.add(
                "PKI",
                "warn",
                "root_key",
                &format!("the root key is still on this host ({key_enc})"),
                "sudo ca pki root export --output <offline media> --remove",
            );
        } else {
            c.add(
                "PKI",
                "ok",
                "root_key",
                "the root key is not on this host",
                "",
            );
        }
    }

    let store = match conf.get("CA_PASS_STORE") {
        "" => "file",
        s => s,
    };
    if store == "systemd-creds" {
        let tpm = std::process::Command::new("systemd-creds")
            .arg("has-tpm2")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        let how = if tpm { "TPM available" } else { "host key" };
        c.add(
            "PKI",
            "ok",
            "passphrase",
            &format!("passphrase sealed with systemd-creds ({how})"),
            "",
        );
    } else {
        let file = match conf.get("CA_PASS_FILE") {
            "" => "unset",
            f => f,
        };
        c.add(
            "PKI",
            "warn",
            "passphrase",
            &format!("passphrase kept in a plain file ({file}), not sealed"),
            "re-seal it with systemd-creds, or accept the risk for this host",
        );
    }

    // does the signing key decrypt, and does it belong to the signing cert?
    let muted = ctx.out.muted();
    let Some(pass) =
        ca_core::secret::ca_passphrase(&ctx.paths, conf, &muted).filter(|p| !p.is_empty())
    else {
        c.add(
            "PKI",
            "info",
            "signing_key",
            "signing key not tested (passphrase not available to this user — run: sudo ca doctor)",
            "",
        );
        return;
    };
    let (key, cert) = if inter.is_empty() {
        ("", conf.get("CA_CERT"))
    } else {
        (conf.get("CA_INTERMEDIATE_KEY"), inter)
    };
    let broken = "renewals will fail until this is fixed";
    if is_file(key) {
        let data = zeroize::Zeroizing::new(std::fs::read(key).unwrap_or_default());
        let cert_text = std::fs::read(cert).unwrap_or_default();
        let matches = ca_pki::keys::load_file_bytes(&data, pass.as_bytes())
            .ok()
            .is_some_and(|k| {
                ca_pki::issue::Issuer::new(&String::from_utf8_lossy(&cert_text), k).is_ok()
            });
        if matches {
            c.add(
                "PKI",
                "ok",
                "signing_key",
                "the signing key decrypts and matches its certificate",
                "",
            );
        } else {
            c.add(
                "PKI",
                "fail",
                "signing_key",
                &format!(
                    "the signing key does not decrypt with the passphrase, or does not match {cert}"
                ),
                broken,
            );
        }
    } else if key.is_empty() && is_file(key_enc) {
        let data = zeroize::Zeroizing::new(std::fs::read(key_enc).unwrap_or_default());
        let ok = ca_pki::keys::openssl_dec(&data, pass.as_bytes()).is_ok_and(|plain| {
            plain
                .get(..plain.len().min(20))
                .is_some_and(|h| h.windows(5).any(|w| w == b"BEGIN"))
        });
        if ok {
            c.add(
                "PKI",
                "ok",
                "signing_key",
                "the root key decrypts with the passphrase",
                "",
            );
        } else {
            c.add(
                "PKI",
                "fail",
                "signing_key",
                "the root key does not decrypt with the passphrase",
                broken,
            );
        }
    } else {
        c.add(
            "PKI",
            "fail",
            "signing_key",
            "no signing key found",
            &format!(
                "check CA_INTERMEDIATE_KEY / CA_KEY_ENC in {}",
                ctx.paths.conf.display()
            ),
        );
    }
}

// ── Registry and state ──────────────────────────────────────────────────────

/// Everything in a registry list (`.<key>[]?`).
fn list<'a>(doc: &'a Value, key: &str) -> &'a [Value] {
    get(doc, key)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

fn registry_state(ctx: &Ctx, c: &mut Checks) {
    let rpath = ctx.paths.registry.display().to_string();
    let Some(doc) = std::fs::read(&ctx.paths.registry)
        .ok()
        .and_then(|b| json::parse(&String::from_utf8_lossy(&b)))
        .filter(Value::is_object)
    else {
        c.add(
            "Registry",
            "fail",
            "registry",
            &format!("{rpath} is not valid JSON"),
            &format!("restore: {rpath}.bak"),
        );
        return;
    };
    let schema = match get(&doc, "schema") {
        Some(s) if truthy(Some(s)) => tostring(s),
        _ => "1".into(),
    };
    if schema != "2" {
        c.add(
            "Registry",
            "warn",
            "schema",
            &format!("registry schema is {schema}"),
            "any ca command upgrades it, or: sudo ca migrate --registry",
        );
        return;
    }
    let reg = Registry { doc };
    let all = reg.all_certs();
    let n_nodes = match get(&reg.doc, "nodes") {
        Some(Value::Array(a)) => a.len().to_string(),
        Some(Value::Object(o)) => o.len().to_string(),
        _ => "0".into(),
    };
    c.add(
        "Registry",
        "ok",
        "schema",
        &format!(
            "registry schema 2: {n_nodes} node(s), {} route(s), {} cert(s)",
            list(&reg.doc, "routes").len(),
            all.len()
        ),
        "",
    );

    // (jq: a missing name is null, and null == null)
    let enrolled = |name: Option<&Value>| {
        let want = name.unwrap_or(&Value::Null);
        list(&reg.doc, "nodes")
            .iter()
            .any(|n| get(n, "name").unwrap_or(&Value::Null) == want)
    };
    let mut problems: Vec<String> = Vec::new();
    for r in list(&reg.doc, "routes") {
        for k in ["outreach_node", "app_node"] {
            if !enrolled(get(r, k)) {
                problems.push(format!(
                    "route {}: {} node {} is not enrolled",
                    tostring(get(r, "name").unwrap_or(&Value::Null)),
                    k.replacen("_node", "", 1),
                    tostring(get(r, k).unwrap_or(&Value::Null))
                ));
            }
        }
    }
    for x in list(&reg.doc, "certs") {
        if !enrolled(get(x, "node")) {
            problems.push(format!(
                "cert {}: node {} is not enrolled",
                tostring(get(x, "id").unwrap_or(&Value::Null)),
                tostring(get(x, "node").unwrap_or(&Value::Null))
            ));
        }
    }
    let tpl = templates(ctx);
    let mut profiles: Vec<String> = all
        .iter()
        .map(|x| tostring(get(x, "profile").unwrap_or(&Value::Null)))
        .collect();
    profiles.sort();
    profiles.dedup();
    let bad: String = profiles
        .iter()
        .filter(|p| !p.is_empty() && tpl.profile(p).is_err())
        .map(|p| format!("{p} "))
        .collect();
    if !bad.is_empty() {
        problems.push(format!("unusable cert profile(s): {bad}"));
    }
    let mut pairs: Vec<(String, String)> = all
        .iter()
        .map(|x| {
            (
                tostring(get(x, "node").unwrap_or(&Value::Null)),
                tostring(get(x, "service").unwrap_or(&Value::Null)),
            )
        })
        .collect();
    pairs.sort_by(|a, b| format!("{}\t{}", a.0, a.1).cmp(&format!("{}\t{}", b.0, b.1)));
    pairs.dedup();
    for (n, s) in pairs {
        let has = list(&reg.doc, "nodes")
            .iter()
            .filter(|x| get(x, "name").and_then(Value::as_str) == Some(n.as_str()))
            .flat_map(|x| list(x, "services"))
            .any(|v| get(v, "name").and_then(Value::as_str) == Some(s.as_str()));
        if !has {
            problems.push(format!("service {s} is not registered on node {n}"));
        }
    }
    if problems.is_empty() {
        c.add(
            "Registry",
            "ok",
            "refs",
            "all routes and certs point at enrolled nodes, registered services and usable profiles",
            "",
        );
    } else {
        for p in problems {
            c.add("Registry", "fail", "refs", &p, "");
        }
    }

    // ── state ──
    let spath = ctx.paths.state_file.display().to_string();
    if !ctx.paths.state_file.is_file() {
        c.add(
            "State",
            "info",
            "state",
            "no state yet — nothing has been renewed",
            "",
        );
    } else {
        let good = std::fs::read(&ctx.paths.state_file)
            .ok()
            .and_then(|b| json::parse(&String::from_utf8_lossy(&b)))
            .is_some_and(|d| get(&d, "schema").is_some_and(|s| json::eq(s, &json!(1))));
        if good {
            c.add("State", "ok", "state", &format!("{spath} readable"), "");
        } else {
            c.add(
                "State",
                "fail",
                "state",
                &format!("{spath} is unreadable"),
                "it only holds history: move it aside and renew again",
            );
        }
    }
    let st = State::load(&ctx.paths);
    let t = now();
    match st.get("last_tick") {
        Value::Null | Value::Bool(false) => {
            c.add("State", "info", "tick", "no renew run recorded yet", "");
        }
        tick => {
            let tick = tostring(&tick);
            let age = (t - parse_iso(&tick).unwrap_or(0)) / 60;
            if age > 360 {
                c.add(
                    "State",
                    "fail",
                    "tick",
                    &format!("no renew run for {age} minutes (last: {tick})"),
                    "the timer is not running: systemctl status ca-renew.timer",
                );
            } else if age > 60 {
                c.add(
                    "State",
                    "warn",
                    "tick",
                    &format!("last renew run {age} minutes ago ({tick})"),
                    "the timer should fire every 15 minutes",
                );
            } else {
                c.add(
                    "State",
                    "ok",
                    "tick",
                    &format!("last renew run {age} minute(s) ago"),
                    "",
                );
            }
        }
    }
    let last_run = st.get("last_run");
    let lr = |k: &str| match get(&last_run, k) {
        Some(v) if truthy(Some(v)) => tostring(v),
        _ => "0".into(),
    };
    let lr_raw = |k: &str| tostring(get(&last_run, k).unwrap_or(&Value::Null));
    if lr("failed") != "0" || lr("halted") != "0" {
        c.add(
            "State",
            "warn",
            "last_run",
            &format!(
                "the last renewal run had {} failure(s) and {} halted",
                lr_raw("failed"),
                lr_raw("halted")
            ),
            "ca status",
        );
    }

    let enabled: Vec<Value> = all
        .into_iter()
        .filter(|x| get(x, "enabled") != Some(&Value::Bool(false)))
        .collect();
    let classified = classify(&enabled, &st, &tpl, t);
    let with = |pred: &dyn Fn(&Value) -> bool| -> Vec<String> {
        classified
            .iter()
            .filter(|x| pred(x))
            .map(|x| tostring(get(x, "id").unwrap_or(&Value::Null)))
            .collect()
    };
    let status_is =
        |s: &'static str| move |x: &Value| get(x, "status").and_then(Value::as_str) == Some(s);
    let never = with(&status_is("never"));
    let expired = with(&status_is("expired"));
    let expiring = with(&status_is("expiring"));
    let failing = with(&|x: &Value| !get(x, "last_error").is_none_or(Value::is_null));
    if classified.is_empty() {
        c.add("Certs", "info", "certs", "no enabled certs", "");
        return;
    }
    if !expired.is_empty() {
        c.add(
            "Certs",
            "fail",
            "expired",
            &format!("{} cert(s) expired: {}", expired.len(), expired.join(", ")),
            "ca renew --due",
        );
    }
    if !expiring.is_empty() {
        c.add(
            "Certs",
            "warn",
            "expiring",
            &format!(
                "{} cert(s) close to expiry and not renewed: {}",
                expiring.len(),
                expiring.join(", ")
            ),
            "ca renew --due; ca status",
        );
    }
    if !failing.is_empty() {
        c.add(
            "Certs",
            "warn",
            "failing",
            &format!(
                "{} cert(s) failing to renew: {}",
                failing.len(),
                failing.join(", ")
            ),
            "ca status",
        );
    }
    if !never.is_empty() {
        c.add(
            "Certs",
            "warn",
            "never",
            &format!("{} cert(s) never issued: {}", never.len(), never.join(", ")),
            "ca renew --due",
        );
    }
    if expired.len() + expiring.len() + failing.len() + never.len() == 0 {
        c.add(
            "Certs",
            "ok",
            "certs",
            &format!("{} cert(s), all current", classified.len()),
            "",
        );
    }
}

// ── Nodes ───────────────────────────────────────────────────────────────────

/// `${why#*: }`
fn after_colon(s: &str) -> &str {
    s.split_once(": ").map_or(s, |(_, rest)| rest)
}

fn nodes(ctx: &Ctx, c: &mut Checks) {
    let Ok(reg) = ca_core::registry::require(&ctx.paths) else {
        return;
    };
    remote::prepare(&ctx.paths);
    let opts = remote::options(&ctx.paths, ca_ssh::client::HostKeys::AcceptNew);
    let epoch = remote::epoch(&reg.doc);
    let release = crate::bundle::release(&ctx.paths).ok();
    let seen = |n: &str, ok: bool, e: &str, skew: Option<i64>| {
        remote::node_seen(&ctx.paths, &ctx.out, n, ok, e, skew);
    };
    for j in reg.nodes() {
        let n = get(j, "name").map(tostring).unwrap_or_default();
        if n.is_empty() || get(j, "name").is_some_and(Value::is_null) {
            continue;
        }
        let ip = get(j, "ip").map(tostring).unwrap_or_default();
        let port = match get(j, "ssh_port") {
            Some(v) if truthy(Some(v)) => tostring(v),
            _ => "22".into(),
        };
        let agent = match get(j, "agent") {
            Some(v) if truthy(Some(v)) => tostring(v),
            _ => "legacy".into(),
        };
        if nodeops::pinned(ctx, &ip, &port).is_empty() {
            c.add(
                "Nodes",
                "warn",
                &format!("{n}.hostkey"),
                &format!("{n}: no pinned host key for {ip}:{port} (pinned on first contact)"),
                &format!("ca node pin {n}"),
            );
        }
        if !remote::tcp_probe(&ip, &port, 3) {
            seen(&n, false, "port not reachable", None);
            c.add(
                "Nodes",
                "fail",
                &format!("{n}.reach"),
                &format!("{n}: {ip}:{port} is not reachable"),
                "check the node, the network and the firewall",
            );
            continue;
        }
        if agent == "legacy" {
            c.add(
                "Nodes",
                "warn",
                &format!("{n}.agent"),
                &format!(
                    "{n}: legacy node (no agent) — broad sudo rules, keys made on the control plane"
                ),
                &format!("ca node upgrade {n}"),
            );
            seen(&n, true, "", None);
            continue;
        }
        let link = Link::node(&n, j, &opts, &epoch);
        let t0 = now();
        let reply = agent_raw(&link, &["hello"], b"");
        link.close();
        if reply.code != 0 {
            let notes: String = reply
                .notes
                .iter()
                .map(|(is_err, m)| format!("{} {m}\n", if *is_err { "[✗]" } else { "[!]" }))
                .collect();
            let why = live::last_nonblank(&notes).to_owned();
            seen(
                &n,
                false,
                if why.is_empty() {
                    "agent did not answer"
                } else {
                    &why
                },
                None,
            );
            if why.contains("fenced") {
                c.add(
                    "Nodes",
                    "fail",
                    &format!("{n}.epoch"),
                    &format!("{n} refuses this control plane: {}", after_colon(&why)),
                    "a newer control plane (epoch) has taken over; this one must not renew",
                );
            } else {
                let paren = if why.is_empty() {
                    String::new()
                } else {
                    format!(" ({why})")
                };
                c.add(
                    "Nodes",
                    "fail",
                    &format!("{n}.reach"),
                    &format!("{n}: the agent did not answer{paren}"),
                    &format!(
                        "ca node pin {n} --reset if the host key changed; check the control plane key in authorized_keys"
                    ),
                );
            }
            continue;
        }
        let t1 = now();
        let hello = hello_json(&reply.stdout);
        let ver = get(&hello, "version").map_or_else(|| "null".to_owned(), tostring);
        let hepoch = get(&hello, "epoch").map_or_else(|| "0".to_owned(), tostring);
        #[allow(clippy::cast_precision_loss, clippy::cast_possible_truncation)]
        let skew = get(&hello, "time")
            .map(tostring)
            .and_then(|s| s.trim().parse::<f64>().ok())
            .filter(|f| f.is_finite())
            .map(|f| (f - (t0 + t1) as f64 / 2.0).round())
            .filter(|f| f.abs() < 1e12)
            .map_or(999_999_999, |f| f as i64);
        seen(&n, true, "", Some(skew));
        c.add(
            "Nodes",
            "ok",
            &format!("{n}.reach"),
            &format!("{n}: agent {ver} answers (epoch {hepoch})"),
            "",
        );
        if let Some(rel) = &release
            && &ver != rel
        {
            c.add(
                "Nodes",
                "info",
                &format!("{n}.version"),
                &format!("{n}: agent {ver}, this control plane ships {rel}"),
                &format!("ca node upgrade {n}"),
            );
        }
        let abs = skew.abs();
        if abs > 300 {
            c.add(
                "Nodes",
                "fail",
                &format!("{n}.clock"),
                &format!("{n}: clock is {skew}s off"),
                "fix time sync on the node — short-lived certs fail on skewed clocks",
            );
        } else if abs > 60 {
            c.add(
                "Nodes",
                "warn",
                &format!("{n}.clock"),
                &format!("{n}: clock is {skew}s off"),
                "check chrony/timesyncd on the node",
            );
        } else {
            c.add(
                "Nodes",
                "ok",
                &format!("{n}.clock"),
                &format!("{n}: clock within {skew}s"),
                "",
            );
        }
        let services = get(&hello, "services").map(tostring).unwrap_or_default();
        let have = format!(",{services},");
        let missing: Vec<String> = list(j, "services")
            .iter()
            .map(|s| match get(s, "template") {
                Some(t) if truthy(Some(t)) => tostring(t),
                _ => tostring(get(s, "name").unwrap_or(&Value::Null)),
            })
            .filter(|t| !t.is_empty() && !have.contains(&format!(",{t},")))
            .collect();
        if !missing.is_empty() {
            c.add(
                "Nodes",
                "warn",
                &format!("{n}.templates"),
                &format!(
                    "{n}: no service template on the node for: {}",
                    missing.join(" ")
                ),
                &format!("add /etc/ca-agent/services/<service>.conf there, or ca node upgrade {n}"),
            );
        }
    }
}

// ── Scheduling ──────────────────────────────────────────────────────────────

/// `systemctl <args...>`'s output, trimmed (empty if it is missing or fails to run).
fn systemctl(args: &[&str]) -> String {
    std::process::Command::new("systemctl")
        .args(args)
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .map(|o| {
            String::from_utf8_lossy(&o.stdout)
                .trim_end_matches('\n')
                .to_owned()
        })
        .unwrap_or_default()
}

/// `command -v <cmd>`
fn on_path(cmd: &str) -> bool {
    std::env::var_os("PATH").is_some_and(|p| {
        std::env::split_paths(&p).any(|d| {
            let f = d.join(cmd);
            f.is_file() && std::fs::metadata(&f).is_ok_and(|m| m.permissions().mode() & 0o111 != 0)
        })
    })
}

fn scheduling(ctx: &Ctx, conf: &Config, c: &mut Checks) {
    let fhs = ctx.paths.layout == Layout::Fhs;
    if Path::new("/run/systemd/system").is_dir() && on_path("systemctl") {
        let en = systemctl(&["is-enabled", "ca-renew.timer"]);
        let act = systemctl(&["is-active", "ca-renew.timer"]);
        if en == "enabled" && act == "active" {
            let next = systemctl(&[
                "show",
                "ca-renew.timer",
                "-p",
                "NextElapseUSecRealtime",
                "--value",
            ]);
            let next = if next.is_empty() {
                "next run unknown".to_owned()
            } else {
                next
            };
            c.add(
                "Scheduling",
                "ok",
                "timer",
                &format!("ca-renew.timer is enabled and active ({next})"),
                "",
            );
        } else {
            // a missing timer is a failure on a real install; a dev/test layout may not have one
            let en = if en.is_empty() { "not installed" } else { &en };
            let act = if act.is_empty() { "inactive" } else { &act };
            c.add(
                "Scheduling",
                if fhs { "fail" } else { "warn" },
                "timer",
                &format!("ca-renew.timer is {en}/{act}"),
                "sudo systemctl enable --now ca-renew.timer",
            );
        }
        // the timer runs as 'ca': with a sealed passphrase the service needs the credential drop-in
        if conf.get("CA_PASS_STORE") == "systemd-creds" && fhs {
            let unit = systemctl(&["cat", "ca-renew.service"]);
            if unit
                .lines()
                .any(|l| l.starts_with("LoadCredentialEncrypted=ca-pass:"))
            {
                c.add(
                    "Scheduling",
                    "ok",
                    "credential",
                    "ca-renew.service receives the sealed CA passphrase",
                    "",
                );
            } else {
                c.add(
                    "Scheduling",
                    "fail",
                    "credential",
                    "ca-renew.service has no passphrase credential: the timer cannot sign anything",
                    &format!(
                        "sudo sh {}/packaging/repair-credential.sh",
                        ctx.paths.code_dir.display()
                    ),
                );
            }
        }
        let res = systemctl(&["show", "ca-renew.service", "-p", "Result", "--value"]);
        if !res.is_empty() && res != "success" {
            c.add(
                "Scheduling",
                "warn",
                "service",
                &format!("the last ca-renew.service run ended with '{res}'"),
                "journalctl -u ca-renew -n 40",
            );
        }
    } else {
        c.add(
            "Scheduling",
            "info",
            "timer",
            "systemd is not running here — schedule 'ca renew --due' every 15 minutes yourself",
            "",
        );
    }
    if Path::new("/etc/cron.d/ca-renewal").exists() {
        c.add(
            "Scheduling",
            "warn",
            "cron",
            "the old cron job /etc/cron.d/ca-renewal still exists",
            "sudo ca migrate --layout (moves to the timer), or remove it",
        );
    }
}

// ── HA ──────────────────────────────────────────────────────────────────────

fn ha_checks(ctx: &Ctx, conf: &Config, offline: bool, c: &mut Checks) {
    let role = ha::role(&ctx.paths);
    let rj = ha::role_json(&ctx.paths);
    let epoch = tostring(&ha::registry_epoch(&ctx.paths));
    let rs = |k: &str, d: &str| match get(&rj, k) {
        Some(v) if truthy(Some(v)) => tostring(v),
        _ => d.to_owned(),
    };
    match role.as_str() {
        "standalone" => c.add(
            "HA",
            "info",
            "role",
            "no standby: if this host is down, nothing renews until it is back (certs last through their renewal window)",
            "sudo ca ha standby add --host <standby>",
        ),
        "primary" => {
            let peer_host = get(&rj, "peer")
                .and_then(|p| get(p, "host"))
                .filter(|v| truthy(Some(v)))
                .map(tostring)
                .unwrap_or_default();
            if peer_host.is_empty() {
                c.add(
                    "HA",
                    "info",
                    "role",
                    &format!(
                        "primary at epoch {epoch}, with no standby (took over from {})",
                        rs("previous_primary", "?")
                    ),
                    "sudo ca ha standby add --host <standby> --force",
                );
                return;
            }
            let sync = ha::ha_file(&ctx.paths, "sync.json");
            if sync.is_null() {
                c.add(
                    "HA",
                    "warn",
                    "sync",
                    "primary, but nothing has been synced to the standby yet",
                    "ca ha sync",
                );
            } else if get(&sync, "ok") == Some(&Value::Bool(true)) {
                let at = tostring(get(&sync, "at").unwrap_or(&Value::Null));
                let age = (now() - parse_iso(&at).unwrap_or(0)) / 60;
                if age > 10 {
                    c.add(
                        "HA",
                        "warn",
                        "sync",
                        &format!(
                            "primary at epoch {epoch}; the last successful sync was {age} minutes ago"
                        ),
                        "is ca-ha.timer running? systemctl status ca-ha.timer",
                    );
                } else {
                    c.add(
                        "HA",
                        "ok",
                        "sync",
                        &format!("primary at epoch {epoch}; standby synced {age} minute(s) ago"),
                        "",
                    );
                }
            } else {
                c.add(
                    "HA",
                    "fail",
                    "sync",
                    &format!(
                        "the standby is not receiving syncs: {} ({} in a row)",
                        tostring(get(&sync, "error").unwrap_or(&Value::Null)),
                        tostring(get(&sync, "failures").unwrap_or(&Value::Null))
                    ),
                    "ca ha status --live; check the standby and the HA key",
                );
            }
            if !offline {
                let reg_epoch = ca_core::registry::require(&ctx.paths)
                    .map_or_else(|_| "1".to_owned(), |r| remote::epoch(&r.doc));
                let (code, out) = remote::peer_call(&ctx.paths, &rj, &reg_epoch, "hello", b"");
                if code == 0 && out.lines().any(|l| l == "OK") {
                    let v = remote::ha_reply(&out, "version");
                    if v == VERSION {
                        c.add(
                            "HA",
                            "ok",
                            "standby",
                            &format!(
                                "the standby answers (same release, role {})",
                                remote::ha_reply(&out, "role")
                            ),
                            "",
                        );
                    } else {
                        c.add(
                            "HA",
                            "warn",
                            "standby",
                            &format!("the standby runs {v}, this host {VERSION}"),
                            "upgrade both to the same release",
                        );
                    }
                } else {
                    c.add(
                        "HA",
                        "fail",
                        "standby",
                        &format!(
                            "the standby does not answer: {}",
                            live::last_nonblank(&out)
                        ),
                        "check the standby and the link",
                    );
                }
            }
        }
        "standby" => {
            let mins = ha::heartbeat_age(&ctx.paths, now()) / 60;
            let stale = ha::stale_minutes(conf);
            if mins >= stale {
                c.add(
                    "HA",
                    "fail",
                    "heartbeat",
                    &format!(
                        "standby: the primary has been silent for {mins} minutes (alert after {stale})"
                    ),
                    "check the primary; to take over: ca ha promote",
                );
            } else {
                c.add(
                    "HA",
                    "ok",
                    "heartbeat",
                    &format!(
                        "standby of {}; heard from the primary {mins} minute(s) ago",
                        rs("primary_host", "?")
                    ),
                    "",
                );
            }
            if !ctx.paths.conf.is_file() {
                c.add(
                    "HA",
                    "warn",
                    "data",
                    "no state received from the primary yet",
                    "wait for the next sync (2 minutes)",
                );
            }
            if conf.get("HA_AUTO_PROMOTE") == "true" {
                c.add(
                    "HA",
                    "info",
                    "failover",
                    &format!(
                        "automatic takeover is ON (after {} minutes, only if the primary is also unreachable)",
                        ha::promote_minutes(conf)
                    ),
                    "",
                );
            } else {
                c.add("HA", "info", "failover", "takeover is manual: ca ha promote", "");
            }
        }
        "fenced" => c.add(
            "HA",
            "fail",
            "role",
            &format!(
                "this control plane was fenced by a newer one: {}",
                rs("fenced_by", "?")
            ),
            "it changes nothing; re-adopt it from the new primary: ca ha standby add --host <this host> --force",
        ),
        _ => {}
    }
}

// ── Host ────────────────────────────────────────────────────────────────────

fn host(ctx: &Ctx, c: &mut Checks) {
    if on_path("timedatectl") {
        let sync = std::process::Command::new("timedatectl")
            .args(["show", "-p", "NTPSynchronized", "--value"])
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
            .unwrap_or_default();
        match sync.as_str() {
            "yes" => c.add("Host", "ok", "time", "clock is synchronised", ""),
            "no" => c.add(
                "Host",
                "warn",
                "time",
                "the clock is not synchronised",
                "enable chrony or systemd-timesyncd — certs are short-lived",
            ),
            _ => {}
        }
    }
    let data = ctx.paths.data_dir.display().to_string();
    if let Ok(s) = rustix::fs::statvfs(&ctx.paths.data_dir) {
        // df -Pm: available 1 MiB blocks, rounded up
        let free = (u128::from(s.f_bavail) * u128::from(s.f_frsize)).div_ceil(1 << 20);
        if free < 100 {
            c.add(
                "Host",
                "fail",
                "disk",
                &format!("only {free} MB free on {data}"),
                "free some space",
            );
        } else {
            c.add(
                "Host",
                "ok",
                "disk",
                &format!("{free} MB free on {data}"),
                "",
            );
        }
    }
    let me = ca_core::audit::user_name(rustix::process::geteuid().as_raw())
        .unwrap_or_else(|| rustix::process::geteuid().as_raw().to_string());
    if rustix::fs::access(&ctx.paths.data_dir, rustix::fs::Access::WRITE_OK).is_ok() {
        c.add(
            "Host",
            "ok",
            "writable",
            &format!("{data} is writable by {me}"),
            "",
        );
    } else {
        c.add(
            "Host",
            "warn",
            "writable",
            &format!("{data} is not writable by {me}"),
            "run as the ca user or root",
        );
    }
}

// ── Notifications ───────────────────────────────────────────────────────────

fn notifications(ctx: &Ctx, conf: &Config, c: &mut Checks) {
    use crate::notifier::{destinations, mask, url_ok};
    let dests = destinations(conf);
    let hooks = conf.get("NOTIFY_WEBHOOKS");
    if dests.is_empty() {
        c.add(
            "Notifications",
            "warn",
            "none",
            "no notification destination — failures are only in the journal",
            &format!(
                "set NOTIFY_WEBHOOKS in {} (Slack, Discord, ntfy…)",
                ctx.paths.conf.display()
            ),
        );
    } else {
        let bad: Vec<String> = hooks
            .split_ascii_whitespace()
            .filter(|d| !url_ok(d))
            .map(mask)
            .collect();
        if bad.is_empty() {
            c.add(
                "Notifications",
                "ok",
                "webhooks",
                &format!(
                    "{} destination(s) configured (test: ca notify test)",
                    dests.len()
                ),
                "",
            );
        } else {
            c.add(
                "Notifications",
                "fail",
                "webhooks",
                &format!("malformed webhook URL(s): {}", bad.join(" ")),
                "https://… or text+https://…",
            );
        }
        // (the built-in HTTPS client: no curl needed)
    }
    let metrics = conf.get("CA_METRICS_FILE");
    if !metrics.is_empty() {
        let dir = Path::new(metrics)
            .parent()
            .filter(|d| !d.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        if rustix::fs::access(dir, rustix::fs::Access::WRITE_OK).is_ok() {
            c.add(
                "Notifications",
                "ok",
                "metrics",
                &format!("metrics written to {metrics}"),
                "",
            );
        } else {
            let d = dir.display();
            c.add(
                "Notifications",
                "warn",
                "metrics",
                &format!("cannot write {metrics}"),
                &format!("make {d} writable for the ca user (and ReadWritePaths= in the unit)"),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::check_line;
    use ca_core::out::Out;

    #[test]
    fn a_check_line_has_one_mark_and_info_is_a_progress_mark() {
        let o = Out::default();
        let line = check_line(
            &o,
            "fail",
            "web-01 unreachable: [✗] agent on web-01: fenced",
        );
        assert!(!line.contains("[✗]"), "{line}");
        assert!(
            line.ends_with("web-01 unreachable: agent on web-01: fenced"),
            "{line}"
        );
        // an info check is neither ok nor a problem: the progress mark, not the old dot
        let info = check_line(&o, "info", "skipped (--offline)");
        assert!(info.contains('●') || info.contains(" * "), "{info}");
        assert!(!info.contains('·'), "{info}");
    }
}
