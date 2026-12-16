//! `ca doctor [--offline] [--strict] [--all]`: a read-only health check of the whole setup,
//! grouped by section. Each check is ok, warn, fail or info, and every warn/fail says what to do.
//! Exit 1 if anything failed (`--strict`: also on warnings), so it works as a monitoring probe.
//!
//! What a person reads starts with the verdict, then lists what failed, the warnings and the
//! notes; the checks that passed are counted, and listed with `--all`. `--json` always has every
//! check.
//!
//! One deliberate difference: the Tools section. 1.2.x checks for bash, jq,
//! ssh, openssl, step and friends; 2.0 needs none of them.

use ca_core::render::{Mark, Style, Tone};
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use ca_core::conf::Config;
use ca_core::ha;
use ca_core::json::{self, Value, get, json, tostring, truthy};
use ca_core::paths::Layout;
use ca_core::registry::Registry;
use ca_core::state::State;
use ca_core::time::{Utc, now, parse_iso};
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
        let style = super::view::style(ctx);
        let text: String = report(
            &style,
            &c.0,
            flag(p, "ALL"),
            &Utc::from_unix(now()).minute_utc(),
        )
        .iter()
        .map(|l| format!("{l}\n"))
        .collect();
        ctx.out.data(&text);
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

/// Node findings that, on three or more nodes at once, are shown as one line: the check's name
/// (the end of its id), the kind of line it is in, and what the line says (`{n}` is the count).
const REPEATED: [(&str, Mark, &str); 4] = [
    ("reach", Mark::Error, "{n} nodes did not answer"),
    (
        "hostkey",
        Mark::Warning,
        "{n} nodes have no pinned host key (pinned on first contact)",
    ),
    (
        "agent",
        Mark::Warning,
        "{n} legacy nodes without an agent (broad sudo rules)",
    ),
    (
        "version",
        Mark::Progress,
        "{n} agents older than this control plane",
    ),
];

/// What a check says, with the internal `[✗] ` / `[!] ` prefix of an agent's note dropped.
fn plain(message: &str) -> String {
    message.replace("[✗] ", "").replace("[!] ", "")
}

/// The report `ca doctor` prints, as lines, from the checks (the `--json` shape): the verdict
/// first, then what failed, the warnings and the notes, each with what to do about it. The checks
/// that passed are counted and only listed with `all`. Checks of one node are grouped under it.
pub(super) fn report(style: &Style, checks: &[Value], all: bool, when: &str) -> Vec<String> {
    let of = |s: &str| -> Vec<&Value> {
        checks
            .iter()
            .filter(|x| get(x, "status").and_then(Value::as_str) == Some(s))
            .collect()
    };
    let (fails, warns, infos, oks) = (of("fail"), of("warn"), of("info"), of("ok"));
    let plural =
        |n: usize, one: &str, many: &str| format!("{n} {}", if n == 1 { one } else { many });

    let mut lines = vec![
        String::new(),
        style.paint(Tone::Structure, &format!("CA doctor · {when}")),
        String::new(),
    ];
    let notes = if infos.is_empty() {
        String::new()
    } else {
        plural(infos.len(), "note", "notes")
    };
    if fails.is_empty() && warns.is_empty() {
        let mut v = format!(
            "{} all {} passed",
            style.mark(Mark::Success),
            plural(oks.len(), "check", "checks")
        );
        if !notes.is_empty() {
            v.push_str(&format!("   ·   {notes}"));
        }
        lines.push(v);
    } else {
        let mut parts = Vec::new();
        if !fails.is_empty() {
            parts.push(format!("{} failed", fails.len()));
        }
        if !warns.is_empty() {
            parts.push(plural(warns.len(), "warning", "warnings"));
        }
        parts.push(format!("{} passed", oks.len()));
        if !notes.is_empty() {
            parts.push(notes);
        }
        let lead = if fails.is_empty() {
            style.mark(Mark::Warning)
        } else {
            style.mark(Mark::Error)
        };
        lines.push(format!("{lead} {}", parts.join("   ·   ")));
    }

    let arrow = if style.unicode { "→" } else { "->" };
    let mut block = |title: &str, items: &[&Value], mark: Mark| {
        if items.is_empty() {
            return;
        }
        lines.push(String::new());
        lines.push(style.paint(Tone::Structure, title));
        // one row per check, a node's checks under the node
        struct Row {
            heading: String,
            node: String,
            kind: String,
            msg: String,
            hint: String,
        }
        let mut rows: Vec<Row> = Vec::new();
        for x in items {
            let f = |k: &str| json::tsv(get(x, k).unwrap_or(&Value::Null));
            let (section, id, mut msg) = (f("section"), f("id"), plain(&f("message")));
            let (mut heading, mut node, mut kind) = (section.clone(), String::new(), String::new());
            if section == "Nodes"
                && let Some((n, k)) = id.rsplit_once('.')
            {
                heading = format!("Nodes · {n}");
                if let Some(rest) = msg.strip_prefix(&format!("{n}: ")) {
                    msg = rest.to_owned();
                }
                (node, kind) = (n.to_owned(), k.to_owned());
            }
            let hint = f("hint");
            let hint = if hint == "null" { String::new() } else { hint };
            rows.push(Row {
                heading,
                node,
                kind,
                msg,
                hint,
            });
        }
        // the same finding on three or more nodes is one line: a fresh setup would otherwise
        // repeat it once per node
        for (kind, kind_mark, label) in REPEATED {
            if kind_mark != mark {
                continue;
            }
            let hits: Vec<usize> = (0..rows.len())
                .filter(|&i| rows.get(i).is_some_and(|r| r.kind == kind))
                .collect();
            let (Some(&first), true) = (hits.first(), hits.len() >= 3) else {
                continue;
            };
            let names: Vec<&str> = hits
                .iter()
                .filter_map(|&i| rows.get(i).map(|r| r.node.as_str()))
                .collect();
            let hint = rows
                .get(first)
                .map(|r| r.hint.replace(&r.node, "<name>"))
                .unwrap_or_default();
            let merged = Row {
                heading: "Nodes".to_owned(),
                node: String::new(),
                kind: String::new(),
                msg: format!(
                    "{}: {}",
                    label.replace("{n}", &names.len().to_string()),
                    names.join(" ")
                ),
                hint,
            };
            let mut i = 0;
            rows.retain(|r| {
                i += 1;
                r.kind != kind || i - 1 == first
            });
            if let Some(slot) = rows.get_mut(first) {
                *slot = merged;
            }
        }
        let mut groups: Vec<(String, Vec<(String, String)>)> = Vec::new();
        for r in rows {
            match groups.iter_mut().find(|g| g.0 == r.heading) {
                Some(g) => g.1.push((r.msg, r.hint)),
                None => groups.push((r.heading, vec![(r.msg, r.hint)])),
            }
        }
        for (heading, rows) in groups {
            lines.push(format!("  {}", style.paint(Tone::Secondary, &heading)));
            for (msg, hint) in rows {
                lines.push(format!("    {} {msg}", style.mark(mark)));
                if !hint.is_empty() {
                    lines.push(format!("        {arrow} {hint}"));
                }
            }
        }
    };
    block("Failed", &fails, Mark::Error);
    block("Warnings", &warns, Mark::Warning);
    block("Notes", &infos, Mark::Progress);
    if all {
        block("Passed", &oks, Mark::Success);
    } else if !oks.is_empty() {
        lines.push(String::new());
        lines.push(style.paint(
            Tone::Secondary,
            &format!(
                "{} not shown: ca doctor --all lists them",
                plural(oks.len(), "passing check", "passing checks")
            ),
        ));
    }
    lines.push(String::new());
    lines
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
                &format!("fix the line it names in {path}, or restore a backup: ca restore --help"),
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
                "restore the file from a backup (ca restore --help): nothing can be issued without it",
            );
            continue;
        }
        match days_left(file) {
            None => c.add(
                "PKI",
                "fail",
                &id,
                &format!("{name} certificate unreadable: {file}"),
                "the file is not a valid certificate: restore it from a backup (ca restore --help)",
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
            "restore it from a backup (ca restore --help): nodes verify against this bundle",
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
    // (what is wrong, what to do)
    let mut problems: Vec<(String, String)> = Vec::new();
    for r in list(&reg.doc, "routes") {
        for k in ["outreach_node", "app_node"] {
            if !enrolled(get(r, k)) {
                let route = tostring(get(r, "name").unwrap_or(&Value::Null));
                problems.push((
                    format!(
                        "route {route}: {} node {} is not enrolled",
                        k.replacen("_node", "", 1),
                        tostring(get(r, k).unwrap_or(&Value::Null))
                    ),
                    format!("ca route rm {route}, or enroll the node: ca node add <name>"),
                ));
            }
        }
    }
    for x in list(&reg.doc, "certs") {
        if !enrolled(get(x, "node")) {
            let id = tostring(get(x, "id").unwrap_or(&Value::Null));
            problems.push((
                format!(
                    "cert {id}: node {} is not enrolled",
                    tostring(get(x, "node").unwrap_or(&Value::Null))
                ),
                format!("ca cert rm {id}, or enroll the node: ca node add <name>"),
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
        problems.push((
            format!("unusable cert profile(s): {bad}"),
            "ca profile ls shows the profiles that exist; ca profile apply <profile> --all repoints certs".to_owned(),
        ));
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
            problems.push((
                format!("service {s} is not registered on node {n}"),
                format!("ca service add {s} --node {n}, or remove the cert that uses it"),
            ));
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
        for (p, hint) in problems {
            c.add("Registry", "fail", "refs", &p, &hint);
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
    use super::{check_line, report};
    use ca_core::json::{Value, json};
    use ca_core::out::Out;
    use ca_core::render::Style;

    fn check(section: &str, status: &str, id: &str, msg: &str, hint: &str) -> Value {
        let hint = if hint.is_empty() {
            Value::Null
        } else {
            Value::from(hint)
        };
        json!({"section": section, "status": status, "id": id, "message": msg, "hint": hint})
    }

    fn text(checks: &[Value], all: bool) -> String {
        report(&Style::PLAIN, checks, all, "2026-12-16 10:00 UTC").join("\n")
    }

    /// Every check `ca doctor` can emit, as `Section/id`; `{n}` is a node's name and `{name}` is
    /// `root` or `intermediate`. This is the set docs/rust/contract.md promises for 2.x: a pair
    /// is not renamed, reused or dropped, and a new check is added here with its release.
    const DOCUMENTED: &[&str] = &[
        "Certs/certs",
        "Certs/expired",
        "Certs/expiring",
        "Certs/failing",
        "Certs/never",
        "Config/conf",
        "Config/conf_mode",
        "Config/data_dir",
        "Config/layout",
        "HA/data",
        "HA/failover",
        "HA/heartbeat",
        "HA/role",
        "HA/standby",
        "HA/sync",
        "Host/disk",
        "Host/time",
        "Host/writable",
        "Nodes/nodes",
        "Nodes/{n}.agent",
        "Nodes/{n}.clock",
        "Nodes/{n}.epoch",
        "Nodes/{n}.hostkey",
        "Nodes/{n}.reach",
        "Nodes/{n}.templates",
        "Nodes/{n}.version",
        "Notifications/metrics",
        "Notifications/none",
        "Notifications/webhooks",
        "PKI/passphrase",
        "PKI/root_key",
        "PKI/signing",
        "PKI/signing_key",
        "PKI/trust",
        "PKI/{name}_cert",
        "Registry/refs",
        "Registry/registry",
        "Registry/schema",
        "Scheduling/credential",
        "Scheduling/cron",
        "Scheduling/service",
        "Scheduling/timer",
        "State/last_run",
        "State/state",
        "State/tick",
        "Tools/binary",
    ];

    /// The `Section/id` of every `c.add(...)` in this file's own code (not its tests).
    fn emitted() -> Vec<String> {
        let src = include_str!("doctor.rs");
        let code = src.split("#[cfg(test)]").next().unwrap_or(src);
        let mut out: Vec<String> = code
            .split("c.add(")
            .skip(1)
            .filter_map(|call| {
                let rest = call.trim_start().strip_prefix('"')?;
                let (section, rest) = rest.split_once('"')?;
                let rest = rest.trim_start().strip_prefix(',')?;
                // the status argument ends at the next comma outside brackets
                let mut depth = 0i32;
                let mut cut = None;
                for (i, ch) in rest.char_indices() {
                    match ch {
                        '(' | '[' | '{' => depth += 1,
                        ')' | ']' | '}' => depth -= 1,
                        ',' if depth == 0 => {
                            cut = Some(i);
                            break;
                        }
                        _ => {}
                    }
                }
                let rest = rest.get(cut? + 1..)?.trim_start();
                let id = if let Some(r) = rest.strip_prefix('"') {
                    r.split_once('"')?.0.to_owned()
                } else if let Some(r) = rest.strip_prefix("&format!(\"") {
                    r.split_once('"')?.0.to_owned()
                } else if rest.starts_with("&id") {
                    "{name}_cert".to_owned()
                } else {
                    return None;
                };
                Some(format!("{section}/{id}"))
            })
            .collect();
        out.sort();
        out.dedup();
        out
    }

    #[test]
    fn the_documented_checks_are_exactly_the_ones_doctor_emits() {
        let mut documented: Vec<String> = DOCUMENTED.iter().map(|s| (*s).to_owned()).collect();
        documented.sort();
        let emitted = emitted();
        let gone: Vec<&String> = documented.iter().filter(|d| !emitted.contains(d)).collect();
        let new: Vec<&String> = emitted.iter().filter(|e| !documented.contains(e)).collect();
        assert!(
            gone.is_empty() && new.is_empty(),
            "docs/rust/contract.md promises these check ids for 2.x. Renamed or removed: {gone:?}. \
             Added without being listed in DOCUMENTED: {new:?}"
        );
    }

    #[test]
    fn a_clean_setup_is_one_line_and_the_passing_checks_wait_for_all() {
        let checks = [
            check("Config", "ok", "conf", "/etc/ca/ca.conf (fhs layout)", ""),
            check("PKI", "ok", "signing", "signed by the intermediate", ""),
        ];
        let out = text(&checks, false);
        assert!(out.contains("✔ all 2 checks passed"), "{out}");
        assert!(
            out.contains("2 passing checks not shown: ca doctor --all"),
            "{out}"
        );
        assert!(!out.contains("/etc/ca/ca.conf"), "{out}");
        let all = text(&checks, true);
        assert!(
            all.contains("Passed") && all.contains("/etc/ca/ca.conf"),
            "{all}"
        );
        assert!(!all.contains("not shown"), "{all}");
    }

    #[test]
    fn the_verdict_comes_first_then_failures_then_warnings() {
        let checks = [
            check(
                "Config",
                "warn",
                "conf_mode",
                "ca.conf is readable by everyone",
                "chmod 640 ca.conf",
            ),
            check(
                "PKI",
                "fail",
                "trust",
                "trust bundle missing: /x",
                "restore it",
            ),
            check("PKI", "ok", "signing", "fine", ""),
        ];
        let out = text(&checks, false);
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(
            lines.get(1),
            Some(&"CA doctor · 2026-12-16 10:00 UTC"),
            "{out}"
        );
        assert_eq!(
            lines.get(3),
            Some(&"✖ 1 failed   ·   1 warning   ·   1 passed"),
            "{out}"
        );
        let (failed, warnings) = (out.find("Failed"), out.find("Warnings"));
        assert!(
            failed.is_some() && warnings.is_some() && failed < warnings,
            "{out}"
        );
        assert!(out.contains("        → restore it"), "{out}");
        assert!(out.contains("        → chmod 640 ca.conf"), "{out}");
    }

    #[test]
    fn a_nodes_checks_sit_under_the_node_without_repeating_its_name() {
        let checks = [
            check(
                "Nodes",
                "warn",
                "web-01.hostkey",
                "web-01: no pinned host key",
                "ca node pin web-01",
            ),
            check(
                "Nodes",
                "warn",
                "web-01.agent",
                "web-01: legacy node",
                "ca node upgrade web-01",
            ),
            check(
                "Nodes",
                "warn",
                "db-01.agent",
                "db-01: legacy node",
                "ca node upgrade db-01",
            ),
        ];
        let out = text(&checks, false);
        assert!(
            out.contains("  Nodes · web-01\n    ▲ no pinned host key"),
            "{out}"
        );
        assert!(
            out.contains("    ▲ legacy node\n        → ca node upgrade web-01"),
            "{out}"
        );
        assert_eq!(out.matches("Nodes · web-01").count(), 1, "{out}");
        assert!(out.contains("Nodes · db-01"), "{out}");
        assert!(!out.contains("web-01: "), "{out}");
    }

    #[test]
    fn the_same_finding_on_three_nodes_is_one_line() {
        let pin = |n: &str| {
            check(
                "Nodes",
                "warn",
                &format!("{n}.hostkey"),
                &format!("{n}: no pinned host key for 10.0.0.1:22"),
                &format!("ca node pin {n}"),
            )
        };
        let checks = [pin("a-01"), pin("b-01"), pin("c-01")];
        let out = text(&checks, false);
        assert!(
            out.contains(
                "3 nodes have no pinned host key (pinned on first contact): a-01 b-01 c-01"
            ),
            "{out}"
        );
        assert!(out.contains("→ ca node pin <name>"), "{out}");
        assert_eq!(out.matches("▲").count(), 2, "{out}"); // the summary and the one line
        // two nodes stay as they are
        let two = text(&[pin("a-01"), pin("b-01")], false);
        assert!(
            two.contains("Nodes · a-01") && two.contains("Nodes · b-01"),
            "{two}"
        );
    }

    #[test]
    fn nodes_that_did_not_answer_are_one_line_and_their_passing_checks_are_not() {
        let down = |n: &str| {
            check(
                "Nodes",
                "fail",
                &format!("{n}.reach"),
                &format!("{n}: 10.0.0.9:22 is not reachable"),
                "check the node, the network and the firewall",
            )
        };
        let up = check(
            "Nodes",
            "ok",
            "ok-01.reach",
            "ok-01: agent 2.0.4 answers (epoch 1)",
            "",
        );
        let checks = [down("a-01"), down("b-01"), down("c-01"), up.clone()];
        let out = text(&checks, true);
        assert!(
            out.contains("3 nodes did not answer: a-01 b-01 c-01"),
            "{out}"
        );
        // the node that answered is its own passing line, not folded into that one
        assert!(
            out.contains("Nodes · ok-01") && out.contains("agent 2.0.4 answers"),
            "{out}"
        );
        assert_eq!(out.matches("did not answer").count(), 1, "{out}");
    }

    #[test]
    fn ascii_terminals_get_ascii_marks_and_arrows() {
        let checks = [check(
            "PKI",
            "fail",
            "trust",
            "trust bundle missing",
            "restore it",
        )];
        let style = Style {
            unicode: false,
            ..Style::PLAIN
        };
        let out = report(&style, &checks, false, "now").join("\n");
        assert!(
            out.contains("x 1 failed") && out.contains("-> restore it"),
            "{out}"
        );
        assert!(!out.contains('✖') && !out.contains('→'), "{out}");
    }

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
