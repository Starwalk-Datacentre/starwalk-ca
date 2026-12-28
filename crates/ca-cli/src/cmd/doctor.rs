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

use super::{classify, flag, link, live, nodeops, print_json, templates};
use crate::Ctx;
use crate::remote::{self, Link, agent_raw, hello_json};
use crate::spec::Parsed;

/// Every check `ca doctor` can emit, and the only place a check is written down. A check is added
/// with one of the `Id`s below, whose fields only this module can set, and `Checks::push`, which
/// writes the raw section and id, is private to it: no code outside can emit a check that is not
/// on the list. `docs/rust/contract.md` documents the same list and a unit test compares the two.
/// Within 2.x a section and id pair is not renamed, reused or dropped.
mod checks {
    use ca_core::json::{Value, json};

    /// A check: its section and its id.
    #[derive(Debug, Clone, Copy)]
    pub(super) struct Id {
        section: &'static str,
        name: &'static str,
    }

    /// A check made once per node: its id is `<node>.<name>`, in the `Nodes` section.
    #[derive(Debug, Clone, Copy)]
    pub(super) struct NodeId {
        name: &'static str,
    }

    macro_rules! checks {
        (plain { $($c:ident = ($section:literal, $id:literal);)* }
         node { $($n:ident = $nid:literal;)* }) => {
            $(pub(super) const $c: Id = Id { section: $section, name: $id };)*
            $(pub(super) const $n: NodeId = NodeId { name: $nid };)*

            /// The `Section/id` of every check, sorted. A node's checks are listed once each,
            /// as `Nodes/<node>.name`.
            #[cfg(test)]
            pub(super) fn listing() -> Vec<String> {
                let mut all: Vec<String> = vec![
                    $(format!("{}/{}", $c.section, $c.name),)*
                    $(format!("Nodes/<node>.{}", $n.name),)*
                ];
                all.sort();
                all
            }
        };
    }

    checks! {
        plain {
            TOOLS_BINARY = ("Tools", "binary");
            CONFIG_CONF = ("Config", "conf");
            CONFIG_CONF_MODE = ("Config", "conf_mode");
            CONFIG_DATA_DIR = ("Config", "data_dir");
            CONFIG_LAYOUT = ("Config", "layout");
            PKI_CRL = ("PKI", "crl");
            PKI_ROOT_CRL = ("PKI", "root_crl");
            PKI_INTERMEDIATE_CERT = ("PKI", "intermediate_cert");
            PKI_LEDGER = ("PKI", "ledger");
            PKI_PASSPHRASE = ("PKI", "passphrase");
            PKI_ROOT_CERT = ("PKI", "root_cert");
            PKI_ROOT_KEY = ("PKI", "root_key");
            PKI_SIGNING = ("PKI", "signing");
            PKI_SIGNING_KEY = ("PKI", "signing_key");
            PKI_TRUST = ("PKI", "trust");
            REGISTRY_REFS = ("Registry", "refs");
            REGISTRY_REGISTRY = ("Registry", "registry");
            REGISTRY_SCHEMA = ("Registry", "schema");
            STATE_LAST_RUN = ("State", "last_run");
            STATE_STATE = ("State", "state");
            STATE_TICK = ("State", "tick");
            CERTS_CERTS = ("Certs", "certs");
            CERTS_EXPIRED = ("Certs", "expired");
            CERTS_EXPIRING = ("Certs", "expiring");
            CERTS_FAILING = ("Certs", "failing");
            CERTS_NEVER = ("Certs", "never");
            NODES_SKIPPED = ("Nodes", "nodes");
            SCHEDULING_CREDENTIAL = ("Scheduling", "credential");
            SCHEDULING_CRON = ("Scheduling", "cron");
            SCHEDULING_SERVICE = ("Scheduling", "service");
            SCHEDULING_TIMER = ("Scheduling", "timer");
            HA_DATA = ("HA", "data");
            HA_FAILOVER = ("HA", "failover");
            HA_HEARTBEAT = ("HA", "heartbeat");
            HA_ROLE = ("HA", "role");
            HA_STANDBY = ("HA", "standby");
            HA_SYNC = ("HA", "sync");
            LINKS_SENDING = ("Links", "sending");
            LINKS_TIMER = ("Links", "timer");
            HOST_DISK = ("Host", "disk");
            HOST_TIME = ("Host", "time");
            HOST_WRITABLE = ("Host", "writable");
            NOTIFICATIONS_METRICS = ("Notifications", "metrics");
            NOTIFICATIONS_NONE = ("Notifications", "none");
            NOTIFICATIONS_WEBHOOKS = ("Notifications", "webhooks");
        }
        node {
            NODE_AGENT = "agent";
            NODE_CLOCK = "clock";
            NODE_CRL = "crl";
            NODE_EPOCH = "epoch";
            NODE_HOSTKEY = "hostkey";
            NODE_OPTINS = "optins";
            NODE_REACH = "reach";
            NODE_ROOTPIN = "rootpin";
            NODE_SSHFILES = "sshfiles";
            NODE_TEMPLATES = "templates";
            NODE_VERSION = "version";
        }
    }

    /// The checks so far, in order.
    #[derive(Default)]
    pub(super) struct Checks(Vec<Value>);

    // `#[track_caller]`: a debug build that stops on a check without a hint reports the line
    // of the `c.add(...)` that made it.
    impl Checks {
        /// `_dr <section> <ok|warn|fail|info> <id> <message> [hint]`
        #[track_caller]
        pub(super) fn add(&mut self, check: Id, status: &str, msg: &str, hint: &str) {
            self.push(check.section, check.name, status, msg, hint);
        }

        /// A check made once per node: its id is `<node>.<name>`, in the `Nodes` section.
        #[track_caller]
        pub(super) fn add_node(
            &mut self,
            node: &str,
            check: NodeId,
            status: &str,
            msg: &str,
            hint: &str,
        ) {
            self.push(
                "Nodes",
                &format!("{node}.{}", check.name),
                status,
                msg,
                hint,
            );
        }

        /// The checks, as the `--json` document lists them.
        pub(super) fn values(&self) -> &[Value] {
            &self.0
        }

        /// Writes a check down. Private on purpose: it takes any section and id, so only `add` and
        /// `add_node`, which take them from the list above, may call it.
        #[track_caller]
        fn push(&mut self, section: &str, id: &str, status: &str, msg: &str, hint: &str) {
            // a warn or a fail added without a hint is a bug in that check: a debug build (the
            // tests) stops on it, and a release still keeps the promise of docs/rust/contract.md
            // (see `hint_of`)
            debug_assert!(
                !hint.is_empty() || !matches!(status, "warn" | "fail"),
                "a {status} check was added without a hint"
            );
            let hint = hint_of(status, hint);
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

    /// What a `warn` or a `fail` says when it was added without a hint.
    pub(super) const FALLBACK_HINT: &str = "see docs/troubleshooting.md";

    /// The hint to print. docs/rust/contract.md promises every `warn` and `fail` a hint, so one that
    /// has none gets `FALLBACK_HINT`: the promise is kept in the one place every check goes through.
    pub(super) fn hint_of<'a>(status: &str, hint: &'a str) -> &'a str {
        if hint.is_empty() && matches!(status, "warn" | "fail") {
            FALLBACK_HINT
        } else {
            hint
        }
    }
}

use checks::Checks;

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

/// The checks of `ca doctor --offline`, for an export. They contact no node.
pub(super) fn offline(ctx: &Ctx) -> Vec<Value> {
    checked(ctx, true).values().to_vec()
}

fn checked(ctx: &Ctx, offline: bool) -> Checks {
    let mut c = Checks::default();
    tools(&mut c);
    let conf = config(ctx, &mut c);
    let config_ok = conf.is_some();
    let conf = conf.unwrap_or_else(Config::from_env);
    let registry_ok = ctx.paths.registry.is_file();
    // a host that was released as a standby holds no CA keys: its keys and its nodes are not
    // checks that can pass, and the HA line says why
    let released = ha::released(&ctx.paths);
    if config_ok && !released {
        pki(ctx, &conf, &mut c);
        ledger(ctx, &mut c);
    }
    if registry_ok {
        registry_state(ctx, &mut c);
    }
    if registry_ok && config_ok && !released {
        if offline {
            c.add(checks::NODES_SKIPPED, "info", "skipped (--offline)", "");
        } else {
            nodes(ctx, &mut c);
        }
    }
    if !released {
        scheduling(ctx, &conf, &mut c);
    }
    ha_checks(ctx, &conf, offline, &mut c);
    links(ctx, &mut c);
    host(ctx, &mut c);
    if config_ok {
        notifications(ctx, &conf, &mut c);
    }
    c
}

/// `cmd_doctor`
pub(super) fn doctor(ctx: &mut Ctx, p: &Parsed) -> Result<u8, Fail> {
    let c = checked(ctx, flag(p, "OFFLINE"));
    let count = |s: &str| {
        c.values()
            .iter()
            .filter(|x| get(x, "status").and_then(Value::as_str) == Some(s))
            .count()
    };
    let (n_ok, warns, fails, infos) = (count("ok"), count("warn"), count("fail"), count("info"));
    let summary = json!({"ok": n_ok, "warn": warns, "fail": fails, "info": infos});
    if ctx.out.json {
        print_json(
            ctx,
            &json!({"ok": fails == 0, "summary": summary, "checks": c.values()}),
        );
    } else {
        let style = super::view::style(ctx);
        let text: String = report(
            &style,
            c.values(),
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
        Mark::Error,
        "{n} nodes have no pinned host key, so they are not contacted",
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
        checks::TOOLS_BINARY,
        "ok",
        &format!("ca {VERSION}: one static binary — no jq, ssh, openssl or step needed"),
        "",
    );
}

// ── Config ──────────────────────────────────────────────────────────────────

fn config(ctx: &Ctx, c: &mut Checks) -> Option<Config> {
    let path = ctx.paths.conf.display().to_string();
    if !ctx.paths.conf.is_file() {
        c.add(
            checks::CONFIG_CONF,
            "fail",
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
                checks::CONFIG_CONF,
                "fail",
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
        checks::CONFIG_CONF,
        "ok",
        &format!("{path} ({} layout)", layout.as_str()),
        "",
    );
    if let Some(m) = mode_of(&ctx.paths.conf)
        && !m.ends_with('0')
    {
        c.add(
            checks::CONFIG_CONF_MODE,
            "warn",
            &format!("{path} is readable by everyone (mode {m})"),
            &format!("chmod 640 {path}"),
        );
    }
    if layout == Layout::Fhs {
        let data = ctx.paths.data_dir.display().to_string();
        match mode_of(&ctx.paths.data_dir) {
            Some(m) if m == "700" => c.add(
                checks::CONFIG_DATA_DIR,
                "ok",
                &format!("{data} is private (mode 700)"),
                "",
            ),
            Some(m) => c.add(
                checks::CONFIG_DATA_DIR,
                "warn",
                &format!("{data} has mode {m} — it holds the CA keys"),
                &format!("chmod 700 {data}"),
            ),
            None => {}
        }
    }
    if layout == Layout::Legacy {
        c.add(
            checks::CONFIG_LAYOUT,
            "warn",
            "legacy /opt/ca layout",
            "sudo ca migrate --layout",
        );
    }
    Some(conf)
}

// ── PKI ─────────────────────────────────────────────────────────────────────

/// The signature ledger: fit to sign with? A standby holds a replica and writes none.
fn ledger(ctx: &Ctx, c: &mut Checks) {
    if ha::blocks_changes(&ha::role(&ctx.paths)) {
        return;
    }
    let i = ca_pki::ledger::inspect(&ctx.paths);
    match (&i.problem, i.present, i.torn_tail) {
        (Some(why), _, _) => c.add(
            checks::PKI_LEDGER,
            "fail",
            &format!("the ledger stopped signing: {why}"),
            "ca ledger show; if the loss is real and accepted: sudo ca ledger accept-loss",
        ),
        (None, false, _) => c.add(
            checks::PKI_LEDGER,
            "info",
            "no ledger yet: it starts with the first certificate this CA signs",
            "",
        ),
        (None, true, true) => c.add(
            checks::PKI_LEDGER,
            "warn",
            "the ledger ends in an unfinished line, which was never used; the next write cuts it off",
            "ca ledger show",
        ),
        (None, true, false) => match i.salvage.as_ref().filter(|(_, revs, _)| *revs > 0) {
            Some((file, revs, certs)) => c.add(
                checks::PKI_LEDGER,
                "warn",
                &format!(
                    "{file}, kept from an earlier role, holds {revs} revocation(s) and {certs} certificate(s) this ledger lacks"
                ),
                "sudo ca ledger salvage",
            ),
            None => c.add(
                checks::PKI_LEDGER,
                "ok",
                &format!(
                    "ledger holds {} record(s), up to #{}",
                    i.records,
                    i.last.as_ref().map_or(0, |h| h.seq)
                ),
                "",
            ),
        },
    }
}

fn pki(ctx: &Ctx, conf: &Config, c: &mut Checks) {
    for (name, check, file) in [
        ("root", checks::PKI_ROOT_CERT, conf.get("CA_CERT")),
        (
            "intermediate",
            checks::PKI_INTERMEDIATE_CERT,
            conf.get("CA_INTERMEDIATE_CERT"),
        ),
    ] {
        if file.is_empty() {
            continue;
        }
        if !Path::new(file).is_file() {
            c.add(check,
                "fail",
                &format!("{name} certificate missing: {file}"),
                "restore the file from a backup (ca restore --help): nothing can be issued without it",
            );
            continue;
        }
        match days_left(file) {
            None => c.add(
                check,
                "fail",
                &format!("{name} certificate unreadable: {file}"),
                "the file is not a valid certificate: restore it from a backup (ca restore --help)",
            ),
            Some(d) if d < 30 => c.add(
                check,
                "fail",
                &format!("{name} CA expires in {d} day(s)"),
                &format!("issue a new {name} CA before it expires — every cert chains to it"),
            ),
            Some(d) if d < 180 => c.add(
                check,
                "warn",
                &format!("{name} CA expires in {d} days"),
                "plan the CA rotation",
            ),
            Some(d) => c.add(check, "ok", &format!("{name} CA valid for {d} days"), ""),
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
            checks::PKI_TRUST,
            "ok",
            &format!("trust bundle {chain} ({n} certificate(s))"),
            "",
        );
    } else {
        c.add(
            checks::PKI_TRUST,
            "fail",
            &format!("trust bundle missing: {chain}"),
            "restore it from a backup (ca restore --help): nodes verify against this bundle",
        );
    }

    let inter = conf.get("CA_INTERMEDIATE_CERT");
    let key_enc = conf.get("CA_KEY_ENC");
    if inter.is_empty() {
        c.add(
            checks::PKI_SIGNING,
            "warn",
            "certs are signed with the root key",
            "sudo ca pki use-intermediate",
        );
    } else {
        c.add(
            checks::PKI_SIGNING,
            "ok",
            "certs are signed by the intermediate CA",
            "",
        );
        if is_file(key_enc) {
            c.add(
                checks::PKI_ROOT_KEY,
                "warn",
                &format!("the root key is still on this host ({key_enc})"),
                "sudo ca pki root export --output <offline media> --remove",
            );
        } else {
            c.add(
                checks::PKI_ROOT_KEY,
                "ok",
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
            checks::PKI_PASSPHRASE,
            "ok",
            &format!("passphrase sealed with systemd-creds ({how})"),
            "",
        );
    } else {
        let file = match conf.get("CA_PASS_FILE") {
            "" => "unset",
            f => f,
        };
        c.add(
            checks::PKI_PASSPHRASE,
            "warn",
            &format!("passphrase kept in a plain file ({file}), not sealed"),
            "re-seal it with systemd-creds, or accept the risk for this host",
        );
    }

    // does the signing key decrypt, and does it belong to the signing cert?
    let (key, cert) = if inter.is_empty() {
        ("", conf.get("CA_CERT"))
    } else {
        (conf.get("CA_INTERMEDIATE_KEY"), inter)
    };
    let key_file = std::fs::read(key).map(zeroize::Zeroizing::new);
    let cert_text = std::fs::read(cert).unwrap_or_default();
    let fits = |k| ca_pki::issue::Issuer::new(&String::from_utf8_lossy(&cert_text), k).is_ok();
    // `use-intermediate` refuses such a key and prints the commands that put it right
    let fix = format!("sudo ca pki use-intermediate --cert {cert} --key {key}");
    let plain = key_file.as_ref().is_ok_and(|data| {
        ca_pki::keys::load_pem(&String::from_utf8_lossy(data), b"").is_ok_and(fits)
    });
    let muted = ctx.out.muted();
    let pass = ca_core::secret::ca_passphrase(&ctx.paths, conf, &muted).filter(|p| !p.is_empty());
    if plain {
        c.add(
            checks::PKI_SIGNING_KEY,
            "warn",
            &format!(
                "the signing key has no passphrase: whoever can read {key} can sign certificates"
            ),
            &format!("how to encrypt it: {fix}"),
        );
    }
    let Some(pass) = pass else {
        if plain {
            return;
        }
        c.add(
            checks::PKI_SIGNING_KEY,
            "info",
            "signing key not tested (passphrase not available to this user — run: sudo ca doctor)",
            "",
        );
        return;
    };
    let broken = "renewals will fail until this is fixed";
    let denied = |e: &std::io::Error| e.kind() == std::io::ErrorKind::PermissionDenied;
    if plain {
        // said above
    } else if !key.is_empty() && key_file.as_ref().is_err_and(denied) {
        c.add(
            checks::PKI_SIGNING_KEY,
            "fail",
            &format!("cannot read the signing key {key}: permission denied"),
            &format!("{broken}: {fix}"),
        );
    } else if is_file(key) {
        let data = key_file.unwrap_or_default();
        if ca_pki::keys::load_file_bytes(&data, pass.as_bytes()).is_ok_and(fits) {
            c.add(
                checks::PKI_SIGNING_KEY,
                "ok",
                "the signing key decrypts and matches its certificate",
                "",
            );
        } else {
            c.add(
                checks::PKI_SIGNING_KEY,
                "fail",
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
                checks::PKI_SIGNING_KEY,
                "ok",
                "the root key decrypts with the passphrase",
                "",
            );
        } else {
            c.add(
                checks::PKI_SIGNING_KEY,
                "fail",
                "the root key does not decrypt with the passphrase",
                broken,
            );
        }
    } else {
        c.add(
            checks::PKI_SIGNING_KEY,
            "fail",
            "no signing key found",
            &format!(
                "check CA_INTERMEDIATE_KEY / CA_KEY_ENC in {}",
                ctx.paths.conf.display()
            ),
        );
    }
    // the revocation list: only when there is one, or a revocation that needs one
    if let Some(h) = super::crl_health(ctx, conf, now()) {
        c.add(checks::PKI_CRL, h.level, &h.message, &h.hint);
    }
    if let Some(h) = super::crl_root_health(ctx, conf, now()) {
        c.add(checks::PKI_ROOT_CRL, h.level, &h.message, &h.hint);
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
            checks::REGISTRY_REGISTRY,
            "fail",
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
            checks::REGISTRY_SCHEMA,
            "warn",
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
        checks::REGISTRY_SCHEMA,
        "ok",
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
            checks::REGISTRY_REFS,
            "ok",
            "all routes and certs point at enrolled nodes, registered services and usable profiles",
            "",
        );
    } else {
        for (p, hint) in problems {
            c.add(checks::REGISTRY_REFS, "fail", &p, &hint);
        }
    }

    // ── state ──
    let spath = ctx.paths.state_file.display().to_string();
    if !ctx.paths.state_file.is_file() {
        c.add(
            checks::STATE_STATE,
            "info",
            "no state yet — nothing has been renewed",
            "",
        );
    } else {
        let good = std::fs::read(&ctx.paths.state_file)
            .ok()
            .and_then(|b| json::parse(&String::from_utf8_lossy(&b)))
            .is_some_and(|d| get(&d, "schema").is_some_and(|s| json::eq(s, &json!(1))));
        if good {
            c.add(checks::STATE_STATE, "ok", &format!("{spath} readable"), "");
        } else {
            c.add(
                checks::STATE_STATE,
                "fail",
                &format!("{spath} is unreadable"),
                "it only holds history: move it aside and renew again",
            );
        }
    }
    let st = State::load(&ctx.paths);
    let t = now();
    match st.get("last_tick") {
        Value::Null | Value::Bool(false) => {
            c.add(checks::STATE_TICK, "info", "no renew run recorded yet", "");
        }
        tick => {
            let tick = tostring(&tick);
            let age = (t - parse_iso(&tick).unwrap_or(0)) / 60;
            if age > 360 {
                c.add(
                    checks::STATE_TICK,
                    "fail",
                    &format!("no renew run for {age} minutes (last: {tick})"),
                    "the timer is not running: systemctl status ca-renew.timer",
                );
            } else if age > 60 {
                c.add(
                    checks::STATE_TICK,
                    "warn",
                    &format!("last renew run {age} minutes ago ({tick})"),
                    "the timer should fire every 15 minutes",
                );
            } else {
                c.add(
                    checks::STATE_TICK,
                    "ok",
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
            checks::STATE_LAST_RUN,
            "warn",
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
        c.add(checks::CERTS_CERTS, "info", "no enabled certs", "");
        return;
    }
    if !expired.is_empty() {
        c.add(
            checks::CERTS_EXPIRED,
            "fail",
            &format!("{} cert(s) expired: {}", expired.len(), expired.join(", ")),
            "ca renew --due",
        );
    }
    if !expiring.is_empty() {
        c.add(
            checks::CERTS_EXPIRING,
            "warn",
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
            checks::CERTS_FAILING,
            "warn",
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
            checks::CERTS_NEVER,
            "warn",
            &format!("{} cert(s) never issued: {}", never.len(), never.join(", ")),
            "ca renew --due",
        );
    }
    if expired.len() + expiring.len() + failing.len() + never.len() == 0 {
        c.add(
            checks::CERTS_CERTS,
            "ok",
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
    let opts = remote::options(&ctx.paths);
    let epoch = remote::epoch(&reg.doc);
    let release = crate::bundle::release(&ctx.paths).ok();
    // the roots this CA's trust bundle holds, as a node pins them
    let ca_pins = super::pki::root_pins(ctx);
    let crl = Config::load(&ctx.paths, &|_| {})
        .ok()
        .and_then(|conf| super::crl_sending(ctx, &conf));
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
            c.add_node(
                &n,
                checks::NODE_HOSTKEY,
                "fail",
                &format!("{n}: no pinned host key for {ip}:{port}, so it is not contacted"),
                &format!("check its fingerprint, then: ca node pin {n}"),
            );
            continue;
        }
        if !remote::tcp_probe(&ip, &port, 3) {
            seen(&n, false, "port not reachable", None);
            c.add_node(
                &n,
                checks::NODE_REACH,
                "fail",
                &format!("{n}: {ip}:{port} is not reachable"),
                "check the node, the network and the firewall",
            );
            continue;
        }
        if agent == "legacy" {
            c.add_node(
                &n,
                checks::NODE_AGENT,
                "warn",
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
                c.add_node(
                    &n,
                    checks::NODE_EPOCH,
                    "fail",
                    &format!("{n} refuses this control plane: {}", after_colon(&why)),
                    "a newer control plane (epoch) has taken over; this one must not renew",
                );
            } else {
                let paren = if why.is_empty() {
                    String::new()
                } else {
                    format!(" ({why})")
                };
                c.add_node(&n, checks::NODE_REACH,
                    "fail",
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
        c.add_node(
            &n,
            checks::NODE_REACH,
            "ok",
            &format!("{n}: agent {ver} answers (epoch {hepoch})"),
            "",
        );
        if let Some(rel) = &release
            && &ver != rel
        {
            c.add_node(
                &n,
                checks::NODE_VERSION,
                "info",
                &format!("{n}: agent {ver}, this control plane ships {rel}"),
                &format!("ca node upgrade {n}"),
            );
        }
        // what the node's owner has let the control plane do there (agent.conf, both off by default)
        let on = |k: &str| get(&hello, k).map(tostring).as_deref() == Some("yes");
        let optins: Vec<&str> = [
            ("config", "allow_config"),
            ("self_update", "allow_self_update"),
        ]
        .iter()
        .filter(|(fact, _)| on(fact))
        .map(|(_, key)| *key)
        .collect();
        if !optins.is_empty() {
            c.add_node(
                &n,
                checks::NODE_OPTINS,
                "info",
                &format!("{n}: {} on", optins.join(" and ")),
                "they let the control plane write service config or replace the agent here; set them to no in /etc/ca-agent/agent.conf if you do not use them",
            );
        }
        // the root the node pins, against this CA's
        match get(&hello, "root_pin").map(tostring).as_deref() {
            Some("invalid") => c.add_node(
                &n,
                checks::NODE_ROOTPIN,
                "fail",
                &format!("{n}: root.pin is there but the agent cannot rely on it, so it refuses every trust push"),
                "on the node: /etc/ca-agent/root.pin must be root-owned, writable by no one else, one 'sha256:<64 hex>' per line; 'ca trust show --pin' prints the lines for this CA",
            ),
            Some(pins) => {
                if !ca_pins.is_empty() && !pins.split(',').any(|p| ca_pins.iter().any(|q| q == p)) {
                    c.add_node(
                        &n,
                        checks::NODE_ROOTPIN,
                        "warn",
                        &format!("{n} pins a different root than this CA, so it will refuse its trust bundle"),
                        "if the CA was replaced on purpose, put the lines of 'ca trust show --pin' in /etc/ca-agent/root.pin on the node; otherwise find out why before anything is pushed",
                    );
                }
            }
            None if get(&hello, "caps").is_some() => c.add_node(
                &n,
                checks::NODE_ROOTPIN,
                "info",
                &format!("{n}: no root is pinned"),
                &format!("ca node upgrade {n}, or put the lines of 'ca trust show --pin' in /etc/ca-agent/root.pin on the node"),
            ),
            None => {}
        }
        // the revocation list on the node, once the CA has one
        if let Some(crl) = &crl {
            let (level, message, hint) =
                super::crl_on_node(&n, &hello, crl, super::crl_read_on(ctx, &n));
            c.add_node(&n, checks::NODE_CRL, level, &message, &hint);
        }
        // who controls the files sshd reads to let this CA in: root, once the agent installer sealed them
        if get(&hello, "ssh_files").map(tostring).as_deref() == Some("user") {
            c.add_node(
                &n,
                checks::NODE_SSHFILES,
                "info",
                &format!("{n}: the cert user can change its own ssh files, so code running as it could add a key"),
                &format!("ca node upgrade {n} makes them root's, unless the account holds files the installer did not make"),
            );
        }
        let abs = skew.abs();
        if abs > 300 {
            c.add_node(
                &n,
                checks::NODE_CLOCK,
                "fail",
                &format!("{n}: clock is {skew}s off"),
                "fix time sync on the node — short-lived certs fail on skewed clocks",
            );
        } else if abs > 60 {
            c.add_node(
                &n,
                checks::NODE_CLOCK,
                "warn",
                &format!("{n}: clock is {skew}s off"),
                "check chrony/timesyncd on the node",
            );
        } else {
            c.add_node(
                &n,
                checks::NODE_CLOCK,
                "ok",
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
            c.add_node(
                &n,
                checks::NODE_TEMPLATES,
                "warn",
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
                checks::SCHEDULING_TIMER,
                "ok",
                &format!("ca-renew.timer is enabled and active ({next})"),
                "",
            );
        } else {
            // a missing timer is a failure on a real install; a dev/test layout may not have one
            let en = if en.is_empty() { "not installed" } else { &en };
            let act = if act.is_empty() { "inactive" } else { &act };
            c.add(
                checks::SCHEDULING_TIMER,
                if fhs { "fail" } else { "warn" },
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
                    checks::SCHEDULING_CREDENTIAL,
                    "ok",
                    "ca-renew.service receives the sealed CA passphrase",
                    "",
                );
            } else {
                c.add(
                    checks::SCHEDULING_CREDENTIAL,
                    "fail",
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
                checks::SCHEDULING_SERVICE,
                "warn",
                &format!("the last ca-renew.service run ended with '{res}'"),
                "journalctl -u ca-renew -n 40",
            );
        }
    } else {
        c.add(
            checks::SCHEDULING_TIMER,
            "info",
            "systemd is not running here — schedule 'ca renew --due' every 15 minutes yourself",
            "",
        );
    }
    if Path::new("/etc/cron.d/ca-renewal").exists() {
        c.add(
            checks::SCHEDULING_CRON,
            "warn",
            "the old cron job /etc/cron.d/ca-renewal still exists",
            "sudo ca migrate --layout (moves to the timer), or remove it",
        );
    }
}

/// The platforms this CA sends snapshots to. Nothing is said while there is none.
fn links(ctx: &Ctx, c: &mut Checks) {
    let (known, bad) = link::troubles(ctx);
    if known == 0 {
        return;
    }
    if link::timer_here(&ctx.paths) {
        let on = systemctl(&["is-enabled", link::TIMER]) == "enabled"
            && systemctl(&["is-active", link::TIMER]) == "active";
        let (status, msg) = if on {
            ("ok", format!("{} is enabled and active", link::TIMER))
        } else {
            (
                "warn",
                format!("{} is not running: nothing is sent by itself", link::TIMER),
            )
        };
        let hint = format!("sudo systemctl enable --now {}", link::TIMER);
        c.add(
            checks::LINKS_TIMER,
            status,
            &msg,
            if on { "" } else { &hint },
        );
    } else {
        c.add(
            checks::LINKS_TIMER,
            "info",
            "systemd is not running here: let 'ca link run' start every five minutes yourself",
            "",
        );
    }
    if bad.is_empty() {
        c.add(
            checks::LINKS_SENDING,
            "ok",
            &format!("{known} platform(s) get what is new"),
            "",
        );
    } else {
        let join =
            |f: fn(&(String, String)) -> &str| bad.iter().map(f).collect::<Vec<_>>().join("; ");
        c.add(
            checks::LINKS_SENDING,
            "warn",
            &join(|b| &b.0),
            &join(|b| &b.1),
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
        "standalone" => c.add(checks::HA_ROLE,
            "info",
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
                c.add(checks::HA_ROLE,
                    "info",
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
                c.add(checks::HA_SYNC,
                    "warn",
                    "primary, but nothing has been synced to the standby yet",
                    "ca ha sync",
                );
            } else if get(&sync, "ok") == Some(&Value::Bool(true)) {
                let at = tostring(get(&sync, "at").unwrap_or(&Value::Null));
                let age = (now() - parse_iso(&at).unwrap_or(0)) / 60;
                if age > 10 {
                    c.add(checks::HA_SYNC,
                        "warn",
                        &format!(
                            "primary at epoch {epoch}; the last successful sync was {age} minutes ago"
                        ),
                        "is ca-ha.timer running? systemctl status ca-ha.timer",
                    );
                } else {
                    c.add(checks::HA_SYNC,
                        "ok",
                        &format!("primary at epoch {epoch}; standby synced {age} minute(s) ago"),
                        "",
                    );
                }
            } else {
                c.add(checks::HA_SYNC,
                    "fail",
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
                        c.add(checks::HA_STANDBY,
                            "ok",
                            &format!(
                                "the standby answers (same release, role {})",
                                remote::ha_reply(&out, "role")
                            ),
                            "",
                        );
                    } else {
                        c.add(checks::HA_STANDBY,
                            "warn",
                            &format!("the standby runs {v}, this host {VERSION}"),
                            "upgrade both to the same release",
                        );
                    }
                } else {
                    c.add(checks::HA_STANDBY,
                        "fail",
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
                c.add(checks::HA_HEARTBEAT,
                    "fail",
                    &format!(
                        "standby: the primary has been silent for {mins} minutes (alert after {stale})"
                    ),
                    "check the primary; to take over: ca ha promote",
                );
            } else {
                c.add(checks::HA_HEARTBEAT,
                    "ok",
                    &format!(
                        "standby of {}; heard from the primary {mins} minute(s) ago",
                        rs("primary_host", "?")
                    ),
                    "",
                );
            }
            if !ctx.paths.conf.is_file() {
                c.add(checks::HA_DATA,
                    "warn",
                    "no state received from the primary yet",
                    "wait for the next sync (2 minutes)",
                );
            }
            if conf.get("HA_AUTO_PROMOTE") == "true" {
                c.add(checks::HA_FAILOVER,
                    "info",
                    &format!(
                        "automatic takeover is ON (after {} minutes, only if the primary is also unreachable)",
                        ha::promote_minutes(conf)
                    ),
                    "",
                );
            } else {
                c.add(checks::HA_FAILOVER, "info", "takeover is manual: ca ha promote", "");
            }
        }
        "fenced" if ha::released(&ctx.paths) => c.add(checks::HA_ROLE,
            "info",
            &format!(
                "released as a standby on {}: this host holds no CA keys and changes nothing",
                rs("released_at", "?")
            ),
            "to use it as a standby again, enroll it from a primary: ca ha standby add --host <this host>",
        ),
        "fenced" => c.add(checks::HA_ROLE,
            "fail",
            &format!(
                "this control plane was fenced by a newer one: {}",
                rs("fenced_by", "?")
            ),
            "it changes nothing; re-adopt it from the new primary: ca ha standby add --host <this host> --force",
        ),
        "damaged" => c.add(checks::HA_ROLE,
            "fail",
            "ha/role.json is there but cannot be read as a role: this control plane changes nothing",
            "a standby copy: sudo ca ha standby leave --force; a primary or a lone CA: restore the file from a backup, or remove it on purpose",
        ),
        other => c.add(checks::HA_ROLE,
            "fail",
            &format!("the HA role '{other}' is not one this release knows: this control plane changes nothing"),
            "use the release that set it, or repair ha/role.json",
        ),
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
            "yes" => c.add(checks::HOST_TIME, "ok", "clock is synchronised", ""),
            "no" => c.add(
                checks::HOST_TIME,
                "warn",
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
                checks::HOST_DISK,
                "fail",
                &format!("only {free} MB free on {data}"),
                "free some space",
            );
        } else {
            c.add(
                checks::HOST_DISK,
                "ok",
                &format!("{free} MB free on {data}"),
                "",
            );
        }
    }
    let me = ca_core::audit::user_name(rustix::process::geteuid().as_raw())
        .unwrap_or_else(|| rustix::process::geteuid().as_raw().to_string());
    if rustix::fs::access(&ctx.paths.data_dir, rustix::fs::Access::WRITE_OK).is_ok() {
        c.add(
            checks::HOST_WRITABLE,
            "ok",
            &format!("{data} is writable by {me}"),
            "",
        );
    } else {
        c.add(
            checks::HOST_WRITABLE,
            "warn",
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
            checks::NOTIFICATIONS_NONE,
            "warn",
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
                checks::NOTIFICATIONS_WEBHOOKS,
                "ok",
                &format!(
                    "{} destination(s) configured (test: ca notify test)",
                    dests.len()
                ),
                "",
            );
        } else {
            c.add(
                checks::NOTIFICATIONS_WEBHOOKS,
                "fail",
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
                checks::NOTIFICATIONS_METRICS,
                "ok",
                &format!("metrics written to {metrics}"),
                "",
            );
        } else {
            let d = dir.display();
            c.add(
                checks::NOTIFICATIONS_METRICS,
                "warn",
                &format!("cannot write {metrics}"),
                &format!("make {d} writable for the ca user (and ReadWritePaths= in the unit)"),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::checks::{self, FALLBACK_HINT, hint_of};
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

    /// The `Section/id` pairs in the table of docs/rust/contract.md (the section "The `ca doctor
    /// --json` document"), sorted. A node's checks are listed once each, as `Nodes/<node>.name`.
    fn documented() -> Vec<String> {
        let doc = include_str!("../../../../docs/rust/contract.md");
        let from = doc
            .find("## The `ca doctor --json` document")
            .expect("the contract has a section for the doctor document");
        let section = &doc[from..];
        let to = section[3..].find("\n## ").map_or(section.len(), |i| i + 3);
        let mut out = Vec::new();
        for line in section[..to].lines().filter(|l| l.starts_with('|')) {
            let mut cells = line.trim().trim_matches('|').split('|').map(str::trim);
            let (Some(name), Some(checks)) = (cells.next(), cells.next()) else {
                continue;
            };
            let name = name.trim_matches('`');
            if name == "Section" || name.starts_with('-') {
                continue; // the header and the rule under it
            }
            for id in checks.split(',') {
                out.push(format!("{name}/{}", id.trim().trim_matches('`')));
            }
        }
        out.sort();
        out
    }

    #[test]
    fn a_warn_or_a_fail_always_has_a_hint_and_an_ok_or_info_may_have_none() {
        assert_eq!(hint_of("warn", ""), FALLBACK_HINT);
        assert_eq!(hint_of("fail", ""), FALLBACK_HINT);
        assert_eq!(hint_of("warn", "chmod 640 ca.conf"), "chmod 640 ca.conf");
        assert_eq!(hint_of("ok", ""), "");
        assert_eq!(hint_of("info", ""), "");
        assert_eq!(hint_of("info", "ca ha standby add"), "ca ha standby add");
    }

    #[test]
    fn the_contract_lists_exactly_the_checks_doctor_can_emit() {
        let documented = documented();
        assert!(
            documented.len() > 40,
            "the table of checks in docs/rust/contract.md was not found: {documented:?}"
        );
        let code = checks::listing();
        // a pair names one check
        for (what, list) in [("the contract", &documented), ("doctor.rs", &code)] {
            let mut once = list.clone();
            once.dedup();
            assert_eq!(&once, list, "{what} lists a check twice");
        }
        let undocumented: Vec<&String> = code.iter().filter(|c| !documented.contains(c)).collect();
        let gone: Vec<&String> = documented.iter().filter(|d| !code.contains(d)).collect();
        assert!(
            undocumented.is_empty() && gone.is_empty(),
            "docs/rust/contract.md promises these check ids for all of 2.x, and `checks` in doctor.rs \
             is what `ca doctor` can emit; they differ. Emitted but not in the contract table (a \
             new check goes in the table with its release): {undocumented:?}. In the contract but not emitted (a \
             rename or removal, which 2.x does not allow): {gone:?}"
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
                "fail",
                &format!("{n}.hostkey"),
                &format!("{n}: no pinned host key for 10.0.0.1:22, so it is not contacted"),
                &format!("check its fingerprint, then: ca node pin {n}"),
            )
        };
        let checks = [pin("a-01"), pin("b-01"), pin("c-01")];
        let out = text(&checks, false);
        assert!(
            out.contains(
                "3 nodes have no pinned host key, so they are not contacted: a-01 b-01 c-01"
            ),
            "{out}"
        );
        assert!(
            out.contains("→ check its fingerprint, then: ca node pin <name>"),
            "{out}"
        );
        assert_eq!(out.matches("✖").count(), 2, "{out}"); // the summary and the one line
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
