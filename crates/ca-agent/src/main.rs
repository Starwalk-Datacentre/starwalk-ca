//! `ca-agent` — the only program the control plane can run on this node.
//!
//! Installed as the forced command of the control plane's key:
//! `command="/usr/local/lib/ca-agent/ca-agent",restrict ssh-ed25519 AAAA...`,
//! so whatever the control plane asks for arrives in `SSH_ORIGINAL_COMMAND` and
//! is never seen by a shell. Request: `<epoch> <verb> [args...]`
//!
//! ```text
//! hello                           agent facts (version, time, distro, services)
//! csr <id> <key-type> <cn>        new private key in staging (it never leaves the node); prints the CSR
//! stage <id>                      stdin: signed cert (+chain); checked against the staged key and
//!                                 the trust bundle, then staged as <id>.crt.tmp/.key.tmp
//! trust                           stdin: CA bundle, staged as root_ca.crt.tmp (under the root pin, if the
//!                                 node has one: every certificate must chain to the pinned root)
//! crl                             stdin: the CA's revocation list, staged as ca.crl.tmp once it is known
//!                                 to come from a CA under the trust bundle, to be valid, and to be no
//!                                 older than the one here
//! activate <svc> <tpl> [<id>...]  install staged files, validate, reload, health; rollback on failure
//!                                 (without ids: only the staged trust bundle and list go live)
//! rollback <svc> <tpl> <id>...    put the previous (.prev) files back and reload
//! remove <id>                     delete a cert's files
//! inventory [<svc>...]            certs on disk and service states
//! config <svc> <tpl> <name>       stdin: a config file for the service's include_dir (from the
//!                                 node's template); validate, reload, health, rollback on failure.
//!                                 Only if allow_config = yes in /etc/ca-agent/agent.conf
//! self-update                     stdin: agent bundle (only if allowed in /etc/ca-agent/agent.conf)
//! ```
//!
//! Epoch fencing: every request carries the control plane's epoch. A request
//! with a lower epoch than the highest one seen is refused ("fenced"), so an
//! old primary cannot change anything once a promoted standby has talked to
//! this node.
//!
//! Validate and reload never come from the request: `ca-agent-priv` (the only
//! command the agent may sudo) reads them from root-owned service templates.
//!
//! A port of `node/agent/ca-agent` (1.2.x): the same requests, replies, files
//! and exit codes (docs/agent-protocol.md). Keys and CSRs are made natively;
//! the node needs no openssl.

mod activate;
mod bootstrap;

use std::io::{Read as _, Write as _};
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

use ca_agent::{
    Layout, Request, certs_of, check_trust, conf_get, crl, dec_cmp, is_file, pin, stage_cert,
    stage_chains, valid_config_name, valid_id, valid_name,
};
use ca_core::exit;
use ca_pki::keys::{KeyType, PrivateKey};
use ca_pki::x509::Cert;

/// Largest request payload read from stdin (`head -c 262144`).
const STDIN_CAP: u64 = 262_144;
/// Largest agent bundle `self-update` takes: a 2.0 bundle carries the native
/// agent for each architecture, far more than a request.
const BUNDLE_CAP: u64 = 64 << 20;

/// A refusal: `ERR <why>` and this exit code.
struct Fail(String, u8);

type Reply = Result<u8, Fail>;

fn err<T>(msg: impl Into<String>, code: u8) -> Result<T, Fail> {
    Err(Fail(msg.into(), code))
}

/// One reply line on stdout. A closed stdout is not an error worth dying for.
pub(crate) fn say(line: &str) {
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{line}");
    let _ = out.flush();
}

fn log(msg: &str) {
    ca_agent::log("ca-agent", msg);
}

fn main() -> ExitCode {
    // `ca-agent bootstrap` prepares a node, run by hand as root; over SSH the
    // arguments are never looked at (the request is SSH_ORIGINAL_COMMAND)
    let over_ssh = std::env::var_os("SSH_CONNECTION").is_some_and(|v| !v.is_empty());
    let argv: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    if !over_ssh && argv.first().is_some_and(|a| a == "bootstrap") {
        rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o022));
        return ExitCode::from(bootstrap::main(argv.get(1..).unwrap_or_default()));
    }
    // `ca-agent pin <file>` prints the pin lines of the roots in a trust file; the installer, run by
    // root, writes them to root.pin. It reads one file and changes nothing.
    if !over_ssh && argv.first().is_some_and(|a| a == "pin") {
        return pin_lines(argv.get(1).map(String::as_str));
    }
    rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o077));
    let lay = Layout::from_env("SSH_CONNECTION");
    let code = match run(&lay) {
        Ok(code) => code,
        Err(Fail(msg, code)) => {
            say(&format!("ERR {msg}"));
            code
        }
    };
    ExitCode::from(code)
}

/// `ca-agent pin <file>`: one `sha256:<hex>  # <subject>` line for each self-signed CA certificate in
/// the file. Exit 1, and nothing on stdout, when the file has none.
fn pin_lines(file: Option<&str>) -> ExitCode {
    let Some(file) = file else {
        let _ = writeln!(std::io::stderr(), "usage: ca-agent pin <trust file>");
        return ExitCode::from(64);
    };
    let text = std::fs::read(file)
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .unwrap_or_default();
    let lines = ca_pki::x509::root_pin_lines(&certs_of(&text));
    if lines.is_empty() {
        let _ = writeln!(std::io::stderr(), "no self-signed CA certificate in {file}");
        return ExitCode::from(1);
    }
    for l in lines {
        say(&l);
    }
    ExitCode::SUCCESS
}

/// The request: `SSH_ORIGINAL_COMMAND`, or the arguments when run by hand
/// (never over SSH).
fn request() -> String {
    let env = |k: &str| std::env::var_os(k).filter(|v| !v.is_empty());
    if let Some(r) = env("SSH_ORIGINAL_COMMAND") {
        return r.to_string_lossy().into_owned();
    }
    if env("SSH_CONNECTION").is_some() {
        return String::new();
    }
    std::env::args_os()
        .skip(1)
        .map(|a| a.to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join(" ")
}

fn read_trimmed(p: &Path) -> Option<String> {
    let s = std::fs::read(p).ok()?;
    Some(
        String::from_utf8_lossy(&s)
            .trim_end_matches('\n')
            .to_owned(),
    )
}

fn run(lay: &Layout) -> Reply {
    let req = request();
    let Request { epoch, verb, args } = match Request::parse(&req) {
        Ok(r) => r,
        Err((msg, code)) => return err(msg, code),
    };

    let _ = std::fs::create_dir_all(&lay.staging);
    let epoch_file = lay.state_dir.join("epoch");
    let mut seen = read_trimmed(&epoch_file)
        .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        .unwrap_or_else(|| "0".into());
    match dec_cmp(epoch, &seen) {
        std::cmp::Ordering::Less => {
            log(&format!("fenced: request epoch {epoch} < {seen} ({verb})"));
            return err(
                format!(
                    "fenced: this node follows control plane epoch {seen}, request had {epoch}"
                ),
                exit::PRECOND,
            );
        }
        std::cmp::Ordering::Greater => {
            let value = epoch.parse::<u64>().unwrap_or(0).to_string();
            let tmp = lay.state_dir.join("epoch.tmp");
            if std::fs::write(&tmp, format!("{value}\n")).is_ok() {
                let _ = std::fs::rename(&tmp, &epoch_file);
            }
            log(&format!("epoch raised {seen} -> {epoch}"));
            seen = value;
        }
        std::cmp::Ordering::Equal => {}
    }
    log(&format!("{verb} {}", args.join(" ")));

    match verb {
        "hello" | "version" => hello(lay, &seen),
        "csr" => csr(lay, &args),
        "stage" => stage(lay, &args),
        "trust" => trust(lay),
        "crl" => take_crl(lay),
        "activate" | "rollback" => activate(lay, verb, &args),
        "remove" => remove(lay, &args),
        "inventory" => inventory(lay, &args),
        "config" => config(lay, &args),
        "self-update" => self_update(lay),
        _ => err(format!("unknown verb '{verb}'"), exit::USAGE),
    }
}

fn arg<'a>(args: &[&'a str], i: usize) -> &'a str {
    args.get(i).copied().unwrap_or("")
}

// ── hello ───────────────────────────────────────────────────────────────────

/// `ID` from /etc/os-release as a shell would read it; "" without the file.
fn distro() -> String {
    let Ok(text) = std::fs::read_to_string("/etc/os-release") else {
        return String::new();
    };
    let id = text
        .lines()
        .rev()
        .find_map(|l| l.trim().strip_prefix("ID="))
        .map(|v| v.trim_matches(|c| c == '"' || c == '\''))
        .unwrap_or("");
    if id.is_empty() {
        "unknown".into()
    } else {
        id.to_owned()
    }
}

/// `openssl version`'s second field, if openssl is installed (a fact for the
/// operator; the agent does not use it).
fn openssl_version() -> String {
    Command::new("openssl")
        .arg("version")
        .env("PATH", ca_agent::PATH)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()
        .and_then(|o| {
            String::from_utf8_lossy(&o.stdout)
                .split_whitespace()
                .nth(1)
                .map(str::to_owned)
        })
        .unwrap_or_default()
}

/// The service names templates exist for here, shipped and local.
fn services(lay: &Layout) -> String {
    let mut names = std::collections::BTreeSet::new();
    for d in [
        lay.agent_dir.join("templates/services"),
        lay.conf_dir.join("services"),
    ] {
        let Ok(rd) = std::fs::read_dir(d) else {
            continue;
        };
        for e in rd.flatten() {
            let n = e.file_name().to_string_lossy().into_owned();
            if n.starts_with('.') || n.contains([',', '|']) || n.chars().any(char::is_control) {
                continue;
            }
            if let Some(stem) = n.strip_suffix(".conf") {
                names.insert(stem.to_owned());
            }
        }
    }
    names.into_iter().collect::<Vec<_>>().join(",")
}

/// What this agent can do, as `hello` reports it in `AGENT|caps|`: every verb it answers, and from
/// now on a name for each new behaviour a control plane may rely on (docs/agent-protocol.md,
/// "Capabilities"). Keep the verbs in step with the match in `run`: tests/unit/agent.bats runs
/// every one of them against this list.
const CAPS: &[&str] = &[
    "hello",
    "csr",
    "stage",
    "trust",
    "crl",
    "activate",
    "rollback",
    "remove",
    "inventory",
    "config",
    "self-update",
];

fn hello(lay: &Layout, seen: &str) -> Reply {
    let version = read_trimmed(&lay.agent_dir.join("VERSION")).unwrap_or_else(|| "0".into());
    say(&format!("AGENT|version|{version}"));
    say(&format!("AGENT|epoch|{seen}"));
    say(&format!("AGENT|time|{}", ca_core::time::now()));
    say(&format!("AGENT|distro|{}", distro()));
    say(&format!("AGENT|openssl|{}", openssl_version()));
    say(&format!("AGENT|cert_dir|{}", lay.cert_dir_conf()));
    say(&format!("AGENT|services|{}", services(lay)));
    let su = conf_get(&lay.agent_conf(), "allow_self_update").unwrap_or_else(|| "no".into());
    say(&format!("AGENT|self_update|{su}"));
    let config = if lay.allows("allow_config") {
        "yes"
    } else {
        "no"
    };
    say(&format!("AGENT|config|{config}"));
    // the pin: its keys when the node has one it can rely on, `invalid` when a file is there that it
    // cannot (so `trust` is refused until root fixes it), and no line without a pin file
    let mut caps: Vec<&str> = CAPS.to_vec();
    match pin::load(lay) {
        pin::State::Pins(pins) => {
            say(&format!("AGENT|root_pin|{}", pins.join(",")));
            caps.push("root-pin");
        }
        pin::State::Bad(_) => say("AGENT|root_pin|invalid"),
        pin::State::Absent => {}
    }
    // the revocation list the services here can read: its number and when it ends, `invalid` when the
    // file is there and cannot be read, and no line without one
    let list = lay.cert_dir().join("ca.crl");
    if is_file(&list) {
        match crl::facts(&lists_in(&list)) {
            Some((numbers, until)) => {
                say(&format!("AGENT|crl_number|{numbers}"));
                say(&format!("AGENT|crl_until|{until}"));
            }
            None => say("AGENT|crl_number|invalid"),
        }
    }
    // who controls the files sshd reads for this account: `root` once the installer sealed them
    let home = if lay.is_test() {
        Some(PathBuf::from(format!("{}/home/cert", lay.root))).filter(|h| h.is_dir())
    } else {
        ca_agent::home_of(rustix::process::geteuid().as_raw())
    };
    if let Some(home) = home {
        say(&format!("AGENT|ssh_files|{}", ca_agent::ssh_files(&home)));
    }
    say(&format!("AGENT|caps|{}", caps.join(",")));
    say("OK");
    Ok(exit::OK)
}

// ── files ───────────────────────────────────────────────────────────────────

/// A new file with this mode, replacing what was there (`install -m`).
fn put(p: &Path, data: &[u8], mode: u32) -> std::io::Result<()> {
    let _ = std::fs::remove_file(p);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(p)?;
    f.write_all(data)?;
    f.set_permissions(std::fs::Permissions::from_mode(mode))
}

/// The request payload (at most 256 KiB); None when there is none.
fn read_stdin() -> Option<Vec<u8>> {
    read_stdin_max(STDIN_CAP)
}

/// At most `cap` bytes of stdin; None when there are none.
fn read_stdin_max(cap: u64) -> Option<Vec<u8>> {
    let mut buf = Vec::new();
    std::io::stdin()
        .lock()
        .take(cap)
        .read_to_end(&mut buf)
        .ok()?;
    (!buf.is_empty()).then_some(buf)
}

fn staged(lay: &Layout, name: &str) -> PathBuf {
    lay.staging.join(name)
}

// ── csr / stage / trust ─────────────────────────────────────────────────────

fn valid_cn(cn: &str) -> bool {
    let b = cn.as_bytes();
    let Some((first, rest)) = b.split_first() else {
        return false;
    };
    (first.is_ascii_alphanumeric() || *first == b'*')
        && rest.len() <= 252
        && rest
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || b".*_:-".contains(c))
}

fn csr(lay: &Layout, args: &[&str]) -> Reply {
    let (id, kt, cn) = (arg(args, 0), arg(args, 1), arg(args, 2));
    if !valid_id(id) {
        return err("bad cert id", exit::USAGE);
    }
    if !valid_cn(cn) {
        return err("bad common name", exit::USAGE);
    }
    let Some(kt) = KeyType::from_profile(kt) else {
        return err("bad key type", exit::USAGE);
    };
    let key_path = staged(lay, &format!("{id}.key"));
    let key = PrivateKey::generate(kt).map_err(|_| Fail("key generation failed".into(), 1))?;
    let pem = ca_pki::pem::encode("PRIVATE KEY", key.pkcs8_der());
    let tmp = staged(lay, &format!("{id}.key.new"));
    put(&tmp, pem.as_bytes(), 0o600)
        .and_then(|()| std::fs::rename(&tmp, &key_path))
        .map_err(|_| Fail("key generation failed".into(), 1))?;
    let req =
        ca_pki::csr::build_pem(&key, cn).map_err(|_| Fail("CSR generation failed".into(), 1))?;
    print_raw(&req);
    say("OK");
    Ok(exit::OK)
}

pub(crate) fn print_raw(text: &str) {
    let mut out = std::io::stdout().lock();
    let _ = out.write_all(text.as_bytes());
    let _ = out.flush();
}

fn stage(lay: &Layout, args: &[&str]) -> Reply {
    let id = arg(args, 0);
    if !valid_id(id) {
        return err("bad cert id", exit::USAGE);
    }
    let key_path = staged(lay, &format!("{id}.key"));
    if !is_file(&key_path) {
        return err(format!("no staged key for {id} — request a CSR first"), 1);
    }
    let Some(input) = read_stdin() else {
        return err("no certificate on stdin", 1);
    };
    let key_pem = std::fs::read(&key_path).unwrap_or_default();
    // the staged key is the plain PKCS#8 `csr` wrote (or 1.2.x's agent did)
    let key_spki = ca_pki::pem::parse(&String::from_utf8_lossy(&key_pem))
        .into_iter()
        .find(|b| b.label == "PRIVATE KEY")
        .and_then(|b| PrivateKey::from_pkcs8(&b.der).ok())
        .map(|k| k.spki_der());
    let cert = match stage_cert(&input, key_spki.as_deref()) {
        Ok(cert) => cert,
        Err(msg) => return err(msg, 1),
    };
    let cert_dir = lay.cert_dir();
    let anchors = trust_bundle(&cert_dir)?;
    if let Err(msg) = stage_chains(&cert, &input, &anchors, ca_core::time::now()) {
        return err(msg, 1);
    }
    let wrote = put(&cert_dir.join(format!("{id}.crt.tmp")), &input, 0o644)
        .and_then(|()| put(&cert_dir.join(format!("{id}.key.tmp")), &key_pem, 0o600));
    if wrote.is_err() {
        return err(format!("cannot write to {}", cert_dir.display()), 1);
    }
    let _ = std::fs::remove_file(&key_path);
    let _ = std::fs::remove_file(staged(lay, &format!("{id}.crt")));
    say(&format!("STAGED|{id}|{}", cert.serial_hex()));
    say("OK");
    Ok(exit::OK)
}

/// The trust bundle that will be live once what is staged is: the staged one, else the live one.
fn trust_bundle(cert_dir: &Path) -> Result<Vec<u8>, Fail> {
    let mut trust = cert_dir.join("root_ca.crt.tmp");
    if !is_file(&trust) {
        trust = cert_dir.join("root_ca.crt");
    }
    if !is_file(&trust) {
        return err("no trust bundle on this node — send 'trust' first", 1);
    }
    Ok(std::fs::read(&trust).unwrap_or_default())
}

/// The revocation lists in a file; none when it cannot be read.
fn lists_in(file: &Path) -> Vec<ca_pki::crl::Crl> {
    std::fs::read(file)
        .map(|b| crl::lists_of(&String::from_utf8_lossy(&b)))
        .unwrap_or_default()
}

fn take_crl(lay: &Layout) -> Reply {
    let Some(input) = read_stdin_max(crl::CAP + 1) else {
        return err("no revocation list on stdin", 1);
    };
    if input.len() as u64 > crl::CAP {
        return err("the revocation list is larger than 256 KiB", 1);
    }
    let cert_dir = lay.cert_dir();
    let bundle = certs_of(&String::from_utf8_lossy(&trust_bundle(&cert_dir)?));
    // a bundle that was here before the pin, or was put here by hand, vouches for nothing
    let pinned = match pin::load(lay) {
        pin::State::Absent => Ok(()),
        pin::State::Bad(msg) => Err(msg),
        pin::State::Pins(pins) => pin::check(&pins, &bundle),
    };
    let mut have = lists_in(&cert_dir.join("ca.crl"));
    have.extend(lists_in(&cert_dir.join("ca.crl.tmp")));
    let checked = pinned.and_then(|()| crl::check(&input, &bundle, &have, ca_core::time::now()));
    let lists = match checked {
        Ok(lists) => lists,
        Err(msg) => {
            log(&format!("crl refused: {msg}"));
            return err(msg, 1);
        }
    };
    let Some((numbers, until)) = crl::facts(&lists) else {
        return err("the revocation list has no number or no end", 1);
    };
    let staged_list = cert_dir.join("ca.crl.tmp");
    if put(&staged_list, crl::file_of(&lists).as_bytes(), 0o644).is_err() {
        return err(format!("cannot write to {}", cert_dir.display()), 1);
    }
    say(&format!("CRL|{numbers}|{until}"));
    say("OK");
    Ok(exit::OK)
}

fn trust(lay: &Layout) -> Reply {
    let Some(input) = read_stdin() else {
        return err("no bundle on stdin", 1);
    };
    if let Err(msg) = check_trust(&input) {
        return err(msg, 1);
    }
    // a node with a root pin takes only a bundle that chains to it; a pin file it cannot rely on
    // refuses everything, since waving the bundle through would turn the pin off
    match pin::load(lay) {
        pin::State::Absent => {}
        pin::State::Bad(msg) => {
            log(&format!("trust refused: {msg}"));
            return err(msg, 1);
        }
        pin::State::Pins(pins) => {
            if let Err(msg) = pin::check(&pins, &certs_of(&String::from_utf8_lossy(&input))) {
                log(&format!("trust refused: {msg}"));
                return err(msg, 1);
            }
        }
    }
    let cert_dir = lay.cert_dir();
    if put(&cert_dir.join("root_ca.crt.tmp"), &input, 0o644).is_err() {
        return err(format!("cannot write to {}", cert_dir.display()), 1);
    }
    let _ = std::fs::remove_file(staged(lay, "trust.pem"));
    say("OK");
    Ok(exit::OK)
}

// ── activate / rollback ─────────────────────────────────────────────────────

/// The template file for a service: the node's own first, then the shipped one.
fn template_file(lay: &Layout, svc: &str, tpl: &str) -> Option<PathBuf> {
    lay.template_candidates(svc, tpl)
        .into_iter()
        .find(|c| is_file(c))
}

fn mode_value(s: &str) -> Option<u32> {
    let digits = s.strip_prefix('0').filter(|d| d.len() == 3).unwrap_or(s);
    if digits.len() != 3 || !digits.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        return None;
    }
    u32::from_str_radix(digits, 8).ok()
}

fn activate(lay: &Layout, verb: &str, args: &[&str]) -> Reply {
    let (svc, tpl) = (arg(args, 0), arg(args, 1));
    if !(valid_name(svc) && valid_name(tpl)) {
        return err("bad service/template name", exit::USAGE);
    }
    let ids: Vec<String> = args
        .get(2..)
        .unwrap_or_default()
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    let cert_dir = lay.cert_dir();
    let shared = activate::SHARED
        .iter()
        .any(|(name, _)| is_file(&cert_dir.join(format!("{name}.tmp"))));
    if ids.is_empty() && !(verb == "activate" && shared) {
        return err("no cert ids", exit::USAGE);
    }
    if let Some(bad) = ids.iter().find(|id| !valid_id(id)) {
        return err(format!("bad cert id: {bad}"), exit::USAGE);
    }
    let Some(f) = template_file(lay, svc, tpl) else {
        return err(
            format!(
                "no service template for '{svc}' ('{tpl}') on this node — add {}",
                lay.conf_dir
                    .join("services")
                    .join(format!("{svc}.conf"))
                    .display()
            ),
            exit::PRECOND,
        );
    };
    let get = |k: &str| conf_get(&f, k);
    let format = get("format").unwrap_or_else(|| "separate".into());
    let km = get("key_mode").unwrap_or_else(|| "0600".into());
    let cm = get("cert_mode").unwrap_or_else(|| "0644".into());
    let health = get("health").unwrap_or_default();
    let validate = get("validate").unwrap_or_default();
    if get("reload").unwrap_or_default().is_empty() {
        return err(
            format!("service template {} has no reload command", f.display()),
            exit::PRECOND,
        );
    }
    let (Some(key_mode), Some(cert_mode), true) = (
        mode_value(&km),
        mode_value(&cm),
        matches!(format.as_str(), "separate" | "combined"),
    ) else {
        return err(format!("bad values in {}", f.display()), exit::PRECOND);
    };
    let plan = activate::Plan {
        service: svc.to_owned(),
        template: tpl.to_owned(),
        dir: cert_dir,
        key_mode,
        cert_mode,
        combined: format == "combined",
        validate: !validate.is_empty(),
        health,
        own: !get("owner").unwrap_or_default().is_empty(),
        rollback: verb == "rollback",
        ids,
    };
    Ok(activate::run(lay, &plan))
}

// ── remove / inventory ──────────────────────────────────────────────────────

fn remove(lay: &Layout, args: &[&str]) -> Reply {
    let id = arg(args, 0);
    if !valid_id(id) {
        return err("bad cert id", exit::USAGE);
    }
    let cert_dir = lay.cert_dir();
    for ext in ["crt", "key", "pem"] {
        for suffix in ["", ".prev", ".tmp"] {
            let _ = std::fs::remove_file(cert_dir.join(format!("{id}.{ext}{suffix}")));
        }
    }
    let _ = std::fs::remove_file(staged(lay, &format!("{id}.key")));
    let _ = std::fs::remove_file(staged(lay, &format!("{id}.crt")));
    say("OK");
    Ok(exit::OK)
}

fn service_state(svc: &str) -> String {
    Command::new("systemctl")
        .args(["is-active", svc])
        .env("PATH", ca_agent::PATH)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map(|o| {
            String::from_utf8_lossy(&o.stdout)
                .trim_end_matches('\n')
                .to_owned()
        })
        .unwrap_or_default()
}

fn inventory(lay: &Layout, args: &[&str]) -> Reply {
    for svc in args.iter().filter(|s| valid_name(s)) {
        say(&format!("SVC|{svc}|{}", service_state(svc)));
    }
    let now = ca_core::time::now();
    let mut names: Vec<String> = std::fs::read_dir(lay.cert_dir())
        .map(|rd| {
            rd.flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .filter(|n| !n.starts_with('.'))
                .filter_map(|n| n.strip_suffix(".crt").map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    for name in names {
        let path = lay.cert_dir().join(format!("{name}.crt"));
        if name == "root_ca"
            || !is_file(&path)
            || name.contains('|')
            || name.chars().any(char::is_control)
        {
            continue;
        }
        let (end, end_epoch, serial) = match Cert::load(&path) {
            Some(c) => (
                ca_core::time::Utc::from_unix(c.not_after()).openssl(),
                c.not_after(),
                c.serial_hex(),
            ),
            None => (String::new(), 0, String::new()),
        };
        say(&format!(
            "CERT|{name}|{}|{end}|{serial}",
            (end_epoch - now) / 3600
        ));
    }
    say(&format!("TIME|{now}"));
    say("END");
    Ok(exit::OK)
}

// ── config / self-update ────────────────────────────────────────────────────

fn priv_merged(lay: &Layout, args: &[&str]) -> (i32, String) {
    ca_agent::run_merged(ca_agent::priv_command(lay, args))
}

/// The last line of some output (`tail -1`).
fn tail1(out: &str) -> String {
    out.trim_end_matches('\n')
        .rsplit('\n')
        .next()
        .unwrap_or("")
        .to_owned()
}

fn config(lay: &Layout, args: &[&str]) -> Reply {
    let (svc, tpl, name) = (arg(args, 0), arg(args, 1), arg(args, 2));
    if !(valid_name(svc) && valid_name(tpl)) {
        return err("bad service/template name", exit::USAGE);
    }
    if !valid_config_name(name) {
        return err("bad config file name", exit::USAGE);
    }
    if !lay.allows("allow_config") {
        return err(
            "installing config is disabled on this node (set allow_config = yes in /etc/ca-agent/agent.conf)",
            exit::PRECOND,
        );
    }
    let Some(f) = template_file(lay, svc, tpl) else {
        return err(
            format!("no service template for '{svc}' ('{tpl}') on this node"),
            exit::PRECOND,
        );
    };
    let Some(input) = read_stdin() else {
        return err("no config on stdin", 1);
    };
    if input
        .iter()
        .any(|&b| b != b'\n' && b != b'\t' && (b < 0x20 || b == 0x7f))
    {
        return err("config must be plain text", exit::USAGE);
    }
    let staged_file = staged(lay, &format!("config-{name}"));
    if put(&staged_file, &input, 0o600).is_err() {
        return err("no config on stdin", 1);
    }
    let staged_str = staged_file.to_string_lossy().into_owned();
    let (rc, out) = priv_merged(lay, &["config-install", svc, tpl, name, &staged_str]);
    let _ = std::fs::remove_file(&staged_file);
    if rc != 0 {
        return err(tail1(&out), u8::try_from(rc).unwrap_or(1));
    }
    let out = out.trim_end_matches('\n');
    if let Some(path) = out.strip_prefix("UNCHANGED|") {
        say(&format!("CONFIG|{name}|unchanged|{path}"));
        say("OK");
        return Ok(exit::OK);
    }
    let mut parts = out.splitn(3, '|').skip(1);
    let target = parts.next().unwrap_or("").to_owned();
    let state = parts.next().unwrap_or("").to_owned();
    let undo = |reload: bool| {
        let _ = priv_merged(lay, &["config-restore", svc, tpl, name]);
        if reload {
            let _ = priv_merged(lay, &["reload", svc, tpl]);
        }
    };
    let (rc, vout) = priv_merged(lay, &["validate", svc, tpl]);
    if rc != 0 && rc != 125 {
        undo(false);
        return err(
            format!(
                "validate failed, previous config restored: {}",
                tail1(&vout)
            ),
            1,
        );
    }
    let (rc, rout) = priv_merged(lay, &["reload", svc, tpl]);
    if rc != 0 {
        undo(true);
        return err(
            format!("reload failed, previous config restored: {}", tail1(&rout)),
            1,
        );
    }
    let health = conf_get(&f, "health").unwrap_or_default();
    if !health.is_empty() {
        let mut hout = String::new();
        let mut healthy = false;
        for _ in 0..3 {
            std::thread::sleep(std::time::Duration::from_secs(1));
            if let Some(c) = ca_agent::command_line(&health) {
                let (rc, o) = ca_agent::run_merged(c);
                hout = o;
                if rc == 0 {
                    healthy = true;
                    break;
                }
            }
        }
        if !healthy {
            undo(true);
            let shown = if hout.is_empty() { health } else { hout };
            return err(
                format!(
                    "health check failed, previous config restored: {}",
                    tail1(&shown)
                ),
                1,
            );
        }
    }
    say(&format!("CONFIG|{name}|{state}|{target}"));
    say("OK");
    Ok(exit::OK)
}

fn self_update(lay: &Layout) -> Reply {
    if !lay.allows("allow_self_update") {
        return err(
            "self-update is disabled on this node (set allow_self_update = yes in /etc/ca-agent/agent.conf)",
            exit::PRECOND,
        );
    }
    let Some(input) = read_stdin_max(BUNDLE_CAP + 1) else {
        return err("no bundle on stdin", 1);
    };
    if input.len() as u64 > BUNDLE_CAP {
        return err("bundle too large", 1);
    }
    let b = staged(lay, "bundle.sh");
    if put(&b, &input, 0o600).is_err() {
        return err("no bundle on stdin", 1);
    }
    // always through sudo, as 1.2.x: the bundle installs as root
    let ok = Command::new("sudo")
        .arg("-n")
        .arg(lay.priv_path())
        .arg("self-update")
        .arg(&b)
        .env("PATH", ca_agent::PATH)
        .stdin(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if !ok {
        return err("self-update failed", 1);
    }
    let _ = std::fs::remove_file(&b);
    say("OK");
    Ok(exit::OK)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epochs_compare_by_value() {
        use std::cmp::Ordering::*;
        assert_eq!(dec_cmp("5", "007"), Less);
        assert_eq!(dec_cmp("010", "10"), Equal);
        assert_eq!(dec_cmp("999999999", "1000000000000000000000000"), Less);
        assert_eq!(dec_cmp("0", "0"), Equal);
    }

    #[test]
    fn modes_and_names() {
        assert_eq!(mode_value("0640"), Some(0o640));
        assert_eq!(mode_value("600"), Some(0o600));
        assert_eq!(mode_value("0800"), None);
        assert_eq!(mode_value("00600"), None);
        assert!(valid_cn("*.example.test") && valid_cn("10.0.0.1") && !valid_cn("-x"));
        assert!(!valid_cn("a b") && !valid_cn(""));
        assert_eq!(tail1("a\nb\n\n"), "b");
        assert_eq!(tail1("a\nb\n"), "b");
    }
}
