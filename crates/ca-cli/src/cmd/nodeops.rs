//! The node verbs that talk to nodes (commands/node.sh): `node add` (enrollment
//! through the bootstrap window), `node pin`, `node set`, `node upgrade` and
//! `node bundle`.

use ca_core::registry::Kind;
use ca_core::render::Mark;
use std::path::{Path, PathBuf};
use std::time::Duration;

use ca_core::json::{self, Value, get, json, tostring};
use ca_core::registry::{Registry, route_apps, with};
use ca_core::secret::{self, Secret};
use ca_core::{Fail, exit};
use ca_ssh::client::{Auth, Dest, Options, shell_quote};
use ca_ssh::known_hosts::{self, host_pattern};
use zeroize::Zeroizing;

use super::{confirm, die, flag, print_json, usage};
use crate::Ctx;
use crate::bundle;
use crate::remote::{self, Link, agent_raw, hello_json};
use crate::spec::{CommandSpec, Parsed};

const DETECT_SH: &str = include_str!("../../scripts/remote/detect.sh");
const CLOSE_BOOTSTRAP_SH: &str = include_str!("../../scripts/remote/close-bootstrap.sh");

// ── host keys ───────────────────────────────────────────────────────────────

/// `ssh_scan <host> <port>`
fn scan(host: &str, port: &str) -> Vec<(String, String)> {
    port.parse::<u16>().map_or_else(
        |_| Vec::new(),
        |p| ca_ssh::conn::scan(host, p, Duration::from_secs(5)),
    )
}

/// `ssh_fingerprints`
fn fingerprints(keys: &[(String, String)]) -> Vec<String> {
    keys.iter()
        .filter_map(|(t, k)| known_hosts::fingerprint(t, k))
        .collect()
}

/// `ssh_pinned_keys <host> <port>`
pub(super) fn pinned(ctx: &Ctx, host: &str, port: &str) -> Vec<(String, String)> {
    remote::prepare(&ctx.paths);
    known_hosts::pinned_keys(&ctx.paths.known_hosts, &host_pattern(host, port))
}

/// The pinned fingerprints, space separated (`... | ssh_fingerprints | paste -sd' '`).
fn pinned_fps(ctx: &Ctx, host: &str, port: &str) -> String {
    fingerprints(&pinned(ctx, host, port)).join(" ")
}

/// `grep -qxF -f <(printf '%s\n' "$scanned") <<< "$pinned"`: a pinned key is among the scanned.
fn any_of(pinned: &[(String, String)], scanned: &[(String, String)]) -> bool {
    pinned.iter().any(|k| scanned.contains(k))
}

/// `ssh_unpin <host> <port>`
fn unpin(ctx: &Ctx, host: &str, port: &str) {
    remote::prepare(&ctx.paths);
    let _ = known_hosts::unpin(&ctx.paths.known_hosts, &host_pattern(host, port));
}

/// `ssh_pin <host> <port> [expected-fingerprint] [extra-port...]`: pin the key
/// the host presents on `port`, for `port` and every extra port (the bootstrap
/// port and the regular one are the same sshd). Already pinned and unchanged:
/// nothing to do; pinned but different: refused; new: it must match the
/// expected fingerprint, or be confirmed.
pub(super) fn ssh_pin(
    ctx: &Ctx,
    p: &Parsed,
    host: &str,
    port: &str,
    expected: &str,
    extra_ports: &[String],
) -> Result<bool, Fail> {
    let o = &ctx.out;
    remote::prepare(&ctx.paths);
    let scanned = scan(host, port);
    if scanned.is_empty() {
        o.err(&format!("Could not read a host key from {host}:{port}"));
        o.stderr(
            "    Check the address and port, and that sshd answers there. A new node's bootstrap\n    window is open for 15 minutes: run the node installer again to open it.\n",
        );
        return Ok(false);
    }
    let fps = fingerprints(&scanned);
    let have = pinned(ctx, host, port);
    if have.is_empty() {
        if expected.is_empty() {
            o.say(&format!("  Host key fingerprints for {host}:{port}:"));
            for f in &fps {
                o.say(&format!("    {f}"));
            }
            o.say("  Compare with the node's: ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub");
            if !confirm(ctx, p, "Trust this host key?")? {
                o.err("Host key not trusted — aborting");
                return Ok(false);
            }
        } else {
            if !fps.iter().any(|f| f == expected) {
                o.err(&format!(
                    "Host key for {host}:{port} does not match --host-key-fp {expected}"
                ));
                o.err(&format!("  presented: {}", fps.join(" ")));
                return Ok(false);
            }
            o.ok("Host key matches the expected fingerprint");
        }
    } else if have == scanned || any_of(&have, &scanned) {
        o.ok(&format!("Host key for {host}:{port} already pinned"));
    } else {
        o.err(&format!(
            "HOST KEY CHANGED for {host}:{port} — refusing to connect (possible man-in-the-middle)."
        ));
        o.err(&format!("  pinned:    {}", fingerprints(&have).join(" ")));
        o.err(&format!("  presented: {}", fps.join(" ")));
        o.err("  If the node was legitimately rebuilt: ca node pin <name> --reset");
        return Ok(false);
    }
    for pt in std::iter::once(port).chain(extra_ports.iter().map(String::as_str)) {
        if !pinned(ctx, host, pt).is_empty() {
            continue;
        }
        let pat = host_pattern(host, pt);
        for (t, k) in &scanned {
            let _ = ca_ssh::client::append_pin(&ctx.paths.known_hosts, &pat, t, k);
        }
    }
    Ok(true)
}

/// `ca node pin --reset`: pin the key the host presents now in place of the one pinned, but only
/// after it is confirmed (the fingerprint given with `--host-key-fp`, or a yes once the operator
/// has seen it). The old pin stays until then, so a reset that is refused, fails, or finds the node
/// down leaves a host that is refused, never one that is trusted on first contact.
fn ssh_repin(ctx: &Ctx, p: &Parsed, host: &str, port: &str, expected: &str) -> Result<bool, Fail> {
    let o = &ctx.out;
    remote::prepare(&ctx.paths);
    let scanned = scan(host, port);
    if scanned.is_empty() {
        o.err(&format!("Could not read a host key from {host}:{port}"));
        o.stderr(
            "    The pinned key was left as it was. Check the address and port, and that sshd answers there.\n",
        );
        return Ok(false);
    }
    let fps = fingerprints(&scanned);
    let have = pinned(ctx, host, port);
    if any_of(&have, &scanned) {
        o.ok(&format!("Host key for {host}:{port} already pinned"));
        return Ok(true);
    }
    if !have.is_empty() {
        o.say(&format!(
            "  Pinned until now: {}",
            fingerprints(&have).join(" ")
        ));
    }
    if expected.is_empty() {
        o.say(&format!("  Host key fingerprints for {host}:{port} now:"));
        for f in &fps {
            o.say(&format!("    {f}"));
        }
        o.say("  Compare with the node's: ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub");
        if !confirm(ctx, p, "Trust this host key instead of the pinned one?")? {
            o.err("Host key not trusted — the old pin was kept");
            return Ok(false);
        }
    } else if fps.iter().any(|f| f == expected) {
        o.ok("Host key matches the expected fingerprint");
    } else {
        o.err(&format!(
            "Host key for {host}:{port} does not match --host-key-fp {expected}"
        ));
        o.err(&format!("  presented: {}", fps.join(" ")));
        o.err("  The old pin was kept");
        return Ok(false);
    }
    unpin(ctx, host, port);
    let pat = host_pattern(host, port);
    for (t, k) in &scanned {
        let _ = ca_ssh::client::append_pin(&ctx.paths.known_hosts, &pat, t, k);
    }
    Ok(true)
}

// ── small helpers ───────────────────────────────────────────────────────────

/// `$((10#$port))`: a port as the number it is.
fn port_num(s: &str) -> String {
    s.trim_start_matches('0')
        .parse::<u64>()
        .map_or_else(|_| "0".to_owned(), |n| n.to_string())
}

/// `.ssh_port // 22 | tostring`
fn node_port(n: &Value) -> String {
    json::get_or(n, "ssh_port", "22")
}

fn node_ip(n: &Value) -> String {
    tostring(get(n, "ip").unwrap_or(&Value::Null))
}

/// A JSON array of strings.
fn strings(v: &[String]) -> Value {
    Value::Array(v.iter().map(|s| Value::String(s.clone())).collect())
}

/// The last `n` non-blank lines, joined by spaces (`grep -v '^[[:space:]]*$' | tail -n | paste -sd' '`).
fn tail_joined(text: &str, n: usize) -> String {
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    lines
        .get(lines.len().saturating_sub(n)..)
        .unwrap_or_default()
        .join(" ")
}

/// `grep -E '^\[agent\]' | sed 's/^/    /'`
fn agent_lines(ctx: &Ctx, text: &str) {
    let lines: String = text
        .lines()
        .filter(|l| l.starts_with("[agent]"))
        .map(|l| format!("    {l}\n"))
        .collect();
    ctx.out.data(&lines);
}

/// `registry_write <filter>` with the registry as it is under the lock.
fn reg_update(
    ctx: &Ctx,
    p: &Parsed,
    change: impl FnOnce(&Value) -> Value,
) -> Result<Registry, Fail> {
    let lock = ca_core::registry::lock(&ctx.paths)?;
    let mut reg = ca_core::registry::require(&ctx.paths)?;
    let new = change(&reg.doc);
    reg.write(&super::wopts(ctx, p), Some(&lock), new)?;
    Ok(reg)
}

/// Each node matching `pick`, changed by `f`.
fn map_nodes(doc: &Value, pick: impl Fn(&Value) -> bool, f: impl Fn(&Value) -> Value) -> Value {
    let nodes: Vec<Value> = get(doc, "nodes")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .map(|n| if pick(n) { f(n) } else { n.clone() })
                .collect()
        })
        .unwrap_or_default();
    with(doc, "nodes", Value::Array(nodes))
}

/// `(.nodes[] | select(.ip == $ip and (.ssh_port // 22 | tostring) == $port
/// and (.cert_user // "cert") == $user)).agent = $v`: every entry that logs in
/// to that account talks to the same agent.
fn record_agent(
    ctx: &Ctx,
    p: &Parsed,
    ip: &str,
    port: &str,
    user: &str,
    v: &str,
) -> Result<(), Fail> {
    reg_update(ctx, p, |doc| {
        map_nodes(
            doc,
            |n| {
                get(n, "ip").is_some_and(|x| json::eq(x, &json!(ip)))
                    && node_port(n) == port
                    && json::get_or(n, "cert_user", "cert") == user
            },
            |n| with(n, "agent", json!(v)),
        )
    })
    .map(|_| ())
}

/// `--pass-file`: what root opened before dropping privileges, or the file.
pub(super) fn pass_from_file(ctx: &mut Ctx, path: &str) -> Option<Secret> {
    use std::io::Read as _;
    if let Some(i) = ctx.opened.files.iter().position(|(p, _)| p == path) {
        let (_, mut f) = ctx.opened.files.remove(i);
        let mut buf = Zeroizing::new(Vec::new());
        f.read_to_end(&mut buf).ok()?;
        return secret::first_line(&buf);
    }
    secret::read_secret(Path::new(path))
}

// ── node add ────────────────────────────────────────────────────────────────

/// How far an enrollment got: what a failure leaves behind.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    Start,
    /// a key pair exists here that no node trusts yet
    Keygen,
    Pubkey,
    /// the node trusts the key
    AccessOk,
    Done,
}

/// `_node_add_on_exit`
fn on_fail(ctx: &Ctx, stage: Stage, key: &Path) {
    let o = &ctx.out;
    match stage {
        Stage::Keygen | Stage::Pubkey => {
            let _ = std::fs::remove_file(key);
            let _ = std::fs::remove_file(pub_path(key));
            o.err("Enrollment failed — generated keypair removed, safe to retry");
        }
        Stage::AccessOk => {
            o.err("Enrollment failed after the node accepted the key.");
            o.err(&format!(
                "  Key kept at {} — the node now trusts it.",
                key.display()
            ));
            o.err("  Check the bootstrap cleanup on the node, then retry registration.");
        }
        Stage::Start | Stage::Done => {}
    }
}

pub(super) fn pub_path(key: &Path) -> PathBuf {
    let mut s = key.as_os_str().to_owned();
    s.push(".pub");
    PathBuf::from(s)
}

/// `node_add`
pub(super) fn add(ctx: &mut Ctx, p: &Parsed) -> Result<u8, Fail> {
    let name = p.get("NAME").to_owned();
    let key = ctx.paths.keys_dir.join(format!("{name}_ed25519"));
    let mut stage = Stage::Start;
    // as 1.2.x's EXIT trap: the reason first, then what the failure left behind
    match add_steps(ctx, p, &name, &key, &mut stage) {
        Ok(exit::OK) => Ok(exit::OK),
        Ok(code) => {
            on_fail(ctx, stage, &key);
            Ok(code)
        }
        Err(f) => {
            if !f.msg.is_empty() {
                ctx.out.err(&f.msg);
            }
            on_fail(ctx, stage, &key);
            Err(Fail::quiet(f.code))
        }
    }
}

#[allow(clippy::too_many_lines)]
fn add_steps(
    ctx: &mut Ctx,
    p: &Parsed,
    name: &str,
    key: &Path,
    stage: &mut Stage,
) -> Result<u8, Fail> {
    let ip = p.get("IP").to_owned();
    let bport = p.get("PORT").to_owned();
    let buser = p.get("BUSER").to_owned();
    let ssh_port = port_num(p.get("SSH_PORT"));
    let host_fp = p.get("HOST_FP").to_owned();
    let cert_user = p.get("CERT_USER").to_owned();

    let reg = ca_core::registry::require(&ctx.paths)?;
    if reg.node(name).is_some() {
        return Err(die(
            exit::FAIL,
            format!(
                "Node '{name}' is already enrolled — re-enrolling? Run: ca node rm {name} --purge"
            ),
        ));
    }
    if key.symlink_metadata().is_ok() {
        return Err(die(
            exit::FAIL,
            format!(
                "Key already exists at {} — re-enrolling? Run: ca node rm {name} --purge",
                key.display()
            ),
        ));
    }

    ctx.out.info(&format!("Checking {ip}:{bport} ..."));
    if !remote::tcp_probe(&ip, &bport, 5) {
        return Err(die(
            exit::FAIL,
            format!(
                "Cannot reach {ip}:{bport} — has the node installer been run, and is the bootstrap window still open?"
            ),
        ));
    }
    ctx.out.ok("Node reachable");

    if p.dry_run {
        let fps = fingerprints(&scan(&ip, &bport));
        let o = &ctx.out;
        o.say(&format!(
            "[dry-run] would pin host key ({}), generate {},",
            fps.join(" "),
            key.display()
        ));
        o.say(&format!(
            "          install it for '{cert_user}' on {ip}, close the bootstrap window"
        ));
        o.say(&format!(
            "          and register '{name}' (ssh port {ssh_port}). Nothing was changed."
        ));
        if o.json {
            print_json(
                ctx,
                &json!({"ok": true, "dry_run": true, "node": name, "ip": ip,
                        "host_key_fingerprints": fps}),
            );
        }
        return Ok(exit::OK);
    }

    // the bootstrap password: never in argv or the environment of anything
    let pass_file = p.get("PASS_FILE").to_owned();
    let flag_pass = p.get("BPASS").to_owned();
    let pass: Secret = if !pass_file.is_empty() {
        pass_from_file(ctx, &pass_file)
            .ok_or_else(|| die(exit::USAGE, format!("Cannot read --pass-file {pass_file}")))?
    } else if let Some(v) = std::env::var("SSHPASS").ok().filter(|v| !v.is_empty()) {
        Zeroizing::new(v)
    } else if !flag_pass.is_empty() {
        ctx.out.warn(
            "--pass is deprecated: the password is visible in 'ps' and shell history. Use --pass-file or SSHPASS.",
        );
        Zeroizing::new(flag_pass)
    } else {
        secret::prompt_hidden(&format!("  Bootstrap password for {buser}@{ip}: "), false)
            .unwrap_or_default()
    };
    if pass.is_empty() {
        return Err(die(
            exit::USAGE,
            "No bootstrap password given (--pass-file, SSHPASS or prompt)",
        ));
    }

    // pin the host key before sending any secret to it
    ctx.out.info("Verifying host key...");
    if !ssh_pin(
        ctx,
        p,
        &ip,
        &bport,
        &host_fp,
        std::slice::from_ref(&ssh_port),
    )? {
        return Err(Fail::quiet(exit::FAIL));
    }
    let host_fps = pinned_fps(ctx, &ip, &bport);

    ctx.out.info(&format!("Generating keypair for {name}..."));
    *stage = Stage::Keygen;
    let made = ca_ssh::keygen::ed25519(&format!("ca@{name}")).map_err(|e| die(exit::FAIL, e))?;
    write_keypair(&ctx.paths.keys_dir, key, &made)
        .map_err(|e| die(exit::FAIL, format!("Cannot write {}: {e}", key.display())))?;
    ctx.out.ok("Keypair generated");

    // one login to the bootstrap window for detection, installation and closing
    let boot = bootstrap_link(ctx, &ip, &bport, &buser, None, pass);
    ctx.out.info("Detecting node distro...");
    let raw = boot.exec("bash", DETECT_SH.as_bytes());
    ctx.out.stderr(&String::from_utf8_lossy(&raw.stderr));
    if raw.code != 0 {
        return Err(die(
            exit::FAIL,
            "Bootstrap login failed (wrong password, or the window closed?)",
        ));
    }
    let raw_out = String::from_utf8_lossy(&raw.stdout);
    let Some(result) = raw_out.lines().rev().find(|l| l.starts_with("RESULT:")) else {
        return Err(die(exit::FAIL, "Could not detect node distro"));
    };
    let rest = result.strip_prefix("RESULT:").unwrap_or_default();
    let (family, ssh_svc) = rest.split_once('|').unwrap_or((rest, ""));
    // remote-supplied values are spliced into a remote command below
    if !matches!(family, "debian" | "rhel" | "arch" | "unknown") {
        return Err(die(
            exit::FAIL,
            format!("Unexpected distro family from node: {family}"),
        ));
    }
    if !matches!(ssh_svc, "ssh" | "sshd") {
        return Err(die(
            exit::FAIL,
            format!("Unexpected ssh service from node: {ssh_svc}"),
        ));
    }
    ctx.out
        .info(&format!("Node distro: {family} (ssh service: {ssh_svc})"));

    ctx.out
        .info(&format!("Installing the node agent for {cert_user}..."));
    *stage = Stage::Pubkey;
    let b = bundle::build(&ctx.paths).map_err(|e| die(exit::FAIL, e))?;
    // the node pins this CA's root: from now on its trust verb takes only a bundle under it
    let pins = super::pki::root_pins(ctx);
    if pins.is_empty() {
        ctx.out.warn(
            "No self-signed root in the trust bundle: the node pins the root it gets first, at its next upgrade",
        );
    }
    let mut args = vec![
        "--cert-user".to_owned(),
        cert_user.clone(),
        "--pubkey".to_owned(),
        made.public_line.clone(),
    ];
    for pin in pins {
        args.push("--root-pin".to_owned());
        args.push(pin);
    }
    let cmd = format!(
        "sudo -n bash -s -- {}",
        args.iter()
            .map(|a| shell_quote(a))
            .collect::<Vec<_>>()
            .join(" ")
    );
    let inst = boot.exec(&cmd, &b.script);
    let both = format!(
        "{}{}",
        String::from_utf8_lossy(&inst.stdout),
        String::from_utf8_lossy(&inst.stderr)
    );
    if inst.code != 0 {
        return Err(die(
            exit::FAIL,
            format!(
                "Agent installation failed on the node: {}",
                tail_joined(&both, 3)
            ),
        ));
    }
    agent_lines(ctx, &both);
    ctx.out
        .ok("Agent installed; the CA key can only run the agent on this node");

    // through the node's regular ssh port, the way every later call reaches it
    ctx.out.info("Verifying the agent answers on the CA key...");
    let epoch = remote::epoch(&reg.doc);
    let opts = remote::options(&ctx.paths);
    let probe = Link::new(
        name,
        Dest {
            host: ip.clone(),
            port: ssh_port.parse().unwrap_or(22),
            user: cert_user.clone(),
        },
        Auth::Key(key.to_path_buf()),
        opts,
        &epoch,
    );
    let hello = probe.exec(&format!("{epoch} hello"), b"");
    drop(probe);
    ctx.out.stderr(&String::from_utf8_lossy(&hello.stderr));
    let hello_out = String::from_utf8_lossy(&hello.stdout);
    if !hello_out.lines().any(|l| l == "OK") {
        return Err(die(
            exit::FAIL,
            format!(
                "The agent did not answer over the new key — is {ip}:{ssh_port} the node's regular ssh port (--ssh-port), and does its sshd allow key logins? {}",
                hello_out.lines().last().unwrap_or("")
            ),
        ));
    }
    let agent_version = hello_out
        .lines()
        .find_map(|l| l.strip_prefix("AGENT|version|"))
        .unwrap_or("")
        .to_owned();
    if !ca_proto::valid_agent_version(&agent_version) {
        return Err(die(
            exit::FAIL,
            "The node's agent reported an invalid version — not registering it",
        ));
    }
    *stage = Stage::AccessOk;
    ctx.out
        .ok(&format!("Agent {agent_version} answering as {cert_user}"));

    ctx.out.info("Closing bootstrap window...");
    let close = boot.exec(
        &format!(
            "bash -s -- {} {}",
            shell_quote(ssh_svc),
            shell_quote(&buser)
        ),
        CLOSE_BOOTSTRAP_SH.as_bytes(),
    );
    drop(boot);
    ctx.out.data(&String::from_utf8_lossy(&close.stdout));
    ctx.out.stderr(&String::from_utf8_lossy(&close.stderr));
    if close.code != 0 {
        return Err(Fail::quiet(u8::try_from(close.code).unwrap_or(exit::FAIL)));
    }
    // the window's sshd stops a moment after its session: confirm the port is really shut
    if bport != ssh_port {
        for _ in 0..12 {
            if !remote::tcp_probe(&ip, &bport, 1) {
                break;
            }
            std::thread::sleep(Duration::from_secs(1));
        }
        if remote::tcp_probe(&ip, &bport, 1) {
            ctx.out.warn(&format!(
                "Bootstrap port {bport} still answers — the node closes it by itself within 15 minutes"
            ));
        } else {
            ctx.out.ok(&format!("Bootstrap port {bport} closed"));
        }
    }

    ctx.out.info("Registering node...");
    let ts = ca_core::time::Utc::from_unix(ca_core::time::now()).iso();
    let entry = json!({
        "name": name, "ip": ip, "ssh_port": ssh_port.parse::<u64>().unwrap_or(22),
        "cert_user": cert_user, "key": key.display().to_string(), "fingerprint": made.fingerprint,
        "host_key_fp": host_fps, "distro_family": family, "agent": agent_version,
        "services": [], "enrolled_at": ts, "status": "enrolled",
    });
    let e2 = entry.clone();
    let reg = reg_update(ctx, p, move |doc| {
        let mut nodes: Vec<Value> = get(doc, "nodes")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter(|n| get(n, "name").and_then(Value::as_str) != Some(name))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        nodes.push(e2);
        with(doc, "nodes", Value::Array(nodes))
    })?;
    *stage = Stage::Done;
    ctx.out.ok("Node registered");

    if ctx.out.json {
        let n = reg.node(name).cloned().unwrap_or(entry);
        print_json(ctx, &json!({"ok": true, "node": n}));
        return Ok(exit::OK);
    }
    if ctx.out.quiet {
        return Ok(exit::OK);
    }
    ctx.out.stdout(&format!(
        "
════════════════════════════════════════════════════════
  {name} enrolled

  IP:          {ip}
  SSH port:    {}
  Distro:      {family}
  Key:         {}
  Fingerprint: {}
  Host key:    {host_fps}
  Enrolled:    {ts}

  Next — add a service and a route:
  ca service add nginx --node {name}
  ca route add <route> --domain <domain> --outreach <node> --app {name} --app-ip {ip}
════════════════════════════════════════════════════════
",
        p.get("SSH_PORT"),
        key.display(),
        made.fingerprint
    ));
    Ok(exit::OK)
}

/// `mkdir -p keys; chmod 700 keys; ssh-keygen ...; chmod 600 key; chmod 644 key.pub`
fn write_keypair(dir: &Path, key: &Path, made: &ca_ssh::keygen::NodeKey) -> std::io::Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
    std::fs::create_dir_all(dir)?;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(key)?;
    f.write_all(made.private_openssh.as_bytes())?;
    f.sync_all()?;
    let pubp = pub_path(key);
    std::fs::write(&pubp, format!("{}\n", made.public_line))?;
    std::fs::set_permissions(&pubp, std::fs::Permissions::from_mode(0o644))
}

/// `bootstrap_ssh <host> <port> <user>`: by password (or `$BOOTSTRAP_IDENTITY`,
/// a key file), to a host whose key is pinned already.
pub(super) fn bootstrap_link(
    ctx: &Ctx,
    host: &str,
    port: &str,
    user: &str,
    identity: Option<&Path>,
    pass: Secret,
) -> Link {
    let mut opts: Options = remote::options(&ctx.paths);
    opts.connect_timeout = Duration::from_secs(10);
    let auth = if let Some(k) = identity {
        Auth::Key(k.to_path_buf())
    } else {
        match std::env::var_os("BOOTSTRAP_IDENTITY").filter(|v| !v.is_empty()) {
            Some(k) => Auth::Key(PathBuf::from(k)),
            None => Auth::Password(pass),
        }
    };
    Link::new(
        user,
        Dest {
            host: host.to_owned(),
            port: port.parse().unwrap_or(22),
            user: user.to_owned(),
        },
        auth,
        opts,
        "1",
    )
}

// ── node pin ────────────────────────────────────────────────────────────────

/// `node_pin`
pub(super) fn pin(ctx: &mut Ctx, p: &Parsed) -> Result<u8, Fail> {
    let (name, all, reset) = (p.get("NAME"), flag(p, "ALL"), flag(p, "RESET"));
    let host_fp = p.get("HOST_FP");
    let reg = ca_core::registry::require(&ctx.paths)?;
    let names: Vec<String> = if all {
        reg.nodes()
            .iter()
            .filter_map(|n| get(n, "name").map(tostring))
            .collect()
    } else {
        if name.is_empty() {
            return Err(die(exit::USAGE, "Give a node name or --all"));
        }
        if reg.node(name).is_none() {
            return Err(die(exit::PRECOND, reg.not_found(Kind::Node, name)));
        }
        vec![name.to_owned()]
    };
    let (mut failed, mut pinned_now) = (0u32, Vec::new());
    for n in &names {
        let node = reg.node(n).cloned().unwrap_or(Value::Null);
        let (ip, port) = (node_ip(&node), node_port(&node));
        ctx.out.info(&format!("{n} ({ip}:{port})"));
        let done = if reset {
            ssh_repin(ctx, p, &ip, &port, host_fp)?
        } else {
            ssh_pin(ctx, p, &ip, &port, host_fp, &[])?
        };
        if done {
            let fp = pinned_fps(ctx, &ip, &port);
            reg_update(ctx, p, |doc| {
                map_nodes(
                    doc,
                    |x| get(x, "name").and_then(Value::as_str) == Some(n.as_str()),
                    |x| with(x, "host_key_fp", json!(fp)),
                )
            })?;
            pinned_now.push(n.clone());
        } else {
            failed += 1;
        }
    }
    if ctx.out.json {
        print_json(
            ctx,
            &json!({"ok": failed == 0, "pinned": pinned_now, "failed": failed}),
        );
    }
    Ok(if failed == 0 { exit::OK } else { exit::FAIL })
}

// ── node set ────────────────────────────────────────────────────────────────

/// `node_set`: a node moved (a new DHCP lease, a renumbering, a new ssh port).
/// The pinned host key moves with it only when the new address presents that
/// same key; a different key takes `--host-key-fp`. Route app addresses on the
/// old address follow; certs naming it are listed for reissue.
#[allow(clippy::too_many_lines)]
pub(super) fn set(ctx: &mut Ctx, spec: &CommandSpec, p: &Parsed) -> Result<u8, Fail> {
    let name = p.get("NAME");
    let (ip_flag, port_flag, host_fp) = (p.get("IP"), p.get("SSH_PORT"), p.get("HOST_FP"));
    if ip_flag.is_empty() && port_flag.is_empty() {
        return Err(usage(ctx, spec, "Give --ip and/or --ssh-port"));
    }
    let (reg, lock) = super::require_locked(ctx)?;
    let Some(node) = reg.node(name).cloned() else {
        return Err(die(exit::PRECOND, reg.not_found(Kind::Node, name)));
    };
    let (old_ip, old_port) = (node_ip(&node), node_port(&node));
    let new_ip = if ip_flag.is_empty() {
        old_ip.clone()
    } else {
        ip_flag.to_owned()
    };
    let new_port = port_num(if port_flag.is_empty() {
        &old_port
    } else {
        port_flag
    });
    let o = &ctx.out;
    if new_ip == old_ip && new_port == old_port {
        o.ok(&format!("{name} is already at {old_ip}:{old_port}"));
        if o.json {
            print_json(ctx, &json!({"ok": true, "node": name, "changed": false}));
        }
        return Ok(exit::OK);
    }

    // what follows the old address: route app members on it, and the certs naming it
    let (mut routes, mut certs) = (Vec::new(), Vec::new());
    if new_ip != old_ip {
        for r in reg.routes() {
            if route_apps(r).iter().any(|m| {
                get(m, "node").and_then(Value::as_str) == Some(name)
                    && get(m, "ip").is_some_and(|x| json::eq(x, &json!(old_ip)))
            }) {
                routes.push(tostring(get(r, "name").unwrap_or(&Value::Null)));
            }
        }
        for c in reg.all_certs() {
            let names_old = get(&c, "sans")
                .and_then(Value::as_array)
                .is_some_and(|a| a.iter().any(|s| s.as_str() == Some(old_ip.as_str())));
            if get(&c, "node").and_then(Value::as_str) == Some(name) && names_old {
                certs.push(tostring(get(&c, "id").unwrap_or(&Value::Null)));
            }
        }
    }

    // the host key: the one pinned for the old address, or the --host-key-fp one
    let was = pinned(ctx, &old_ip, &old_port);
    let scanned = scan(&new_ip, &new_port);
    if scanned.is_empty() {
        return Err(die(
            exit::PRECOND,
            format!(
                "No SSH host key from {new_ip}:{new_port} — is {name} there, and is sshd on that port?"
            ),
        ));
    }
    let fps = fingerprints(&scanned);
    let key_state = if !was.is_empty() && any_of(&was, &scanned) {
        "same"
    } else if !host_fp.is_empty() && fps.iter().any(|f| f == host_fp) {
        "accepted"
    } else {
        if was.is_empty() {
            o.err(&format!(
                "{name} has no pinned host key to compare {new_ip}:{new_port} with."
            ));
        } else {
            o.err(&format!(
                "{new_ip}:{new_port} presents a different host key than the one pinned for {name}."
            ));
            o.err(&format!("  pinned:    {}", fingerprints(&was).join(" ")));
        }
        o.err(&format!("  presented: {}", fps.join(" ")));
        if !host_fp.is_empty() {
            o.err(&format!("  --host-key-fp {host_fp} matches none of them."));
        }
        o.err("  A different key is a different machine, or a rebuilt one. Check on the node:");
        o.err("    ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub");
        let mut again = format!("ca node set {name}");
        if !ip_flag.is_empty() {
            again.push_str(&format!(" --ip {ip_flag}"));
        }
        if !port_flag.is_empty() {
            again.push_str(&format!(" --ssh-port {port_flag}"));
        }
        return Err(die(
            exit::PRECOND,
            format!("  and if it matches: {again} --host-key-fp <SHA256:...>"),
        ));
    };

    // a pin already at the new address must be this host's, unless nothing uses it any more
    let at_new = pinned(ctx, &new_ip, &new_port);
    let mut stale_new = false;
    if !at_new.is_empty() && !any_of(&at_new, &scanned) {
        let other: Vec<String> = reg
            .nodes()
            .iter()
            .filter(|n| {
                get(n, "name").and_then(Value::as_str) != Some(name)
                    && node_ip(n) == new_ip
                    && node_port(n) == new_port
            })
            .filter_map(|n| get(n, "name").map(tostring))
            .collect();
        if !other.is_empty() {
            return Err(die(
                exit::PRECOND,
                format!(
                    "{} is enrolled at {new_ip}:{new_port} with a different pinned host key — two machines cannot share one address",
                    other.join(", ")
                ),
            ));
        }
        stale_new = true;
    }

    o.say("");
    o.say(&format!(
        "  {name}:  {old_ip}:{old_port}  →  {new_ip}:{new_port}"
    ));
    if key_state == "same" {
        o.say(&format!(
            "  host key:  the pinned one ({})",
            fingerprints(&was).join(" ")
        ));
    } else {
        o.say(&format!(
            "  host key:  NEW, matches --host-key-fp {host_fp}"
        ));
    }
    if !routes.is_empty() {
        o.say(&format!(
            "  routes whose app address moves with it: {}",
            routes.join(" ")
        ));
    }
    if !certs.is_empty() {
        o.say(&format!(
            "  certs naming the old address (reissue them after): {}",
            certs.join(" ")
        ));
    }
    if stale_new {
        o.say(&format!(
            "  a stale pin for {new_ip}:{new_port} (no node uses it) is replaced"
        ));
    }
    o.say("");
    let num = |s: &str| s.parse::<u64>().map_or(Value::Null, Value::from);
    let moved = |extra: Option<&str>| {
        let mut v = json!({"node": name,
            "from": {"ip": old_ip, "ssh_port": num(&old_port)},
            "to": {"ip": new_ip, "ssh_port": num(&new_port)},
            "host_key": key_state, "routes": strings(&routes), "reissue": strings(&certs)});
        if let (Some(a), Some(m)) = (extra, v.as_object_mut()) {
            m.insert("agent".into(), json!(a));
        }
        v
    };
    if p.dry_run {
        o.say("[dry-run] nothing changed");
        if o.json {
            let mut v = moved(None);
            if let Some(m) = v.as_object_mut() {
                let mut first = json::Map::new();
                first.insert("dry_run".into(), json!(true));
                first.extend(std::mem::take(m));
                *m = first;
            }
            print_json(ctx, &v);
        }
        return Ok(exit::OK);
    }
    if !confirm(ctx, p, &format!("Move {name} to {new_ip}:{new_port}?"))? {
        ctx.out.say("Aborted.");
        return Ok(exit::OK);
    }

    // pin first: an extra pin is harmless if the registry write fails, a missing one is not
    let keep = if key_state == "same" { &was } else { &scanned };
    let pat = host_pattern(&new_ip, &new_port);
    if stale_new {
        unpin(ctx, &new_ip, &new_port);
    }
    let kh = std::fs::read_to_string(&ctx.paths.known_hosts).unwrap_or_default();
    for (t, k) in keep {
        let line = format!("{pat} {t} {k}");
        if !kh.lines().any(|l| l == line) {
            let _ = ca_ssh::client::append_pin(&ctx.paths.known_hosts, &pat, t, k);
        }
    }
    let fp = pinned_fps(ctx, &new_ip, &new_port);

    let port_v = new_port.parse::<u64>().unwrap_or(22);
    let mut reg = reg;
    let doc = map_nodes(
        &reg.doc,
        |n| get(n, "name").and_then(Value::as_str) == Some(name),
        |n| {
            let n = with(n, "ip", json!(new_ip));
            let n = with(&n, "ssh_port", json!(port_v));
            with(&n, "host_key_fp", json!(fp))
        },
    );
    let routes_new: Vec<Value> = get(&doc, "routes")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .map(|r| {
                    let on_old = |m: &Value, nk: &str, ik: &str| {
                        get(m, nk).and_then(Value::as_str) == Some(name)
                            && get(m, ik).is_some_and(|x| json::eq(x, &json!(old_ip)))
                    };
                    let mut r = r.clone();
                    if json::truthy(get(&r, "app_members")) {
                        let members: Vec<Value> = get(&r, "app_members")
                            .and_then(Value::as_array)
                            .map(|ms| {
                                ms.iter()
                                    .map(|m| {
                                        if on_old(m, "node", "ip") {
                                            with(m, "ip", json!(new_ip))
                                        } else {
                                            m.clone()
                                        }
                                    })
                                    .collect()
                            })
                            .unwrap_or_default();
                        r = with(&r, "app_members", Value::Array(members));
                    }
                    if on_old(&r, "app_node", "app_ip") {
                        r = with(&r, "app_ip", json!(new_ip));
                    }
                    r
                })
                .collect()
        })
        .unwrap_or_default();
    let doc = if get(&doc, "routes").is_some() {
        with(&doc, "routes", Value::Array(routes_new))
    } else {
        with(&doc, "routes", json!([]))
    };
    reg.write(&super::wopts(ctx, p), Some(&lock), doc)?;
    drop(lock);
    ctx.out.ok(&format!("{name} is now at {new_ip}:{new_port}"));

    // the old pin goes unless another node still uses that address
    if !reg
        .nodes()
        .iter()
        .any(|n| node_ip(n) == old_ip && node_port(n) == old_port)
    {
        unpin(ctx, &old_ip, &old_port);
    }

    let mut reach = "legacy";
    if let Some(n) = reg.node(name)
        && json::truthy(get(n, "agent"))
    {
        let opts = remote::options(&ctx.paths);
        let link = Link::node(name, n, &opts, &remote::epoch(&reg.doc));
        remote::prepare(&ctx.paths);
        if agent_raw(&link, &["hello"], b"").code == 0 {
            reach = "ok";
            ctx.out.ok("The agent answers at the new address");
        } else {
            reach = "unreachable";
            ctx.out.warn(&format!(
                "The agent does not answer at {new_ip}:{new_port} yet — check: ca status --live"
            ));
        }
    }
    let o = &ctx.out;
    if o.json {
        let mut v = moved(Some(reach));
        if let Some(m) = v.as_object_mut() {
            let mut first = json::Map::new();
            first.insert("ok".into(), json!(true));
            first.extend(std::mem::take(m));
            *m = first;
        }
        print_json(ctx, &v);
        return Ok(exit::OK);
    }
    if certs.len() + routes.len() > 0 {
        o.say("");
        o.say("  Next:");
        for c in &certs {
            o.say(&format!(
                "    ca renew --cert {c}          # its SANs name the old address"
            ));
        }
        for r in &routes {
            o.say(&format!(
                "    ca route snippet {r} --install   # the outreach side still proxies to {old_ip} (or edit it by hand)"
            ));
        }
    }
    Ok(exit::OK)
}

// ── node bundle ─────────────────────────────────────────────────────────────

/// `node_bundle`: the agent as one self-installing script, for nodes that
/// do not allow self-update.
pub(super) fn bundle(ctx: &mut Ctx) -> Result<u8, Fail> {
    use std::io::IsTerminal as _;
    let b = bundle::build(&ctx.paths).map_err(|e| die(exit::FAIL, e))?;
    if std::io::stdout().is_terminal() {
        return Err(die(
            exit::USAGE,
            "Redirect it to a file: ca node bundle > agent.sh",
        ));
    }
    let _ = std::io::Write::write_all(&mut std::io::stdout().lock(), &b.script);
    ctx.out.stderr(&format!(
        "{} agent {}: copy it to the node and run 'sudo bash <file>' there; keys and config stay\n",
        ctx.out.mark(Mark::Progress),
        b.release
    ));
    Ok(exit::OK)
}

// ── node upgrade ────────────────────────────────────────────────────────────

/// The largest request a 1.x (shell) agent reads (`head -c 262144`): its
/// `self-update` cannot take a 2.0 bundle.
const SHELL_AGENT_STDIN: usize = 262_144;

/// `node_upgrade`: legacy nodes (pre-agent) get the agent, using their old
/// broad sudo rules one last time and then deleting them; agent nodes get the
/// new agent version if they allow self-update.
#[allow(clippy::too_many_lines)]
pub(super) fn upgrade(ctx: &mut Ctx, spec: &CommandSpec, p: &Parsed) -> Result<u8, Fail> {
    let (name, all) = (p.get("NAME"), flag(p, "ALL"));
    if !name.is_empty() && all {
        return Err(usage(ctx, spec, "Give a node name or --all, not both"));
    }
    if name.is_empty() && !all {
        return Err(usage(ctx, spec, "Give a node name or --all"));
    }
    let reg = ca_core::registry::require(&ctx.paths)?;
    let nodes: Vec<String> = if all {
        reg.nodes()
            .iter()
            .filter_map(|n| get(n, "name").map(tostring))
            .collect()
    } else {
        if reg.node(name).is_none() {
            return Err(die(exit::PRECOND, reg.not_found(Kind::Node, name)));
        }
        vec![name.to_owned()]
    };
    let release = bundle::release(&ctx.paths).map_err(|e| die(exit::FAIL, e))?;
    let plan: Vec<(String, &str, String)> = nodes
        .iter()
        .map(|n| {
            let agent = reg
                .node(n)
                .and_then(|x| get(x, "agent"))
                .filter(|v| json::truthy(Some(v)));
            match agent {
                Some(v) => (n.clone(), "update", tostring(v)),
                None => (n.clone(), "install", "legacy".to_owned()),
            }
        })
        .collect();
    let o = &ctx.out;
    o.say("");
    for (n, action, from) in &plan {
        if *action == "install" {
            o.say(&format!(
                "  {n}: install agent {release}, force the CA key to it, remove sudoers cert-ssh-mgmt + cert-nginx"
            ));
        } else {
            o.say(&format!(
                "  {n}: agent {from} → {release} (if the node allows self-update)"
            ));
        }
    }
    o.say("");
    if p.dry_run {
        o.say("[dry-run] nothing changed");
        if o.json {
            let list: Vec<Value> = plan
                .iter()
                .map(|(n, a, f)| json!({"node": n, "action": a, "from": f, "to": release}))
                .collect();
            print_json(ctx, &json!({"dry_run": true, "nodes": list}));
        }
        return Ok(exit::OK);
    }
    if plan.is_empty() {
        o.say("  No nodes");
        return Ok(exit::OK);
    }
    if !confirm(ctx, p, &format!("Upgrade {} node(s)?", plan.len()))? {
        ctx.out.say("Aborted.");
        return Ok(exit::OK);
    }
    let b = bundle::build(&ctx.paths).map_err(|e| die(exit::FAIL, e))?;
    remote::prepare(&ctx.paths);
    let (mut results, mut ok_n, mut fail_n) = (Vec::new(), 0u32, 0u32);
    for (n, action, _) in &plan {
        let last = std::cell::RefCell::new(String::new());
        match upgrade_one(ctx, p, n, action, &b, &last) {
            Ok(()) => {
                ok_n += 1;
                let reg = ca_core::registry::require(&ctx.paths)?;
                let agent = reg
                    .node(n)
                    .and_then(|x| get(x, "agent"))
                    .filter(|v| !v.is_null())
                    .map_or_else(String::new, tostring);
                results.push(json!({"node": n, "ok": true, "agent": agent}));
            }
            Err(()) => {
                fail_n += 1;
                results.push(json!({"node": n, "ok": false, "error": last.into_inner()}));
                ctx.out.err(&format!(
                    "{n}: upgrade failed — continuing with the remaining nodes"
                ));
            }
        }
    }
    ctx.out.say("");
    ctx.out
        .say(&format!("=== node upgrade: {ok_n} ok, {fail_n} failed ==="));
    if ctx.out.json {
        print_json(ctx, &json!({"nodes": results}));
    }
    Ok(if fail_n == 0 {
        exit::OK
    } else if ok_n > 0 {
        exit::FAIL
    } else {
        exit::ALL_FAIL
    })
}

/// `_node_upgrade_one <node> install|update`. What it prints to stderr last
/// is kept in `last` (the result's error).
#[allow(clippy::too_many_lines)]
fn upgrade_one(
    ctx: &Ctx,
    p: &Parsed,
    n: &str,
    planned: &str,
    b: &bundle::Bundle,
    last: &std::cell::RefCell<String>,
) -> Result<(), ()> {
    let o = &ctx.out;
    let err = |m: &str| {
        o.err(m);
        *last.borrow_mut() = m.to_owned();
    };
    // an earlier node in this run may share the account and have converted it already
    let Ok(reg) = ca_core::registry::require(&ctx.paths) else {
        err("Cannot read the registry");
        return Err(());
    };
    let Some(node) = reg.node(n).cloned() else {
        err(&format!("Node '{n}' not found in registry"));
        return Err(());
    };
    let action = if json::truthy(get(&node, "agent")) {
        "update"
    } else {
        planned
    };
    let (ip, port) = (node_ip(&node), node_port(&node));
    let user = json::get_or(&node, "cert_user", "cert");
    let epoch = remote::epoch(&reg.doc);
    let opts = remote::options(&ctx.paths);
    o.info(&format!("{n}: {action}"));

    // agent requests, their messages printed (and the last kept)
    let call = |link: &Link, words: &[&str], payload: &[u8]| {
        let r = agent_raw(link, words, payload);
        for (is_err, m) in &r.notes {
            if *is_err {
                o.err(m);
            } else {
                o.warn(m);
            }
            *last.borrow_mut() = m.clone();
        }
        (r.code == 0).then_some(r.stdout)
    };

    if action == "install" {
        let key = remote::key_path(&node)
            .map(Path::to_path_buf)
            .unwrap_or_default();
        let Ok(pubkey) = std::fs::read_to_string(pub_path(&key)) else {
            err(&format!("{n}: cannot read {}", pub_path(&key).display()));
            return Err(());
        };
        let pubkey = pubkey.lines().next().unwrap_or("").to_owned();
        let link = Link::node(n, &node, &opts, &epoch);
        let cmd = format!(
            "sudo -n /usr/bin/bash -s -- {}",
            ["--cert-user", &user, "--pubkey", &pubkey, "--retire-legacy"]
                .iter()
                .map(|a| shell_quote(a))
                .collect::<Vec<_>>()
                .join(" ")
        );
        let out = link.exec(&cmd, &b.script);
        drop(link);
        let both = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        if out.code != 0 {
            err(&format!(
                "{n}: agent installation failed: {}",
                tail_joined(&both, 2)
            ));
            return Err(());
        }
        agent_lines(ctx, &both);
    } else {
        let link = Link::node(n, &node, &opts, &epoch);
        let Some(reply) = call(&link, &["hello"], b"") else {
            return Err(());
        };
        let hello = hello_json(&reply);
        let version = get(&hello, "version").map_or_else(|| "null".to_owned(), tostring);
        if version == b.release {
            // (updated by hand with 'ca node bundle', perhaps): record what runs there
            if record_agent(ctx, p, &ip, &port, &user, &b.release).is_err() {
                err("Registry update failed — registry left unchanged");
                return Err(());
            }
            o.ok(&format!("{n}: agent already at {}", b.release));
            return Ok(());
        }
        if get(&hello, "self_update").map_or_else(|| "no".to_owned(), tostring) != "yes" {
            err(&format!(
                "{n}: self-update is disabled on the node. Update it by hand: 'ca node bundle > agent.sh', copy agent.sh to the node, run 'sudo bash agent.sh' there, then 'ca node upgrade {n}' records it (or set allow_self_update = yes in /etc/ca-agent/agent.conf)"
            ));
            return Err(());
        }
        // a 1.x agent reads at most 256 KiB of a request: the 2.0 agent goes by hand, once
        let major = version
            .split('.')
            .next()
            .and_then(|m| m.parse::<u32>().ok());
        if major.is_some_and(|m| m < 2) && b.script.len() > SHELL_AGENT_STDIN {
            err(&format!(
                "{n}: agent {version} takes at most 256 KiB through self-update and the 2.0 agent is {} KiB. Update it by hand once: 'ca node bundle > agent.sh', copy agent.sh to the node, run 'sudo bash agent.sh' there, then 'ca node upgrade {n}' records it",
                b.script.len().div_ceil(1024)
            ));
            return Err(());
        }
        if call(&link, &["self-update"], &b.script).is_none() {
            return Err(());
        }
    }

    let link = Link::node(n, &node, &opts, &epoch);
    let Some(reply) = call(&link, &["hello"], b"") else {
        err(&format!("{n}: the agent does not answer after the upgrade"));
        return Err(());
    };
    let hello = hello_json(&reply);
    let version = get(&hello, "version").map_or_else(|| "null".to_owned(), tostring);
    if !ca_proto::valid_agent_version(&version) {
        err(&format!(
            "{n}: the agent reported an invalid version — not recording it"
        ));
        return Err(());
    }
    if record_agent(ctx, p, &ip, &port, &user, &version).is_err() {
        err("Registry update failed — registry left unchanged");
        return Err(());
    }
    let ep = get(&hello, "epoch").map_or_else(|| "null".to_owned(), tostring);
    o.ok(&format!("{n}: agent {version} (epoch {ep})"));
    Ok(())
}
