//! `ca init` (commands/init.sh): create the certificate authority.
//!
//! 1.2.x had `step ca init` make the keys and certificates; here they are made
//! natively (crates/ca-pki), with the layout step gives them (checked with the keys of
//! a real 1.2.2 CA by tests/rust/pki-fixtures.sh). What 1.2.x leaves on disk
//! and reads is the same, so a CA made here keeps working after a rollback:
//!
//! - `pki/certs/root_ca.crt`, `pki/certs/intermediate_ca.crt`: EC P-256, ten
//!   years, root pathlen 1, intermediate pathlen 0
//! - `keys/root_ca_key.enc`: `openssl enc` (PBKDF2-SHA256 600k, AES-256-CBC)
//!   around the key, as 1.2.x writes it
//! - `pki/secrets/intermediate_ca_key`: the key as PKCS#8 PBES2 (PBKDF2-SHA256
//!   600k, AES-256-CBC), which 1.2.x opens with `openssl pkey`; step wrote a
//!   legacy PEM with an MD5-derived key
//!
//! Not written: step-ca's server files (`pki/config`, `pki/db`,
//! `pki/templates`). StarWalk CA never ran the step-ca server and nothing reads them.

use std::io::Write as _;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

use ca_core::json::json;
use ca_core::paths::Layout;
use ca_core::render::Mark;
use ca_core::secret::{self, Secret};
use ca_core::time::{Utc, now};
use ca_core::{Fail, VERSION, exit};
use ca_pki::issue::{self, CaSpec, Issuer};
use ca_pki::keys::{self, KeyType, PrivateKey};
use zeroize::Zeroizing;

use super::{confirm, die, flag, print_json, usage};
use crate::Ctx;
use crate::spec::{CommandSpec, Parsed};

/// Ten years, as `step ca init` makes them.
const CA_LIFETIME: i64 = 87_600 * 3600;

/// The answers, from flags and `--answers`.
#[derive(Debug, Default)]
struct Answers {
    name: String,
    dns: String,
    provisioner: String,
    pass_file: String,
    pass_store: String,
    keep_root: bool,
    no_timer: bool,
}

/// `_init_yes`
fn yes_no(v: &str, at: &str) -> Result<bool, Fail> {
    match v.to_lowercase().as_str() {
        "yes" | "true" | "1" | "on" => Ok(true),
        "no" | "false" | "0" | "off" | "" => Ok(false),
        _ => Err(die(
            exit::USAGE,
            format!("{at}: expected yes or no, got '{v}'"),
        )),
    }
}

/// `_init_answers`: fill what no flag set from a `key = value` file. Parsed, never sourced.
fn read_answers(file: &str, a: &mut Answers) -> Result<(), Fail> {
    let Ok(bytes) = std::fs::read(file) else {
        return Err(die(exit::USAGE, format!("Cannot read --answers {file}")));
    };
    let text = String::from_utf8_lossy(&bytes);
    let sp = ca_core::conf::is_space;
    for (i, line) in ca_core::conf::lines(&text).enumerate() {
        let at = format!("{file}:{}", i + 1);
        let line = line.strip_suffix('\r').unwrap_or(line);
        let t = line.trim_start_matches(sp);
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        // ^[[:space:]]*([a-z-]+)[[:space:]]*=[[:space:]]*(.*)$
        let klen = t
            .bytes()
            .take_while(|b| b.is_ascii_lowercase() || *b == b'-')
            .count();
        let (key, rest) = t.split_at(klen);
        let Some(val) = rest
            .trim_start_matches(sp)
            .strip_prefix('=')
            .filter(|_| klen > 0)
        else {
            return Err(die(exit::USAGE, format!("{at}: expected 'key = value'")));
        };
        let val = val.trim_start_matches(sp).trim_end_matches(sp);
        let val = val
            .strip_prefix('"')
            .and_then(|v| v.strip_suffix('"'))
            .or_else(|| val.strip_prefix('\'').and_then(|v| v.strip_suffix('\'')))
            .unwrap_or(val);
        if val.chars().any(char::is_control) {
            return Err(die(
                exit::USAGE,
                format!("{at}: control characters in '{key}'"),
            ));
        }
        let fill = |f: &mut String| {
            if f.is_empty() {
                val.clone_into(f);
            }
        };
        match key {
            "name" => fill(&mut a.name),
            "dns" => fill(&mut a.dns),
            "provisioner" => fill(&mut a.provisioner),
            "passphrase-file" => fill(&mut a.pass_file),
            "passphrase-store" => {
                if a.pass_store == "auto" {
                    val.clone_into(&mut a.pass_store);
                }
            }
            "no-timer" => a.no_timer |= yes_no(val, &at)?,
            "keep-plaintext-root" => a.keep_root |= yes_no(val, &at)?,
            _ => {
                return Err(die(
                    exit::USAGE,
                    format!(
                        "{at}: unknown key '{key}' (name, dns, provisioner, passphrase-file, passphrase-store, no-timer, keep-plaintext-root)"
                    ),
                ));
            }
        }
    }
    if !a.dns.is_empty() && !ca_core::valid::host(&a.dns) {
        return Err(die(
            exit::USAGE,
            format!("{file}: dns '{}' is not a valid hostname", a.dns),
        ));
    }
    Ok(())
}

/// `hostname -d`: the domain part of this host's name (from the node name, or
/// failing that the name /etc/hosts gives it); empty if it has none.
fn host_domain() -> String {
    let node = rustix::system::uname()
        .nodename()
        .to_string_lossy()
        .into_owned();
    if let Some((_, d)) = node.split_once('.') {
        return d.to_owned();
    }
    let hosts = std::fs::read_to_string("/etc/hosts").unwrap_or_default();
    for l in hosts.lines() {
        let l = l.split('#').next().unwrap_or("");
        let mut f = l.split_whitespace().skip(1);
        let Some(canon) = f.next() else { continue };
        if (canon == node || f.any(|n| n == node))
            && let Some((h, d)) = canon.split_once('.')
            && h == node
        {
            return d.to_owned();
        }
    }
    String::new()
}

/// An e-mail address without blanks, quotes, `$`, backticks or backslashes.
fn valid_email(s: &str) -> bool {
    let ok = |p: &str| {
        !p.is_empty()
            && !p
                .chars()
                .any(|c| c == '@' || ca_core::conf::is_space(c) || "\"$`\\".contains(c))
    };
    s.split_once('@').is_some_and(|(u, d)| ok(u) && ok(d))
}

pub(super) fn has_systemd() -> bool {
    Path::new("/run/systemd/system").is_dir() && secret::have("systemctl")
}

/// `mkdir -p` (mode 0777 less the umask, as mkdir).
pub(super) fn mkdir_p(d: &Path) -> std::io::Result<()> {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o777)
        .create(d)
}

pub(super) fn chmod(p: &Path, mode: u32) {
    let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode));
}

/// Write a new file (it must not exist), flushed, with `mode`.
pub(super) fn write_new(p: &Path, data: &[u8], mode: u32) -> std::io::Result<()> {
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(p)?;
    f.write_all(data)?;
    f.sync_all()
}

/// `printf ... > file`: written in place of what was there (mode 0666 less the
/// umask for a new file), through a temporary renamed over it.
pub(super) fn write_replace(p: &Path, data: &[u8], mode: u32) -> std::io::Result<()> {
    let tmp = ca_core::store::stage(p, ".init.", data)?;
    chmod(&tmp, mode);
    std::fs::rename(&tmp, p).inspect_err(|_| {
        let _ = std::fs::remove_file(&tmp);
    })
}

pub(super) fn umask_mode(want: u32) -> u32 {
    // read the umask without changing it for good
    let old = rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o077));
    rustix::process::umask(old);
    want & !old.as_raw_mode()
}

pub(super) fn io_fail(what: &Path, e: &std::io::Error) -> Fail {
    die(exit::FAIL, format!("Cannot write {}: {e}", what.display()))
}

/// One question on a terminal: `  Label [default]: `. Enter takes the default.
fn ask(ctx: &Ctx, label: &str, default: &str) -> String {
    use std::io::BufRead;
    if default.is_empty() {
        ctx.out.stderr(&format!("  {label}: "));
    } else {
        ctx.out.stderr(&format!("  {label} [{default}]: "));
    }
    let mut line = String::new();
    let _ = std::io::stdin().lock().read_line(&mut line);
    let line = line.trim();
    if line.is_empty() { default } else { line }.to_owned()
}

/// The CA's name, asked for on a terminal; empty when there is none or nothing was typed.
fn ask_name(ctx: &Ctx) -> String {
    use std::io::IsTerminal;
    if !std::io::stdin().is_terminal() {
        return String::new();
    }
    ask(
        ctx,
        "Name of this CA, shown in every certificate (e.g. your datacenter)",
        "",
    )
}

/// A name the config can carry: no quotes, `$`, backticks or backslashes.
fn valid_name(s: &str) -> bool {
    !s.contains(['"', '$', '`', '\\'])
}

/// `ca init` with no flags on a terminal: the questions, each with its default shown.
/// Anything given as a flag or in `--answers` is not asked, and scripts never get here.
fn wizard(ctx: &Ctx, a: &mut Answers, store_auto: &str) {
    ctx.out.say("");
    ctx.out
        .say("  A few questions to set up this CA. Enter keeps the answer in brackets.");
    ctx.out.say("");
    for _ in 0..3 {
        a.name = ask(
            ctx,
            "Name of this CA, shown in every certificate (e.g. your datacenter)",
            "",
        );
        if a.name.is_empty() || valid_name(&a.name) {
            break;
        }
        ctx.out
            .warn("The name may not contain quotes, $, backticks or backslashes");
    }
    if a.name.is_empty() {
        return;
    }
    let dns_default = {
        let d = host_domain();
        format!("ca.{}", if d.is_empty() { "internal" } else { &d })
    };
    a.dns = ask(ctx, "DNS name of the control plane", &dns_default);
    let email_default = format!("admin@{}", a.dns);
    for _ in 0..3 {
        a.provisioner = ask(ctx, "Admin e-mail (the CA's provisioner)", &email_default);
        if valid_email(&a.provisioner) {
            break;
        }
        ctx.out.warn("That is not an e-mail address");
    }
    for _ in 0..3 {
        let v = ask(
            ctx,
            "Where the passphrase is kept (systemd-creds or file)",
            store_auto,
        );
        if matches!(v.as_str(), "systemd-creds" | "file") {
            a.pass_store = v;
            break;
        }
        ctx.out.warn("Answer systemd-creds or file");
    }
}

/// `cmd_init`
pub(super) fn init(ctx: &mut Ctx, spec: &CommandSpec, p: &Parsed) -> Result<u8, Fail> {
    let mut a = Answers {
        name: p.get("NAME").to_owned(),
        dns: p.get("DNS").to_owned(),
        provisioner: p.get("PROVISIONER").to_owned(),
        pass_file: p.get("PASS_FILE").to_owned(),
        pass_store: p.get("PASS_STORE").to_owned(),
        keep_root: flag(p, "KEEP_ROOT"),
        no_timer: flag(p, "NO_TIMER"),
    };
    let answers = p.get("ANSWERS");
    if !answers.is_empty() {
        read_answers(answers, &mut a)?;
    }
    // on a terminal, ask; scripts (--yes, --json, no terminal) keep the error below
    let on_terminal = std::io::IsTerminal::is_terminal(&std::io::stdin());
    let no_flags = answers.is_empty()
        && a.name.is_empty()
        && a.dns.is_empty()
        && a.provisioner.is_empty()
        && a.pass_file.is_empty()
        && a.pass_store == "auto";
    if on_terminal && no_flags && !p.yes && !ctx.out.json {
        let store_auto =
            if ctx.paths.layout == Layout::Fhs && has_systemd() && secret::have("systemd-creds") {
                "systemd-creds"
            } else {
                "file"
            };
        wizard(ctx, &mut a, store_auto);
    } else if a.name.is_empty() && !p.yes && !ctx.out.json {
        a.name = ask_name(ctx);
    }
    if a.name.is_empty() {
        return Err(usage(
            ctx,
            spec,
            "--name is required (or 'name = ...' in --answers)",
        ));
    }
    if !matches!(a.pass_store.as_str(), "auto" | "systemd-creds" | "file") {
        return Err(die(
            exit::USAGE,
            "--passphrase-store must be auto, systemd-creds or file",
        ));
    }
    if !p.get("RENEW_AT").is_empty() {
        ctx.out.warn("--renew-at is ignored: ca-renew.timer now runs every 15 minutes and renews only certs inside their renewal window");
    }
    if a.name.contains(['"', '$', '`', '\\']) {
        return Err(die(
            exit::USAGE,
            "--name may not contain quotes, $, backticks or backslashes",
        ));
    }
    let paths = ctx.paths.clone();
    if paths.layout == Layout::Legacy {
        return Err(die(
            exit::PRECOND,
            format!(
                "A v0.1/0.2 CA exists in {} — move it with: sudo ca migrate --layout",
                paths.legacy_dir.display()
            ),
        ));
    }
    if std::fs::read(&paths.conf).is_ok_and(|b| {
        String::from_utf8_lossy(&b)
            .split('\n')
            .any(|l| l.starts_with("CA_CERT="))
    }) {
        return Err(die(
            exit::PRECOND,
            format!(
                "A CA is already initialised ({}). Refusing to overwrite it.",
                paths.conf.display()
            ),
        ));
    }
    let pki = paths.data_dir.join("pki");
    if std::fs::read_dir(&pki).is_ok_and(|mut d| d.next().is_some()) {
        return Err(die(
            exit::PRECOND,
            format!(
                "{} is not empty — refusing to overwrite an existing PKI",
                pki.display()
            ),
        ));
    }

    let systemd = has_systemd();
    if a.pass_store == "auto" {
        a.pass_store = if paths.layout == Layout::Fhs && systemd && secret::have("systemd-creds") {
            "systemd-creds".into()
        } else {
            "file".into()
        };
    }
    if a.pass_store == "systemd-creds" && !secret::have("systemd-creds") {
        return Err(die(
            exit::PRECOND,
            "Missing required command(s): systemd-creds",
        ));
    }
    if a.dns.is_empty() {
        let d = host_domain();
        a.dns = format!("ca.{}", if d.is_empty() { "internal" } else { &d });
    }
    if a.provisioner.is_empty() {
        a.provisioner = format!("admin@{}", a.dns);
    }
    if !valid_email(&a.provisioner) {
        return Err(die(exit::USAGE, "--provisioner must be an e-mail address"));
    }

    // ── passphrase ──
    let pass: Secret = if a.pass_file.is_empty() {
        if !std::io::IsTerminal::is_terminal(&std::io::stdin()) {
            return Err(die(exit::USAGE, "No terminal: give --passphrase-file"));
        }
        let o = &ctx.out;
        o.say("");
        o.say("  The passphrase encrypts the CA keys. It is the most sensitive secret in");
        o.say("  this system — store a copy offline (password manager, safe).");
        let p1 = secret::prompt_hidden("  CA key passphrase: ", false).unwrap_or_default();
        let p2 = secret::prompt_hidden("  Confirm passphrase: ", false).unwrap_or_default();
        if *p1 != *p2 {
            return Err(die(exit::USAGE, "Passphrases do not match"));
        }
        p1
    } else {
        secret::read_secret(Path::new(&a.pass_file)).ok_or_else(|| {
            die(
                exit::USAGE,
                format!("Cannot read --passphrase-file {}", a.pass_file),
            )
        })?
    };
    if pass.chars().count() < 12 {
        return Err(die(
            exit::USAGE,
            "Passphrase must be at least 12 characters",
        ));
    }

    let o = &ctx.out;
    o.say("");
    o.say(&format!("  CA name:      {}", a.name));
    o.say(&format!("  DNS:          {}", a.dns));
    o.say(&format!("  Provisioner:  {}", a.provisioner));
    o.say(&format!("  State:        {}", paths.data_dir.display()));
    o.say(&format!("  Passphrase:   {}", a.pass_store));
    let timer_note = if a.no_timer || !systemd {
        " (timer not enabled)"
    } else {
        ""
    };
    o.say(&format!(
        "  Renewal:      every 15 minutes, certs inside their renewal window{timer_note}"
    ));
    o.say("");
    if !confirm(ctx, p, "Create this CA?")? {
        ctx.out.say("Aborted.");
        return Ok(exit::OK);
    }

    // ── directories ──
    let keys_dir = &paths.keys_dir;
    let secrets_dir = paths.data_dir.join("secrets");
    for d in [
        &paths.config_dir,
        &paths.data_dir,
        &pki,
        keys_dir,
        &paths.data_dir.join("issued"),
        &secrets_dir,
        &paths.run_dir,
    ] {
        mkdir_p(d).map_err(|e| io_fail(d, &e))?;
    }
    for d in [&paths.data_dir, &pki, keys_dir, &secrets_dir] {
        chmod(d, 0o700);
    }

    // ── 1. the PKI ──
    let step = ctx.out.step("Creating the PKI...");
    let certs_dir = pki.join("certs");
    let pki_secrets = pki.join("secrets");
    for d in [&certs_dir, &pki_secrets] {
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(d)
            .map_err(|e| io_fail(d, &e))?;
    }
    let made = make_pki(&a.name, pass.as_bytes())?;
    let root_cert = certs_dir.join("root_ca.crt");
    let int_cert = certs_dir.join("intermediate_ca.crt");
    let int_key = pki_secrets.join("intermediate_ca_key");
    write_new(&root_cert, made.root_pem.as_bytes(), 0o600).map_err(|e| io_fail(&root_cert, &e))?;
    write_new(&int_cert, made.int_pem.as_bytes(), 0o600).map_err(|e| io_fail(&int_cert, &e))?;
    write_new(&int_key, made.int_key_pem.as_bytes(), 0o600).map_err(|e| io_fail(&int_key, &e))?;
    step.done("PKI created");

    // ── 2. the root key ──
    let key_enc = keys_dir.join("root_ca_key.enc");
    let step = ctx.out.step("Encrypting the root key...");
    let sealed = keys::openssl_enc(made.root_key_pem.as_bytes(), pass.as_bytes())
        .map_err(|e| die(exit::FAIL, format!("Encrypting the root key failed: {e}")))?;
    write_new(&key_enc, &sealed, 0o600).map_err(|e| io_fail(&key_enc, &e))?;
    let reopened = std::fs::read(&key_enc)
        .ok()
        .and_then(|b| keys::load_file_bytes(&b, pass.as_bytes()).ok());
    if reopened.is_none_or(|k| k.spki_der() != made.root_spki) {
        return Err(die(
            exit::FAIL,
            "Encrypted root key does not decrypt — aborting",
        ));
    }
    step.done(&format!("Root key encrypted: {}", key_enc.display()));
    let root_key_plain = pki_secrets.join("root_ca_key");
    if a.keep_root {
        write_new(&root_key_plain, made.root_key_pem.as_bytes(), 0o600)
            .map_err(|e| io_fail(&root_key_plain, &e))?;
        ctx.out.warn(&format!(
            "Plaintext-path root key kept at {} (its own passphrase encryption only)",
            root_key_plain.display()
        ));
    }

    // ── 3. the passphrase store ──
    let mut pass_file_line = String::new();
    if a.pass_store == "systemd-creds" {
        let cred = &paths.credstore;
        let cdir = cred.parent().unwrap_or(Path::new("/"));
        mkdir_p(cdir).map_err(|e| io_fail(cdir, &e))?;
        chmod(cdir, 0o700);
        if !secret::creds_encrypt(&pass, cred) {
            return Err(die(exit::FAIL, "systemd-creds encrypt failed"));
        }
        chmod(cred, 0o600);
        credential_dropin(cred);
        ctx.out.ok(&format!(
            "Passphrase sealed with systemd-creds: {}",
            cred.display()
        ));
    } else {
        let pf = secrets_dir.join("ca-pass");
        let line = Zeroizing::new(format!("{}\n", pass.as_str()));
        write_replace(&pf, line.as_bytes(), 0o600).map_err(|e| io_fail(&pf, &e))?;
        pass_file_line = format!("CA_PASS_FILE=\"{}\"\n", pf.display());
        ctx.out.warn(&format!(
            "Passphrase stored in a plain 0600 file ({}) — systemd-creds was not available",
            pf.display()
        ));
    }
    drop(pass);

    // ── 4. config, registry, ownership ──
    let rc = root_cert.display();
    let mut conf = format!(
        "# ca.conf — written by ca init {VERSION} on {}\n",
        Utc::from_unix(now()).iso()
    );
    conf.push_str(&format!(
        "CA_NAME=\"{}\"\nCA_DNS=\"{}\"\nCA_PROVISIONER=\"{}\"\n",
        a.name, a.dns, a.provisioner
    ));
    conf.push_str(&format!(
        "CA_CERT=\"{rc}\"\nCA_CHAIN=\"{rc}\"\nCA_KEY_ENC=\"{}\"\n",
        key_enc.display()
    ));
    conf.push_str(&format!("CA_PASS_STORE=\"{}\"\n", a.pass_store));
    conf.push_str(&format!(
        "CA_INTERMEDIATE_CERT=\"{}\"\nCA_INTERMEDIATE_KEY=\"{}\"\n",
        int_cert.display(),
        int_key.display()
    ));
    conf.push_str(&pass_file_line);
    conf.push_str(&format!(
        "LOCAL_CERT_DIR=\"{}\"\nREMOTE_CERT_DIR=\"/etc/certs\"\n",
        paths.data_dir.join("issued").display()
    ));
    write_replace(&paths.conf, conf.as_bytes(), umask_mode(0o666))
        .map_err(|e| io_fail(&paths.conf, &e))?;
    for (f, empty) in [
        (&paths.registry, ca_core::registry::EMPTY),
        (&paths.state_file, ca_core::state::EMPTY),
    ] {
        if !f.is_file() {
            write_replace(f, format!("{empty}\n").as_bytes(), 0o600).map_err(|e| io_fail(f, &e))?;
        }
        chmod(f, 0o600);
    }
    let kh = &paths.known_hosts;
    if !kh.exists() {
        let _ = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o666)
            .open(kh);
    }
    fix_ownership(ctx)?;

    // ── 5. the timer ──
    if !a.no_timer && systemd {
        let _ = std::process::Command::new("systemctl")
            .arg("daemon-reload")
            .status();
        let enabled = std::process::Command::new("systemctl")
            .args(["enable", "--now", "ca-renew.timer"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if enabled {
            ctx.out.ok("ca-renew.timer enabled (every 15 minutes)");
        } else {
            ctx.out
                .warn("Could not enable ca-renew.timer — is install.sh's unit installed?");
        }
    }

    let fp = keys::sha256_hex(&made.root_der).to_ascii_lowercase();
    if ctx.out.json {
        print_json(
            ctx,
            &json!({"ok": true, "name": a.name, "dns": a.dns, "root_cert": rc.to_string(),
                    "passphrase_store": a.pass_store, "fingerprint": fp}),
        );
        return Ok(exit::OK);
    }
    let today = Utc::from_unix(now()).ymd_compact();
    let o = &ctx.out;
    let (b, d, r) = (o.bold(), o.dim(), o.reset());
    let row = |k: &str, v: &str| format!("  {d}{k:<18}{r}{v}\n");
    let mut text = format!("\n{} {b}CA ready: {}{r}\n\n", o.mark(Mark::Success), a.name);
    text.push_str(&row("Root certificate", &rc.to_string()));
    text.push_str(&row("Fingerprint", &fp));
    text.push_str(&row("Passphrase store", &a.pass_store));
    text.push_str(&row("Config", &paths.conf.display().to_string()));
    text.push_str(&row(
        "Signing CA",
        "intermediate (the root only anchors trust)",
    ));
    text.push_str(&format!("\n{b}Next{r}\n"));
    text.push_str(&format!(
        "  1. Take a backup now, and keep the passphrase safe offline:\n       sudo ca backup --output /root/ca-{today}.cabackup\n"
    ));
    text.push_str(
        "  2. On each node, run:\n       curl -fsSL https://getca.starwalk.tech/node | sudo bash\n",
    );
    text.push_str(
        "  3. Then, here, enroll it:\n       sudo ca node add <name> --ip <ip> --port 2222 --user <bootstrap-user> --pass-file <file>\n",
    );
    text.push_str(&format!(
        "\n{d}When you are ready, take the root key offline (renewals do not need it):{r}\n  sudo ca pki root export --output <file on offline media> --remove\n\n"
    ));
    o.stdout(&text);
    Ok(exit::OK)
}

/// What `make_pki` made.
struct Made {
    root_der: Vec<u8>,
    root_pem: String,
    root_spki: Vec<u8>,
    root_key_pem: String,
    int_pem: String,
    int_key_pem: String,
}

/// The root and intermediate: keys, certificates, the keys encrypted with `pass`.
fn make_pki(name: &str, pass: &[u8]) -> Result<Made, Fail> {
    let f = |e: &dyn std::fmt::Display| die(exit::FAIL, format!("Creating the PKI failed: {e}"));
    let root_key = PrivateKey::generate(KeyType::EcP256).map_err(|e| f(&e))?;
    let int_key = PrivateKey::generate(KeyType::EcP256).map_err(|e| f(&e))?;
    let t = now();
    let root_der = issue::issue_ca(
        None,
        &root_key,
        &CaSpec {
            organization: name.to_owned(),
            common_name: format!("{name} Root CA"),
            path_len: 1,
            not_before: t,
            not_after: t + CA_LIFETIME,
            serial: None,
        },
    )
    .map_err(|e| f(&e))?;
    let root_pem = issue::cert_pem(&root_der);
    let root_spki = root_key.spki_der();
    let root_key_pem = root_key.to_encrypted_pem(pass).map_err(|e| f(&e))?;
    let issuer = Issuer::new(&root_pem, root_key).map_err(|e| f(&e))?;
    let int_der = issue::issue_ca(
        Some(&issuer),
        &int_key,
        &CaSpec {
            organization: name.to_owned(),
            common_name: format!("{name} Intermediate CA"),
            path_len: 0,
            not_before: t,
            not_after: t + CA_LIFETIME,
            serial: None,
        },
    )
    .map_err(|e| f(&e))?;
    let int_key_pem = int_key.to_encrypted_pem(pass).map_err(|e| f(&e))?;
    Ok(Made {
        root_pem,
        root_spki,
        root_key_pem,
        int_pem: issue::cert_pem(&int_der),
        int_key_pem,
        root_der,
    })
}

/// `_init_credential_dropin`: hand the sealed passphrase to ca-renew.service only.
pub(super) fn credential_dropin(cred: &Path) {
    if !Path::new("/run/systemd/system").is_dir() {
        return;
    }
    credential_dropin_in(Path::new("/etc/systemd/system/ca-renew.service.d"), cred);
}

/// The drop-in in `dir`. It names a path and holds no secret, and `ca doctor` reads it as the
/// unprivileged `ca` user (through `systemctl cat`), so the directory and the file are readable
/// by everyone whatever the umask of whoever ran `ca init` (a root shell with umask 077 would
/// otherwise make `ca doctor` report that the timer has no passphrase).
fn credential_dropin_in(dir: &Path, cred: &Path) {
    let _ = mkdir_p(dir);
    chmod(dir, 0o755);
    let _ = write_replace(
        &dir.join("10-credential.conf"),
        format!(
            "# Written by ca init: hands the sealed CA passphrase to the service only.\n[Service]\nLoadCredentialEncrypted=ca-pass:{}\n",
            cred.display()
        )
        .as_bytes(),
        0o644,
    );
}

/// chown, not following a final symlink (`chown -R` would change what a link
/// placed in the data directory points to).
fn lchown(p: &Path, uid: u32, gid: u32) {
    let _ = rustix::fs::chownat(
        rustix::fs::CWD,
        p,
        Some(rustix::fs::Uid::from_raw(uid)),
        Some(rustix::fs::Gid::from_raw(gid)),
        rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
    );
}

fn chown_tree(p: &Path, uid: u32, gid: u32) {
    lchown(p, uid, gid);
    let is_dir = std::fs::symlink_metadata(p).is_ok_and(|m| m.is_dir());
    if is_dir && let Ok(rd) = std::fs::read_dir(p) {
        for e in rd.flatten() {
            chown_tree(&e.path(), uid, gid);
        }
    }
}

/// `_init_fix_ownership`: the state belongs to the `ca` user; ca.conf is
/// root-owned and group-readable.
pub(super) fn fix_ownership(ctx: &Ctx) -> Result<(), Fail> {
    let paths = &ctx.paths;
    if paths.layout != Layout::Fhs {
        return Ok(());
    }
    let user = &paths.ca_user;
    let Some((uid, gid)) = crate::gate::user_group_ids(user) else {
        return Err(die(
            exit::PRECOND,
            format!("System user '{user}' missing — run install.sh first"),
        ));
    };
    chown_tree(&paths.data_dir, uid, gid);
    chown_tree(&paths.run_dir, uid, gid);
    chmod(&paths.data_dir, 0o700);
    let cgid = crate::gate::group_id(user).unwrap_or(gid);
    lchown(&paths.config_dir, 0, cgid);
    lchown(&paths.conf, 0, cgid);
    chmod(&paths.config_dir, 0o750);
    chmod(&paths.conf, 0o640);
    if let Some(cdir) = paths.credstore.parent()
        && cdir.is_dir()
    {
        chown_tree(cdir, 0, 0);
        chmod(cdir, 0o700);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::credential_dropin_in;
    use std::os::unix::fs::PermissionsExt as _;

    #[test]
    fn the_credential_drop_in_is_readable_by_everyone_whatever_the_umask_was() {
        let tmp = std::env::temp_dir().join(format!("ca-dropin-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let dir = tmp.join("ca-renew.service.d");
        // what a root shell with umask 077 leaves behind: a private directory and file
        std::fs::create_dir_all(&dir).unwrap_or_default();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap_or_default();
        std::fs::write(dir.join("10-credential.conf"), "old\n").unwrap_or_default();
        std::fs::set_permissions(
            dir.join("10-credential.conf"),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap_or_default();

        credential_dropin_in(&dir, std::path::Path::new("/etc/ca/credstore/ca-pass.cred"));

        let mode = |p: &std::path::Path| {
            std::fs::metadata(p)
                .map(|m| m.permissions().mode() & 0o777)
                .unwrap_or(0)
        };
        assert_eq!(mode(&dir), 0o755);
        assert_eq!(mode(&dir.join("10-credential.conf")), 0o644);
        let text = std::fs::read_to_string(dir.join("10-credential.conf")).unwrap_or_default();
        assert!(
            text.contains("LoadCredentialEncrypted=ca-pass:/etc/ca/credstore/ca-pass.cred"),
            "{text}"
        );
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
