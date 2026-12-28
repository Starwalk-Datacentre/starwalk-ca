//! `ca pki status`, `ca trust show` (commands/pki.sh, trust.sh).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use ca_core::conf::{self, Config};
use ca_core::json::{Value, get, json, tostring, truthy};
use ca_core::paths::Layout;
use ca_core::state::State;
use ca_core::time::{Utc, now};
use ca_core::{Fail, exit};
use ca_pki::x509::Cert;

use super::{confirm, die, flag, print_json, usage};
use crate::Ctx;
use crate::spec::{CommandSpec, Parsed};

/// The certificates of a PEM text.
pub(super) fn certs_in(text: &str) -> Vec<Cert> {
    ca_pki::x509::pem_blocks(text)
        .into_iter()
        .filter_map(Cert::from_der)
        .collect()
}

/// The pins (`sha256:<hex>`) of the self-signed CA certificates in the trust bundle (`CA_CHAIN`):
/// the roots a node accepts a bundle under. Empty when there is no readable bundle.
pub(super) fn root_pins(ctx: &Ctx) -> Vec<String> {
    let Ok(conf) = Config::load(&ctx.paths, &|_| {}) else {
        return Vec::new();
    };
    let Ok(bytes) = std::fs::read(conf.get("CA_CHAIN")) else {
        return Vec::new();
    };
    ca_pki::x509::root_pin_lines(&certs_in(&String::from_utf8_lossy(&bytes)))
        .iter()
        .filter_map(|l| l.split_whitespace().next().map(str::to_owned))
        .collect()
}

/// `_pki_cert_info`: what openssl says about the first certificate of a file
/// (empty strings if it says nothing).
fn cert_info(file: &str) -> Value {
    let c = Cert::load(Path::new(file));
    let end = c.as_ref().map_or(0, Cert::not_after);
    json!({
        "file": file,
        "subject": c.as_ref().map_or(String::new(), Cert::subject),
        "not_after": c.as_ref().map_or(String::new(), |c| Utc::from_unix(c.not_after()).openssl()),
        "fingerprint": c.as_ref().map_or(String::new(), Cert::sha256_fingerprint),
        // $(( (end - now) / 86400 )): truncated toward zero
        "days_left": (end - now()) / 86_400,
    })
}

/// Lines of a file containing `BEGIN CERTIFICATE` (`grep -c`); None if unreadable.
fn count_certs(file: &str) -> Option<usize> {
    let b = std::fs::read(file).ok()?;
    Some(
        String::from_utf8_lossy(&b)
            .split('\n')
            .filter(|l| l.contains("BEGIN CERTIFICATE"))
            .count(),
    )
}

/// `pki_status`
pub(super) fn pki_status(ctx: &mut Ctx) -> Result<u8, Fail> {
    ca_core::registry::require(&ctx.paths)?;
    let conf = Config::load(&ctx.paths, &|w| ctx.out.warn(w))?;
    let st = State::load(&ctx.paths);
    let ca_cert = conf.get("CA_CERT");
    let int_cert = conf.get("CA_INTERMEDIATE_CERT");
    let is_file = |f: &str| !f.is_empty() && Path::new(f).is_file();
    let mode = if int_cert.is_empty() {
        "root"
    } else {
        "intermediate"
    };
    let int = if !int_cert.is_empty() && is_file(int_cert) {
        cert_info(int_cert)
    } else {
        Value::Null
    };
    let root = if is_file(ca_cert) {
        cert_info(ca_cert)
    } else {
        Value::Null
    };
    let key_enc = conf.get("CA_KEY_ENC");
    let key_online = is_file(key_enc);
    let chain = conf.get("CA_CHAIN");
    let bundle_n = count_certs(chain);
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    if let Some(certs) = get(&st.doc, "certs").and_then(Value::as_object) {
        for c in certs.values() {
            let s = match get(c, "signed_by") {
                Some(v) if truthy(Some(v)) => tostring(v),
                _ => "root".into(),
            };
            *counts.entry(s).or_default() += 1;
        }
    }

    if ctx.out.json {
        let v = json!({"signing": mode, "root": root, "intermediate": int, "root_key_online": key_online,
                       "trust_bundle_certs": bundle_n.unwrap_or(0), "certs_by_signer": counts});
        print_json(ctx, &v);
        return Ok(exit::OK);
    }
    let o = &ctx.out;
    let null = Value::Null;
    o.say("");
    let advice = if mode == "root" {
        "   (not recommended — see: sudo ca pki use-intermediate)"
    } else {
        ""
    };
    o.say(&format!("  Signing CA:      {mode}{advice}"));
    if !root.is_null() {
        let f = |k: &str| tostring(get(&root, k).unwrap_or(&null));
        o.data(&format!(
            "  Root:            {}\n                   sha256 {}\n                   expires {} ({} days)\n",
            f("subject"),
            f("fingerprint"),
            f("not_after"),
            f("days_left")
        ));
    }
    if !int.is_null() {
        let f = |k: &str| tostring(get(&int, k).unwrap_or(&null));
        o.data(&format!(
            "  Intermediate:    {}\n                   expires {} ({} days)\n",
            f("subject"),
            f("not_after"),
            f("days_left")
        ));
    }
    if mode == "root" {
        let default_int = ctx.paths.data_dir.join("pki/certs/intermediate_ca.crt");
        if default_int.is_file() {
            o.say(&format!(
                "  Intermediate:    available at {} (not in use)",
                default_int.display()
            ));
        }
    }
    let key = if key_online {
        format!("ONLINE on this host ({key_enc})")
    } else {
        "not on this host".into()
    };
    o.say(&format!("  Root key:        {key}"));
    let n = bundle_n.map_or(String::new(), |n| n.to_string());
    o.say(&format!("  Trust bundle:    {chain} ({n} certificate(s))"));
    let by: Vec<String> = counts.iter().map(|(k, v)| format!("{k} {v}")).collect();
    let by = if by.is_empty() {
        "none yet".to_owned()
    } else {
        by.join(", ")
    };
    o.data(&format!("  Certs issued by: {by}\n"));
    o.say("");
    Ok(exit::OK)
}

/// `trust_show`
pub(super) fn trust_show(ctx: &mut Ctx, p: &Parsed) -> Result<u8, Fail> {
    ca_core::registry::require(&ctx.paths)?;
    let conf = Config::load(&ctx.paths, &|w| ctx.out.warn(w))?;
    let chain = conf.get("CA_CHAIN");
    if chain.is_empty() || !Path::new(chain).is_file() {
        return Err(Fail::new(
            exit::PRECOND,
            format!("Trust bundle not found: {chain}"),
        ));
    }
    let text = std::fs::read(chain)
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .unwrap_or_default();
    if flag(p, "PIN") {
        // the lines a node's /etc/ca-agent/root.pin holds for this CA's root or roots
        let lines = ca_pki::x509::root_pin_lines(&certs_in(&text));
        if lines.is_empty() {
            return Err(Fail::new(
                exit::PRECOND,
                format!("No self-signed CA certificate in the trust bundle: {chain}"),
            ));
        }
        if ctx.out.json {
            let pins: Vec<&str> = lines
                .iter()
                .filter_map(|l| l.split_whitespace().next())
                .collect();
            print_json(ctx, &json!({"bundle": chain, "pins": pins}));
        } else {
            ctx.out.data(&format!("{}\n", lines.join("\n")));
        }
        return Ok(exit::OK);
    }
    // one chunk per line holding a BEGIN line, as the awk split does
    let mut chunks: Vec<String> = Vec::new();
    for line in text.split('\n') {
        if line.contains("-----BEGIN CERTIFICATE-----") {
            chunks.push(String::new());
        }
        if let Some(c) = chunks.last_mut() {
            c.push_str(line);
            c.push('\n');
        }
    }
    let certs: Vec<Value> = chunks
        .iter()
        .map(|c| {
            let cert = Cert::first_pem(c);
            json!({
                "subject": cert.as_ref().map_or(String::new(), Cert::subject),
                "sha256": cert.as_ref().map_or(String::new(), Cert::sha256_fingerprint),
                "not_after": cert.as_ref().map_or(String::new(), |c| Utc::from_unix(c.not_after()).openssl()),
                "ca": cert.as_ref().is_some_and(Cert::is_ca),
            })
        })
        .collect();
    if ctx.out.json {
        print_json(ctx, &json!({"bundle": chain, "certs": certs}));
        return Ok(exit::OK);
    }
    ctx.out
        .say(&format!("  {chain} — {} certificate(s)", chunks.len()));
    let mut t = String::new();
    for c in &certs {
        let f = |k: &str| tostring(&c[k]);
        let not_ca = if truthy(get(c, "ca")) {
            ""
        } else {
            "   (NOT a CA)"
        };
        t.push_str(&format!(
            "    {}{not_ca}\n      sha256 {}\n      expires {}\n",
            f("subject"),
            f("sha256"),
            f("not_after")
        ));
    }
    ctx.out.data(&t);
    Ok(exit::OK)
}

/// An absolute path of `[A-Za-z0-9._/-]` only (`^/[A-Za-z0-9._/-]+$`).
fn plain_abs_path(p: &str) -> bool {
    p.len() > 1
        && p.starts_with('/')
        && p.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._/-".contains(&b))
}

/// `pki_use_intermediate`
pub(super) fn use_intermediate(ctx: &mut Ctx, p: &Parsed) -> Result<u8, Fail> {
    ca_core::registry::require(&ctx.paths)?;
    let conf = Config::load(&ctx.paths, &|w| ctx.out.warn(w))?;
    let o = &ctx.out;
    if flag(p, "REVERT") {
        if conf.get("CA_INTERMEDIATE_CERT").is_empty() {
            return Err(die(exit::PRECOND, "Already signing with the root"));
        }
        let key_enc = conf.get("CA_KEY_ENC");
        if key_enc.is_empty() || !Path::new(key_enc).is_file() {
            return Err(die(
                exit::PRECOND,
                format!(
                    "The root key is not on this host ({key_enc} missing) — put it back first (see docs: ca pki root export)"
                ),
            ));
        }
        if p.dry_run {
            o.say(&format!(
                "[dry-run] would remove CA_INTERMEDIATE_CERT/_KEY from {}",
                ctx.paths.conf.display()
            ));
            return Ok(exit::OK);
        }
        let mut next = conf.clone();
        next.set("CA_INTERMEDIATE_CERT", "");
        next.set("CA_INTERMEDIATE_KEY", "");
        super::crl::switch(ctx, &conf, &next)?;
        conf::conf_unset(&ctx.paths.conf, "CA_INTERMEDIATE_CERT")?;
        conf::conf_unset(&ctx.paths.conf, "CA_INTERMEDIATE_KEY")?;
        o.ok("Signing with the root key again (certs issued meanwhile stay valid)");
        return Ok(exit::OK);
    }

    let pki = ctx.paths.data_dir.join("pki");
    let def_cert = pki.join("certs/intermediate_ca.crt");
    let def_key = pki.join("secrets/intermediate_ca_key");
    let cert = match p.get("CERT") {
        "" => def_cert.to_string_lossy().into_owned(),
        c => c.to_owned(),
    };
    let key = match p.get("KEY") {
        "" => def_key.to_string_lossy().into_owned(),
        k => k.to_owned(),
    };
    if !Path::new(&cert).is_file() {
        return Err(die(
            exit::PRECOND,
            format!("Intermediate certificate not found: {cert}"),
        ));
    }
    if !Path::new(&key).is_file() {
        return Err(die(
            exit::PRECOND,
            format!("Intermediate key not found: {key}"),
        ));
    }
    if !plain_abs_path(&cert) || !plain_abs_path(&key) {
        return Err(die(
            exit::USAGE,
            "Give absolute paths without special characters",
        ));
    }
    let c = Cert::load(Path::new(&cert));
    let Some(c) = c.filter(Cert::is_ca) else {
        return Err(die(
            exit::PRECOND,
            format!("{cert} is not a CA certificate"),
        ));
    };
    if c.not_after() < now() {
        return Err(die(exit::PRECOND, format!("{cert} has expired")));
    }
    let chain = conf.get("CA_CHAIN");
    let bundle: Vec<Cert> = std::fs::read(chain)
        .map(|b| {
            ca_pki::x509::pem_blocks(&String::from_utf8_lossy(&b))
                .into_iter()
                .filter_map(Cert::from_der)
                .collect()
        })
        .unwrap_or_default();
    if ca_pki::x509::verify_chain(&c, &bundle, now()).is_err() {
        return Err(die(
            exit::PRECOND,
            format!(
                "{cert} does not chain to the trust bundle {chain} — nodes would reject its certs"
            ),
        ));
    }
    let key_file = zeroize::Zeroizing::new(std::fs::read(&key).unwrap_or_default());
    let key_text = String::from_utf8_lossy(&key_file);
    // the loader takes a plain key too and does not look at the passphrase then: ask it without one
    if ca_pki::keys::load_pem(&key_text, b"").is_ok() {
        return Err(die(
            exit::PRECOND,
            no_passphrase(ctx, &cert, &key, &pki.join("secrets")),
        ));
    }
    let Some(pass) = ca_core::secret::ca_passphrase(&ctx.paths, &conf, o) else {
        return Err(die(
            exit::PRECOND,
            "CA passphrase unavailable — cannot check the intermediate key",
        ));
    };
    let belongs = ca_pki::keys::load_pem(&key_text, pass.as_bytes())
        .is_ok_and(|k| Some(k.spki_der()) == c.spki_der());
    drop(pass);
    if !belongs {
        return Err(die(
            exit::PRECOND,
            format!(
                "The key {key} does not decrypt with the CA passphrase or does not belong to {cert}"
            ),
        ));
    }
    if let Some(why) = unreadable(ctx, &cert, &key, &pki.join("certs"), &pki.join("secrets")) {
        return Err(die(exit::PRECOND, why));
    }

    o.say("");
    o.say(&format!("  Intermediate:  {}", c.subject()));
    o.say(&format!(
        "                 notAfter={}",
        Utc::from_unix(c.not_after()).openssl()
    ));
    o.say("");
    o.say("  From the next renewal, certs are signed by the intermediate and sent to the nodes as");
    o.say("  leaf + intermediate, so the peers must accept a chain with one intermediate:");
    o.say("    nginx:  its default (ssl_verify_depth 1, proxy_ssl_verify_depth 1) already does; the route");
    o.say("            snippets set 2 for headroom. Services with a stricter limit need it raised first.");
    o.say("  Certs already issued keep working until they are renewed.");
    o.say("");
    if p.dry_run {
        o.say(&format!(
            "[dry-run] would set CA_INTERMEDIATE_CERT/_KEY in {}",
            ctx.paths.conf.display()
        ));
        return Ok(exit::OK);
    }
    if !confirm(ctx, p, "Sign with the intermediate from now on?")? {
        ctx.out.say("Aborted.");
        return Ok(exit::OK);
    }
    let mut next = conf.clone();
    next.set("CA_INTERMEDIATE_CERT", &cert);
    next.set("CA_INTERMEDIATE_KEY", &key);
    super::crl::switch(ctx, &conf, &next)?;
    conf::conf_set(&ctx.paths.conf, "CA_INTERMEDIATE_CERT", &cert)?;
    conf::conf_set(&ctx.paths.conf, "CA_INTERMEDIATE_KEY", &key)?;
    let o = &ctx.out;
    o.ok("Signing with the intermediate CA");
    o.say("    Reissue now:  ca renew --all        Then take the root key offline:  sudo ca pki root export --output <file> --remove");
    Ok(exit::OK)
}

/// A name for a copy in one of the CA's own folders, which backups and the standby include. A file
/// that is there already is not written over.
fn free_name(dir: &Path, name: &str) -> PathBuf {
    let mut to = dir.join(name);
    let mut n = 1;
    while to.exists() {
        n += 1;
        to = dir.join(format!("{name}.{n}"));
    }
    to
}

/// Why a signing key without a passphrase is refused, and the commands that put it right.
fn no_passphrase(ctx: &Ctx, cert: &str, key: &str, secrets: &Path) -> String {
    let name = Path::new(key).file_name().unwrap_or_default();
    let new = free_name(secrets, &format!("{}.enc", name.to_string_lossy()));
    let new = new.display();
    let (sudo, owner) = if ctx.paths.layout == Layout::Fhs {
        let user = &ctx.paths.ca_user;
        ("sudo ", format!("    sudo chown {user}:{user} {new}\n"))
    } else {
        ("", String::new())
    };
    format!(
        "The key {key} has no passphrase: whoever can read the file can sign certificates. Encrypt it with the CA passphrase and switch to the new file:\n    {sudo}openssl pkcs8 -topk8 -v2 aes-256-cbc -iter 600000 -in {key} -out {new}\n{owner}    {sudo}ca pki use-intermediate --cert {cert} --key {new}"
    )
}

/// Renewals run as the `ca` user, so it has to be able to read both files. If it cannot: why they are
/// refused, and the commands that put it right.
fn unreadable(ctx: &Ctx, cert: &str, key: &str, certs: &Path, secrets: &Path) -> Option<String> {
    let user = &ctx.paths.ca_user;
    let (mut files, mut commands) = (Vec::new(), String::new());
    let mut readable = |file: &str, dir: &Path, mode: &str| {
        let path = Path::new(file);
        if crate::gate::ca_can_read(&ctx.paths, path) {
            return file.to_owned();
        }
        files.push(file.to_owned());
        if path.starts_with(&ctx.paths.data_dir) {
            commands.push_str(&format!("    sudo chown {user}:{user} {file}\n"));
            return file.to_owned();
        }
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        let new = free_name(dir, &name).display().to_string();
        commands.push_str(&format!(
            "    sudo install -o {user} -g {user} -m {mode} {file} {new}\n"
        ));
        new
    };
    let cert = readable(cert, certs, "644");
    let key = readable(key, secrets, "600");
    (!files.is_empty()).then(|| {
        format!(
            "The {user} user cannot read {}, and renewals run as that user. These commands put that right:\n{commands}    sudo ca pki use-intermediate --cert {cert} --key {key}",
            files.join(" and ")
        )
    })
}

/// `shred -u`: overwrite a file's bytes, flush, then unlink it. (On journalling
/// and copy-on-write file systems no overwrite is guaranteed to reach the old
/// blocks; shred has the same limit.)
pub(crate) fn shred(path: &Path) {
    use std::io::Write as _;
    if let Ok(len) = std::fs::metadata(path).map(|m| m.len())
        && let Ok(mut f) = std::fs::OpenOptions::new().write(true).open(path)
    {
        let mut buf = vec![0u8; 4096];
        for pass in 0..3 {
            let mut left = len;
            let _ = std::io::Seek::rewind(&mut f);
            while left > 0 {
                if pass < 2 {
                    let _ =
                        rustix::rand::getrandom(&mut buf, rustix::rand::GetRandomFlags::empty());
                } else {
                    buf.fill(0);
                }
                let n = usize::try_from(left.min(4096)).unwrap_or(4096);
                if f.write_all(buf.get(..n).unwrap_or(&[])).is_err() {
                    break;
                }
                left -= n as u64;
            }
            let _ = f.sync_all();
        }
    }
    let _ = std::fs::remove_file(path);
}

/// sha256 of a file, hex (`sha256sum < file | cut -d' ' -f1`).
fn file_sha256(path: &Path) -> Option<String> {
    std::fs::read(path)
        .ok()
        .map(|b| ca_pki::keys::sha256_hex(&b).to_ascii_lowercase())
}

/// `pki_root` export
pub(super) fn root_export(ctx: &mut Ctx, spec: &CommandSpec, p: &Parsed) -> Result<u8, Fail> {
    let output = p.get("OUTPUT").to_owned();
    if output.is_empty() {
        return Err(usage(ctx, spec, "--output is required"));
    }
    if !plain_abs_path(&output) {
        return Err(usage(
            ctx,
            spec,
            "--output must be an absolute path without special characters",
        ));
    }
    ca_core::registry::require(&ctx.paths)?;
    let conf = Config::load(&ctx.paths, &|w| ctx.out.warn(w))?;
    let key_enc = conf.get("CA_KEY_ENC").to_owned();
    if key_enc.is_empty() || !Path::new(&key_enc).is_file() {
        return Err(die(
            exit::PRECOND,
            "The root key is not on this host (CA_KEY_ENC unset or missing)",
        ));
    }
    let out_p = Path::new(&output);
    if out_p.exists() {
        return Err(die(
            exit::PRECOND,
            format!("{output} already exists — refusing to overwrite it"),
        ));
    }
    let dir = dirname(&output);
    if !Path::new(&dir).is_dir() {
        return Err(die(exit::PRECOND, format!("{dir} does not exist")));
    }
    let real = std::fs::canonicalize(&dir)
        .map_or_else(|_| String::new(), |d| d.to_string_lossy().into_owned());
    let inside = |base: &Path| format!("{real}/").starts_with(&format!("{}/", base.display()));
    if inside(&ctx.paths.data_dir) || inside(&ctx.paths.config_dir) {
        return Err(die(
            exit::PRECOND,
            "--output is inside the CA's own directories — that is not offline",
        ));
    }
    let remove = flag(p, "REMOVE");
    if remove && conf.get("CA_INTERMEDIATE_CERT").is_empty() {
        return Err(die(
            exit::PRECOND,
            "The root key still signs. Switch first: sudo ca pki use-intermediate",
        ));
    }
    if p.dry_run {
        let and = if remove {
            " and delete it from this host"
        } else {
            ""
        };
        ctx.out
            .say(&format!("[dry-run] would copy {key_enc} to {output}{and}"));
        return Ok(exit::OK);
    }
    let copied = std::fs::read(&key_enc).is_ok_and(|b| {
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(out_p)
            .and_then(|mut f| f.write_all(&b).and_then(|()| f.sync_all()))
            .is_ok()
    });
    let sum = file_sha256(Path::new(&key_enc));
    if !copied || sum.is_none() || sum != file_sha256(out_p) {
        let _ = std::fs::remove_file(out_p);
        return Err(die(
            exit::FAIL,
            "The copy does not match the original — nothing was removed",
        ));
    }
    let o = &ctx.out;
    o.ok(&format!(
        "Root key copied to {output} (sha256 {})",
        sum.unwrap_or_default()
    ));
    if !remove {
        o.say("    Still on this host. Remove it:  sudo ca pki root export --output <new file> --remove");
        return Ok(exit::OK);
    }
    o.say("");
    o.say("  The root key is needed only to issue a new intermediate or to rotate the root.");
    o.say(&format!(
        "  Older backups (ca backup) still contain it. Keep {output} with the passphrase, offline."
    ));
    if !confirm(ctx, p, "Delete the root key from this host?")? {
        ctx.out.say(&format!("Kept. The copy at {output} stays."));
        return Ok(exit::OK);
    }
    super::crl::before_root_leaves(ctx, &conf)?;
    shred(Path::new(&key_enc));
    conf::conf_unset(&ctx.paths.conf, "CA_KEY_ENC")?;
    ctx.out
        .ok("Root key removed from this host; renewals sign with the intermediate");
    Ok(exit::OK)
}

/// `dirname`
fn dirname(p: &str) -> String {
    let t = p.trim_end_matches('/');
    match t.rfind('/') {
        Some(0) => "/".into(),
        Some(i) => t.get(..i).unwrap_or("/").trim_end_matches('/').to_owned(),
        None => ".".into(),
    }
}
