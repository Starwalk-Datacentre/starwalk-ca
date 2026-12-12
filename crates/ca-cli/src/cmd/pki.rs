//! `ca pki status`, `ca trust show` (commands/pki.sh, trust.sh).

use std::collections::BTreeMap;
use std::path::Path;

use ca_core::conf::Config;
use ca_core::json::{Value, get, json, tostring, truthy};
use ca_core::state::State;
use ca_core::time::{Utc, now};
use ca_core::{Fail, exit};
use ca_pki::x509::Cert;

use super::print_json;
use crate::Ctx;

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
pub(super) fn trust_show(ctx: &mut Ctx) -> Result<u8, Fail> {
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
