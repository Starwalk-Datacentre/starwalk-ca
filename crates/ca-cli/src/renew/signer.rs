//! `renew_signer_setup`: the signing CA for this run. The intermediate when
//! ca.conf names one, else the root; its key is decrypted into memory only,
//! for this run only, and checked against its certificate and the trust bundle.

use ca_core::conf::Config;
use ca_core::paths::Paths;
use ca_core::{Fail, exit};
use ca_pki::issue::Issuer;
use ca_pki::x509::Cert;

pub(super) struct Signer {
    pub issuer: Issuer,
    /// "intermediate" or "root"
    pub mode: &'static str,
    /// the trust bundle (`CA_CHAIN`) nodes get with `trust`
    pub chain_pem: Vec<u8>,
}

fn die(msg: impl Into<String>) -> Fail {
    Fail::new(exit::PRECOND, msg.into())
}

fn is_file(p: &str) -> bool {
    std::path::Path::new(p).is_file()
}

pub(super) fn setup(paths: &Paths, conf: &Config, out: &ca_core::out::Out) -> Result<Signer, Fail> {
    let Some(pass) = ca_core::secret::ca_passphrase(paths, conf, out) else {
        let env = |k: &str, d: &str| {
            std::env::var(k)
                .ok()
                .filter(|v| !v.is_empty())
                .or_else(|| Some(conf.get(k).to_owned()).filter(|v| !v.is_empty()))
                .unwrap_or_else(|| d.to_owned())
        };
        return Err(die(format!(
            "CA passphrase unavailable (CA_PASS_STORE={}, CA_PASS_FILE={})",
            env("CA_PASS_STORE", "file"),
            env("CA_PASS_FILE", "unset")
        )));
    };
    let ca_cert = conf.get("CA_CERT");
    let ca_chain = conf.get("CA_CHAIN");
    if !is_file(ca_cert) {
        return Err(die(format!("CA certificate not found: {ca_cert}")));
    }
    if !is_file(ca_chain) {
        return Err(die(format!("CA trust bundle not found: {ca_chain}")));
    }
    let conf_path = paths.conf.display().to_string();
    let inter = conf.get("CA_INTERMEDIATE_CERT");
    let (mode, sign_cert, key) = if inter.is_empty() {
        let enc = conf.get("CA_KEY_ENC");
        if enc.is_empty() {
            return Err(die(format!("CA_KEY_ENC is not set in {conf_path}")));
        }
        if !is_file(enc) {
            return Err(die(format!(
                "Encrypted CA key not found: {enc} (signing with the root key; to sign with the intermediate: sudo ca pki use-intermediate)"
            )));
        }
        let data = zeroize::Zeroizing::new(std::fs::read(enc).unwrap_or_default());
        let inner = ca_pki::keys::openssl_dec(&data, pass.as_bytes()).map_err(|_| {
            die(format!(
                "Failed to decrypt the CA key — wrong passphrase or damaged {enc}"
            ))
        })?;
        let text = std::str::from_utf8(&inner).unwrap_or("");
        let key = ca_pki::keys::load_pem(text, pass.as_bytes())
            .map_err(|_| die("Decrypted CA key is not a valid private key PEM"))?;
        ("root", ca_cert.to_owned(), key)
    } else {
        let ikey = conf.get("CA_INTERMEDIATE_KEY");
        if ikey.is_empty() {
            return Err(die(format!(
                "CA_INTERMEDIATE_KEY is not set in {conf_path}"
            )));
        }
        if !is_file(inter) {
            return Err(die(format!("Intermediate certificate not found: {inter}")));
        }
        if !is_file(ikey) {
            return Err(die(format!("Intermediate key not found: {ikey}")));
        }
        let data = zeroize::Zeroizing::new(std::fs::read(ikey).unwrap_or_default());
        let key = ca_pki::keys::load_file_bytes(&data, pass.as_bytes()).map_err(|_| {
            die(format!(
                "Failed to decrypt the intermediate key — wrong passphrase or damaged {ikey}"
            ))
        })?;
        ("intermediate", inter.to_owned(), key)
    };
    drop(pass);

    let cert_text = std::fs::read(&sign_cert).unwrap_or_default();
    let cert_text = String::from_utf8_lossy(&cert_text);
    let cert = Cert::first_pem(&cert_text);
    let issuer = match (&cert, Issuer::new(&cert_text, key)) {
        (Some(_), Ok(i)) => i,
        _ => return Err(die(format!("The signing key does not match {sign_cert}"))),
    };
    let cert = cert.ok_or_else(|| die(format!("The signing key does not match {sign_cert}")))?;
    let now = ca_core::time::now();
    if cert.not_after() <= now {
        return Err(die(format!(
            "The signing certificate has expired: {sign_cert}"
        )));
    }
    let chain_pem = std::fs::read(ca_chain).unwrap_or_default();
    if mode == "intermediate" {
        let bundle: Vec<Cert> = ca_pki::x509::pem_blocks(&String::from_utf8_lossy(&chain_pem))
            .into_iter()
            .filter_map(Cert::from_der)
            .collect();
        if ca_pki::x509::verify_chain(&cert, &bundle, now).is_err() {
            return Err(die(format!(
                "The intermediate {sign_cert} does not chain to the trust bundle {ca_chain}"
            )));
        }
    }
    out.ok(&format!(
        "CA key decrypted for this run only (signing with the {mode} CA)"
    ));
    Ok(Signer {
        issuer,
        mode,
        chain_pem,
    })
}
