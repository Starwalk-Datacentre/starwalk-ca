//! `renew_signer_setup`: the signing CA for this run. The intermediate when
//! ca.conf names one, else the root; its key is decrypted into memory only,
//! for this run only, and checked against its certificate and the trust bundle.

use ca_core::conf::Config;
use ca_core::paths::Paths;
use ca_core::{Fail, exit};
use ca_pki::issue::Issuer;
use ca_pki::x509::Cert;

pub(crate) struct Signer {
    pub issuer: Issuer,
    /// "intermediate" or "root"
    pub mode: &'static str,
    /// the trust bundle (`CA_CHAIN`) nodes get with `trust`
    pub chain_pem: Vec<u8>,
    /// the signing CA's own certificate, and the bundle parsed: what every new leaf is held against
    cert: Cert,
    bundle: Vec<Cert>,
}

/// Why a CA signs nothing right now.
#[derive(Debug, PartialEq, Eq)]
enum Closed {
    NotYet,
    Expired,
}

/// The end of a new leaf's validity: `life` seconds from `now`, but never later than the signing
/// CA's own end (`ca_end`), or the chain breaks on that day with nothing said before it. The
/// bool says it was cut short. A CA that is not valid yet (`ca_from`) or no longer signs nothing.
fn leaf_end(now: i64, life: i64, ca_from: i64, ca_end: i64) -> Result<(i64, bool), Closed> {
    if now < ca_from {
        return Err(Closed::NotYet);
    }
    if now >= ca_end {
        return Err(Closed::Expired);
    }
    let wanted = now.saturating_add(life);
    Ok((wanted.min(ca_end), wanted > ca_end))
}

fn iso(t: i64) -> String {
    ca_core::time::Utc::from_unix(t).iso()
}

impl Signer {
    /// The fingerprint of the signing CA's certificate, as the ledger names an issuer.
    pub(super) fn fingerprint(&self) -> String {
        self.cert.sha256_fingerprint()
    }

    /// The end date for a new leaf (see [`leaf_end`]); Err is what to tell the user.
    pub(super) fn leaf_end(&self, now: i64, life: i64) -> Result<(i64, bool), String> {
        leaf_end(now, life, self.cert.not_before(), self.cert.not_after()).map_err(
            |why| match why {
                Closed::NotYet => format!(
                    "the signing CA is not valid until {} (is the clock right?)",
                    iso(self.cert.not_before())
                ),
                Closed::Expired => format!(
                    "the signing CA expired on {}, so nothing can be issued (ca pki status shows its dates)",
                    iso(self.cert.not_after())
                ),
            },
        )
    }

    /// A new leaf, held against the CA before it goes anywhere: it parses, carries the key that
    /// was asked for, was signed by this CA, lies inside the CA's own dates, and validates
    /// against the trust bundle nodes get. Err says what is wrong; nothing may be written then.
    pub(super) fn check_leaf(
        &self,
        der: &[u8],
        want_spki: &[u8],
        now: i64,
    ) -> Result<Cert, String> {
        let leaf = Cert::from_der(der.to_vec()).ok_or("it does not parse")?;
        if leaf.spki_der().as_deref() != Some(want_spki) {
            return Err("it carries another public key than the one asked for".into());
        }
        if !leaf.signed_by(&self.cert) {
            return Err("the signing CA's key did not sign it".into());
        }
        if leaf.not_before() < self.cert.not_before() || leaf.not_after() > self.cert.not_after() {
            return Err("it is valid outside the dates of the signing CA".into());
        }
        ca_pki::x509::verify_chain_with(&leaf, std::slice::from_ref(&self.cert), &self.bundle, now)
            .map_err(|e| format!("it does not validate against the trust bundle: {e}"))?;
        Ok(leaf)
    }
}

/// When the signing CA's certificate ends, read from its file: the intermediate when ca.conf names
/// one, else the root. None when it cannot be read (the run then fails on its own, in `setup`).
pub(super) fn signing_end(conf: &Config) -> Option<i64> {
    let inter = conf.get("CA_INTERMEDIATE_CERT");
    let file = if inter.is_empty() {
        conf.get("CA_CERT")
    } else {
        inter
    };
    Cert::load(std::path::Path::new(file)).map(|c| c.not_after())
}

fn die(msg: impl Into<String>) -> Fail {
    Fail::new(exit::PRECOND, msg.into())
}

fn is_file(p: &str) -> bool {
    std::path::Path::new(p).is_file()
}

pub(crate) fn setup(paths: &Paths, conf: &Config, out: &ca_core::out::Out) -> Result<Signer, Fail> {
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
    let bundle: Vec<Cert> = ca_pki::x509::pem_blocks(&String::from_utf8_lossy(&chain_pem))
        .into_iter()
        .filter_map(Cert::from_der)
        .collect();
    if mode == "intermediate" && ca_pki::x509::verify_chain(&cert, &bundle, now).is_err() {
        return Err(die(format!(
            "The intermediate {sign_cert} does not chain to the trust bundle {ca_chain}"
        )));
    }
    out.ok(&format!(
        "CA key decrypted for this run only (signing with the {mode} CA)"
    ));
    Ok(Signer {
        issuer,
        mode,
        chain_pem,
        cert,
        bundle,
    })
}

#[cfg(test)]
#[expect(clippy::disallowed_methods, reason = "tests sign for themselves")]
mod tests {
    use super::*;
    use ca_pki::issue::{self, CaSpec, Eku, LeafSpec};
    use ca_pki::keys::{KeyType, PrivateKey};

    const DAY: i64 = 86_400;

    #[test]
    fn a_leaf_never_ends_after_the_ca_does() {
        let (from, end, now) = (1_000, 1_000 + 100 * DAY, 1_000 + 10 * DAY);
        // room enough: the profile's lifetime
        assert_eq!(
            leaf_end(now, 7 * DAY, from, end),
            Ok((now + 7 * DAY, false))
        );
        // exactly to the CA's end is still the profile's lifetime
        assert_eq!(leaf_end(now, 90 * DAY, from, end), Ok((end, false)));
        // longer than the CA has left: cut to the CA's end
        assert_eq!(leaf_end(now, 91 * DAY, from, end), Ok((end, true)));
        assert_eq!(leaf_end(now, i64::MAX, from, end), Ok((end, true)));
        // a CA that has ended, or has not begun, signs nothing
        assert_eq!(leaf_end(end, DAY, from, end), Err(Closed::Expired));
        assert_eq!(leaf_end(end + 1, DAY, from, end), Err(Closed::Expired));
        assert_eq!(leaf_end(from - 1, DAY, from, end), Err(Closed::NotYet));
    }

    /// A root, and a signer made of it, valid from 1.8e9 for 1.0e8 seconds.
    fn signer(key: PrivateKey, cn: &str) -> Option<Signer> {
        let spec = CaSpec {
            organization: "T".into(),
            common_name: cn.into(),
            path_len: 1,
            not_before: 1_800_000_000,
            not_after: 1_900_000_000,
            serial: None,
        };
        let der = issue::issue_ca(None, &key, &spec).ok()?;
        let pem = issue::cert_pem(&der);
        let cert = Cert::from_der(der)?;
        Some(Signer {
            issuer: Issuer::new(&pem, key).ok()?,
            mode: "root",
            chain_pem: pem.into_bytes(),
            bundle: vec![cert.clone()],
            cert,
        })
    }

    fn leaf(s: &Signer, spki: &[u8], from: i64, to: i64) -> Option<Vec<u8>> {
        let spec = LeafSpec {
            cn: "app.test".into(),
            sans: vec!["app.test".into()],
            eku: Eku::Server,
            not_before: from,
            not_after: to,
            serial: None,
        };
        issue::issue_leaf(&s.issuer, spki, KeyType::EcP256, &spec).ok()
    }

    /// The chain `ca init` builds: a root with path length 1, an intermediate under it with path
    /// length 0 that signs, and the root alone in the trust bundle.
    fn intermediate_signer() -> Option<Signer> {
        let root_key = PrivateKey::generate(KeyType::EcP256).ok()?;
        let int_key = PrivateKey::generate(KeyType::EcP256).ok()?;
        let spec = |cn: &str, path_len| CaSpec {
            organization: "T".into(),
            common_name: cn.into(),
            path_len,
            not_before: 1_800_000_000,
            not_after: 1_900_000_000,
            serial: None,
        };
        let root_der = issue::issue_ca(None, &root_key, &spec("T Root CA", 1)).ok()?;
        let root_pem = issue::cert_pem(&root_der);
        let root_issuer = Issuer::new(&root_pem, root_key).ok()?;
        let int_der =
            issue::issue_ca(Some(&root_issuer), &int_key, &spec("T Intermediate CA", 0)).ok()?;
        let int_pem = issue::cert_pem(&int_der);
        Some(Signer {
            issuer: Issuer::new(&int_pem, int_key).ok()?,
            mode: "intermediate",
            chain_pem: root_pem.into_bytes(),
            cert: Cert::from_der(int_der)?,
            bundle: vec![Cert::from_der(root_der)?],
        })
    }

    #[test]
    fn a_leaf_of_the_intermediate_that_ca_init_builds_passes_the_check() {
        let s = intermediate_signer().expect("a root and an intermediate");
        let spki = PrivateKey::generate(KeyType::EcP256)
            .expect("a key")
            .spki_der();
        let now = 1_850_000_000;
        let der = leaf(&s, &spki, now, now + 7 * DAY).expect("a leaf");
        assert!(s.check_leaf(&der, &spki, now).is_ok());
        // past the intermediate's own end
        let long = leaf(&s, &spki, now, 1_900_000_001).expect("a leaf");
        assert!(s.check_leaf(&long, &spki, now).is_err());
    }

    #[test]
    fn a_new_leaf_is_held_against_the_ca_before_it_is_used() {
        let key = || PrivateKey::generate(KeyType::EcP256).expect("a key");
        let good = signer(key(), "Good CA").expect("a signer");
        let other = signer(key(), "Other CA").expect("a signer");
        let spki = key().spki_der();
        let now = 1_850_000_000;

        // a good one
        let der = leaf(&good, &spki, now, now + 7 * DAY).expect("a leaf");
        assert!(good.check_leaf(&der, &spki, now).is_ok());

        // for another key than the one asked for
        let why = good.check_leaf(&der, &key().spki_der(), now);
        assert!(why.is_err_and(|e| e.contains("another public key")));

        // signed by a different CA (a bundle that does not hold it)
        let foreign = leaf(&other, &spki, now, now + 7 * DAY).expect("a leaf");
        let why = good.check_leaf(&foreign, &spki, now);
        assert!(why.is_err_and(|e| e.contains("did not sign")));

        // longer than the CA lasts, or from before it began
        let long = leaf(&good, &spki, now, 1_900_000_001).expect("a leaf");
        let why = good.check_leaf(&long, &spki, now);
        assert!(why.is_err_and(|e| e.contains("outside the dates")));
        let early = leaf(&good, &spki, 1_799_999_999, now).expect("a leaf");
        let why = good.check_leaf(&early, &spki, now);
        assert!(why.is_err_and(|e| e.contains("outside the dates")));

        // not a certificate at all
        assert!(good.check_leaf(b"nonsense", &spki, now).is_err());
    }
}
