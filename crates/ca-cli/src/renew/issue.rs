//! Signing one certificate, and nothing else: an order and a public key go in, a certificate that
//! the ledger has a line for comes out. Nothing here knows a node, SSH, a settings file or the
//! screen, and this is the only place in `ca` that signs a certificate for a server (clippy.toml
//! refuses a second one). Where the order comes from and where the certificate goes is up to the
//! caller.

use ca_core::json::json;
use ca_core::out::Out;
use ca_core::paths::Paths;
use ca_core::time::{Utc, now};
use ca_pki::issue::LeafSpec;
use ca_pki::keys::KeyType;
use ca_pki::ledger::{Known, Writer};
use ca_pki::x509::Cert;

use super::signer::Signer;

/// What the certificate shall say, and for whom it is: the caller has checked it.
pub(crate) struct Order<'a> {
    pub id: &'a str,
    pub node: &'a str,
    pub service: &'a str,
    pub profile: &'a str,
    pub spec: LeafSpec,
}

/// The ledger, opened anew for each certificate, so its lock is held for one line only.
pub(crate) struct Book<'a> {
    pub paths: &'a Paths,
    pub out: &'a Out,
    pub epoch: u64,
    pub known: &'a Known,
}

/// A signed certificate. Only [`issue`] makes one, so there is none without a line in the ledger.
pub(crate) struct Issued {
    der: Vec<u8>,
    cert: Cert,
}

impl Issued {
    pub(crate) fn der(&self) -> &[u8] {
        &self.der
    }

    pub(crate) fn cert(&self) -> &Cert {
        &self.cert
    }
}

/// Why there is no certificate. The reason is plain; what is said around it is the caller's.
#[derive(Debug)]
pub(crate) enum Refused {
    /// it could not be signed
    Signing(String),
    /// it was signed, and does not hold against the CA
    Check(String),
    /// it is good, and the ledger could not record it
    Record(String),
}

impl Refused {
    /// The word for `failed_step` in state.json (docs/architecture.md).
    pub(crate) fn step(&self) -> &'static str {
        match self {
            Self::Signing(_) | Self::Check(_) => "sign",
            Self::Record(_) => "record",
        }
    }
}

/// Sign `order` for the public key `spki` with the CA in `signer`, hold the certificate against
/// that CA, and write it down. An error means that nothing may be written or sent.
pub(crate) fn issue(
    signer: &Signer,
    order: &Order<'_>,
    spki: &[u8],
    key_type: KeyType,
    book: &Book<'_>,
) -> Result<Issued, Refused> {
    #[expect(clippy::disallowed_methods, reason = "the one place that signs")]
    let der = ca_pki::issue::issue_leaf(&signer.issuer, spki, key_type, &order.spec)
        .map_err(|e| Refused::Signing(e.to_string()))?;
    // held against the CA before anything is written or sent
    let cert = signer
        .check_leaf(&der, spki, now())
        .map_err(Refused::Check)?;
    // written down before the certificate is written anywhere or sent: if that fails, nothing is issued
    let record = json!({
        "id": order.id, "serial": cert.serial_hex(), "node": order.node, "service": order.service,
        "profile": order.profile, "cn": order.spec.cn, "sans": order.spec.sans,
        "issuer": signer.fingerprint(),
        "not_before": Utc::from_unix(cert.not_before()).iso(),
        "not_after": Utc::from_unix(cert.not_after()).iso(),
        "sha256": cert.sha256_fingerprint(),
    });
    Writer::open(book.paths, book.out, book.epoch, book.known)
        .and_then(|mut w| w.append("issued", record))
        .map_err(Refused::Record)?;
    Ok(Issued { der, cert })
}
