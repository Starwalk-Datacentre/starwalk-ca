//! Issuing certificates with the exact layout step (Go's crypto/x509) gives
//! them, so 2.0 certs are interchangeable with 1.2.2 ones (docs/rust/contract.md,
//! "Certificate shape"):
//!
//! - leaf: KeyUsage (critical: digitalSignature, plus keyEncipherment for RSA
//!   keys), ExtKeyUsage, BasicConstraints CA:FALSE (critical), SubjectKeyId,
//!   AuthorityKeyId, SubjectAltName (DNS names, then IP addresses);
//! - CA: KeyUsage (critical: keyCertSign, cRLSign), BasicConstraints CA:TRUE with
//!   a path length (critical), SubjectKeyId, and AuthorityKeyId below the root;
//! - names as PrintableString where possible, else UTF8String; UTCTime before
//!   2050; 128-bit random serials; the signature hash follows the issuer's key.

use std::net::IpAddr;

use aws_lc_rs::digest;

use crate::der::{self, Reader, tag};
use crate::keys::{KeyType, PrivateKey};
use crate::pem;

/// Why a certificate was not issued.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IssueError {
    Issuer(&'static str),
    Name(String),
    Crypto,
}

impl std::fmt::Display for IssueError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Issuer(w) => write!(f, "signing certificate: {w}"),
            Self::Name(n) => write!(f, "{n}"),
            Self::Crypto => write!(f, "signing failed"),
        }
    }
}

/// A CA that signs: its certificate and its decrypted key.
#[derive(Debug)]
pub struct Issuer {
    pub cert_der: Vec<u8>,
    pub(crate) subject: Vec<u8>,
    pub(crate) ski: Option<Vec<u8>>,
    pub(crate) key: PrivateKey,
}

/// What this module needs from a CA certificate.
struct CertParts {
    subject: Vec<u8>,
    spki: Vec<u8>,
    ski: Option<Vec<u8>>,
}

/// The subject, SPKI and SubjectKeyId of a certificate.
fn cert_parts(cert: &[u8]) -> Option<CertParts> {
    let mut c = Reader::new(cert)?.sequence()?;
    let mut tbs = c.sequence()?;
    tbs.optional(0xa0);
    tbs.uint()?;
    tbs.expect(tag::SEQUENCE)?; // signature algorithm
    tbs.expect(tag::SEQUENCE)?; // issuer
    tbs.expect(tag::SEQUENCE)?; // validity
    let subject = tbs.expect(tag::SEQUENCE)?.raw.to_vec();
    let spki = tbs.expect(tag::SEQUENCE)?.raw.to_vec();
    tbs.optional(0x81);
    tbs.optional(0x82);
    let mut ski = None;
    if let Some(exts) = tbs.optional(0xa3) {
        let mut list = Reader::new(exts.value)?.sequence()?;
        while !list.is_empty() {
            let mut e = list.sequence()?;
            let oid = e.oid()?;
            e.optional(tag::BOOLEAN);
            let val = e.octets()?;
            if oid == "2.5.29.14" {
                ski = Some(Reader::new(val)?.octets()?.to_vec());
            }
        }
    }
    Some(CertParts { subject, spki, ski })
}

impl Issuer {
    /// The signing CA: the first certificate of `cert_pem` and its key, which
    /// must belong to it.
    pub fn new(cert_pem: &str, key: PrivateKey) -> Result<Self, IssueError> {
        let cert_der = pem::parse(cert_pem)
            .into_iter()
            .find(|b| b.label == "CERTIFICATE")
            .map(|b| b.der)
            .ok_or(IssueError::Issuer("no certificate"))?;
        let CertParts { subject, spki, ski } =
            cert_parts(&cert_der).ok_or(IssueError::Issuer("unreadable"))?;
        if spki != key.spki_der() {
            return Err(IssueError::Issuer("the key does not belong to it"));
        }
        Ok(Self {
            cert_der,
            subject,
            ski,
            key,
        })
    }

    pub fn key(&self) -> &PrivateKey {
        &self.key
    }
}

/// Which TLS roles a leaf may take.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Eku {
    Server,
    Client,
    Both,
}

impl Eku {
    pub fn from_profile(s: &str) -> Option<Self> {
        Some(match s {
            "server" => Self::Server,
            "client" => Self::Client,
            "both" => Self::Both,
            _ => return None,
        })
    }
}

/// What a leaf certificate says. Times are Unix seconds.
#[derive(Debug, Clone)]
pub struct LeafSpec {
    pub cn: String,
    pub sans: Vec<String>,
    pub eku: Eku,
    pub not_before: i64,
    pub not_after: i64,
    /// a fixed serial (tests); random otherwise
    pub serial: Option<Vec<u8>>,
}

/// The subject of a CA certificate.
#[derive(Debug, Clone)]
pub struct CaSpec {
    pub organization: String,
    pub common_name: String,
    pub path_len: u8,
    pub not_before: i64,
    pub not_after: i64,
    pub serial: Option<Vec<u8>>,
}

/// Go's asn1 PrintableString alphabet (with `*`, as Go marshals it).
fn printable(s: &str) -> bool {
    s.chars()
        .all(|c| c.is_ascii_alphanumeric() || " '()+,-./:=?*".contains(c))
}

fn dir_string(s: &str) -> Vec<u8> {
    if printable(s) {
        der::tlv(tag::PRINTABLE_STRING, s.as_bytes())
    } else {
        der::tlv(tag::UTF8_STRING, s.as_bytes())
    }
}

/// A Name of single-attribute RDNs, in Go's order (O before CN).
fn name(attrs: &[(&str, &str)]) -> Vec<u8> {
    let rdns: Vec<Vec<u8>> = attrs
        .iter()
        .filter(|(_, v)| !v.is_empty())
        .map(|(oid, v)| der::tlv(tag::SET, &der::seq(&[&der::oid(oid), &dir_string(v)])))
        .collect();
    let refs: Vec<&[u8]> = rdns.iter().map(Vec::as_slice).collect();
    der::seq(&refs)
}

/// UTCTime through 2049, GeneralizedTime after (RFC 5280, as Go does).
pub(crate) fn time(t: i64) -> Vec<u8> {
    let u = ca_core::time::Utc::from_unix(t);
    if (1950..2050).contains(&u.year) {
        let s = format!(
            "{:02}{:02}{:02}{:02}{:02}{:02}Z",
            u.year % 100,
            u.month,
            u.day,
            u.hour,
            u.minute,
            u.second
        );
        der::tlv(tag::UTC_TIME, s.as_bytes())
    } else {
        let s = format!(
            "{:04}{:02}{:02}{:02}{:02}{:02}Z",
            u.year, u.month, u.day, u.hour, u.minute, u.second
        );
        der::tlv(tag::GENERALIZED_TIME, s.as_bytes())
    }
}

fn serial(fixed: Option<&Vec<u8>>) -> Result<Vec<u8>, IssueError> {
    if let Some(s) = fixed {
        return Ok(der::uint(s));
    }
    let mut b = [0u8; 16];
    aws_lc_rs::rand::fill(&mut b).map_err(|_| IssueError::Crypto)?;
    Ok(der::uint(&b))
}

pub(crate) fn extension(oid: &str, critical: bool, value: &[u8]) -> Vec<u8> {
    if critical {
        der::seq(&[&der::oid(oid), &der::boolean(true), &der::octets(value)])
    } else {
        der::seq(&[&der::oid(oid), &der::octets(value)])
    }
}

/// SubjectKeyId: SHA-1 of the public key bits (RFC 5280 method 1, as step does).
fn ski_of(spki: &[u8]) -> Option<Vec<u8>> {
    let mut r = Reader::new(spki)?.sequence()?;
    r.sequence()?;
    let bits = r.bit_string()?;
    Some(
        digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, bits)
            .as_ref()
            .to_vec(),
    )
}

/// The registry's SANs, split as the Bash version does: IP addresses are the
/// names of digits and dots, or with a colon.
fn san_value(sans: &[String]) -> Result<Option<Vec<u8>>, IssueError> {
    let is_ip = |s: &str| {
        (!s.is_empty() && s.chars().all(|c| c.is_ascii_digit() || c == '.')) || s.contains(':')
    };
    let mut parts: Vec<Vec<u8>> = Vec::new();
    for s in sans.iter().filter(|s| !is_ip(s)) {
        if !s.is_ascii() || s.is_empty() {
            return Err(IssueError::Name(format!("'{s}' is not a DNS name")));
        }
        parts.push(der::tlv(0x82, s.as_bytes()));
    }
    for s in sans.iter().filter(|s| is_ip(s)) {
        let ip: IpAddr = s
            .parse()
            .map_err(|_| IssueError::Name(format!("'{s}' is not an IP address")))?;
        let bytes = match ip {
            IpAddr::V4(v4) => v4.octets().to_vec(),
            IpAddr::V6(v6) => v6
                .to_ipv4_mapped()
                .map_or_else(|| v6.octets().to_vec(), |v4| v4.octets().to_vec()),
        };
        parts.push(der::tlv(0x87, &bytes));
    }
    if parts.is_empty() {
        return Ok(None);
    }
    let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
    Ok(Some(der::seq(&refs)))
}

/// Sign a TBSCertificate: Certificate DER.
pub(crate) fn finish(tbs: &[u8], key: &PrivateKey) -> Result<Vec<u8>, IssueError> {
    let sig = key.sign(tbs).map_err(|_| IssueError::Crypto)?;
    Ok(der::seq(&[
        tbs,
        &key.signature_algorithm(),
        &der::bit_string(&sig),
    ]))
}

#[allow(clippy::too_many_arguments)]
fn tbs(
    serial: &[u8],
    key: &PrivateKey,
    issuer: &[u8],
    not_before: i64,
    not_after: i64,
    subject: &[u8],
    spki: &[u8],
    exts: &[Vec<u8>],
) -> Vec<u8> {
    let refs: Vec<&[u8]> = exts.iter().map(Vec::as_slice).collect();
    der::seq(&[
        &der::explicit(0, &der::small_uint(2)),
        serial,
        &key.signature_algorithm(),
        issuer,
        &der::seq(&[&time(not_before), &time(not_after)]),
        subject,
        spki,
        &der::explicit(3, &der::seq(&refs)),
    ])
}

/// Issue a leaf certificate for a public key (from a verified CSR, or a key
/// generated here). Returns the certificate DER.
pub fn issue_leaf(
    issuer: &Issuer,
    spki: &[u8],
    key_type: KeyType,
    spec: &LeafSpec,
) -> Result<Vec<u8>, IssueError> {
    let ku: &[u8] = if key_type.is_rsa() { &[0xa0] } else { &[0x80] };
    let eku_oids: Vec<Vec<u8>> = match spec.eku {
        Eku::Server => vec![der::oid("1.3.6.1.5.5.7.3.1")],
        Eku::Client => vec![der::oid("1.3.6.1.5.5.7.3.2")],
        Eku::Both => vec![der::oid("1.3.6.1.5.5.7.3.1"), der::oid("1.3.6.1.5.5.7.3.2")],
    };
    let eku_refs: Vec<&[u8]> = eku_oids.iter().map(Vec::as_slice).collect();
    let mut exts = vec![
        extension("2.5.29.15", true, &der::named_bits(ku)),
        extension("2.5.29.37", false, &der::seq(&eku_refs)),
        extension("2.5.29.19", true, &der::seq(&[])),
    ];
    let ski = ski_of(spki).ok_or(IssueError::Name("public key".into()))?;
    exts.push(extension("2.5.29.14", false, &der::octets(&ski)));
    if let Some(aki) = &issuer.ski {
        exts.push(extension(
            "2.5.29.35",
            false,
            &der::seq(&[&der::tlv(0x80, aki)]),
        ));
    }
    if let Some(san) = san_value(&spec.sans)? {
        exts.push(extension("2.5.29.17", false, &san));
    }
    let subject = name(&[("2.5.4.3", &spec.cn)]);
    let t = tbs(
        &serial(spec.serial.as_ref())?,
        &issuer.key,
        &issuer.subject,
        spec.not_before,
        spec.not_after,
        &subject,
        spki,
        &exts,
    );
    finish(&t, &issuer.key)
}

/// Issue a CA certificate: self-signed with `key` when `issuer` is None (the
/// root), else signed by `issuer` (the intermediate).
pub fn issue_ca(
    issuer: Option<&Issuer>,
    key: &PrivateKey,
    spec: &CaSpec,
) -> Result<Vec<u8>, IssueError> {
    let spki = key.spki_der();
    let subject = name(&[
        ("2.5.4.10", &spec.organization),
        ("2.5.4.3", &spec.common_name),
    ]);
    let ski = ski_of(&spki).ok_or(IssueError::Crypto)?;
    let mut exts = vec![
        extension("2.5.29.15", true, &der::named_bits(&[0x06])),
        extension(
            "2.5.29.19",
            true,
            &der::seq(&[
                &der::boolean(true),
                &der::small_uint(u64::from(spec.path_len)),
            ]),
        ),
        extension("2.5.29.14", false, &der::octets(&ski)),
    ];
    let (signer, issuer_name) = match issuer {
        Some(i) => {
            if let Some(aki) = &i.ski {
                exts.push(extension(
                    "2.5.29.35",
                    false,
                    &der::seq(&[&der::tlv(0x80, aki)]),
                ));
            }
            (&i.key, i.subject.clone())
        }
        None => (key, subject.clone()),
    };
    let t = tbs(
        &serial(spec.serial.as_ref())?,
        signer,
        &issuer_name,
        spec.not_before,
        spec.not_after,
        &subject,
        &spki,
        &exts,
    );
    finish(&t, signer)
}

/// Certificate DER as PEM.
pub fn cert_pem(der_bytes: &[u8]) -> String {
    pem::encode("CERTIFICATE", der_bytes)
}

#[cfg(test)]
#[expect(clippy::disallowed_methods, reason = "tests sign for themselves")]
mod tests {
    use super::*;

    #[test]
    fn names_and_times_like_go() {
        assert_eq!(
            dir_string("Golden CA").first(),
            Some(&tag::PRINTABLE_STRING)
        );
        assert_eq!(
            dir_string("*.example.com").first(),
            Some(&tag::PRINTABLE_STRING)
        );
        assert_eq!(dir_string("app_web").first(), Some(&tag::UTF8_STRING));
        assert_eq!(time(2_112_324_125).first(), Some(&tag::UTC_TIME));
        assert_eq!(time(2_600_000_000).first(), Some(&tag::GENERALIZED_TIME));
        let san = san_value(&["api.test".into(), "10.0.0.1".into(), "fd00::1".into()])
            .ok()
            .flatten();
        assert!(san.is_some_and(
            |s| s.windows(2).any(|w| w == [0x87, 4]) && s.windows(2).any(|w| w == [0x87, 16])
        ));
        assert!(san_value(&["1.2.3".into()]).is_err());
    }

    #[test]
    fn a_chain_signs_and_parses() {
        let (Ok(root_key), Ok(int_key), Ok(leaf_key)) = (
            PrivateKey::generate(KeyType::EcP256),
            PrivateKey::generate(KeyType::EcP256),
            PrivateKey::generate(KeyType::Ed25519),
        ) else {
            return;
        };
        let spec = CaSpec {
            organization: "T".into(),
            common_name: "T Root CA".into(),
            path_len: 1,
            not_before: 1_800_000_000,
            not_after: 2_100_000_000,
            serial: None,
        };
        let root = issue_ca(None, &root_key, &spec).unwrap_or_default();
        let root_issuer = Issuer::new(&cert_pem(&root), root_key);
        assert!(root_issuer.is_ok());
        let Ok(root_issuer) = root_issuer else { return };
        let int = issue_ca(
            Some(&root_issuer),
            &int_key,
            &CaSpec {
                path_len: 0,
                common_name: "T Intermediate CA".into(),
                ..spec
            },
        )
        .unwrap_or_default();
        let Ok(int_issuer) = Issuer::new(&cert_pem(&int), int_key) else {
            return;
        };
        let leaf = issue_leaf(
            &int_issuer,
            &leaf_key.spki_der(),
            KeyType::Ed25519,
            &LeafSpec {
                cn: "x.test".into(),
                sans: vec!["x.test".into()],
                eku: Eku::Both,
                not_before: 1_800_000_000,
                not_after: 1_800_604_800,
                serial: None,
            },
        )
        .unwrap_or_default();
        let parsed = Cert::from_der(leaf.clone());
        assert!(parsed.as_ref().is_some_and(
            |c| c.subject() == "CN=x.test" && c.issuer() == "O=T, CN=T Intermediate CA"
        ));
        assert!(parsed.is_some_and(|c| !c.is_ca() && c.san_eku_lines().len() == 4));

        // openssl verify -CAfile
        use crate::x509::{Cert, verify_chain};
        let c = |d: &[u8]| Cert::from_der(d.to_vec());
        let (Some(rc), Some(ic), Some(lc)) = (c(&root), c(&int), c(&leaf)) else {
            panic!("certs do not parse");
        };
        let t = 1_800_000_100;
        assert_eq!(verify_chain(&ic, std::slice::from_ref(&rc), t), Ok(()));
        let both = [rc.clone(), ic.clone()];
        assert_eq!(verify_chain(&lc, &both, t), Ok(()));
        assert_eq!(verify_chain(&rc, std::slice::from_ref(&rc), t), Ok(()));
        assert!(
            verify_chain(&lc, std::slice::from_ref(&rc), t).is_err(),
            "no intermediate"
        );
        assert!(
            verify_chain(&ic, std::slice::from_ref(&ic), t).is_err(),
            "not a trust anchor"
        );
        assert!(
            verify_chain(&ic, std::slice::from_ref(&rc), 1_700_000_000).is_err(),
            "not yet valid"
        );
        assert!(verify_chain(&lc, &both, 1_900_000_000).is_err(), "expired");
        // a CA under the pathlen-0 intermediate may not issue
        let Ok(sub_key) = PrivateKey::generate(KeyType::EcP256) else {
            return;
        };
        let sub = issue_ca(
            Some(&int_issuer),
            &sub_key,
            &CaSpec {
                organization: "T".into(),
                common_name: "T Sub CA".into(),
                path_len: 0,
                not_before: 1_800_000_000,
                not_after: 2_100_000_000,
                serial: None,
            },
        )
        .unwrap_or_default();
        let Ok(sub_issuer) = Issuer::new(&cert_pem(&sub), sub_key) else {
            return;
        };
        let leaf2 = issue_leaf(
            &sub_issuer,
            &leaf_key.spki_der(),
            KeyType::Ed25519,
            &LeafSpec {
                cn: "y.test".into(),
                sans: vec![],
                eku: Eku::Server,
                not_before: 1_800_000_000,
                not_after: 1_800_604_800,
                serial: None,
            },
        )
        .unwrap_or_default();
        let (Some(sc), Some(l2)) = (c(&sub), c(&leaf2)) else {
            panic!("certs do not parse")
        };
        let all = [rc, ic, sc];
        assert_eq!(
            verify_chain(&l2, &all, t),
            Err("path length constraint exceeded")
        );
        // a tampered signature
        let mut bad = leaf.clone();
        if let Some(b) = bad.last_mut() {
            *b ^= 1;
        }
        let Some(badc) = c(&bad) else { return };
        assert!(verify_chain(&badc, &both, t).is_err(), "tampered");
    }
}
