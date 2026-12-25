//! Certificate revocation lists (RFC 5280, section 5): making one, signed by the CA that signs the
//! leaf certificates, and reading and checking one. A CRL lists the serial numbers its CA no longer
//! stands behind, the time it was made, the time the next one is due, and a number that goes up
//! every time one is made, so a service can refuse an older list than the one it has.
//!
//! Layout, as `openssl crl` and nginx read it: version 2, the issuer's name, UTCTime through 2049,
//! the entries (left out when there are none), and the extensions AuthorityKeyIdentifier (when the
//! issuer has a SubjectKeyIdentifier) and CRLNumber. No reason codes.

use x509_cert::crl::CertificateList;
use x509_cert::der::Decode;

use crate::der::{self, Reader};
use crate::issue::{IssueError, Issuer, extension, finish, time};
use crate::pem;
use crate::x509::{Cert, name_oneline, secs};

/// One revoked certificate: its serial (big endian bytes) and when it was revoked, Unix seconds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevokedSpec {
    pub serial: Vec<u8>,
    pub at: i64,
}

/// What a CRL says. Times are Unix seconds.
#[derive(Debug, Clone)]
pub struct CrlSpec {
    pub number: u64,
    pub this_update: i64,
    pub next_update: i64,
    pub revoked: Vec<RevokedSpec>,
}

/// The label of a CRL's PEM block.
pub const PEM_LABEL: &str = "X509 CRL";

/// Make a CRL signed by `issuer`. Returns the CRL DER. Entries are written sorted by serial, so
/// the same entries always make the same bytes (apart from the signature of an ECDSA key).
pub fn issue_crl(issuer: &Issuer, spec: &CrlSpec) -> Result<Vec<u8>, IssueError> {
    let mut entries: Vec<&RevokedSpec> = spec.revoked.iter().collect();
    entries.sort_by(|a, b| a.serial.cmp(&b.serial));
    entries.dedup_by(|a, b| a.serial == b.serial);
    let items: Vec<Vec<u8>> = entries
        .iter()
        .map(|r| der::seq(&[&der::uint(&r.serial), &time(r.at)]))
        .collect();
    let item_refs: Vec<&[u8]> = items.iter().map(Vec::as_slice).collect();

    let mut exts = Vec::new();
    if let Some(aki) = &issuer.ski {
        exts.push(extension(
            "2.5.29.35",
            false,
            &der::seq(&[&der::tlv(0x80, aki)]),
        ));
    }
    exts.push(extension("2.5.29.20", false, &der::small_uint(spec.number)));
    let ext_refs: Vec<&[u8]> = exts.iter().map(Vec::as_slice).collect();

    let version = der::small_uint(1);
    let alg = issuer.key.signature_algorithm();
    let this_update = time(spec.this_update);
    let next_update = time(spec.next_update);
    let list = der::seq(&item_refs);
    let ext_block = der::explicit(0, &der::seq(&ext_refs));
    let mut parts: Vec<&[u8]> = vec![&version, &alg, &issuer.subject, &this_update, &next_update];
    if !items.is_empty() {
        parts.push(&list);
    }
    parts.push(&ext_block);
    finish(&der::seq(&parts), &issuer.key)
}

/// CRL DER as PEM.
pub fn crl_pem(der_bytes: &[u8]) -> String {
    pem::encode(PEM_LABEL, der_bytes)
}

/// One parsed CRL and its DER bytes.
#[derive(Debug, Clone)]
pub struct Crl {
    der: Vec<u8>,
    list: CertificateList,
}

impl Crl {
    pub fn from_der(der: Vec<u8>) -> Option<Self> {
        let list = CertificateList::from_der(&der).ok()?;
        Some(Self { der, list })
    }

    /// The first CRL of a PEM text.
    pub fn first_pem(text: &str) -> Option<Self> {
        pem::parse(text)
            .into_iter()
            .find(|b| b.label == PEM_LABEL)
            .and_then(|b| Self::from_der(b.der))
    }

    /// The first CRL of a PEM file.
    pub fn load(path: &std::path::Path) -> Option<Self> {
        let bytes = std::fs::read(path).ok()?;
        Self::first_pem(&String::from_utf8_lossy(&bytes))
    }

    pub fn der(&self) -> &[u8] {
        &self.der
    }

    pub fn to_pem(&self) -> String {
        crl_pem(&self.der)
    }

    /// The issuer's name, as `openssl crl -issuer` prints it.
    pub fn issuer(&self) -> String {
        name_oneline(&self.list.tbs_cert_list.issuer)
    }

    pub fn this_update(&self) -> i64 {
        secs(self.list.tbs_cert_list.this_update.to_unix_duration())
    }

    pub fn next_update(&self) -> Option<i64> {
        self.list
            .tbs_cert_list
            .next_update
            .map(|t| secs(t.to_unix_duration()))
    }

    /// The CRL number: None if the extension is missing, or too large for a counter.
    pub fn number(&self) -> Option<u64> {
        let exts = self.list.tbs_cert_list.crl_extensions.as_ref()?;
        let ext = exts.iter().find(|e| e.extn_id.to_string() == "2.5.29.20")?;
        let be = Reader::new(ext.extn_value.as_bytes())?.uint()?;
        let be: Vec<u8> = be.iter().copied().skip_while(|b| *b == 0).collect();
        if be.len() > 8 {
            return None;
        }
        Some(be.iter().fold(0u64, |n, b| (n << 8) | u64::from(*b)))
    }

    /// The revoked entries: serial as upper case hex without leading zeros (how `serial_hex`
    /// writes a certificate's), and the revocation time.
    pub fn revoked(&self) -> Vec<(String, i64)> {
        self.list
            .tbs_cert_list
            .revoked_certificates
            .as_ref()
            .map(|v| {
                v.iter()
                    .map(|r| {
                        let hex: String = r
                            .serial_number
                            .as_bytes()
                            .iter()
                            .skip_while(|b| **b == 0)
                            .map(|b| format!("{b:02X}"))
                            .collect();
                        let hex = if hex.is_empty() { "00".into() } else { hex };
                        (hex, secs(r.revocation_date.to_unix_duration()))
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Was this CRL made by `issuer`: its name is the CRL's issuer, and its key made the signature?
    pub fn signed_by(&self, issuer: &Cert) -> bool {
        self.list.tbs_cert_list.issuer == *issuer.subject_name()
            && issuer.verifies_signed(&self.der)
    }
}

/// A serial as the registry and `ca cert show` write it (hex, either case) to big endian bytes.
pub fn serial_from_hex(hex: &str) -> Option<Vec<u8>> {
    let hex = hex.trim();
    if hex.is_empty() || hex.len() > 40 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let padded = if hex.len() % 2 == 1 {
        format!("0{hex}")
    } else {
        hex.to_owned()
    };
    (0..padded.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(padded.get(i..i + 2)?, 16).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::issue::{CaSpec, issue_ca};
    use crate::keys::{KeyType, PrivateKey};

    fn ca(kt: KeyType) -> (Issuer, Cert) {
        let key = PrivateKey::generate(kt).unwrap();
        let spec = CaSpec {
            organization: "Test".into(),
            common_name: "Test CA".into(),
            path_len: 0,
            not_before: 1_700_000_000,
            not_after: 1_900_000_000,
            serial: None,
        };
        let der = issue_ca(None, &key, &spec).unwrap();
        let pem = crate::issue::cert_pem(&der);
        let issuer = Issuer::new(&pem, key).unwrap();
        (issuer, Cert::first_pem(&pem).unwrap())
    }

    fn spec(number: u64, revoked: Vec<RevokedSpec>) -> CrlSpec {
        CrlSpec {
            number,
            this_update: 1_800_000_000,
            next_update: 1_800_000_000 + 14 * 86_400,
            revoked,
        }
    }

    #[test]
    fn a_crl_reads_back_as_it_was_made_and_checks_against_its_issuer() {
        for kt in [KeyType::EcP256, KeyType::EcP384, KeyType::Ed25519] {
            let (issuer, cert) = ca(kt);
            let r = vec![
                RevokedSpec {
                    serial: vec![0x80, 0x01],
                    at: 1_799_999_000,
                },
                RevokedSpec {
                    serial: vec![0x00, 0x00, 0x07],
                    at: 1_799_999_500,
                },
            ];
            let der = issue_crl(&issuer, &spec(42, r)).unwrap();
            let crl = Crl::from_der(der).unwrap();
            assert_eq!(crl.number(), Some(42));
            assert_eq!(crl.this_update(), 1_800_000_000);
            assert_eq!(crl.next_update(), Some(1_800_000_000 + 14 * 86_400));
            assert_eq!(crl.issuer(), "O=Test, CN=Test CA");
            // sorted by serial; a serial reads back without leading zeros
            assert_eq!(
                crl.revoked(),
                vec![
                    ("07".to_owned(), 1_799_999_500),
                    ("8001".to_owned(), 1_799_999_000)
                ]
            );
            assert!(crl.signed_by(&cert));
            // what openssl reads
            assert!(crl.to_pem().starts_with("-----BEGIN X509 CRL-----\n"));
            assert_eq!(Crl::first_pem(&crl.to_pem()).unwrap().number(), Some(42));
        }
    }

    #[test]
    fn an_empty_list_has_no_entries_and_a_tampered_or_foreign_one_does_not_check() {
        let (issuer, cert) = ca(KeyType::EcP256);
        let (_, other) = ca(KeyType::EcP256);
        let der = issue_crl(&issuer, &spec(1, vec![])).unwrap();
        let crl = Crl::from_der(der.clone()).unwrap();
        assert!(crl.revoked().is_empty());
        assert!(crl.signed_by(&cert));
        // another CA with the very same name does not make it check
        assert!(!crl.signed_by(&other));
        // a flipped byte in what was signed
        let mut bad = der;
        let i = bad.len() / 2;
        bad[i] ^= 1;
        assert!(Crl::from_der(bad).is_none_or(|c| !c.signed_by(&cert)));
    }

    #[test]
    fn the_same_serial_listed_twice_is_listed_once() {
        let (issuer, _) = ca(KeyType::EcP256);
        let e = RevokedSpec {
            serial: vec![5],
            at: 1_799_999_000,
        };
        let der = issue_crl(&issuer, &spec(1, vec![e.clone(), e])).unwrap();
        assert_eq!(Crl::from_der(der).unwrap().revoked().len(), 1);
    }

    #[test]
    fn serials_come_from_hex() {
        assert_eq!(serial_from_hex("66C5EA"), Some(vec![0x66, 0xc5, 0xea]));
        assert_eq!(serial_from_hex("abc"), Some(vec![0x0a, 0xbc]));
        assert_eq!(serial_from_hex(""), None);
        assert_eq!(serial_from_hex("xyz"), None);
        assert_eq!(serial_from_hex(&"ab".repeat(21)), None);
    }
}
