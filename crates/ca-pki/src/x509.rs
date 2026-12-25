//! Reading certificates, and describing them the way `openssl x509` prints
//! them (the Bash version's `-subject`, `-enddate`, `-fingerprint -sha256`,
//! `-ext subjectAltName,extendedKeyUsage`), so the output stays identical.

use std::fmt::Write as _;
use std::net::{Ipv4Addr, Ipv6Addr};

use ca_core::b64;
use x509_cert::Certificate;
use x509_cert::der::asn1::ObjectIdentifier;
use x509_cert::der::{Decode, Tag, Tagged};
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAltName};
use x509_cert::name::Name;

/// One parsed certificate and its DER bytes.
#[derive(Debug, Clone)]
pub struct Cert {
    der: Vec<u8>,
    cert: Certificate,
}

const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
const END: &str = "-----END CERTIFICATE-----";

/// The DER of every `CERTIFICATE` PEM block in a text, in order (undecodable
/// base64 skipped).
pub fn pem_blocks(text: &str) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find(BEGIN) {
        let after = rest.get(start + BEGIN.len()..).unwrap_or("");
        let Some(end) = after.find(END) else { break };
        if let Some(der) = after.get(..end).and_then(b64::decode) {
            out.push(der);
        }
        rest = after.get(end + END.len()..).unwrap_or("");
    }
    out
}

impl Cert {
    pub fn from_der(der: Vec<u8>) -> Option<Self> {
        let cert = Certificate::from_der(&der).ok()?;
        Some(Self { der, cert })
    }

    /// The first certificate of a PEM text, as `openssl x509 -in` reads it.
    pub fn first_pem(text: &str) -> Option<Self> {
        pem_blocks(text).into_iter().next().and_then(Self::from_der)
    }

    /// The first certificate of a PEM file.
    pub fn load(path: &std::path::Path) -> Option<Self> {
        let bytes = std::fs::read(path).ok()?;
        Self::first_pem(&String::from_utf8_lossy(&bytes))
    }

    /// `openssl x509 -subject` without the `subject=` prefix.
    pub fn subject(&self) -> String {
        name_oneline(self.cert.tbs_certificate().subject())
    }

    pub fn issuer(&self) -> String {
        name_oneline(self.cert.tbs_certificate().issuer())
    }

    /// `-serial`: the serial as upper-case hex bytes (sign padding stripped).
    pub fn serial_hex(&self) -> String {
        let b = self.cert.tbs_certificate().serial_number().as_bytes();
        let b = match b {
            [0, rest @ ..] if !rest.is_empty() => rest,
            _ => b,
        };
        if b.is_empty() {
            return "00".into();
        }
        b.iter().fold(String::new(), |mut s, x| {
            let _ = write!(s, "{x:02X}");
            s
        })
    }

    pub fn not_before(&self) -> i64 {
        secs(
            self.cert
                .tbs_certificate()
                .validity()
                .not_before
                .to_unix_duration(),
        )
    }

    pub fn not_after(&self) -> i64 {
        secs(
            self.cert
                .tbs_certificate()
                .validity()
                .not_after
                .to_unix_duration(),
        )
    }

    /// `-fingerprint -sha256`: upper-case hex pairs joined by colons.
    pub fn sha256_fingerprint(&self) -> String {
        let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &self.der);
        d.as_ref()
            .iter()
            .map(|x| format!("{x:02X}"))
            .collect::<Vec<_>>()
            .join(":")
    }

    /// The pin of this certificate's key: `sha256:` and the lower-case hex of the SHA-256 of its
    /// SubjectPublicKeyInfo. It names the key, not the certificate, so a root re-issued with the
    /// same key and new dates keeps its pin.
    pub fn key_pin(&self) -> Option<String> {
        use std::fmt::Write as _;
        let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &self.spki_der()?);
        let mut pin = String::from("sha256:");
        for b in d.as_ref() {
            let _ = write!(pin, "{b:02x}");
        }
        Some(pin)
    }

    /// Names itself as its issuer, and its own key made the signature.
    pub fn is_self_signed(&self) -> bool {
        self.self_issued() && self.signed_by(self)
    }

    fn extensions(&self) -> &[x509_cert::ext::Extension] {
        self.cert
            .tbs_certificate()
            .extensions()
            .map_or(&[], |e| e.as_slice())
    }

    /// basicConstraints says CA:TRUE.
    pub fn is_ca(&self) -> bool {
        self.extensions().iter().any(|e| {
            e.extn_id == ID_BASIC_CONSTRAINTS
                && BasicConstraints::from_der(e.extn_value.as_bytes()).is_ok_and(|b| b.ca)
        })
    }

    /// May this CA sign a revocation list: keyUsage says cRLSign, or there is no keyUsage. OpenSSL
    /// refuses every certificate checked against a list whose signer may not.
    pub fn may_sign_lists(&self) -> bool {
        self.extensions()
            .iter()
            .find(|e| e.extn_id == ID_KEY_USAGE)
            .is_none_or(|e| KeyUsage::from_der(e.extn_value.as_bytes()).is_ok_and(|k| k.crl_sign()))
    }

    /// The subjectAltName entries as openssl prints them: `DNS:web.example.com`,
    /// `IP Address:10.0.0.1`.
    pub fn san_entries(&self) -> Vec<String> {
        self.extensions()
            .iter()
            .filter(|e| e.extn_id == ID_SAN)
            .filter_map(|e| SubjectAltName::from_der(e.extn_value.as_bytes()).ok())
            .flat_map(|san| san.0.iter().map(general_name).collect::<Vec<_>>())
            .collect()
    }

    /// The extendedKeyUsage purposes as openssl prints them: `TLS Web Server Authentication`.
    pub fn eku_entries(&self) -> Vec<String> {
        self.extensions()
            .iter()
            .filter(|e| e.extn_id == ID_EKU)
            .filter_map(|e| ExtendedKeyUsage::from_der(e.extn_value.as_bytes()).ok())
            .flat_map(|eku| eku.0.iter().map(eku_name).collect::<Vec<_>>())
            .collect()
    }

    /// `-ext subjectAltName,extendedKeyUsage`: the lines openssl prints for
    /// them, in the certificate's order, without indentation.
    pub fn san_eku_lines(&self) -> Vec<String> {
        if self.extensions().is_empty() {
            return vec!["No extensions in certificate".into()];
        }
        let mut out = Vec::new();
        for e in self.extensions() {
            let crit = if e.critical { "critical" } else { "" };
            let raw = e.extn_value.as_bytes();
            if e.extn_id == ID_SAN {
                out.push(format!("X509v3 Subject Alternative Name: {crit}"));
                out.push(match SubjectAltName::from_der(raw) {
                    Ok(san) => san
                        .0
                        .iter()
                        .map(general_name)
                        .collect::<Vec<_>>()
                        .join(", "),
                    Err(_) => hex_dump(raw),
                });
            } else if e.extn_id == ID_EKU {
                out.push(format!("X509v3 Extended Key Usage: {crit}"));
                out.push(match ExtendedKeyUsage::from_der(raw) {
                    Ok(eku) => eku.0.iter().map(eku_name).collect::<Vec<_>>().join(", "),
                    Err(_) => hex_dump(raw),
                });
            }
        }
        out
    }
}

/// The parts of a certificate a signature check needs: the TBSCertificate as
/// signed, the signature algorithm OID and the signature.
fn signed_parts(der_bytes: &[u8]) -> Option<(&[u8], String, &[u8])> {
    use crate::der::{Reader, tag};
    let mut outer = Reader::new(der_bytes)?;
    let mut c = outer.sequence()?;
    outer.end()?;
    let tbs = c.expect(tag::SEQUENCE)?;
    let mut alg = c.sequence()?;
    let oid = alg.oid()?;
    if !alg.is_empty() {
        alg.expect(tag::NULL).filter(|t| t.value.is_empty())?;
    }
    alg.end()?;
    let sig = c.bit_string()?;
    c.end()?;
    Some((tbs.raw, oid, sig))
}

impl Cert {
    /// The certificate's DER.
    pub fn der(&self) -> &[u8] {
        &self.der
    }

    /// Its public key as a SubjectPublicKeyInfo in the form keys are compared in
    /// (`PrivateKey::spki_der`); None for a key type the CA does not use.
    pub fn spki_der(&self) -> Option<Vec<u8>> {
        use x509_cert::der::Encode;
        let spki = self
            .cert
            .tbs_certificate()
            .subject_public_key_info()
            .to_der()
            .ok()?;
        crate::csr::public_key(&spki)
            .ok()
            .map(|(_, canon, _)| canon)
    }

    /// Is this certificate's signature made by `issuer`'s key (and is `issuer`
    /// named as its issuer)?
    pub fn signed_by(&self, issuer: &Cert) -> bool {
        if self.cert.tbs_certificate().issuer() != issuer.cert.tbs_certificate().subject() {
            return false;
        }
        issuer.verifies_signed(&self.der)
    }

    /// The subject name, as the issuer name of what this certificate signs must read.
    pub(crate) fn subject_name(&self) -> &Name {
        self.cert.tbs_certificate().subject()
    }

    /// Is `signed_der` (a certificate or a CRL: the same three part SEQUENCE of what was signed,
    /// the algorithm and the signature) signed with this certificate's key?
    pub(crate) fn verifies_signed(&self, signed_der: &[u8]) -> bool {
        use x509_cert::der::Encode;
        let Ok(spki) = self
            .cert
            .tbs_certificate()
            .subject_public_key_info()
            .to_der()
        else {
            return false;
        };
        let Ok((kt, _, key_bits)) = crate::csr::public_key(&spki) else {
            return false;
        };
        let Some((tbs, oid, sig)) = signed_parts(signed_der) else {
            return false;
        };
        let Some(alg) = crate::csr::verifier(&oid, kt) else {
            return false;
        };
        aws_lc_rs::signature::UnparsedPublicKey::new(alg, &key_bits)
            .verify(tbs, sig)
            .is_ok()
    }

    fn self_issued(&self) -> bool {
        self.cert.tbs_certificate().issuer() == self.cert.tbs_certificate().subject()
    }

    /// basicConstraints pathLenConstraint, if the certificate is a CA with one.
    fn path_len(&self) -> Option<u8> {
        self.extensions().iter().find_map(|e| {
            if e.extn_id != ID_BASIC_CONSTRAINTS {
                return None;
            }
            BasicConstraints::from_der(e.extn_value.as_bytes())
                .ok()
                .and_then(|b| b.path_len_constraint)
        })
    }

    fn valid_at(&self, now: i64) -> bool {
        self.not_before() <= now && now <= self.not_after()
    }
}

/// The pin lines of the self-signed CA certificates among `certs`, one per key, as a node's
/// `root.pin` holds them: `sha256:<hex>  # <subject>`. The subject is only a label for a person:
/// printable ASCII, cut to 80 characters.
pub fn root_pin_lines(certs: &[Cert]) -> Vec<String> {
    let mut seen: Vec<String> = Vec::new();
    let mut lines = Vec::new();
    for c in certs.iter().filter(|c| c.is_ca() && c.is_self_signed()) {
        let Some(pin) = c.key_pin() else { continue };
        if seen.contains(&pin) {
            continue;
        }
        let label: String = c
            .subject()
            .chars()
            .map(|ch| if (' '..='~').contains(&ch) { ch } else { '?' })
            .take(80)
            .collect();
        lines.push(format!("{pin}  # {label}"));
        seen.push(pin);
    }
    lines
}

/// `openssl verify -CAfile <bundle> <cert>`: a path from `cert` through CA
/// certificates of the bundle to a self-issued one in it, every signature
/// verifying, every certificate valid at `now`, every issuer a CA within its
/// path length. Err says why not, in openssl's words.
pub fn verify_chain(cert: &Cert, bundle: &[Cert], now: i64) -> Result<(), &'static str> {
    verify_chain_with(cert, &[], bundle, now)
}

/// `openssl verify -CAfile <trusted> -untrusted <untrusted> <cert>`: as
/// [`verify_chain`], with intermediates also taken from `untrusted` (the node
/// agent's `stage` passes the chain that came with the certificate). The path
/// still has to end at a self-issued certificate of `trusted`.
pub fn verify_chain_with(
    cert: &Cert,
    untrusted: &[Cert],
    trusted: &[Cert],
    now: i64,
) -> Result<(), &'static str> {
    if !cert.valid_at(now) {
        return Err(if cert.not_before() > now {
            "certificate is not yet valid"
        } else {
            "certificate has expired"
        });
    }
    let mut cur = cert;
    // `below`: CAs between the issuer looked for and the target (RFC 5280 path length)
    for below in 0_u32..10 {
        if cur.self_issued() && trusted.iter().any(|b| b.der == cur.der) {
            return Ok(());
        }
        // openssl looks in the trust store first
        let Some(issuer) = trusted
            .iter()
            .chain(untrusted)
            .find(|b| b.der != cur.der && cur.signed_by(b))
        else {
            return Err("unable to get local issuer certificate");
        };
        if !issuer.is_ca() {
            return Err("invalid CA certificate");
        }
        if !issuer.valid_at(now) {
            return Err("issuer certificate has expired or is not yet valid");
        }
        if let Some(pl) = issuer.path_len()
            && below > u32::from(pl)
        {
            return Err("path length constraint exceeded");
        }
        cur = issuer;
    }
    Err("certificate chain too long")
}

pub(crate) fn secs(d: std::time::Duration) -> i64 {
    i64::try_from(d.as_secs()).unwrap_or(i64::MAX)
}

const ID_BASIC_CONSTRAINTS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.19");
const ID_KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.15");
const ID_SAN: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.17");
const ID_EKU: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.37");

fn hex_dump(b: &[u8]) -> String {
    b.iter()
        .map(|x| format!("{x:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// OpenSSL's short name of a name attribute, if it has one.
fn attr_short_name(oid: &str) -> Option<&'static str> {
    Some(match oid {
        "2.5.4.3" => "CN",
        "2.5.4.4" => "SN",
        "2.5.4.5" => "serialNumber",
        "2.5.4.6" => "C",
        "2.5.4.7" => "L",
        "2.5.4.8" => "ST",
        "2.5.4.9" => "street",
        "2.5.4.10" => "O",
        "2.5.4.11" => "OU",
        "2.5.4.12" => "title",
        "2.5.4.13" => "description",
        "2.5.4.15" => "businessCategory",
        "2.5.4.17" => "postalCode",
        "2.5.4.41" => "name",
        "2.5.4.42" => "GN",
        "2.5.4.43" => "initials",
        "2.5.4.44" => "generationQualifier",
        "2.5.4.46" => "dnQualifier",
        "2.5.4.65" => "pseudonym",
        "2.5.4.97" => "organizationIdentifier",
        "1.2.840.113549.1.9.1" => "emailAddress",
        "0.9.2342.19200300.100.1.1" => "UID",
        "0.9.2342.19200300.100.1.25" => "DC",
        "1.3.6.1.4.1.311.60.2.1.3" => "jurisdictionC",
        _ => return None,
    })
}

/// A directory string's text (UTF8, Printable, IA5, Teletex/T61 as Latin-1,
/// BMP, Universal); None for anything else.
fn string_value(tag: Tag, bytes: &[u8]) -> Option<String> {
    match tag {
        Tag::Utf8String | Tag::PrintableString | Tag::Ia5String | Tag::VisibleString => {
            std::str::from_utf8(bytes).ok().map(str::to_owned)
        }
        Tag::TeletexString => Some(bytes.iter().map(|&b| char::from(b)).collect()),
        Tag::BmpString => {
            let units: Vec<u16> = bytes
                .chunks(2)
                .map(|c| {
                    u16::from_be_bytes([
                        c.first().copied().unwrap_or(0),
                        c.get(1).copied().unwrap_or(0),
                    ])
                })
                .collect();
            String::from_utf16(&units).ok()
        }
        _ => None,
    }
}

/// RFC 2253 escaping as OpenSSL's `esc_2253` + `esc_ctrl` do it.
fn escape_2253(v: &str) -> String {
    let n = v.chars().count();
    let mut out = String::new();
    for (i, c) in v.chars().enumerate() {
        let edge = (i == 0 && (c == '#' || c == ' ')) || (i + 1 == n && c == ' ');
        if matches!(c, ',' | '+' | '"' | '\\' | '<' | '>' | ';') || edge {
            out.push('\\');
            out.push(c);
        } else if (c as u32) < 0x20 || c == '\u{7f}' {
            let _ = write!(out, "\\{:02X}", c as u32);
        } else {
            out.push(c);
        }
    }
    out
}

/// A name as OpenSSL 3 prints it by default: `O=Example, CN=Example Root CA`.
pub fn name_oneline(name: &Name) -> String {
    name.iter_rdn()
        .map(|rdn| {
            rdn.iter()
                .map(|atv| {
                    let oid = atv.oid.to_string();
                    let key = attr_short_name(&oid).map_or(oid, str::to_owned);
                    let val = match string_value(atv.value.tag(), atv.value.value()) {
                        Some(s) => escape_2253(&s),
                        None => format!("#{}", hex_lower(atv.value.value())),
                    };
                    format!("{key}={val}")
                })
                .collect::<Vec<_>>()
                .join(" + ")
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn hex_lower(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn general_name(g: &GeneralName) -> String {
    match g {
        GeneralName::DnsName(s) => format!("DNS:{}", s.as_str()),
        GeneralName::Rfc822Name(s) => format!("email:{}", s.as_str()),
        GeneralName::UniformResourceIdentifier(s) => format!("URI:{}", s.as_str()),
        GeneralName::IpAddress(o) => {
            let b = o.as_bytes();
            if let Ok(a) = <[u8; 4]>::try_from(b) {
                format!("IP Address:{}", Ipv4Addr::from(a))
            } else if let Ok(a) = <[u8; 16]>::try_from(b) {
                let groups = Ipv6Addr::from(a).segments();
                format!(
                    "IP Address:{}",
                    groups
                        .iter()
                        .map(|g| format!("{g:X}"))
                        .collect::<Vec<_>>()
                        .join(":")
                )
            } else {
                "IP Address:<invalid>".into()
            }
        }
        GeneralName::DirectoryName(n) => format!("DirName:{}", name_oneline(n)),
        GeneralName::RegisteredId(oid) => format!("Registered ID:{oid}"),
        GeneralName::OtherName(_) => "othername:<unsupported>".into(),
        GeneralName::EdiPartyName(_) => "EdiPartyName:<unsupported>".into(),
    }
}

fn eku_name(oid: &ObjectIdentifier) -> String {
    match oid.to_string().as_str() {
        "1.3.6.1.5.5.7.3.1" => "TLS Web Server Authentication".into(),
        "1.3.6.1.5.5.7.3.2" => "TLS Web Client Authentication".into(),
        "1.3.6.1.5.5.7.3.3" => "Code Signing".into(),
        "1.3.6.1.5.5.7.3.4" => "E-mail Protection".into(),
        "1.3.6.1.5.5.7.3.8" => "Time Stamping".into(),
        "1.3.6.1.5.5.7.3.9" => "OCSP Signing".into(),
        "2.5.29.37.0" => "Any Extended Key Usage".into(),
        other => other.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escaping() {
        assert_eq!(escape_2253("Golden CA"), "Golden CA");
        assert_eq!(escape_2253("a,b+c"), "a\\,b\\+c");
        assert_eq!(escape_2253(" x "), "\\ x\\ ");
        assert_eq!(escape_2253("#1"), "\\#1");
    }

    #[test]
    fn pem_split() {
        let t = format!("junk\n{BEGIN}\nZm9v\n{END}\nmore\n{BEGIN}\nYmFy\n{END}\n");
        assert_eq!(pem_blocks(&t), vec![b"foo".to_vec(), b"bar".to_vec()]);
    }
}
