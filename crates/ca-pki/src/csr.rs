//! Certificate requests from nodes. A CSR is untrusted input: it is parsed
//! strictly, its own signature must verify, and only its public key is used —
//! subject, SANs, key usage and lifetime come from the registry and the profile.
//! The key must be the type the profile asks for; RSA under 2048 bits and curves
//! other than P-256 and P-384 are refused.

use aws_lc_rs::signature::{self, UnparsedPublicKey, VerificationAlgorithm};

use crate::der::{self, Reader, tag};
use crate::keys::PrivateKey;
use crate::keys::{KeyError, KeyType, OID_EC_PUBLIC_KEY, OID_ED25519, OID_P256, OID_P384, OID_RSA};
use crate::pem;

/// A PKCS#10 request for `key`, subject `CN=<cn>` (UTF8String), no attributes:
/// what `openssl req -new -key <key> -subj /CN=<cn>` makes, for the node
/// agent's `csr`. Signed with SHA-256 (SHA-384 for P-384), PKCS#1 v1.5 for RSA.
pub fn build_pem(key: &PrivateKey, cn: &str) -> Result<String, KeyError> {
    let atv = der::seq(&[
        &der::oid("2.5.4.3"),
        &der::tlv(tag::UTF8_STRING, cn.as_bytes()),
    ]);
    let name = der::seq(&[&der::tlv(tag::SET, &atv)]);
    let attributes = der::tlv(0xa0, &[]);
    let info = der::seq(&[&der::small_uint(0), &name, &key.spki_der(), &attributes]);
    let sig = key.sign(&info)?;
    let req = der::seq(&[&info, &key.signature_algorithm(), &der::bit_string(&sig)]);
    Ok(pem::encode("CERTIFICATE REQUEST", &req))
}

/// A verified request: the requester's public key, canonical.
#[derive(Debug, Clone)]
pub struct Csr {
    /// SubjectPublicKeyInfo as the certificate will carry it
    pub spki: Vec<u8>,
    /// the public key bits (what the subject key identifier hashes)
    pub key_bits: Vec<u8>,
    pub key_type: KeyType,
}

/// Why a CSR was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CsrError {
    Malformed(&'static str),
    Unsupported(String),
    BadSignature,
    WrongKeyType { want: KeyType, got: KeyType },
}

impl std::fmt::Display for CsrError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Malformed(w) => write!(f, "malformed CSR: {w}"),
            Self::Unsupported(w) => write!(f, "CSR not accepted: {w}"),
            Self::BadSignature => write!(f, "CSR signature does not verify"),
            Self::WrongKeyType { want, got } => {
                write!(f, "CSR key is {got:?}, the profile asks for {want:?}")
            }
        }
    }
}

fn malformed(w: &'static str) -> CsrError {
    CsrError::Malformed(w)
}

/// The public key of a SubjectPublicKeyInfo: its type, canonical SPKI and key bits.
pub(crate) fn public_key(spki: &[u8]) -> Result<(KeyType, Vec<u8>, Vec<u8>), CsrError> {
    let mut r = Reader::new(spki)
        .and_then(|mut r| r.sequence())
        .ok_or(malformed("public key"))?;
    let mut alg = r.sequence().ok_or(malformed("public key algorithm"))?;
    let oid = alg.oid().ok_or(malformed("public key algorithm"))?;
    match oid.as_str() {
        OID_EC_PUBLIC_KEY => {
            let curve = alg.oid().ok_or(malformed("EC parameters"))?;
            alg.end().ok_or(malformed("EC parameters"))?;
            let point = r.bit_string().ok_or(malformed("EC point"))?;
            r.end().ok_or(malformed("public key"))?;
            let (kt, len) = match curve.as_str() {
                OID_P256 => (KeyType::EcP256, 65),
                OID_P384 => (KeyType::EcP384, 97),
                other => return Err(CsrError::Unsupported(format!("EC curve {other}"))),
            };
            if point.len() != len || point.first() != Some(&4) {
                return Err(CsrError::Unsupported(
                    "EC point must be uncompressed".into(),
                ));
            }
            let canon = der::seq(&[
                &der::seq(&[&der::oid(OID_EC_PUBLIC_KEY), &der::oid(&curve)]),
                &der::bit_string(point),
            ]);
            Ok((kt, canon, point.to_vec()))
        }
        OID_ED25519 => {
            alg.end().ok_or(malformed("Ed25519 parameters"))?;
            let key = r.bit_string().ok_or(malformed("Ed25519 key"))?;
            r.end().ok_or(malformed("public key"))?;
            if key.len() != 32 {
                return Err(malformed("Ed25519 key length"));
            }
            Ok((
                KeyType::Ed25519,
                der::seq(&[&der::seq(&[&der::oid(OID_ED25519)]), &der::bit_string(key)]),
                key.to_vec(),
            ))
        }
        OID_RSA => {
            // parameters: NULL (or absent)
            if !alg.is_empty() {
                alg.expect(tag::NULL)
                    .filter(|t| t.value.is_empty())
                    .ok_or(malformed("RSA parameters"))?;
            }
            alg.end().ok_or(malformed("RSA parameters"))?;
            let bits = r.bit_string().ok_or(malformed("RSA key"))?;
            r.end().ok_or(malformed("public key"))?;
            let mut k = Reader::new(bits)
                .and_then(|mut r| r.sequence())
                .ok_or(malformed("RSA key"))?;
            let n = k.uint().ok_or(malformed("RSA modulus"))?;
            let e = k.uint().ok_or(malformed("RSA exponent"))?;
            k.end().ok_or(malformed("RSA key"))?;
            let n_bits = n.len() * 8 - n.first().map_or(8, |b| b.leading_zeros() as usize);
            if n_bits < 2048 {
                return Err(CsrError::Unsupported(format!(
                    "RSA key of {n_bits} bits (2048 is the minimum)"
                )));
            }
            if n_bits > 8192 {
                return Err(CsrError::Unsupported(format!(
                    "RSA key of {n_bits} bits (8192 is the maximum)"
                )));
            }
            if e.len() > 4 || e.last().is_none_or(|b| b & 1 == 0) || e == [1] {
                return Err(CsrError::Unsupported("RSA exponent".into()));
            }
            let pkcs1 = der::seq(&[&der::uint(n), &der::uint(e)]);
            let canon = der::seq(&[
                &der::seq(&[&der::oid(OID_RSA), &der::null()]),
                &der::bit_string(&pkcs1),
            ]);
            Ok((
                KeyType::Rsa(u32::try_from(n_bits).unwrap_or(0)),
                canon,
                pkcs1,
            ))
        }
        other => Err(CsrError::Unsupported(format!(
            "public key algorithm {other}"
        ))),
    }
}

/// The verification algorithm for a signature algorithm OID and key type.
pub(crate) fn verifier(sig_oid: &str, kt: KeyType) -> Option<&'static dyn VerificationAlgorithm> {
    Some(match (sig_oid, kt) {
        ("1.2.840.10045.4.3.2", KeyType::EcP256) => &signature::ECDSA_P256_SHA256_ASN1,
        ("1.2.840.10045.4.3.3", KeyType::EcP256) => &signature::ECDSA_P256_SHA384_ASN1,
        ("1.2.840.10045.4.3.2", KeyType::EcP384) => &signature::ECDSA_P384_SHA256_ASN1,
        ("1.2.840.10045.4.3.3", KeyType::EcP384) => &signature::ECDSA_P384_SHA384_ASN1,
        (OID_ED25519, KeyType::Ed25519) => &signature::ED25519,
        ("1.2.840.113549.1.1.11", KeyType::Rsa(_)) => &signature::RSA_PKCS1_2048_8192_SHA256,
        ("1.2.840.113549.1.1.12", KeyType::Rsa(_)) => &signature::RSA_PKCS1_2048_8192_SHA384,
        ("1.2.840.113549.1.1.13", KeyType::Rsa(_)) => &signature::RSA_PKCS1_2048_8192_SHA512,
        _ => return None,
    })
}

/// Parse a PEM CSR and verify its self-signature.
pub fn parse_pem(text: &str) -> Result<Csr, CsrError> {
    if text.len() > der::MAX_INPUT * 2 {
        return Err(malformed("too large"));
    }
    let block = pem::parse(text)
        .into_iter()
        .find(|b| b.label == "CERTIFICATE REQUEST" || b.label == "NEW CERTIFICATE REQUEST")
        .ok_or(malformed("no CERTIFICATE REQUEST block"))?;
    parse_der(&block.der)
}

/// Parse a DER CSR and verify its self-signature.
pub fn parse_der(bytes: &[u8]) -> Result<Csr, CsrError> {
    let mut outer = Reader::new(bytes).ok_or(malformed("too large"))?;
    let mut r = outer.sequence().ok_or(malformed("not a CSR"))?;
    outer.end().ok_or(malformed("trailing data"))?;
    let info = r.expect(tag::SEQUENCE).ok_or(malformed("request info"))?;
    let mut sig_alg = r.sequence().ok_or(malformed("signature algorithm"))?;
    let sig_oid = sig_alg.oid().ok_or(malformed("signature algorithm"))?;
    if !sig_alg.is_empty() {
        // RSA PKCS#1 carries NULL; nothing else may follow
        sig_alg
            .expect(tag::NULL)
            .filter(|t| t.value.is_empty())
            .ok_or(malformed("signature parameters"))?;
    }
    sig_alg.end().ok_or(malformed("signature parameters"))?;
    let sig = r.bit_string().ok_or(malformed("signature"))?;
    r.end().ok_or(malformed("trailing data in CSR"))?;

    let mut i = Reader::new(info.value).ok_or(malformed("request info"))?;
    if i.small_uint() != Some(0) {
        return Err(malformed("version"));
    }
    i.expect(tag::SEQUENCE).ok_or(malformed("subject"))?;
    let spki = i.expect(tag::SEQUENCE).ok_or(malformed("public key"))?;
    i.expect(0xa0).ok_or(malformed("attributes"))?;
    i.end().ok_or(malformed("request info"))?;

    let (key_type, canon, key_bits) = public_key(spki.raw)?;
    let alg = verifier(&sig_oid, key_type).ok_or_else(|| {
        CsrError::Unsupported(format!(
            "signature algorithm {sig_oid} for a {key_type:?} key"
        ))
    })?;
    UnparsedPublicKey::new(alg, &key_bits)
        .verify(info.raw, sig)
        .map_err(|_| CsrError::BadSignature)?;
    Ok(Csr {
        spki: canon,
        key_bits,
        key_type,
    })
}

impl Csr {
    /// The key must be what the profile asks for.
    pub fn check_type(&self, want: KeyType) -> Result<(), CsrError> {
        if self.key_type == want {
            Ok(())
        } else {
            Err(CsrError::WrongKeyType {
                want,
                got: self.key_type,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn garbage_is_refused_without_panicking() {
        for input in [
            &b""[..],
            b"\x30",
            b"\x30\x80\x00\x00",
            b"\x30\x03\x02\x01\x00",
            &[0x30, 0x84, 0xff, 0xff, 0xff, 0xff],
        ] {
            assert!(parse_der(input).is_err());
        }
        assert!(parse_pem("nothing here").is_err());
    }

    #[test]
    fn built_requests_verify_for_every_key_type() {
        for kt in [
            KeyType::EcP256,
            KeyType::EcP384,
            KeyType::Ed25519,
            KeyType::Rsa(2048),
        ] {
            let key = PrivateKey::generate(kt).unwrap();
            let pem = build_pem(&key, "web-01.example.test").unwrap();
            assert!(pem.starts_with("-----BEGIN CERTIFICATE REQUEST-----\n"));
            let csr = parse_pem(&pem).unwrap();
            assert_eq!(csr.key_type, kt);
            assert_eq!(csr.spki, key.spki_der(), "{kt:?}");
            csr.check_type(kt).unwrap();
        }
    }
}
