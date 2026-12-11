//! Private keys: reading every format StarWalk CA 1.2.x wrote, writing the 2.0
//! format, and generating new keys. All cryptography is AWS-LC.
//!
//! Read (docs/rust/contract.md, "Key formats"):
//! - `keys/root_ca_key.enc`: `openssl enc -aes-256-cbc -pbkdf2 -iter 600000`
//!   (`Salted__`) around step's PEM;
//! - step's PEM: `EC PRIVATE KEY` with `Proc-Type: 4,ENCRYPTED` (AES-CBC, MD5
//!   key derivation — read only, never written);
//! - plain and PBES2-encrypted PKCS#8, PKCS#1 RSA.
//!
//! Written: PKCS#8 `ENCRYPTED PRIVATE KEY` (PBES2, PBKDF2-HMAC-SHA256 600,000
//! iterations, AES-256-CBC), which 1.2.x reads with `openssl pkey`; for the root
//! key, wrapped in the same `openssl enc` layer as before, so a rollback to 1.2.x
//! keeps working. Decrypted keys live only in memory and are zeroed when dropped.

use std::num::NonZeroU32;

use aws_lc_rs::cipher::{
    AES_128, AES_192, AES_256, Algorithm, DecryptionContext, EncryptionContext,
    PaddedBlockDecryptingKey, PaddedBlockEncryptingKey, UnboundCipherKey,
};
use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::iv::FixedLength;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::rsa::KeySize;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P384_SHA384_ASN1_SIGNING, EcdsaKeyPair, Ed25519KeyPair,
    KeyPair, RSA_PKCS1_SHA256, RsaKeyPair,
};
use aws_lc_rs::{digest, pbkdf2};
use zeroize::Zeroizing;

use crate::der::{self, Reader, tag};
use crate::pem;

pub const OID_EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
pub const OID_P256: &str = "1.2.840.10045.3.1.7";
pub const OID_P384: &str = "1.3.132.0.34";
pub const OID_ED25519: &str = "1.3.101.112";
pub const OID_RSA: &str = "1.2.840.113549.1.1.1";
const OID_PBES2: &str = "1.2.840.113549.1.5.13";
const OID_PBKDF2: &str = "1.2.840.113549.1.5.12";
const OID_HMAC_SHA1: &str = "1.2.840.113549.2.7";
const OID_HMAC_SHA256: &str = "1.2.840.113549.2.9";
const OID_HMAC_SHA384: &str = "1.2.840.113549.2.10";
const OID_HMAC_SHA512: &str = "1.2.840.113549.2.11";
const OID_AES128_CBC: &str = "2.16.840.1.101.3.4.1.2";
const OID_AES192_CBC: &str = "2.16.840.1.101.3.4.1.22";
const OID_AES256_CBC: &str = "2.16.840.1.101.3.4.1.42";

/// The iteration count of everything this version encrypts.
pub const PBKDF2_ITERATIONS: u32 = 600_000;
/// More than this in a file is refused (a damaged or hostile file must not hang ca).
const MAX_ITERATIONS: u64 = 10_000_000;

/// Why a key could not be used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyError {
    /// the passphrase does not open it, or it is damaged
    Decrypt,
    /// not a private key this version reads
    Unsupported(String),
    /// the operating system's random generator or AWS-LC failed
    Crypto,
}

impl std::fmt::Display for KeyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Decrypt => write!(f, "wrong passphrase or damaged key"),
            Self::Unsupported(w) => write!(f, "unsupported key: {w}"),
            Self::Crypto => write!(f, "cryptographic operation failed"),
        }
    }
}

/// The key types a profile may ask for (`key_type`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyType {
    EcP256,
    EcP384,
    Ed25519,
    Rsa(u32),
}

impl KeyType {
    /// From a profile's `key_type`.
    pub fn from_profile(s: &str) -> Option<Self> {
        Some(match s {
            "ec-p256" => Self::EcP256,
            "ec-p384" => Self::EcP384,
            "ed25519" => Self::Ed25519,
            "rsa-2048" => Self::Rsa(2048),
            "rsa-3072" => Self::Rsa(3072),
            "rsa-4096" => Self::Rsa(4096),
            _ => return None,
        })
    }

    pub fn is_rsa(self) -> bool {
        matches!(self, Self::Rsa(_))
    }
}

enum Pair {
    Ec(EcdsaKeyPair, KeyType),
    Ed(Ed25519KeyPair),
    Rsa(RsaKeyPair),
}

/// A decrypted private key, ready to sign.
pub struct PrivateKey {
    pair: Pair,
    pkcs8: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PrivateKey({:?}, <secret>)", self.key_type())
    }
}

fn unsupported(w: &str) -> KeyError {
    KeyError::Unsupported(w.to_owned())
}

/// The algorithm OID (and curve OID) of a PKCS#8 PrivateKeyInfo.
fn pkcs8_algorithm(der_bytes: &[u8]) -> Option<(String, Option<String>)> {
    let mut r = Reader::new(der_bytes)?.sequence()?;
    r.small_uint()?;
    let mut alg = r.sequence()?;
    let oid = alg.oid()?;
    let param = if alg.is_empty() { None } else { alg.oid() };
    Some((oid, param))
}

impl PrivateKey {
    /// From a PKCS#8 PrivateKeyInfo (v1 or v2).
    pub fn from_pkcs8(der_bytes: &[u8]) -> Result<Self, KeyError> {
        let (alg, param) = pkcs8_algorithm(der_bytes).ok_or_else(|| unsupported("not PKCS#8"))?;
        let pair = match (alg.as_str(), param.as_deref()) {
            (OID_EC_PUBLIC_KEY, Some(OID_P256)) => Pair::Ec(
                EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, der_bytes)
                    .map_err(|_| KeyError::Decrypt)?,
                KeyType::EcP256,
            ),
            (OID_EC_PUBLIC_KEY, Some(OID_P384)) => Pair::Ec(
                EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, der_bytes)
                    .map_err(|_| KeyError::Decrypt)?,
                KeyType::EcP384,
            ),
            (OID_EC_PUBLIC_KEY, _) => {
                return Err(unsupported("EC curve other than P-256 or P-384"));
            }
            (OID_ED25519, _) => Pair::Ed(
                Ed25519KeyPair::from_pkcs8_maybe_unchecked(der_bytes)
                    .map_err(|_| KeyError::Decrypt)?,
            ),
            (OID_RSA, _) => {
                Pair::Rsa(RsaKeyPair::from_pkcs8(der_bytes).map_err(|_| KeyError::Decrypt)?)
            }
            (other, _) => return Err(KeyError::Unsupported(format!("algorithm {other}"))),
        };
        Self::normalized(pair)
    }

    /// From SEC1 `EC PRIVATE KEY` DER (step's format).
    pub fn from_sec1(der_bytes: &[u8]) -> Result<Self, KeyError> {
        let curve = (|| {
            let mut r = Reader::new(der_bytes)?.sequence()?;
            r.small_uint()?;
            r.octets()?;
            let params = r.expect(0xa0)?;
            Reader::new(params.value)?.oid()
        })()
        .ok_or(KeyError::Decrypt)?;
        let (alg, kt) = match curve.as_str() {
            OID_P256 => (&ECDSA_P256_SHA256_ASN1_SIGNING, KeyType::EcP256),
            OID_P384 => (&ECDSA_P384_SHA384_ASN1_SIGNING, KeyType::EcP384),
            _ => return Err(unsupported("EC curve other than P-256 or P-384")),
        };
        let pair =
            EcdsaKeyPair::from_private_key_der(alg, der_bytes).map_err(|_| KeyError::Decrypt)?;
        Self::normalized(Pair::Ec(pair, kt))
    }

    /// From PKCS#1 `RSA PRIVATE KEY` DER.
    pub fn from_pkcs1(der_bytes: &[u8]) -> Result<Self, KeyError> {
        Self::normalized(Pair::Rsa(
            RsaKeyPair::from_der(der_bytes).map_err(|_| KeyError::Decrypt)?,
        ))
    }

    fn normalized(pair: Pair) -> Result<Self, KeyError> {
        let pkcs8 = match &pair {
            Pair::Ec(k, _) => k
                .to_pkcs8v1()
                .map_err(|_| KeyError::Crypto)?
                .as_ref()
                .to_vec(),
            Pair::Ed(k) => k
                .to_pkcs8v1()
                .map_err(|_| KeyError::Crypto)?
                .as_ref()
                .to_vec(),
            Pair::Rsa(k) => AsDer::<aws_lc_rs::encoding::Pkcs8V1Der<'_>>::as_der(k)
                .map_err(|_| KeyError::Crypto)?
                .as_ref()
                .to_vec(),
        };
        if let Pair::Rsa(k) = &pair
            && k.public_modulus_len() * 8 < 2048
        {
            return Err(unsupported("RSA key shorter than 2048 bits"));
        }
        Ok(Self {
            pair,
            pkcs8: Zeroizing::new(pkcs8),
        })
    }

    /// A new key of this type.
    pub fn generate(kt: KeyType) -> Result<Self, KeyError> {
        let pair = match kt {
            KeyType::EcP256 => Pair::Ec(
                EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING)
                    .map_err(|_| KeyError::Crypto)?,
                kt,
            ),
            KeyType::EcP384 => Pair::Ec(
                EcdsaKeyPair::generate(&ECDSA_P384_SHA384_ASN1_SIGNING)
                    .map_err(|_| KeyError::Crypto)?,
                kt,
            ),
            KeyType::Ed25519 => Pair::Ed(Ed25519KeyPair::generate().map_err(|_| KeyError::Crypto)?),
            KeyType::Rsa(bits) => {
                let size = match bits {
                    2048 => KeySize::Rsa2048,
                    3072 => KeySize::Rsa3072,
                    4096 => KeySize::Rsa4096,
                    _ => return Err(unsupported("RSA size other than 2048, 3072 or 4096")),
                };
                Pair::Rsa(RsaKeyPair::generate(size).map_err(|_| KeyError::Crypto)?)
            }
        };
        Self::normalized(pair)
    }

    pub fn key_type(&self) -> KeyType {
        match &self.pair {
            Pair::Ec(_, kt) => *kt,
            Pair::Ed(_) => KeyType::Ed25519,
            Pair::Rsa(k) => KeyType::Rsa(u32::try_from(k.public_modulus_len() * 8).unwrap_or(0)),
        }
    }

    /// The PKCS#8 PrivateKeyInfo (secret).
    pub fn pkcs8_der(&self) -> &[u8] {
        &self.pkcs8
    }

    /// The SubjectPublicKeyInfo, DER, as Go encodes it.
    pub fn spki_der(&self) -> Vec<u8> {
        match &self.pair {
            Pair::Ec(k, kt) => {
                let curve = if *kt == KeyType::EcP384 {
                    OID_P384
                } else {
                    OID_P256
                };
                der::seq(&[
                    &der::seq(&[&der::oid(OID_EC_PUBLIC_KEY), &der::oid(curve)]),
                    &der::bit_string(k.public_key().as_ref()),
                ])
            }
            Pair::Ed(k) => der::seq(&[
                &der::seq(&[&der::oid(OID_ED25519)]),
                &der::bit_string(k.public_key().as_ref()),
            ]),
            Pair::Rsa(k) => {
                AsDer::<aws_lc_rs::encoding::PublicKeyX509Der<'_>>::as_der(k.public_key())
                    .map(|d| d.as_ref().to_vec())
                    .unwrap_or_default()
            }
        }
    }

    /// The AlgorithmIdentifier of the signatures this key makes (as Go picks it:
    /// the hash follows the curve; RSA signs PKCS#1 v1.5 with SHA-256).
    pub fn signature_algorithm(&self) -> Vec<u8> {
        match &self.pair {
            Pair::Ec(_, KeyType::EcP384) => der::seq(&[&der::oid("1.2.840.10045.4.3.3")]),
            Pair::Ec(_, _) => der::seq(&[&der::oid("1.2.840.10045.4.3.2")]),
            Pair::Ed(_) => der::seq(&[&der::oid(OID_ED25519)]),
            Pair::Rsa(_) => der::seq(&[&der::oid("1.2.840.113549.1.1.11"), &der::null()]),
        }
    }

    /// Sign a message (a TBSCertificate).
    pub fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, KeyError> {
        let rng = SystemRandom::new();
        match &self.pair {
            Pair::Ec(k, _) => Ok(k
                .sign(&rng, msg)
                .map_err(|_| KeyError::Crypto)?
                .as_ref()
                .to_vec()),
            Pair::Ed(k) => Ok(k.sign(msg).as_ref().to_vec()),
            Pair::Rsa(k) => {
                let mut sig = vec![0u8; k.public_modulus_len()];
                k.sign(&RSA_PKCS1_SHA256, &rng, msg, &mut sig)
                    .map_err(|_| KeyError::Crypto)?;
                Ok(sig)
            }
        }
    }

    /// `ENCRYPTED PRIVATE KEY` PEM: PBES2, PBKDF2-HMAC-SHA256, AES-256-CBC.
    pub fn to_encrypted_pem(&self, pass: &[u8]) -> Result<String, KeyError> {
        let mut salt = [0u8; 16];
        let mut iv = [0u8; 16];
        aws_lc_rs::rand::fill(&mut salt).map_err(|_| KeyError::Crypto)?;
        aws_lc_rs::rand::fill(&mut iv).map_err(|_| KeyError::Crypto)?;
        let mut key = Zeroizing::new([0u8; 32]);
        let iterations = NonZeroU32::new(PBKDF2_ITERATIONS).ok_or(KeyError::Crypto)?;
        pbkdf2::derive(
            pbkdf2::PBKDF2_HMAC_SHA256,
            iterations,
            &salt,
            pass,
            key.as_mut(),
        );
        let data = cbc_encrypt(&AES_256, key.as_ref(), iv, self.pkcs8_der())?;
        let params = der::seq(&[
            &der::seq(&[
                &der::oid(OID_PBKDF2),
                &der::seq(&[
                    &der::octets(&salt),
                    &der::small_uint(u64::from(PBKDF2_ITERATIONS)),
                    &der::seq(&[&der::oid(OID_HMAC_SHA256), &der::null()]),
                ]),
            ]),
            &der::seq(&[&der::oid(OID_AES256_CBC), &der::octets(&iv)]),
        ]);
        let info = der::seq(&[
            &der::seq(&[&der::oid(OID_PBES2), &params]),
            &der::octets(&data),
        ]);
        Ok(pem::encode("ENCRYPTED PRIVATE KEY", &info))
    }
}

fn cipher_for(key_len: usize) -> Option<&'static Algorithm> {
    match key_len {
        16 => Some(&AES_128),
        24 => Some(&AES_192),
        32 => Some(&AES_256),
        _ => None,
    }
}

fn cbc_encrypt(
    alg: &'static Algorithm,
    key: &[u8],
    iv: [u8; 16],
    plain: &[u8],
) -> Result<Vec<u8>, KeyError> {
    let k = PaddedBlockEncryptingKey::cbc_pkcs7(
        UnboundCipherKey::new(alg, key).map_err(|_| KeyError::Crypto)?,
    )
    .map_err(|_| KeyError::Crypto)?;
    let mut buf = plain.to_vec();
    k.less_safe_encrypt(&mut buf, EncryptionContext::Iv128(FixedLength::from(iv)))
        .map_err(|_| KeyError::Crypto)?;
    Ok(buf)
}

fn cbc_decrypt(
    alg: &'static Algorithm,
    key: &[u8],
    iv: [u8; 16],
    data: &[u8],
) -> Result<Zeroizing<Vec<u8>>, KeyError> {
    let k = PaddedBlockDecryptingKey::cbc_pkcs7(
        UnboundCipherKey::new(alg, key).map_err(|_| KeyError::Decrypt)?,
    )
    .map_err(|_| KeyError::Decrypt)?;
    let mut buf = Zeroizing::new(data.to_vec());
    let n = k
        .decrypt(
            buf.as_mut_slice(),
            DecryptionContext::Iv128(FixedLength::from(iv)),
        )
        .map_err(|_| KeyError::Decrypt)?
        .len();
    buf.truncate(n);
    Ok(buf)
}

/// Decrypt a PBES2 EncryptedPrivateKeyInfo to the PrivateKeyInfo.
fn pbes2_decrypt(info: &[u8], pass: &[u8]) -> Result<Zeroizing<Vec<u8>>, KeyError> {
    let parsed = (|| {
        let mut r = Reader::new(info)?.sequence()?;
        let mut alg = r.sequence()?;
        if alg.oid()? != OID_PBES2 {
            return None;
        }
        let mut params = alg.sequence()?;
        let mut kdf = params.sequence()?;
        if kdf.oid()? != OID_PBKDF2 {
            return None;
        }
        let mut kp = kdf.sequence()?;
        let salt = kp.octets()?;
        let iter = kp.small_uint()?;
        // an explicit keyLength is allowed; the cipher decides it
        let _ = kp.optional(tag::INTEGER);
        let prf = match kp.optional(tag::SEQUENCE) {
            Some(t) => Reader::new(t.value)?.oid()?,
            None => OID_HMAC_SHA1.to_owned(),
        };
        let mut enc = params.sequence()?;
        let cipher = enc.oid()?;
        let iv = enc.octets()?;
        let data = r.octets()?;
        Some((salt.to_vec(), iter, prf, cipher, iv.to_vec(), data.to_vec()))
    })();
    let (salt, iter, prf, cipher, iv, data) =
        parsed.ok_or_else(|| unsupported("encrypted key is not PBES2/PBKDF2"))?;
    if iter == 0 || iter > MAX_ITERATIONS {
        return Err(unsupported("PBKDF2 iteration count out of range"));
    }
    let prf = match prf.as_str() {
        OID_HMAC_SHA1 => pbkdf2::PBKDF2_HMAC_SHA1,
        OID_HMAC_SHA256 => pbkdf2::PBKDF2_HMAC_SHA256,
        OID_HMAC_SHA384 => pbkdf2::PBKDF2_HMAC_SHA384,
        OID_HMAC_SHA512 => pbkdf2::PBKDF2_HMAC_SHA512,
        _ => return Err(unsupported("PBKDF2 hash")),
    };
    let key_len = match cipher.as_str() {
        OID_AES128_CBC => 16,
        OID_AES192_CBC => 24,
        OID_AES256_CBC => 32,
        _ => return Err(unsupported("cipher other than AES-CBC")),
    };
    let iv: [u8; 16] = iv.as_slice().try_into().map_err(|_| KeyError::Decrypt)?;
    let mut key = Zeroizing::new(vec![0u8; key_len]);
    let iterations = NonZeroU32::new(u32::try_from(iter).map_err(|_| KeyError::Decrypt)?)
        .ok_or(KeyError::Decrypt)?;
    pbkdf2::derive(prf, iterations, &salt, pass, key.as_mut_slice());
    let alg = cipher_for(key_len).ok_or(KeyError::Decrypt)?;
    cbc_decrypt(alg, &key, iv, &data)
}

/// OpenSSL's EVP_BytesToKey with MD5 and one iteration (the legacy PEM format).
fn bytes_to_key_md5(pass: &[u8], salt: &[u8], len: usize) -> Zeroizing<Vec<u8>> {
    use md5::{Digest, Md5};
    let mut out = Zeroizing::new(Vec::with_capacity(len + 16));
    let mut prev: Vec<u8> = Vec::new();
    while out.len() < len {
        let mut h = Md5::new();
        h.update(&prev);
        h.update(pass);
        h.update(salt);
        prev = h.finalize().to_vec();
        out.extend_from_slice(&prev);
    }
    out.truncate(len);
    out
}

fn hex_bytes(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| s.get(i..i + 2).and_then(|h| u8::from_str_radix(h, 16).ok()))
        .collect()
}

/// Decrypt a legacy encrypted PEM body (`DEK-Info: AES-<n>-CBC,<iv>`).
fn legacy_decrypt(block: &pem::Block, pass: &[u8]) -> Result<Zeroizing<Vec<u8>>, KeyError> {
    let dek = block
        .header("DEK-Info")
        .ok_or_else(|| unsupported("encrypted PEM without DEK-Info"))?;
    let (cipher, iv_hex) = dek.split_once(',').ok_or_else(|| unsupported("DEK-Info"))?;
    let key_len = match cipher.trim() {
        "AES-128-CBC" => 16,
        "AES-192-CBC" => 24,
        "AES-256-CBC" => 32,
        other => return Err(KeyError::Unsupported(format!("PEM cipher {other}"))),
    };
    let iv = hex_bytes(iv_hex.trim()).ok_or(KeyError::Decrypt)?;
    let iv: [u8; 16] = iv.as_slice().try_into().map_err(|_| KeyError::Decrypt)?;
    let key = bytes_to_key_md5(pass, iv.get(..8).unwrap_or(&[]), key_len);
    let alg = cipher_for(key_len).ok_or(KeyError::Decrypt)?;
    cbc_decrypt(alg, &key, iv, &block.der)
}

/// The first private key in a PEM text, decrypted with `pass` if it is encrypted.
pub fn load_pem(text: &str, pass: &[u8]) -> Result<PrivateKey, KeyError> {
    for block in pem::parse(text) {
        let encrypted = block
            .header("Proc-Type")
            .is_some_and(|v| v.contains("ENCRYPTED"));
        let body = || {
            if encrypted {
                legacy_decrypt(&block, pass)
            } else {
                Ok(Zeroizing::new(block.der.clone()))
            }
        };
        return match block.label.as_str() {
            "PRIVATE KEY" => PrivateKey::from_pkcs8(&block.der),
            "ENCRYPTED PRIVATE KEY" => PrivateKey::from_pkcs8(&pbes2_decrypt(&block.der, pass)?),
            "EC PRIVATE KEY" => PrivateKey::from_sec1(&body()?),
            "RSA PRIVATE KEY" => PrivateKey::from_pkcs1(&body()?),
            _ => continue,
        };
    }
    Err(unsupported("no private key in the file"))
}

/// A key file as 1.2.x stores it: an `openssl enc` (`Salted__`) wrapper around
/// a PEM, or the PEM itself.
pub fn load_file_bytes(bytes: &[u8], pass: &[u8]) -> Result<PrivateKey, KeyError> {
    if bytes.starts_with(b"Salted__") {
        let inner = openssl_dec(bytes, pass)?;
        let text = std::str::from_utf8(&inner).map_err(|_| KeyError::Decrypt)?;
        load_pem(text, pass)
    } else {
        load_pem(&String::from_utf8_lossy(bytes), pass)
    }
}

fn enc_key_iv(pass: &[u8], salt: &[u8]) -> Result<(Zeroizing<[u8; 32]>, [u8; 16]), KeyError> {
    let mut out = Zeroizing::new([0u8; 48]);
    let iterations = NonZeroU32::new(PBKDF2_ITERATIONS).ok_or(KeyError::Crypto)?;
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        iterations,
        salt,
        pass,
        out.as_mut(),
    );
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(out.get(..32).ok_or(KeyError::Crypto)?);
    let iv: [u8; 16] = out
        .get(32..48)
        .and_then(|s| s.try_into().ok())
        .ok_or(KeyError::Crypto)?;
    Ok((key, iv))
}

/// `openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000`
pub fn openssl_dec(data: &[u8], pass: &[u8]) -> Result<Zeroizing<Vec<u8>>, KeyError> {
    let salt = data.get(8..16).ok_or(KeyError::Decrypt)?;
    let body = data.get(16..).ok_or(KeyError::Decrypt)?;
    if data.get(..8) != Some(b"Salted__") || body.is_empty() || body.len() % 16 != 0 {
        return Err(KeyError::Decrypt);
    }
    let (key, iv) = enc_key_iv(pass, salt)?;
    cbc_decrypt(&AES_256, key.as_ref(), iv, body)
}

/// `openssl enc -aes-256-cbc -pbkdf2 -iter 600000` (random salt)
pub fn openssl_enc(plain: &[u8], pass: &[u8]) -> Result<Vec<u8>, KeyError> {
    let mut salt = [0u8; 8];
    SystemRandom::new()
        .fill(&mut salt)
        .map_err(|_| KeyError::Crypto)?;
    let (key, iv) = enc_key_iv(pass, &salt)?;
    let mut out = b"Salted__".to_vec();
    out.extend_from_slice(&salt);
    out.extend(cbc_encrypt(&AES_256, key.as_ref(), iv, plain)?);
    Ok(out)
}

/// SHA-256 of bytes, upper-case hex (for comparing public keys in tests and messages).
pub fn sha256_hex(b: &[u8]) -> String {
    digest::digest(&digest::SHA256, b)
        .as_ref()
        .iter()
        .map(|x| format!("{x:02X}"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evp_bytes_to_key() {
        // openssl enc -aes-256-cbc -md md5 -k pass -S 0001020304050607 -P
        let k = bytes_to_key_md5(b"pass", &[0, 1, 2, 3, 4, 5, 6, 7], 32);
        assert_eq!(k.len(), 32);
        assert_ne!(k.get(..16), k.get(16..));
    }

    #[test]
    fn openssl_enc_round_trip() {
        let enc = openssl_enc(b"hello world", b"pw").unwrap_or_default();
        assert!(enc.starts_with(b"Salted__"));
        assert_eq!(
            openssl_dec(&enc, b"pw").map(|v| v.to_vec()).ok(),
            Some(b"hello world".to_vec())
        );
        assert!(
            openssl_dec(&enc, b"wrong").is_err()
                || openssl_dec(&enc, b"wrong").map(|v| v.to_vec()).ok()
                    != Some(b"hello world".to_vec())
        );
    }

    #[test]
    fn keys_round_trip_through_pbes2() {
        for kt in [KeyType::EcP256, KeyType::EcP384, KeyType::Ed25519] {
            let Ok(k) = PrivateKey::generate(kt) else {
                return;
            };
            let pem_text = k.to_encrypted_pem(b"secret").unwrap_or_default();
            assert!(pem_text.starts_with("-----BEGIN ENCRYPTED PRIVATE KEY-----"));
            let back = load_pem(&pem_text, b"secret");
            assert_eq!(
                back.as_ref().map(PrivateKey::spki_der).ok(),
                Some(k.spki_der())
            );
            assert!(load_pem(&pem_text, b"nope").is_err());
        }
    }
}
