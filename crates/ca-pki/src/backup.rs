//! The encryption around a `ca backup` archive.
//!
//! - **legacy** (1.2.x): `openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -salt`.
//!   Not authenticated: a changed byte decrypts to garbage, which the checksums
//!   inside the archive catch, but nothing stops an attacker from trying. 2.0
//!   writes it only on request (`ca backup --format legacy`, for a rollback).
//! - **v2** (2.0): AES-256-GCM, so any change to any byte (header included) is
//!   refused before anything is unpacked. Layout:
//!
//!   | bytes | field |
//!   |---|---|
//!   | 8 | magic `SWCABAK2` |
//!   | 1 | KDF: 1 = PBKDF2-HMAC-SHA256 |
//!   | 4 | iterations, big-endian (600 000 written; 600 000 – 10 000 000 read) |
//!   | 16 | salt |
//!   | 12 | nonce |
//!   | rest | ciphertext, then the 16-byte GCM tag |
//!
//!   The header (the first 41 bytes) is the GCM associated data. A fresh salt
//!   per backup gives a fresh key, so the random nonce is never reused with it.

use std::num::NonZeroU32;

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use aws_lc_rs::pbkdf2;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use zeroize::Zeroizing;

use crate::keys::{self, KeyError};

const MAGIC: &[u8; 8] = b"SWCABAK2";
const KDF_PBKDF2_SHA256: u8 = 1;
const ITERATIONS: u32 = 600_000;
const MAX_ITERATIONS: u32 = 10_000_000;
const HEADER_LEN: usize = 8 + 1 + 4 + 16 + NONCE_LEN;

/// Which envelope an archive is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Legacy,
    V2,
}

impl Format {
    pub fn name(self) -> &'static str {
        match self {
            Format::Legacy => "legacy",
            Format::V2 => "v2",
        }
    }
}

fn derive(pass: &[u8], salt: &[u8], iterations: u32) -> Result<Zeroizing<[u8; 32]>, KeyError> {
    let mut key = Zeroizing::new([0u8; 32]);
    let n = NonZeroU32::new(iterations).ok_or(KeyError::Crypto)?;
    pbkdf2::derive(pbkdf2::PBKDF2_HMAC_SHA256, n, salt, pass, key.as_mut());
    Ok(key)
}

/// Encrypt an archive in the v2 envelope.
pub fn seal_v2(plain: &[u8], pass: &[u8]) -> Result<Vec<u8>, KeyError> {
    let rng = SystemRandom::new();
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; NONCE_LEN];
    rng.fill(&mut salt).map_err(|_| KeyError::Crypto)?;
    rng.fill(&mut nonce).map_err(|_| KeyError::Crypto)?;
    let mut out = Vec::with_capacity(HEADER_LEN + plain.len() + 16);
    out.extend_from_slice(MAGIC);
    out.push(KDF_PBKDF2_SHA256);
    out.extend_from_slice(&ITERATIONS.to_be_bytes());
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce);
    let key = derive(pass, &salt, ITERATIONS)?;
    let k = LessSafeKey::new(
        UnboundKey::new(&AES_256_GCM, key.as_ref()).map_err(|_| KeyError::Crypto)?,
    );
    let mut body = plain.to_vec();
    k.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce),
        Aad::from(out.as_slice()),
        &mut body,
    )
    .map_err(|_| KeyError::Crypto)?;
    out.extend_from_slice(&body);
    Ok(out)
}

/// Encrypt an archive as 1.2.x does (`openssl enc`).
pub fn seal_legacy(plain: &[u8], pass: &[u8]) -> Result<Vec<u8>, KeyError> {
    keys::openssl_enc(plain, pass)
}

/// Decrypt an archive in either envelope. `KeyError::Decrypt` means a wrong
/// passphrase, a damaged file or not a backup at all; they can't be told
/// apart (for v2, any change is refused here).
pub fn open(data: &[u8], pass: &[u8]) -> Result<(Format, Zeroizing<Vec<u8>>), KeyError> {
    if data.starts_with(b"Salted__") {
        return keys::openssl_dec(data, pass).map(|p| (Format::Legacy, p));
    }
    if !data.starts_with(MAGIC) || data.len() < HEADER_LEN + 16 {
        return Err(KeyError::Decrypt);
    }
    let header = data.get(..HEADER_LEN).ok_or(KeyError::Decrypt)?;
    if header.get(8) != Some(&KDF_PBKDF2_SHA256) {
        return Err(KeyError::Decrypt);
    }
    let iterations = u32::from_be_bytes(
        header
            .get(9..13)
            .and_then(|b| b.try_into().ok())
            .ok_or(KeyError::Decrypt)?,
    );
    if !(ITERATIONS..=MAX_ITERATIONS).contains(&iterations) {
        return Err(KeyError::Decrypt);
    }
    let salt = header.get(13..29).ok_or(KeyError::Decrypt)?;
    let nonce: [u8; NONCE_LEN] = header
        .get(29..HEADER_LEN)
        .and_then(|b| b.try_into().ok())
        .ok_or(KeyError::Decrypt)?;
    let key = derive(pass, salt, iterations)?;
    let k = LessSafeKey::new(
        UnboundKey::new(&AES_256_GCM, key.as_ref()).map_err(|_| KeyError::Crypto)?,
    );
    let mut body = Zeroizing::new(data.get(HEADER_LEN..).ok_or(KeyError::Decrypt)?.to_vec());
    let plain_len = k
        .open_in_place(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(header),
            &mut body,
        )
        .map_err(|_| KeyError::Decrypt)?
        .len();
    body.truncate(plain_len);
    Ok((Format::V2, body))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v2_round_trip_and_tampering() {
        let Ok(sealed) = seal_v2(b"archive bytes", b"backup pass") else {
            panic!("seal failed");
        };
        assert!(sealed.starts_with(MAGIC));
        let opened = open(&sealed, b"backup pass");
        assert_eq!(
            opened.as_ref().map(|(f, p)| (*f, p.to_vec())).ok(),
            Some((Format::V2, b"archive bytes".to_vec()))
        );
        assert!(open(&sealed, b"wrong pass").is_err());
        // a changed byte anywhere (magic, KDF, iterations, salt, nonce, body, tag) is refused
        let n = sealed.len();
        for i in [0, 8, 9, 12, 13, 28, 29, 40, 41, n - 17, n - 16, n - 1] {
            let mut t = sealed.clone();
            if let Some(b) = t.get_mut(i) {
                *b ^= 0x01;
            }
            assert!(open(&t, b"backup pass").is_err(), "byte {i}");
        }
        assert!(
            open(
                sealed.get(..sealed.len() - 1).unwrap_or(&[]),
                b"backup pass"
            )
            .is_err()
        );
        assert!(open(b"garbage", b"x").is_err());
    }

    #[test]
    fn legacy_round_trip() {
        let Ok(sealed) = seal_legacy(b"archive bytes", b"backup pass") else {
            panic!("seal failed");
        };
        assert_eq!(
            open(&sealed, b"backup pass")
                .map(|(f, p)| (f, p.to_vec()))
                .ok(),
            Some((Format::Legacy, b"archive bytes".to_vec()))
        );
    }
}
