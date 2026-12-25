//! Keys, certificate signing and the CA itself.
//!
//! Signing takes only the public key from a request, after checking the
//! request's own signature; everything else in a certificate comes from the
//! registry (docs/rust/contract.md, "Security rules").
//!
//! - `der`, `pem`: strict encoding and decoding
//! - `keys`: private keys in every format 1.2.x wrote, the 2.0 format, generation
//! - `csr`: verifying certificate requests from nodes
//! - `issue`: certificates with the layout step gives them
//! - `crl`: revocation lists, made and read
//! - `x509`: reading certificates as `openssl x509` describes them
//! - `ledger`: the append only record of every signature and revocation
//! - `sshsig`: SSH signatures over a file, made and checked

pub mod backup;
pub mod crl;
pub mod csr;
pub mod der;
pub mod issue;
pub mod keys;
pub mod ledger;
pub mod pem;
pub mod sshsig;
pub mod x509;
