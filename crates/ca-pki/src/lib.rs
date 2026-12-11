//! Keys, certificate signing and the CA itself.
//!
//! Signing takes only the public key from a request, after checking the
//! request's own signature; everything else in a certificate comes from the
//! registry (docs/rust/contract.md, "Security rules").
