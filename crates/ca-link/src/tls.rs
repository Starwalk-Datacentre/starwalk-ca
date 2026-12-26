//! The connection: TLS 1.3, one Ed25519 key on each side, sent as raw public keys (RFC 7250).
//!
//! No certificate is involved, so there is no name, date or issuer that could be wrong or that has to
//! be read from a stranger. A side compares the whole public key of the other, and the handshake
//! proves that the other holds the private one.

use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{AlwaysResolvesClientRawPublicKeys, Resumption};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms, aws_lc_rs};
use rustls::pki_types::{
    CertificateDer, PrivatePkcs8KeyDer, ServerName, SubjectPublicKeyInfoDer, UnixTime,
};
use rustls::sign::{CertifiedKey, SigningKey};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, Error, PeerIncompatible, SignatureScheme,
};

pub(crate) const ALPN: &[u8] = b"http/1.1";

/// How a SubjectPublicKeyInfo with an Ed25519 key begins. The 32 bytes of the key follow, and nothing
/// else.
const ED25519: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// The public link key of one side.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PublicKey([u8; 32]);

impl PublicKey {
    pub fn from_spki(b: &[u8]) -> Option<Self> {
        b.strip_prefix(&ED25519)?.try_into().ok().map(Self)
    }

    /// From `ssh-ed25519 <base64>`, and nothing after it.
    pub fn from_openssh(s: &str) -> Option<Self> {
        let raw = ca_core::b64::decode(s.strip_prefix("ssh-ed25519 ")?)?;
        let k = Self(raw.strip_prefix(&Self::wire_start()[..])?.try_into().ok()?);
        (k.to_string() == s).then_some(k)
    }

    fn wire_start() -> [u8; 19] {
        *b"\0\0\0\x0bssh-ed25519\0\0\0\x20"
    }

    pub fn spki(&self) -> Vec<u8> {
        [&ED25519[..], &self.0].concat()
    }

    /// SHA-256 of the SubjectPublicKeyInfo: what a pairing string holds.
    pub fn hash(&self) -> [u8; 32] {
        let d = ::aws_lc_rs::digest::digest(&::aws_lc_rs::digest::SHA256, &self.spki());
        let mut out = [0u8; 32];
        out.copy_from_slice(d.as_ref());
        out
    }
}

/// `ssh-ed25519 <base64>`
impl std::fmt::Display for PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let raw = [&Self::wire_start()[..], &self.0].concat();
        write!(f, "ssh-ed25519 {}", ca_core::b64::encode(&raw, true))
    }
}

impl std::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self}")
    }
}

/// The key pair of this side.
#[derive(Debug, Clone)]
pub struct LinkKey {
    signing: Arc<dyn SigningKey>,
    public: PublicKey,
}

impl LinkKey {
    /// From an Ed25519 key as PKCS#8 DER.
    pub fn from_pkcs8(der: &[u8]) -> Result<Self, String> {
        let signing = aws_lc_rs::sign::any_eddsa_type(&PrivatePkcs8KeyDer::from(der))
            .map_err(|_| "not an Ed25519 key".to_owned())?;
        let public = signing
            .public_key()
            .and_then(|k| PublicKey::from_spki(&k))
            .ok_or("the key has no public half")?;
        Ok(Self { signing, public })
    }

    pub fn public(&self) -> &PublicKey {
        &self.public
    }

    /// One that shows the public key of somebody else, for tests.
    #[cfg(test)]
    pub(crate) fn with_public(mut self, k: PublicKey) -> Self {
        self.public = k;
        self
    }

    /// As rustls wants it: where a certificate would be is the public key.
    pub(crate) fn certified(&self) -> Arc<CertifiedKey> {
        let key = CertificateDer::from(self.public.spki());
        Arc::new(CertifiedKey::new(vec![key], Arc::clone(&self.signing)))
    }
}

/// Whom this side talks to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Peer {
    /// the pinned one
    Key(PublicKey),
    /// at the pairing: the one whose hash is in the string
    Hash([u8; 32]),
}

impl Peer {
    fn is(&self, k: &PublicKey) -> bool {
        match self {
            Self::Key(want) => want == k,
            Self::Hash(want) => *want == k.hash(),
        }
    }
}

pub(crate) fn provider() -> Arc<CryptoProvider> {
    Arc::new(aws_lc_rs::default_provider())
}

/// The public key a peer sent in place of a certificate. Anything but one Ed25519 key is refused.
pub(crate) fn sent_key(
    first: &CertificateDer<'_>,
    more: &[CertificateDer<'_>],
) -> Result<PublicKey, Error> {
    PublicKey::from_spki(first)
        .filter(|_| more.is_empty())
        .ok_or(Error::InvalidCertificate(CertificateError::BadEncoding))
}

/// Did the peer sign this handshake with the key it sent?
pub(crate) fn holds_key(
    message: &[u8],
    key: &CertificateDer<'_>,
    dss: &DigitallySignedStruct,
    algs: &WebPkiSupportedAlgorithms,
) -> Result<HandshakeSignatureValid, Error> {
    if dss.scheme != SignatureScheme::ED25519 {
        return Err(Error::PeerIncompatible(
            PeerIncompatible::NoSignatureSchemesInCommon,
        ));
    }
    let key = SubjectPublicKeyInfoDer::from(key.as_ref());
    rustls::crypto::verify_tls13_signature_with_raw_key(message, &key, dss, algs)
}

pub(crate) fn no_tls12() -> Error {
    Error::PeerIncompatible(PeerIncompatible::ServerDoesNotSupportTls12Or13)
}

/// Accepts one platform and nobody else.
#[derive(Debug)]
struct Pinned {
    peer: Peer,
    algs: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        key: &CertificateDer<'_>,
        more: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        if self.peer.is(&sent_key(key, more)?) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(no_tls12())
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        key: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        holds_key(message, key, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }

    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

pub(crate) fn pinned(peer: Peer) -> Arc<dyn ServerCertVerifier> {
    Arc::new(Pinned {
        peer,
        algs: provider().signature_verification_algorithms,
    })
}

/// The CA's side of the connection to `peer`.
pub fn client(key: &LinkKey, peer: Peer) -> Result<Arc<ClientConfig>, String> {
    let mut c = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?
        .dangerous() // its name for any check of one's own; this one is stricter than the usual
        .with_custom_certificate_verifier(pinned(peer))
        .with_client_cert_resolver(Arc::new(AlwaysResolvesClientRawPublicKeys::new(
            key.certified(),
        )));
    c.alpn_protocols = vec![ALPN.to_vec()];
    // each connection proves both keys again
    c.resumption = Resumption::disabled();
    // the platform has one key, so there is nothing to choose by name, and nobody on the way needs it
    c.enable_sni = false;
    Ok(Arc::new(c))
}
