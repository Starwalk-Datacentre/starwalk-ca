//! The platform's end of the link, as small as it can be: for tests, and for the stand-in platform.
//! It is in no release.

use std::io::{Read, Write};
use std::net::{Shutdown, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::client::danger::HandshakeSignatureValid;
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::{CertificateDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{AlwaysResolvesServerRawPublicKeys, NoServerSessionStorage};
use rustls::{
    CertificateError, DigitallySignedStruct, DistinguishedName, Error, ServerConfig,
    ServerConnection, SignatureScheme, StreamOwned,
};

use crate::call::Timed;
use crate::tls::{self, LinkKey, PublicKey};

const MAX_HEAD: usize = 8192;

/// Does the platform talk to the CA with this key?
pub type Accept = Arc<dyn Fn(&PublicKey) -> bool + Send + Sync>;

struct Asked {
    accept: Accept,
    algs: WebPkiSupportedAlgorithms,
}

impl std::fmt::Debug for Asked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Asked")
    }
}

impl ClientCertVerifier for Asked {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        key: &CertificateDer<'_>,
        more: &[CertificateDer<'_>],
        _: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        if (self.accept)(&tls::sent_key(key, more)?) {
            Ok(ClientCertVerified::assertion())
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
        Err(tls::no_tls12())
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        key: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        tls::holds_key(message, key, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }

    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

/// The platform's side of the connection.
pub fn server(key: &LinkKey, accept: Accept) -> Result<Arc<ServerConfig>, String> {
    let provider = tls::provider();
    let asked = Asked {
        accept,
        algs: provider.signature_verification_algorithms,
    };
    let mut c = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?
        .with_client_cert_verifier(Arc::new(asked))
        .with_cert_resolver(Arc::new(AlwaysResolvesServerRawPublicKeys::new(
            key.certified(),
        )));
    c.alpn_protocols = vec![tls::ALPN.to_vec()];
    c.session_storage = Arc::new(NoServerSessionStorage {});
    c.send_tls13_tickets = 0;
    Ok(Arc::new(c))
}

/// A call as it arrived.
#[derive(Debug, Clone)]
pub struct Request {
    pub from: PublicKey,
    pub method: String,
    pub path: String,
    pub body: Vec<u8>,
}

/// Serve one connection until the other side closes it, or until an answer of 400 or higher. With 0
/// from `on` it is closed without an answer.
/// `Err`: why it ended otherwise.
pub fn serve(
    tcp: TcpStream,
    config: Arc<ServerConfig>,
    max_body: usize,
    quiet: Duration,
    on: &mut dyn FnMut(&Request) -> u16,
) -> Result<(), String> {
    let mut conn = ServerConnection::new(config).map_err(|e| e.to_string())?;
    let mut sock = Timed {
        tcp,
        until: Instant::now() + Duration::from_secs(10),
    };
    while conn.is_handshaking() {
        if let Err(e) = conn.complete_io(&mut sock) {
            let _ = conn.write_tls(&mut sock); // the reason, for the other side
            return Err(format!("handshake: {e}"));
        }
    }
    let from = match conn.peer_certificates() {
        Some([k]) => PublicKey::from_spki(k),
        _ => None,
    }
    .ok_or("no key")?;
    let mut tls = StreamOwned::new(conn, sock);
    let mut got: Vec<u8> = Vec::new();
    loop {
        tls.sock.until = Instant::now() + quiet;
        let mut buf = vec![0u8; 16 * 1024];
        let end = loop {
            if let Some(i) = got.windows(4).position(|w| w == b"\r\n\r\n") {
                break i;
            }
            if got.len() > MAX_HEAD {
                return Err("a head that is too long".into());
            }
            match tls.read(&mut buf) {
                Ok(0) if got.is_empty() => return Ok(()),
                Ok(0) => return Err("closed inside a head".into()),
                Ok(n) => got.extend_from_slice(buf.get(..n).unwrap_or_default()),
                Err(e) => return Err(e.to_string()),
            }
        };
        let rest = got.split_off(end + 4);
        let head = String::from_utf8_lossy(got.get(..end).unwrap_or_default()).into_owned();
        got = rest;
        let mut lines = head.split("\r\n");
        let mut first = lines.next().unwrap_or_default().split(' ');
        let (method, path) = (
            first.next().unwrap_or_default().to_owned(),
            first.next().unwrap_or_default().to_owned(),
        );
        let length = lines
            .filter_map(|l| l.split_once(':'))
            .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
            .and_then(|(_, v)| v.trim().parse::<usize>().ok());
        let number = match length {
            None => 411,
            Some(n) if n > max_body => 413,
            Some(n) => {
                while got.len() < n {
                    match tls.read(&mut buf) {
                        Ok(0) => return Err("closed inside a body".into()),
                        Ok(k) => got.extend_from_slice(buf.get(..k).unwrap_or_default()),
                        Err(e) => return Err(e.to_string()),
                    }
                }
                let next = got.split_off(n);
                let body = std::mem::replace(&mut got, next);
                on(&Request {
                    from,
                    method,
                    path,
                    body,
                })
            }
        };
        if number == 0 {
            return Err("closed without an answer, as asked".into());
        }
        tls.write_all(format!("HTTP/1.1 {number} .\r\nContent-Length: 0\r\n\r\n").as_bytes())
            .and_then(|()| tls.flush())
            .map_err(|e| e.to_string())?;
        if number >= 400 {
            tls.conn.send_close_notify();
            let _ = tls.flush();
            drain(&tls.sock);
            return Ok(());
        }
    }
}

/// Close after an answer that came before the whole body was read. If a socket is closed while there
/// is something unread, the other side gets a reset, and the reset can take the answer with it. So:
/// say that nothing more comes, then read what is still on the way and throw it away.
fn drain(s: &Timed) {
    let _ = s.tcp.shutdown(Shutdown::Write);
    let _ = s.tcp.set_read_timeout(Some(Duration::from_secs(2)));
    let until = Instant::now() + Duration::from_secs(10);
    let mut b = [0u8; 16 * 1024];
    let mut tcp = &s.tcp;
    while Instant::now() < until && matches!(tcp.read(&mut b), Ok(n) if n > 0) {}
}
