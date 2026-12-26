//! Both ends of the link against each other, and against peers that are not what they should be.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc::{Receiver, channel};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use ca_pki::keys::{KeyType, PrivateKey};
use rustls::client::ResolvesClientCert;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, ServerConfig, SignatureScheme};

use crate::call::{Link, SNAPSHOT};
use crate::standin::{self, Request};
use crate::tls::{self, LinkKey, Peer, PublicKey};

fn key() -> LinkKey {
    LinkKey::from_pkcs8(PrivateKey::generate(KeyType::Ed25519).unwrap().pkcs8_der()).unwrap()
}

/// A platform on a port of its own that answers each call with `number`.
struct Platform {
    port: u16,
    calls: Arc<Mutex<Vec<Request>>>,
    /// how its one connection ended
    end: Receiver<Result<(), String>>,
    thread: JoinHandle<()>,
}

impl Platform {
    fn with(config: Arc<ServerConfig>, number: u16) -> Self {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let calls = Arc::new(Mutex::new(Vec::new()));
        let (tx, end) = channel();
        let into = Arc::clone(&calls);
        let thread = std::thread::spawn(move || {
            let (s, _) = l.accept().unwrap();
            let done = standin::serve(
                s,
                config,
                1024 * 1024 + 4096,
                Duration::from_secs(5),
                &mut |r| {
                    into.lock().unwrap().push(r.clone());
                    number
                },
            );
            let _ = tx.send(done);
        });
        Self {
            port,
            calls,
            end,
            thread,
        }
    }

    fn new(own: &LinkKey, ca: &PublicKey, number: u16) -> Self {
        let ca = *ca;
        Self::with(
            standin::server(own, Arc::new(move |k| *k == ca)).unwrap(),
            number,
        )
    }

    fn open(&self, key: &LinkKey, peer: Peer) -> Result<Link, String> {
        Link::open("127.0.0.1", self.port, key, peer)
    }

    /// How the connection ended, and what arrived on it.
    fn end(self) -> (Result<(), String>, Vec<Request>) {
        let e = self.end.recv_timeout(Duration::from_secs(15)).unwrap();
        self.thread.join().unwrap();
        (
            e,
            Arc::try_unwrap(self.calls).unwrap().into_inner().unwrap(),
        )
    }
}

/// A key pair whose public half belongs to somebody else.
fn pretends(to_be: &LinkKey) -> LinkKey {
    key().with_public(*to_be.public())
}

#[test]
fn two_pinned_keys_and_the_bytes_arrive_as_they_were_sent() {
    let (ca, platform) = (key(), key());
    let p = Platform::new(&platform, ca.public(), 204);
    let mut l = p.open(&ca, Peer::Hash(platform.public().hash())).unwrap();
    assert_eq!(l.platform(), platform.public());
    let big: Vec<u8> = (0..1024 * 1024u32).map(|i| (i % 251) as u8).collect();
    assert_eq!(l.put(SNAPSHOT, b"signature\n", b"one"), Ok(204));
    assert_eq!(l.put(SNAPSHOT, b"signature\n", &big), Ok(204));
    drop(l);
    let (end, calls) = p.end();
    assert_eq!(end, Ok(()));
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].body, b"signature\none");
    assert_eq!(calls[1].body, [b"signature\n", big.as_slice()].concat());
    for c in &calls {
        assert_eq!((c.method.as_str(), c.path.as_str()), ("PUT", SNAPSHOT));
        assert_eq!(&c.from, ca.public());
    }
    // the same with the whole key pinned
    let p = Platform::new(&platform, ca.public(), 202);
    let mut l = p.open(&ca, Peer::Key(*platform.public())).unwrap();
    assert_eq!(l.put(SNAPSHOT, b"", b"x"), Ok(202));
}

#[test]
fn another_platform_is_told_nothing_not_even_the_public_key_of_the_ca() {
    let (ca, platform) = (key(), key());
    for peer in [
        Peer::Key(*platform.public()),
        Peer::Hash(platform.public().hash()),
    ] {
        let seen = Arc::new(Mutex::new(0));
        let count = Arc::clone(&seen);
        // it would take any CA
        let any = standin::server(
            &key(),
            Arc::new(move |_| {
                *count.lock().unwrap() += 1;
                true
            }),
        );
        let p = Platform::with(any.unwrap(), 204);
        assert!(p.open(&ca, peer).is_err());
        let (end, calls) = p.end();
        assert!(end.unwrap_err().starts_with("handshake"));
        assert!(calls.is_empty());
        assert_eq!(*seen.lock().unwrap(), 0);
    }
}

#[test]
fn a_platform_that_shows_the_right_key_and_does_not_hold_it_is_refused() {
    let (ca, platform) = (key(), key());
    let p = Platform::new(&pretends(&platform), ca.public(), 204);
    assert!(p.open(&ca, Peer::Key(*platform.public())).is_err());
    assert!(p.end().0.unwrap_err().starts_with("handshake"));
}

/// In TLS 1.3 the CA is done with its half of the handshake before the platform has looked at the
/// CA's key. So the refusal shows at the first call, and no call arrives.
#[test]
fn another_ca_is_refused_and_so_is_one_that_does_not_hold_its_key() {
    let (ca, platform) = (key(), key());
    for wrong in [key(), pretends(&ca)] {
        let p = Platform::new(&platform, ca.public(), 204);
        if let Ok(mut l) = p.open(&wrong, Peer::Key(*platform.public())) {
            assert!(l.put(SNAPSHOT, b"s", b"x").is_err());
        }
        let (end, calls) = p.end();
        assert!(end.unwrap_err().starts_with("handshake"));
        assert!(calls.is_empty());
    }
}

/// A side that offers a certificate. What is in it is not looked at.
#[derive(Debug)]
struct WithCertificate(Arc<CertifiedKey>);

impl ResolvesServerCert for WithCertificate {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }
}

impl ResolvesClientCert for WithCertificate {
    fn resolve(&self, _: &[&[u8]], _: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }

    fn has_certs(&self) -> bool {
        true
    }
}

#[test]
fn a_certificate_or_an_older_protocol_in_place_of_the_key_is_refused() {
    let (ca, platform) = (key(), key());
    for version in [&rustls::version::TLS13, &rustls::version::TLS12] {
        let config = ServerConfig::builder_with_provider(tls::provider())
            .with_protocol_versions(&[version])
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(WithCertificate(platform.certified())));
        let p = Platform::with(Arc::new(config), 204);
        assert!(p.open(&ca, Peer::Key(*platform.public())).is_err());
        assert!(p.end().0.is_err());
    }
}

/// Connect to a platform with any client configuration, and say something.
fn say_hello(config: ClientConfig, port: u16) -> std::io::Result<usize> {
    let name = rustls::pki_types::ServerName::try_from("127.0.0.1").unwrap();
    let conn = rustls::ClientConnection::new(Arc::new(config), name).unwrap();
    let tcp = TcpStream::connect(("127.0.0.1", port)).unwrap();
    let mut s = rustls::StreamOwned::new(conn, tcp);
    s.write_all(b"PUT / HTTP/1.1\r\nContent-Length: 0\r\n\r\n")?;
    s.read(&mut [0u8; 64])
}

#[test]
fn the_platform_refuses_a_client_without_a_key_or_with_a_certificate() {
    let (ca, platform) = (key(), key());
    for with_cert in [false, true] {
        let p = Platform::with(standin::server(&platform, Arc::new(|_| true)).unwrap(), 204);
        let b = ClientConfig::builder_with_provider(tls::provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(tls::pinned(Peer::Key(*platform.public())));
        let config = if with_cert {
            b.with_client_cert_resolver(Arc::new(WithCertificate(ca.certified())))
        } else {
            b.with_no_client_auth()
        };
        assert!(say_hello(config, p.port).is_err());
        let (end, calls) = p.end();
        assert!(end.unwrap_err().starts_with("handshake"));
        assert!(calls.is_empty());
    }
}

#[test]
fn only_an_ed25519_key_is_a_link_key() {
    let other = PrivateKey::generate(KeyType::from_profile("ec-p256").unwrap()).unwrap();
    assert!(LinkKey::from_pkcs8(other.pkcs8_der()).is_err());
    assert!(PublicKey::from_spki(&other.spki_der()).is_none());
    let k = PrivateKey::generate(KeyType::Ed25519).unwrap();
    let spki = k.spki_der();
    let p = PublicKey::from_spki(&spki).unwrap();
    assert_eq!((spki.len(), p.spki()), (44, spki.clone()));
    assert_eq!(
        crate::hex(&p.hash()),
        ca_pki::keys::sha256_hex(&spki).to_lowercase()
    );
    assert!(PublicKey::from_spki(&spki[..43]).is_none());
    assert!(PublicKey::from_spki(&[&spki[..], &[0]].concat()).is_none());
    // the same line as the CA's own code writes, and nothing but that line is read
    let line = ca_pki::sshsig::PublicKey::of(&k).unwrap().to_string();
    assert_eq!(p.to_string(), line);
    assert_eq!(PublicKey::from_openssh(&line), Some(p));
    for bad in [
        format!("{line} x"),
        format!(" {line}"),
        format!("{line}\n"),
        line.replace("ssh-", ""),
    ] {
        assert_eq!(PublicKey::from_openssh(&bad), None);
    }
}

/// The platform says no as soon as it has seen how long the body is, and does not read it.
#[test]
fn an_answer_that_comes_before_the_body_was_read_is_not_lost() {
    let (ca, platform) = (key(), key());
    let p = Platform::new(&platform, ca.public(), 204);
    let mut l = p.open(&ca, Peer::Key(*platform.public())).unwrap();
    let long = vec![b'x'; 8 * 1024 * 1024];
    assert_eq!(l.put(SNAPSHOT, b"", &long), Ok(413));
    drop(l);
    assert!(p.end().1.is_empty());
}

#[test]
fn a_platform_that_never_answers_or_answers_byte_by_byte_is_given_up() {
    let (ca, platform) = (key(), key());
    let accept = *ca.public();
    let config = standin::server(&platform, Arc::new(move |k| *k == accept)).unwrap();
    for slow in [false, true] {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let config = Arc::clone(&config);
        let t = std::thread::spawn(move || {
            let (s, _) = l.accept().unwrap();
            let conn = rustls::ServerConnection::new(config).unwrap();
            let mut s = rustls::StreamOwned::new(conn, s);
            let _ = s.read(&mut [0u8; 1024]);
            while slow && s.write_all(b"H").is_ok() && s.flush().is_ok() {
                std::thread::sleep(Duration::from_millis(50));
            }
            let _ = s.read(&mut [0u8; 1024]);
        });
        let mut c = Link::open("127.0.0.1", port, &ca, Peer::Key(*platform.public())).unwrap();
        c.answer_in(Duration::from_millis(400));
        let at = Instant::now();
        assert!(c.put(SNAPSHOT, b"s", b"x").is_err());
        assert!(at.elapsed() < Duration::from_secs(3));
        drop(c);
        t.join().unwrap();
    }
}
