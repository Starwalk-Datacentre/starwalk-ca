//! The two calls. The CA sends a signature and what it signs, and reads a number.

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;
use rustls::{ClientConnection, StreamOwned};

use crate::tls::{self, LinkKey, Peer, PublicKey};

pub const PAIR: &str = "/link/v1/pair";
pub const SNAPSHOT: &str = "/link/v1/snapshot";

/// The head of an answer is at most this long.
const MAX_HEAD: usize = 8192;

/// Connecting and the handshake.
const TO_CONNECT: Duration = Duration::from_secs(10);

/// One call, from its first byte to the answer.
const TO_ANSWER: Duration = Duration::from_secs(60);

/// A socket that gives up at a fixed time, however slowly the other side sends.
#[derive(Debug)]
pub(crate) struct Timed {
    pub(crate) tcp: TcpStream,
    pub(crate) until: Instant,
}

impl Timed {
    fn left(&self) -> std::io::Result<Duration> {
        self.until
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::TimedOut, "timed out"))
    }
}

/// A timeout of a socket shows as "would block".
fn timed_out(e: std::io::Error) -> std::io::Error {
    if e.kind() == std::io::ErrorKind::WouldBlock {
        return std::io::Error::new(std::io::ErrorKind::TimedOut, "timed out");
    }
    e
}

impl Read for Timed {
    fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        self.tcp.set_read_timeout(Some(self.left()?))?;
        self.tcp.read(b).map_err(timed_out)
    }
}

impl Write for Timed {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.tcp.set_write_timeout(Some(self.left()?))?;
        self.tcp.write(b).map_err(timed_out)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.tcp.flush()
    }
}

/// An open connection to the platform. Its key has been checked.
#[derive(Debug)]
pub struct Link {
    tls: StreamOwned<ClientConnection, Timed>,
    host: String,
    platform: PublicKey,
    answer_in: Duration,
}

impl Link {
    /// Connect and check the platform's key. Nothing about the CA is sent before that, not even its
    /// public link key.
    pub fn open(host: &str, port: u16, key: &LinkKey, peer: Peer) -> Result<Self, String> {
        let until = Instant::now() + TO_CONNECT;
        let config = tls::client(key, peer)?;
        let name = ServerName::try_from(host.to_owned()).map_err(|_| "not a host name")?;
        let mut conn = ClientConnection::new(config, name).map_err(|e| e.to_string())?;
        let mut sock = Timed {
            tcp: connect(host, port, until)?,
            until,
        };
        while conn.is_handshaking() {
            conn.complete_io(&mut sock).map_err(|e| no_handshake(&e))?;
        }
        if conn.alpn_protocol() != Some(tls::ALPN) {
            return Err("the platform does not speak the protocol of the link".into());
        }
        let platform = match conn.peer_certificates() {
            Some([k]) => PublicKey::from_spki(k),
            _ => None,
        }
        .ok_or("the platform sent no key")?;
        Ok(Self {
            tls: StreamOwned::new(conn, sock),
            host: format!("{host}:{port}"),
            platform,
            answer_in: TO_ANSWER,
        })
    }

    #[cfg(test)]
    pub(crate) fn answer_in(&mut self, d: Duration) {
        self.answer_in = d;
    }

    /// The platform's key, as it was checked.
    pub fn platform(&self) -> &PublicKey {
        &self.platform
    }

    /// Send a signature file and what it signs. Returns the status number. After an error, or a
    /// number of 400 or higher, the connection is not to be used again.
    pub fn put(&mut self, path: &str, signature: &[u8], signed: &[u8]) -> Result<u16, String> {
        self.tls.sock.until = Instant::now() + self.answer_in;
        let head = format!(
            "PUT {path} HTTP/1.1\r\nHost: {}\r\nContent-Length: {}\r\n\r\n",
            self.host,
            signature.len() + signed.len()
        );
        // A platform that says no before it has read everything closes the connection, and then the
        // rest cannot be written. Its answer may be there all the same.
        let sent = [head.as_bytes(), signature, signed]
            .iter()
            .try_for_each(|b| self.tls.write_all(b))
            .and_then(|()| self.tls.flush());
        let answer = answer(&mut self.tls);
        match (sent, answer) {
            (_, Ok(n)) if n >= 400 => Ok(n),
            // why the platform closed says more than that it did
            (Ok(()), a) | (Err(_), a @ Err(_)) => a,
            (Err(e), Ok(_)) => Err(format!("the connection ended while sending: {e}")),
        }
    }
}

/// Say that nothing more comes, so the platform can tell the end from a broken connection.
impl Drop for Link {
    fn drop(&mut self) {
        self.tls.sock.until = Instant::now() + Duration::from_secs(1);
        self.tls.conn.send_close_notify();
        let _ = self.tls.flush();
    }
}

fn no_handshake(e: &std::io::Error) -> String {
    let refused =
        rustls::Error::InvalidCertificate(rustls::CertificateError::ApplicationVerificationFailure);
    let why = e.get_ref().and_then(|e| e.downcast_ref::<rustls::Error>());
    if why == Some(&refused) {
        return "another key than the platform's answers there. Either it is another host, or the platform was set up again".into();
    }
    format!("no connection to the platform: {e}")
}

fn connect(host: &str, port: u16, until: Instant) -> Result<TcpStream, String> {
    let all = (host, port)
        .to_socket_addrs()
        .map_err(|_| format!("could not resolve host: {host}"))?;
    let mut why = format!("could not connect to {host} port {port}");
    for a in all {
        let Some(left) = until
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
        else {
            break;
        };
        match TcpStream::connect_timeout(&a, left) {
            Ok(s) => {
                let _ = s.set_nodelay(true);
                return Ok(s);
            }
            Err(e) => why = format!("could not connect to {host} port {port}: {e}"),
        }
    }
    Err(why)
}

/// Read the head of an answer. Only its number counts, and an answer that has more than a head is
/// refused.
fn answer(r: &mut dyn Read) -> Result<u16, String> {
    let mut got = Vec::new();
    let mut buf = [0u8; 1024];
    let end = loop {
        if let Some(i) = got.windows(4).position(|w| w == b"\r\n\r\n") {
            break i;
        }
        if got.len() > MAX_HEAD {
            return Err("the answer is too long".into());
        }
        let n = r
            .read(&mut buf)
            .map_err(|e| format!("no answer from the platform: {e}"))?;
        if n == 0 {
            return Err("the platform closed the connection without an answer".into());
        }
        got.extend_from_slice(buf.get(..n).unwrap_or_default());
    };
    let head = got
        .get(..end)
        .and_then(|h| std::str::from_utf8(h).ok())
        .ok_or("the answer is not HTTP")?;
    let mut lines = head.split("\r\n");
    let number = lines
        .next()
        .and_then(|l| l.strip_prefix("HTTP/1.1 "))
        .map(|l| l.split(' ').next().unwrap_or_default())
        .filter(|n| n.len() == 3 && n.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|n| n.parse::<u16>().ok())
        .ok_or("the answer is not HTTP")?;
    let mut length = None;
    for l in lines {
        let (k, v) = l.split_once(':').ok_or("the answer is not HTTP")?;
        match k.to_ascii_lowercase().as_str() {
            "content-length" => length = Some(v.trim()),
            "transfer-encoding" => return Err("the answer has a body".into()),
            _ => {}
        }
    }
    // HTTP allows no length with 204, so it may be missing there
    let empty = length == Some("0") || (length.is_none() && number == 204);
    if !empty || got.len() != end + 4 {
        return Err("the answer has a body".into());
    }
    match number {
        200..=299 | 400..=599 => Ok(number),
        _ => Err(format!(
            "the platform answered {number}, which is no answer to this"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::answer;

    #[test]
    fn an_answer_is_a_number_and_nothing_else() {
        let ok = |s: &str| answer(&mut s.as_bytes());
        assert_eq!(
            ok("HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n"),
            Ok(204)
        );
        assert_eq!(ok("HTTP/1.1 204\r\n\r\n"), Ok(204));
        assert_eq!(
            ok("HTTP/1.1 403 .\r\ncontent-length:0\r\nDate: x\r\n\r\n"),
            Ok(403)
        );
        let long = format!("HTTP/1.1 204 .\r\nA: {}\r\n\r\n", "x".repeat(20_000));
        for bad in [
            "",
            "HTTP/1.1 204 .\r\nContent-Length: 0\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi",
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n",
            "HTTP/1.1 200 OK\r\n\r\n",
            "HTTP/1.1 204 .\r\n\r\nmore",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
            "HTTP/1.1 302 .\r\nLocation: /\r\nContent-Length: 0\r\n\r\n",
            "HTTP/1.1 100 Continue\r\nContent-Length: 0\r\n\r\n",
            "HTTP/1.1 0204 .\r\nContent-Length: 0\r\n\r\n",
            "HTTP/1.1 999 .\r\nContent-Length: 0\r\n\r\n",
            "HTTP/1.0 204 .\r\nContent-Length: 0\r\n\r\n",
            "SSH-2.0-OpenSSH_10.0\r\n\r\n",
            &long,
        ] {
            assert!(ok(bad).is_err(), "{bad:?}");
        }
    }
}
