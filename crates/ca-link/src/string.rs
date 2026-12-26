//! The pairing string: `swlink1:<host>:<port>:<key hash>:<secret>`.
//!
//! The platform makes it, a person carries it to the CA. It holds the hash of the platform's key, so
//! the CA knows whom it talks to before it sends anything, and a secret that works once.

use crate::unhex;

const BEGIN: &str = "swlink1";

/// A pairing string that is well formed.
#[derive(Clone, PartialEq, Eq)]
pub struct PairString {
    pub host: String,
    pub port: u16,
    /// SHA-256 of the platform's public key, as the 44 bytes of its SubjectPublicKeyInfo
    pub key_hash: [u8; 32],
    /// 32 lowercase hex characters
    pub secret: String,
}

/// Never with the secret.
impl std::fmt::Debug for PairString {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PairString")
            .field("host", &self.host)
            .field("port", &self.port)
            .finish_non_exhaustive()
    }
}

/// A lowercase DNS name whose last label is not a number, or an IPv4 address without leading zeros.
fn is_host(h: &str) -> bool {
    let digits = |l: &str| !l.is_empty() && l.bytes().all(|b| b.is_ascii_digit());
    let label = |l: &str| {
        (1..=63).contains(&l.len())
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    if h.is_empty() || h.len() > 253 || !h.split('.').all(label) {
        return false;
    }
    if h.rsplit('.').next().is_some_and(digits) {
        return h
            .parse::<std::net::Ipv4Addr>()
            .is_ok_and(|a| a.to_string() == h);
    }
    true
}

impl PairString {
    /// `None` for anything that is not exactly a string of this version.
    pub fn parse(s: &str) -> Option<Self> {
        let mut f = s.split(':');
        let (begin, host, port, hash, secret) =
            (f.next()?, f.next()?, f.next()?, f.next()?, f.next()?);
        if begin != BEGIN || f.next().is_some() || !is_host(host) {
            return None;
        }
        let n: u16 = port.parse().ok()?;
        if n == 0 || n.to_string() != port {
            return None;
        }
        unhex::<16>(secret)?;
        Some(Self {
            host: host.to_owned(),
            port: n,
            key_hash: unhex(hash)?,
            secret: secret.to_owned(),
        })
    }
}

/// What the platform shows, with the secret: so only the tests and the stand-ins can write it.
#[cfg(any(test, feature = "standin"))]
impl std::fmt::Display for PairString {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{BEGIN}:{}:{}:{}:{}",
            self.host,
            self.port,
            crate::hex(&self.key_hash),
            self.secret
        )
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const HASH: &str = "edf107ee986718251069d41d4f60e30b92d5fe202c3adbd6c51ddd75d3ca0e67";
    const SECRET: &str = "6ccfa4c45beea4f408ba0513ed36a30e";

    #[test]
    fn a_string_is_read_and_written_the_same() {
        for host in ["10.0.0.5", "platform", "h-1.example.net", "1a.b2"] {
            let s = format!("swlink1:{host}:9444:{HASH}:{SECRET}");
            let p = PairString::parse(&s).unwrap();
            assert_eq!((p.host.as_str(), p.port), (host, 9444));
            assert_eq!(p.to_string(), s);
            assert!(!format!("{p:?}").contains(SECRET));
        }
    }

    #[test]
    fn anything_else_is_refused_and_not_guessed() {
        let long = format!("{}.net", "a".repeat(64));
        for host in [
            "",
            "Platform",
            "-a",
            "a-",
            "a..b",
            "a.",
            ".a",
            "a_b",
            "10.0.0.05",
            "10.0.0",
            "10.0.0.256",
            "a.1",
            "::1",
            "[::1]",
            "a b",
            &long,
        ] {
            assert!(
                PairString::parse(&format!("swlink1:{host}:9444:{HASH}:{SECRET}")).is_none(),
                "{host}"
            );
        }
        for port in ["", "0", "65536", "09444", "+9444", "-1", "x", " 9444"] {
            assert!(
                PairString::parse(&format!("swlink1:h:{port}:{HASH}:{SECRET}")).is_none(),
                "{port}"
            );
        }
        let up = HASH.to_uppercase();
        for s in [
            format!("swlink2:h:9444:{HASH}:{SECRET}"),
            format!("SWLINK1:h:9444:{HASH}:{SECRET}"),
            format!("h:9444:{HASH}:{SECRET}"),
            format!("swlink1:h:9444:{HASH}"),
            format!("swlink1:h:9444:{HASH}:{SECRET}:x"),
            format!("swlink1:h:9444:{HASH}:{SECRET}\n"),
            format!(" swlink1:h:9444:{HASH}:{SECRET}"),
            format!("swlink1:h:9444:{up}:{SECRET}"),
            format!("swlink1:h:9444:{}:{SECRET}", &HASH[1..]),
            format!("swlink1:h:9444:{HASH}:{}", &SECRET[1..]),
            format!("swlink1:h:9444:{HASH}:{}g", &SECRET[1..]),
            String::new(),
        ] {
            assert!(PairString::parse(&s).is_none(), "{s}");
        }
    }
}
