//! The link between a CA and a platform that shows it: how signed snapshots leave the CA host.
//!
//! The CA connects, the platform answers with a number. The platform cannot ask for anything, and
//! nothing it sends is read but that number. Nothing here can read a file of the CA or sign for it:
//! a snapshot arrives with its signature and is passed on as it is.
//!
//! - [`string`]: what a person carries from the platform to the CA to pair the two
//! - [`pair`]: what the CA hands over at the pairing
//! - [`tls`]: the connection, with one pinned key on each side
//! - [`call`]: the two calls and their answers
//! - [`folder`]: where `ca` leaves what is to be sent, and finds how far it has come
//! - [`send`]: sending what waits there

pub mod call;
pub mod folder;
pub mod pair;
pub mod send;
#[cfg(any(test, feature = "standin"))]
pub mod standin;
pub mod string;
#[cfg(test)]
mod tests;
pub mod tls;

/// Lowercase hex.
pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// `N` bytes from exactly `2 * N` lowercase hex characters.
pub fn unhex<const N: usize>(s: &str) -> Option<[u8; N]> {
    let digit = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let b = s.as_bytes();
    if b.len() != N * 2 {
        return None;
    }
    let mut out = [0u8; N];
    for (o, [hi, lo]) in out.iter_mut().zip(b.as_chunks::<2>().0) {
        *o = digit(*hi)? << 4 | digit(*lo)?;
    }
    Some(out)
}
