//! The root pin: `/etc/ca-agent/root.pin` names the root key or keys this node accepts a trust
//! bundle under. Without it a taken control plane could push a root of its own with `trust`, and
//! the node's services would accept what that root signs for as long as the node lives.
//!
//! The file is root-owned text, one pin per line (`sha256:` and 64 lower-case hex digits of the
//! SHA-256 of the root's public key), `#` starts a comment. The installer writes it: from the CA
//! at enrollment, or from the root already on the node at the first upgrade that has this
//! feature. Nothing the control plane can send changes it.

use std::os::unix::fs::MetadataExt as _;
use std::path::PathBuf;

use ca_pki::x509::Cert;

use crate::Layout;

/// What the node has for a pin.
#[derive(Debug, PartialEq, Eq)]
pub enum State {
    /// No pin file: the node accepts any bundle, as before the feature.
    Absent,
    /// The pins, all valid.
    Pins(Vec<String>),
    /// A file is there and cannot be relied on. `trust` is refused, never waved through.
    Bad(String),
}

pub fn path(lay: &Layout) -> PathBuf {
    lay.conf_dir.join("root.pin")
}

/// `sha256:` and 64 lower-case hex digits.
pub fn valid_pin(s: &str) -> bool {
    s.strip_prefix("sha256:")
        .is_some_and(|h| h.len() == 64 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
}

/// The pins of a file's text. Any line that is not blank, a comment or a pin makes it invalid,
/// and so does a file with no pin in it.
pub fn parse(text: &str) -> Result<Vec<String>, String> {
    let mut pins = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if !valid_pin(line) {
            return Err(format!(
                "root.pin line {} is not a pin (sha256: and 64 hex digits)",
                i + 1
            ));
        }
        if !pins.iter().any(|p| p == line) {
            pins.push(line.to_owned());
        }
    }
    if pins.is_empty() {
        return Err("root.pin holds no pin".into());
    }
    Ok(pins)
}

/// The node's pins. On a real node the file must be a plain file owned by root that nobody else
/// can write; a file the cert user could change would pin nothing.
pub fn load(lay: &Layout) -> State {
    load_file(&path(lay), !lay.is_test())
}

/// `load` for one file. `strict` is the real node's rule (owned by root, writable by no one else);
/// tests relocate the agent and run as whoever they are.
fn load_file(p: &std::path::Path, strict: bool) -> State {
    let meta = match std::fs::symlink_metadata(p) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return State::Absent,
        Err(e) => return State::Bad(format!("cannot read root.pin: {e}")),
    };
    if !meta.is_file() {
        return State::Bad("root.pin is not a plain file".into());
    }
    if strict && (meta.uid() != 0 || meta.mode() & 0o022 != 0) {
        return State::Bad(
            "root.pin must be owned by root and writable by no one else; it is not, so it pins nothing"
                .into(),
        );
    }
    match std::fs::read(p) {
        Ok(b) => match parse(&String::from_utf8_lossy(&b)) {
            Ok(pins) => State::Pins(pins),
            Err(m) => State::Bad(m),
        },
        Err(e) => State::Bad(format!("cannot read root.pin: {e}")),
    }
}

/// A trust bundle is acceptable under `pins` when it holds a self-signed root with a pinned key,
/// and every other certificate in it is signed, directly or through other certificates of the
/// bundle, by that root. A bundle that adds a second, unrelated root is refused: the node's
/// services would trust what it signs. A cross signed certificate (a new root's key signed by the
/// pinned root) chains, so a rotation can arrive that way.
pub fn check(pins: &[String], bundle: &[Cert]) -> Result<(), String> {
    let mut trusted: Vec<&Cert> = bundle
        .iter()
        .filter(|c| c.is_self_signed() && c.key_pin().is_some_and(|k| pins.contains(&k)))
        .collect();
    if trusted.is_empty() {
        return Err(format!(
            "the bundle does not hold the root this node pins ({}). If the CA was replaced on purpose, put the new root's pin in /etc/ca-agent/root.pin on this node ('ca trust show --pin' prints it)",
            pins.join(", ")
        ));
    }
    let mut rest: Vec<&Cert> = bundle
        .iter()
        .filter(|c| !trusted.iter().any(|t| t.der() == c.der()))
        .collect();
    // keep adding what chains to something already trusted, until nothing more does
    loop {
        let (chained, unchained): (Vec<&Cert>, Vec<&Cert>) = rest
            .into_iter()
            .partition(|c| trusted.iter().any(|t| t.is_ca() && c.signed_by(t)));
        let progress = !chained.is_empty();
        trusted.extend(chained);
        rest = unchained;
        if !progress {
            break;
        }
    }
    if let Some(c) = rest.first() {
        return Err(format!(
            "the bundle holds a certificate that does not chain to the pinned root: {} ({}). The node keeps the trust it has",
            c.subject(),
            c.key_pin().unwrap_or_default()
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const PIN_A: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const PIN_B: &str = "sha256:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

    #[test]
    fn a_pin_is_sha256_and_64_lower_case_hex() {
        assert!(valid_pin(PIN_A));
        assert!(!valid_pin("sha256:0123"));
        assert!(!valid_pin(&PIN_A.to_uppercase()));
        assert!(!valid_pin(&format!("{PIN_A}0")));
        assert!(!valid_pin(&PIN_A.replace("sha256:", "sha1:")));
        assert!(!valid_pin(""));
    }

    #[test]
    fn the_file_is_pins_comments_and_blank_lines_only() {
        let text =
            format!("# written at enrollment\n\n{PIN_A}  # Lab CA Root\n  {PIN_B}\n{PIN_A}\n");
        assert_eq!(
            parse(&text).unwrap(),
            vec![PIN_A.to_owned(), PIN_B.to_owned()]
        );
    }

    #[test]
    fn a_file_others_can_write_is_not_relied_on() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = std::env::temp_dir().join(format!("ca-agent-pin-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("root.pin");
        std::fs::write(&file, format!("{PIN_A}\n")).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o664)).unwrap();
        // group writable: refused on a real node, whoever owns it; a relocated test agent reads it
        assert!(matches!(load_file(&file, true), State::Bad(m) if m.contains("owned by root")));
        assert_eq!(load_file(&file, false), State::Pins(vec![PIN_A.to_owned()]));
        // a link to a file is not the file
        let link = dir.join("link.pin");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        assert!(matches!(load_file(&link, false), State::Bad(m) if m.contains("plain file")));
        assert_eq!(load_file(&dir.join("absent.pin"), true), State::Absent);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_file_that_is_not_all_pins_pins_nothing() {
        assert!(parse("").unwrap_err().contains("no pin"));
        assert!(parse("# only a comment\n").unwrap_err().contains("no pin"));
        let e = parse(&format!("{PIN_A}\nnot a pin\n")).unwrap_err();
        assert!(e.contains("line 2"), "{e}");
        assert!(parse(&format!("{PIN_A} extra")).is_err());
    }
}
