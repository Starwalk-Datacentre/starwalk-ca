//! What the CA hands over at the pairing: a short text, signed by its export key.
//!
//! The signature covers the link key too. So the one fingerprint that a person compares, that of the
//! export key, vouches for both.

use crate::tls::PublicKey;

/// The namespace of its signature, and what `format` says.
pub const FORMAT: &str = "starwalk-ca-pair";

/// How much of the CA the platform is shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shows {
    Own,
    All,
}

impl Shows {
    pub fn word(self) -> &'static str {
        match self {
            Self::Own => "own",
            Self::All => "all",
        }
    }

    pub fn from_word(w: &str) -> Option<Self> {
        match w {
            "own" => Some(Self::Own),
            "all" => Some(Self::All),
            _ => None,
        }
    }
}

#[derive(Clone)]
pub struct Document<'a> {
    /// from the pairing string
    pub secret: &'a str,
    /// the CA's id
    pub ca: &'a str,
    /// the CA's name as it is; it is made to fit here
    pub ca_name: &'a str,
    /// the key that signs this and the snapshots, as `ssh-ed25519 <base64>`
    pub export_key: &'a str,
    pub link_key: &'a PublicKey,
    /// the platform's key, as the CA saw it: so this is of no use at another platform
    pub platform_key: &'a PublicKey,
    /// the reader's id, new at each pairing
    pub reader: &'a str,
    pub shows: Shows,
}

/// Never with the secret.
impl std::fmt::Debug for Document<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Document")
            .field("ca", &self.ca)
            .field("reader", &self.reader)
            .field("shows", &self.shows)
            .finish_non_exhaustive()
    }
}

/// A name as the document can hold it: 1 to 200 characters from 0x20 to 0x7E, no space at the ends.
/// It is a label and is never compared.
fn label(name: &str) -> String {
    let fits: String = name
        .chars()
        .map(|c| if matches!(c, ' '..='~') { c } else { '?' })
        .collect();
    let cut: String = fits.trim_matches(' ').chars().take(200).collect();
    match cut.trim_end_matches(' ') {
        "" => "?".to_owned(),
        s => s.to_owned(),
    }
}

impl Document<'_> {
    /// The text that is signed.
    pub fn text(&self) -> String {
        format!(
            "format = {FORMAT}\nversion = 1\nsecret = {}\nca = {}\nca_name = {}\nexport_key = {}\nlink_key = {}\nplatform_key = {}\nreader = {}\nshows = {}\n",
            self.secret,
            self.ca,
            label(self.ca_name),
            self.export_key,
            self.link_key,
            self.platform_key,
            self.reader,
            self.shows.word()
        )
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// An example that was made and signed on the platform's side. Both sides write the same bytes, or
    /// the signature would not fit.
    #[test]
    fn an_example_of_the_other_side_is_met_byte_for_byte() {
        let export =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGvvA7DVh1B870UdopI0Atw9uIkUJqfm/2rvDbL8L1bs";
        let link = PublicKey::from_openssh(
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINBiqPdCfKrfHobhiSRU8uCyQpl+VWB+fGw3aq9GgcCm",
        )
        .unwrap();
        let platform = PublicKey::from_openssh(
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBXBep0yfAxM8cyM9zEgfnSr9IIT0N3beXsyhfMdQG8s",
        )
        .unwrap();
        let d = Document {
            secret: "6ccfa4c45beea4f408ba0513ed36a30e",
            ca: "82f962017d210a2e3d63e1eb730446e5",
            ca_name: "Example CA",
            export_key: export,
            link_key: &link,
            platform_key: &platform,
            reader: "675ca69cbda9648b2eead68b7540ba48",
            shows: Shows::Own,
        };
        let text = d.text();
        assert_eq!(text.len(), 475);
        let sig = "-----BEGIN SSH SIGNATURE-----\n\
            U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAga+8DsNWHUHzvRR2ikjQC3D24iR\n\
            Qmp+b/au8NsvwvVuwAAAAQc3RhcndhbGstY2EtcGFpcgAAAAAAAAAGc2hhNTEyAAAAUwAA\n\
            AAtzc2gtZWQyNTUxOQAAAED2U4SFAf7z5BW2HwuCdeSxWuDZVI8kohnaHOVDd+55aj5YZQ\n\
            zlA1XM1B2kVW+sAxEvtj8mzj6cAJZl/mWUN1QC\n\
            -----END SSH SIGNATURE-----\n";
        let key = ca_pki::sshsig::PublicKey::from_openssh(export).unwrap();
        ca_pki::sshsig::verify(
            text.as_bytes(),
            sig.as_bytes(),
            FORMAT,
            std::slice::from_ref(&key),
        )
        .unwrap();
        // and so is the hash of the platform's key, as its pairing string has it
        assert_eq!(
            crate::hex(&platform.hash()),
            "edf107ee986718251069d41d4f60e30b92d5fe202c3adbd6c51ddd75d3ca0e67"
        );
        assert!(!format!("{d:?}").contains(d.secret));
    }

    #[test]
    fn a_name_is_made_to_fit() {
        let long = "x".repeat(300);
        let spaces = format!("{} {}", "x".repeat(199), "y".repeat(50));
        for (name, want) in [
            ("Example CA", "Example CA"),
            ("Zürich\nCA", "Z?rich?CA"),
            ("  a b  ", "a b"),
            ("", "?"),
            ("   ", "?"),
            (long.as_str(), &long[..200]),
            // cut right behind a space
            (spaces.as_str(), &spaces[..199]),
        ] {
            assert_eq!(label(name), want);
        }
    }
}
