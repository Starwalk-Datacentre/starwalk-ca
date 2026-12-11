//! The control plane's login key for one node: what
//! `ssh-keygen -q -t ed25519 -C <comment> -N ""` writes.

use russh::keys::ssh_key::LineEnding;
use russh::keys::ssh_key::private::{Ed25519Keypair, KeypairData};
use russh::keys::{HashAlg, PrivateKey};
use zeroize::Zeroizing;

/// A new key pair.
pub struct NodeKey {
    /// the private key file (OpenSSH format, unencrypted)
    pub private_openssh: Zeroizing<String>,
    /// the `.pub` line: `ssh-ed25519 <base64> <comment>`
    pub public_line: String,
    /// `SHA256:<base64>` (what `ssh-keygen -lf` prints)
    pub fingerprint: String,
}

impl std::fmt::Debug for NodeKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeKey")
            .field("public_line", &self.public_line)
            .finish_non_exhaustive()
    }
}

/// A new ed25519 key pair with this comment, its seed from AWS-LC's RNG.
pub fn ed25519(comment: &str) -> Result<NodeKey, String> {
    let mut seed = Zeroizing::new([0u8; 32]);
    aws_lc_rs::rand::fill(seed.as_mut()).map_err(|_| "no random bytes for a key".to_owned())?;
    let pair = Ed25519Keypair::from_seed(&seed);
    let key = PrivateKey::new(KeypairData::Ed25519(pair), comment)
        .map_err(|e| format!("cannot make an ed25519 key: {e}"))?;
    let private_openssh = key
        .to_openssh(LineEnding::LF)
        .map_err(|e| format!("cannot encode the key: {e}"))?;
    let public_line = key
        .public_key()
        .to_openssh()
        .map_err(|e| format!("cannot encode the public key: {e}"))?;
    let fingerprint = key.public_key().fingerprint(HashAlg::Sha256).to_string();
    Ok(NodeKey {
        private_openssh,
        public_line,
        fingerprint,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_ssh_reads_back() {
        let k = ed25519("ca@web-01").ok().unwrap_or_else(|| unreachable!());
        assert!(
            k.private_openssh
                .starts_with("-----BEGIN OPENSSH PRIVATE KEY-----\n")
        );
        assert!(
            k.private_openssh
                .ends_with("-----END OPENSSH PRIVATE KEY-----\n")
        );
        assert!(
            k.public_line
                .starts_with("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI")
        );
        assert!(k.public_line.ends_with(" ca@web-01"));
        assert!(k.fingerprint.starts_with("SHA256:"));
        let back = russh::keys::decode_secret_key(&k.private_openssh, None)
            .ok()
            .unwrap_or_else(|| unreachable!());
        assert_eq!(
            back.public_key().to_openssh().ok().as_deref(),
            Some(k.public_line.as_str())
        );
        let b64 = k.public_line.split(' ').nth(1).unwrap_or_default();
        assert_eq!(
            crate::known_hosts::fingerprint("ssh-ed25519", b64).as_deref(),
            Some(k.fingerprint.as_str())
        );
    }
}
