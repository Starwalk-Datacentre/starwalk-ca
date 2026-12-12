//! The managed `known_hosts`: which host keys are pinned for a node, as
//! `ssh-keygen -F <host> -f <file>` finds them (lib/ssh.sh `ssh_pinned_keys`),
//! and their `SHA256:` fingerprints as `ssh-keygen -l` prints them.
//!
//! Host fields may list several comma-separated patterns (`*` and `?`
//! wildcards, `!` negation) or be hashed (`|1|salt|hmac-sha1`). Marker lines
//! (`@cert-authority`, `@revoked`) do not pin a key and are skipped.

use std::path::Path;

use aws_lc_rs::{digest, hmac};
use ca_core::b64;

/// `host` for port 22, `[host]:port` otherwise.
pub fn host_pattern(host: &str, port: &str) -> String {
    if port == "22" {
        host.to_owned()
    } else {
        format!("[{host}]:{port}")
    }
}

/// OpenSSH's `match_pattern`: `*` any run, `?` one character.
fn wildcard(s: &[u8], p: &[u8]) -> bool {
    match p.split_first() {
        None => s.is_empty(),
        Some((b'*', rest)) => (0..=s.len()).any(|i| s.get(i..).is_some_and(|t| wildcard(t, rest))),
        Some((&c, rest)) => s
            .split_first()
            .is_some_and(|(&h, t)| (c == b'?' || c == h) && wildcard(t, rest)),
    }
}

/// `match_hostname`: true if a pattern matches and no negated one does.
fn match_list(name: &str, list: &str) -> bool {
    let name = name.to_ascii_lowercase();
    let mut hit = false;
    for pat in list.split(',') {
        let (neg, pat) = match pat.strip_prefix('!') {
            Some(p) => (true, p),
            None => (false, pat),
        };
        if wildcard(name.as_bytes(), pat.to_ascii_lowercase().as_bytes()) {
            if neg {
                return false;
            }
            hit = true;
        }
    }
    hit
}

/// A hashed host field `|1|<salt>|<hash>` matches `name`.
fn match_hashed(name: &str, field: &str) -> bool {
    let Some(rest) = field.strip_prefix("|1|") else {
        return false;
    };
    let Some((salt, hash)) = rest.split_once('|') else {
        return false;
    };
    let (Some(salt), Some(hash)) = (b64::decode(salt), b64::decode(hash)) else {
        return false;
    };
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &salt);
    hmac::verify(&key, name.as_bytes(), &hash).is_ok()
}

/// The `type key` pairs pinned for a host pattern, sorted and unique.
pub fn pinned_keys(file: &Path, pattern: &str) -> Vec<(String, String)> {
    let Ok(bytes) = std::fs::read(file) else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&bytes);
    let mut keys: Vec<(String, String)> = Vec::new();
    for line in text.lines() {
        let fields: Vec<&str> = line.split_ascii_whitespace().collect();
        let [hosts, ktype, key, ..] = fields.as_slice() else {
            continue;
        };
        if hosts.starts_with('#') || hosts.starts_with('@') {
            continue;
        }
        let hit = if hosts.starts_with('|') {
            match_hashed(pattern, hosts)
        } else {
            match_list(pattern, hosts)
        };
        if hit {
            keys.push(((*ktype).to_owned(), (*key).to_owned()));
        }
    }
    // sort -u on "type key" lines
    keys.sort_by(|a, b| format!("{} {}", a.0, a.1).cmp(&format!("{} {}", b.0, b.1)));
    keys.dedup();
    keys
}

/// `ssh-keygen -R <pattern> -f <file>`: drop every line pinning a key for the
/// host pattern; comments and other hosts stay. The file keeps its mode and
/// owner and is replaced atomically. Nothing happens if nothing matches.
pub fn unpin(file: &Path, pattern: &str) -> std::io::Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let Ok(bytes) = std::fs::read(file) else {
        return Ok(());
    };
    let text = String::from_utf8_lossy(&bytes);
    let mut kept = String::new();
    let mut removed = false;
    for line in text.split_inclusive('\n') {
        let fields: Vec<&str> = line.split_ascii_whitespace().collect();
        let hit = match fields.as_slice() {
            [hosts, _, _, ..] if !hosts.starts_with('#') && !hosts.starts_with('@') => {
                if hosts.starts_with('|') {
                    match_hashed(pattern, hosts)
                } else {
                    match_list(pattern, hosts)
                }
            }
            _ => false,
        };
        if hit {
            removed = true;
        } else {
            kept.push_str(line);
        }
    }
    if !removed {
        return Ok(());
    }
    let meta = std::fs::metadata(file)?;
    let tmp = ca_core::store::stage(file, ".known_hosts.", kept.as_bytes())?;
    let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(meta.mode() & 0o7777));
    if ca_core::store::is_root() {
        ca_core::store::chown_ids(&tmp, meta.uid(), meta.gid());
    }
    std::fs::rename(&tmp, file).inspect_err(|_| {
        let _ = std::fs::remove_file(&tmp);
    })
}

/// `ssh-keygen -lf`: `SHA256:<unpadded base64>`, if the key parses as its type.
pub fn fingerprint(ktype: &str, key_b64: &str) -> Option<String> {
    let blob = b64::decode(key_b64)?;
    // the blob starts with its own type name; ssh-keygen rejects a mismatch
    let len = u32::from_be_bytes(blob.get(..4)?.try_into().ok()?) as usize;
    let name = blob.get(4..4 + len)?;
    if name != ktype.as_bytes() || blob.len() <= 4 + len {
        return None;
    }
    let d = digest::digest(&digest::SHA256, &blob);
    Some(format!("SHA256:{}", b64::encode(d.as_ref(), false)))
}

/// The fingerprints of the keys pinned for a node, space separated (as the
/// Bash version shows them), empty if none.
pub fn pinned_fingerprints(file: &Path, host: &str, port: &str) -> Vec<String> {
    pinned_keys(file, &host_pattern(host, port))
        .iter()
        .filter_map(|(t, k)| fingerprint(t, k))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patterns() {
        assert!(match_list("10.0.0.5", "10.0.0.5"));
        assert!(match_list("[10.0.0.5]:2222", "x,[10.0.0.5]:2222"));
        assert!(!match_list("[10.0.0.5]:2222", "10.0.0.5"));
        assert!(match_list("web.example", "*.EXAMPLE"));
        assert!(!match_list("web.example", "*.example,!web.example"));
        assert!(match_list("a1", "a?"));
    }

    #[test]
    fn hashed_entry() {
        // |1|salt|hash for "localhost", from ssh-keygen -H
        let salt = b64::encode(b"0123456789abcdefghij", true);
        let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, b"0123456789abcdefghij");
        let tag = hmac::sign(&key, b"localhost");
        let field = format!("|1|{salt}|{}", b64::encode(tag.as_ref(), true));
        assert!(match_hashed("localhost", &field));
        assert!(!match_hashed("otherhost", &field));
    }

    #[test]
    fn fingerprints() {
        // an ed25519 public key and its ssh-keygen -l fingerprint
        let key = "AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";
        let fp = fingerprint("ssh-ed25519", key);
        assert!(
            fp.as_deref()
                .is_some_and(|f| f.starts_with("SHA256:") && f.len() == 50)
        );
        assert_eq!(fingerprint("ssh-rsa", key), None);
        assert_eq!(fingerprint("ssh-ed25519", "!!"), None);
    }
}
