//! `ca_pki::sshsig`: a signature file from outside, over a message from outside.
//! The input is read as the file, as what is inside its base64 (which random
//! bytes would hardly ever get through), and as a public key.
#![no_main]

use std::sync::LazyLock;

use ca_core::b64;
use ca_pki::sshsig::{PublicKey, verify};
use libfuzzer_sys::fuzz_target;

/// One key of each type, from the cases.
static KEYS: LazyLock<Vec<PublicKey>> = LazyLock::new(|| {
    [
        include_str!("../../tests/fixtures/sshsig/horizon/sshsig/valid-key-among-several.keys"),
        include_str!("../../tests/fixtures/sshsig/p256/valid-touch.keys"),
    ]
    .iter()
    .flat_map(|t| t.lines())
    .filter_map(PublicKey::from_openssh)
    .collect()
});

fuzz_target!(|data: &[u8]| {
    let _ = verify(b"", data, "starwalk-list", &KEYS);
    let mut file = String::from("-----BEGIN SSH SIGNATURE-----\n");
    for line in b64::encode(data, true).as_bytes().chunks(70) {
        file.push_str(&String::from_utf8_lossy(line));
        file.push('\n');
    }
    file.push_str("-----END SSH SIGNATURE-----\n");
    let _ = verify(b"", file.as_bytes(), "starwalk-list", &KEYS);
    if let Some(key) = PublicKey::from_openssh(&String::from_utf8_lossy(data)) {
        // a key that is read is written the same way
        assert_eq!(PublicKey::from_openssh(&key.to_string()), Some(key));
    }
});
