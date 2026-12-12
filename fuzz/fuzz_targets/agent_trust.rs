//! `trust`: the CA bundle a node is sent.
#![no_main]

use ca_agent::{certs_of, check_trust};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if check_trust(data).is_ok() {
        let certs = certs_of(&String::from_utf8_lossy(data));
        assert!((1..=16).contains(&certs.len()));
        assert!(certs[0].is_ca());
    }
});
