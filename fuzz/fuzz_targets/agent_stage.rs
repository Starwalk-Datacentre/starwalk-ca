//! `stage`: a certificate and its chain on stdin, checked against the staged
//! key and the node's trust bundle (which itself came from the control plane).
//! The input is the stdin, then a NUL, then the trust bundle.
#![no_main]

use ca_agent::{stage_cert, stage_chains};
use ca_pki::x509::Cert;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let (input, bundle) = match data.iter().position(|&b| b == 0) {
        Some(i) => (&data[..i], &data[i + 1..]),
        None => (data, &b""[..]),
    };
    let _ = stage_cert(input, None);
    let Some(cert) = Cert::first_pem(&String::from_utf8_lossy(input)) else {
        return;
    };
    // what the agent reports about a certificate, and the chain check with a
    // key that matches
    let _ = (
        cert.serial_hex(),
        cert.not_before(),
        cert.not_after(),
        cert.is_ca(),
    );
    let _ = (cert.subject(), cert.issuer(), cert.san_eku_lines());
    let spki = cert.spki_der();
    if let Ok(c) = stage_cert(input, spki.as_deref()) {
        for now in [0, 1_700_000_000, i64::MAX] {
            let _ = stage_chains(&c, input, bundle, now);
        }
    }
});
