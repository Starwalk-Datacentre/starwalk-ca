//! `ca_pki::csr::parse_pem`: a node's certificate request during `ca renew`
//! (renew/run.rs). A compromised or malicious node fully controls these
//! bytes; `der.rs`'s own module doc claims the reader never panics on them
//! — this is what checks that claim.
#![no_main]

use ca_pki::csr;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let _ = csr::parse_pem(&text);
    let _ = csr::parse_der(data);
});
