//! `crl`: the revocation list a node is sent. Input: the PEM text of the request, a NUL, the trust
//! bundle, a NUL, the list that is on the node.
#![no_main]

use ca_agent::{certs_of, crl};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut parts = data.splitn(3, |b| *b == 0);
    let input = parts.next().unwrap_or_default();
    let bundle = certs_of(&String::from_utf8_lossy(parts.next().unwrap_or_default()));
    let have = crl::lists_of(&String::from_utf8_lossy(parts.next().unwrap_or_default()));
    // the seeds are valid for three days from the time they were made
    let now = ca_core::time::now();
    if let Ok(lists) = crl::check(input, &bundle, &have, now) {
        assert!((1..=4).contains(&lists.len()));
        let (_, until) = crl::facts(&lists).expect("a list that is taken has a number and an end");
        assert!(until > now);
        // what is written reads back as the same lists, and as nothing else
        let file = crl::file_of(&lists);
        assert!(certs_of(&file).is_empty());
        assert_eq!(crl::lists_of(&file).len(), lists.len());
        // and it may be sent again
        assert!(crl::check(input, &bundle, &lists, now).is_ok());
    }
});
