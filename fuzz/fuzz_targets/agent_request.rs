//! The request line a node's agent is sent (SSH_ORIGINAL_COMMAND).
#![no_main]

use ca_agent::{Request, dec_cmp};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // the agent sees the request the way the OS hands it over: lossily as UTF-8
    let line = String::from_utf8_lossy(data);
    let Ok(r) = Request::parse(&line) else {
        return;
    };
    let allowed = |w: &str| {
        !w.is_empty()
            && w.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._:,*-".contains(&b))
    };
    assert!((1..=9).contains(&r.epoch.len()));
    assert!(r.epoch.bytes().all(|b| b.is_ascii_digit()));
    assert!(r.verb.is_empty() || allowed(r.verb));
    assert!(r.args.iter().all(|a| allowed(a)));
    // the epoch order is a total order that agrees with the numbers
    let n: u64 = r.epoch.parse().unwrap_or(0);
    for other in ["0", "1", "000000042", "999999999", r.verb] {
        // (the reference is u64, so only numbers that fit one)
        if let Ok(m) = other.parse::<u64>() {
            assert_eq!(dec_cmp(r.epoch, other), n.cmp(&m));
            assert_eq!(dec_cmp(other, r.epoch), m.cmp(&n));
        }
    }
});
