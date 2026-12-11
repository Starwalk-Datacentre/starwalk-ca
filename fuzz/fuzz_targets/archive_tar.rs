//! `gunzip`/`untar`: the tar.gz reader shared by `ca backup`/`restore`, the HA
//! payload (`ha recv`'s forced command) and `ca upgrade`'s downloaded
//! tarball — three different hostile actors (a backup file handed back in,
//! an HA peer, a downloaded release) feeding the same parser. Limits are
//! kept small here so a slow path (a crafted decompression-bomb-shaped
//! input) still fails fast instead of burning the whole fuzz budget on one
//! input; the bound-checking logic exercised is the same regardless of the
//! actual limit value a caller picks.
#![no_main]

use ca_core::archive::{self, Limits};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(gz) = archive::gunzip(data, 8 << 20) else {
        return;
    };
    let _ = archive::untar(
        &gz,
        Limits {
            max_bytes: 8 << 20,
            max_entries: 10_000,
        },
    );
});
