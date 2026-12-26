//! Sending what waits for a platform: in order, one at a time, the next only after a 204.
//!
//! A file counts as sent when the platform has said so and that is on this host's disk. If the answer
//! is lost, or this program is stopped in between, the same file goes out again with the same bytes.

use std::fs::File;
use std::io::Read as _;
use std::path::Path;
use std::time::Duration;

use ca_core::store::Lock;
use ca_core::time::{Utc, now};

use crate::call::{Link, SNAPSHOT};
use crate::folder::{Folder, Paired, Problem, Sent};
use crate::tls::{LinkKey, Peer};

/// The longest signature file and the longest snapshot a platform takes.
pub const MAX_SIGNATURE: u64 = 4096;
pub const MAX_SNAPSHOT: u64 = 1024 * 1024;

fn load(p: &Path, max: u64) -> Result<Vec<u8>, String> {
    let bad = |e: std::io::Error| format!("cannot read {}: {e}", p.display());
    let mut b = Vec::new();
    File::open(p)
        .map_err(bad)?
        .take(max + 1)
        .read_to_end(&mut b)
        .map_err(bad)?;
    if b.len() as u64 > max {
        return Err(format!("{} is too long to be sent", p.display()));
    }
    Ok(b)
}

/// Send everything that waits for this platform. What the platform said, or did not say, is in the
/// `Sent` that comes back and on disk. `Err`: something on this host is in the way.
pub fn waiting(f: &Folder, id: &str, patience: Duration) -> Result<Sent, String> {
    // two at once would send the same file twice, and the platform keeps one connection
    let _lock = Lock::acquire(&f.state().join("send.lock"), patience)
        .map_err(|_| "another run is sending")?;
    let paired = Paired::load(f, id).map_err(|e| e.to_string())?;
    let mut sent = Sent::load(f, id).map_err(|e| {
        format!("it is not known what was sent ({e}). Remove this link and pair again")
    })?;
    let files = f.waiting(id, sent.seq).map_err(|e| e.to_string())?;
    if files.is_empty() {
        return Ok(sent);
    }
    let key = std::fs::read(f.key_file(id))
        .map_err(|e| e.to_string())
        .and_then(|k| LinkKey::from_pkcs8(&k))
        .map_err(|e| format!("the link key: {e}. Remove this link and pair again"))?;

    let stamp = || Some(Utc::from_unix(now()).iso());
    let keep = |s: &Sent| {
        s.save(f, id)
            .map_err(|e| format!("cannot write what was sent: {e}"))
    };
    let failed = |mut s: Sent, p: Problem| {
        s.tried_at = stamp();
        s.failures = s.failures.saturating_add(1);
        s.problem = Some(p);
        keep(&s)?;
        Ok(s)
    };
    let mut link = match Link::open(
        &paired.host,
        paired.port,
        &key,
        Peer::Key(paired.platform_key),
    ) {
        Ok(l) => l,
        Err(e) => return failed(sent, Problem::Connect(e)),
    };
    for n in files {
        let file = f.outbox(id).join(format!("{n}.json"));
        let signature = load(&file.with_extension("json.sig"), MAX_SIGNATURE)?;
        let snapshot = load(&file, MAX_SNAPSHOT)?;
        match link.put(SNAPSHOT, &signature, &snapshot) {
            Ok(204) => {
                sent = Sent {
                    seq: n,
                    at: stamp(),
                    tried_at: stamp(),
                    failures: 0,
                    problem: None,
                };
                keep(&sent)?;
            }
            Ok(number) => return failed(sent, Problem::Answer(number)),
            Err(e) => return failed(sent, Problem::Closed(e)),
        }
    }
    Ok(sent)
}
