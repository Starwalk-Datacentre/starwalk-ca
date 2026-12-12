//! Writing files the way lib/registry.sh, lib/state.sh and lib/templates.sh do:
//! under an `flock(2)` lock on the same lock files (so a Bash `ca` and this one
//! never write at once), to a fresh temporary file in the same directory, then
//! renamed into place — a crash or Ctrl-C never leaves a half-written file.

use std::fs::{File, OpenOptions};
use std::io::Write as _;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rustix::fs::{FlockOperation, Gid, Uid};

/// A held `flock` lock; released when dropped (the file is closed).
#[derive(Debug)]
pub struct Lock {
    _file: File,
}

/// Why a lock was not taken.
#[derive(Debug)]
pub enum LockError {
    /// the lock file could not be opened
    Open(std::io::Error),
    /// someone else held it for the whole wait
    Busy,
}

impl Lock {
    /// `exec {fd}>file; flock -w <wait> $fd` — open (create, truncate) and lock.
    pub fn acquire(path: &Path, wait: Duration) -> Result<Self, LockError> {
        let file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o666)
            .open(path)
            .map_err(LockError::Open)?;
        let start = Instant::now();
        loop {
            match rustix::fs::flock(&file, FlockOperation::NonBlockingLockExclusive) {
                Ok(()) => return Ok(Self { _file: file }),
                Err(_) if start.elapsed() < wait => std::thread::sleep(Duration::from_millis(50)),
                Err(_) => return Err(LockError::Busy),
            }
        }
    }

    /// `flock -n`: take it now or not at all.
    pub fn try_acquire(path: &Path) -> Option<Self> {
        Self::acquire(path, Duration::ZERO).ok()
    }
}

/// Six random characters from `[A-Za-z0-9]`, as mktemp uses.
fn random_suffix() -> String {
    const ALNUM: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut b = [0u8; 6];
    if rustix::rand::getrandom(&mut b, rustix::rand::GetRandomFlags::empty()).is_err() {
        // never reached on Linux ≥ 3.17; the name still has to be new (create_new)
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos());
        b = t
            .to_le_bytes()
            .repeat(2)
            .get(..6)
            .and_then(|s| s.try_into().ok())
            .unwrap_or([0; 6]);
    }
    b.iter()
        .map(|x| {
            char::from(
                ALNUM
                    .get(usize::from(*x) % ALNUM.len())
                    .copied()
                    .unwrap_or(b'X'),
            )
        })
        .collect()
}

/// A temporary file `<dir>/<prefix><6 random>` created exclusively, mode 0600.
pub fn temp_in(dir: &Path, prefix: &str) -> std::io::Result<(PathBuf, File)> {
    let mut last = None;
    for _ in 0..100 {
        let p = dir.join(format!("{prefix}{}", random_suffix()));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&p)
        {
            Ok(f) => return Ok((p, f)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => last = Some(e),
            Err(e) => return Err(e),
        }
    }
    Err(last.unwrap_or_else(|| std::io::Error::other("no free temporary name")))
}

/// Running as root (euid 0)?
pub fn is_root() -> bool {
    rustix::process::geteuid().is_root()
}

/// `chown --reference=<reference> <path>`; quietly does nothing if it can't.
pub fn chown_like(path: &Path, reference: &Path) -> bool {
    let Ok(m) = std::fs::metadata(reference) else {
        return false;
    };
    rustix::fs::chown(
        path,
        Some(Uid::from_raw(m.uid())),
        Some(Gid::from_raw(m.gid())),
    )
    .is_ok()
}

/// `chown <uid>:<gid> <path>`, quietly.
pub fn chown_ids(path: &Path, uid: u32, gid: u32) {
    let _ = rustix::fs::chown(path, Some(Uid::from_raw(uid)), Some(Gid::from_raw(gid)));
}

/// Write `content` to a new temporary file next to `target` (`<dir>/<prefix>XXXXXX`,
/// mode 0600), flushed to disk. The caller renames it into place.
pub fn stage(target: &Path, prefix: &str, content: &[u8]) -> std::io::Result<PathBuf> {
    let dir = target.parent().unwrap_or(Path::new("."));
    let (p, mut f) = temp_in(dir, prefix)?;
    let r = f.write_all(content).and_then(|()| f.sync_all());
    if let Err(e) = r {
        let _ = std::fs::remove_file(&p);
        return Err(e);
    }
    Ok(p)
}

/// `cp -p <src> <dst>`, done safely: a staged copy with the same mode, owner (as
/// far as allowed) and times, renamed over `dst` (never written through a link).
pub fn backup_copy(src: &Path, dst: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let meta = std::fs::metadata(src)?;
    let data = std::fs::read(src)?;
    let tmp = stage(dst, ".bak.", &data)?;
    let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(meta.mode() & 0o7777));
    if is_root() {
        chown_ids(&tmp, meta.uid(), meta.gid());
    }
    if let Ok(f) = File::options().write(true).open(&tmp) {
        let times = std::fs::FileTimes::new()
            .set_accessed(meta.accessed().unwrap_or(std::time::UNIX_EPOCH))
            .set_modified(meta.modified().unwrap_or(std::time::UNIX_EPOCH));
        let _ = f.set_times(times);
    }
    std::fs::rename(&tmp, dst).inspect_err(|_| {
        let _ = std::fs::remove_file(&tmp);
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suffixes_are_alnum_and_vary() {
        let a = random_suffix();
        assert_eq!(a.len(), 6);
        assert!(a.chars().all(|c| c.is_ascii_alphanumeric()));
        assert_ne!(a, random_suffix());
    }

    #[test]
    fn lock_is_exclusive() {
        let dir = std::env::temp_dir().join(format!("ca-lock-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let p = dir.join("x.lock");
        let held = Lock::acquire(&p, Duration::ZERO);
        assert!(held.is_ok());
        assert!(Lock::try_acquire(&p).is_none());
        drop(held);
        assert!(Lock::try_acquire(&p).is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
