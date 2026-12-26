//! The folder where `ca` and `ca-link` meet. Each writes in one half of it and reads the other's.
//!
//! | Path | Written by | Holds |
//! |---|---|---|
//! | `out/<reader id>/link.json` | `ca` | where the platform is, and its key |
//! | `out/<reader id>/<n>.json`, `.sig` | `ca` | what is to be sent |
//! | `state/<reader id>.key` | `ca-link` | the private link key. Nobody else can read it |
//! | `state/<reader id>.json` | `ca-link` | how far it has come |
//!
//! A pairing counts from the moment its `link.json` is there. Everything else of a pairing without
//! one was left by a run that did not get to its end.

use std::io::{Error, ErrorKind, Result};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use ca_core::json::{self, Value, get, json};
use ca_core::store;

use crate::pair::Shows;
use crate::tls::PublicKey;

#[derive(Debug, Clone)]
pub struct Folder(PathBuf);

/// 32 lowercase hex characters: a reader's id, and so a name that is safe in a path.
pub fn is_id(s: &str) -> bool {
    crate::unhex::<16>(s).is_some()
}

fn damaged(p: &Path) -> Error {
    Error::new(
        ErrorKind::InvalidData,
        format!("{} is damaged", p.display()),
    )
}

/// The names in a folder. None if it is not there.
fn names(dir: &Path) -> Result<Vec<String>> {
    match std::fs::read_dir(dir) {
        Ok(l) => l
            .map(|e| e.map(|e| e.file_name().to_string_lossy().into_owned()))
            .collect(),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e),
    }
}

/// Write a file in one step, so that a reader never finds half of it.
fn write(p: &Path, data: &[u8], mode: u32) -> Result<()> {
    let tmp = store::stage(p, ".new.", data)?;
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode))
        .and_then(|()| std::fs::rename(&tmp, p))
        .and_then(|()| std::fs::File::open(p.parent().unwrap_or(Path::new(".")))?.sync_all())
        .inspect_err(|_| {
            let _ = std::fs::remove_file(&tmp);
        })
}

fn read(p: &Path) -> Result<Value> {
    json::parse(&std::fs::read_to_string(p)?)
        .filter(|v| get(v, "v").and_then(Value::as_u64) == Some(1))
        .ok_or_else(|| damaged(p))
}

fn word(v: &Value, k: &str) -> Option<String> {
    get(v, k).and_then(Value::as_str).map(str::to_owned)
}

impl Folder {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self(root.into())
    }

    pub fn root(&self) -> &Path {
        &self.0
    }

    /// The half of `ca`.
    pub fn out(&self) -> PathBuf {
        self.0.join("out")
    }

    /// The half of `ca-link`.
    pub fn state(&self) -> PathBuf {
        self.0.join("state")
    }

    pub fn outbox(&self, id: &str) -> PathBuf {
        self.out().join(id)
    }

    pub fn link_file(&self, id: &str) -> PathBuf {
        self.outbox(id).join("link.json")
    }

    pub fn key_file(&self, id: &str) -> PathBuf {
        self.state().join(format!("{id}.key"))
    }

    pub fn sent_file(&self, id: &str) -> PathBuf {
        self.state().join(format!("{id}.json"))
    }

    /// The ids of the platforms this CA is paired with.
    pub fn links(&self) -> Result<Vec<String>> {
        let mut l = names(&self.out())?;
        l.retain(|n| is_id(n) && self.link_file(n).is_file());
        l.sort();
        Ok(l)
    }

    /// Is it certain that there is no such pairing? Its key and its files are deleted on this word, so
    /// an error while looking is an error, and never a no.
    pub fn no_link(&self, id: &str) -> Result<bool> {
        match std::fs::symlink_metadata(self.link_file(id)) {
            Ok(_) => Ok(false),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(true),
            Err(e) => Err(e),
        }
    }

    /// Remove what a pairing left that did not get to its end.
    pub fn sweep(&self) -> Result<()> {
        for n in names(&self.out())? {
            if is_id(&n) && self.no_link(&n)? {
                std::fs::remove_dir_all(self.outbox(&n))?;
            }
        }
        for n in names(&self.state())? {
            let id = n.split('.').next().unwrap_or_default();
            if is_id(id) && self.no_link(id)? {
                std::fs::remove_file(self.state().join(&n))?;
            }
        }
        Ok(())
    }

    /// Remove every link, and nothing else that may be in this folder.
    pub fn remove(&self) -> Result<()> {
        let gone = |r: Result<()>| match r {
            Err(e) if e.kind() != ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        };
        gone(std::fs::remove_dir_all(self.out()))?;
        gone(std::fs::remove_dir_all(self.state()))?;
        gone(std::fs::remove_file(self.0.join("lock")))?;
        let _ = std::fs::remove_dir(&self.0); // only if it is empty
        Ok(())
    }

    /// The numbers of the files that are still to be sent, in order.
    pub fn waiting(&self, id: &str, sent: u64) -> Result<Vec<u64>> {
        let mut l: Vec<u64> = self
            .numbers(id)?
            .into_iter()
            .filter(|n| *n > sent)
            .collect();
        l.sort_unstable();
        Ok(l)
    }

    /// Delete the files that were sent. For `ca`: they are its own.
    pub fn clear(&self, id: &str, sent: u64) -> Result<()> {
        for n in self.numbers(id)?.into_iter().filter(|n| *n <= sent) {
            // the file before its signature, so that none is there without one
            std::fs::remove_file(self.outbox(id).join(format!("{n}.json")))?;
            let _ = std::fs::remove_file(self.outbox(id).join(format!("{n}.json.sig")));
        }
        Ok(())
    }

    fn numbers(&self, id: &str) -> Result<Vec<u64>> {
        Ok(names(&self.outbox(id))?
            .iter()
            .filter_map(|n| {
                let k: u64 = n.strip_suffix(".json")?.parse().ok()?;
                (format!("{k}.json") == *n).then_some(k)
            })
            .collect())
    }
}

/// A platform this CA is paired with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Paired {
    /// what a person calls it on this host
    pub name: String,
    pub host: String,
    pub port: u16,
    pub platform_key: PublicKey,
    pub shows: Shows,
    pub paired_at: String,
}

impl Paired {
    pub fn load(f: &Folder, id: &str) -> Result<Self> {
        let p = f.link_file(id);
        let v = read(&p)?;
        let all = || {
            Some(Self {
                name: word(&v, "name")?,
                host: word(&v, "host")?,
                port: get(&v, "port")?.as_u64()?.try_into().ok()?,
                platform_key: PublicKey::from_openssh(&word(&v, "platform_key")?)?,
                shows: Shows::from_word(&word(&v, "shows")?)?,
                paired_at: word(&v, "paired_at")?,
            })
        };
        all().ok_or_else(|| damaged(&p))
    }

    /// From here on the pairing counts.
    pub fn save(&self, f: &Folder, id: &str) -> Result<()> {
        let v = json!({
            "v": 1, "name": self.name, "host": self.host, "port": self.port,
            "platform_key": self.platform_key.to_string(), "shows": self.shows.word(), "paired_at": self.paired_at,
        });
        write(&f.link_file(id), json::pretty(&v).as_bytes(), 0o640)
    }
}

/// Why a file was not taken.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Problem {
    /// there was no connection
    Connect(String),
    /// there was one, and no number came back
    Closed(String),
    Answer(u16),
}

impl std::fmt::Display for Problem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Connect(why) | Self::Closed(why) => f.write_str(why),
            Self::Answer(n) => write!(f, "the platform answered {n}"),
        }
    }
}

impl Problem {
    /// The same file would get the same answer, so it is not sent again before a person says so.
    pub fn stops(&self) -> bool {
        matches!(self, Self::Answer(n) if (200..500).contains(n) && !matches!(n, 403 | 409 | 429))
    }
}

/// How far `ca-link` has come with one platform.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Sent {
    /// the last file the platform has
    pub seq: u64,
    pub at: Option<String>,
    pub tried_at: Option<String>,
    /// in a row, up to now
    pub failures: u64,
    pub problem: Option<Problem>,
}

impl Sent {
    /// An error if it is not there: to begin again by itself would send files a second time.
    pub fn load(f: &Folder, id: &str) -> Result<Self> {
        let p = f.sent_file(id);
        let v = read(&p)?;
        let problem = match get(&v, "problem").filter(|x| !x.is_null()) {
            None => None,
            Some(x) => {
                let text = word(x, "text").unwrap_or_default();
                Some(match word(x, "kind").as_deref() {
                    Some("connect") => Problem::Connect(text),
                    Some("closed") => Problem::Closed(text),
                    Some("answer") => Problem::Answer(
                        get(x, "answer")
                            .and_then(Value::as_u64)
                            .and_then(|n| n.try_into().ok())
                            .ok_or_else(|| damaged(&p))?,
                    ),
                    _ => return Err(damaged(&p)),
                })
            }
        };
        let number = |k: &str| {
            get(&v, k)
                .and_then(Value::as_u64)
                .ok_or_else(|| damaged(&p))
        };
        Ok(Self {
            seq: number("seq")?,
            at: word(&v, "at"),
            tried_at: word(&v, "tried_at"),
            failures: number("failures")?,
            problem,
        })
    }

    pub fn save(&self, f: &Folder, id: &str) -> Result<()> {
        let problem = self.problem.as_ref().map(|p| match p {
            Problem::Connect(t) => json!({"kind": "connect", "text": t}),
            Problem::Closed(t) => json!({"kind": "closed", "text": t}),
            Problem::Answer(n) => json!({"kind": "answer", "answer": n}),
        });
        let v = json!({
            "v": 1, "seq": self.seq, "at": self.at, "tried_at": self.tried_at, "failures": self.failures, "problem": problem,
        });
        write(&f.sent_file(id), json::pretty(&v).as_bytes(), 0o640)
    }
}

/// Keep the link key where only `ca-link` can read it.
pub fn save_key(f: &Folder, id: &str, pkcs8: &[u8]) -> Result<()> {
    write(&f.key_file(id), pkcs8, 0o600)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// A folder with one finished pairing and one that was cut short, both with a key.
    fn two(name: &str) -> (Folder, &'static str, &'static str) {
        let root = std::env::temp_dir().join(format!("ca-link-{}-{name}", std::process::id()));
        let f = Folder::new(&root);
        let (done, cut) = (
            "0123456789abcdef0123456789abcdef",
            "fedcba9876543210fedcba9876543210",
        );
        std::fs::create_dir_all(f.state()).unwrap();
        for id in [done, cut] {
            std::fs::create_dir_all(f.outbox(id)).unwrap();
            save_key(&f, id, b"key").unwrap();
            Sent::default().save(&f, id).unwrap();
        }
        std::fs::write(f.link_file(done), "{}").unwrap();
        (f, done, cut)
    }

    #[test]
    fn only_what_was_cut_short_is_swept() {
        let (f, done, cut) = two("sweep");
        std::fs::write(f.root().join("notes"), "mine").unwrap();
        std::fs::write(f.state().join("send.lock"), "").unwrap();
        f.sweep().unwrap();
        assert!(f.key_file(done).exists() && f.sent_file(done).exists() && f.outbox(done).exists());
        assert!(!f.key_file(cut).exists() && !f.sent_file(cut).exists() && !f.outbox(cut).exists());
        assert!(f.state().join("send.lock").exists());
        // and all links go without what somebody else put there
        f.remove().unwrap();
        assert!(!f.out().exists() && !f.state().exists() && f.root().join("notes").exists());
        f.remove().unwrap();
    }

    #[test]
    fn a_pairing_that_cannot_be_looked_at_is_not_taken_for_none() {
        let (f, done, _) = two("unseen");
        // a file where the folder should be: an error that is not "not found", for root too
        std::fs::remove_dir_all(f.outbox(done)).unwrap();
        std::fs::write(f.outbox(done), "").unwrap();
        assert!(f.no_link(done).is_err());
        assert!(f.sweep().is_err());
        assert!(f.key_file(done).exists());
        std::fs::remove_dir_all(f.root()).unwrap();
    }

    #[test]
    fn what_was_sent_is_read_as_it_was_written() {
        let (f, done, _) = two("sent");
        for problem in [
            None,
            Some(Problem::Connect("a".into())),
            Some(Problem::Closed("b".into())),
            Some(Problem::Answer(403)),
        ] {
            let s = Sent {
                seq: 7,
                at: Some("2026-12-26T00:00:00Z".into()),
                tried_at: None,
                failures: 2,
                problem,
            };
            s.save(&f, done).unwrap();
            assert_eq!(Sent::load(&f, done).unwrap(), s);
        }
        std::fs::write(f.sent_file(done), "{\"v\":1}").unwrap();
        assert!(Sent::load(&f, done).is_err());
        std::fs::remove_dir_all(f.root()).unwrap();
    }

    #[test]
    fn the_same_file_is_not_sent_again_after_an_answer_that_will_not_change() {
        for n in [200, 202, 400, 404, 405, 411, 413, 422] {
            assert!(Problem::Answer(n).stops(), "{n}");
        }
        for n in [403, 409, 429, 500, 503] {
            assert!(!Problem::Answer(n).stops(), "{n}");
        }
        assert!(
            !Problem::Connect(String::new()).stops() && !Problem::Closed(String::new()).stops()
        );
    }
}
