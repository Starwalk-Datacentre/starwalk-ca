//! The signature ledger: one append only file, one hash chain, that records every signature the CA
//! makes and every revocation, before the certificate is written anywhere or sent to a node.
//!
//! - `<data>/pki/ledger.jsonl`: one JSON object per line, each naming the hash of the line before it.
//! - `<data>/ledger.head`: a second place for the last line's number and hash, on the host that
//!   writes (next to the ledger, not under `pki/`, so it is never synced; `/etc/ca` is read only
//!   for the `ca` account, which does the signing). A ledger that is shorter than its head, does not
//!   hold the head's line, or does not verify stops signing until a person accepts the loss
//!   (`ca ledger accept-loss`). It catches a rolled back or replaced ledger, not a deliberate edit
//!   of both files by an account that can write both.
//! - `<data>/pki/ca.id`: the id of this CA, copied onto the first line of every ledger file.
//!
//! Hashes cover the bytes of a line as written (no newline), so nothing here needs canonical JSON.
//! A reader ignores keys it does not know; keys are only ever added.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use ca_core::json::{Map, Value, compact, json, parse};
use ca_core::out::Out;
use ca_core::paths::{Layout, Paths};
use ca_core::store::{self, Lock, LockError};
use ca_core::time::{Utc, now, parse_iso};

use crate::keys::sha256_hex;

/// The format number written in every record.
pub const FORMAT: u64 = 1;

/// `prev` of the first line of a chain.
const ZERO: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// The envelope's own keys: a body never overrides them.
const ENVELOPE: &[&str] = &["v", "seq", "prev", "ts", "epoch", "run", "event", "ca"];

// ── Where things are ────────────────────────────────────────────────────────

/// The ledger itself.
pub fn ledger_path(paths: &Paths) -> PathBuf {
    paths.data_dir.join("pki").join("ledger.jsonl")
}

/// The head, host local (not under `pki/`, so never synced).
pub fn head_path(paths: &Paths) -> PathBuf {
    paths.data_dir.join("ledger.head")
}

/// The id of this CA.
pub fn id_path(paths: &Paths) -> PathBuf {
    paths.data_dir.join("pki").join("ca.id")
}

fn lock_path(paths: &Paths) -> PathBuf {
    paths.run_dir.join("ledger.lock")
}

/// Where a damaged or replaced ledger is kept, host local.
pub fn archive_dir(paths: &Paths) -> PathBuf {
    paths.data_dir.join("ledger-archive")
}

fn hash(bytes: &[u8]) -> String {
    sha256_hex(bytes).to_ascii_lowercase()
}

fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

// ── Reading and verifying ───────────────────────────────────────────────────

/// One verified line of the ledger.
#[derive(Debug, Clone)]
pub struct Line {
    pub seq: u64,
    /// SHA-256 of the line's bytes without its newline, lowercase hex
    pub hash: String,
    pub rec: Value,
}

/// The ledger as read: every complete line, verified.
#[derive(Debug, Clone, Default)]
pub struct Chain {
    pub lines: Vec<Line>,
    /// the file ends in a line that was never finished (no newline)
    pub torn: bool,
    /// bytes up to and including the last newline
    pub good_len: usize,
}

impl Chain {
    pub fn last(&self) -> Option<&Line> {
        self.lines.last()
    }

    /// The line with this `seq`, if the file holds it.
    pub fn at(&self, seq: u64) -> Option<&Line> {
        let first = self.lines.first()?.seq;
        let i = usize::try_from(seq.checked_sub(first)?).ok()?;
        self.lines.get(i).filter(|l| l.seq == seq)
    }

    /// `{seq, sha256}` of the last line: what a head file holds.
    pub fn head(&self) -> Option<Head> {
        self.last().map(|l| Head {
            seq: l.seq,
            sha256: l.hash.clone(),
        })
    }
}

fn str_of<'a>(rec: &'a Value, key: &str) -> Option<&'a str> {
    rec.get(key).and_then(Value::as_str)
}

fn u64_of(rec: &Value, key: &str) -> Option<u64> {
    rec.get(key).and_then(Value::as_u64)
}

/// Check one line against what the chain so far says it must be.
fn check_line(
    no: usize,
    bytes: &[u8],
    prev: Option<&Line>,
    first_of_file: bool,
) -> Result<Line, String> {
    let bad = |why: &str| format!("line {no}: {why}");
    let text = std::str::from_utf8(bytes).map_err(|_| bad("not text"))?;
    let rec = parse(text).ok_or_else(|| bad("not JSON"))?;
    if !rec.is_object() {
        return Err(bad("not an object"));
    }
    if !u64_of(&rec, "v").is_some_and(|v| v >= 1) {
        return Err(bad("no format number (v)"));
    }
    let seq = u64_of(&rec, "seq").ok_or_else(|| bad("no seq"))?;
    let want_prev = str_of(&rec, "prev").ok_or_else(|| bad("no prev"))?;
    if !is_hex(want_prev, 64) {
        return Err(bad("prev is not a SHA-256"));
    }
    if str_of(&rec, "ts").is_none_or(|t| parse_iso(t).is_none()) {
        return Err(bad("no valid ts"));
    }
    let event = str_of(&rec, "event").ok_or_else(|| bad("no event"))?;
    match prev {
        Some(p) => {
            if seq != p.seq + 1 {
                return Err(bad(&format!("seq {seq} follows {}", p.seq)));
            }
            if want_prev != p.hash {
                return Err(bad("prev is not the hash of the line before it"));
            }
        }
        None if first_of_file => {
            // a file that continues an archived one starts with a checkpoint (it says where)
            if event != "checkpoint" && (seq != 1 || want_prev != ZERO) {
                return Err(bad("the chain does not begin at 1 with a zero prev"));
            }
        }
        None => {}
    }
    if first_of_file && str_of(&rec, "ca").is_none_or(|c| !is_hex(c, 32)) {
        return Err(bad("the first line carries no CA id"));
    }
    Ok(Line {
        seq,
        hash: hash(bytes),
        rec,
    })
}

/// Read the whole ledger and verify the chain. `Ok(None)`: there is no file. Err: it cannot be
/// read, or a line is not what the chain says it must be.
pub fn read(path: &Path) -> Result<Option<Chain>, String> {
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    let mut chain = Chain::default();
    let mut start = 0usize;
    while let Some(rest) = bytes.get(start..).filter(|r| !r.is_empty()) {
        let Some(len) = rest.iter().position(|b| *b == b'\n') else {
            chain.torn = true;
            break;
        };
        let line = rest.get(..len).unwrap_or_default();
        let checked = check_line(
            chain.lines.len() + 1,
            line,
            chain.lines.last(),
            chain.lines.is_empty(),
        )?;
        chain.lines.push(checked);
        start += len + 1;
        chain.good_len = start;
    }
    Ok(Some(chain))
}

// ── The head ────────────────────────────────────────────────────────────────

/// What `ledger.head` holds: the number and hash of the last line this host wrote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Head {
    pub seq: u64,
    pub sha256: String,
}

impl Head {
    pub fn json(&self) -> Value {
        json!({"seq": self.seq, "sha256": self.sha256})
    }
}

/// `Ok(None)`: no head file. Err: there is one and it cannot be read.
pub fn read_head(paths: &Paths) -> Result<Option<Head>, String> {
    let p = head_path(paths);
    let text = match std::fs::read_to_string(&p) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", p.display())),
    };
    let v = parse(text.trim()).ok_or_else(|| format!("{} is not JSON", p.display()))?;
    match (u64_of(&v, "seq"), str_of(&v, "sha256")) {
        (Some(seq), Some(h)) if is_hex(h, 64) => Ok(Some(Head {
            seq,
            sha256: h.to_owned(),
        })),
        _ => Err(format!("{} is not a head ({{seq, sha256}})", p.display())),
    }
}

/// Write the head, atomically. Written after the ledger is, so it is never ahead of it.
pub fn write_head(paths: &Paths, head: &Head) -> Result<(), String> {
    let p = head_path(paths);
    let dir = p.parent().unwrap_or(Path::new("."));
    let text = format!("{}\n", head.json());
    let (tmp, mut f) = store::temp_in(dir, "ledger.head.").map_err(|e| e.to_string())?;
    let done = f
        .write_all(text.as_bytes())
        .and_then(|()| f.sync_all())
        .and_then(|()| std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o640)))
        .and_then(|()| std::fs::rename(&tmp, &p));
    if let Err(e) = done {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("cannot write {}: {e}", p.display()));
    }
    own_like_ca(paths, &p);
    Ok(())
}

// ── Is it fit to sign with? ─────────────────────────────────────────────────

/// What stops signing, if anything: the ledger does not verify, is missing though the head says it
/// was there, is shorter than the head, or does not hold the line the head was written for.
/// `None`: fine (including a ledger that is longer than its head: the head catches up).
pub fn problem(
    chain: &Result<Option<Chain>, String>,
    head: &Result<Option<Head>, String>,
) -> Option<String> {
    let chain = match chain {
        Err(why) => return Some(format!("the ledger does not verify: {why}")),
        Ok(c) => c.as_ref(),
    };
    let head = match head {
        Err(why) => return Some(format!("the head cannot be read: {why}")),
        Ok(h) => h.as_ref(),
    };
    match (chain, head) {
        (None, Some(h)) => Some(format!(
            "the ledger is missing: this host's head says it held {} record(s)",
            h.seq
        )),
        (Some(c), Some(h)) => {
            let last = c.last().map_or(0, |l| l.seq);
            if last < h.seq {
                return Some(format!(
                    "the ledger holds {last} record(s) but the head says {}: it was shortened or replaced",
                    h.seq
                ));
            }
            match c.at(h.seq) {
                Some(l) if l.hash == h.sha256 => None,
                // the head's line lies in a part that was moved to an archive: not checkable here
                None if c.lines.first().is_some_and(|f| h.seq < f.seq) => None,
                _ => Some(format!(
                    "the ledger does not hold the line the head was written for (record {}): it was rewritten, or forked by a failover",
                    h.seq
                )),
            }
        }
        _ => None,
    }
}

// ── The CA id ───────────────────────────────────────────────────────────────

/// The id of this CA, if it has one.
pub fn read_ca_id(paths: &Paths) -> Option<String> {
    let t = std::fs::read_to_string(id_path(paths)).ok()?;
    let t = t.trim();
    is_hex(t, 32).then(|| t.to_owned())
}

fn make_ca_id(paths: &Paths) -> Result<String, String> {
    if let Some(id) = read_ca_id(paths) {
        return Ok(id);
    }
    let mut b = [0u8; 16];
    SystemRandom::new()
        .fill(&mut b)
        .map_err(|_| "no randomness for the CA id".to_owned())?;
    let id: String = b.iter().map(|x| format!("{x:02x}")).collect();
    let p = id_path(paths);
    let dir = p.parent().unwrap_or(Path::new("."));
    std::fs::create_dir_all(dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    let (tmp, mut f) = store::temp_in(dir, "ca.id.").map_err(|e| e.to_string())?;
    let done = f
        .write_all(format!("{id}\n").as_bytes())
        .and_then(|()| f.sync_all())
        .and_then(|()| std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o640)))
        .and_then(|()| std::fs::rename(&tmp, &p));
    if let Err(e) = done {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("cannot write {}: {e}", p.display()));
    }
    own_like_ca(paths, &p);
    Ok(id)
}

/// A file made by root belongs to the `ca` account, like everything else of the CA's.
fn own_like_ca(paths: &Paths, p: &Path) {
    if store::is_root()
        && paths.layout == Layout::Fhs
        && let Some((uid, gid)) = ca_core::audit::account(&paths.ca_user)
    {
        store::chown_ids(p, uid, gid);
    }
}

/// 32 random hex characters: the id of one command's run.
pub fn run_id() -> String {
    use std::sync::OnceLock;
    static RUN: OnceLock<String> = OnceLock::new();
    RUN.get_or_init(|| {
        let mut b = [0u8; 16];
        match SystemRandom::new().fill(&mut b) {
            Ok(()) => b.iter().map(|x| format!("{x:02x}")).collect(),
            Err(_) => "0".repeat(32),
        }
    })
    .clone()
}

// ── What state.json says exists ─────────────────────────────────────────────

/// What `state.json` and the certificates stored beside it say the CA has signed and revoked,
/// ready to be written as `seeded` records (the keys of an `issued` or a `revoked` record, without
/// the envelope). The ledger writes the ones it has no line for.
#[derive(Debug, Clone, Default)]
pub struct Known {
    pub certs: Vec<Value>,
    pub revoked: Vec<Value>,
}

// ── Writing ─────────────────────────────────────────────────────────────────

/// A certificate the ledger knows, for revoking by id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Serial {
    pub id: String,
    pub serial: String,
    pub issuer: Option<String>,
    pub not_after: Option<String>,
}

/// Whoever may write the ledger: the lock is held until this is dropped.
#[derive(Debug)]
pub struct Writer<'a> {
    paths: &'a Paths,
    out: &'a Out,
    _lock: Lock,
    last: Option<(u64, String)>,
    /// the next line is the first of the file and carries the CA id
    first: bool,
    ca: String,
    epoch: u64,
    /// every certificate the ledger knows, by serial
    issued: BTreeMap<String, Serial>,
    revoked: BTreeSet<String>,
}

/// The `issued` or `revoked` side of a record that says it was `seeded`.
fn seeded_as(rec: &Value) -> Option<&str> {
    match str_of(rec, "event")? {
        "seeded" => str_of(rec, "as"),
        e @ ("issued" | "revoked") => Some(e),
        _ => None,
    }
}

/// Only a primary or a standalone control plane writes the ledger.
fn may_write(paths: &Paths) -> Result<(), String> {
    let role = ca_core::ha::role(paths);
    if ca_core::ha::blocks_changes(&role) {
        return Err(format!(
            "this host is {role}: only a primary or a standalone control plane writes the ledger"
        ));
    }
    Ok(())
}

fn take_lock(paths: &Paths) -> Result<Lock, String> {
    let _ = std::fs::create_dir_all(&paths.run_dir);
    Lock::acquire(&lock_path(paths), Duration::from_secs(30)).map_err(|e| match e {
        LockError::Open(e) => format!(
            "cannot open the ledger lock {}: {e}",
            lock_path(paths).display()
        ),
        LockError::Busy => "another command holds the ledger lock".to_owned(),
    })
}

impl<'a> Writer<'a> {
    /// Take the lock, verify the ledger and its head, cut off a half written last line, and write
    /// what `known` has that the ledger lacks (`seeded`). Err: signing must stop, and says why.
    pub fn open(paths: &'a Paths, out: &'a Out, epoch: u64, known: &Known) -> Result<Self, String> {
        may_write(paths)?;
        let lock = take_lock(paths)?;
        Self::open_locked(paths, out, epoch, known, lock)
    }

    fn open_locked(
        paths: &'a Paths,
        out: &'a Out,
        epoch: u64,
        known: &Known,
        lock: Lock,
    ) -> Result<Self, String> {
        let _ = std::fs::create_dir_all(paths.data_dir.join("pki"));
        let chain = read(&ledger_path(paths));
        let head = read_head(paths);
        if let Some(why) = problem(&chain, &head) {
            return Err(format!(
                "{why}; nothing is signed or revoked until a person looks: ca ledger show, then ca ledger accept-loss"
            ));
        }
        let fresh = matches!(chain, Ok(None)) && matches!(head, Ok(None));
        let chain = chain.ok().flatten().unwrap_or_default();
        if chain.torn {
            // a line without its newline was never acted on (the record comes before the use)
            let cut = std::fs::OpenOptions::new()
                .write(true)
                .open(ledger_path(paths))
                .and_then(|f| f.set_len(chain.good_len as u64).and_then(|()| f.sync_all()));
            if let Err(e) = cut {
                return Err(format!(
                    "cannot cut off the unfinished last line of the ledger: {e}"
                ));
            }
            out.warn("the ledger ended in a half written line (never used); it was cut off");
        }
        let ca = match chain.lines.first().and_then(|l| str_of(&l.rec, "ca")) {
            Some(c) => c.to_owned(),
            None => make_ca_id(paths)?,
        };
        let mut w = Self {
            paths,
            out,
            _lock: lock,
            last: chain.last().map(|l| (l.seq, l.hash.clone())),
            first: chain.lines.is_empty(),
            ca,
            epoch,
            issued: BTreeMap::new(),
            revoked: BTreeSet::new(),
        };
        for l in &chain.lines {
            w.learn(&l.rec);
        }
        w.reconcile(known, if fresh { "state" } else { "reconcile" })?;
        Ok(w)
    }

    /// Remember what a record says about serials.
    fn learn(&mut self, rec: &Value) {
        let (Some(side), Some(serial)) = (seeded_as(rec), str_of(rec, "serial")) else {
            return;
        };
        match side {
            "issued" => {
                self.issued.insert(
                    serial.to_owned(),
                    Serial {
                        id: str_of(rec, "id").unwrap_or_default().to_owned(),
                        serial: serial.to_owned(),
                        issuer: str_of(rec, "issuer").map(str::to_owned),
                        not_after: str_of(rec, "not_after").map(str::to_owned),
                    },
                );
            }
            "revoked" => {
                self.revoked.insert(serial.to_owned());
            }
            _ => {}
        }
    }

    /// Write a `seeded` record for each certificate and revocation `known` has and the ledger
    /// lacks. By serial, so running it twice writes nothing the second time.
    fn reconcile(&mut self, known: &Known, source: &str) -> Result<(), String> {
        for (list, side) in [(&known.certs, "issued"), (&known.revoked, "revoked")] {
            for body in list {
                let Some(serial) = str_of(body, "serial") else {
                    continue;
                };
                let have = if side == "issued" {
                    self.issued.contains_key(serial)
                } else {
                    self.revoked.contains(serial)
                };
                if have {
                    continue;
                }
                let mut b = body.as_object().cloned().unwrap_or_default();
                b.insert("as".into(), json!(side));
                b.insert("source".into(), json!(source));
                self.append("seeded", Value::Object(b))?;
            }
        }
        Ok(())
    }

    /// Write one record: one `write` of the line and its newline, then `fsync`, then the head.
    /// Err: the record is not written, and nothing may be signed or revoked on its account.
    pub fn append(&mut self, event: &str, body: Value) -> Result<(), String> {
        let (seq, prev) = match &self.last {
            Some((s, h)) => (s + 1, h.clone()),
            None => (1, ZERO.to_owned()),
        };
        let mut rec = Map::new();
        rec.insert("v".into(), json!(FORMAT));
        rec.insert("seq".into(), json!(seq));
        rec.insert("prev".into(), json!(prev));
        rec.insert("ts".into(), json!(Utc::from_unix(now()).iso()));
        rec.insert("epoch".into(), json!(self.epoch));
        rec.insert("run".into(), json!(run_id()));
        rec.insert("event".into(), json!(event));
        if self.first {
            rec.insert("ca".into(), json!(self.ca));
        }
        if let Value::Object(b) = &body {
            for (k, v) in b {
                if !ENVELOPE.contains(&k.as_str()) {
                    rec.insert(k.clone(), v.clone());
                }
            }
        }
        let rec = Value::Object(rec);
        let line = compact(&rec);
        let p = ledger_path(self.paths);
        let existed = p.exists();
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .mode(0o640)
            .open(&p)
            .map_err(|e| format!("cannot open {}: {e}", p.display()))?;
        let mut bytes = line.clone().into_bytes();
        bytes.push(b'\n');
        f.write_all(&bytes)
            .and_then(|()| f.sync_all())
            .map_err(|e| format!("cannot write {}: {e}", p.display()))?;
        if !existed {
            let _ = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o640));
            own_like_ca(self.paths, &p);
        }
        let h = hash(line.as_bytes());
        self.last = Some((seq, h.clone()));
        self.first = false;
        self.learn(&rec);
        // the head is written after the ledger is, so it is never ahead of it; if it cannot be
        // written the ledger is still right and the next write catches it up
        if let Err(e) = write_head(self.paths, &Head { seq, sha256: h }) {
            self.out
                .warn(&format!("the ledger head was not updated: {e}"));
        }
        Ok(())
    }

    /// The certificates the ledger knows for `id` that have not expired and are not revoked.
    pub fn live_serials(&self, id: &str) -> Vec<Serial> {
        let t = now();
        self.issued
            .values()
            .filter(|s| s.id == id && !self.revoked.contains(&s.serial))
            .filter(|s| {
                s.not_after
                    .as_deref()
                    .and_then(parse_iso)
                    .is_none_or(|end| end > t)
            })
            .cloned()
            .collect()
    }

    /// What the ledger knows about one serial.
    pub fn serial(&self, serial: &str) -> Option<&Serial> {
        self.issued.get(serial)
    }

    pub fn is_revoked(&self, serial: &str) -> bool {
        self.revoked.contains(serial)
    }
}

// ── Looking at it, and the way out ──────────────────────────────────────────

/// What `ca ledger show` and `ca doctor` say.
#[derive(Debug, Clone)]
pub struct Inspection {
    pub present: bool,
    pub records: u64,
    pub first_seq: Option<u64>,
    pub last: Option<Head>,
    pub head_file: Option<Head>,
    pub counts: BTreeMap<String, u64>,
    pub ca_id: Option<String>,
    pub torn_tail: bool,
    pub last_record: Option<Value>,
    /// what stops signing
    pub problem: Option<String>,
}

pub fn inspect(paths: &Paths) -> Inspection {
    let chain = read(&ledger_path(paths));
    let head = read_head(paths);
    let problem = problem(&chain, &head);
    let mut counts = BTreeMap::new();
    if let Ok(Some(c)) = &chain {
        for l in &c.lines {
            *counts
                .entry(str_of(&l.rec, "event").unwrap_or("?").to_owned())
                .or_insert(0) += 1;
        }
    }
    let c = chain.as_ref().ok().and_then(Option::as_ref);
    Inspection {
        present: c.is_some(),
        records: c.map_or(0, |c| c.lines.len() as u64),
        first_seq: c.and_then(|c| c.lines.first()).map(|l| l.seq),
        last: c.and_then(Chain::head),
        head_file: head.ok().flatten(),
        counts,
        ca_id: read_ca_id(paths).or_else(|| {
            c.and_then(|c| c.lines.first())
                .and_then(|l| str_of(&l.rec, "ca"))
                .map(str::to_owned)
        }),
        torn_tail: c.is_some_and(|c| c.torn),
        last_record: c.and_then(Chain::last).map(|l| l.rec.clone()),
        problem,
    }
}

/// A revocation as a list of revoked certificates needs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Revocation {
    pub serial: String,
    /// the fingerprint of the CA certificate that signed it, when the ledger knows
    pub issuer: Option<String>,
    /// when the revoked certificate ends by itself, when the ledger knows
    pub not_after: Option<String>,
    pub revoked_at: Option<String>,
}

/// Every revocation the ledger holds, once per serial (the first record of it wins). The issuer and
/// the end date a bare revocation lacks are taken from the record that says the certificate was
/// issued, when there is one. Err: the ledger cannot be trusted (it does not verify, is shorter than
/// its head, is missing while the head says it existed...), and a list must not be made from it.
/// A host that has never signed anything has no ledger: that is `Ok` and empty.
pub fn revocations(paths: &Paths) -> Result<Vec<Revocation>, String> {
    let chain = read(&ledger_path(paths));
    let head = read_head(paths);
    if let Some(why) = problem(&chain, &head) {
        return Err(why);
    }
    let Some(c) = chain.ok().flatten() else {
        return Ok(Vec::new());
    };
    let mut issued: BTreeMap<String, (Option<String>, Option<String>)> = BTreeMap::new();
    let mut out: Vec<Revocation> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for l in &c.lines {
        let (Some(side), Some(serial)) = (seeded_as(&l.rec), str_of(&l.rec, "serial")) else {
            continue;
        };
        let pick = |k: &str| str_of(&l.rec, k).map(str::to_owned);
        match side {
            "issued" => {
                issued.insert(serial.to_owned(), (pick("issuer"), pick("not_after")));
            }
            "revoked" if seen.insert(serial.to_owned()) => out.push(Revocation {
                serial: serial.to_owned(),
                issuer: pick("issuer"),
                not_after: pick("not_after"),
                revoked_at: pick("revoked_at"),
            }),
            _ => {}
        }
    }
    for r in &mut out {
        if let Some((issuer, end)) = issued.get(&r.serial) {
            if r.issuer.is_none() {
                r.issuer.clone_from(issuer);
            }
            if r.not_after.is_none() {
                r.not_after.clone_from(end);
            }
        }
    }
    Ok(out)
}

/// Where a ledger is kept when it is put aside: `<data>/ledger-archive/<what>-<UTC time>.jsonl`.
fn aside(paths: &Paths, what: &str) -> Result<PathBuf, String> {
    let dir = archive_dir(paths);
    std::fs::create_dir_all(&dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o750));
    own_like_ca(paths, &dir);
    let stamp = Utc::from_unix(now()).iso().replace([':', '-'], "");
    Ok(dir.join(format!("{what}-{stamp}.jsonl")))
}

/// What `accept_loss` did.
#[derive(Debug, Clone)]
pub struct Accepted {
    pub kept_as: Option<String>,
    pub previous_head: Option<Head>,
    pub seeded: usize,
}

/// The way out of a stopped ledger: move the damaged file to the archive (nothing is replaced in
/// place), and start a new chain whose first line is `restored`, then everything `known` has.
/// Refused while the ledger is fine.
pub fn accept_loss(
    paths: &Paths,
    out: &Out,
    epoch: u64,
    known: &Known,
    force: bool,
) -> Result<Accepted, String> {
    may_write(paths)?;
    let lock = take_lock(paths)?;
    let chain = read(&ledger_path(paths));
    let head = read_head(paths);
    if problem(&chain, &head).is_none() && !force {
        return Err("the ledger is not damaged: there is no loss to accept".to_owned());
    }
    let previous_head = head.ok().flatten();
    let p = ledger_path(paths);
    let kept_as = if p.exists() {
        let to = aside(paths, "lost")?;
        std::fs::rename(&p, &to)
            .or_else(|_| std::fs::copy(&p, &to).and_then(|_| std::fs::remove_file(&p)))
            .map_err(|e| format!("cannot move the ledger to {}: {e}", to.display()))?;
        to.file_name().map(|n| n.to_string_lossy().into_owned())
    } else {
        None
    };
    let _ = std::fs::remove_file(head_path(paths));
    // the lock is kept: nothing can start another chain between the move and the first line
    let mut w = Writer::open_locked(paths, out, epoch, &Known::default(), lock)?;
    w.append(
        "restored",
        json!({
            "reason": "accept-loss",
            "previous_head": previous_head.as_ref().map(Head::json),
            "kept_as": kept_as,
        }),
    )?;
    let before = w.last.as_ref().map_or(0, |l| l.0);
    w.reconcile(known, "state")?;
    let seeded = usize::try_from(w.last.as_ref().map_or(0, |l| l.0).saturating_sub(before))
        .unwrap_or_default();
    Ok(Accepted {
        kept_as,
        previous_head,
        seeded,
    })
}

/// A takeover: this host now writes, so the head is made from the ledger it received.
pub fn set_head_from_ledger(paths: &Paths) -> Result<Option<Head>, String> {
    match read(&ledger_path(paths))? {
        None => Ok(None),
        Some(c) => {
            let Some(h) = c.head() else {
                return Ok(None);
            };
            write_head(paths, &h)?;
            Ok(Some(h))
        }
    }
}

/// What `adopt` found and put aside.
#[derive(Debug, Clone)]
pub struct Replaced {
    pub file: String,
    pub records: u64,
    pub last_seq: u64,
    pub revocations: u64,
}

/// A host that becomes a standby does not write: its head goes, and a ledger it finds is kept in
/// the archive (lines an old primary wrote that never reached the new one are certificates that
/// may still be in use). The ledger it is given comes with the next sync.
pub fn put_aside_for_standby(paths: &Paths) -> Result<Option<Replaced>, String> {
    let _ = std::fs::remove_file(head_path(paths));
    let p = ledger_path(paths);
    let (records, last_seq, revocations) = match read(&p) {
        Ok(Some(c)) => (
            c.lines.len() as u64,
            c.last().map_or(0, |l| l.seq),
            c.lines
                .iter()
                .filter(|l| seeded_as(&l.rec) == Some("revoked"))
                .count() as u64,
        ),
        // damaged or not there: a damaged file is still kept, as it is
        Ok(None) => return Ok(None),
        Err(_) => (0, 0, 0),
    };
    let to = aside(paths, "replaced")?;
    std::fs::rename(&p, &to)
        .or_else(|_| std::fs::copy(&p, &to).and_then(|_| std::fs::remove_file(&p)))
        .map_err(|e| format!("cannot move the ledger to {}: {e}", to.display()))?;
    Ok(Some(Replaced {
        file: to
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default(),
        records,
        last_seq,
        revocations,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn home(name: &str) -> (PathBuf, Paths) {
        let d = std::env::temp_dir().join(format!("ca-ledger-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("scratch dir");
        let h = d.display().to_string();
        let paths = Paths::resolve(&|k| (k == "CA_HOME").then(|| h.clone()), &|_| false);
        std::fs::create_dir_all(&paths.config_dir).expect("config dir");
        (d, paths)
    }

    fn issued(id: &str, serial: &str, end: &str) -> Value {
        json!({"id": id, "serial": serial, "node": "n1", "not_after": end, "issuer": "AA:BB"})
    }

    fn open<'a>(p: &'a Paths, out: &'a Out, known: &Known) -> Result<Writer<'a>, String> {
        Writer::open(p, out, 1, known)
    }

    #[test]
    fn a_chain_is_written_verified_and_hashed_by_its_bytes() {
        let (d, p) = home("chain");
        let out = Out::default();
        {
            let mut w = open(&p, &out, &Known::default()).expect("open");
            w.append("issued", issued("a", "01", "2099-01-01T00:00:00Z"))
                .expect("append");
            w.append("issued", issued("b", "02", "2099-01-01T00:00:00Z"))
                .expect("append");
        }
        let c = read(&ledger_path(&p)).expect("read").expect("a ledger");
        assert_eq!(c.lines.len(), 2);
        assert_eq!(c.lines.first().map(|l| l.seq), Some(1));
        // line 1 carries the CA id, line 2 does not; line 2's prev is the hash of line 1's bytes
        assert!(c.lines.first().is_some_and(|l| l.rec.get("ca").is_some()));
        assert!(c.lines.get(1).is_some_and(|l| l.rec.get("ca").is_none()));
        let text = std::fs::read_to_string(ledger_path(&p)).expect("text");
        let first = text.lines().next().expect("a line");
        assert_eq!(
            c.lines.get(1).and_then(|l| str_of(&l.rec, "prev")),
            Some(hash(first.as_bytes()).as_str())
        );
        // the head is the last line's
        assert_eq!(read_head(&p).expect("head"), c.head());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn damage_stops_signing_and_a_torn_tail_does_not() {
        let (d, p) = home("damage");
        let out = Out::default();
        {
            let mut w = open(&p, &out, &Known::default()).expect("open");
            w.append("issued", issued("a", "01", "2099-01-01T00:00:00Z"))
                .expect("append");
            w.append("issued", issued("b", "02", "2099-01-01T00:00:00Z"))
                .expect("append");
        }
        let path = ledger_path(&p);
        let good = std::fs::read(&path).expect("bytes");

        // a half written last line: cut off, the rest is fine
        let mut torn = good.clone();
        torn.extend_from_slice(b"{\"v\":1,\"seq\":3");
        std::fs::write(&path, &torn).expect("write");
        assert!(read(&path).expect("read").expect("some").torn);
        {
            let w = open(&p, &out, &Known::default());
            assert!(w.is_ok());
        }
        assert_eq!(std::fs::read(&path).expect("bytes"), good);

        // a changed byte inside line 1: line 2's prev no longer matches
        let mut edited = good.clone();
        let at = edited.iter().position(|b| *b == b'n').expect("a byte");
        if let Some(b) = edited.get_mut(at) {
            *b = b'N';
        }
        std::fs::write(&path, &edited).expect("write");
        assert!(read(&path).is_err());
        assert!(open(&p, &out, &Known::default()).is_err());

        // a shorter ledger than the head says
        let first_line_end = good.iter().position(|b| *b == b'\n').expect("newline") + 1;
        std::fs::write(&path, good.get(..first_line_end).expect("a line")).expect("write");
        let why = problem(&read(&path), &read_head(&p)).expect("a problem");
        assert!(why.contains("shortened or replaced"), "{why}");
        assert!(open(&p, &out, &Known::default()).is_err());

        // a ledger gone while the head is there
        std::fs::remove_file(&path).expect("rm");
        let why = problem(&read(&path), &read_head(&p)).expect("a problem");
        assert!(why.contains("missing"), "{why}");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_chain_with_the_same_length_and_another_line_is_a_fork() {
        let (d, p) = home("fork");
        let out = Out::default();
        {
            let mut w = open(&p, &out, &Known::default()).expect("open");
            w.append("issued", issued("a", "01", "2099-01-01T00:00:00Z"))
                .expect("append");
        }
        let head = read_head(&p).expect("head").expect("a head");
        // another chain of the same length, as a failover could leave
        std::fs::remove_file(ledger_path(&p)).expect("rm");
        std::fs::remove_file(head_path(&p)).expect("rm");
        {
            let mut w = open(&p, &out, &Known::default()).expect("open");
            w.append("issued", issued("a", "99", "2099-01-01T00:00:00Z"))
                .expect("append");
        }
        write_head(&p, &head).expect("old head");
        let why = problem(&read(&ledger_path(&p)), &read_head(&p)).expect("a problem");
        assert!(why.contains("rewritten, or forked"), "{why}");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_first_writer_seeds_from_what_state_says_and_later_ones_reconcile() {
        let (d, p) = home("seed");
        let out = Out::default();
        let known = Known {
            certs: vec![issued("a", "0A", "2099-01-01T00:00:00Z")],
            revoked: vec![json!({"id": "old", "serial": "0B", "reason": "lost"})],
        };
        {
            let w = open(&p, &out, &known).expect("open");
            assert!(w.is_revoked("0B"));
            assert!(w.serial("0A").is_some());
        }
        let c = read(&ledger_path(&p)).expect("read").expect("some");
        let sources: Vec<_> = c
            .lines
            .iter()
            .filter_map(|l| str_of(&l.rec, "source"))
            .collect();
        assert_eq!(sources, ["state", "state"]);
        // the same serials again: nothing is written
        {
            let w = open(&p, &out, &known).expect("open");
            drop(w);
        }
        assert_eq!(
            read(&ledger_path(&p))
                .expect("read")
                .expect("some")
                .lines
                .len(),
            2
        );
        // a new one found later is a reconcile
        let more = Known {
            certs: vec![
                issued("a", "0A", "2099-01-01T00:00:00Z"),
                issued("c", "0C", "2099-01-01T00:00:00Z"),
            ],
            revoked: known.revoked.clone(),
        };
        {
            let _w = open(&p, &out, &more).expect("open");
        }
        let c = read(&ledger_path(&p)).expect("read").expect("some");
        assert_eq!(
            c.last().and_then(|l| str_of(&l.rec, "source")),
            Some("reconcile")
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn revoking_by_id_finds_every_live_serial_of_it() {
        let (d, p) = home("byid");
        let out = Out::default();
        let mut w = open(&p, &out, &Known::default()).expect("open");
        w.append("issued", issued("a", "01", "2099-01-01T00:00:00Z"))
            .expect("append");
        w.append("issued", issued("a", "02", "2099-01-01T00:00:00Z"))
            .expect("append");
        w.append("issued", issued("a", "03", "2001-01-01T00:00:00Z"))
            .expect("append");
        w.append("issued", issued("b", "04", "2099-01-01T00:00:00Z"))
            .expect("append");
        w.append("revoked", json!({"serial": "01", "id": "a"}))
            .expect("append");
        let live: Vec<String> = w.live_serials("a").into_iter().map(|s| s.serial).collect();
        // 01 is revoked, 03 has expired
        assert_eq!(live, ["02"]);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_revocations_come_with_what_the_issued_record_knows_and_only_from_a_ledger_that_verifies()
    {
        let (d, p) = home("revs");
        let out = Out::default();
        assert_eq!(revocations(&p), Ok(Vec::new())); // never signed anything: nothing revoked
        {
            let mut w = open(&p, &out, &Known::default()).expect("open");
            w.append("issued", issued("a", "01", "2099-01-01T00:00:00Z"))
                .expect("append");
            // a bare revocation (as a seeded one from state.json is), then a repeat of it, then another
            w.append(
                "revoked",
                json!({"serial": "01", "id": "a", "revoked_at": "2026-12-01T00:00:00Z"}),
            )
            .expect("append");
            w.append(
                "revoked",
                json!({"serial": "01", "id": "a", "revoked_at": "2026-12-02T00:00:00Z"}),
            )
            .expect("append");
            w.append(
                "revoked",
                json!({"serial": "0F", "id": "z", "not_after": "2030-01-01T00:00:00Z"}),
            )
            .expect("append");
        }
        let r = revocations(&p).expect("revocations");
        assert_eq!(r.len(), 2, "once per serial");
        let one = r.iter().find(|x| x.serial == "01").expect("01");
        assert_eq!(one.issuer.as_deref(), Some("AA:BB"));
        assert_eq!(one.not_after.as_deref(), Some("2099-01-01T00:00:00Z"));
        assert_eq!(
            one.revoked_at.as_deref(),
            Some("2026-12-01T00:00:00Z"),
            "the first record wins"
        );
        let other = r.iter().find(|x| x.serial == "0F").expect("0F");
        assert_eq!(
            (other.issuer.as_deref(), other.not_after.as_deref()),
            (None, Some("2030-01-01T00:00:00Z"))
        );
        // a ledger that does not verify gives no revocations, not an empty list
        std::fs::write(ledger_path(&p), b"garbage\n").expect("damage");
        assert!(revocations(&p).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn accept_loss_keeps_the_damaged_file_and_starts_again_with_restored() {
        let (d, p) = home("loss");
        let out = Out::default();
        {
            let mut w = open(&p, &out, &Known::default()).expect("open");
            w.append("issued", issued("a", "01", "2099-01-01T00:00:00Z"))
                .expect("append");
        }
        let ca = read_ca_id(&p).expect("an id");
        std::fs::write(ledger_path(&p), b"garbage\n").expect("damage");
        let known = Known {
            certs: vec![issued("a", "01", "2099-01-01T00:00:00Z")],
            revoked: Vec::new(),
        };
        assert!(accept_loss(&p, &out, 1, &Known::default(), false).is_ok());
        // a healthy ledger is not something to accept a loss of
        assert!(accept_loss(&p, &out, 1, &known, false).is_err());
        let c = read(&ledger_path(&p)).expect("read").expect("some");
        let first = c.lines.first().expect("a line");
        assert_eq!(str_of(&first.rec, "event"), Some("restored"));
        assert_eq!(str_of(&first.rec, "ca"), Some(ca.as_str()));
        assert_eq!(str_of(&first.rec, "reason"), Some("accept-loss"));
        let kept = str_of(&first.rec, "kept_as").expect("a name").to_owned();
        assert!(archive_dir(&p).join(&kept).exists());
        assert_eq!(
            std::fs::read(archive_dir(&p).join(&kept)).expect("kept"),
            b"garbage\n"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_standby_keeps_what_it_finds_and_has_no_head() {
        let (d, p) = home("standby");
        let out = Out::default();
        {
            let mut w = open(&p, &out, &Known::default()).expect("open");
            w.append("issued", issued("a", "01", "2099-01-01T00:00:00Z"))
                .expect("append");
            w.append("revoked", json!({"serial": "01", "id": "a"}))
                .expect("append");
        }
        let r = put_aside_for_standby(&p).expect("ok").expect("a ledger");
        assert_eq!((r.records, r.last_seq, r.revocations), (2, 2, 1));
        assert!(!ledger_path(&p).exists());
        assert!(!head_path(&p).exists());
        assert!(archive_dir(&p).join(&r.file).exists());
        let _ = std::fs::remove_dir_all(&d);
    }
}
