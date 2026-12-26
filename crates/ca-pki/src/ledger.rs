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
use ca_core::json::{Map, Value, compact as json_line, json, parse};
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
    if event == "checkpoint" {
        let archived = rec.get("archived");
        let named = archived.is_some_and(|a| {
            u64_of(a, "seq") == seq.checked_sub(1) && str_of(a, "sha256") == Some(want_prev)
        });
        if !(first_of_file && seq >= 2 && named && str_of(&rec, "segment").is_some()) {
            return Err(bad(
                "a checkpoint begins a file and names the archived line before it",
            ));
        }
    }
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
    read_bytes(&bytes).map(Some)
}

/// [`read`] for ledger bytes that did not come from the ledger's own path (a sync payload).
pub fn read_bytes(bytes: &[u8]) -> Result<Chain, String> {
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
    Ok(chain)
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
    read_head_at(&head_path(paths))
}

/// [`read_head`] for a head file somewhere else (the one a restore moved aside).
pub fn read_head_at(p: &Path) -> Result<Option<Head>, String> {
    let text = match std::fs::read_to_string(p) {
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

/// What stops signing right now, read from disk: cheaper than [`inspect`], which also looks for
/// ledgers kept from an earlier role.
pub fn problem_now(paths: &Paths) -> Option<String> {
    problem(&read(&ledger_path(paths)), &read_head(paths))
}

// ── For an export ───────────────────────────────────────────────────────────

/// Up to where a reader of exports has the ledger: the last line it was given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Position {
    pub head: Head,
    /// when that line was written: what is newer than it, when no file holds it any more
    pub ts: String,
}

/// The first and the last line of a ledger file.
#[derive(Debug, Clone)]
struct Edges {
    first: Line,
    last: Line,
}

impl Edges {
    fn ts(&self) -> &str {
        str_of(&self.first.rec, "ts").unwrap_or_default()
    }

    /// Does `next` go on where this file ends? Not when they share numbers, and not when `next`
    /// names another line as the one before it: then the two were written by different hosts.
    fn leads_to(&self, next: &Line) -> bool {
        match (self.last.seq + 1).cmp(&next.seq) {
            std::cmp::Ordering::Less => true,
            std::cmp::Ordering::Equal => str_of(&next.rec, "prev") == Some(&*self.last.hash),
            std::cmp::Ordering::Greater => false,
        }
    }
}

/// A file of the archive, with its ends.
type Segment = (PathBuf, Edges);

/// The ledger as an export reads it, taken while nothing writes to it.
#[derive(Debug)]
pub struct Held {
    /// why it is not to be trusted; then it has no head and no lines
    pub problem: Option<String>,
    /// the last line. None: there is no ledger yet, or a problem
    pub head: Option<Head>,
    ca_id: Option<String>,
    active: Vec<u8>,
    chain: Chain,
}

/// The lines of the ledger that a reader does not have yet, oldest first.
#[derive(Debug, Default)]
pub struct Lines {
    /// archived files, and how many bytes at the start of each the reader has
    archived: Vec<(PathBuf, usize)>,
    active: Vec<u8>,
    /// archived files that are not in it, by name: they do not fit the line of the others
    pub left_out: Vec<String>,
}

/// Read the active file and its head under the lock, so that neither is ahead of the other.
pub fn held(paths: &Paths) -> Result<Held, String> {
    let _lock = take_lock(paths)?;
    let bytes = match std::fs::read(ledger_path(paths)) {
        Ok(b) => Some(b),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(format!("cannot read {}: {e}", ledger_path(paths).display())),
    };
    let chain = bytes.as_deref().map(read_bytes).transpose();
    let problem = problem(&chain, &read_head(paths));
    let mut active = bytes.unwrap_or_default();
    let chain = chain.ok().flatten().unwrap_or_default();
    active.truncate(chain.good_len);
    let ca_id = read_ca_id(paths).or_else(|| {
        chain
            .lines
            .first()
            .and_then(|l| str_of(&l.rec, "ca"))
            .map(str::to_owned)
    });
    Ok(Held {
        head: chain.head().filter(|_| problem.is_none()),
        problem,
        ca_id,
        active,
        chain,
    })
}

/// The first and the last line of a file of the archive, without reading the rest of it.
fn edges(path: &Path) -> Option<Edges> {
    use std::io::{BufRead as _, Read as _, Seek as _, SeekFrom};
    let mut f = std::fs::File::open(path).ok()?;
    let len = f.metadata().ok()?.len();
    let mut first = Vec::new();
    std::io::BufReader::new(&f)
        .read_until(b'\n', &mut first)
        .ok()?;
    let first = check_line(1, first.strip_suffix(b"\n")?, None, true).ok()?;
    let mut back = 8192u64;
    loop {
        let from = len.saturating_sub(back);
        f.seek(SeekFrom::Start(from)).ok()?;
        let mut tail = Vec::new();
        f.read_to_end(&mut tail).ok()?;
        let tail = tail.strip_suffix(b"\n")?;
        let start = tail.iter().rposition(|b| *b == b'\n').map(|i| i + 1);
        match start.or((from == 0).then_some(0)) {
            Some(at) => {
                let last = check_line(1, tail.get(at..)?, None, from == 0 && at == 0).ok()?;
                return Some(Edges { first, last });
            }
            None => back = back.saturating_mul(8),
        }
    }
}

/// How many bytes of a ledger file come up to and including the line `at`. None: it is not there.
fn bytes_to(bytes: &[u8], at: &Head) -> Option<usize> {
    let mut end = 0usize;
    for line in bytes.split_inclusive(|b| *b == b'\n') {
        end += line.len();
        if line
            .strip_suffix(b"\n")
            .is_some_and(|l| hash(l) == at.sha256)
        {
            return Some(end);
        }
    }
    None
}

impl Held {
    /// The id of this CA, if it has one.
    pub fn ca_id(&self) -> Option<&str> {
        self.ca_id.as_deref()
    }

    /// Where a reader stands that was given every line.
    pub fn position(&self) -> Option<Position> {
        let last = self.chain.last().filter(|_| self.problem.is_none())?;
        Some(Position {
            head: Head {
                seq: last.seq,
                sha256: last.hash.clone(),
            },
            ts: str_of(&last.rec, "ts").unwrap_or_default().to_owned(),
        })
    }

    /// The CA certificate that signed, by the serial of what it signed: fingerprints, as far as the
    /// ledger has them. Empty when it is not to be trusted.
    pub fn issuers(&self) -> BTreeMap<String, String> {
        self.chain
            .lines
            .iter()
            .filter(|l| self.problem.is_none() && seeded_as(&l.rec) == Some("issued"))
            .filter_map(|l| {
                let (serial, issuer) = (str_of(&l.rec, "serial")?, str_of(&l.rec, "issuer")?);
                Some((serial.to_owned(), issuer.to_owned()))
            })
            .collect()
    }

    /// Is the line a reader was last told of gone from the ledger, so that another one began or went
    /// on without it? False when this host cannot tell: after a takeover the lines of that time can be
    /// in the archive of the other host, and that is no new ledger.
    pub fn is_gone(&self, paths: &Paths, told: &Position) -> Result<bool, String> {
        let (Some(first), Some(last)) = (self.chain.lines.first(), self.chain.last()) else {
            return Ok(false);
        };
        let at = &told.head;
        if self.problem.is_some() {
            return Ok(false);
        }
        if at.seq >= first.seq {
            let here = self.chain.at(at.seq).is_some_and(|l| l.hash == at.sha256);
            return Ok(at.seq > last.seq || !here);
        }
        // it is older than the active file: look in the archived files of the same ledger
        let (files, _) = history(paths, first)?;
        for (f, e) in files.iter().rev() {
            if at.seq > e.last.seq {
                return Ok(false); // between two files: not held here
            }
            if at.seq >= e.first.seq {
                let bytes =
                    std::fs::read(f).map_err(|e| format!("cannot read {}: {e}", f.display()))?;
                return Ok(bytes_to(&bytes, at).is_none());
            }
        }
        Ok(false)
    }

    /// The lines after `from`, or with `None` every line this host holds: the archived files, then
    /// the active one. A ledger with a problem gives none.
    pub fn lines_after(&self, paths: &Paths, from: Option<&Position>) -> Result<Lines, String> {
        let Some(first) = self.chain.lines.first().filter(|_| self.problem.is_none()) else {
            return Ok(Lines::default());
        };
        // most of the time: the reader has a line of the active file
        if let Some(p) = from
            && self
                .chain
                .at(p.head.seq)
                .is_some_and(|l| l.hash == p.head.sha256)
        {
            let had = bytes_to(&self.active, &p.head).unwrap_or(0);
            return Ok(Lines {
                active: self.active.get(had..).unwrap_or_default().to_vec(),
                ..Lines::default()
            });
        }
        let (files, left_out) = history(paths, first)?;
        let mut lines = Lines {
            active: self.active.clone(),
            left_out,
            ..Lines::default()
        };
        let Some(p) = from else {
            lines.archived = files.into_iter().map(|(f, _)| (f, 0)).collect();
            return Ok(lines);
        };
        // the line is in an archived file: go on after it
        for (i, (f, e)) in files.iter().enumerate().rev() {
            if (e.first.seq..=e.last.seq).contains(&p.head.seq) {
                let bytes =
                    std::fs::read(f).map_err(|e| format!("cannot read {}: {e}", f.display()))?;
                if let Some(had) = bytes_to(&bytes, &p.head) {
                    let rest = files.iter().skip(i + 1).map(|(f, _)| (f.clone(), 0));
                    lines.archived = std::iter::once((f.clone(), had)).chain(rest).collect();
                    return Ok(lines);
                }
            }
        }
        // no file holds it any more (a loss that was accepted, an archive that was tidied): what was
        // begun after it
        lines.archived = files
            .into_iter()
            .filter(|(_, e)| {
                e.ts() > p.ts.as_str()
                    // in the same second: only the line that starts a chain after a loss
                    || (e.ts() == p.ts && str_of(&e.first.rec, "event") == Some("restored"))
            })
            .map(|(f, _)| (f, 0))
            .collect();
        Ok(lines)
    }
}

/// The archived files whose lines lead to `active`, the first line of the active file, oldest first;
/// and the names of those that do not. After a failover and back, two hosts have written the same
/// numbers. The later file has what counted, so an earlier one that does not lead to it is left out as
/// a whole: a part of it would look like a chain that was changed.
fn history(paths: &Paths, active: &Line) -> Result<(Vec<Segment>, Vec<String>), String> {
    let dir = archive_dir(paths);
    let mut found: Vec<Segment> = Vec::new();
    let mut left_out = Vec::new();
    let entries = match std::fs::read_dir(&dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((found, left_out)),
        Err(e) => return Err(format!("cannot read {}: {e}", dir.display())),
    };
    for e in entries.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if name.starts_with("segment-") {
            match edges(&e.path()) {
                Some(ends) => found.push((e.path(), ends)),
                None => left_out.push(name),
            }
        }
    }
    // two files that were begun in the same second: the one written to last is the later one
    let written = |p: &Path| std::fs::metadata(p).and_then(|m| m.modified()).ok();
    found.sort_by_cached_key(|(p, e)| (e.ts().to_owned(), written(p), e.first.seq));
    let mut kept: Vec<Segment> = Vec::new();
    // drop from the end what does not lead to `next`; a line numbered 1 starts a new chain, and what
    // came before it stays
    let mut make_way = |kept: &mut Vec<Segment>, next: &Line| {
        while next.seq > 1
            && let Some((f, e)) = kept.pop_if(|(_, e)| !e.leads_to(next))
        {
            left_out.extend(f.file_name().map(|n| n.to_string_lossy().into_owned()));
            // that was the start of this chain: what is before it is another one
            if e.first.seq == 1 {
                break;
            }
        }
    };
    for (f, e) in found {
        make_way(&mut kept, &e.first);
        kept.push((f, e));
    }
    make_way(&mut kept, active);
    left_out.sort();
    Ok((kept, left_out))
}

impl Lines {
    /// Hand each line to `f`, without its newline. One file is in memory at a time.
    pub fn each(&self, f: &mut dyn FnMut(&str) -> Result<(), String>) -> Result<(), String> {
        let mut all = |bytes: &[u8], name: &str| {
            for line in bytes.split_inclusive(|b| *b == b'\n') {
                let text = line
                    .strip_suffix(b"\n")
                    .and_then(|l| std::str::from_utf8(l).ok())
                    .ok_or_else(|| format!("{name} has a line that is not text"))?;
                f(text)?;
            }
            Ok::<(), String>(())
        };
        for (path, had) in &self.archived {
            let bytes =
                std::fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
            all(
                bytes.get(*had..).unwrap_or_default(),
                &path.display().to_string(),
            )?;
        }
        all(&self.active, "the ledger")
    }
}

// ── The CA id ───────────────────────────────────────────────────────────────

/// The id of this CA, if it has one.
pub fn read_ca_id(paths: &Paths) -> Option<String> {
    let t = std::fs::read_to_string(id_path(paths)).ok()?;
    let t = t.trim();
    is_hex(t, 32).then(|| t.to_owned())
}

/// The id of this CA, made now if it has none.
pub fn make_ca_id(paths: &Paths) -> Result<String, String> {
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
        // a record carried into a new file stands for the one it carries
        "carried" => match str_of(rec, "was")? {
            "seeded" => str_of(rec, "as"),
            w @ ("issued" | "revoked") => Some(w),
            _ => None,
        },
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
        if let Some(size) = std::fs::metadata(ledger_path(paths))
            .ok()
            .map(|m| m.len())
            .filter(|n| *n >= HARD_CAP)
        {
            return Err(format!(
                "the ledger has grown to {} MiB, the most that one sync can carry; nothing is signed until it is smaller: ca ledger compact",
                size >> 20
            ));
        }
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
    /// lacks. By serial, so running it twice writes nothing the second time. One whose certificate
    /// has expired is not written: it can be neither revoked nor listed, and a compaction would
    /// only move it out again.
    fn reconcile(&mut self, known: &Known, source: &str) -> Result<(), String> {
        for (list, side) in [(&known.certs, "issued"), (&known.revoked, "revoked")] {
            for body in list {
                let Some(serial) = str_of(body, "serial") else {
                    continue;
                };
                if parse_end(body).is_some_and(|end| end <= now()) {
                    continue;
                }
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
        let line = json_line(&rec);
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
    /// a ledger kept from an earlier role that holds lines this chain lacks: its file name, how many
    /// revocations and how many certificates (`ca ledger salvage`)
    pub salvage: Option<(String, usize, usize)>,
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
        salvage: salvageable(paths),
    }
}

/// Once per ledger kept from an earlier role (`replaced-*` in the archive): what it holds that this
/// chain lacks, as the first sync after enrolling brings the primary's chain in. None: nothing new
/// to report.
pub fn report_replaced(paths: &Paths) -> Option<(String, usize, usize)> {
    let dir = archive_dir(paths);
    let mut names: Vec<String> = std::fs::read_dir(&dir)
        .ok()?
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("replaced-") && !dir.join(format!(".reported-{n}")).exists())
        .collect();
    names.sort();
    let mut found = None;
    for n in names {
        let Ok(m) = missing_from(paths, &dir.join(&n)) else {
            continue;
        };
        let marker = dir.join(format!(".reported-{n}"));
        let _ = std::fs::write(&marker, b"");
        own_like_ca(paths, &marker);
        if !m.revocations.is_empty() || !m.certs.is_empty() {
            found = Some((n, m.revocations.len(), m.certs.len()));
        }
    }
    found
}

/// The newest ledger kept by `put_aside_for_standby`, if it holds lines the current chain lacks.
fn salvageable(paths: &Paths) -> Option<(String, usize, usize)> {
    let newest = std::fs::read_dir(archive_dir(paths))
        .ok()?
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("replaced-"))
        .max()?;
    let m = missing_from(paths, &archive_dir(paths).join(&newest)).ok()?;
    (!m.revocations.is_empty() || !m.certs.is_empty()).then_some((
        newest,
        m.revocations.len(),
        m.certs.len(),
    ))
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

fn compact_line(v: &Value) -> String {
    json_line(v)
}

/// A file in the archive folder, which is made if need be.
fn aside_named(paths: &Paths, name: &str) -> Result<PathBuf, String> {
    let dir = archive_dir(paths);
    std::fs::create_dir_all(&dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o750));
    own_like_ca(paths, &dir);
    Ok(dir.join(name))
}

/// Where a ledger is kept when it is put aside: `<data>/ledger-archive/<what>-<UTC time>.jsonl`. A
/// time whose name is taken is passed over, so that nothing in the archive is replaced and the
/// newest file still sorts last.
fn aside(paths: &Paths, what: &str) -> Result<PathBuf, String> {
    let mut at = now();
    loop {
        let stamp = Utc::from_unix(at).iso().replace([':', '-'], "");
        let to = aside_named(paths, &format!("{what}-{stamp}.jsonl"))?;
        if to.symlink_metadata().is_err() {
            return Ok(to);
        }
        at += 1;
    }
}

/// The name a compaction keeps the live file under: `segment-<first>-<last>.jsonl`. Line numbers
/// start again after `accept-loss`, so an older chain's segment can have that name. It stays, and
/// this one gets `-2`, `-3` and so on. A file that holds nothing the live one does not is what a
/// compaction that stopped half way left behind, and is made again.
fn segment_name(paths: &Paths, first: u64, last: u64) -> String {
    let dir = archive_dir(paths);
    let stem = format!("segment-{first:010}-{last:010}");
    let mut name = format!("{stem}.jsonl");
    let mut n = 1;
    loop {
        let at = dir.join(&name);
        let leftover = |had: Vec<u8>| {
            std::fs::read(ledger_path(paths)).is_ok_and(|live| live.starts_with(&had))
        };
        if at.symlink_metadata().is_err() || std::fs::read(&at).is_ok_and(leftover) {
            return name;
        }
        n += 1;
        name = format!("{stem}-{n}.jsonl");
    }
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

// ── Compaction ──────────────────────────────────────────────────────────────

/// The active ledger is never allowed to grow past this: one sync has to carry it (the receiver
/// reads at most 64 MiB of compressed payload). Signing stops until `ca ledger compact` shrinks it.
pub const HARD_CAP: u64 = 64 << 20;

/// A compaction that would drop fewer lines than this is not worth a new file.
pub const MIN_GAIN: usize = 500;

/// What a compaction did.
#[derive(Debug, Clone)]
pub struct Compacted {
    /// the file name, in the archive, of the lines that moved
    pub segment: String,
    /// lines that moved to it (all the active file's: the live ones are carried into the new file)
    pub moved: u64,
    pub carried: u64,
    /// lines in the active file now
    pub kept: u64,
}

/// The start of a record: its envelope, with the keys in the order they are always written.
fn envelope(seq: u64, prev: &str, ts: &str, epoch: u64, event: &str) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("v".into(), json!(FORMAT));
    m.insert("seq".into(), json!(seq));
    m.insert("prev".into(), json!(prev));
    m.insert("ts".into(), json!(ts));
    m.insert("epoch".into(), json!(epoch));
    m.insert("run".into(), json!(run_id()));
    m.insert("event".into(), json!(event));
    m
}

fn parse_end(rec: &Value) -> Option<i64> {
    str_of(rec, "not_after").and_then(parse_iso)
}

/// Move the lines that no longer matter out of the active file, so one sync stays small. A line
/// matters while its certificate can still be used: every record of a serial that has not expired
/// is carried into the new file first (`carried`: the original's keys, plus `was` and where it
/// came from, `of`), then the whole older part moves, untouched, to a segment in the archive. The
/// active file is then a `checkpoint` naming the last archived line, the carried records, and
/// whatever is written next. A revocation with no end date for its certificate is kept until
/// `keep_until` (the latest end of the CA certificates this host holds). Nothing is done unless the
/// lines that would be dropped (not carried) number at least `min_gain` and are at least half the
/// file; `min_gain` 0 waives that. `at` is the time that decides what has expired.
pub fn compact(
    paths: &Paths,
    epoch: u64,
    at: i64,
    keep_until: Option<i64>,
    min_gain: usize,
) -> Result<Option<Compacted>, String> {
    may_write(paths)?;
    let _lock = take_lock(paths)?;
    let chain = read(&ledger_path(paths));
    let head = read_head(paths);
    if let Some(why) = problem(&chain, &head) {
        return Err(why);
    }
    let Some(c) = chain.ok().flatten() else {
        return Ok(None);
    };
    let (Some(first), Some(last)) = (c.lines.first(), c.lines.last()) else {
        return Ok(None);
    };
    // when each serial ends, as far as the records say
    let mut issued_end: BTreeMap<String, Option<i64>> = BTreeMap::new();
    let mut revoked_end: BTreeMap<String, Option<i64>> = BTreeMap::new();
    for l in &c.lines {
        let (Some(side), Some(serial)) = (seeded_as(&l.rec), str_of(&l.rec, "serial")) else {
            continue;
        };
        let end = parse_end(&l.rec);
        match side {
            "issued" => {
                issued_end.insert(serial.to_owned(), end);
            }
            "revoked" => {
                revoked_end.entry(serial.to_owned()).or_insert(end);
            }
            _ => {}
        }
    }
    let live = |serial: &str| match issued_end.get(serial) {
        Some(end) => end.is_none_or(|t| t > at),
        None => match revoked_end.get(serial) {
            Some(Some(t)) => *t > at,
            _ => keep_until.is_none_or(|k| k > at),
        },
    };
    let carry: Vec<&Line> = c
        .lines
        .iter()
        .filter(|l| seeded_as(&l.rec).is_some() && str_of(&l.rec, "serial").is_some_and(live))
        .collect();
    let dropped = c.lines.len() - carry.len();
    if dropped == 0 || (min_gain > 0 && (dropped < min_gain || dropped * 2 < c.lines.len())) {
        return Ok(None);
    }

    // the new active file
    let ts = Utc::from_unix(now()).iso();
    let segment = segment_name(paths, first.seq, last.seq);
    let mut prev = last.hash.clone();
    let mut seq = last.seq + 1;
    let mut text = String::new();
    let mut put = |rec: Map<String, Value>, prev: &mut String| {
        let line = compact_line(&Value::Object(rec));
        *prev = hash(line.as_bytes());
        text.push_str(&line);
        text.push('\n');
    };
    let mut cp = envelope(seq, &prev, &ts, epoch, "checkpoint");
    cp.insert(
        "ca".into(),
        json!(str_of(&first.rec, "ca").unwrap_or_default()),
    );
    cp.insert(
        "archived".into(),
        json!({"seq": last.seq, "sha256": last.hash}),
    );
    cp.insert("segment".into(), json!(segment));
    put(cp, &mut prev);
    seq += 1;
    for l in &carry {
        let event = str_of(&l.rec, "event").unwrap_or_default();
        let again = event == "carried";
        let mut m = envelope(seq, &prev, &ts, epoch, "carried");
        if let Some(o) = l.rec.as_object() {
            for (k, v) in o {
                if !ENVELOPE.contains(&k.as_str()) && k != "was" && k != "of" {
                    m.insert(k.clone(), v.clone());
                }
            }
        }
        let was = if again {
            str_of(&l.rec, "was").unwrap_or_default()
        } else {
            event
        };
        m.insert("was".into(), json!(was));
        let of = if again {
            l.rec.get("of").cloned().unwrap_or(Value::Null)
        } else {
            json!({"seq": l.seq, "ts": str_of(&l.rec, "ts"), "sha256": l.hash})
        };
        m.insert("of".into(), of);
        put(m, &mut prev);
        seq += 1;
    }
    let live_path = ledger_path(paths);
    let tmp = live_path.with_extension("jsonl.new");
    let wrote = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o640)
        .open(&tmp)
        .and_then(|mut f| f.write_all(text.as_bytes()).and_then(|()| f.sync_all()));
    if let Err(e) = wrote {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("cannot write {}: {e}", tmp.display()));
    }
    let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o640));
    own_like_ca(paths, &tmp);
    // the old file is kept as a segment in the archive (a hard link: the same file, nothing copied),
    // and only then does the new one take its place
    let to = aside_named(paths, &segment)?;
    // nothing is here, or a leftover of this same file (`segment_name`)
    let _ = std::fs::remove_file(&to);
    std::fs::hard_link(&live_path, &to)
        .or_else(|_| std::fs::copy(&live_path, &to).map(|_| ()))
        .map_err(|e| format!("cannot keep the old ledger as {}: {e}", to.display()))?;
    std::fs::rename(&tmp, &live_path)
        .map_err(|e| format!("cannot put the new ledger in place: {e}"))?;
    let kept = seq - last.seq - 1;
    if let Err(e) = write_head(
        paths,
        &Head {
            seq: seq - 1,
            sha256: prev,
        },
    ) {
        // the ledger is right; the head is behind it, and the next write catches it up
        let _ = e;
    }
    Ok(Some(Compacted {
        segment,
        moved: c.lines.len() as u64,
        carried: carry.len() as u64,
        kept,
    }))
}

// ── What a standby does with the ledger in a sync ───────────────────────────

/// What to do with a sync's ledger.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// lay it down
    Apply,
    /// lay it down, and keep the ledger this host has first: the primary started a new chain
    /// (`ca ledger accept-loss`), and what this host holds may have lines it lacks
    ApplyKeepingOld,
}

#[derive(Debug, PartialEq, Eq)]
enum Relation {
    Extends,
    Behind,
    Fork,
}

/// How the ledger in a payload stands to the one this host has.
fn relation(local: &Chain, pay: &Chain) -> Relation {
    let (Some(ll), Some(pl), Some(pf)) = (local.last(), pay.last(), pay.lines.first()) else {
        return Relation::Extends;
    };
    if let Some(same) = pay.at(ll.seq) {
        return if same.hash == ll.hash {
            Relation::Extends
        } else {
            Relation::Fork
        };
    }
    if pl.seq < ll.seq {
        // the payload ends before this host's ledger does: a prefix of it, or another chain
        return match local.at(pl.seq) {
            Some(x) if x.hash == pl.hash => Relation::Behind,
            _ => Relation::Fork,
        };
    }
    if ll.seq < pf.seq {
        // this host's last line lies in what the payload archived: the checkpoint names the line
        // before it, and if this host holds that line it is the same chain
        let named = pf.rec.get("archived");
        let (aseq, ahash) = (
            named.and_then(|a| u64_of(a, "seq")),
            named.and_then(|a| str_of(a, "sha256")),
        );
        if let (Some(aseq), Some(ahash)) = (aseq, ahash)
            && let Some(x) = local.at(aseq)
        {
            return if x.hash == ahash {
                Relation::Extends
            } else {
                Relation::Fork
            };
        }
        // this host is behind what the payload archived: it cannot be told apart from the same chain
        return Relation::Extends;
    }
    Relation::Fork
}

/// May this host replace its ledger with the one in a sync payload? Not with one that does not
/// verify, not with one that is behind its own on the same chain (a primary restored from an old
/// backup would otherwise shorten its standby's ledger at the next sync), and not with another
/// chain, unless that chain says it is a new start (its first line is `restored`). Err says why;
/// the sync is refused and the standby keeps what it has.
pub fn accept_payload(paths: &Paths, payload: &[u8]) -> Result<Verdict, String> {
    let pay = read_bytes(payload)
        .map_err(|e| format!("ledger: the payload's ledger does not verify: {e}"))?;
    let local = match read(&ledger_path(paths)) {
        Ok(Some(l)) if !l.lines.is_empty() => l,
        Ok(_) => return Ok(Verdict::Apply),
        // damaged: what the primary sends is better, and the damaged file is kept
        Err(_) => return Ok(Verdict::ApplyKeepingOld),
    };
    match relation(&local, &pay) {
        Relation::Extends => Ok(Verdict::Apply),
        Relation::Behind => Err(format!(
            "ledger: the payload's ledger ends at record {}, behind this standby's {}: the primary was rolled back or restored from an old backup",
            pay.last().map_or(0, |l| l.seq),
            local.last().map_or(0, |l| l.seq)
        )),
        Relation::Fork => {
            if pay
                .lines
                .first()
                .is_some_and(|l| str_of(&l.rec, "event") == Some("restored"))
            {
                Ok(Verdict::ApplyKeepingOld)
            } else {
                Err("ledger: the payload's ledger is not a continuation of this standby's (another chain, with no restart marked)".to_owned())
            }
        }
    }
}

// ── Lines another ledger holds that this one lacks ──────────────────────────

/// What this host's ledger lacks of another ledger file: certificates and revocations by serial.
#[derive(Debug, Clone, Default)]
pub struct Missing {
    /// bodies ready to be written as `seeded` records (`as` and `source` are added)
    pub certs: Vec<Value>,
    pub revocations: Vec<Value>,
    /// the other file's chain verified; if it did not, its lines were read one by one
    pub verified: bool,
}

/// Every record of a file that is valid JSON, whether or not the chain verifies.
fn lenient_records(path: &Path) -> Vec<Value> {
    std::fs::read_to_string(path)
        .map(|t| {
            t.lines()
                .filter_map(parse)
                .filter(Value::is_object)
                .collect()
        })
        .unwrap_or_default()
}

fn missing_in(have: &Chain, other: &[Value], verified: bool) -> Missing {
    let mut have_issued: BTreeSet<&str> = BTreeSet::new();
    let mut have_revoked: BTreeSet<&str> = BTreeSet::new();
    for l in &have.lines {
        if let (Some(side), Some(serial)) = (seeded_as(&l.rec), str_of(&l.rec, "serial")) {
            if side == "issued" {
                have_issued.insert(serial);
            } else if side == "revoked" {
                have_revoked.insert(serial);
            }
        }
    }
    let mut m = Missing {
        verified,
        ..Missing::default()
    };
    let mut seen: BTreeSet<(String, bool)> = BTreeSet::new();
    for rec in other {
        let (Some(side), Some(serial)) = (seeded_as(rec), str_of(rec, "serial")) else {
            continue;
        };
        let revoked = side == "revoked";
        let have_it = if revoked {
            have_revoked.contains(serial)
        } else {
            have_issued.contains(serial)
        };
        if have_it || !seen.insert((serial.to_owned(), revoked)) {
            continue;
        }
        let mut body = Map::new();
        if let Some(o) = rec.as_object() {
            for (k, v) in o {
                if !ENVELOPE.contains(&k.as_str())
                    && !matches!(k.as_str(), "was" | "of" | "as" | "source")
                {
                    body.insert(k.clone(), v.clone());
                }
            }
        }
        if revoked {
            m.revocations.push(Value::Object(body));
        } else {
            m.certs.push(Value::Object(body));
        }
    }
    m
}

/// What this host's ledger lacks of the ledger in `other` (a file kept from an earlier role, or
/// from before a restore). Err: this host's own ledger cannot be read.
pub fn missing_from(paths: &Paths, other: &Path) -> Result<Missing, String> {
    let have = read(&ledger_path(paths))?.unwrap_or_default();
    Ok(match read(other) {
        Ok(Some(o)) => {
            let recs: Vec<Value> = o.lines.iter().map(|l| l.rec.clone()).collect();
            missing_in(&have, &recs, true)
        }
        Ok(None) => Missing::default(),
        Err(_) => missing_in(&have, &lenient_records(other), false),
    })
}

/// What `salvage` wrote.
#[derive(Debug, Clone, Copy)]
pub struct Salvaged {
    pub revocations: usize,
    pub certs: usize,
    pub verified: bool,
}

/// Write the lines of `other` this ledger lacks as `seeded` records (`source: salvage`), the
/// revocations first. A certificate that was signed but never reached this chain may still be in
/// use; this can only add serials that may later be revoked. Lines from a file whose chain did not
/// verify are marked `unverified`.
pub fn salvage(
    paths: &Paths,
    out: &Out,
    epoch: u64,
    other: &Path,
    known: &Known,
) -> Result<Salvaged, String> {
    let mut w = Writer::open(paths, out, epoch, known)?;
    let m = missing_from(paths, other)?;
    for (list, side) in [(&m.revocations, "revoked"), (&m.certs, "issued")] {
        for body in list {
            let mut b = body.as_object().cloned().unwrap_or_default();
            b.insert("as".into(), json!(side));
            b.insert("source".into(), json!("salvage"));
            if !m.verified {
                b.insert("unverified".into(), json!(true));
            }
            w.append("seeded", Value::Object(b))?;
        }
    }
    Ok(Salvaged {
        revocations: m.revocations.len(),
        certs: m.certs.len(),
        verified: m.verified,
    })
}

// ── A restore ───────────────────────────────────────────────────────────────

/// Whose ledger a restore kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kept {
    /// this host's own: it has the backup's last line and goes further
    Host,
    /// the backup's, with a `restored` record that names both heads
    Backup,
    /// there was no ledger anywhere
    Nothing,
}

/// What `after_restore` did.
#[derive(Debug, Clone, Copy)]
pub struct RestoreOutcome {
    pub kept: Kept,
    pub salvaged: usize,
}

fn copy_ledger_over(paths: &Paths, from: &Path) -> Result<(), String> {
    let to = ledger_path(paths);
    if let Some(d) = to.parent() {
        let _ = std::fs::create_dir_all(d);
    }
    std::fs::copy(from, &to).map_err(|e| format!("cannot copy {}: {e}", from.display()))?;
    let _ = std::fs::set_permissions(&to, std::fs::Permissions::from_mode(0o640));
    own_like_ca(paths, &to);
    Ok(())
}

/// A restore has unpacked a backup's ledger (if it had one) into the data directory, and moved
/// the host's own data directory aside (`aside`, if the host had a CA). Decide whose ledger goes
/// on. The host's own is kept when it verifies, holds the backup's last line (the same history)
/// and goes further: everything signed after the backup stays known, and so can be revoked by id.
/// Otherwise the backup's is kept, a `restored` record names both heads and the file that was
/// kept, and whatever the host's ledger held that the backup's does not is written as `seeded`
/// records (`source: salvage`, marked `unverified` if its chain did not verify). A restore on a
/// host that had no ledger says so in the record (`previous_head: null`).
pub fn after_restore(
    paths: &Paths,
    out: &Out,
    epoch: u64,
    aside: Option<&Path>,
    known: &Known,
) -> Result<RestoreOutcome, String> {
    let theirs = aside.map(|a| a.join("pki").join("ledger.jsonl"));
    let theirs_head = aside.and_then(|a| read_head_at(&a.join("ledger.head")).ok().flatten());
    let host = theirs.as_deref().and_then(|p| read(p).ok().flatten());
    let backup = read(&ledger_path(paths)).ok().flatten();
    let _ = std::fs::remove_file(head_path(paths));
    match (&host, &backup) {
        (None, None) => Ok(RestoreOutcome {
            kept: Kept::Nothing,
            salvaged: 0,
        }),
        (Some(h), b)
            if b.as_ref().is_none_or(|b| {
                b.last().is_some_and(|bl| {
                    h.at(bl.seq).is_some_and(|x| x.hash == bl.hash)
                        && h.last().is_some_and(|hl| hl.seq > bl.seq)
                }) || b.lines.is_empty()
            }) =>
        {
            // the host's own ledger goes on; the backup's is its prefix
            if let Some(p) = theirs.as_deref() {
                copy_ledger_over(paths, p)?;
            }
            if let Some(head) = h.head() {
                write_head(paths, &head)?;
            }
            Ok(RestoreOutcome {
                kept: Kept::Host,
                salvaged: 0,
            })
        }
        _ => {
            // the backup's ledger goes on, and says what it replaced
            let b_head = backup.as_ref().and_then(Chain::head);
            let mut salvaged = 0;
            if let Some(h) = &b_head {
                write_head(paths, h)?;
            }
            // only a primary or a standalone host writes; a restored standby keeps the replica as it is
            if may_write(paths).is_ok() {
                let mut w = Writer::open(paths, out, epoch, known)?;
                let previous = theirs_head
                    .clone()
                    .or_else(|| host.as_ref().and_then(Chain::head));
                w.append(
                    "restored",
                    json!({
                        "reason": "restore",
                        "previous_head": previous.as_ref().map(Head::json),
                        "kept_as": theirs
                            .as_ref()
                            .filter(|p| p.exists())
                            .map(|p| p.display().to_string()),
                        "restored_head": b_head.as_ref().map(Head::json),
                    }),
                )?;
                drop(w);
                if let Some(p) = theirs.as_deref().filter(|p| p.exists()) {
                    salvaged = salvage(paths, out, epoch, p, known)
                        .map(|s| s.revocations + s.certs)
                        .unwrap_or(0);
                }
            }
            Ok(RestoreOutcome {
                kept: Kept::Backup,
                salvaged,
            })
        }
    }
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
            certs: vec![
                issued("a", "0A", "2099-01-01T00:00:00Z"),
                // already expired: not worth a record
                issued("gone", "0D", "2001-01-01T00:00:00Z"),
            ],
            revoked: vec![json!({"id": "old", "serial": "0B", "reason": "lost"})],
        };
        {
            let w = open(&p, &out, &known).expect("open");
            assert!(w.is_revoked("0B"));
            assert!(w.serial("0A").is_some());
            assert!(
                w.serial("0D").is_none(),
                "an expired certificate is not seeded"
            );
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

    /// A ledger in its own scratch home with these (id, serial, end) certificates issued.
    fn chain_of(name: &str, certs: &[(&str, &str, &str)]) -> (PathBuf, Paths) {
        let (d, p) = home(name);
        let out = Out::default();
        let mut w = open(&p, &out, &Known::default()).expect("open");
        for (id, serial, end) in certs {
            w.append("issued", issued(id, serial, end)).expect("append");
        }
        drop(w);
        (d, p)
    }

    #[test]
    fn compaction_moves_the_expired_to_a_segment_and_carries_the_live_ones_with_their_origin() {
        let (d, p) = home("compact");
        let out = Out::default();
        {
            let mut w = open(&p, &out, &Known::default()).expect("open");
            w.append("issued", issued("a", "01", "2001-01-01T00:00:00Z"))
                .expect("append");
            w.append("issued", issued("b", "02", "2001-01-01T00:00:00Z"))
                .expect("append");
            w.append("issued", issued("c", "03", "2099-01-01T00:00:00Z"))
                .expect("append");
            w.append("issued", issued("d", "04", "2099-01-01T00:00:00Z"))
                .expect("append");
            w.append("revoked", json!({"serial": "04", "id": "d", "not_after": "2099-01-01T00:00:00Z", "issuer": "AA:BB"})).expect("append");
            w.append(
                "revoked",
                json!({"serial": "02", "id": "b", "not_after": "2001-01-01T00:00:00Z"}),
            )
            .expect("append");
        }
        let before = read(&ledger_path(&p)).expect("read").expect("some");
        let sixth = before.at(6).expect("line 6").hash.clone();
        let at = 1_900_000_000; // 2030: the 2001 certificates have expired, the 2099 ones have not
        // not worth it: too few lines move
        assert!(compact(&p, 1, at, None, MIN_GAIN).expect("ok").is_none());
        let done = compact(&p, 1, at, None, 0).expect("ok").expect("compacted");
        assert_eq!((done.moved, done.carried, done.kept), (6, 3, 4));
        let c = read(&ledger_path(&p)).expect("read").expect("some");
        let first = c.lines.first().expect("first");
        assert_eq!(str_of(&first.rec, "event"), Some("checkpoint"));
        assert_eq!(first.seq, 7);
        assert_eq!(
            first.rec.get("archived").and_then(|a| str_of(a, "sha256")),
            Some(sixth.as_str())
        );
        assert!(str_of(&first.rec, "ca").is_some());
        // the three that carry on: c issued, d issued, d revoked; each says what it was and where from
        let carried: Vec<&Line> = c.lines.iter().skip(1).collect();
        assert_eq!(carried.len(), 3);
        assert!(
            carried
                .iter()
                .all(|l| str_of(&l.rec, "event") == Some("carried"))
        );
        let was: Vec<_> = carried
            .iter()
            .filter_map(|l| str_of(&l.rec, "was"))
            .collect();
        assert_eq!(was, ["issued", "issued", "revoked"]);
        assert_eq!(
            carried
                .first()
                .and_then(|l| l.rec.get("of"))
                .and_then(|o| u64_of(o, "seq")),
            Some(3)
        );
        assert_eq!(
            carried
                .first()
                .and_then(|l| l.rec.get("of"))
                .and_then(|o| str_of(o, "sha256")),
            before.at(3).map(|l| l.hash.as_str())
        );
        // the old file is a segment that verifies on its own and ends at the checkpoint's line
        let seg = read(&archive_dir(&p).join(&done.segment))
            .expect("read")
            .expect("some");
        assert_eq!(
            (seg.lines.len(), seg.last().map(|l| l.hash.clone())),
            (6, Some(sixth))
        );
        // what a list needs is the same from the compacted file: 04 is revoked, 02 has gone with its certificate
        assert_eq!(
            revocations(&p)
                .expect("revs")
                .iter()
                .map(|r| r.serial.as_str())
                .collect::<Vec<_>>(),
            ["04"]
        );
        // the head follows, and the chain goes on from the last carried line
        assert_eq!(read_head(&p).expect("head"), c.head());
        {
            let mut w = open(&p, &out, &Known::default()).expect("open after compaction");
            assert_eq!(
                w.live_serials("c").len(),
                1,
                "carried certificates are still known"
            );
            assert_eq!(w.live_serials("d").len(), 0, "and so is the revocation");
            w.append("issued", issued("e", "05", "2099-01-01T00:00:00Z"))
                .expect("append");
        }
        let c2 = read(&ledger_path(&p)).expect("read").expect("some");
        assert_eq!(c2.last().map(|l| l.seq), Some(11));
        // compacting again carries the carried: they keep the origin of the original
        let done2 = compact(&p, 1, at, None, 0).expect("ok");
        assert!(done2.is_none() || done2.is_some_and(|x| x.carried == 4));
        let c3 = read(&ledger_path(&p)).expect("read").expect("some");
        let again = c3
            .lines
            .iter()
            .find(|l| str_of(&l.rec, "serial") == Some("03"))
            .expect("03");
        assert_eq!(again.rec.get("of").and_then(|o| u64_of(o, "seq")), Some(3));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_standby_takes_a_payload_ledger_only_when_it_goes_on_from_its_own() {
        let (da, a) = chain_of(
            "pay-a",
            &[
                ("a", "01", "2099-01-01T00:00:00Z"),
                ("b", "02", "2099-01-01T00:00:00Z"),
                ("c", "03", "2099-01-01T00:00:00Z"),
            ],
        );
        let (db, b) = home("pay-b"); // the standby
        std::fs::create_dir_all(db.join("pki")).expect("pki");
        std::fs::copy(ledger_path(&a), ledger_path(&b)).expect("copy");
        let bytes = |p: &Paths| std::fs::read(ledger_path(p)).expect("bytes");
        let out = Out::default();
        // the same ledger, and one that has grown
        assert_eq!(accept_payload(&b, &bytes(&a)), Ok(Verdict::Apply));
        {
            let mut w = open(&a, &out, &Known::default()).expect("open");
            w.append("issued", issued("d", "04", "2099-01-01T00:00:00Z"))
                .expect("append");
        }
        assert_eq!(accept_payload(&b, &bytes(&a)), Ok(Verdict::Apply));
        // one that has been compacted since
        let full = bytes(&a);
        compact(&a, 1, 1_900_000_000, None, 0).expect("ok");
        assert_eq!(accept_payload(&b, &bytes(&a)), Ok(Verdict::Apply));
        // one that is behind: a prefix of what the standby holds
        let lines: Vec<&[u8]> = full.split_inclusive(|c| *c == b'\n').collect();
        let two: Vec<u8> = lines
            .iter()
            .take(2)
            .flat_map(|l| l.iter().copied())
            .collect();
        let why = accept_payload(&b, &two).expect_err("behind");
        assert!(
            why.starts_with("ledger:") && why.contains("behind"),
            "{why}"
        );
        // one that does not verify
        assert!(accept_payload(&b, b"garbage\n").is_err());
        // another chain with no restart marked
        let (dc, c) = chain_of(
            "pay-c",
            &[
                ("x", "11", "2099-01-01T00:00:00Z"),
                ("y", "12", "2099-01-01T00:00:00Z"),
                ("z", "13", "2099-01-01T00:00:00Z"),
            ],
        );
        let why = accept_payload(&b, &bytes(&c)).expect_err("fork");
        assert!(why.contains("not a continuation"), "{why}");
        // another chain that begins with a restart
        std::fs::remove_file(ledger_path(&c)).expect("rm");
        std::fs::remove_file(head_path(&c)).expect("rm");
        accept_loss(&c, &out, 1, &Known::default(), true).expect("a new chain");
        assert_eq!(accept_payload(&b, &bytes(&c)), Ok(Verdict::ApplyKeepingOld));
        // a standby with no ledger takes anything that verifies
        std::fs::remove_file(ledger_path(&b)).expect("rm");
        assert_eq!(accept_payload(&b, &bytes(&c)), Ok(Verdict::Apply));
        for d in [da, db, dc] {
            let _ = std::fs::remove_dir_all(&d);
        }
    }

    #[test]
    fn salvage_writes_what_the_chain_lacks_revocations_first_and_marks_what_it_could_not_verify() {
        let (da, a) = chain_of(
            "salv-a",
            &[
                ("a", "01", "2099-01-01T00:00:00Z"),
                ("b", "02", "2099-01-01T00:00:00Z"),
            ],
        );
        {
            let out = Out::default();
            let mut w = open(&a, &out, &Known::default()).expect("open");
            w.append(
                "revoked",
                json!({"serial": "02", "id": "b", "reason": "lost"}),
            )
            .expect("append");
        }
        let (db, b) = chain_of("salv-b", &[("a", "01", "2099-01-01T00:00:00Z")]);
        let m = missing_from(&b, &ledger_path(&a)).expect("missing");
        assert_eq!(
            (m.certs.len(), m.revocations.len(), m.verified),
            (1, 1, true)
        );
        let out = Out::default();
        let s = salvage(&b, &out, 1, &ledger_path(&a), &Known::default()).expect("salvage");
        assert_eq!((s.revocations, s.certs), (1, 1));
        let c = read(&ledger_path(&b)).expect("read").expect("some");
        let tail: Vec<_> = c
            .lines
            .iter()
            .skip(1)
            .map(|l| {
                (
                    str_of(&l.rec, "as"),
                    str_of(&l.rec, "source"),
                    str_of(&l.rec, "serial"),
                )
            })
            .collect();
        assert_eq!(
            tail,
            [
                (Some("revoked"), Some("salvage"), Some("02")),
                (Some("issued"), Some("salvage"), Some("02"))
            ]
        );
        // saving it twice adds nothing
        assert_eq!(
            salvage(&b, &out, 1, &ledger_path(&a), &Known::default())
                .expect("again")
                .certs,
            0
        );
        // a file whose chain does not verify is read line by line and marked
        let broken = db.join("broken.jsonl");
        let mut text = std::fs::read_to_string(ledger_path(&a)).expect("text");
        text = text.replacen("\"event\"", "\"evenT\"", 1);
        std::fs::write(&broken, text).expect("write");
        let (dc, c2) = chain_of("salv-c", &[]);
        let m = missing_from(&c2, &broken).expect("missing");
        assert!(!m.verified && !m.certs.is_empty());
        salvage(&c2, &out, 1, &broken, &Known::default()).expect("salvage");
        let c = read(&ledger_path(&c2)).expect("read").expect("some");
        assert!(
            c.lines
                .iter()
                .all(|l| l.rec.get("unverified") == Some(&json!(true)))
        );
        for d in [da, db, dc] {
            let _ = std::fs::remove_dir_all(&d);
        }
    }

    #[test]
    fn a_restore_keeps_the_hosts_ledger_if_it_goes_on_from_the_backups_and_says_what_it_replaced_if_not()
     {
        let out = Out::default();
        let certs = [
            ("a", "01", "2099-01-01T00:00:00Z"),
            ("b", "02", "2099-01-01T00:00:00Z"),
            ("c", "03", "2099-01-01T00:00:00Z"),
        ];
        // the host's ledger has three records; the backup's has the first two
        let (dh, h) = chain_of("rest-h", &certs);
        let (dr, r) = home("rest-r");
        std::fs::create_dir_all(dr.join("pki")).expect("pki");
        let host_text = std::fs::read_to_string(ledger_path(&h)).expect("text");
        let two: String = host_text.split_inclusive('\n').take(2).collect();
        std::fs::write(ledger_path(&r), two).expect("backup ledger");
        let kept = after_restore(&r, &out, 1, Some(&dh), &Known::default()).expect("restore");
        assert_eq!(kept.kept, Kept::Host);
        assert_eq!(
            std::fs::read_to_string(ledger_path(&r)).expect("text"),
            host_text
        );
        assert_eq!(read_head(&r).expect("head").map(|h| h.seq), Some(3));

        // a backup that is not a prefix of the host's: its own chain goes on, and says what it replaced
        let (db, b) = chain_of(
            "rest-b",
            &[
                ("x", "11", "2099-01-01T00:00:00Z"),
                ("y", "12", "2099-01-01T00:00:00Z"),
            ],
        );
        let (dr2, r2) = home("rest-r2");
        std::fs::create_dir_all(dr2.join("pki")).expect("pki");
        std::fs::copy(ledger_path(&b), ledger_path(&r2)).expect("copy");
        let done = after_restore(&r2, &out, 1, Some(&dh), &Known::default()).expect("restore");
        assert_eq!(done.kept, Kept::Backup);
        assert_eq!(
            done.salvaged, 3,
            "what the host's ledger had and the backup's lacks"
        );
        let c = read(&ledger_path(&r2)).expect("read").expect("some");
        let rec = c.lines.get(2).expect("the restored record");
        assert_eq!(str_of(&rec.rec, "event"), Some("restored"));
        assert_eq!(str_of(&rec.rec, "reason"), Some("restore"));
        assert_eq!(
            rec.rec.get("previous_head").and_then(|h| u64_of(h, "seq")),
            Some(3)
        );
        assert_eq!(
            rec.rec.get("restored_head").and_then(|h| u64_of(h, "seq")),
            Some(2)
        );
        assert!(rec.rec.get("kept_as").is_some_and(Value::is_string));
        assert_eq!(
            c.lines
                .iter()
                .filter(|l| str_of(&l.rec, "source") == Some("salvage"))
                .count(),
            3
        );

        // a host that had none: the record says so
        let (dr3, r3) = home("rest-r3");
        std::fs::create_dir_all(dr3.join("pki")).expect("pki");
        std::fs::copy(ledger_path(&b), ledger_path(&r3)).expect("copy");
        assert_eq!(
            after_restore(&r3, &out, 1, None, &Known::default())
                .expect("restore")
                .kept,
            Kept::Backup
        );
        let c = read(&ledger_path(&r3)).expect("read").expect("some");
        let rec = c.last().expect("last");
        assert_eq!(str_of(&rec.rec, "event"), Some("restored"));
        assert!(rec.rec.get("previous_head").is_some_and(Value::is_null));
        assert!(rec.rec.get("kept_as").is_some_and(Value::is_null));
        for d in [dh, dr, db, dr2, dr3] {
            let _ = std::fs::remove_dir_all(&d);
        }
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

    #[test]
    fn a_later_compaction_leaves_the_segment_that_has_its_name() {
        let (d, p) = home("segname");
        let out = Out::default();
        let old = "2001-01-01T00:00:00Z";
        let at = 1_900_000_000;
        let add = |certs: &[(&str, &str)]| {
            let mut w = open(&p, &out, &Known::default()).expect("open");
            for (id, serial) in certs {
                w.append("issued", issued(id, serial, old)).expect("append");
            }
        };
        add(&[("a", "01"), ("b", "02"), ("c", "03")]);
        let first = compact(&p, 1, at, None, 0).expect("ok").expect("compacted");
        let older = archive_dir(&p).join(&first.segment);
        let before = std::fs::read(&older).expect("segment");
        // the new chain starts at line 1 again, and comes to the same first and last numbers
        std::fs::write(ledger_path(&p), b"garbage\n").expect("damage");
        accept_loss(&p, &out, 1, &Known::default(), false).expect("accepted");
        add(&[("d", "04"), ("e", "05")]);
        let second = compact(&p, 1, at, None, 0).expect("ok").expect("compacted");
        assert_eq!(std::fs::read(&older).expect("segment"), before);
        assert_eq!(first.segment, "segment-0000000001-0000000003.jsonl");
        assert_eq!(second.segment, "segment-0000000001-0000000003-2.jsonl");
        let seg = read(&archive_dir(&p).join(&second.segment))
            .expect("read")
            .expect("some");
        assert_eq!(seg.lines.len(), 3);
        // the checkpoint names the file the lines went to
        let c = read(&ledger_path(&p)).expect("read").expect("some");
        assert_eq!(
            c.lines.first().and_then(|l| str_of(&l.rec, "segment")),
            Some(second.segment.as_str())
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_ledger_put_aside_takes_a_name_nothing_has() {
        let (d, p) = chain_of("asidename", &[("a", "01", "2099-01-01T00:00:00Z")]);
        let out = Out::default();
        // kept files are named to the second: give the next half minute's names to older ones
        let dir = archive_dir(&p);
        std::fs::create_dir_all(&dir).expect("archive");
        let start = now();
        let older: Vec<PathBuf> = (0..30)
            .map(|i| {
                let stamp = Utc::from_unix(start + i).iso().replace([':', '-'], "");
                dir.join(format!("lost-{stamp}.jsonl"))
            })
            .collect();
        for f in &older {
            std::fs::write(f, b"an older ledger\n").expect("older");
        }
        std::fs::write(ledger_path(&p), b"garbage\n").expect("damage");
        let done = accept_loss(&p, &out, 1, &Known::default(), false).expect("accepted");
        for f in &older {
            assert_eq!(
                std::fs::read(f).expect("still there"),
                b"an older ledger\n",
                "{}",
                f.display()
            );
        }
        let kept = done.kept_as.expect("kept");
        assert_eq!(std::fs::read(dir.join(kept)).expect("kept"), b"garbage\n");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_compaction_that_stopped_half_way_is_finished_under_the_same_name() {
        let old = "2001-01-01T00:00:00Z";
        for (name, linked) in [("halflink", true), ("halfcopy", false)] {
            let (d, p) = chain_of(name, &[("a", "01", old), ("b", "02", old)]);
            let dir = archive_dir(&p);
            std::fs::create_dir_all(&dir).expect("archive");
            let left = dir.join("segment-0000000001-0000000002.jsonl");
            let text = std::fs::read(ledger_path(&p)).expect("live");
            // what is left behind: the link made and the new file not yet in place, or a copy cut short
            if linked {
                std::fs::hard_link(ledger_path(&p), &left).expect("link");
            } else {
                std::fs::write(&left, &text[..text.len() / 2]).expect("part");
            }
            let done = compact(&p, 1, 1_900_000_000, None, 0)
                .expect("ok")
                .expect("compacted");
            assert_eq!(done.segment, "segment-0000000001-0000000002.jsonl");
            assert_eq!(std::fs::read(&left).expect("segment"), text);
            assert_eq!(std::fs::read_dir(&dir).expect("archive").count(), 1);
            let _ = std::fs::remove_dir_all(&d);
        }
    }

    /// Every line a reader that stands at `from` is given, as (number, event).
    fn given(p: &Paths, from: Option<&Position>) -> (Vec<(u64, String)>, Vec<String>) {
        let lines = held(p).expect("held").lines_after(p, from).expect("lines");
        let mut got = Vec::new();
        lines
            .each(&mut |t| {
                let v = parse(t).expect("json");
                got.push((
                    u64_of(&v, "seq").expect("seq"),
                    str_of(&v, "event").expect("event").to_owned(),
                ));
                Ok(())
            })
            .expect("each");
        (got, lines.left_out)
    }

    fn numbers(got: &[(u64, String)]) -> Vec<u64> {
        got.iter().map(|(n, _)| *n).collect()
    }

    const LONG_GONE: &str = "2001-01-01T00:00:00Z";
    const IN_2030: i64 = 1_900_000_000;

    /// Sign `n` certificates that have expired by 2030.
    fn sign(p: &Paths, tag: &str, n: usize) {
        let out = Out::default();
        let mut w = open(p, &out, &Known::default()).expect("open");
        for i in 0..n {
            w.append("issued", issued(tag, &format!("{tag}{i:02}"), LONG_GONE))
                .expect("append");
        }
    }

    fn archive(p: &Paths) -> String {
        let done = compact(p, 1, IN_2030, None, 0)
            .expect("ok")
            .expect("compacted");
        done.segment
    }

    #[test]
    fn a_reader_is_given_every_line_once_across_the_archive() {
        let (d, p) = home("given");
        let none = held(&p).expect("held");
        assert!(none.problem.is_none() && none.head.is_none() && none.position().is_none());
        assert!(given(&p, None).0.is_empty());
        sign(&p, "A", 3);
        let early = held(&p).expect("held").position().expect("a position");
        archive(&p); // 1 to 3, then the checkpoint 4
        sign(&p, "B", 2); // 5, 6
        archive(&p); // 4 to 6, then 7
        sign(&p, "C", 1); // 8
        let (all, left_out) = given(&p, None);
        assert_eq!(numbers(&all), (1..=8).collect::<Vec<_>>());
        assert!(left_out.is_empty());
        // one that stands in an archived file goes on from there
        assert_eq!(
            numbers(&given(&p, Some(&early)).0),
            (4..=8).collect::<Vec<_>>()
        );
        let now = held(&p).expect("held");
        let here = now.position().expect("a position");
        assert_eq!(Some(&here.head), now.head.as_ref());
        assert!(given(&p, Some(&here)).0.is_empty());
        sign(&p, "D", 1);
        assert_eq!(numbers(&given(&p, Some(&here)).0), [9]);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_line_is_gone_only_when_this_host_can_see_that_it_is() {
        let (d, p) = home("gone");
        let gone = |at: &Position| held(&p).expect("held").is_gone(&p, at).expect("read");
        let here = || held(&p).expect("held").position().expect("a position");
        sign(&p, "A", 3);
        let early = here(); // line 3
        let mut other = early.clone();
        other.head.sha256 = "00".repeat(32);
        assert!(!gone(&early));
        assert!(gone(&other));
        archive(&p); // 1 to 3, then the checkpoint 4
        sign(&p, "B", 2); // 5, 6
        let late = here();
        archive(&p); // 4 to 6, then 7
        // moved to the archive is not gone, and another line with that number is
        assert!(!gone(&early) && !gone(&late));
        assert!(gone(&other));
        // an archived file that is on another host, or was removed
        let dir = archive_dir(&p);
        std::fs::remove_file(dir.join("segment-0000000004-0000000006.jsonl")).expect("remove");
        assert!(!gone(&late) && !gone(&early));
        // while the ledger is not to be trusted there is no answer
        std::fs::write(ledger_path(&p), b"garbage\n").expect("damage");
        assert!(!gone(&early) && !gone(&late));
        // a new ledger: the numbers begin again, first below and then above the one a reader has
        accept_loss(&p, &Out::default(), 1, &Known::default(), false).expect("accepted");
        assert!(gone(&early) && gone(&late));
        sign(&p, "C", 8);
        assert!(gone(&early) && gone(&late));
        assert!(!gone(&here()));
        archive(&p);
        assert!(gone(&early) && gone(&late));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_ledger_that_is_not_trusted_gives_nothing_and_goes_on_at_restored() {
        let (d, p) = home("given-loss");
        let out = Out::default();
        sign(&p, "A", 2);
        archive(&p); // 1, 2, then 3
        sign(&p, "B", 2); // 4, 5
        let had = held(&p).expect("held").position().expect("a position");
        sign(&p, "C", 1); // 6: never sent, and lost with the file
        std::fs::write(ledger_path(&p), b"garbage\n").expect("damage");
        let bad = held(&p).expect("held");
        assert!(bad.problem.is_some() && bad.head.is_none() && bad.position().is_none());
        assert!(given(&p, Some(&had)).0.is_empty());
        std::thread::sleep(Duration::from_millis(1100)); // the new chain begins in a later second
        accept_loss(&p, &out, 1, &Known::default(), false).expect("accepted");
        sign(&p, "D", 1);
        archive(&p); // and the start of the new chain is in the archive by now
        let (next, left_out) = given(&p, Some(&had));
        assert_eq!(next.first(), Some(&(1, "restored".to_owned())));
        assert_eq!(numbers(&next), [1, 2, 3]);
        assert!(left_out.is_empty());
        // a new reader gets the older chain too
        assert_eq!(numbers(&given(&p, None).0), [1, 2, 1, 2, 3]);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn after_a_failover_and_back_an_archived_file_of_the_other_line_is_left_out_whole() {
        let (da, a) = home("given-a");
        let (db, b) = home("given-b");
        // both have lines 1 to 3; then each writes a fourth of its own
        sign(&a, "A", 3);
        std::fs::create_dir_all(ledger_path(&b).parent().expect("dir")).expect("dir");
        std::fs::copy(ledger_path(&a), ledger_path(&b)).expect("sync");
        sign(&a, "OLD", 1);
        let of_a = archive(&a); // A: 1 to 4
        sign(&b, "NEW", 1);
        archive(&b); // B: 1 to 4 as well, with another fourth line
        let take_back = || {
            std::fs::copy(ledger_path(&b), ledger_path(&a)).expect("sync");
            set_head_from_ledger(&a).expect("head");
        };
        take_back();
        // the next number, and another line before it: not one line of that file is given
        let (got, left_out) = given(&a, None);
        assert_eq!(numbers(&got), [5]);
        assert_eq!(left_out, [of_a]);
        // B goes on and archives more: what A has is an older part of the past, and is given
        sign(&b, "NEXT", 2);
        archive(&b); // 5 to 7, then 8
        take_back();
        let (got, left_out) = given(&a, None);
        assert_eq!(numbers(&got), [1, 2, 3, 4, 8]);
        assert!(left_out.is_empty());
        // a file that cannot be read is named as well
        std::fs::write(archive_dir(&a).join("segment-x.jsonl"), b"junk\n").expect("junk");
        assert_eq!(given(&a, None).1, ["segment-x.jsonl"]);
        let _ = std::fs::remove_dir_all(&da);
        let _ = std::fs::remove_dir_all(&db);
    }
}
