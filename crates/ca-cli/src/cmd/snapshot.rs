//! `ca export snapshot`: write what [`super::export`] puts together as signed files for one reader.
//!
//! A reader has an id, made at random the first time, and a count of its own. A file holds its
//! number, the hash of the file before it, and the ledger's lines since then, so a reader sees that a
//! file is missing, was changed, or came from a copy of this CA. The files go to `<out>/<reader id>/`
//! as `<number>.json` with the signature `<number>.json.sig`. None is ever written over.
//!
//! The order of writing keeps the count true whatever happens: the files first, under names no reader
//! looks for, then the count, then their real names. What a stopped run left is finished by the next.

use std::fs::File;
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use ca_core::json::{self, Map, Value, get, json};
use ca_core::paths::Paths;
use ca_core::store::{self, Lock, LockError};
use ca_core::time::{Utc, now, parse_iso};
use ca_core::{Fail, exit, ha};
use ca_pki::keys::PrivateKey;
use ca_pki::ledger::{self, Head, Held, Lines, Position};
use ca_pki::sshsig;

use super::export::{self, Shows};
use super::{die, flag, print_json};
use crate::spec::Parsed;
use crate::{Ctx, VERSION};

/// What `type` says, and the namespace of the signature.
pub(super) const TYPE: &str = "starwalk-ca-snapshot";
pub(super) const FORMAT: u64 = 1;

/// A file is at most this long, unless one entry alone is longer.
pub(super) const MAX_PART: usize = 1024 * 1024;

/// `prev` of the first file.
pub(super) const ZERO: &str = "0000000000000000000000000000000000000000000000000000000000000000";

pub(super) fn hash(bytes: &[u8]) -> String {
    ca_pki::keys::sha256_hex(bytes).to_ascii_lowercase()
}

// ── Who reads, and how far each has come ────────────────────────────────────

/// Files that are written and counted, and may not have their real names yet.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Pending {
    dir: String,
    first: u64,
    last: u64,
}

/// Why a snapshot is made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum When {
    /// somebody asked for it
    Now,
    /// the timer looked: it is made if something is different, or the last one gets old
    Due,
}

/// A snapshot of the timer is good for this long, in seconds: `next_due` is that much after `made_at`.
const GOOD_FOR: i64 = 3600;

/// The timer looks every five minutes. It makes the next one before the last one is out of date, also if
/// it comes a little late itself.
const AHEAD: i64 = 600;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Reader {
    name: String,
    pub(super) id: String,
    shows: Shows,
    /// the number and the hash of the last file
    seq: u64,
    prev: String,
    /// the last line it was told of, whether it is shown the lines or not
    ledger: Option<Position>,
    /// which ledger that line is in: one more each time a line it was told of is gone
    chain: u64,
    /// it is a platform of `ca link`, so its files go nowhere else
    link: bool,
    /// what the last file of the timer showed, as a hash, and until when it is good. None after one that
    /// somebody asked for
    timed: Option<(String, String)>,
    pending: Option<Pending>,
}

/// `export/readers.json`, next to the key it counts for.
#[derive(Debug, Default)]
struct Book {
    readers: Vec<Reader>,
}

fn book_file(paths: &Paths) -> PathBuf {
    paths.data_dir.join(export::DIR).join("readers.json")
}

fn text(v: &Value, k: &str) -> Option<String> {
    get(v, k).and_then(Value::as_str).map(str::to_owned)
}

fn number(v: &Value, k: &str) -> Option<u64> {
    get(v, k).and_then(Value::as_u64)
}

impl Reader {
    fn new(name: &str, shows: Shows) -> Result<Self, Fail> {
        let mut b = [0u8; 16];
        rustix::rand::getrandom(&mut b, rustix::rand::GetRandomFlags::empty())
            .map_err(|_| die(exit::FAIL, "No randomness for the id of the reader"))?;
        Ok(Self {
            name: name.to_owned(),
            id: b.iter().map(|x| format!("{x:02x}")).collect(),
            shows,
            seq: 0,
            prev: ZERO.to_owned(),
            ledger: None,
            chain: 1,
            link: false,
            timed: None,
            pending: None,
        })
    }

    fn json(&self) -> Value {
        json!({
            "name": self.name, "id": self.id, "shows": self.shows.word(), "seq": self.seq, "prev": self.prev,
            "ledger": self.ledger.as_ref().map(|p| json!({"seq": p.head.seq, "sha256": p.head.sha256, "ts": p.ts})),
            "chain": self.chain, "link": self.link,
            "timed": self.timed.as_ref().map(|(shown, next_due)| json!({"shown": shown, "next_due": next_due})),
            "pending": self.pending.as_ref().map(|p| json!({"dir": p.dir, "first": p.first, "last": p.last})),
        })
    }

    fn read(v: &Value) -> Option<Self> {
        let part = |k: &str| get(v, k).filter(|x| !x.is_null());
        Some(Self {
            name: text(v, "name")?,
            id: text(v, "id")
                .filter(|i| i.len() == 32 && i.bytes().all(|b| b.is_ascii_hexdigit()))?,
            shows: Shows::from_word(&text(v, "shows")?)?,
            seq: number(v, "seq")?,
            prev: text(v, "prev").filter(|p| p.len() == 64)?,
            ledger: match part("ledger") {
                None => None,
                Some(p) => Some(Position {
                    head: Head {
                        seq: number(p, "seq")?,
                        sha256: text(p, "sha256")?,
                    },
                    ts: text(p, "ts")?,
                }),
            },
            chain: number(v, "chain").unwrap_or(1),
            link: get(v, "link").and_then(Value::as_bool).unwrap_or(false),
            timed: part("timed").and_then(|t| Some((text(t, "shown")?, text(t, "next_due")?))),
            pending: match part("pending") {
                None => None,
                Some(p) => Some(Pending {
                    dir: text(p, "dir")?,
                    first: number(p, "first")?,
                    last: number(p, "last")?,
                }),
            },
        })
    }
}

impl Book {
    /// The readers of this key. A count goes with the key that signs it, so with another key there are
    /// none yet. A file that cannot be read stops the export: to begin again by itself would send a
    /// reader another file with a number it has.
    fn load(paths: &Paths, key: &str) -> Result<Self, Fail> {
        let file = book_file(paths);
        let bad = |why: &str| {
            die(
                exit::PRECOND,
                format!(
                    "{}: {why}. To start again, remove it: every reader then gets a new id and starts at 1",
                    file.display()
                ),
            )
        };
        let t = match std::fs::read_to_string(&file) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(bad(&e.to_string())),
        };
        let v = json::parse(&t).ok_or_else(|| bad("it is damaged"))?;
        if number(&v, "v") != Some(1) {
            return Err(bad("it is not in a format this release knows"));
        }
        if text(&v, "key").as_deref() != Some(key) {
            return Ok(Self::default());
        }
        let readers = get(&v, "readers")
            .and_then(Value::as_array)
            .and_then(|l| l.iter().map(Reader::read).collect::<Option<Vec<_>>>())
            .ok_or_else(|| bad("it is damaged"))?;
        Ok(Self { readers })
    }

    fn save(&self, paths: &Paths, key: &str) -> Result<(), Fail> {
        let file = book_file(paths);
        let list: Vec<Value> = self.readers.iter().map(Reader::json).collect();
        let v = json!({"v": 1, "key": key, "readers": list});
        store::stage(&file, ".readers.", json::pretty(&v).as_bytes())
            .and_then(|tmp| std::fs::rename(tmp, &file))
            .and_then(|()| sync_dir(file.parent().unwrap_or(Path::new("."))))
            .map_err(|e| cannot_write(&file, &e))
    }

    fn put(&mut self, r: Reader) {
        match self.readers.iter_mut().find(|x| x.name == r.name) {
            Some(x) => *x = r,
            None => self.readers.push(r),
        }
    }
}

fn cannot_write(p: &Path, e: &std::io::Error) -> Fail {
    die(exit::FAIL, format!("Cannot write {}: {e}", p.display()))
}

fn sync_dir(d: &Path) -> std::io::Result<()> {
    File::open(d)?.sync_all()
}

// ── The files on disk ───────────────────────────────────────────────────────

fn json_name(n: u64) -> String {
    format!("{n}.json")
}

/// The name a file has until it is counted.
fn hidden(name: &str) -> String {
    format!(".{name}.part")
}

/// Give the counted files their real names, each signature before its file, so that a file is never
/// there without one. Returns the numbers that are not there under either name.
fn reveal(p: &Pending) -> std::io::Result<Vec<u64>> {
    let dir = Path::new(&p.dir);
    let mut absent = Vec::new();
    for n in p.first..=p.last {
        let name = json_name(n);
        for f in [format!("{name}.sig"), name] {
            let (from, to) = (dir.join(hidden(&f)), dir.join(&f));
            match std::fs::rename(&from, &to) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    if !to.exists() && absent.last() != Some(&n) {
                        absent.push(n);
                    }
                }
                Err(e) => return Err(e),
            }
        }
    }
    if dir.is_dir() {
        sync_dir(dir)?;
    }
    Ok(absent)
}

/// Finish what an earlier run for this reader was stopped in.
fn finish(ctx: &Ctx, book: &mut Book, key: &str, name: &str) -> Result<(), Fail> {
    let Some(r) = book.readers.iter_mut().find(|r| r.name == name) else {
        return Ok(());
    };
    let Some(p) = &r.pending else { return Ok(()) };
    if !Path::new(&p.dir).is_dir() {
        return Err(die(
            exit::PRECOND,
            format!(
                "Snapshot {} for {name} is written and counted, and still has to be named in {}, which is not there now. Bring that folder back, or start the reader over with --restart",
                p.last, p.dir
            ),
        ));
    }
    let absent = reveal(p).map_err(|e| cannot_write(Path::new(&p.dir), &e))?;
    if !absent.is_empty() {
        let list: Vec<String> = absent.iter().map(u64::to_string).collect();
        ctx.out.warn(&format!(
            "Snapshot {} for {name} is not in {}. If the reader has not collected it, it sees a gap there",
            list.join(", "),
            p.dir
        ));
    }
    r.pending = None;
    book.save(&ctx.paths, key)
}

// ── One snapshot ────────────────────────────────────────────────────────────

/// The entries that can go on in a later file, in the order they are written.
const SPLIT: [&str; 4] = ["certs", "nodes", "routes", "ledger"];

/// What is the same in every file of one snapshot.
struct Snapshot<'a> {
    /// everything before `seq`, and after `parts`
    ca: Map<String, Value>,
    reader: &'a Reader,
    made_at: String,
    /// until when this one is good, if a timer makes the next
    next_due: Option<String>,
    heads: Value,
    /// `pki`, `trust`, `doctor` and `lists`: in the first file only
    fixed: Map<String, Value>,
    /// by name, those of `SPLIT` this reader is shown
    split: Vec<(&'static str, Vec<String>)>,
    lines: Option<Lines>,
}

impl Snapshot<'_> {
    /// Hand each entry that can go on in a later file to `f`, as (place in `SPLIT`, JSON).
    fn each(&self, f: &mut dyn FnMut(usize, &str) -> Result<(), String>) -> Result<(), String> {
        for (i, name) in SPLIT.iter().enumerate() {
            for entry in self
                .split
                .iter()
                .filter(|(n, _)| n == name)
                .flat_map(|(_, l)| l)
            {
                f(i, entry)?;
            }
        }
        if let Some(l) = &self.lines {
            let at = SPLIT.len() - 1;
            l.each(&mut |line| f(at, &json::compact(&Value::from(line))))?;
        }
        Ok(())
    }

    fn shown(&self, i: usize) -> bool {
        let name = SPLIT.get(i).copied().unwrap_or_default();
        self.split.iter().any(|(n, _)| *n == name) || (name == "ledger" && self.lines.is_some())
    }

    /// The text of one file up to its entries. `write` puts them in and adds the end.
    fn open(&self, seq: u64, prev: &str, part: u64, parts: u64) -> String {
        let mut m = self.ca.clone();
        m.insert("seq".into(), seq.into());
        m.insert("prev".into(), prev.into());
        m.insert("made_at".into(), self.made_at.as_str().into());
        m.insert("next_due".into(), json!(self.next_due));
        m.insert("part".into(), part.into());
        m.insert("parts".into(), parts.into());
        m.insert("heads".into(), self.heads.clone());
        let body = if part == 1 {
            self.fixed.clone()
        } else {
            Map::new()
        };
        m.insert("body".into(), Value::Object(body));
        let mut t = json::compact(&Value::Object(m));
        t.truncate(t.len().saturating_sub(2)); // the ends of `body` and of the whole
        t
    }

    /// How many entries go into each file. Err: one fits into none, and a reader may refuse a file that
    /// is longer than `MAX_PART`.
    fn plan(&self) -> Result<Vec<usize>, String> {
        let base = |part: u64| {
            // the longest numbers there are, the name of each list, and the end
            self.open(u64::MAX, ZERO, part, u64::MAX).len() + 64
        };
        let (first, later) = (base(1), base(u64::MAX));
        if first > MAX_PART {
            return Err(too_long("the part about the CA itself", first));
        }
        let mut plan = vec![0usize];
        let mut size = first;
        self.each(&mut |i, entry| {
            let len = entry.len() + 1;
            if later + len > MAX_PART {
                return Err(too_long(&called(i, entry), entry.len()));
            }
            if size + len > MAX_PART {
                plan.push(0);
                size = later;
            }
            size += len;
            if let Some(n) = plan.last_mut() {
                *n += 1;
            }
            Ok(())
        })?;
        Ok(plan)
    }

    /// Write every file under its hidden name into `dir`. Returns the hash of the last one.
    fn write(&self, dir: &Path, key: &PrivateKey) -> Result<(u64, String), String> {
        let plan = self.plan()?;
        let parts = plan.len() as u64;
        let mut prev = self.reader.prev.clone();
        let mut at = 0usize; // the file being filled
        let mut held: Vec<Vec<String>> = vec![Vec::new(); SPLIT.len()];
        let mut room = plan.first().copied().unwrap_or(0);
        let put = |held: &mut Vec<Vec<String>>, at: usize, prev: &mut String| {
            let part = at as u64 + 1;
            let seq = self.reader.seq + part;
            let mut t = self.open(seq, prev, part, parts);
            let mut first = part != 1; // the first file has other keys before these
            for (i, entries) in held.iter_mut().enumerate() {
                // an empty list says there is none; it stands in the first file
                if entries.is_empty() && !(part == 1 && self.shown(i)) {
                    continue;
                }
                if !std::mem::take(&mut first) {
                    t.push(',');
                }
                t.push_str(&format!(
                    "\"{}\":[{}]",
                    SPLIT.get(i).copied().unwrap_or_default(),
                    entries.join(",")
                ));
                entries.clear();
            }
            t.push_str("}}\n");
            let name = json_name(seq);
            let sig =
                sshsig::sign(key, t.as_bytes(), TYPE).map_err(|e| format!("cannot sign: {e}"))?;
            for (f, data) in [
                (format!("{name}.sig"), sig.as_bytes()),
                (name, t.as_bytes()),
            ] {
                if dir.join(&f).exists() {
                    return Err(format!(
                        "{} is there already, and is not written over. This CA has counted to {} for this reader, so it, or that folder, was put back to an older state. Start the reader over with --restart",
                        dir.join(&f).display(),
                        self.reader.seq
                    ));
                }
                let h = dir.join(hidden(&f));
                write_new(&h, data).map_err(|e| format!("cannot write {}: {e}", h.display()))?;
            }
            *prev = hash(t.as_bytes());
            Ok(())
        };
        self.each(&mut |i, entry| {
            while room == 0 {
                put(&mut held, at, &mut prev)?;
                at += 1;
                room = *plan
                    .get(at)
                    .ok_or("the archive changed while it was read")?;
            }
            held.get_mut(i)
                .ok_or("no such list")?
                .push(entry.to_owned());
            room -= 1;
            Ok(())
        })?;
        put(&mut held, at, &mut prev)?;
        if room != 0 || at + 1 != plan.len() {
            return Err("the archive changed while it was read".to_owned());
        }
        sync_dir(dir).map_err(|e| format!("cannot write {}: {e}", dir.display()))?;
        Ok((parts, prev))
    }
}

fn too_long(what: &str, len: usize) -> String {
    format!("{what} needs {len} bytes, and a file of a snapshot holds at most 1 MiB")
}

/// What a person finds an entry by: its place in `SPLIT` and its name.
fn called(i: usize, entry: &str) -> String {
    let v = json::parse(entry).unwrap_or(Value::Null);
    let word = |k: &str| get(&v, k).and_then(Value::as_str).unwrap_or("?").to_owned();
    match SPLIT.get(i).copied().unwrap_or_default() {
        "certs" => format!("the certificate {}", word("id")),
        "nodes" => format!("the node {}", word("name")),
        "routes" => format!("the route {}", word("name")),
        _ => {
            let line = v.as_str().and_then(json::parse).unwrap_or(Value::Null);
            let seq = get(&line, "seq").and_then(Value::as_u64).unwrap_or(0);
            format!("line {seq} of the ledger")
        }
    }
}

/// A new file with a hidden name. One that is there was left by a run that did not get to count it.
fn write_new(p: &Path, data: &[u8]) -> std::io::Result<()> {
    match std::fs::remove_file(p) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let mut f = File::options().write(true).create_new(true).open(p)?;
    f.set_permissions(std::fs::Permissions::from_mode(0o640))?;
    f.write_all(data)?;
    f.sync_all()
}

/// Remove what a failed run wrote. Only names no reader looks for.
fn sweep(dir: &Path) {
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let n = e.file_name().to_string_lossy().into_owned();
        if n.starts_with('.') && n.ends_with(".part") {
            let _ = std::fs::remove_file(e.path());
        }
    }
}

/// The ledger's head as a snapshot gives it: left out when there is no ledger, null when it is not to
/// be trusted.
fn heads(held: &Held, chain: u64) -> Value {
    let mut m = Map::new();
    if held.problem.is_some() {
        m.insert("ledger".into(), Value::Null);
    } else if let Some(h) = &held.head {
        m.insert(
            "ledger".into(),
            json!({"seq": h.seq, "sha256": h.sha256, "chain": chain}),
        );
    }
    Value::Object(m)
}

/// The folder of a reader, made if need be.
fn folder(out: &str, id: &str) -> Result<PathBuf, Fail> {
    let base = std::path::absolute(out).map_err(|e| cannot_write(Path::new(out), &e))?;
    let dir = base.join(id);
    let why = match std::fs::metadata(&base) {
        Ok(m) if m.is_dir() => None,
        Ok(_) => Some("it is not a folder".to_owned()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some("it is not there".to_owned()),
        Err(e) => Some(e.to_string()),
    };
    if let Some(why) = why {
        return Err(die(
            exit::PRECOND,
            format!(
                "Cannot write in {}: {why}. ca writes there as its own account: sudo install -d -o ca -g ca -m 750 <dir>",
                base.display()
            ),
        ));
    }
    match std::fs::create_dir(&dir) {
        Ok(()) => {
            let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o750));
            let _ = sync_dir(&base); // it may be a folder that ca can write to and not list
            Ok(dir)
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && dir.is_dir() => Ok(dir),
        Err(e) => Err(die(
            exit::FAIL,
            format!(
                "Cannot write in {}: {e}. ca writes there as its own account, so that account must be able to",
                base.display()
            ),
        )),
    }
}

/// The export key and the readers it counts for, for one run at a time.
pub(super) struct Run {
    pub(super) key: PrivateKey,
    /// its fingerprint
    pub(super) print: String,
    book: Book,
    _lock: Lock,
}

impl Run {
    pub(super) fn start(paths: &Paths) -> Result<Self, Fail> {
        let _ = std::fs::create_dir_all(&paths.run_dir);
        let lock = paths.run_dir.join("export.lock");
        let held = Lock::acquire(&lock, Duration::from_secs(30)).map_err(|e| match e {
            LockError::Busy => die(exit::FAIL, "Another export is running"),
            LockError::Open(e) => cannot_write(&lock, &e),
        })?;
        let (key, _) = export::own_key(paths)?;
        let print = sshsig::PublicKey::of(&key)
            .map_err(|e| die(exit::FAIL, format!("The export key: {e}")))?
            .fingerprint();
        let book = Book::load(paths, &print)?;
        Ok(Self {
            key,
            print,
            book,
            _lock: held,
        })
    }

    /// A reader for a platform that is being paired. It counts once it is kept.
    pub(super) fn new_link(&self, name: &str, shows: Shows) -> Result<Reader, Fail> {
        if self.book.readers.iter().any(|r| r.name == name && !r.link) {
            return Err(die(
                exit::PRECOND,
                format!(
                    "{name} is a reader of ca export snapshot already. Choose another name for the platform"
                ),
            ));
        }
        Ok(Reader {
            link: true,
            ..Reader::new(name, shows)?
        })
    }

    pub(super) fn keep(&mut self, paths: &Paths, r: Reader) -> Result<(), Fail> {
        self.book.put(r);
        self.book.save(paths, &self.print)
    }

    pub(super) fn forget(&mut self, paths: &Paths, id: &str) -> Result<(), Fail> {
        self.book.readers.retain(|r| r.id != id);
        self.book.save(paths, &self.print)
    }
}

/// The CA's id, made now if there is none.
pub(super) fn ca_id(paths: &Paths, held: &Held) -> Result<String, Fail> {
    match held.ca_id() {
        Some(id) => Ok(id.to_owned()),
        None => ledger::make_ca_id(paths).map_err(|e| die(exit::FAIL, e)),
    }
}

/// `ca export snapshot <reader> --out <dir> [--all] [--restart]`
pub(super) fn snapshot(ctx: &mut Ctx, p: &Parsed) -> Result<u8, Fail> {
    let name = p.get("READER").to_owned();
    let paths = ctx.paths.clone();
    ca_core::registry::require(&paths)?;
    let mut run = Run::start(&paths)?;
    let find = |b: &Book| b.readers.iter().find(|r| r.name == name).cloned();
    if find(&run.book).is_some_and(|r| r.link) {
        return Err(die(
            exit::PRECOND,
            format!(
                "{name} is a platform of ca link, and its snapshots go through that: sudo ca link send {name}"
            ),
        ));
    }
    let restart = flag(p, "RESTART");
    if !restart {
        finish(ctx, &mut run.book, &run.print, &name)?;
    }

    let all = flag(p, "ALL");
    let (reader, new) = match find(&run.book) {
        Some(r) if !restart => {
            if all && r.shows == Shows::Own {
                return Err(die(
                    exit::PRECOND,
                    format!(
                        "{name} is shown the CA alone, and that is fixed for its id. To show it everything, start it over with a new id: add --restart"
                    ),
                ));
            }
            (r, false)
        }
        _ => (
            Reader::new(&name, if all { Shows::All } else { Shows::Own })?,
            true,
        ),
    };
    let dir = folder(p.get("OUT"), &reader.id)?;
    let made = make(ctx, &mut run, reader.clone(), &dir, When::Now).inspect_err(|_| {
        if new {
            let _ = std::fs::remove_dir(&dir); // only if it is empty
        }
    })?;
    if let Some((files, held)) = made {
        say(ctx, &reader, new, &files, &run.print, &held);
    }
    Ok(exit::OK)
}

/// A snapshot for a platform of `ca link`, in `dir`. `clear` deletes there what the platform has.
/// False: the timer has nothing new to tell it.
pub(super) fn for_link(
    ctx: &mut Ctx,
    id: &str,
    dir: &Path,
    clear: &dyn Fn() -> std::io::Result<()>,
    when: When,
) -> Result<bool, Fail> {
    let paths = ctx.paths.clone();
    let mut run = Run::start(&paths)?;
    let find = |b: &Book| b.readers.iter().find(|r| r.id == id && r.link).cloned();
    let Some(known) = find(&run.book) else {
        return Err(die(
            exit::PRECOND,
            "This host has another export key now than the one the platform was given. Remove this link and pair again",
        ));
    };
    finish(ctx, &mut run.book, &run.print, &known.name)?;
    clear().map_err(|e| cannot_write(dir, &e))?;
    let reader = find(&run.book).unwrap_or(known);
    let Some((_, held)) = make(ctx, &mut run, reader, dir, when)? else {
        return Ok(false);
    };
    if let Some(why) = &held.problem {
        ctx.out.warn(&untrusted(why));
    }
    Ok(true)
}

/// A hash of what a snapshot shows, without what is different each time: its number, its date, and how
/// many days a CA certificate has left.
fn shown(
    ca: &Map<String, Value>,
    heads: &Value,
    fixed: &Map<String, Value>,
    split: &[(&'static str, Vec<String>)],
) -> String {
    let mut fixed = fixed.clone();
    if let Some(Value::Object(pki)) = fixed.get_mut("pki") {
        for k in ["root", "intermediate"] {
            if let Some(Value::Object(c)) = pki.get_mut(k) {
                c.shift_remove("days_left");
            }
        }
    }
    hash(json::compact(&json!([ca, heads, fixed, split])).as_bytes())
}

/// Is it time for the timer to make the next one?
fn is_due(last: Option<&(String, String)>, shown: &str, at: i64) -> bool {
    let Some((was, next_due)) = last else {
        return true;
    };
    let left = parse_iso(next_due).map_or(0, |t| t - at);
    // more than it can be: the clock was put back
    was != shown || !(AHEAD..=GOOD_FOR).contains(&left)
}

/// Write one snapshot for this reader into its folder, and count it. None: it is not due.
fn make(
    ctx: &mut Ctx,
    run: &mut Run,
    mut reader: Reader,
    dir: &Path,
    when: When,
) -> Result<Option<(Pending, Held)>, Fail> {
    let paths = ctx.paths.clone();
    let reg = ca_core::registry::require(&paths)?;
    let conf = ca_core::conf::Config::load(&paths, &|w| ctx.out.warn(w))?;

    // before the ledger: a signature is in the ledger first, so every certificate this names has its line
    let st = ca_core::state::State::load(&paths);
    let held = ledger::held(&paths).map_err(|e| die(exit::FAIL, format!("The ledger: {e}")))?;
    if let Some(told) = &reader.ledger
        && held
            .is_gone(&paths, told)
            .map_err(|e| die(exit::FAIL, format!("The ledger: {e}")))?
    {
        reader.chain += 1;
    }
    let ca_id = ca_id(&paths, &held)?;

    let at = now();
    let made_at = Utc::from_unix(at).iso();
    let checks = super::doctor::offline(ctx);
    let found = export::Found {
        checks: &checks,
        issuers: &held.issuers(),
    };
    let mut fixed = match export::state_of(&paths, &conf, &reg, &st, &found, reader.shows, at) {
        Value::Object(m) => m,
        _ => Map::new(),
    };
    let mut split = Vec::new();
    for k in SPLIT {
        if let Some(Value::Array(l)) = fixed.shift_remove(k) {
            split.push((k, l.iter().map(json::compact).collect()));
        }
    }
    let mut ca = Map::new();
    ca.insert("type".into(), TYPE.into());
    ca.insert("format".into(), FORMAT.into());
    ca.insert("ca".into(), ca_id.into());
    ca.insert("ca_name".into(), conf.get("CA_NAME").into());
    ca.insert("key".into(), run.print.as_str().into());
    ca.insert(
        "reader".into(),
        json!({"id": reader.id, "name": reader.name, "shows": reader.shows.word()}),
    );
    ca.insert("host".into(), super::ha::hostname().into());
    ca.insert("role".into(), ha::role(&paths).into());
    ca.insert("version".into(), VERSION.into());
    ca.insert("epoch".into(), super::ledger::epoch(&paths).into());
    let heads = heads(&held, reader.chain);
    let timed = match when {
        When::Now => None,
        When::Due => {
            let shown = shown(&ca, &heads, &fixed, &split);
            if !is_due(reader.timed.as_ref(), &shown, at) {
                return Ok(None);
            }
            Some((shown, Utc::from_unix(at + GOOD_FOR).iso()))
        }
    };
    let lines = if reader.shows == Shows::All && held.problem.is_none() {
        let l = held
            .lines_after(&paths, reader.ledger.as_ref())
            .map_err(|e| die(exit::FAIL, format!("The ledger: {e}")))?;
        for f in &l.left_out {
            ctx.out.warn(&format!(
                "{} is left out: it does not lead to the ledger this host has now. A failover can do that. What only it holds is not in the export",
                ledger::archive_dir(&paths).join(f).display()
            ));
        }
        Some(l)
    } else {
        None
    };
    let snap = Snapshot {
        ca,
        reader: &reader,
        made_at,
        next_due: timed.as_ref().map(|t| t.1.clone()),
        heads,
        fixed,
        split,
        lines,
    };

    sweep(dir); // left by a run that was stopped before it counted them
    let (parts, last_hash) = snap.write(dir, &run.key).map_err(|e| {
        sweep(dir);
        die(exit::FAIL, format!("No snapshot was made: {e}"))
    })?;
    let (first, last) = (reader.seq + 1, reader.seq + parts);
    let pending = Pending {
        dir: dir.display().to_string(),
        first,
        last,
    };
    // a ledger with a problem has no position: the reader goes on from where it was
    let ledger = held.position().or_else(|| reader.ledger.clone());
    let mut counted = Reader {
        seq: last,
        prev: last_hash,
        ledger,
        timed,
        pending: Some(pending.clone()),
        ..reader.clone()
    };
    if let Err(e) = run.keep(&paths, counted.clone()) {
        sweep(dir);
        return Err(e);
    }
    reveal(&pending).map_err(|e| cannot_write(dir, &e))?;
    counted.pending = None;
    run.keep(&paths, counted)?;
    Ok(Some((pending, held)))
}

fn untrusted(why: &str) -> String {
    format!("It has nothing from the ledger, and says that the ledger is not to be trusted: {why}")
}

fn say(ctx: &Ctx, r: &Reader, new: bool, p: &Pending, key: &str, held: &Held) {
    if ctx.out.json {
        print_json(
            ctx,
            &json!({
                "ok": true, "reader": {"id": r.id, "name": r.name, "shows": r.shows.word()}, "new_reader": new,
                "key": key, "dir": p.dir, "first": p.first, "last": p.last,
                "ledger_problem": held.problem,
            }),
        );
        return;
    }
    let o = &ctx.out;
    let what = if p.first == p.last {
        format!("Snapshot {} for {}", p.last, r.name)
    } else {
        format!(
            "Snapshot {} to {} for {}, one in {} parts",
            p.first,
            p.last,
            r.name,
            p.last - p.first + 1
        )
    };
    o.ok(&format!("{what}: {}", p.dir));
    if let Some(why) = &held.problem {
        o.warn(&untrusted(why));
    }
    if new {
        o.say(&format!(
            "    New reader. It needs the id, {}, and the key: sudo ca export key",
            r.id
        ));
        o.say(match r.shows {
            Shows::Own => {
                "    It is shown the CA alone: no nodes, routes or certificates (--all shows them)"
            }
            Shows::All => "    It is shown every node, route and certificate, with addresses",
        });
    }
}

#[cfg(test)]
mod tests {
    use super::super::snapcheck;
    use super::*;

    #[test]
    fn the_timer_makes_one_after_a_change_or_before_the_last_is_out_of_date() {
        let at = 1_800_000_000;
        let due = |shown: &str, left: i64| {
            let last = ("a".to_owned(), Utc::from_unix(at + left).iso());
            is_due(Some(&last), shown, at)
        };
        assert!(is_due(None, "a", at));
        assert!(due("b", GOOD_FOR));
        assert!(!due("a", GOOD_FOR) && !due("a", AHEAD));
        assert!(due("a", AHEAD - 1) && due("a", -5));
        // the clock was put back, or the date cannot be read
        assert!(due("a", GOOD_FOR + 1));
        assert!(is_due(Some(&("a".into(), "soon".into())), "a", at));
    }

    #[test]
    fn one_day_less_is_no_change_and_another_date_is() {
        let of = |days: i64, end: &str| {
            let pki = json!({"root": {"days_left": days, "not_after": end},
                             "intermediate": {"days_left": days, "not_after": end}});
            let fixed = Map::from_iter([("pki".to_owned(), pki)]);
            shown(&Map::new(), &Value::Null, &fixed, &[])
        };
        assert_eq!(of(90, "x"), of(89, "x"));
        assert_ne!(of(90, "x"), of(90, "y"));
    }

    /// Write the files of a snapshot, still under their hidden names.
    fn hidden_files(
        name: &str,
        certs: Vec<String>,
        ledger: Vec<String>,
    ) -> (PathBuf, PrivateKey, Result<(u64, String), String>) {
        let dir = std::env::temp_dir().join(format!("ca-snap-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let key = PrivateKey::generate(ca_pki::keys::KeyType::Ed25519).expect("key");
        let reader = Reader::new("r", Shows::All).expect("reader");
        let mut ca = Map::new();
        ca.insert("type".into(), TYPE.into());
        ca.insert("format".into(), FORMAT.into());
        ca.insert("reader".into(), json!({"id": reader.id, "shows": "all"}));
        let mut fixed = Map::new();
        fixed.insert("pki".into(), json!({"signing": "root"}));
        let snap = Snapshot {
            ca,
            reader: &reader,
            made_at: "2026-12-26T00:00:00Z".into(),
            next_due: None,
            heads: json!({}),
            fixed,
            split: vec![("certs", certs), ("nodes", vec![]), ("ledger", ledger)],
            lines: None,
        };
        let done = snap.write(&dir, &key);
        (dir, key, done)
    }

    fn refused(name: &str, certs: Vec<String>, ledger: Vec<String>) -> (PathBuf, String) {
        let (dir, _, done) = hidden_files(name, certs, ledger);
        (dir, done.expect_err("written"))
    }

    fn write(name: &str, certs: Vec<String>, ledger: Vec<String>) -> (PathBuf, u64, PrivateKey) {
        let (dir, key, done) = hidden_files(name, certs, ledger);
        let (parts, _) = done.expect("written");
        let absent = reveal(&Pending {
            dir: dir.display().to_string(),
            first: 1,
            last: parts,
        });
        assert_eq!(absent.expect("named"), Vec::<u64>::new());
        (dir, parts, key)
    }

    /// Read the files back: each list joined over the parts.
    fn joined(dir: &Path, parts: u64, list: &str) -> Vec<String> {
        let mut all = Vec::new();
        for n in 1..=parts {
            let t = std::fs::read_to_string(dir.join(json_name(n))).expect("file");
            assert!(t.ends_with("}}\n") && !t.trim_end().contains('\n'));
            let v = json::parse(&t).expect("json");
            assert_eq!(
                (number(&v, "part"), number(&v, "parts")),
                (Some(n), Some(parts))
            );
            let body = get(&v, "body").expect("body");
            assert_eq!(get(body, "pki").is_some(), n == 1);
            assert_eq!(
                get(body, "nodes").is_some(),
                n == 1,
                "an empty list stands in the first part"
            );
            all.extend(
                get(body, list)
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .map(json::compact),
            );
        }
        all
    }

    #[test]
    fn what_does_not_fit_goes_on_in_the_next_part_and_nothing_is_cut() {
        let certs: Vec<String> = (0..4000)
            .map(|i| {
                json::compact(&json!({"id": format!("c{i}"), "fill": "x".repeat(500 + i % 300)}))
            })
            .collect();
        let lines: Vec<String> = (0..1500)
            .map(|i| format!("\"{i} {}\"", "y".repeat(900)))
            .collect();
        let (dir, parts, key) = write("parts", certs.clone(), lines.clone());
        assert!(parts >= 4, "{parts}");
        for n in 1..=parts {
            let len = std::fs::metadata(dir.join(json_name(n)))
                .expect("file")
                .len();
            assert!(len <= MAX_PART as u64, "{n}: {len}");
        }
        assert_eq!(joined(&dir, parts, "certs"), certs);
        assert_eq!(joined(&dir, parts, "ledger"), lines);
        let k = snapcheck::Known::Key(sshsig::PublicKey::of(&key).expect("public"));
        // a part that is taken away at the end is missed as well
        std::fs::remove_file(dir.join(json_name(parts))).expect("rm");
        let (_, found, _) = snapcheck::folder(&dir, &k).map_err(|_| ()).expect("read");
        assert!(
            found.bad.iter().any(|b| b.contains("the rest is not here")),
            "{:?}",
            found.bad
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_entry_that_fits_into_no_file_stops_the_snapshot_and_is_named() {
        let cert =
            |id: &str, fill: usize| json::compact(&json!({"id": id, "sans": ["z".repeat(fill)]}));
        // one that fills a file but for its frame has a file of its own, and that is not too long
        let certs = vec![cert("a", 1), cert("big", MAX_PART - 3000), cert("b", 1)];
        let (dir, parts, _) = write("long", certs.clone(), vec![]);
        assert_eq!(joined(&dir, parts, "certs"), certs);
        for n in 1..=parts {
            let len = std::fs::metadata(dir.join(json_name(n)))
                .expect("file")
                .len();
            assert!(len <= MAX_PART as u64, "{n}: {len}");
        }
        let _ = std::fs::remove_dir_all(&dir);
        let line = json::compact(&Value::from(json::compact(
            &json!({"seq": 7, "sans": "z".repeat(MAX_PART)}),
        )));
        for (certs, lines, name) in [
            (
                vec![cert("a", 1), cert("big", MAX_PART)],
                vec![],
                "the certificate big needs",
            ),
            (vec![], vec![line], "line 7 of the ledger needs"),
        ] {
            let (dir, e) = refused("too-long", certs, lines);
            assert!(e.starts_with(name) && e.contains("at most 1 MiB"), "{e}");
            // nothing was written, not even what would have fitted
            assert_eq!(std::fs::read_dir(&dir).expect("dir").count(), 0);
            let _ = std::fs::remove_dir_all(&dir);
        }
        let (dir, parts, _) = write("none", vec![], vec![]);
        assert_eq!((parts, joined(&dir, 1, "certs").len()), (1, 0));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
