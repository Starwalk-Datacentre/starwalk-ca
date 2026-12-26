//! `ca export verify`: check the files of `ca export snapshot`, on any machine, with the public key or
//! its fingerprint. Nothing of a file is read before its signature is good.
//!
//! One file: its signature and what it says it is. A folder: also that the files follow each other,
//! that none is missing between them, and that the ledger's lines in them are one chain.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use ca_core::json::{self, Value, get, json};
use ca_core::{Fail, exit};
use ca_pki::sshsig::{self, PublicKey};

use super::snapshot::{FORMAT, TYPE, ZERO, hash};
use super::{die, print_json};
use crate::Ctx;
use crate::spec::Parsed;

/// No file of ours comes near this. A longer one is not read.
const MAX_READ: u64 = 16 * 1024 * 1024;

/// The key a reader was given: whole, or as its fingerprint.
pub(super) enum Known {
    Key(PublicKey),
    Print(String),
}

impl Known {
    /// `ssh-ed25519 AAAA...`, `SHA256:...`, or a file with one of them on its first line.
    fn from_arg(arg: &str) -> Option<Self> {
        let of = |s: &str| {
            let s = s.trim();
            if s.starts_with("SHA256:") && s.len() == 50 {
                return Some(Self::Print(s.to_owned()));
            }
            PublicKey::from_openssh(s).map(Self::Key)
        };
        of(arg).or_else(|| of(std::fs::read_to_string(arg).ok()?.lines().next()?))
    }

    /// Is `sig` a signature of this key over `data`? Err: why not.
    fn check(&self, data: &[u8], sig: &[u8]) -> Result<(), String> {
        let key = match self {
            Self::Key(k) => k.clone(),
            Self::Print(f) => sshsig::claimed_key(sig)
                .ok()
                .filter(|k| k.fingerprint() == *f)
                .ok_or("it is not signed by the key you gave")?,
        };
        match sshsig::verify(data, sig, TYPE, &[key]) {
            Ok(_) => Ok(()),
            Err(sshsig::Refusal::UnknownSigner) => {
                Err("it is not signed by the key you gave".into())
            }
            Err(_) => Err("the signature does not fit the file: it was changed".into()),
        }
    }
}

/// A file whose signature is good.
pub(super) struct Good {
    pub(super) v: Value,
    hash: String,
}

impl Good {
    fn n(&self, k: &str) -> u64 {
        get(&self.v, k).and_then(Value::as_u64).unwrap_or(0)
    }

    fn s(&self, k: &str) -> &str {
        get(&self.v, k).and_then(Value::as_str).unwrap_or("")
    }

    fn reader(&self, k: &str) -> &str {
        get(&self.v, "reader")
            .and_then(|r| get(r, k))
            .and_then(Value::as_str)
            .unwrap_or("")
    }

    fn lines(&self) -> Option<Vec<&str>> {
        get(&self.v, "body")
            .and_then(|b| get(b, "ledger"))
            .and_then(Value::as_array)
            .map(|l| l.iter().filter_map(Value::as_str).collect())
    }
}

fn read(file: &Path) -> Result<Vec<u8>, String> {
    let long = std::fs::metadata(file).map_err(|e| e.to_string())?.len() > MAX_READ;
    if long {
        return Err("it is too long to be a snapshot".into());
    }
    std::fs::read(file).map_err(|e| e.to_string())
}

fn open(file: &Path, key: &Known) -> Result<Good, String> {
    let data = read(file)?;
    let mut sig = file.as_os_str().to_owned();
    sig.push(".sig");
    let sig = read(Path::new(&sig)).map_err(|e| format!("its signature cannot be read: {e}"))?;
    key.check(&data, &sig)?;
    let v = std::str::from_utf8(&data)
        .ok()
        .and_then(json::parse)
        .filter(Value::is_object)
        .ok_or("it is signed, and is not JSON")?;
    let g = Good {
        v,
        hash: hash(&data),
    };
    if g.s("type") != TYPE {
        return Err("it is signed, and is not a snapshot".into());
    }
    if g.n("format") != FORMAT {
        return Err(format!(
            "format {} is not one this release knows",
            g.n("format")
        ));
    }
    Ok(g)
}

/// What was found in a folder.
#[derive(Default)]
pub(super) struct Found {
    /// what must not be
    pub(super) bad: Vec<String>,
    /// what can be right, and what a person should know
    pub(super) note: Vec<String>,
}

/// The ledger's chain over all files, line by line.
#[derive(Default)]
struct Chain {
    /// number, hash and epoch of the line before
    last: Option<(u64, String, u64)>,
    lines: u64,
    /// a file is not here or not good, so what the next line follows is not known
    cut: bool,
}

impl Chain {
    fn cut(&mut self) {
        self.last = None;
        self.cut = true;
    }

    /// A line may break the chain in three places only: where it was started again after a loss, at a
    /// first checkpoint, and at a later checkpoint that skips numbers. The last happens when another
    /// host was the primary for a time and archived the lines in between, so its epoch is higher.
    fn add(&mut self, line: &str, file: u64, found: &mut Found) {
        self.lines += 1;
        let v = json::parse(line).unwrap_or(Value::Null);
        let num = |k: &str| get(&v, k).and_then(Value::as_u64).unwrap_or(0);
        let word = |k: &str| get(&v, k).and_then(Value::as_str).unwrap_or("");
        let (seq, epoch) = (num("seq"), num("epoch"));
        let (event, prev) = (word("event"), word("prev"));
        match &self.last {
            None if self.cut || (seq == 1 && prev == ZERO) => {}
            None if event == "checkpoint" => found.note.push(format!(
                "the ledger starts at line {seq} here: the CA host does not hold the earlier ones"
            )),
            None => found.bad.push(format!(
                "{file}.json: the ledger starts at line {seq}, which is not the start of one: lines were taken out"
            )),
            Some((_, h, _)) if prev == h => {}
            Some((n, ..)) if event == "restored" && seq == 1 => found.note.push(format!(
                "after line {n} the ledger was started again: a loss was accepted, or a backup restored"
            )),
            Some((n, _, e)) if event == "checkpoint" && seq > n + 1 && epoch > *e => {
                found.note.push(format!(
                    "lines {} to {} of the ledger are not held by the CA host: another host was the primary then",
                    n + 1,
                    seq - 1
                ));
            }
            Some((n, ..)) => found.bad.push(format!(
                "{file}.json: line {seq} of the ledger does not follow line {n}: the ledger was changed"
            )),
        }
        self.last = Some((seq, hash(line.as_bytes()), epoch));
        self.cut = false;
    }
}

pub(super) fn folder(dir: &Path, key: &Known) -> Result<(BTreeMap<u64, Good>, Found, u64), Fail> {
    let entries = std::fs::read_dir(dir)
        .map_err(|e| die(exit::PRECOND, format!("Cannot read {}: {e}", dir.display())))?;
    let mut numbers: Vec<u64> = entries
        .flatten()
        .filter_map(|e| {
            let n = e.file_name().to_string_lossy().into_owned();
            let n = n.strip_suffix(".json")?.to_owned();
            n.parse::<u64>().ok().filter(|x| x.to_string() == n)
        })
        .collect();
    numbers.sort_unstable();
    if numbers.is_empty() {
        return Err(die(
            exit::PRECOND,
            format!("{} holds no snapshot (<number>.json)", dir.display()),
        ));
    }
    let mut found = Found::default();
    let mut good: BTreeMap<u64, Good> = BTreeMap::new();
    let mut chain = Chain::default();
    let mut before: Option<u64> = None;
    for n in numbers {
        let gap = before.map_or(n > 1, |b| n > b + 1);
        if gap {
            let from = before.map_or(1, |b| b + 1);
            let what = if from == n - 1 {
                format!("{from}.json is")
            } else {
                format!("{from}.json to {}.json are", n - 1)
            };
            match before {
                None => found.note.push(format!("{what} not here")),
                Some(_) => found.bad.push(format!("{what} missing")),
            }
            chain.cut();
        }
        let first = before.is_none() || gap;
        before = Some(n);
        let g = match open(&dir.join(format!("{n}.json")), key) {
            Ok(g) => g,
            Err(why) => {
                found.bad.push(format!("{n}.json: {why}"));
                chain.cut();
                continue;
            }
        };
        if g.n("seq") != n {
            found
                .bad
                .push(format!("{n}.json: it says it is number {}", g.n("seq")));
        }
        if n == 1 && g.s("prev") != ZERO {
            found
                .bad
                .push("1.json: it names a file before it".to_owned());
        }
        if let Some((_, first)) = good.first_key_value()
            && (g.s("ca") != first.s("ca")
                || g.reader("id") != first.reader("id")
                || g.reader("shows") != first.reader("shows"))
        {
            found.bad.push(format!(
                "{n}.json: it is of another CA or for another reader"
            ));
        }
        if !first && let Some(b) = good.get(&(n - 1)) {
            if g.s("prev") != b.hash {
                found.bad.push(format!(
                    "{n}.json: it does not follow {}.json: one of them is from a copy of this CA",
                    n - 1
                ));
            }
            let goes_on = g.n("part") == b.n("part") + 1
                && g.n("parts") == b.n("parts")
                && g.s("made_at") == b.s("made_at");
            if !(goes_on || (g.n("part") == 1 && b.n("part") == b.n("parts"))) {
                found.bad.push(format!(
                    "{n}.json: it is part {} of {}, after part {} of {}",
                    g.n("part"),
                    g.n("parts"),
                    b.n("part"),
                    b.n("parts")
                ));
            }
        }
        if let Some(lines) = g.lines() {
            for l in lines {
                chain.add(l, n, &mut found);
            }
            let head = get(&g.v, "heads").and_then(|h| get(h, "ledger"));
            let named = head.and_then(|h| get(h, "sha256")).and_then(Value::as_str);
            if g.n("part") == g.n("parts") && !chain.cut {
                match (&chain.last, named) {
                    (Some((_, last, _)), Some(h)) if last == h => {}
                    (None, None) => {}
                    _ => found.bad.push(format!(
                        "{n}.json: the ledger's last line is not the one it names"
                    )),
                }
            }
        }
        // the body of an earlier file is not needed again
        if let Some(mut b) = before.and_then(|b| good.remove(&(b - 1))) {
            if let Some(o) = b.v.as_object_mut() {
                o.shift_remove("body");
            }
            good.insert(n - 1, b);
        }
        good.insert(n, g);
    }
    if let Some((n, g)) = good.last_key_value()
        && g.n("part") != g.n("parts")
    {
        found.bad.push(format!(
            "{n}.json is part {} of {}: the rest is not here",
            g.n("part"),
            g.n("parts")
        ));
    }
    Ok((good, found, chain.lines))
}

/// `ca export verify <file or folder> --key <public key, fingerprint, or a file with one>`
pub(super) fn verify(ctx: &Ctx, p: &Parsed) -> Result<u8, Fail> {
    let path = PathBuf::from(p.get("FILE"));
    let key = Known::from_arg(p.get("KEY")).ok_or_else(|| {
        die(
            exit::USAGE,
            "--key takes what 'ca export key' prints on the CA: the line with ssh-ed25519, or the fingerprint (SHA256:...), or a file that starts with one",
        )
    })?;
    let (good, found, lines) = if path.is_dir() {
        folder(&path, &key)?
    } else {
        if !path.is_file() {
            return Err(die(
                exit::PRECOND,
                format!("{} is not there", path.display()),
            ));
        }
        let mut found = Found::default();
        let mut good = BTreeMap::new();
        match open(&path, &key) {
            Ok(g) => {
                good.insert(g.n("seq"), g);
            }
            Err(why) => found.bad.push(format!("{}: {why}", path.display())),
        }
        let lines = good
            .values()
            .filter_map(Good::lines)
            .map(|l| l.len() as u64)
            .sum();
        (good, found, lines)
    };
    let ok = found.bad.is_empty();
    let last = good.last_key_value().map(|(_, g)| g);
    let untrusted = last.is_some_and(|g| {
        get(&g.v, "heads")
            .and_then(|h| get(h, "ledger"))
            .is_some_and(Value::is_null)
    });
    if ctx.out.json {
        let about = last.map(|g| {
            json!({"ca": g.s("ca"), "ca_name": g.s("ca_name"), "reader": get(&g.v, "reader"), "seq": g.n("seq"),
                   "made_at": g.s("made_at"), "part": g.n("part"), "parts": g.n("parts"), "heads": get(&g.v, "heads")})
        });
        print_json(
            ctx,
            &json!({"ok": ok, "files": good.len(), "ledger_lines": lines, "last": about,
                    "problems": found.bad, "notes": found.note}),
        );
    } else {
        let o = &ctx.out;
        if let Some(g) = last {
            let word = if good.len() == 1 { "file" } else { "files" };
            let line = format!(
                "{} {word} signed by this key, the last is number {} of {}",
                good.len(),
                g.n("seq"),
                g.s("made_at")
            );
            if ok {
                o.ok(&line)
            } else {
                o.say(&format!("  {line}"))
            }
            o.say(&format!("    CA      {}  {}", g.s("ca_name"), g.s("ca")));
            o.say(&format!(
                "    Reader  {}  {}  (shown: {})",
                g.reader("name"),
                g.reader("id"),
                g.reader("shows")
            ));
            if g.lines().is_some() {
                o.say(&format!("    Ledger  {lines} line(s)"));
            }
        }
        for n in &found.note {
            o.say(&format!("    Note: {n}"));
        }
        if untrusted {
            o.warn("The CA says that its ledger is not to be trusted (ca doctor there says why)");
        }
        for b in &found.bad {
            o.err(b);
        }
    }
    Ok(if ok { exit::OK } else { exit::FAIL })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// (number, epoch, event, does it follow the line before it?)
    fn chain(lines: &[(u64, u64, &str, bool)]) -> Found {
        let (mut c, mut found, mut prev) = (Chain::default(), Found::default(), ZERO.to_owned());
        for (seq, epoch, event, follows) in lines {
            let p = if *follows { prev.as_str() } else { ZERO };
            let l = json::compact(&json!({"seq": seq, "epoch": epoch, "event": event, "prev": p}));
            c.add(&l, 1, &mut found);
            prev = hash(l.as_bytes());
        }
        found
    }

    #[test]
    fn a_ledger_breaks_only_where_a_break_can_be_right() {
        let is = |lines: &[(u64, u64, &str, bool)], bad: usize, note: usize| {
            let f = chain(lines);
            assert_eq!(
                (f.bad.len(), f.note.len()),
                (bad, note),
                "{lines:?}: {:?} {:?}",
                f.bad,
                f.note
            );
        };
        is(
            &[
                (1, 1, "issued", true),
                (2, 1, "issued", true),
                (3, 1, "checkpoint", true),
            ],
            0,
            0,
        );
        // started again after a loss
        is(
            &[
                (1, 1, "issued", true),
                (2, 1, "issued", true),
                (1, 1, "restored", false),
                (2, 1, "seeded", true),
            ],
            0,
            1,
        );
        is(&[(1, 1, "issued", true), (1, 1, "issued", false)], 1, 0);
        // the first lines are not held
        is(
            &[(8, 1, "checkpoint", false), (9, 1, "carried", true)],
            0,
            1,
        );
        is(&[(8, 1, "issued", false)], 1, 0);
        // another host was the primary, and has the lines between
        is(&[(1, 1, "issued", true), (9, 2, "checkpoint", false)], 0, 1);
        // the same host, so somebody took them out; and lines of two hosts with the same numbers
        is(&[(1, 1, "issued", true), (9, 1, "checkpoint", false)], 1, 0);
        is(&[(1, 1, "issued", true), (2, 2, "checkpoint", false)], 1, 0);
        is(&[(1, 1, "issued", true), (2, 1, "issued", false)], 1, 0);
    }

    #[test]
    fn after_a_file_that_is_not_here_the_chain_starts_anew() {
        let (mut c, mut found) = (Chain::default(), Found::default());
        c.cut();
        c.add(
            "{\"seq\":7,\"epoch\":1,\"event\":\"issued\",\"prev\":\"x\"}",
            3,
            &mut found,
        );
        assert!(found.bad.is_empty() && found.note.is_empty());
        c.add(
            "{\"seq\":8,\"epoch\":1,\"event\":\"issued\",\"prev\":\"x\"}",
            3,
            &mut found,
        );
        assert_eq!(found.bad.len(), 1);
    }
}
