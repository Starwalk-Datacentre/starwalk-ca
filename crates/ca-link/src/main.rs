//! `ca-link`: the program that has the network. `ca link` starts it as an account of its own, which can
//! read nothing of the CA but the files that are to be sent.
//!
//!   ca-link pair <folder>    pair with one platform
//!   ca-link send <folder>    send what waits, for each reader id it is given
//!   ca-link run <folder>     send what waits for every platform. ca-link.service starts this
//!
//! With `pair` and `send` it is told what to do on standard input and says what came of it on standard
//! output, one line for each step. It has no key that signs anything of the CA.

use std::io::{BufRead, Read, Write};
use std::process::ExitCode;
use std::time::Duration;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::Ed25519KeyPair;
use ca_link::call::{Link, PAIR};
use ca_link::folder::{self, Folder, Paired, Problem, Sent, is_id};
use ca_link::tls::{LinkKey, Peer};
use ca_link::{send, unhex};

/// The longest line this program is sent.
const MAX_LINE: u64 = 1024;

/// The longest pair document.
const MAX_DOCUMENT: usize = 2048;

type Done = Result<(), String>;

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

/// No core file and no look into its memory by another process of this account, which holds the link
/// key; and no way to more rights than it has.
fn harden() {
    let _ = rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable);
    let _ = rustix::thread::set_no_new_privs(true);
}

/// The next line, without its end. None when there are no more.
fn line(r: &mut dyn BufRead) -> Result<Option<String>, String> {
    let mut s = String::new();
    r.take(MAX_LINE).read_line(&mut s).map_err(err)?;
    if s.is_empty() {
        return Ok(None);
    }
    match s.strip_suffix('\n') {
        Some(l) => Ok(Some(l.to_owned())),
        None => Err("a line without an end".into()),
    }
}

fn say(w: &mut dyn Write, s: &str) -> Done {
    writeln!(w, "{s}").and_then(|()| w.flush()).map_err(err)
}

/// Removes the key of a pairing that did not come about: when `ca` is done, `link.json` is there or not.
struct Unpaired<'a>(&'a Folder, &'a str);

impl Drop for Unpaired<'_> {
    fn drop(&mut self) {
        // if that cannot be seen, the key stays: the next pairing clears up what is not needed
        if self.0.no_link(self.1).unwrap_or(false) {
            let _ = std::fs::remove_file(self.0.key_file(self.1));
            let _ = std::fs::remove_file(self.0.sent_file(self.1));
        }
    }
}

/// `<host> <port> <key hash> <reader id>` comes in. Both public keys go out, then the signed document
/// comes in, then the number of the answer goes out. The key is kept if `ca` keeps the pairing.
fn pair(f: &Folder, r: &mut dyn BufRead, w: &mut dyn Write) -> Done {
    let asked = line(r)?.unwrap_or_default();
    let part: Vec<&str> = asked.split(' ').collect();
    let [host, port, hash, id] = part.as_slice() else {
        return Err("not a line for a pairing".into());
    };
    let port: u16 = port.parse().map_err(err)?;
    let hash = unhex::<32>(hash).ok_or("not a hash")?;
    if !is_id(id) {
        return Err("not a reader id".into());
    }

    let made =
        Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).map_err(|_| "no key could be made")?;
    let key = LinkKey::from_pkcs8(made.as_ref())?;
    let mut link = match Link::open(host, port, &key, Peer::Hash(hash)) {
        Ok(l) => l,
        Err(e) => return say(w, &format!("failed connect {e}")),
    };
    let unpaired = Unpaired(f, id);
    // before the platform has said yes: a pairing it knows of must not be without its key
    folder::save_key(f, id, made.as_ref())
        .and_then(|()| Sent::default().save(f, id))
        .map_err(|e| format!("cannot write the link key: {e}"))?;
    say(w, &format!("link {}", key.public()))?;
    say(w, &format!("platform {}", link.platform()))?;

    let Some(sizes) = line(r)? else {
        return Ok(()); // `ca` thought better of it
    };
    let (s, d) = sizes.split_once(' ').ok_or("not two sizes")?;
    let (s, d): (usize, usize) = (s.parse().map_err(err)?, d.parse().map_err(err)?);
    if s as u64 > send::MAX_SIGNATURE || d > MAX_DOCUMENT {
        return Err("the document is too long".into());
    }
    let mut body = vec![0u8; s + d];
    r.read_exact(&mut body).map_err(err)?;
    let (signature, document) = body.split_at(s);
    match link.put(PAIR, signature, document) {
        Ok(n) => say(w, &format!("answer {n}"))?,
        Err(e) => say(w, &format!("failed closed {e}"))?,
    }
    drop(link);
    // wait until `ca` has kept the pairing, or has not
    std::io::copy(r, &mut std::io::sink()).map_err(err)?;
    drop(unpaired);
    Ok(())
}

/// A reader id comes in, `done` goes out when what waited has been tried. What came of it is in the
/// folder.
fn send_each(f: &Folder, r: &mut dyn BufRead, w: &mut dyn Write) -> Done {
    while let Some(id) = line(r)? {
        if !is_id(&id) {
            return Err("not a reader id".into());
        }
        match send::waiting(f, &id, PATIENCE) {
            Ok(_) => say(w, "done")?,
            Err(e) => say(w, &format!("failed here {e}"))?,
        }
    }
    Ok(())
}

/// How long to wait for another run that is sending.
const PATIENCE: Duration = Duration::from_secs(90);

/// What the timer does. A platform that cannot be reached is no failure here: it is tried again in five
/// minutes, and `ca doctor` says so when it goes on for long. What this host cannot do is one.
fn run(f: &Folder, w: &mut dyn Write) -> Done {
    let mut bad = Vec::new();
    for id in f
        .links()
        .map_err(|e| format!("{}: {e}", f.out().display()))?
    {
        let (name, before) = match (Paired::load(f, &id), Sent::load(f, &id)) {
            (Ok(p), Ok(s)) => (p.name, s),
            (Err(e), _) | (_, Err(e)) => {
                bad.push(e.to_string());
                continue;
            }
        };
        // the same file would get the same answer. A person looks, and `ca link send` tries it again
        if before.problem.as_ref().is_some_and(Problem::stops) {
            continue;
        }
        match send::waiting(f, &id, PATIENCE) {
            Ok(s) if s == before => {}
            Ok(s) => match &s.problem {
                None => say(w, &format!("{name}: has snapshot {}", s.seq))?,
                Some(p) => say(w, &format!("{name}: {p}"))?,
            },
            Err(e) => bad.push(format!("{name}: {e}")),
        }
    }
    if bad.is_empty() {
        Ok(())
    } else {
        Err(bad.join("; "))
    }
}

fn main() -> ExitCode {
    harden();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let (mut r, mut w) = (std::io::stdin().lock(), std::io::stdout().lock());
    let done = match args.as_slice() {
        ["pair", dir] => pair(&Folder::new(*dir), &mut r, &mut w),
        ["send", dir] => send_each(&Folder::new(*dir), &mut r, &mut w),
        ["run", dir] => run(&Folder::new(*dir), &mut w),
        ["version" | "--version"] => say(&mut w, &format!("ca-link v{}", ca_core::VERSION)),
        _ => {
            let _ = say(
                &mut w,
                "ca-link is started by ca: sudo ca link add|send|status|rm",
            );
            return ExitCode::from(ca_core::exit::USAGE);
        }
    };
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            let _ = say(&mut w, &format!("failed here {e}"));
            ExitCode::FAILURE
        }
    }
}
