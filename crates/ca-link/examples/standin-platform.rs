//! A stand-in for the platform, for the tests of the CA's end of the link. It pairs with whoever has the
//! string, says yes by itself, checks each signature and keeps what it was sent. It reads no snapshot,
//! so it finds nothing wrong with one. A test tool; not part of any release.
//!
//!   standin-platform <dir> [--host H] [--port N] [--answer N] [--once]
//!
//! It prints the pairing string and then a line for each call. --answer gives that number to every
//! snapshot, --once ends after the first connection. Its key and the CA it is paired with are kept in
//! <dir>, so it can be stopped and started again. A file <dir>/answer goes before --answer, and can
//! change while it runs; with `close` in it the connection is closed without a number.

#![allow(clippy::print_stderr, clippy::print_stdout)] // a test tool talks to its caller

use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ca_link::call::{PAIR, SNAPSHOT};
use ca_link::pair::FORMAT;
use ca_link::standin::{self, Request};
use ca_link::string::PairString;
use ca_link::tls::{LinkKey, PublicKey};
use ca_pki::keys::{KeyType, PrivateKey, sha256_hex};
use ca_pki::sshsig;

const END: &[u8] = b"-----END SSH SIGNATURE-----\n";

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

struct Platform {
    dir: PathBuf,
    own: PublicKey,
    secret: Option<String>,
    /// the CA's link key and its export key
    paired: Arc<Mutex<Option<PublicKey>>>,
    export: Option<sshsig::PublicKey>,
    answer: u16,
}

/// The CA it is paired with, as `<link key>\n<export key>\n`.
fn paired_with(dir: &Path) -> Option<(PublicKey, sshsig::PublicKey)> {
    let t = std::fs::read_to_string(dir.join("paired")).ok()?;
    let (link, export) = t.trim_end().split_once('\n')?;
    Some((
        PublicKey::from_openssh(link)?,
        sshsig::PublicKey::from_openssh(export)?,
    ))
}

impl Platform {
    /// Refuse, and say why on this side.
    fn no(n: u16, why: &str) -> u16 {
        println!("     {why}");
        n
    }

    fn pair(&mut self, r: &Request, sig: &[u8], doc: &[u8]) -> u16 {
        let Ok(key) = sshsig::claimed_key(sig) else {
            return Self::no(422, "no signature");
        };
        if sshsig::verify(doc, sig, FORMAT, std::slice::from_ref(&key)).is_err() {
            return Self::no(422, "the signature does not fit");
        }
        let text = String::from_utf8_lossy(doc);
        let get = |k: &str| {
            text.lines()
                .find_map(|l| l.strip_prefix(k)?.strip_prefix(" = "))
                .unwrap_or("")
        };
        if get("export_key") != key.to_string()
            || get("link_key") != r.from.to_string()
            || get("platform_key") != self.own.to_string()
        {
            return Self::no(400, "a key in the document is not the one in use");
        }
        if self.secret.as_deref() != Some(get("secret")) {
            return Self::no(403, "the secret is wrong or used");
        }
        self.secret = None;
        println!("     CA {}  {}", get("ca"), get("ca_name"));
        println!("     export key {}", key.fingerprint());
        println!("     reader {}  (shown: {})", get("reader"), get("shows"));
        let line = format!("{}\n{key}\n", r.from);
        if std::fs::write(self.dir.join("paired"), line).is_err() {
            return Self::no(503, "cannot write");
        }
        if let Ok(mut p) = self.paired.lock() {
            *p = Some(r.from);
        }
        self.export = Some(key);
        202
    }

    fn snapshot(&mut self, r: &Request, sig: &[u8], data: &[u8]) -> u16 {
        let paired = self.paired.lock().is_ok_and(|p| *p == Some(r.from));
        let Some(key) = self.export.as_ref().filter(|_| paired) else {
            return Self::no(403, "not paired");
        };
        if sshsig::verify(data, sig, "starwalk-ca-snapshot", std::slice::from_ref(key)).is_err() {
            return Self::no(422, "the signature does not fit");
        }
        let answer = match std::fs::read_to_string(self.dir.join("answer")) {
            Ok(a) if a.trim() == "close" => 0,
            Ok(a) => a.trim().parse().unwrap_or(503),
            Err(_) => self.answer,
        };
        if answer == 204 {
            // named as they arrived, whatever is in them
            let n = (1..)
                .find(|n| !self.dir.join(format!("{n}.json")).exists())
                .unwrap_or(0);
            let f = self.dir.join(format!("{n}.json"));
            let s = self.dir.join(format!("{n}.json.sig"));
            if std::fs::write(&s, sig)
                .and_then(|()| std::fs::write(&f, data))
                .is_err()
            {
                return Self::no(503, "cannot write");
            }
        }
        answer
    }

    fn call(&mut self, r: &Request) -> u16 {
        let cut = r
            .body
            .windows(END.len())
            .position(|w| w == END)
            .map(|i| i + END.len());
        let (sig, data) = r.body.split_at(cut.unwrap_or(0));
        let n = match (r.method.as_str(), r.path.as_str()) {
            ("PUT", PAIR) if data.len() > 2048 || sig.len() > 4096 => 413,
            ("PUT", SNAPSHOT) if data.len() > 1024 * 1024 || sig.len() > 4096 => 413,
            ("PUT", PAIR) => self.pair(r, sig, data),
            ("PUT", SNAPSHOT) => self.snapshot(r, sig, data),
            ("PUT", _) => 404,
            _ => 405,
        };
        println!("{n}  {} {}  {} bytes", r.method, r.path, r.body.len());
        n
    }
}

fn run() -> Result<(), String> {
    let mut args = std::env::args().skip(1);
    let dir = PathBuf::from(
        args.next()
            .ok_or("usage: standin-platform <dir> [--host H] [--port N] [--answer N] [--once]")?,
    );
    let (mut host, mut port, mut answer, mut once) =
        ("127.0.0.1".to_owned(), 9444u16, 204u16, false);
    while let Some(a) = args.next() {
        let mut value = || args.next().ok_or_else(|| format!("{a} needs a value"));
        match a.as_str() {
            "--host" => host = value()?,
            "--port" => port = value()?.parse().map_err(err)?,
            "--answer" => answer = value()?.parse().map_err(err)?,
            "--once" => once = true,
            _ => return Err(format!("{a}?")),
        }
    }
    std::fs::create_dir_all(&dir).map_err(err)?;
    let l = TcpListener::bind((host.as_str(), port)).map_err(err)?;
    let kept = dir.join("key");
    if !kept.exists() {
        let key = PrivateKey::generate(KeyType::Ed25519).map_err(err)?;
        std::fs::write(&kept, key.pkcs8_der()).map_err(err)?;
    }
    let own = LinkKey::from_pkcs8(&std::fs::read(&kept).map_err(err)?)?;
    let random = PrivateKey::generate(KeyType::Ed25519).map_err(err)?;
    let secret: String = sha256_hex(random.pkcs8_der())
        .to_ascii_lowercase()
        .chars()
        .take(32)
        .collect();
    let s = PairString {
        host,
        port: l.local_addr().map_err(err)?.port(),
        key_hash: own.public().hash(),
        secret: secret.clone(),
    };
    println!("{s}");
    let before = paired_with(&dir);
    let paired = Arc::new(Mutex::new(before.as_ref().map(|b| b.0)));
    let known = Arc::clone(&paired);
    let mut p = Platform {
        dir,
        own: *own.public(),
        secret: Some(secret),
        paired,
        export: before.map(|b| b.1),
        answer,
    };
    // until a CA is paired anybody may try, and after that only the paired one
    let config = standin::server(
        &own,
        Arc::new(move |k| known.lock().is_ok_and(|p| p.is_none_or(|x| x == *k))),
    )?;
    for c in l.incoming() {
        let done = standin::serve(
            c.map_err(err)?,
            Arc::clone(&config),
            1024 * 1024 + 4096,
            Duration::from_secs(90),
            &mut |r| p.call(r),
        );
        if let Err(e) = done {
            println!("---  {e}");
        }
        if once {
            break;
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("standin-platform: {e}");
            ExitCode::from(2)
        }
    }
}
