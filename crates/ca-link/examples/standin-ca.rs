//! A stand-in for a CA, for whoever builds the other end of the link: it pairs as `ca` will, and sends
//! snapshots as `ca` will, from the sample files of a real one. A test tool; not part of any release.
//!
//!   standin-ca <dir> pair [own|all] [--name NAME] [--fault F]     reads the pairing string from stdin
//!   standin-ca <dir> send <file or folder>... [--now] [--due SECONDS] [--wait] [--fault F]
//!   standin-ca <dir> show
//!
//! <dir> keeps its keys, its CA id and how far the reader is. Each `pair` starts a new reader at 1, with
//! the same CA id and the same export key. A new <dir> is another CA.
//!
//! `send` takes the files of a sample folder in order, writes this CA, reader, key, number and hash into
//! them and signs them anew. What they say about certificates, nodes and the ledger stays as it is. It
//! goes on after 204 and stops at any other answer. --now sets made_at, --due sets next_due, and --wait
//! tries again for a minute after 409, 429 and 503.
//!
//! Faults, one at a time, to see them refused:
//!   pair   secret, signature, namespace, link-key, platform-key, export-key, path, long
//!   send   signature, namespace, other-ca, other-reader, prev, skip, again, path, long, link-key

#![allow(clippy::print_stderr, clippy::print_stdout)] // a test tool talks to its caller

use std::io::Read as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use ca_core::json;
use ca_link::call::{Link, PAIR, SNAPSHOT};
use ca_link::pair::{self, Document, Shows};
use ca_link::string::PairString;
use ca_link::tls::{LinkKey, Peer, PublicKey};
use ca_pki::keys::{KeyType, PrivateKey, sha256_hex};
use ca_pki::sshsig;
use serde_json::{Value, json};

const PAIR_FAULTS: &[&str] = &[
    "secret",
    "signature",
    "namespace",
    "link-key",
    "platform-key",
    "export-key",
    "path",
    "long",
];
const SEND_FAULTS: &[&str] = &[
    "signature",
    "namespace",
    "other-ca",
    "other-reader",
    "prev",
    "skip",
    "again",
    "path",
    "long",
    "link-key",
];

const NAMESPACE: &str = "starwalk-ca-snapshot";
const ZERO: &str = "0000000000000000000000000000000000000000000000000000000000000000";

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

fn save(p: &Path, b: &[u8]) -> Result<(), String> {
    use std::io::Write as _;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true).mode(0o600);
    o.open(p)
        .and_then(|mut f| f.write_all(b))
        .map_err(|e| format!("{}: {e}", p.display()))
}

fn random_id() -> Result<String, String> {
    // a key is random too, and there is no need for another source of it here
    let k = PrivateKey::generate(KeyType::Ed25519).map_err(err)?;
    Ok(sha256_hex(k.pkcs8_der())
        .to_ascii_lowercase()
        .chars()
        .take(32)
        .collect())
}

/// The key in `p`, made if it is not there.
fn key(p: &Path) -> Result<PrivateKey, String> {
    if let Ok(b) = std::fs::read(p) {
        return PrivateKey::from_pkcs8(&b).map_err(err);
    }
    let k = PrivateKey::generate(KeyType::Ed25519).map_err(err)?;
    save(p, k.pkcs8_der())?;
    Ok(k)
}

struct Ca {
    dir: PathBuf,
    export: PrivateKey,
    link: PrivateKey,
    /// ca, name, reader, shows, seq, prev, host, port, platform
    state: Value,
}

impl Ca {
    fn load(dir: &str) -> Result<Self, String> {
        let dir = PathBuf::from(dir);
        std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let state = match std::fs::read_to_string(dir.join("state.json")) {
            Ok(t) => json::parse(&t).ok_or("state.json is damaged")?,
            Err(_) => json!({"ca": random_id()?, "name": "Stand-in CA", "seq": 0, "prev": ZERO}),
        };
        Ok(Self {
            export: key(&dir.join("export.key"))?,
            link: key(&dir.join("link.key"))?,
            dir,
            state,
        })
    }

    fn text(&self, k: &str) -> &str {
        self.state.get(k).and_then(Value::as_str).unwrap_or("")
    }

    fn number(&self, k: &str) -> u64 {
        self.state.get(k).and_then(Value::as_u64).unwrap_or(0)
    }

    fn set(&mut self, k: &str, v: Value) {
        if let Some(o) = self.state.as_object_mut() {
            o.insert(k.to_owned(), v);
        }
    }

    fn keep(&self) -> Result<(), String> {
        save(
            &self.dir.join("state.json"),
            json::pretty(&self.state).as_bytes(),
        )
    }

    fn export_public(&self) -> Result<sshsig::PublicKey, String> {
        sshsig::PublicKey::of(&self.export).map_err(err)
    }

    fn link_key(&self, fault: &str) -> Result<LinkKey, String> {
        if fault == "link-key" {
            return LinkKey::from_pkcs8(
                PrivateKey::generate(KeyType::Ed25519)
                    .map_err(err)?
                    .pkcs8_der(),
            );
        }
        LinkKey::from_pkcs8(self.link.pkcs8_der())
    }

    fn sign(&self, data: &[u8], namespace: &str, fault: &str) -> Result<Vec<u8>, String> {
        let namespace = if fault == "namespace" {
            "file"
        } else {
            namespace
        };
        let other = PrivateKey::generate(KeyType::Ed25519).map_err(err)?;
        let key = if fault == "signature" {
            &other
        } else {
            &self.export
        };
        sshsig::sign(key, data, namespace)
            .map(String::into_bytes)
            .map_err(err)
    }

    fn show(&self) -> Result<(), String> {
        println!("CA          {}  {}", self.text("ca"), self.text("name"));
        println!("Export key  {}", self.export_public()?.fingerprint());
        println!(
            "Reader      {}  (shown: {})",
            self.text("reader"),
            self.text("shows")
        );
        println!("Last file   {}", self.number("seq"));
        Ok(())
    }

    fn pair(&mut self, shows: Shows, fault: &str) -> Result<u16, String> {
        let mut line = String::new();
        std::io::stdin()
            .take(1024)
            .read_to_string(&mut line)
            .map_err(err)?;
        let s = PairString::parse(line.trim()).ok_or("that is not a pairing string")?;
        let key = LinkKey::from_pkcs8(self.link.pkcs8_der())?;
        let mut link = Link::open(&s.host, s.port, &key, Peer::Hash(s.key_hash))?;
        let reader = random_id()?;
        let stranger = *self.link_key("link-key")?.public();
        let platform = *link.platform();
        let other = sshsig::PublicKey::of(&PrivateKey::generate(KeyType::Ed25519).map_err(err)?)
            .map_err(err)?;
        let export = if fault == "export-key" {
            other
        } else {
            self.export_public()?
        };
        let mut doc = Document {
            secret: if fault == "secret" {
                "00000000000000000000000000000000"
            } else {
                &s.secret
            },
            ca: self.text("ca"),
            ca_name: self.text("name"),
            export_key: &export.to_string(),
            link_key: if fault == "link-key" {
                &stranger
            } else {
                key.public()
            },
            platform_key: if fault == "platform-key" {
                &stranger
            } else {
                &platform
            },
            reader: &reader,
            shows,
        }
        .text();
        if fault == "long" {
            doc.push_str(&"x".repeat(8192));
        }
        let sig = self.sign(doc.as_bytes(), pair::FORMAT, fault)?;
        let path = if fault == "path" {
            "/link/v2/pair"
        } else {
            PAIR
        };
        let n = link.put(path, &sig, doc.as_bytes())?;
        println!("{n}  pair");
        if n == 202 {
            for (k, v) in [
                ("reader", json!(reader)),
                ("shows", json!(shows.word())),
                ("seq", json!(0)),
                ("prev", json!(ZERO)),
                ("host", json!(s.host)),
                ("port", json!(s.port)),
                ("platform", json!(platform.to_string())),
            ] {
                self.set(k, v);
            }
            self.keep()?;
            self.show()?;
        }
        Ok(n)
    }

    /// The bytes of the next file, made from a sample.
    fn relabel(&self, sample: &Path, o: &Send) -> Result<(Vec<u8>, u64), String> {
        let t =
            std::fs::read_to_string(sample).map_err(|e| format!("{}: {e}", sample.display()))?;
        let mut v = json::parse(&t).ok_or_else(|| format!("{}: not JSON", sample.display()))?;
        let shows = v
            .pointer("/reader/shows")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        if shows != self.text("shows") {
            return Err(format!(
                "{} shows {shows}, and this CA is paired with {}",
                sample.display(),
                self.text("shows")
            ));
        }
        let seq = self.number("seq") + if o.fault == "skip" { 2 } else { 1 };
        let ca = if o.fault == "other-ca" {
            random_id()?
        } else {
            self.text("ca").to_owned()
        };
        let reader = if o.fault == "other-reader" {
            random_id()?
        } else {
            self.text("reader").to_owned()
        };
        let prev = if o.fault == "prev" {
            "11".repeat(32)
        } else {
            self.text("prev").to_owned()
        };
        let top = v.as_object_mut().ok_or("not an object")?;
        for (k, x) in [
            ("ca", json!(ca)),
            ("ca_name", json!(self.text("name"))),
            ("key", json!(self.export_public()?.fingerprint())),
            (
                "reader",
                json!({"id": reader, "name": "standin", "shows": shows}),
            ),
            ("seq", json!(seq)),
            ("prev", json!(prev)),
        ] {
            top.insert(k.to_owned(), x);
        }
        if let Some(at) = &o.made_at {
            top.insert("made_at".into(), json!(at));
        }
        if let Some(at) = &o.next_due {
            top.insert("next_due".into(), json!(at));
        }
        let mut b = json::compact(&v).into_bytes();
        b.push(b'\n');
        if o.fault == "long" {
            b.resize(1024 * 1024 + 1, b' ');
        }
        Ok((b, seq))
    }

    fn send(&mut self, files: &[PathBuf], o: &Send) -> Result<u16, String> {
        let platform = PublicKey::from_openssh(self.text("platform")).ok_or("not paired yet")?;
        let port = u16::try_from(self.number("port")).map_err(err)?;
        let key = self.link_key(&o.fault)?;
        let host = self.text("host").to_owned();
        let open = || Link::open(&host, port, &key, Peer::Key(platform));
        let mut link = open()?;
        let mut last = 0;
        for f in files {
            let (data, seq) = self.relabel(f, o)?;
            let sig = self.sign(&data, NAMESPACE, &o.fault)?;
            let path = if o.fault == "path" {
                "/link/v1/other"
            } else {
                SNAPSHOT
            };
            let until = Instant::now() + Duration::from_secs(60);
            for _ in 0..if o.fault == "again" { 2 } else { 1 } {
                last = link.put(path, &sig, &data)?;
                while o.wait && matches!(last, 409 | 429 | 503) && Instant::now() < until {
                    std::thread::sleep(Duration::from_secs(2));
                    link = open()?; // the platform has closed the other one
                    last = link.put(path, &sig, &data)?;
                }
                println!("{last}  {seq}.json  from {}", f.display());
            }
            if last != 204 {
                return Ok(last);
            }
            self.set("seq", json!(seq));
            self.set("prev", json!(sha256_hex(&data).to_ascii_lowercase()));
            self.keep()?;
        }
        Ok(last)
    }
}

#[derive(Default)]
struct Send {
    fault: String,
    made_at: Option<String>,
    next_due: Option<String>,
    wait: bool,
}

/// The files of a sample, by number. A folder may hold the folder of the reader.
fn samples(p: &Path) -> Result<Vec<PathBuf>, String> {
    if p.is_file() {
        return Ok(vec![p.to_owned()]);
    }
    let mut found: Vec<(u64, PathBuf)> = Vec::new();
    let mut inside = Vec::new();
    for e in std::fs::read_dir(p).map_err(|e| format!("{}: {e}", p.display()))? {
        let f = e.map_err(err)?.path();
        let name = f
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_owned();
        if let Some(n) = name.strip_suffix(".json").and_then(|n| n.parse().ok()) {
            found.push((n, f));
        } else if f.is_dir() {
            inside.push(f);
        }
    }
    if let ([], [one]) = (found.as_slice(), inside.as_slice()) {
        return samples(one);
    }
    if found.is_empty() {
        return Err(format!("{} holds no <number>.json", p.display()));
    }
    found.sort();
    Ok(found.into_iter().map(|(_, f)| f).collect())
}

fn run() -> Result<u16, String> {
    let mut args = std::env::args().skip(1);
    let usage = "usage: standin-ca <dir> pair|send|show ... (see the top of its source)";
    let mut ca = Ca::load(&args.next().ok_or(usage)?)?;
    let what = args.next().ok_or(usage)?;
    let mut o = Send::default();
    let mut shows = Shows::Own;
    let mut files = Vec::new();
    let now = ca_core::time::now();
    while let Some(a) = args.next() {
        let mut value = || args.next().ok_or_else(|| format!("{a} needs a value"));
        match a.as_str() {
            "--fault" => o.fault = value()?,
            "--name" => {
                let v = value()?;
                ca.set("name", json!(v));
            }
            "--now" => o.made_at = Some(ca_core::time::Utc::from_unix(now).iso()),
            "--due" => {
                let s: i64 = value()?.parse().map_err(err)?;
                o.next_due = Some(ca_core::time::Utc::from_unix(now + s).iso());
            }
            "--wait" => o.wait = true,
            "own" if what == "pair" => shows = Shows::Own,
            "all" if what == "pair" => shows = Shows::All,
            f if what == "send" && !f.starts_with('-') => files.extend(samples(Path::new(f))?),
            _ => return Err(format!("{a}?\n{usage}")),
        }
    }
    let known = if what == "pair" {
        PAIR_FAULTS
    } else {
        SEND_FAULTS
    };
    if !o.fault.is_empty() && !known.contains(&o.fault.as_str()) {
        return Err(format!("--fault takes one of: {}", known.join(", ")));
    }
    match what.as_str() {
        "pair" => ca.pair(shows, &o.fault),
        "send" if !files.is_empty() => ca.send(&files, &o),
        "show" => ca.show().map(|()| 204),
        _ => Err(usage.into()),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(202 | 204) => ExitCode::SUCCESS,
        Ok(_) => ExitCode::from(1),
        Err(e) => {
            eprintln!("standin-ca: {e}");
            ExitCode::from(2)
        }
    }
}
