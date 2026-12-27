//! `pkitool`: the ca-pki operations from the command line, for comparing them
//! with openssl and a real 1.2.2 CA (tests/rust/pki-fixtures.sh). A test tool;
//! not part of any binary. Passphrases are read from a file (first line).
//!
//!   pkitool check   <key-file> <pass-file> <cert>        does the key open and belong to the cert?
//!   pkitool rewrap  <key-file> <pass-file> <out> [enc]   write it as PKCS#8 PBES2 (enc: inside openssl enc)
//!   pkitool genkey  <type> <pass-file> <out>             a new key (ec-p256, ec-p384, ed25519, rsa-N)
//!   pkitool csr     <csr> <type>                         verify a CSR for a profile key type
//!   pkitool sign    <csr> <type> <issuer-cert> <issuer-key> <pass-file> <cn> <eku> <sans,…> <not-before> <not-after> [serial-hex]
//!   pkitool ca      <key-file> <pass-file> <org> <cn> <pathlen> <not-before> <not-after> [<issuer-cert> <issuer-key>]
//!                   (SERIAL=<hex> fixes the serial)

#![allow(clippy::print_stderr, clippy::print_stdout)] // a test tool talks to its caller

use std::process::ExitCode;

use ca_pki::csr;
use ca_pki::issue::{self, CaSpec, Eku, Issuer, LeafSpec};
use ca_pki::keys::{self, KeyType, PrivateKey};

fn pass(file: &str) -> Result<Vec<u8>, String> {
    let t = std::fs::read_to_string(file).map_err(|e| format!("{file}: {e}"))?;
    Ok(t.lines().next().unwrap_or("").as_bytes().to_vec())
}

fn key(file: &str, pass_file: &str) -> Result<PrivateKey, String> {
    let b = std::fs::read(file).map_err(|e| format!("{file}: {e}"))?;
    keys::load_file_bytes(&b, &pass(pass_file)?).map_err(|e| format!("{file}: {e}"))
}

fn read(file: &str) -> Result<String, String> {
    std::fs::read_to_string(file).map_err(|e| format!("{file}: {e}"))
}

fn num(s: &str) -> Result<i64, String> {
    s.parse().map_err(|_| format!("not a number: {s}"))
}

fn hex(s: &str) -> Option<Vec<u8>> {
    (0..s.len())
        .step_by(2)
        .map(|i| s.get(i..i + 2).and_then(|h| u8::from_str_radix(h, 16).ok()))
        .collect()
}

fn run(a: &[String]) -> Result<(), String> {
    let arg = |i: usize| {
        a.get(i)
            .map(String::as_str)
            .ok_or_else(|| "missing argument".to_owned())
    };
    match arg(0)? {
        "check" => {
            let k = key(arg(1)?, arg(2)?)?;
            Issuer::new(&read(arg(3)?)?, k).map_err(|e| e.to_string())?;
            println!("ok: the key opens and belongs to {}", arg(3)?);
        }
        "rewrap" => {
            let k = key(arg(1)?, arg(2)?)?;
            let pem = k
                .to_encrypted_pem(&pass(arg(2)?)?)
                .map_err(|e| e.to_string())?;
            let out = if a.get(4).map(String::as_str) == Some("enc") {
                keys::openssl_enc(pem.as_bytes(), &pass(arg(2)?)?).map_err(|e| e.to_string())?
            } else {
                pem.into_bytes()
            };
            std::fs::write(arg(3)?, out).map_err(|e| e.to_string())?;
        }
        "genkey" => {
            let kt = KeyType::from_profile(arg(1)?).ok_or("unknown key type")?;
            let k = PrivateKey::generate(kt).map_err(|e| e.to_string())?;
            std::fs::write(
                arg(3)?,
                k.to_encrypted_pem(&pass(arg(2)?)?)
                    .map_err(|e| e.to_string())?,
            )
            .map_err(|e| e.to_string())?;
        }
        "csr" => {
            let c = csr::parse_pem(&read(arg(1)?)?).map_err(|e| e.to_string())?;
            c.check_type(KeyType::from_profile(arg(2)?).ok_or("unknown key type")?)
                .map_err(|e| e.to_string())?;
            println!("ok: {:?}", c.key_type);
        }
        "sign" => {
            let c = csr::parse_pem(&read(arg(1)?)?).map_err(|e| e.to_string())?;
            c.check_type(KeyType::from_profile(arg(2)?).ok_or("unknown key type")?)
                .map_err(|e| e.to_string())?;
            let issuer =
                Issuer::new(&read(arg(3)?)?, key(arg(4)?, arg(5)?)?).map_err(|e| e.to_string())?;
            let spec = LeafSpec {
                cn: arg(6)?.to_owned(),
                sans: arg(8)?
                    .split(',')
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .collect(),
                eku: Eku::from_profile(arg(7)?).ok_or("unknown eku")?,
                not_before: num(arg(9)?)?,
                not_after: num(arg(10)?)?,
                serial: a.get(11).and_then(|s| hex(s)),
            };
            #[expect(clippy::disallowed_methods, reason = "a tool for tests, never shipped")]
            let der = issue::issue_leaf(&issuer, &c.spki, c.key_type, &spec)
                .map_err(|e| e.to_string())?;
            print!(
                "{}{}",
                issue::cert_pem(&der),
                issue::cert_pem(&issuer.cert_der)
            );
        }
        "ca" => {
            let k = key(arg(1)?, arg(2)?)?;
            let issuer = match (a.get(8), a.get(9)) {
                (Some(c), Some(ik)) => {
                    Some(Issuer::new(&read(c)?, key(ik, arg(2)?)?).map_err(|e| e.to_string())?)
                }
                _ => None,
            };
            let spec = CaSpec {
                organization: arg(3)?.to_owned(),
                common_name: arg(4)?.to_owned(),
                path_len: arg(5)?.parse().map_err(|_| "pathlen")?,
                not_before: num(arg(6)?)?,
                not_after: num(arg(7)?)?,
                serial: std::env::var("SERIAL").ok().and_then(|s| hex(&s)),
            };
            let der = issue::issue_ca(issuer.as_ref(), &k, &spec).map_err(|e| e.to_string())?;
            print!("{}", issue::cert_pem(&der));
        }
        other => return Err(format!("unknown command {other}")),
    }
    Ok(())
}

fn main() -> ExitCode {
    let a: Vec<String> = std::env::args().skip(1).collect();
    match run(&a) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("pkitool: {e}");
            ExitCode::from(1)
        }
    }
}
