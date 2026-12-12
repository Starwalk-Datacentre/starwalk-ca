//! A command-line face of ca-ssh, for tests/rust/ssh-vs-openssh.sh:
//!
//!   sshtool exec  [opts] <user@host> <command>      (stdin is sent)
//!   sshtool scp   [opts] <user@host> <local> <remote>
//!   sshtool scan  <host> <port>
//!
//! opts: -p <port>  --known-hosts <file>  --strict yes|accept-new
//!       --key <file> | --pass-file <file>
//! Failures print the message on stderr and exit with its code, as ssh does.

use std::io::{Read as _, Write as _};
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use ca_ssh::client::{Auth, Dest, HostKeys, Options, Session, scan};
use zeroize::Zeroizing;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(code) => ExitCode::from(u8::try_from(code).unwrap_or(255)),
        Err((code, msg)) => {
            let _ = writeln!(std::io::stderr(), "{msg}");
            ExitCode::from(u8::try_from(code).unwrap_or(255))
        }
    }
}

fn run(args: &[String]) -> Result<i32, (i32, String)> {
    let usage = || (64, "usage: sshtool exec|scp|scan ...".to_owned());
    let (verb, rest) = args.split_first().ok_or_else(usage)?;
    if verb == "scan" {
        let [host, port] = rest else {
            return Err(usage());
        };
        let port = port.parse().map_err(|_| usage())?;
        for (t, k) in scan(host, port, Duration::from_secs(5)) {
            println!("{t} {k}");
        }
        return Ok(0);
    }
    let mut port = 22u16;
    let mut known = PathBuf::from("known_hosts");
    let mut strict = HostKeys::AcceptNew;
    let mut auth = None;
    let mut pos = Vec::new();
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        let mut val = || it.next().cloned().ok_or_else(usage);
        match a.as_str() {
            "-p" => port = val()?.parse().map_err(|_| usage())?,
            "--known-hosts" => known = PathBuf::from(val()?),
            "--strict" => {
                strict = if val()? == "yes" {
                    HostKeys::Strict
                } else {
                    HostKeys::AcceptNew
                };
            }
            "--key" => auth = Some(Auth::Key(PathBuf::from(val()?))),
            "--pass-file" => {
                let p = std::fs::read_to_string(val()?).map_err(|e| (1, e.to_string()))?;
                auth = Some(Auth::Password(Zeroizing::new(
                    p.trim_end_matches('\n').to_owned(),
                )));
            }
            _ => pos.push(a.clone()),
        }
    }
    let (target, rest) = pos.split_first().ok_or_else(usage)?;
    let (user, host) = target.split_once('@').ok_or_else(usage)?;
    let dest = Dest {
        host: host.to_owned(),
        port,
        user: user.to_owned(),
    };
    let opts = Options::from_env(known, strict);
    let auth = auth.ok_or_else(usage)?;
    let session = Session::connect(&dest, &auth, &opts).map_err(|f| (f.code, f.message))?;
    let out = match verb.as_str() {
        "exec" => {
            let mut input = Vec::new();
            let _ = std::io::stdin().read_to_end(&mut input);
            session.exec(&rest.join(" "), &input)
        }
        "scp" => {
            let [local, remote] = rest else {
                return Err(usage());
            };
            let data = std::fs::read(local).map_err(|e| (1, e.to_string()))?;
            let mode = std::fs::metadata(local)
                .map(|m| m.permissions().mode())
                .unwrap_or(0o644);
            session.scp_put(&data, mode, remote)
        }
        _ => return Err(usage()),
    };
    let _ = std::io::stdout().write_all(&out.stdout);
    let _ = std::io::stderr().write_all(&out.stderr);
    Ok(out.code)
}
