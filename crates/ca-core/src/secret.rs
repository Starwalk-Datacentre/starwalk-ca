//! Passphrases: read once, held in memory that is zeroed when dropped, never
//! put in argv, the environment or a log (docs/rust/contract.md).

use std::io::{BufRead, IsTerminal, Write as _};
use std::path::Path;

use zeroize::Zeroizing;

use crate::conf::Config;
use crate::out::Out;
use crate::paths::Paths;

/// A secret string, zeroed when dropped.
pub type Secret = Zeroizing<String>;

/// The CA passphrase root handed down before dropping to the `ca` user (1.2.x:
/// a pipe on `CA_PASS_FD`), or the one first read from `CA_PASS_FD`, which
/// only one reader can drain. Zeroed by `forget` before the process ends.
static HANDED: std::sync::Mutex<Option<Secret>> = std::sync::Mutex::new(None);

/// Keep the passphrase for this run (see `HANDED`).
pub fn hand_down(s: Secret) {
    if let Ok(mut h) = HANDED.lock() {
        *h = Some(s);
    }
}

/// The handed-down passphrase, if any.
pub fn handed() -> Option<Secret> {
    HANDED.lock().ok().and_then(|h| h.clone())
}

/// Zero and drop the handed-down passphrase.
pub fn forget() {
    if let Ok(mut h) = HANDED.lock() {
        *h = None;
    }
}

/// `read_secret`: the first line of a file, without its newline. None if the
/// file can't be read or is empty. Bash's `read` drops NUL bytes; so does this.
pub fn read_secret(path: &Path) -> Option<Secret> {
    let bytes = Zeroizing::new(std::fs::read(path).ok()?);
    first_line(&bytes)
}

/// The first line of bytes already read (see `read_secret`).
pub fn first_line(bytes: &[u8]) -> Option<Secret> {
    if bytes.is_empty() {
        return None;
    }
    let line = bytes.split(|&b| b == b'\n').next().unwrap_or(&[]);
    let clean: Zeroizing<Vec<u8>> =
        Zeroizing::new(line.iter().copied().filter(|&b| b != 0).collect());
    Some(Zeroizing::new(String::from_utf8_lossy(&clean).into_owned()))
}

/// `core_ca_passphrase`: the CA key passphrase, from (in order) what root
/// handed down (`hand_down`), `$CA_PASS_FD`,
/// `$CREDENTIALS_DIRECTORY/ca-pass` (inside ca-renew.service), `CA_PASS_FILE`,
/// and, for root, the sealed systemd credential.
pub fn ca_passphrase(paths: &Paths, conf: &Config, out: &Out) -> Option<Secret> {
    let env = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
    if let Some(s) = handed() {
        return Some(s);
    }
    if let Some(fd) = env("CA_PASS_FD")
        && fd.bytes().all(|b| b.is_ascii_digit())
        && let Some(s) = read_secret(Path::new(&format!("/dev/fd/{fd}")))
    {
        hand_down(s.clone());
        return Some(s);
    }
    if let Some(dir) = env("CREDENTIALS_DIRECTORY")
        && let Some(s) = read_secret(&Path::new(&dir).join("ca-pass"))
    {
        return Some(s);
    }
    let pf = conf.get("CA_PASS_FILE");
    if !pf.is_empty()
        && let Some(s) = read_secret(Path::new(pf))
    {
        return Some(s);
    }
    if crate::store::is_root()
        && paths.credstore.is_file()
        && let Some(s) = creds_decrypt(&paths.credstore)
        && !s.is_empty()
    {
        return Some(s);
    }
    if conf.get("CA_PASS_STORE") == "systemd-creds" {
        out.err("The CA passphrase is sealed with systemd-creds: run as root (sudo ca ...) or via ca-renew.service");
    }
    None
}

/// `systemd-creds decrypt --name=ca-pass <file> -`: its first line.
pub fn creds_decrypt(cred: &Path) -> Option<Secret> {
    let out = std::process::Command::new("systemd-creds")
        .arg("decrypt")
        .arg("--name=ca-pass")
        .arg(cred)
        .arg("-")
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    let bytes = Zeroizing::new(out.stdout);
    if !out.status.success() {
        return None;
    }
    first_line(&bytes).or_else(|| Some(Zeroizing::new(String::new())))
}

/// `systemd-creds encrypt --name=ca-pass - <file>`, the secret on stdin
/// (Bash passed a temporary file; stdin never touches the disk).
pub fn creds_encrypt(secret: &str, cred: &Path) -> bool {
    let child = std::process::Command::new("systemd-creds")
        .arg("encrypt")
        .arg("--name=ca-pass")
        .arg("-")
        .arg(cred)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
    let Ok(mut child) = child else {
        return false;
    };
    let wrote = child.stdin.take().is_some_and(|mut i| {
        let line = Zeroizing::new(format!("{secret}\n"));
        i.write_all(line.as_bytes()).is_ok()
    });
    child.wait().is_ok_and(|s| s.success()) && wrote
}

/// Is a program on PATH (`command -v`)?
pub fn have(prog: &str) -> bool {
    std::env::var_os("PATH").is_some_and(|p| {
        std::env::split_paths(&p).any(|d| {
            let f = d.join(prog);
            f.is_file() && rustix::fs::access(&f, rustix::fs::Access::EXEC_OK).is_ok()
        })
    })
}

/// `read -rsp "<prompt>" var; echo ""`: a line from the terminal without echo.
/// The prompt goes to stderr; None if stdin is not a terminal.
pub fn prompt_hidden(prompt: &str, newline_to_stderr: bool) -> Option<Secret> {
    let stdin = std::io::stdin();
    if !stdin.is_terminal() {
        return None;
    }
    let mut err = std::io::stderr();
    let _ = err.write_all(prompt.as_bytes());
    let _ = err.flush();
    let fd = rustix::stdio::stdin();
    let old = rustix::termios::tcgetattr(fd).ok();
    if let Some(t) = &old {
        let mut quiet = t.clone();
        quiet.local_modes.remove(rustix::termios::LocalModes::ECHO);
        let _ = rustix::termios::tcsetattr(fd, rustix::termios::OptionalActions::Now, &quiet);
    }
    let mut line = Zeroizing::new(String::new());
    let r = stdin.lock().read_line(&mut line);
    if let Some(t) = &old {
        let _ = rustix::termios::tcsetattr(fd, rustix::termios::OptionalActions::Now, t);
    }
    // `echo ""` after the prompt: to stdout in init, to stderr in backup
    if newline_to_stderr {
        let _ = err.write_all(b"\n");
    } else {
        let mut o = std::io::stdout();
        let _ = o.write_all(b"\n");
        let _ = o.flush();
    }
    r.ok()?;
    let t = line.strip_suffix('\n').unwrap_or(&line);
    Some(Zeroizing::new(t.to_owned()))
}
