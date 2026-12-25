//! What the node agent (`ca-agent`) and its root half (`ca-agent-priv`) share:
//! the layout on a node, `key = value` files read the agent's way, the name
//! checks, and running template commands — split on whitespace and executed
//! directly, never through a shell. Ports of `node/agent/` (1.2.x); the
//! protocol is docs/agent-protocol.md.

pub mod crl;
pub mod pin;

use std::ffi::OsStr;
use std::io::Read as _;
use std::os::unix::process::ExitStatusExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};

/// The `PATH` both halves run with, and give the commands they start.
pub const PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// Most output kept from one command (the replies only ever use its last line).
const OUTPUT_CAP: usize = 1 << 20;

/// Where everything is on a node. Tests relocate it under `CA_AGENT_TEST_ROOT`.
#[derive(Debug, Clone)]
pub struct Layout {
    /// "" on a real node
    pub root: String,
    pub agent_dir: PathBuf,
    pub conf_dir: PathBuf,
    pub state_dir: PathBuf,
    pub staging: PathBuf,
}

impl Layout {
    pub fn new(root: String) -> Self {
        let at = |p: &str| PathBuf::from(format!("{root}{p}"));
        Self {
            agent_dir: at("/usr/local/lib/ca-agent"),
            conf_dir: at("/etc/ca-agent"),
            state_dir: at("/var/lib/ca-agent"),
            staging: at("/var/lib/ca-agent/staging"),
            root,
        }
    }

    /// The layout of this run: relocated to `CA_AGENT_TEST_ROOT` only when
    /// `guard` (SSH_CONNECTION for the agent, SUDO_USER for the root half) is
    /// unset, so it can never apply over SSH or through sudo.
    pub fn from_env(guard: &str) -> Self {
        let set = |k: &str| std::env::var_os(k).is_some_and(|v| !v.is_empty());
        let root = if set(guard) {
            String::new()
        } else {
            std::env::var("CA_AGENT_TEST_ROOT").unwrap_or_default()
        };
        Self::new(root)
    }

    /// Relocated for tests (the root helper then runs without sudo).
    pub fn is_test(&self) -> bool {
        !self.root.is_empty()
    }

    pub fn agent_conf(&self) -> PathBuf {
        self.conf_dir.join("agent.conf")
    }

    pub fn priv_path(&self) -> PathBuf {
        self.agent_dir.join("ca-agent-priv")
    }

    /// `cert_dir` from agent.conf (default /etc/certs), as configured.
    pub fn cert_dir_conf(&self) -> String {
        conf_get(&self.agent_conf(), "cert_dir").unwrap_or_else(|| "/etc/certs".into())
    }

    /// The cert directory on disk (relocated in tests).
    pub fn cert_dir(&self) -> PathBuf {
        PathBuf::from(format!("{}{}", self.root, self.cert_dir_conf()))
    }

    /// A yes/no switch of agent.conf (`allow_config`, `allow_self_update`).
    pub fn allows(&self, key: &str) -> bool {
        conf_get(&self.agent_conf(), key).as_deref() == Some("yes")
    }

    /// The service template files to look at: the node's own
    /// `/etc/ca-agent/services/<service>.conf` first, then the shipped
    /// `<template>.conf`.
    pub fn template_candidates(&self, service: &str, template: &str) -> [PathBuf; 2] {
        [
            self.conf_dir
                .join("services")
                .join(format!("{service}.conf")),
            self.agent_dir
                .join("templates/services")
                .join(format!("{template}.conf")),
        ]
    }
}

fn is_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

fn trim_start(mut s: &[u8]) -> &[u8] {
    while let [first, rest @ ..] = s
        && is_space(*first)
    {
        s = rest;
    }
    s
}

fn trim_end(mut s: &[u8]) -> &[u8] {
    while let [rest @ .., last] = s
        && is_space(*last)
    {
        s = rest;
    }
    s
}

/// A request from the control plane: `<epoch> <verb> [args...]`, in the
/// characters of docs/agent-protocol.md and nothing else.
#[derive(Debug, PartialEq, Eq)]
pub struct Request<'a> {
    /// 1 to 9 decimal digits
    pub epoch: &'a str,
    /// "" when the request has no verb (the agent then says the verb is unknown)
    pub verb: &'a str,
    pub args: Vec<&'a str>,
}

impl<'a> Request<'a> {
    /// Parse a request line; on refusal, the message and exit code to answer with.
    pub fn parse(req: &'a str) -> Result<Self, (&'static str, u8)> {
        let req_ok = req
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b" ._:,*-".contains(&b));
        if !req_ok {
            return Err(("invalid characters in request", ca_core::exit::USAGE));
        }
        let words: Vec<&str> = req.split(' ').filter(|w| !w.is_empty()).collect();
        let epoch = words.first().copied().unwrap_or("");
        if epoch.is_empty() || epoch.len() > 9 || !epoch.bytes().all(|b| b.is_ascii_digit()) {
            return Err((
                "request must start with the control plane epoch",
                ca_core::exit::USAGE,
            ));
        }
        Ok(Self {
            epoch,
            verb: words.get(1).copied().unwrap_or(""),
            args: words.get(2..).unwrap_or_default().to_vec(),
        })
    }
}

/// The certificates of a PEM text; blocks that are not certificates are skipped.
pub fn certs_of(text: &str) -> Vec<ca_pki::x509::Cert> {
    ca_pki::x509::pem_blocks(text)
        .into_iter()
        .filter_map(ca_pki::x509::Cert::from_der)
        .collect()
}

/// `stage`: the certificate (the first of `input`) must hold the staged key's
/// public key.
pub fn stage_cert(
    input: &[u8],
    key_spki: Option<&[u8]>,
) -> Result<ca_pki::x509::Cert, &'static str> {
    let Some(cert) = ca_pki::x509::Cert::first_pem(&String::from_utf8_lossy(input)) else {
        return Err("stdin is not a certificate");
    };
    let spki = cert.spki_der();
    if spki.is_none() || spki.as_deref() != key_spki {
        return Err("certificate does not match the staged key");
    }
    Ok(cert)
}

/// `stage`: the certificate must chain, through the rest of `input`, to a
/// certificate of the trust bundle.
pub fn stage_chains(
    cert: &ca_pki::x509::Cert,
    input: &[u8],
    trust_bundle: &[u8],
    now: i64,
) -> Result<(), &'static str> {
    let anchors = certs_of(&String::from_utf8_lossy(trust_bundle));
    let chain = certs_of(&String::from_utf8_lossy(input));
    ca_pki::x509::verify_chain_with(cert, &chain, &anchors, now)
        .map_err(|_| "certificate does not chain to the trust bundle")
}

/// `trust`: 1 to 16 certificates, the first a CA, and nothing that is not a
/// certificate (stricter than 1.2.x: such a block would break every later
/// `stage` on the node).
pub fn check_trust(input: &[u8]) -> Result<(), &'static str> {
    let text = String::from_utf8_lossy(input);
    let n = text
        .lines()
        .filter(|l| l.contains("BEGIN CERTIFICATE"))
        .count();
    if !(1..=16).contains(&n) {
        return Err("bundle must hold 1-16 certificates");
    }
    if !ca_pki::x509::Cert::first_pem(&text).is_some_and(|c| c.is_ca()) {
        return Err("first certificate in the bundle is not a CA");
    }
    if certs_of(&text).len() != n {
        return Err("the bundle holds something that is not a certificate");
    }
    Ok(())
}

/// Compare two decimal strings by value (any length).
pub fn dec_cmp(a: &str, b: &str) -> std::cmp::Ordering {
    let (a, b) = (a.trim_start_matches('0'), b.trim_start_matches('0'));
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

/// A value from a `key = value` file, the agent's way (never sourced): the
/// first line setting `key` decides; its value, without surrounding blanks,
/// must be made of `A-Za-z0-9 ._:/=,@+-` or the lookup fails. None if the
/// file is not a regular file or has no such line.
pub fn conf_get(file: &Path, key: &str) -> Option<String> {
    if !std::fs::metadata(file).is_ok_and(|m| m.is_file()) {
        return None;
    }
    let data = std::fs::read(file).ok()?;
    for line in data.split(|&b| b == b'\n') {
        let s = trim_start(line);
        let klen = s
            .iter()
            .take_while(|b| b.is_ascii_lowercase() || **b == b'_')
            .count();
        if klen == 0 {
            continue;
        }
        let (k, rest) = s.split_at(klen);
        let Some(value) = trim_start(rest).strip_prefix(b"=") else {
            continue;
        };
        if k != key.as_bytes() {
            continue;
        }
        let v = trim_end(trim_start(value));
        let ok = v
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b" ._:/=,@+-".contains(b));
        return ok.then(|| String::from_utf8_lossy(v).into_owned());
    }
    None
}

fn word_chars(s: &str, first_lower: bool, max: usize, extra: &[u8]) -> bool {
    let b = s.as_bytes();
    let Some((first, rest)) = b.split_first() else {
        return false;
    };
    let first_ok = if first_lower {
        first.is_ascii_lowercase() || *first == b'_'
    } else {
        first.is_ascii_alphanumeric()
    };
    first_ok
        && rest.len() <= max
        && rest.iter().all(|c| {
            (if first_lower {
                c.is_ascii_lowercase() || c.is_ascii_digit()
            } else {
                c.is_ascii_alphanumeric()
            }) || extra.contains(c)
        })
}

/// A cert id: `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`, no `..`.
pub fn valid_id_shape(s: &str) -> bool {
    word_chars(s, false, 127, b"._-") && !s.contains("..")
}

/// A cert id the agent accepts: also never `root_ca` (the trust bundle's name).
pub fn valid_id(s: &str) -> bool {
    valid_id_shape(s) && s != "root_ca"
}

/// A service or template name: `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`.
pub fn valid_name(s: &str) -> bool {
    word_chars(s, false, 63, b"._-")
}

/// A config file name for `config`: `^[A-Za-z0-9][A-Za-z0-9._-]{0,100}\.conf$`, no `..`.
pub fn valid_config_name(s: &str) -> bool {
    s.strip_suffix(".conf")
        .is_some_and(|stem| word_chars(stem, false, 100, b"._-"))
        && !s.contains("..")
}

/// A user or group name of a template's `owner`/`group`: `^[a-z_][a-z0-9_-]{0,31}$`.
pub fn valid_account(s: &str) -> bool {
    word_chars(s, true, 31, b"_-")
}

/// Bash's exit status for a finished command (128 + signal when killed).
pub fn status_code(st: ExitStatus) -> i32 {
    st.code()
        .or_else(|| st.signal().map(|s| 128 + s))
        .unwrap_or(1)
}

/// The status a shell gives a command it could not start: 127 not found, 126
/// otherwise; and the line it prints.
pub fn spawn_failure(prog: &str, e: &std::io::Error) -> (i32, String) {
    if e.kind() == std::io::ErrorKind::NotFound {
        (127, format!("{prog}: command not found"))
    } else {
        (126, format!("{prog}: {e}"))
    }
}

/// A command line from a template, split on blanks (as `read -ra` does).
pub fn words(cmd: &str) -> Vec<&str> {
    cmd.split([' ', '\t', '\n'])
        .filter(|w| !w.is_empty())
        .collect()
}

/// Run a prepared command with stdin from /dev/null and stdout and stderr
/// merged (`2>&1`): its status and output (lossy UTF-8, at most 1 MiB kept).
pub fn run_merged(mut cmd: Command) -> (i32, String) {
    let prog = cmd.get_program().to_string_lossy().into_owned();
    let (mut reader, writer) = match std::io::pipe() {
        Ok(p) => p,
        Err(e) => return (126, format!("{prog}: {e}")),
    };
    let writer2 = match writer.try_clone() {
        Ok(w) => w,
        Err(e) => return (126, format!("{prog}: {e}")),
    };
    cmd.stdin(Stdio::null()).stdout(writer).stderr(writer2);
    let spawned = cmd.spawn();
    drop(cmd); // closes our copies of the pipe's write end
    let mut child = match spawned {
        Ok(c) => c,
        Err(e) => return spawn_failure(&prog, &e),
    };
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        match reader.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if out.len() < OUTPUT_CAP {
                    out.extend_from_slice(buf.get(..n).unwrap_or_default());
                }
            }
        }
    }
    let code = child.wait().map_or(1, status_code);
    (code, String::from_utf8_lossy(&out).into_owned())
}

/// A template command line, ready to run: words, the fixed PATH.
pub fn command_line(cmd: &str) -> Option<Command> {
    let w = words(cmd);
    let (prog, args) = w.split_first()?;
    let mut c = Command::new(prog);
    c.args(args).env("PATH", PATH);
    Some(c)
}

/// The root helper with these arguments: through `sudo -n` on a node, directly
/// in tests.
pub fn priv_command<S: AsRef<OsStr>>(lay: &Layout, args: &[S]) -> Command {
    let mut c = if lay.is_test() {
        Command::new(lay.priv_path())
    } else {
        let mut c = Command::new("sudo");
        c.arg("-n").arg(lay.priv_path());
        c
    };
    c.args(args).env("PATH", PATH);
    c
}

/// The last non-blank line of some output, `|` replaced by `/` (a reply's
/// detail field).
pub fn last_line(out: &str) -> String {
    out.lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("")
        .replace('|', "/")
}

/// One line to syslog (`logger -t <tag>`); failures are ignored.
pub fn log(tag: &str, msg: &str) {
    let Ok(sock) = std::os::unix::net::UnixDatagram::unbound() else {
        return;
    };
    let clean: String = msg.chars().filter(|c| !c.is_control()).collect();
    let _ = sock.send_to(format!("<13>{tag}: {clean}").as_bytes(), "/dev/log");
}

/// Is this a regular file (following symlinks, as `[[ -f ]]`)?
pub fn is_file(p: &Path) -> bool {
    std::fs::metadata(p).is_ok_and(|m| m.is_file())
}

/// Does anything exist here (following symlinks, as `[[ -e ]]`)?
pub fn exists(p: &Path) -> bool {
    std::fs::metadata(p).is_ok()
}

/// A path with a suffix appended to its file name (`<f>.prev`).
pub fn with_suffix(p: &Path, suffix: &str) -> PathBuf {
    let mut s = p.as_os_str().to_owned();
    s.push(suffix);
    PathBuf::from(s)
}

/// The home directory of a uid, from /etc/passwd.
pub fn home_of(uid: u32) -> Option<PathBuf> {
    let text = std::fs::read_to_string("/etc/passwd").ok()?;
    text.lines().find_map(|l| {
        let f: Vec<&str> = l.split(':').collect();
        (f.get(2)?.parse::<u32>().ok()? == uid).then_some(())?;
        f.get(5).filter(|h| !h.is_empty()).map(PathBuf::from)
    })
}

/// Who controls what sshd reads to let the control plane in: `root` when the home directory, its
/// `.ssh` and `authorized_keys` all belong to root and nobody else can write them (so code running
/// as the account cannot add a key of its own), otherwise `user`.
pub fn ssh_files(home: &Path) -> &'static str {
    use std::os::unix::fs::MetadataExt as _;
    let sealed = |p: &Path| {
        std::fs::symlink_metadata(p)
            .is_ok_and(|m| !m.file_type().is_symlink() && m.uid() == 0 && m.mode() & 0o022 == 0)
    };
    if sealed(home) && sealed(&home.join(".ssh")) && sealed(&home.join(".ssh/authorized_keys")) {
        "root"
    } else {
        "user"
    }
}

/// The uid of a user and the gid of a group, from /etc/passwd and /etc/group.
pub fn account_id(file: &str, name: &str) -> Option<u32> {
    let text = std::fs::read_to_string(file).ok()?;
    text.lines().find_map(|l| {
        let mut f = l.split(':');
        (f.next()? == name).then_some(())?;
        f.nth(1)?.parse().ok()
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn who_controls_the_ssh_files() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        let dir = std::env::temp_dir().join(format!("ca-agent-ssh-{}", std::process::id()));
        let ssh = dir.join(".ssh");
        std::fs::create_dir_all(&ssh).unwrap();
        let ak = ssh.join("authorized_keys");
        std::fs::write(&ak, "ssh-ed25519 AAAA\n").unwrap();
        let mode = |p: &Path, m: u32| {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
        };
        mode(&dir, 0o755);
        mode(&ssh, 0o755);
        mode(&ak, 0o644);
        // files nobody else can write are sealed only if root owns them: the test runs as whoever
        // it is, so it is root's when root runs it
        let root_owns = std::fs::metadata(&dir).unwrap().uid() == 0;
        assert_eq!(ssh_files(&dir), if root_owns { "root" } else { "user" });
        // whoever owns them, a file others can write is never sealed
        mode(&ak, 0o664);
        assert_eq!(ssh_files(&dir), "user");
        mode(&ak, 0o644);
        mode(&dir, 0o775);
        assert_eq!(ssh_files(&dir), "user");
        assert_eq!(ssh_files(&dir.join("absent")), "user");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn requests() {
        use super::{Request, dec_cmp};
        let r = Request::parse("0042 stage web  x").unwrap();
        assert_eq!(
            (r.epoch, r.verb, r.args),
            ("0042", "stage", vec!["web", "x"])
        );
        assert_eq!(Request::parse("7").unwrap().verb, "");
        for bad in ["", " ", "x hello", "1234567890 hello", "-1 hello"] {
            assert_eq!(
                Request::parse(bad).unwrap_err().1,
                ca_core::exit::USAGE,
                "{bad:?}"
            );
        }
        for bad in ["1 hello;id", "1 hello\n", "1 a/b", "1 $(id)", "1 \u{e9}"] {
            assert_eq!(
                Request::parse(bad).unwrap_err().0,
                "invalid characters in request"
            );
        }
        assert!(
            dec_cmp("007", "7").is_eq() && dec_cmp("10", "9").is_gt() && dec_cmp("0", "").is_eq()
        );
    }

    use super::*;

    #[test]
    fn conf_get_reads_like_the_bash_agent() {
        let d = std::env::temp_dir().join(format!("ca-agent-conf-{}", std::process::id()));
        std::fs::write(
            &d,
            "# cert_dir = /nope\n  cert_dir   =  /srv/certs \t\nreload = systemctl reload nginx\n\
             validate = nginx -t; id\nvalidate = true\nformat=combined\r\nempty =\nlast = x",
        )
        .unwrap();
        assert_eq!(conf_get(&d, "cert_dir").as_deref(), Some("/srv/certs"));
        assert_eq!(
            conf_get(&d, "reload").as_deref(),
            Some("systemctl reload nginx")
        );
        // the first line decides, even when its value is refused
        assert_eq!(conf_get(&d, "validate"), None);
        assert_eq!(conf_get(&d, "format").as_deref(), Some("combined"));
        assert_eq!(conf_get(&d, "empty").as_deref(), Some(""));
        assert_eq!(conf_get(&d, "last").as_deref(), Some("x"));
        assert_eq!(conf_get(&d, "missing"), None);
        std::fs::remove_file(&d).unwrap();
        assert_eq!(conf_get(&d, "cert_dir"), None);
    }

    #[test]
    fn names() {
        assert!(valid_id("web-01.example_x"));
        assert!(!valid_id("root_ca"));
        assert!(valid_id_shape("root_ca"));
        assert!(!valid_id("a..b") && !valid_id(".x") && !valid_id("") && !valid_id("a/b"));
        assert!(valid_id(&"a".repeat(128)) && !valid_id(&"a".repeat(129)));
        assert!(valid_name(&"n".repeat(64)) && !valid_name(&"n".repeat(65)));
        assert!(valid_config_name("site.conf") && !valid_config_name(".conf"));
        assert!(!valid_config_name("a..conf") && !valid_config_name("site.cfg"));
        assert!(valid_account("www-data") && valid_account("_x") && !valid_account("Root"));
        assert!(!valid_account("1x") && !valid_account(&"a".repeat(33)));
    }

    #[test]
    fn running_commands() {
        // stdout and stderr in one stream; the words are passed as they are
        let (rc, out) = run_merged(command_line("ls -d /nonexistent-ca-x /;id").unwrap());
        assert_eq!(rc, 2, "{out}");
        assert!(
            out.contains("nonexistent-ca-x") && out.contains("/;id"),
            "{out}"
        );
        let (rc, out) = run_merged(command_line("false").unwrap());
        assert_eq!((rc, out.as_str()), (1, ""));
        let (rc, out) = run_merged(command_line("no-such-command-x").unwrap());
        assert_eq!(rc, 127);
        assert_eq!(out, "no-such-command-x: command not found");
        assert_eq!(last_line("a\nb|c\n\n  \n"), "b/c");
        assert!(command_line("   ").is_none());
    }
}
