//! Connections to nodes and to the HA peer, as lib/ssh.sh makes them with
//! OpenSSH, built on russh with AWS-LC.
//!
//! What a connection never does, whatever the other end asks: forward an
//! agent, X11 or ports, open a pty, accept a channel the server opens, or
//! update known_hosts beyond appending a first pin under `accept-new`.
//!
//! What the other end sends back is bounded like `_ssh_guard`: the whole
//! command must finish within the command timeout (exit 124), only the first
//! `max_output` bytes of stdout and 64 KiB of stderr are kept, and both are
//! cleaned of control characters ([`clean`]).
//!
//! Failures carry OpenSSH's exit code (255 for anything about the connection,
//! 124 for a timeout) and, where an operator sees it, OpenSSH's wording.

use std::fmt::Write as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use russh::keys::{Algorithm, EcdsaCurve, HashAlg, PrivateKeyWithHashAlg, PublicKey};
use russh::{ChannelMsg, MethodKind, Preferred, cipher, client, kex};
use zeroize::Zeroizing;

use crate::known_hosts;

/// Exit code for "ssh could not connect, or the connection broke" (OpenSSH's).
pub const EXIT_SSH: i32 = 255;
/// Exit code for "no complete answer in time" (timeout(1)'s).
pub const EXIT_TIMEOUT: i32 = 124;
const STDERR_CAP: usize = 65_536;

/// How a host key is checked against the managed known_hosts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostKeys {
    /// Only a pinned key is accepted (`StrictHostKeyChecking=yes`).
    Strict,
    /// A host with no pin is pinned on first contact; a pinned one must match
    /// (`StrictHostKeyChecking=accept-new`). The library's tests use it; `ca` never does: a host
    /// is pinned only by `ca node add`, `pin`, `set` and `ha standby add`, after the operator
    /// has seen its fingerprint.
    AcceptNew,
}

/// How to log in.
pub enum Auth {
    /// A private key file (OpenSSH or PKCS#8 format, unencrypted).
    Key(PathBuf),
    /// A password (enrollment through the bootstrap window), tried as
    /// `password`, then as `keyboard-interactive`.
    Password(Zeroizing<String>),
}

impl std::fmt::Debug for Auth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Key(p) => f.debug_tuple("Key").field(p).finish(),
            Self::Password(_) => f.write_str("Password(..)"),
        }
    }
}

/// Where to connect.
#[derive(Clone, Debug)]
pub struct Dest {
    pub host: String,
    pub port: u16,
    pub user: String,
}

/// Limits and the pin store.
#[derive(Clone, Debug)]
pub struct Options {
    pub known_hosts: PathBuf,
    pub host_keys: HostKeys,
    /// `CA_SSH_TIMEOUT` (default 10 s): TCP connect, handshake and login.
    pub connect_timeout: Duration,
    /// `CA_SSH_COMMAND_TIMEOUT` (default 300 s): one command, start to end.
    pub command_timeout: Duration,
    /// `CA_SSH_MAX_OUTPUT` (default 1 MiB): stdout kept per command.
    pub max_output: usize,
}

impl Options {
    /// The defaults, with the `CA_SSH_*` overrides lib/ssh.sh honours.
    pub fn from_env(known_hosts: PathBuf, host_keys: HostKeys) -> Self {
        let num = |k: &str, d: u64| {
            std::env::var(k)
                .ok()
                .and_then(|v| v.parse::<u64>().ok())
                .filter(|&n| n > 0)
                .unwrap_or(d)
        };
        Self {
            known_hosts,
            host_keys,
            connect_timeout: Duration::from_secs(num("CA_SSH_TIMEOUT", 10)),
            command_timeout: Duration::from_secs(num("CA_SSH_COMMAND_TIMEOUT", 300)),
            max_output: usize::try_from(num("CA_SSH_MAX_OUTPUT", 1_048_576)).unwrap_or(1_048_576),
        }
    }
}

/// A command's result: cleaned stdout and stderr, and its exit status.
#[derive(Debug, Default)]
pub struct Output {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    /// The remote exit status; 255 when it ended by a signal or none was sent.
    pub code: i32,
}

/// A failure before or while a command ran: the exit code `ssh` would have
/// returned, and the message it would have printed last.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    pub code: i32,
    pub message: String,
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

fn fail<T>(code: i32, message: impl Into<String>) -> Result<T, Failure> {
    Err(Failure {
        code,
        message: message.into(),
    })
}

/// `_ssh_clean`: drop C0 controls but tab and newline, DEL and UTF-8 encoded
/// C1 controls, and cut every line at 4096 bytes.
pub fn clean(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut col = 0usize;
    let mut i = 0usize;
    while let Some(&b) = data.get(i) {
        i += 1;
        if b == b'\n' {
            out.push(b);
            col = 0;
            continue;
        }
        if (b < 0x20 && b != b'\t') || b == 0x7f {
            continue;
        }
        if b == 0xc2 && data.get(i).is_some_and(|n| (0x80..=0x9f).contains(n)) {
            i += 1;
            continue;
        }
        if col < 4096 {
            out.push(b);
        }
        col += 1;
    }
    out
}

// ── algorithms ──────────────────────────────────────────────────────────────

const KEX: &[kex::Name] = &[
    kex::MLKEM768X25519_SHA256,
    kex::CURVE25519,
    kex::CURVE25519_PRE_RFC_8731,
    kex::ECDH_SHA2_NISTP256,
    kex::ECDH_SHA2_NISTP384,
    kex::ECDH_SHA2_NISTP521,
    kex::EXTENSION_SUPPORT_AS_CLIENT,
    kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT,
];

const CIPHERS: &[cipher::Name] = &[
    cipher::CHACHA20_POLY1305,
    cipher::AES_256_GCM,
    cipher::AES_128_GCM,
];

/// Host key algorithms, best first; `ssh-rsa` (SHA-1) is not among them.
fn host_key_algorithms() -> Vec<Algorithm> {
    vec![
        Algorithm::Ed25519,
        Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP256,
        },
        Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP384,
        },
        Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP521,
        },
        Algorithm::Rsa {
            hash: Some(HashAlg::Sha512),
        },
        Algorithm::Rsa {
            hash: Some(HashAlg::Sha256),
        },
    ]
}

/// The known_hosts type name a host key algorithm is pinned under.
fn pin_type(a: &Algorithm) -> String {
    match a {
        Algorithm::Rsa { .. } => "ssh-rsa".to_owned(),
        other => other.as_str().to_owned(),
    }
}

/// Like OpenSSH: algorithms whose key is pinned for this host come first, so
/// a host with an ed25519 and an RSA key, pinned by its RSA key, is asked for
/// that one.
fn preferred_for(pinned: &[(String, String)]) -> Vec<Algorithm> {
    let all = host_key_algorithms();
    let (mut first, rest): (Vec<_>, Vec<_>) = all
        .into_iter()
        .partition(|a| pinned.iter().any(|(t, _)| *t == pin_type(a)));
    first.extend(rest);
    first
}

fn config(keys: Vec<Algorithm>, opts: &Options) -> Arc<client::Config> {
    Arc::new(client::Config {
        preferred: Preferred {
            kex: KEX.into(),
            key: keys.into(),
            cipher: CIPHERS.into(),
            ..Preferred::DEFAULT
        },
        // ServerAliveInterval=15, ServerAliveCountMax=2
        keepalive_interval: Some(Duration::from_secs(15)),
        keepalive_max: 2,
        inactivity_timeout: Some(opts.command_timeout + Duration::from_secs(60)),
        nodelay: true,
        ..client::Config::default()
    })
}

// ── the handler: host key check, and nothing else accepted ──────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
enum Verdict {
    Pinned,
    PinnedNew { ktype: String, key: String },
    Changed { presented: String },
    NotPinned { presented: String },
    Seen { ktype: String, key: String },
}

struct Checker {
    /// None: only record the key (key scan)
    pins: Option<(PathBuf, String, HostKeys)>,
    verdict: Arc<Mutex<Option<Verdict>>>,
}

impl client::Handler for Checker {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let russh::keys::PublicKeyOrCertificate::PublicKey { key, .. } = key else {
            return Ok(false);
        };
        let (ktype, b64) = openssh_parts(key);
        let (verdict, ok) = match &self.pins {
            None => (Verdict::Seen { ktype, key: b64 }, false),
            Some((file, pattern, mode)) => {
                let pinned = known_hosts::pinned_keys(file, pattern);
                let presented = known_hosts::fingerprint(&ktype, &b64).unwrap_or_default();
                if pinned.iter().any(|(t, k)| *t == ktype && *k == b64) {
                    (Verdict::Pinned, true)
                } else if !pinned.is_empty() {
                    (Verdict::Changed { presented }, false)
                } else if *mode == HostKeys::AcceptNew {
                    (Verdict::PinnedNew { ktype, key: b64 }, true)
                } else {
                    (Verdict::NotPinned { presented }, false)
                }
            }
        };
        if let Ok(mut v) = self.verdict.lock() {
            *v = Some(verdict);
        }
        Ok(ok)
    }
}

/// A public key as known_hosts holds it: type name and base64 blob.
fn openssh_parts(key: &PublicKey) -> (String, String) {
    let line = key.to_openssh().unwrap_or_default();
    let mut f = line.split_ascii_whitespace();
    (
        f.next().unwrap_or_default().to_owned(),
        f.next().unwrap_or_default().to_owned(),
    )
}

// ── connecting ──────────────────────────────────────────────────────────────

fn runtime() -> Result<tokio::runtime::Runtime, Failure> {
    tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .or_else(|e| fail(EXIT_SSH, format!("ssh: cannot start: {e}")))
}

/// Resolve and open TCP, as OpenSSH words its failures.
async fn tcp(host: &str, port: u16, limit: Duration) -> Result<tokio::net::TcpStream, Failure> {
    let lookup = tokio::time::timeout(limit, tokio::net::lookup_host((host, port))).await;
    let addrs: Vec<SocketAddr> = match lookup {
        Ok(Ok(a)) => a.collect(),
        Ok(Err(_)) | Err(_) => {
            return fail(
                EXIT_SSH,
                format!("ssh: Could not resolve hostname {host}: Name or service not known"),
            );
        }
    };
    let mut last = String::from("Connection refused");
    for addr in addrs {
        match tokio::time::timeout(limit, tokio::net::TcpStream::connect(addr)).await {
            Ok(Ok(s)) => return Ok(s),
            Ok(Err(e)) => last = io_words(&e),
            Err(_) => last = "Connection timed out".to_owned(),
        }
    }
    fail(
        EXIT_SSH,
        format!("ssh: connect to host {host} port {port}: {last}"),
    )
}

fn io_words(e: &std::io::Error) -> String {
    use std::io::ErrorKind as K;
    match e.kind() {
        K::ConnectionRefused => "Connection refused".to_owned(),
        K::TimedOut => "Connection timed out".to_owned(),
        K::HostUnreachable => "No route to host".to_owned(),
        K::NetworkUnreachable => "Network is unreachable".to_owned(),
        _ => {
            // "Connection reset by peer (os error 104)" → without the number
            let s = e.to_string();
            s.split(" (os error").next().unwrap_or(&s).to_owned()
        }
    }
}

/// The handshake, as OpenSSH reports what went wrong with it.
async fn handshake(
    dest: &Dest,
    opts: &Options,
    pins: Option<(PathBuf, String, HostKeys)>,
    keys: Vec<Algorithm>,
) -> (Result<client::Handle<Checker>, Failure>, Option<Verdict>) {
    let verdict = Arc::new(Mutex::new(None));
    let checker = Checker {
        pins,
        verdict: Arc::clone(&verdict),
    };
    let run = async {
        let stream = tcp(&dest.host, dest.port, opts.connect_timeout).await?;
        let peer = stream
            .peer_addr()
            .map(|a| a.ip().to_string())
            .unwrap_or_else(|_| dest.host.clone());
        client::connect_stream(config(keys, opts), stream, checker)
            .await
            .or_else(|e| {
                fail(
                    EXIT_SSH,
                    match e {
                        russh::Error::UnknownKey => "Host key verification failed.".to_owned(),
                        russh::Error::NoCommonAlgo { .. } => format!(
                            "Unable to negotiate with {peer} port {}: no matching algorithm",
                            dest.port
                        ),
                        _ => format!("Connection closed by {peer} port {}", dest.port),
                    },
                )
            })
    };
    let r = match tokio::time::timeout(opts.connect_timeout, run).await {
        Ok(r) => r,
        Err(_) => fail(
            EXIT_SSH,
            format!(
                "Connection timed out during banner exchange\nConnection to {} port {} timed out",
                dest.host, dest.port
            ),
        ),
    };
    let v = verdict.lock().ok().and_then(|mut v| v.take());
    (r, v)
}

/// What the host key check printed (`ssh` would print the warning block and
/// end with "Host key verification failed.").
fn host_key_failure(dest: &Dest, pattern: &str, v: &Verdict) -> Failure {
    let message = match v {
        Verdict::Changed { presented } => format!(
            "WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED for {pattern}: the host presented {presented}, which is not the key pinned for it.\nHost key verification failed: if the node was rebuilt, check its new fingerprint, then run: ca node pin <node> --reset"
        ),
        Verdict::NotPinned { presented } => format!(
            "No host key is pinned for {pattern} (it presented {presented}), and a key is never trusted on first contact.\nHost key verification failed: check the fingerprint on the node, then run: ca node pin <node>"
        ),
        _ => format!("Host key verification failed for {}.", dest.host),
    };
    Failure {
        code: EXIT_SSH,
        message,
    }
}

/// An open, logged-in connection. Commands on it run one after the other;
/// the connection is closed when it is dropped.
pub struct Session {
    rt: tokio::runtime::Runtime,
    handle: client::Handle<Checker>,
    opts: Options,
    dest: Dest,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("dest", &self.dest)
            .finish_non_exhaustive()
    }
}

impl Session {
    /// Connect, check the host key against the pins, and log in.
    pub fn connect(dest: &Dest, auth: &Auth, opts: &Options) -> Result<Self, Failure> {
        let rt = runtime()?;
        let pattern = known_hosts::host_pattern(&dest.host, &dest.port.to_string());
        let pinned = known_hosts::pinned_keys(&opts.known_hosts, &pattern);
        // read the key before connecting: a missing key is not the node's fault
        let key = match auth {
            Auth::Key(path) => Some(load_key(path)),
            Auth::Password(_) => None,
        };
        let pins = Some((opts.known_hosts.clone(), pattern.clone(), opts.host_keys));
        let (handle, verdict) = rt.block_on(handshake(dest, opts, pins, preferred_for(&pinned)));
        let mut handle = match (handle, &verdict) {
            (Ok(h), _) => h,
            (Err(_), Some(v @ (Verdict::Changed { .. } | Verdict::NotPinned { .. }))) => {
                return Err(host_key_failure(dest, &pattern, v));
            }
            (Err(f), _) => return Err(f),
        };
        if let Some(Verdict::PinnedNew { ktype, key }) = &verdict {
            append_pin(&opts.known_hosts, &pattern, ktype, key).or_else(|e| {
                fail(
                    EXIT_SSH,
                    format!(
                        "Failed to add the host to the list of known hosts ({}): {e}",
                        opts.known_hosts.display()
                    ),
                )
            })?;
        }
        let login = rt.block_on(async {
            tokio::time::timeout(opts.connect_timeout, login(&mut handle, dest, auth, key)).await
        });
        match login {
            Ok(Ok(())) => {}
            Ok(Err(f)) => return Err(f),
            Err(_) => {
                return fail(
                    EXIT_SSH,
                    format!(
                        "Connection to {} port {} timed out during login",
                        dest.host, dest.port
                    ),
                );
            }
        }
        Ok(Self {
            rt,
            handle,
            opts: opts.clone(),
            dest: dest.clone(),
        })
    }

    /// Run `command` (exec channel, no pty), with `stdin` sent and closed.
    /// Like `_ssh_guard ssh …`, this always has an answer: what arrived before
    /// a timeout (exit 124) or a broken connection (exit 255) is kept, and the
    /// reason is the last line of stderr.
    pub fn exec(&self, command: &str, stdin: &[u8]) -> Output {
        let limit = self.opts.command_timeout;
        let mut out = Output {
            code: EXIT_SSH,
            ..Output::default()
        };
        let r = self.rt.block_on(async {
            tokio::time::timeout(limit, self.exec_async(command.as_bytes(), stdin, &mut out)).await
        });
        let failure = match r {
            Ok(Ok(())) => None,
            Ok(Err(f)) => Some(f),
            Err(_) => Some(Failure {
                code: EXIT_TIMEOUT,
                message: format!("no complete answer within {}s — gave up", limit.as_secs()),
            }),
        };
        out.stdout = clean(&out.stdout);
        out.stderr = clean(&out.stderr);
        if let Some(f) = failure {
            if !f.message.is_empty() {
                if out.stderr.last().is_some_and(|&c| c != b'\n') {
                    out.stderr.push(b'\n');
                }
                out.stderr.extend_from_slice(f.message.as_bytes());
                out.stderr.push(b'\n');
            }
            out.code = f.code;
        }
        out
    }

    fn broke(&self) -> Failure {
        Failure {
            code: EXIT_SSH,
            message: format!("Connection to {} closed by remote host.", self.dest.host),
        }
    }

    async fn exec_async(
        &self,
        command: &[u8],
        stdin: &[u8],
        out: &mut Output,
    ) -> Result<(), Failure> {
        let mut ch = self
            .handle
            .channel_open_session()
            .await
            .map_err(|_| self.broke())?;
        ch.exec(true, command).await.map_err(|_| self.broke())?;
        if !stdin.is_empty() {
            ch.data(stdin).await.map_err(|_| self.broke())?;
        }
        ch.eof().await.map_err(|_| self.broke())?;
        let max = self.opts.max_output;
        let mut got_status = false;
        while let Some(msg) = ch.wait().await {
            match msg {
                ChannelMsg::Data { data } => {
                    let room = max.saturating_sub(out.stdout.len());
                    out.stdout
                        .extend_from_slice(data.get(..room.min(data.len())).unwrap_or_default());
                }
                ChannelMsg::ExtendedData { data, ext: 1 } => {
                    let room = STDERR_CAP.saturating_sub(out.stderr.len());
                    out.stderr
                        .extend_from_slice(data.get(..room.min(data.len())).unwrap_or_default());
                }
                ChannelMsg::ExitStatus { exit_status } => {
                    out.code = i32::try_from(exit_status).unwrap_or(EXIT_SSH);
                    got_status = true;
                }
                // a signal, or the exec request refused: ssh exits 255
                ChannelMsg::ExitSignal { .. } | ChannelMsg::Failure => {
                    out.code = EXIT_SSH;
                    got_status = true;
                }
                ChannelMsg::Close => return Ok(()),
                _ => {}
            }
        }
        if got_status {
            Ok(())
        } else {
            Err(self.broke())
        }
    }

    /// `scp -O -q <file> user@host:<remote>`: the classic scp protocol against
    /// the node's `scp -t`, step by step as OpenSSH's scp does it, so a file
    /// that exists keeps its mode and a refusal is reported in the sink's
    /// words (`scp: <path>: <reason>`, exit 1). `mode` is the local file's.
    pub fn scp_put(&self, data: &[u8], mode: u32, remote: &str) -> Output {
        let limit = self.opts.command_timeout;
        let mut out = Output {
            code: EXIT_SSH,
            ..Output::default()
        };
        let r = self.rt.block_on(async {
            tokio::time::timeout(limit, self.scp_async(data, mode, remote, &mut out)).await
        });
        let failure = match r {
            Ok(Ok(())) => None,
            Ok(Err(f)) => Some(f),
            Err(_) => Some(Failure {
                code: EXIT_TIMEOUT,
                message: format!("no complete answer within {}s — gave up", limit.as_secs()),
            }),
        };
        out.stdout.clear();
        out.stderr = clean(&out.stderr);
        if let Some(f) = failure {
            if !f.message.is_empty() {
                if out.stderr.last().is_some_and(|&c| c != b'\n') {
                    out.stderr.push(b'\n');
                }
                out.stderr.extend_from_slice(f.message.as_bytes());
                out.stderr.push(b'\n');
            }
            out.code = f.code;
        }
        out
    }

    async fn scp_async(
        &self,
        data: &[u8],
        mode: u32,
        remote: &str,
        out: &mut Output,
    ) -> Result<(), Failure> {
        let name = remote.rsplit('/').next().unwrap_or(remote);
        let mut ch = self
            .handle
            .channel_open_session()
            .await
            .map_err(|_| self.broke())?;
        let cmd = format!("scp -t -- {}", shell_quote(remote));
        ch.exec(true, cmd.as_bytes())
            .await
            .map_err(|_| self.broke())?;
        let mut pending: Vec<u8> = Vec::new();
        // the sink is ready
        self.scp_ack(&mut ch, &mut pending, out).await?;
        let header = format!("C{:04o} {} {name}\n", mode & 0o7777, data.len());
        ch.data(header.as_bytes()).await.map_err(|_| self.broke())?;
        self.scp_ack(&mut ch, &mut pending, out).await?;
        ch.data(data).await.map_err(|_| self.broke())?;
        ch.data(&[0u8][..]).await.map_err(|_| self.broke())?;
        self.scp_ack(&mut ch, &mut pending, out).await?;
        ch.eof().await.map_err(|_| self.broke())?;
        out.code = 0;
        while let Some(msg) = ch.wait().await {
            match msg {
                ChannelMsg::ExtendedData { data, ext: 1 } => {
                    let room = STDERR_CAP.saturating_sub(out.stderr.len());
                    out.stderr
                        .extend_from_slice(data.get(..room.min(data.len())).unwrap_or_default());
                }
                ChannelMsg::ExitStatus { exit_status } => {
                    out.code = i32::try_from(exit_status).unwrap_or(EXIT_SSH);
                }
                ChannelMsg::ExitSignal { .. } => out.code = EXIT_SSH,
                ChannelMsg::Close => break,
                _ => {}
            }
        }
        Ok(())
    }

    /// One answer of the scp sink: `\0`, or `\1`/`\2` and a message line.
    async fn scp_ack(
        &self,
        ch: &mut russh::Channel<client::Msg>,
        pending: &mut Vec<u8>,
        out: &mut Output,
    ) -> Result<(), Failure> {
        loop {
            match pending.first() {
                Some(0) => {
                    pending.remove(0);
                    return Ok(());
                }
                Some(1 | 2) => {
                    if let Some(end) = pending.iter().position(|&b| b == b'\n') {
                        let line = clean(pending.get(1..end).unwrap_or_default());
                        return Err(Failure {
                            code: 1,
                            message: String::from_utf8_lossy(&line).into_owned(),
                        });
                    }
                }
                Some(_) => {
                    return Err(Failure {
                        code: 1,
                        message: "scp: protocol error: unexpected answer from the node".to_owned(),
                    });
                }
                None => {}
            }
            if pending.len() > 4096 {
                return Err(Failure {
                    code: 1,
                    message: "scp: protocol error: answer too long".to_owned(),
                });
            }
            match ch.wait().await {
                Some(ChannelMsg::Data { data }) => pending.extend_from_slice(&data),
                Some(ChannelMsg::ExtendedData { data, ext: 1 }) => {
                    let room = STDERR_CAP.saturating_sub(out.stderr.len());
                    out.stderr
                        .extend_from_slice(data.get(..room.min(data.len())).unwrap_or_default());
                }
                Some(ChannelMsg::ExitStatus { exit_status }) => {
                    // the sink gave up without an answer (no scp on the node)
                    return Err(Failure {
                        code: i32::try_from(exit_status).unwrap_or(EXIT_SSH),
                        message: String::new(),
                    });
                }
                Some(ChannelMsg::Close) | None => return Err(self.broke()),
                Some(_) => {}
            }
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let h = &self.handle;
        let _ = self.rt.block_on(async {
            tokio::time::timeout(
                Duration::from_secs(2),
                h.disconnect(russh::Disconnect::ByApplication, "", "en"),
            )
            .await
        });
    }
}

/// The key, or the warning OpenSSH prints before it goes on without one.
fn load_key(path: &Path) -> Result<russh::keys::PrivateKey, String> {
    if !path.is_file() {
        return Err(format!(
            "Warning: Identity file {} not accessible: No such file or directory.",
            path.display()
        ));
    }
    russh::keys::load_secret_key(path, None)
        .map_err(|_| format!("Load key \"{}\": invalid format", path.display()))
}

async fn login(
    handle: &mut client::Handle<Checker>,
    dest: &Dest,
    auth: &Auth,
    key: Option<Result<russh::keys::PrivateKey, String>>,
) -> Result<(), Failure> {
    let broke = |_| Failure {
        code: EXIT_SSH,
        message: format!("Connection closed by {} port {}", dest.host, dest.port),
    };
    let denied = |methods: &[MethodKind]| {
        let names: Vec<&str> = methods.iter().map(<&str>::from).collect();
        Failure {
            code: EXIT_SSH,
            message: format!(
                "{}@{}: Permission denied ({}).",
                dest.user,
                dest.host,
                names.join(",")
            ),
        }
    };
    match (auth, key) {
        (Auth::Key(_), Some(Err(warning))) => {
            // no key to offer: what the server would have taken instead
            let methods = match handle.authenticate_none(&dest.user).await.map_err(broke)? {
                client::AuthResult::Success => return Ok(()),
                client::AuthResult::Failure {
                    remaining_methods, ..
                } => remaining_methods,
            };
            let mut f = denied(&methods);
            f.message = format!("{warning}\n{}", f.message);
            Err(f)
        }
        (Auth::Key(_), Some(Ok(key))) => {
            let hash = if key.algorithm().is_rsa() {
                handle
                    .best_supported_rsa_hash()
                    .await
                    .map_err(broke)?
                    .flatten()
                    .or(Some(HashAlg::Sha512))
            } else {
                None
            };
            let r = handle
                .authenticate_publickey(&dest.user, PrivateKeyWithHashAlg::new(Arc::new(key), hash))
                .await
                .map_err(broke)?;
            match r {
                client::AuthResult::Success => Ok(()),
                client::AuthResult::Failure {
                    remaining_methods, ..
                } => Err(denied(&remaining_methods)),
            }
        }
        (Auth::Password(pass), _) => {
            let r = handle
                .authenticate_password(&dest.user, pass.as_str())
                .await
                .map_err(broke)?;
            let remaining = match r {
                client::AuthResult::Success => return Ok(()),
                client::AuthResult::Failure {
                    remaining_methods, ..
                } => remaining_methods,
            };
            if !remaining.contains(&MethodKind::KeyboardInteractive) {
                return Err(denied(&remaining));
            }
            // one round, every prompt answered with the password (sshpass)
            let mut step = handle
                .authenticate_keyboard_interactive_start(&dest.user, None::<String>)
                .await
                .map_err(broke)?;
            for _ in 0..3 {
                match step {
                    client::KeyboardInteractiveAuthResponse::Success => return Ok(()),
                    client::KeyboardInteractiveAuthResponse::Failure {
                        remaining_methods, ..
                    } => return Err(denied(&remaining_methods)),
                    client::KeyboardInteractiveAuthResponse::InfoRequest { prompts, .. } => {
                        // `respond` takes `Vec<String>` by value (russh's own API, not
                        // ours to change) and moves it onto an internal channel to the
                        // connection task, which serializes it into the wire packet; we
                        // never get the buffer back, so there is no point in this
                        // process where we could zero it ourselves. The exposure this
                        // leaves is the time until russh drops its own copy — reviewed,
                        // accepted, and already as short as this API allows.
                        let answers = prompts.iter().map(|_| pass.to_string()).collect();
                        step = handle
                            .authenticate_keyboard_interactive_respond(answers)
                            .await
                            .map_err(broke)?;
                    }
                }
            }
            Err(denied(&remaining))
        }
        (Auth::Key(_), None) => Err(denied(&[MethodKind::PublicKey])),
    }
}

/// Append a first pin, as OpenSSH writes it with `HashKnownHosts=no`. The
/// file is made (0600) if it is missing.
pub fn append_pin(file: &Path, pattern: &str, ktype: &str, key: &str) -> std::io::Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    if let Some(dir) = file.parent() {
        std::fs::create_dir_all(dir)?;
    }
    // a file that does not end in a newline gets one first
    let needs_nl = std::fs::read(file)
        .ok()
        .is_some_and(|b| b.last().is_some_and(|&c| c != b'\n'));
    let mut f = std::fs::OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .open(file)?;
    let mut line = String::new();
    if needs_nl {
        line.push('\n');
    }
    let _ = writeln!(line, "{pattern} {ktype} {key}");
    f.write_all(line.as_bytes())
}

/// Quote for the remote shell (what `ssh_q`/`printf %q` is used for).
pub fn shell_quote(s: &str) -> String {
    if !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"@%+=:,./_-".contains(&b))
    {
        return s.to_owned();
    }
    format!("'{}'", s.replace('\'', "'\\''"))
}

// ── key scan ────────────────────────────────────────────────────────────────

/// `ssh-keyscan -T <timeout> -p <port> <host>`: every host key the host
/// offers (one handshake per key type), as `(type, base64)` pairs, sorted and
/// unique. Empty if none could be read.
pub fn scan(host: &str, port: u16, timeout: Duration) -> Vec<(String, String)> {
    let Ok(rt) = runtime() else {
        return Vec::new();
    };
    let dest = Dest {
        host: host.to_owned(),
        port,
        user: String::new(),
    };
    let opts = Options {
        known_hosts: PathBuf::new(),
        host_keys: HostKeys::Strict,
        connect_timeout: timeout,
        command_timeout: timeout,
        max_output: 0,
    };
    let groups: [&[Algorithm]; 3] = [
        &[Algorithm::Ed25519],
        &[
            Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP256,
            },
            Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP384,
            },
            Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP521,
            },
        ],
        &[
            Algorithm::Rsa {
                hash: Some(HashAlg::Sha512),
            },
            Algorithm::Rsa {
                hash: Some(HashAlg::Sha256),
            },
        ],
    ];
    let mut keys = Vec::new();
    for group in groups {
        let (r, verdict) = rt.block_on(handshake(&dest, &opts, None, group.to_vec()));
        drop(r);
        if let Some(Verdict::Seen { ktype, key }) = verdict {
            keys.push((ktype, key));
        }
    }
    keys.sort_by(|a, b| format!("{} {}", a.0, a.1).cmp(&format!("{} {}", b.0, b.1)));
    keys.dedup();
    keys
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cleaning_matches_ssh_clean() {
        assert_eq!(clean(b"a\tb\nc\x1b[31md\x07\x7f\r\n"), b"a\tb\nc[31md\n");
        assert_eq!(clean("x\u{85}y\u{9b}z é".as_bytes()), "xyz é".as_bytes());
        let long = vec![b'a'; 5000];
        assert_eq!(clean(&long).len(), 4096);
        let mut two = long.clone();
        two.push(b'\n');
        two.extend_from_slice(b"ok");
        assert_eq!(clean(&two).len(), 4096 + 3);
    }

    #[test]
    fn quoting() {
        assert_eq!(
            shell_quote("/etc/certs/web.crt.tmp"),
            "/etc/certs/web.crt.tmp"
        );
        assert_eq!(shell_quote("a b"), "'a b'");
        assert_eq!(shell_quote("it's"), "'it'\\''s'");
        assert_eq!(shell_quote(""), "''");
    }

    #[test]
    fn pinned_types_go_first() {
        let p = preferred_for(&[("ssh-rsa".into(), "x".into())]);
        assert!(matches!(p.first(), Some(Algorithm::Rsa { .. })));
        let p = preferred_for(&[]);
        assert_eq!(p.first(), Some(&Algorithm::Ed25519));
        assert!(!p.contains(&Algorithm::Rsa { hash: None }));
    }

    #[test]
    fn pins_are_appended_like_openssh() {
        let dir = std::env::temp_dir().join(format!("ca-ssh-pin-{}", std::process::id()));
        let f = dir.join("known_hosts");
        let _ = std::fs::remove_dir_all(&dir);
        append_pin(&f, "[10.0.0.5]:2222", "ssh-ed25519", "AAAA").unwrap();
        std::fs::write(&f, b"[10.0.0.5]:2222 ssh-ed25519 AAAA").unwrap();
        append_pin(&f, "10.0.0.5", "ssh-ed25519", "BBBB").unwrap();
        assert_eq!(
            std::fs::read_to_string(&f).unwrap(),
            "[10.0.0.5]:2222 ssh-ed25519 AAAA\n10.0.0.5 ssh-ed25519 BBBB\n"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
