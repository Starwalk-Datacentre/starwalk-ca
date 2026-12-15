//! The real SSH client against a server it must not trust: an in-process `russh` server that
//! floods, hangs, sends terminal escape sequences and presents the wrong host key. What `ca`
//! may never do (hang, run out of memory, print what a node chooses to print, trust a key that is
//! not pinned) is checked here on the code that talks to nodes, not on a stand-in.

// A test: when something it needs is missing it should stop at once and say so.
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use ca_ssh::client::{Auth, Dest, EXIT_SSH, EXIT_TIMEOUT, HostKeys, Options, Session};
use ca_ssh::{keygen, known_hosts};
use russh::keys::PrivateKey;
use russh::server::{self, Msg, Server as _, VerifiedPublicKey};
use russh::{Channel, ChannelId};

// ── the hostile server ──────────────────────────────────────────────────────

struct Factory;

impl server::Server for Factory {
    type Handler = Conn;
    fn new_client(&mut self, _: Option<SocketAddr>) -> Conn {
        Conn::default()
    }
}

#[derive(Default)]
struct Conn {
    stdin: Vec<u8>,
    echo: bool,
}

impl server::Handler for Conn {
    type Error = russh::Error;

    async fn auth_publickey(
        &mut self,
        _user: &str,
        _key: VerifiedPublicKey<'_>,
    ) -> Result<server::Auth, Self::Error> {
        Ok(server::Auth::Accept)
    }

    async fn channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        reply: server::ChannelOpenHandle,
        _session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }

    async fn data(
        &mut self,
        _channel: ChannelId,
        data: &[u8],
        _session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        self.stdin.extend_from_slice(data);
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        let cmd = String::from_utf8_lossy(data).into_owned();
        if cmd == "echo" {
            self.echo = true; // answered when the client has sent all of its input
        } else {
            tokio::spawn(answer(session.handle(), channel, cmd, Vec::new()));
        }
        Ok(())
    }

    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        if self.echo {
            let input = std::mem::take(&mut self.stdin);
            tokio::spawn(answer(session.handle(), channel, "echo".into(), input));
        }
        Ok(())
    }
}

/// What the server does for each command the test sends.
async fn answer(h: server::Handle, ch: ChannelId, cmd: String, stdin: Vec<u8>) {
    let chunk = vec![b'A'; 64 * 1024];
    match cmd.as_str() {
        // five megabytes, far more than a reply is allowed to be
        "flood" => {
            for _ in 0..80 {
                if h.data(ch, chunk.clone()).await.is_err() {
                    return;
                }
            }
            let _ = h.exit_status_request(ch, 0).await;
        }
        // one three-megabyte line, then a failure
        "longline" => {
            for _ in 0..48 {
                if h.data(ch, chunk.clone()).await.is_err() {
                    return;
                }
            }
            let _ = h.exit_status_request(ch, 255).await;
        }
        // part of an answer, and then never the rest
        "hang" => {
            let _ = h.data(ch, b"partial\n".to_vec()).await;
            tokio::time::sleep(Duration::from_secs(3600)).await;
            return;
        }
        // a node that tries to write to the operator's terminal
        "escapes" => {
            let out = b"ok\x1b]52;c;ZXZpbA==\x07\x1b[2Jfine\r\n\xc2\x9b2J\n".to_vec();
            let _ = h.data(ch, out).await;
            let _ = h.extended_data(ch, 1, b"\x1b[31mbad\n".to_vec()).await;
            let _ = h.exit_status_request(ch, 3).await;
        }
        "echo" => {
            let mut out = stdin;
            out.extend_from_slice("\ttab — ✓ é\n".as_bytes());
            let _ = h.data(ch, out).await;
            let _ = h.exit_status_request(ch, 0).await;
        }
        _ => {
            let _ = h.exit_status_request(ch, 0).await;
        }
    }
    let _ = h.eof(ch).await;
    let _ = h.close(ch).await;
}

/// Start the server with this host key on 127.0.0.1 and a free port; it lives until the test
/// process ends.
fn serve(host_key_openssh: &str) -> u16 {
    let key = PrivateKey::from_openssh(host_key_openssh).expect("a host key");
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime");
        rt.block_on(async move {
            let socket = tokio::net::TcpListener::bind(("127.0.0.1", 0))
                .await
                .expect("a port");
            let port = socket.local_addr().expect("an address").port();
            let config = server::Config {
                keys: vec![key],
                auth_rejection_time: Duration::from_millis(0),
                auth_rejection_time_initial: Some(Duration::from_millis(0)),
                ..Default::default()
            };
            let mut factory = Factory;
            let running = factory.run_on_socket(std::sync::Arc::new(config), &socket);
            tx.send(port).ok();
            let _ = running.await;
        });
    });
    rx.recv_timeout(Duration::from_secs(10))
        .expect("the server started")
}

// ── the client side of each test ────────────────────────────────────────────

struct Rig {
    dir: PathBuf,
    port: u16,
    host_public: String,
    login_key: PathBuf,
    known_hosts: PathBuf,
}

impl Rig {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("ca-ssh-hostile-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("a directory");
        let host = keygen::ed25519("host").expect("a host key");
        let port = serve(&host.private_openssh);
        let login = keygen::ed25519("ca").expect("a login key");
        let login_key = dir.join("login");
        std::fs::write(&login_key, login.private_openssh.as_bytes()).expect("writes");
        Self {
            known_hosts: dir.join("known_hosts"),
            dir,
            port,
            host_public: host.public_line,
            login_key,
        }
    }

    fn dest(&self) -> Dest {
        Dest {
            host: "127.0.0.1".into(),
            port: self.port,
            user: "cert".into(),
        }
    }

    fn pattern(&self) -> String {
        known_hosts::host_pattern("127.0.0.1", &self.port.to_string())
    }

    /// The server's own key, pinned, as `ca node pin` leaves it.
    fn pin_server(&self) {
        let mut parts = self.host_public.split(' ');
        let (ktype, key) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
        std::fs::write(
            &self.known_hosts,
            format!("{} {ktype} {key}\n", self.pattern()),
        )
        .expect("writes");
    }

    fn options(&self, host_keys: HostKeys) -> Options {
        Options {
            known_hosts: self.known_hosts.clone(),
            host_keys,
            connect_timeout: Duration::from_secs(10),
            command_timeout: Duration::from_secs(30),
            max_output: 1_048_576,
        }
    }

    fn connect(&self, opts: &Options) -> Result<Session, ca_ssh::client::Failure> {
        Session::connect(&self.dest(), &Auth::Key(self.login_key.clone()), opts)
    }

    /// A pinned, logged-in session.
    fn session(&self, tune: impl FnOnce(&mut Options)) -> Session {
        self.pin_server();
        let mut o = self.options(HostKeys::Strict);
        tune(&mut o);
        self.connect(&o).expect("connects to the pinned server")
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn file_text(p: &Path) -> String {
    std::fs::read_to_string(p).unwrap_or_default()
}

// ── what a node cannot do to us ─────────────────────────────────────────────

#[test]
fn terminal_escape_sequences_from_a_node_are_removed_and_the_exit_code_is_kept() {
    let rig = Rig::new("escapes");
    let out = rig.session(|_| {}).exec("escapes", b"");
    assert_eq!(out.code, 3);
    assert_eq!(out.stdout, b"ok]52;c;ZXZpbA==[2Jfine\n2J\n");
    assert_eq!(out.stderr, b"[31mbad\n");
}

#[test]
fn stdin_tabs_and_non_ascii_text_pass_through_unchanged() {
    let rig = Rig::new("echo");
    let out = rig.session(|_| {}).exec("echo", b"payload\n");
    assert_eq!(out.code, 0);
    assert_eq!(out.stdout, "payload\n\ttab — ✓ é\n".as_bytes());
}

#[test]
fn a_node_that_never_finishes_answering_is_dropped() {
    let rig = Rig::new("hang");
    let session = rig.session(|o| o.command_timeout = Duration::from_secs(1));
    let started = Instant::now();
    let out = session.exec("hang", b"");
    assert_eq!(out.code, EXIT_TIMEOUT);
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("no complete answer within 1s"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        started.elapsed() < Duration::from_secs(20),
        "{:?}",
        started.elapsed()
    );
}

#[test]
fn a_node_that_floods_the_connection_is_cut_off() {
    let rig = Rig::new("flood");
    let out = rig.session(|o| o.max_output = 1000).exec("flood", b"");
    assert_eq!(out.stdout.len(), 1000, "only what was allowed is kept");
    assert_eq!(out.code, 0);
}

#[test]
fn one_enormous_line_is_cut_and_the_failure_is_still_reported() {
    let rig = Rig::new("longline");
    let out = rig.session(|_| {}).exec("longline", b"");
    assert_eq!(out.code, 255);
    assert_eq!(out.stdout.len(), 4096, "a line is cut at 4096 bytes");
}

// ── whom we talk to ─────────────────────────────────────────────────────────

#[test]
fn an_unpinned_host_is_refused_when_checking_is_strict() {
    let rig = Rig::new("strict");
    let e = rig
        .connect(&rig.options(HostKeys::Strict))
        .expect_err("not pinned");
    assert_eq!(e.code, EXIT_SSH);
    assert!(
        e.message.contains("Host key verification failed"),
        "{}",
        e.message
    );
    assert_eq!(file_text(&rig.known_hosts), "", "nothing was pinned");
}

#[test]
fn a_changed_host_key_is_refused_and_the_pin_is_left_alone() {
    let rig = Rig::new("changed");
    let other = keygen::ed25519("someone else").expect("a key");
    let mut parts = other.public_line.split(' ');
    let line = format!(
        "{} {} {}\n",
        rig.pattern(),
        parts.next().unwrap_or(""),
        parts.next().unwrap_or("")
    );
    std::fs::write(&rig.known_hosts, &line).expect("writes");
    for mode in [HostKeys::Strict, HostKeys::AcceptNew] {
        let e = rig
            .connect(&rig.options(mode))
            .expect_err("a different key is presented");
        assert_eq!(e.code, EXIT_SSH);
        assert!(
            e.message.contains("REMOTE HOST IDENTIFICATION HAS CHANGED"),
            "{mode:?}: {}",
            e.message
        );
        assert_eq!(
            file_text(&rig.known_hosts),
            line,
            "{mode:?}: the pin was replaced"
        );
    }
}

#[test]
fn a_first_contact_pins_the_key_when_asked_to_and_then_only_that_key_is_trusted() {
    let rig = Rig::new("accept-new");
    rig.connect(&rig.options(HostKeys::AcceptNew))
        .expect("first contact");
    let pinned = file_text(&rig.known_hosts);
    let mut parts = rig.host_public.split(' ');
    let (ktype, key) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    assert!(pinned.starts_with(&rig.pattern()), "{pinned}");
    assert!(pinned.contains(ktype) && pinned.contains(key), "{pinned}");
    // and the pinned key is what strict checking accepts from then on
    rig.connect(&rig.options(HostKeys::Strict))
        .expect("pinned now");
    assert_eq!(
        file_text(&rig.known_hosts),
        pinned,
        "a second contact changes nothing"
    );
}
