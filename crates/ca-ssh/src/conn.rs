//! What the rest of `ca` talks to: a connection to a node or the HA peer.
//!
//! It is a real [`Session`] — except in a build with the `test-backend`
//! feature, where `CA_SSH_TEST_BACKEND=<program>` replaces every connection
//! with that program, called the way lib/ssh.sh calls `ssh`
//! (`<program> -i <key> -p <port> <user>@<host> <command>`; `scp` next to it
//! for uploads). That is how the 1.2.x test suites, whose fake `ssh` runs the
//! agent locally, drive the Rust `ca`. Release builds have no such switch.

use std::time::Duration;

use crate::client::{Auth, Dest, Failure, Options, Output, Session};

/// `ssh_scan`: every host key a host offers, as sorted, unique `(type,
/// base64)` pairs (see [`crate::client::scan`]). With the test backend, the
/// `ssh-keyscan` next to the fake ssh answers instead.
pub fn scan(host: &str, port: u16, timeout: Duration) -> Vec<(String, String)> {
    #[cfg(feature = "test-backend")]
    if let Some(program) = std::env::var_os("CA_SSH_TEST_BACKEND").filter(|p| !p.is_empty()) {
        return fake::scan(
            &std::path::PathBuf::from(program).with_file_name("ssh-keyscan"),
            host,
            port,
            timeout,
        );
    }
    crate::client::scan(host, port, timeout)
}

/// An open connection.
#[derive(Debug)]
pub enum Conn {
    Real(Box<Session>),
    #[cfg(feature = "test-backend")]
    Fake(fake::Fake),
}

impl Conn {
    /// Connect and log in (or, with the test backend, prepare to run the program).
    pub fn open(dest: &Dest, auth: &Auth, opts: &Options) -> Result<Self, Failure> {
        #[cfg(feature = "test-backend")]
        if let Some(program) = std::env::var_os("CA_SSH_TEST_BACKEND").filter(|p| !p.is_empty()) {
            return Ok(Self::Fake(fake::Fake::new(
                program.into(),
                dest,
                auth,
                opts,
            )));
        }
        Session::connect(dest, auth, opts).map(|s| Self::Real(Box::new(s)))
    }

    /// Run a command with `stdin` (see [`Session::exec`]).
    pub fn exec(&self, command: &str, stdin: &[u8]) -> Output {
        match self {
            Self::Real(s) => s.exec(command, stdin),
            #[cfg(feature = "test-backend")]
            Self::Fake(f) => f.exec(command, stdin),
        }
    }

    /// Upload a file (see [`Session::scp_put`]).
    pub fn scp_put(&self, data: &[u8], mode: u32, remote: &str) -> Output {
        match self {
            Self::Real(s) => s.scp_put(data, mode, remote),
            #[cfg(feature = "test-backend")]
            Self::Fake(f) => f.scp_put(data, mode, remote),
        }
    }
}

#[cfg(feature = "test-backend")]
mod fake {
    use std::io::{Read as _, Write as _};
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::PathBuf;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    use crate::client::{Auth, Dest, EXIT_TIMEOUT, Options, Output, clean};

    #[derive(Debug)]
    pub struct Fake {
        program: PathBuf,
        key: String,
        dest: Dest,
        opts: Options,
    }

    impl Fake {
        pub fn new(program: PathBuf, dest: &Dest, auth: &Auth, opts: &Options) -> Self {
            let key = match auth {
                Auth::Key(p) => p.display().to_string(),
                Auth::Password(_) => String::new(),
            };
            Self {
                program,
                key,
                dest: dest.clone(),
                opts: opts.clone(),
            }
        }

        fn target(&self) -> String {
            format!("{}@{}", self.dest.user, self.dest.host)
        }

        pub fn exec(&self, command: &str, stdin: &[u8]) -> Output {
            let mut c = Command::new(&self.program);
            if !self.key.is_empty() {
                c.args(["-i", &self.key]);
            }
            c.args(["-p", &self.dest.port.to_string(), &self.target(), command]);
            self.run(c, stdin)
        }

        pub fn scp_put(&self, data: &[u8], mode: u32, remote: &str) -> Output {
            let scp = self.program.with_file_name("scp");
            let Ok(dir) = tempdir() else {
                return Output {
                    code: 1,
                    stderr: b"scp: cannot make a temporary file\n".to_vec(),
                    ..Output::default()
                };
            };
            let local = dir.join(remote.rsplit('/').next().unwrap_or("upload"));
            let wrote = std::fs::write(&local, data).and_then(|()| {
                std::fs::set_permissions(&local, std::fs::Permissions::from_mode(mode & 0o7777))
            });
            let out = if wrote.is_ok() {
                let mut c = Command::new(scp);
                c.args(["-q", "-i", &self.key, "-P", &self.dest.port.to_string()])
                    .arg(&local)
                    .arg(format!("{}:{remote}", self.target()));
                self.run(c, b"")
            } else {
                Output {
                    code: 1,
                    stderr: b"scp: cannot write the temporary file\n".to_vec(),
                    ..Output::default()
                }
            };
            let _ = std::fs::remove_dir_all(&dir);
            out
        }

        /// Run with _ssh_guard's limits: the command timeout, output caps, cleaning.
        fn run(&self, mut c: Command, stdin: &[u8]) -> Output {
            c.stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            let Ok(mut child) = c.spawn() else {
                return Output {
                    code: 127,
                    stderr: format!("{}: not found\n", self.program.display()).into_bytes(),
                    ..Output::default()
                };
            };
            let input = stdin.to_vec();
            let feeder = child.stdin.take().map(|mut w| {
                std::thread::spawn(move || {
                    let _ = w.write_all(&input);
                })
            });
            let max = self.opts.max_output;
            let reader = |r: Option<Box<dyn std::io::Read + Send>>, cap: usize| {
                std::thread::spawn(move || {
                    let mut buf = Vec::new();
                    if let Some(mut r) = r {
                        let mut chunk = [0u8; 8192];
                        while let Ok(n) = r.read(&mut chunk) {
                            if n == 0 {
                                break;
                            }
                            let room = cap.saturating_sub(buf.len());
                            buf.extend_from_slice(chunk.get(..n.min(room)).unwrap_or_default());
                        }
                    }
                    buf
                })
            };
            let out_t = reader(
                child
                    .stdout
                    .take()
                    .map(|s| Box::new(s) as Box<dyn std::io::Read + Send>),
                max,
            );
            let err_t = reader(
                child
                    .stderr
                    .take()
                    .map(|s| Box::new(s) as Box<dyn std::io::Read + Send>),
                65_536,
            );
            let deadline = Instant::now() + self.opts.command_timeout;
            let mut timed_out = false;
            let code = loop {
                match child.try_wait() {
                    Ok(Some(st)) => break st.code().unwrap_or(255),
                    Ok(None) if Instant::now() >= deadline => {
                        let _ = child.kill();
                        let _ = child.wait();
                        timed_out = true;
                        break EXIT_TIMEOUT;
                    }
                    Ok(None) => std::thread::sleep(Duration::from_millis(5)),
                    Err(_) => break 255,
                }
            };
            if let Some(f) = feeder {
                let _ = f.join();
            }
            let stdout = out_t.join().unwrap_or_default();
            let mut stderr = clean(&err_t.join().unwrap_or_default());
            if timed_out {
                stderr.extend_from_slice(
                    format!(
                        "no complete answer within {}s — gave up\n",
                        self.opts.command_timeout.as_secs()
                    )
                    .as_bytes(),
                );
            }
            Output {
                stdout: clean(&stdout),
                stderr,
                code,
            }
        }
    }

    /// `ssh-keyscan -T <s> -p <port> <host>`, read as lib/ssh.sh reads it.
    pub(super) fn scan(
        program: &std::path::Path,
        host: &str,
        port: u16,
        timeout: Duration,
    ) -> Vec<(String, String)> {
        let out = Command::new(program)
            .args([
                "-T",
                &timeout.as_secs().to_string(),
                "-p",
                &port.to_string(),
                host,
            ])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output();
        let text = out
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
            .unwrap_or_default();
        let mut keys: Vec<(String, String)> = text
            .lines()
            .filter(|l| !l.starts_with('#'))
            .filter_map(|l| {
                let f: Vec<&str> = l.split_whitespace().collect();
                Some((f.get(1)?.to_string(), f.get(2)?.to_string()))
            })
            .collect();
        keys.sort_by(|a, b| format!("{} {}", a.0, a.1).cmp(&format!("{} {}", b.0, b.1)));
        keys.dedup();
        keys
    }

    fn tempdir() -> std::io::Result<PathBuf> {
        let base = std::env::temp_dir();
        for n in 0..100u32 {
            let p = base.join(format!("ca-ssh-fake.{}.{n}", std::process::id()));
            if std::fs::create_dir(&p).is_ok() {
                std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700))?;
                return Ok(p);
            }
        }
        Err(std::io::Error::other("no temporary directory"))
    }
}
