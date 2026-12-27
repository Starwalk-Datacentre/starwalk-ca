//! `ca-agent bootstrap` — prepare this host for enrollment: a port of
//! `node/install.sh` (1.2.x), with the same steps, files and messages.
//!
//! Creates the `cert` user and `/etc/certs`, then opens a temporary bootstrap
//! SSH window: port 2222, one random user with a random password, closed by
//! itself after `CA_BOOTSTRAP_TTL` minutes (15). The window is a second sshd with
//! its own config under `/run/ca-bootstrap`; this host's own sshd, its config
//! and its ports are never touched, so enrolling cannot lock anyone out. The
//! control plane then enrolls with
//! `ca node add <name> --ip <ip> --port 2222 --user bootstrap-xxxxxxxx --pass-file <file>`
//! and closes the window itself as soon as enrollment succeeds (it runs the
//! window's `cleanup.sh`, which is why that one stays a small fixed shell
//! script: 1.2.x control planes close 2.0 windows and the other way round).
//!
//! Everything else runs the system's own tools directly (useradd, chpasswd,
//! visudo, setfacl, sshd, the package manager), never through a shell. The
//! password goes to chpasswd on stdin, never in an argument.

use std::io::Write as _;
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use ca_agent::PATH;
use zeroize::Zeroizing;

const CERTS_DIR: &str = "/etc/certs";
const CERT_USER: &str = "cert";
const PORT: u16 = 2222;
const DIR: &str = "/run/ca-bootstrap";
/// The account's login shell, a link to bash: not in `DIR`, which only root may enter.
const SHELL: &str = "/run/ca-bootstrap-shell";
const UNIT: &str = "ca-bootstrap-sshd";
/// What an administrator's own shell has on RHEL, Rocky, Alma and Fedora.
const SELINUX: &str = "unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023";
/// The sudo rule itself, and the link to it that sudo reads.
const RULE: &str = "/run/ca-bootstrap/sudoers";
const SUDOERS: &str = "/etc/sudoers.d/bootstrap-window";

const HELP: &str = "\
Usage: ca-agent bootstrap

Prepare this host for enrollment by a StarWalk CA control plane (run as root):
creates the 'cert' user and /etc/certs, then opens a temporary SSH window on
port 2222 for one random user with a random password. The window is a second
sshd of its own; this host's sshd and its config are not touched. It closes by
itself after 15 minutes (CA_BOOTSTRAP_TTL=<minutes>), or as soon as the control
plane has enrolled the node.
";

/// A step that failed: `✖ <why>` on stderr, exit 1.
struct Stop(String);

fn stop<T>(msg: impl Into<String>) -> Result<T, Stop> {
    Err(Stop(msg.into()))
}

fn say(line: &str) {
    crate::say(&marked(line));
}

fn warn(line: &str) {
    let _ = writeln!(std::io::stderr(), "{}", marked(line));
}

/// Whether the locale is UTF-8 (`LC_ALL`, `LC_CTYPE` or `LANG`, the first one set), as
/// `render::Style` decides it for `ca`.
fn utf8_locale() -> bool {
    let var = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
    let locale = var("LC_ALL")
        .or_else(|| var("LC_CTYPE"))
        .or_else(|| var("LANG"))
        .unwrap_or_default()
        .to_ascii_lowercase();
    locale.contains("utf-8") || locale.contains("utf8")
}

/// The line with its leading tag turned into the mark of docs/output.md: `[*]` → `●`, `[!]` → `▲`,
/// `[✗]` → `✖` (or `*`, `!`, `x` where the locale is not UTF-8). The node has no colour: the
/// output goes to a terminal over ssh or into a log.
fn marked(line: &str) -> String {
    let unicode = utf8_locale();
    for (tag, uni, ascii) in [("[*] ", "●", "*"), ("[!] ", "▲", "!"), ("[✗] ", "✖", "x")] {
        if let Some(rest) = line.strip_prefix(tag) {
            return format!("{} {rest}", if unicode { uni } else { ascii });
        }
    }
    line.to_owned()
}

/// `ca-agent bootstrap [--help]`: the exit code.
pub(crate) fn main(args: &[String]) -> u8 {
    if args.iter().any(|a| a == "--help" || a == "-h") {
        crate::print_raw(HELP);
        return 0;
    }
    if let Some(a) = args.first() {
        warn(&format!("[✗] unknown argument: {a}"));
        return 64;
    }
    match run() {
        Ok(()) => 0,
        Err(Stop(msg)) => {
            warn(&format!("[✗] {msg}"));
            1
        }
    }
}

// ── small tools ─────────────────────────────────────────────────────────────

/// A program on PATH (or one of sbin's usual places), as `command -v`.
fn which(prog: &str) -> Option<PathBuf> {
    PATH.split(':').map(|d| Path::new(d).join(prog)).find(|p| {
        std::fs::metadata(p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
    })
}

fn cmd(prog: &str) -> Command {
    let mut c = Command::new(prog);
    c.env("PATH", PATH).current_dir("/");
    c
}

/// Run with the terminal's output; did it succeed?
fn sh(c: &mut Command) -> bool {
    c.stdin(Stdio::null()).status().is_ok_and(|s| s.success())
}

/// Run quietly; did it succeed?
fn quiet(c: &mut Command) -> bool {
    c.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// `visudo -cf` on the staged rule, its messages naming the file the rule becomes
fn visudo_check(staged: &Path) -> bool {
    let staged = staged.to_string_lossy();
    let Ok(out) = cmd("visudo")
        .args(["-cf", &staged])
        .stdin(Stdio::null())
        .output()
    else {
        return false;
    };
    let named = |b: &[u8]| String::from_utf8_lossy(b).replace(&*staged, SUDOERS);
    let _ = std::io::stdout().write_all(named(&out.stdout).as_bytes());
    let _ = std::io::stderr().write_all(named(&out.stderr).as_bytes());
    out.status.success()
}

fn port_open(port: u16) -> bool {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    TcpStream::connect_timeout(&addr, Duration::from_secs(1)).is_ok()
}

fn random_bytes(n: usize) -> Result<Zeroizing<Vec<u8>>, Stop> {
    let mut b = Zeroizing::new(vec![0u8; n]);
    let mut filled = 0;
    while filled < n {
        let rest = b.get_mut(filled..).unwrap_or_default();
        match rustix::rand::getrandom(rest, rustix::rand::GetRandomFlags::empty()) {
            Ok(k) => filled += k,
            Err(rustix::io::Errno::INTR) => {}
            Err(e) => return stop(format!("no randomness: {e}")),
        }
    }
    Ok(b)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// A file with this content and mode, replacing what was there.
fn write_mode(p: &Path, data: &[u8], mode: u32) -> std::io::Result<()> {
    let _ = std::fs::remove_file(p);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(p)?;
    f.write_all(data)?;
    f.set_permissions(std::fs::Permissions::from_mode(mode))
}

/// uid, gid and home of an account, from /etc/passwd.
fn account(name: &str) -> Option<(u32, u32, String)> {
    let text = std::fs::read_to_string("/etc/passwd").ok()?;
    text.lines().find_map(|l| {
        let f: Vec<&str> = l.split(':').collect();
        (f.first() == Some(&name)).then_some(())?;
        Some((
            f.get(2)?.parse().ok()?,
            f.get(3)?.parse().ok()?,
            (*f.get(5)?).to_owned(),
        ))
    })
}

// ── the distribution ────────────────────────────────────────────────────────

struct Distro {
    id: String,
    install: &'static [&'static str],
    update: &'static [&'static str],
    ssh_service: &'static str,
    ssh_pkg: &'static str,
}

fn detect_distro() -> Result<Distro, Stop> {
    let Ok(text) = std::fs::read_to_string("/etc/os-release") else {
        return stop("/etc/os-release not found");
    };
    let id = text
        .lines()
        .rev()
        .find_map(|l| l.trim().strip_prefix("ID="))
        .map(|v| v.trim_matches(|c| c == '"' || c == '\'').to_owned())
        .unwrap_or_default();
    if id.is_empty() {
        return stop("Could not read ID from /etc/os-release");
    }
    let (install, update, ssh_service, ssh_pkg): (&[&str], &[&str], _, _) = match id.as_str() {
        "ubuntu" | "debian" => (
            &["apt-get", "install", "-y", "-q"],
            &["apt-get", "update", "-qq"],
            "ssh",
            "openssh-server",
        ),
        "centos" | "rhel" | "almalinux" | "rocky" | "amzn" => (
            &["yum", "install", "-y", "-q"],
            &["yum", "makecache", "-q"],
            "sshd",
            "openssh-server",
        ),
        "fedora" => (
            &["dnf", "install", "-y", "-q"],
            &["dnf", "makecache", "-q"],
            "sshd",
            "openssh-server",
        ),
        "alpine" => (
            &["apk", "add", "--no-cache"],
            &["apk", "update"],
            "sshd",
            "openssh",
        ),
        "arch" | "manjaro" => (
            &["pacman", "-S", "--noconfirm", "--needed"],
            &["pacman", "-Sy", "--noconfirm"],
            "sshd",
            "openssh",
        ),
        other => return stop(format!("Unsupported distribution: {other}")),
    };
    say(&format!(
        "[*] Detected OS: {id}  (ssh service: {ssh_service})"
    ));
    Ok(Distro {
        id,
        install,
        update,
        ssh_service,
        ssh_pkg,
    })
}

/// Installs packages, refreshing the package cache first, once (on Arch a bare
/// `pacman -Sy` followed by nothing is a partial upgrade waiting to happen).
struct Packages<'a> {
    d: &'a Distro,
    refreshed: bool,
}

impl Packages<'_> {
    fn install(&mut self, pkg: &str) -> Result<(), Stop> {
        if !self.refreshed {
            say("[*] Refreshing package cache...");
            let (p, a) = self.d.update.split_first().unwrap_or((&"true", &[]));
            if !sh(cmd(p).args(a)) {
                return stop(format!("{} failed", self.d.update.join(" ")));
            }
            self.refreshed = true;
        }
        let (p, a) = self.d.install.split_first().unwrap_or((&"true", &[]));
        if !sh(cmd(p).args(a).arg(pkg)) {
            return stop(format!("installing {pkg} failed ({})", self.d.id));
        }
        Ok(())
    }
}

fn find_sshd() -> Option<PathBuf> {
    which("sshd").or_else(|| {
        ["/usr/sbin/sshd", "/usr/local/sbin/sshd", "/sbin/sshd"]
            .iter()
            .map(PathBuf::from)
            .find(|p| std::fs::metadata(p).is_ok_and(|m| m.permissions().mode() & 0o111 != 0))
    })
}

// ── an older window ─────────────────────────────────────────────────────────

fn is_bootstrap_user(name: &str) -> bool {
    name.strip_prefix("bootstrap-").is_some_and(|h| {
        h.len() == 8
            && h.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

/// `sed -i '/# Bootstrap window - temporary/,/PermitTTY yes/d'`
fn without_old_block(text: &str) -> Option<String> {
    if !text.contains("# Bootstrap window - temporary") {
        return None;
    }
    let mut out = String::new();
    let mut inside = false;
    for line in text.split_inclusive('\n') {
        if inside {
            if line.contains("PermitTTY yes") {
                inside = false;
            }
            continue;
        }
        if line.contains("# Bootstrap window - temporary") {
            inside = !line.contains("PermitTTY yes");
            continue;
        }
        out.push_str(line);
    }
    Some(out)
}

fn cleanup_stale(d: &Distro) {
    say("[*] Cleaning up any prior bootstrap window...");
    // this version's window: its cleanup script stops the sshd, deletes the account and the rule
    let script = Path::new(DIR).join("cleanup.sh");
    if script.is_file() {
        let _ = quiet(cmd("bash").arg(&script));
    }
    let have_systemctl = which("systemctl").is_some();
    if have_systemctl {
        let unit = format!("{UNIT}.service");
        let _ = quiet(cmd("systemctl").args(["stop", &unit]));
        let _ = quiet(cmd("systemctl").args(["reset-failed", &unit]));
        // an older version's window: a timer, and a block in the real sshd_config
        let old = ["bootstrap-cleanup.timer", "bootstrap-cleanup.service"];
        let _ = quiet(cmd("systemctl").arg("stop").args(old));
        let _ = quiet(cmd("systemctl").arg("reset-failed").args(old));
    }
    if let Ok(passwd) = std::fs::read_to_string("/etc/passwd") {
        for name in passwd.lines().filter_map(|l| l.split(':').next()) {
            if is_bootstrap_user(name) {
                let _ = quiet(cmd("userdel").args(["-r", name]));
            }
        }
    }
    let _ = std::fs::remove_file(SUDOERS);
    let _ = std::fs::remove_file(SHELL);

    let conf = Path::new("/etc/ssh/sshd_config");
    let Some(new) = std::fs::read_to_string(conf)
        .ok()
        .and_then(|t| without_old_block(&t))
    else {
        return;
    };
    let mode = std::fs::metadata(conf).map_or(0o644, |m| m.permissions().mode() & 0o7777);
    let tmp = conf.with_extension("ca-bootstrap.tmp");
    if write_mode(&tmp, new.as_bytes(), mode).is_err() || std::fs::rename(&tmp, conf).is_err() {
        let _ = std::fs::remove_file(&tmp);
        warn(
            "[!] could not remove the bootstrap block an older installer left in /etc/ssh/sshd_config",
        );
        return;
    }
    let valid = find_sshd().is_some_and(|s| quiet(cmd(&s.to_string_lossy()).arg("-t")));
    if valid {
        if have_systemctl {
            let _ = quiet(cmd("systemctl").args(["reload", d.ssh_service]));
        }
        say("[*] Removed the bootstrap block an older installer left in /etc/ssh/sshd_config");
    } else {
        warn("[!] sshd_config does not validate after removing the old bootstrap block — check it");
    }
}

/// `ln -sfn <to> <at>`
fn link(to: &str, at: &str) -> std::io::Result<()> {
    match std::fs::remove_file(at) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => std::os::unix::fs::symlink(to, at),
    }
}

// ── the window ──────────────────────────────────────────────────────────────

fn sshd_config(user: &str) -> String {
    let mut c = String::from(
        "# ca node installer: temporary bootstrap sshd — nothing here touches the host's own sshd\n",
    );
    c.push_str(&format!("Port {PORT}\n"));
    for hk in host_keys("_key") {
        c.push_str(&format!("HostKey {}\n", hk.display()));
    }
    c.push_str(&format!("PidFile {DIR}/sshd.pid\n"));
    c.push_str(&format!("AllowUsers {user}\n"));
    c.push_str(
        "PasswordAuthentication yes\nPubkeyAuthentication no\nKbdInteractiveAuthentication no\n\
         PermitRootLogin no\nAuthorizedKeysFile none\nAllowTcpForwarding no\nX11Forwarding no\n\
         MaxAuthTries 3\nLoginGraceTime 30\n",
    );
    c
}

/// `/etc/ssh/ssh_host_*<suffix>`, sorted.
fn host_keys(suffix: &str) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir("/etc/ssh")
        .map(|rd| {
            rd.flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.starts_with("ssh_host_") && n.ends_with(suffix))
                })
                .filter(|p| p.is_file())
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v
}

/// The window's cleanup: the same script 1.2.x writes, so either version's
/// control plane closes either version's window.
fn cleanup_script(user: &str) -> String {
    format!(
        r#"#!/bin/bash
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
user="{user}"
dir=/run/ca-bootstrap
[[ "${{1:-}}" == --delay ]] && sleep "${{2:-2}}"
rm -f /etc/sudoers.d/bootstrap-window
if [[ -d /run/systemd/system ]] && systemctl is-active --quiet ca-bootstrap-sshd.service 2>/dev/null; then
  systemctl stop ca-bootstrap-sshd.service 2>/dev/null
elif [[ -s "$dir/sshd.pid" ]]; then
  kill "$(cat "$dir/sshd.pid")" 2>/dev/null
fi
pkill -u "$user" 2>/dev/null
userdel -r "$user" 2>/dev/null
rm -rf "$dir" /run/ca-bootstrap-shell
exit 0
"#
    )
}

/// `printf %q` for the few paths that go into run.sh (they are made of safe
/// characters; anything else is quoted).
fn shell_quote(s: &str) -> String {
    if !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/._-+:,=@%".contains(&b))
    {
        s.to_owned()
    } else {
        format!("'{}'", s.replace('\'', r"'\''"))
    }
}

fn run_cleanup() {
    let _ = quiet(cmd("bash").arg(Path::new(DIR).join("cleanup.sh")));
}

/// What `systemd-run` gets for the window's sshd; `node/install.sh` passes the same.
fn window_unit(selinux: bool, ttl: u64, sshd: &str, cfg: &str) -> Vec<String> {
    let mut args = vec![
        "--quiet".into(),
        "--collect".into(),
        format!("--unit={UNIT}"),
        "--description=CA node bootstrap sshd (temporary)".into(),
        "-p".into(),
        format!("RuntimeMaxSec={}", ttl.saturating_mul(60)),
        "-p".into(),
        format!("ExecStopPost=-/bin/bash {DIR}/cleanup.sh"),
    ];
    if selinux {
        // Started by systemd, an sshd gets the SELinux domain of the host's own one, which may use
        // neither this port nor settings in /run. Through bash it runs as if an administrator had
        // started it.
        let run = format!("exec {} -D -e -f {}", shell_quote(sshd), shell_quote(cfg));
        args.extend(["-p".into(), format!("SELinuxContext={SELINUX}")]);
        args.extend(["/bin/bash".into(), "-c".into(), run]);
    } else {
        args.extend([sshd, "-D", "-e", "-f", cfg].map(String::from));
    }
    args
}

/// Why the window's sshd ended, from the journal.
fn window_log(since: i64) {
    let Ok(out) = cmd("journalctl")
        .args(["-q", "--no-pager", "-o", "cat", "-u"])
        .arg(format!("{UNIT}.service"))
        .arg(format!("--since=@{since}"))
        .stdin(Stdio::null())
        .output()
    else {
        return;
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let userdel = ["delete user ", "removed group ", "removed shadow group "];
    let lines: Vec<&str> = text
        .lines()
        .filter(|l| !userdel.iter().any(|u| l.starts_with(u)))
        .collect();
    for line in lines.iter().skip(lines.len().saturating_sub(5)) {
        let _ = writeln!(std::io::stderr(), "    {line}");
    }
}

fn open_window(user: &str, ttl: u64) -> Result<(), Stop> {
    let Some(sshd) = find_sshd() else {
        return stop("sshd not found");
    };
    if port_open(PORT) {
        return stop(format!(
            "Port {PORT} is already in use on this host — nothing was changed."
        ));
    }
    let dir = Path::new(DIR);
    let _ = std::fs::create_dir_all(dir);
    let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    // privilege separation directories (Debian, RHEL)
    let _ = std::fs::create_dir_all("/run/sshd");
    let _ = std::fs::create_dir_all("/var/empty/sshd");

    let cfg = dir.join("sshd_config");
    let written = write_mode(&cfg, sshd_config(user).as_bytes(), 0o644).and_then(|()| {
        write_mode(
            &dir.join("cleanup.sh"),
            cleanup_script(user).as_bytes(),
            0o700,
        )
    });
    if let Err(e) = written {
        run_cleanup();
        return stop(format!("cannot write {DIR}: {e}"));
    }
    let sshd_s = sshd.to_string_lossy().into_owned();
    let cfg_s = cfg.to_string_lossy().into_owned();
    if !sh(cmd(&sshd_s).args(["-t", "-f", &cfg_s])) {
        warn(
            "[✗] The bootstrap sshd config does not validate — nothing was changed on this host's sshd.",
        );
        run_cleanup();
        return stop("bootstrap window not opened");
    }

    let since = ca_core::time::now();
    let systemd = Path::new("/run/systemd/system").is_dir() && which("systemd-run").is_some();
    let started = if systemd {
        let selinux = Path::new("/sys/fs/selinux/enforce").exists();
        sh(cmd("systemd-run").args(window_unit(selinux, ttl, &sshd_s, &cfg_s)))
    } else {
        // no systemd (a container, Alpine/OpenRC): a detached sshd with a timeout;
        // its cleanup runs when it ends
        let run = dir.join("run.sh");
        let script = format!(
            "#!/bin/bash\ntimeout {ttl}m {} -D -e -f {} >/dev/null 2>&1\nexec bash {}\n",
            shell_quote(&sshd_s),
            shell_quote(&cfg_s),
            shell_quote(&format!("{DIR}/cleanup.sh"))
        );
        write_mode(&run, script.as_bytes(), 0o700).is_ok()
            && cmd("setsid")
                .arg("bash")
                .arg(&run)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .is_ok()
    };
    if started {
        for _ in 0..10 {
            if port_open(PORT) {
                return Ok(());
            }
            std::thread::sleep(Duration::from_secs(1));
        }
    }
    window_log(since);
    warn(&format!(
        "[✗] The bootstrap sshd did not start on port {PORT}. This host's own sshd was not touched."
    ));
    run_cleanup();
    stop("bootstrap window not opened")
}

/// This host's address on the default route (no packet is sent).
fn primary_ip() -> String {
    UdpSocket::bind("0.0.0.0:0")
        .and_then(|s| {
            s.connect("1.1.1.1:53")?;
            s.local_addr()
        })
        .map(|a| a.ip().to_string())
        .ok()
        .filter(|ip| ip != "0.0.0.0")
        .unwrap_or_else(|| "<unknown-ip>".into())
}

/// `ssh-keygen -lf <pub>` as `SHA256:<b64> (<TYPE>)`.
fn fingerprint(pub_line: &str) -> Option<String> {
    let mut f = pub_line.split_whitespace();
    let kind = f.next()?;
    let blob = ca_core::b64::decode(f.next()?)?;
    let label = match kind {
        "ssh-ed25519" => "ED25519",
        "ssh-rsa" => "RSA",
        "ssh-dss" => "DSA",
        k if k.starts_with("ecdsa-sha2-") => "ECDSA",
        _ => return None,
    };
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &blob);
    Some(format!(
        "SHA256:{} ({label})",
        ca_core::b64::encode(d.as_ref(), false)
    ))
}

fn run() -> Result<(), Stop> {
    let ttl_s = std::env::var("CA_BOOTSTRAP_TTL").unwrap_or_else(|_| "15".into());
    let ttl = ttl_s
        .parse::<u64>()
        .ok()
        .filter(|t| *t >= 1 && ttl_s.bytes().all(|b| b.is_ascii_digit()));
    let Some(ttl) = ttl else {
        return stop("CA_BOOTSTRAP_TTL must be a number of minutes");
    };
    if !rustix::process::geteuid().is_root() {
        return stop("run as root: sudo ca-agent bootstrap");
    }
    let user = format!("bootstrap-{}", hex(&random_bytes(4)?));
    let pass = Zeroizing::new(ca_core::b64::encode(&random_bytes(24)?, true));

    say("[*] Starting node preparation...");
    let distro = detect_distro()?;
    for c in ["sudo", "useradd", "userdel", "chpasswd", "visudo"] {
        if which(c).is_none() {
            return stop(format!("Required command not found: {c}"));
        }
    }
    // before anything changes (1.2.x checked only when opening the window), unless the
    // port is held by an earlier window, which the stale cleanup below closes
    if !Path::new(DIR).exists() && port_open(PORT) {
        return stop(format!(
            "Port {PORT} is already in use on this host — nothing was changed."
        ));
    }
    cleanup_stale(&distro);

    let mut pkgs = Packages {
        d: &distro,
        refreshed: false,
    };
    say("[*] Ensuring SSH server is installed...");
    if find_sshd().is_none() {
        pkgs.install(distro.ssh_pkg)?;
    }
    if which("setfacl").is_none() {
        say("[*] Installing acl...");
        pkgs.install("acl")?;
        if which("setfacl").is_none() {
            return stop("setfacl still missing after install");
        }
    }

    let _ = std::fs::create_dir_all(CERTS_DIR);
    let certs_ok = rustix::fs::chown(
        CERTS_DIR,
        Some(rustix::fs::Uid::ROOT),
        Some(rustix::fs::Gid::ROOT),
    )
    .is_ok()
        && std::fs::set_permissions(CERTS_DIR, std::fs::Permissions::from_mode(0o755)).is_ok();
    if !certs_ok {
        return stop(format!("cannot set up {CERTS_DIR}"));
    }
    say(&format!("[*] Configured {CERTS_DIR}"));

    if account(CERT_USER).is_none() {
        if !sh(cmd("useradd").args(["-m", "-s", "/bin/bash", CERT_USER])) {
            return stop(format!("useradd {CERT_USER} failed"));
        }
        say(&format!("[*] Created user: {CERT_USER}"));
    } else {
        say(&format!("[*] User already exists: {CERT_USER}"));
    }
    let acl = format!("u:{CERT_USER}:rwx");
    if !(sh(cmd("setfacl").args(["-R", "-m", &acl, CERTS_DIR]))
        && sh(cmd("setfacl").args(["-R", "-d", "-m", &acl, CERTS_DIR])))
    {
        return stop(format!("setfacl on {CERTS_DIR} failed"));
    }
    say(&format!("[*] ACL set on {CERTS_DIR} for {CERT_USER}"));

    // as the cert user, so nothing in its home can redirect root's writes
    let Some((uid, gid, home)) = account(CERT_USER) else {
        return stop(format!("user {CERT_USER} not found after creating it"));
    };
    let ssh = format!("{home}/.ssh");
    let ak = format!("{ssh}/authorized_keys");
    let as_cert = |prog: &str, args: &[&str]| sh(cmd(prog).args(args).uid(uid).gid(gid));
    // a node enrolled before has these files root-owned, the way the agent installer leaves them:
    // nothing to prepare, and the cert user could not change them anyway
    let sealed = std::fs::metadata(&ak).is_ok_and(|m| m.uid() == 0);
    if !sealed
        && !(as_cert("mkdir", &["-p", &ssh])
            && as_cert("chmod", &["700", &ssh])
            && as_cert("touch", &[&ak])
            && as_cert("chmod", &["600", &ak]))
    {
        return stop(format!("cannot set up {ssh}"));
    }
    say(&format!("[*] ~/.ssh configured for {CERT_USER}"));

    // No sudo rules for the cert user here: 'ca node add' installs the node agent
    // through the bootstrap window, and the agent's root helper is the only thing
    // the cert user may sudo (/etc/sudoers.d/ca-agent).

    // What lets this account log in and become root is in /run, which every restart empties, a
    // power cut too: /etc only names a login shell and has a link to the sudo rule. After a restart
    // both lead nowhere, also when nothing had the time to clean up.
    if let Err(e) = link("/bin/bash", SHELL) {
        return stop(format!("cannot make {SHELL}: {e}"));
    }
    // the account also expires by itself
    let expires = ca_core::time::Utc::from_unix(ca_core::time::now() + 172_800);
    let exp = format!(
        "{:04}-{:02}-{:02}",
        expires.year, expires.month, expires.day
    );
    if !sh(cmd("useradd").args(["-m", "-s", SHELL, "-e", &exp, &user])) {
        let _ = std::fs::remove_file(SHELL);
        return stop(format!("useradd {user} failed"));
    }
    let set_pass = (|| {
        let mut child = cmd("chpasswd")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .ok()?;
        let line = Zeroizing::new(format!("{user}:{}\n", pass.as_str()));
        child.stdin.take()?.write_all(line.as_bytes()).ok()?;
        child.wait().ok().filter(|s| s.success())
    })();
    if set_pass.is_none() {
        let _ = quiet(cmd("userdel").args(["-r", &user]));
        let _ = std::fs::remove_file(SHELL);
        return stop(format!("setting the password of {user} failed"));
    }
    say(&format!("[*] Created bootstrap user: {user}"));

    let rule = format!("{user} ALL=(ALL) NOPASSWD: ALL\n");
    let _ = std::fs::create_dir_all(DIR);
    let _ = std::fs::set_permissions(DIR, std::fs::Permissions::from_mode(0o700));
    let rule_ok = write_mode(Path::new(RULE), rule.as_bytes(), 0o440).is_ok()
        && visudo_check(Path::new(RULE))
        && link(RULE, SUDOERS).is_ok();
    if !rule_ok {
        let _ = std::fs::remove_file(RULE);
        let _ = std::fs::remove_file(SHELL);
        let _ = quiet(cmd("userdel").args(["-r", &user]));
        return stop(format!("sudoers syntax error in {SUDOERS} — aborted"));
    }

    open_window(&user, ttl)?;
    say(&format!(
        "[*] Bootstrap sshd listening on port {PORT} (this host's own sshd is untouched); closes by itself in {ttl} minutes"
    ));

    let ip = primary_ip();
    say("");
    say("════════════════════════════════════════════════════════");
    say("  Node is ready. On the control plane, put the password in a file");
    say("  readable only by root, then enroll:");
    say("");
    say(&format!(
        "    umask 077; printf '%s\\n' '{}' > /root/bootstrap.pass",
        pass.as_str()
    ));
    say(&format!(
        "    ca node add <name> --ip {ip} --port {PORT} \\"
    ));
    say(&format!(
        "      --user {user} --pass-file /root/bootstrap.pass"
    ));
    say("");
    say("  Host key to confirm when asked (ca shows some or all of these):");
    for k in host_keys("_key.pub") {
        if let Some(fp) = std::fs::read_to_string(&k)
            .ok()
            .and_then(|t| fingerprint(&t))
        {
            say(&format!("    {fp}"));
        }
    }
    say("");
    say("  Replace <name> with a short node label (e.g. worker-01).");
    say(&format!("  Complete enrollment within {ttl} minutes."));
    say("════════════════════════════════════════════════════════");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn old_block_is_cut_like_sed() {
        let t = "Port 22\n# Bootstrap window - temporary\nMatch User b\n  PermitTTY yes\nX11Forwarding no\n";
        assert_eq!(
            without_old_block(t).as_deref(),
            Some("Port 22\nX11Forwarding no\n")
        );
        assert_eq!(without_old_block("Port 22\n"), None);
        // no end marker: to the end of the file, as sed does
        assert_eq!(
            without_old_block("a\n# Bootstrap window - temporary\nb\n").as_deref(),
            Some("a\n")
        );
    }

    /// Either installer opens a window that any control plane closes with this script.
    #[test]
    fn both_installers_write_the_same_cleanup() {
        let sh = include_str!("../../../node/install.sh");
        let (_, rest) = sh.split_once("<<'CLEANUP_EOF'\n").unwrap();
        let (theirs, _) = rest.split_once("CLEANUP_EOF\n").unwrap();
        let user = "bootstrap-0a1b2c3d";
        assert_eq!(cleanup_script(user), theirs.replace("__USER__", user));
        assert!(theirs.contains(SHELL) && theirs.contains(SUDOERS));
    }

    /// With and without SELinux, `node/install.sh` starts the window's sshd with the same command.
    #[test]
    fn both_installers_start_the_window_the_same_way() {
        let sh = include_str!("../../../node/install.sh");
        let (sshd, cfg) = ("/usr/sbin/sshd", "/run/ca-bootstrap/sshd_config");
        let theirs = |selinux: bool| {
            let part = |from: &str, to: &str| {
                let at = sh.find(from).unwrap();
                sh[at..at + sh[at..].find(to).unwrap() + to.len()].to_owned()
            };
            let script = format!(
                "set -euo pipefail\nBOOTSTRAP_TTL=15\n{}{}selinux_on() {{ {selinux}; }}\nwindow_unit {sshd} {cfg}\n",
                part("BOOTSTRAP_DIR=", "\n\n"),
                part("window_unit() {\n", "\n}\n"),
            );
            let out = Command::new("bash").args(["-c", &script]).output().unwrap();
            assert!(out.status.success(), "{out:?}");
            let text = String::from_utf8(out.stdout).unwrap();
            text.lines().map(String::from).collect::<Vec<_>>()
        };
        for selinux in [false, true] {
            assert_eq!(window_unit(selinux, 15, sshd, cfg), theirs(selinux));
        }
        // without SELinux nothing about it is in the command
        let plain = window_unit(false, 15, sshd, cfg);
        assert_eq!(plain[8..], [sshd, "-D", "-e", "-f", cfg]);
        assert!(!plain.iter().any(|a| a.contains("SELinux") || a == "-c"));
    }

    #[test]
    fn names_and_fingerprints() {
        assert!(is_bootstrap_user("bootstrap-0a1b2c3d"));
        assert!(!is_bootstrap_user("bootstrap-0A1B2C3D") && !is_bootstrap_user("bootstrap-123"));
        // ssh-keygen -lf of this key prints SHA256:... (ED25519)
        let line =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl x";
        let fp = fingerprint(line).unwrap();
        assert!(
            fp.starts_with("SHA256:") && fp.ends_with(" (ED25519)"),
            "{fp}"
        );
        assert!(!fp.contains('='));
        assert_eq!(shell_quote("/usr/sbin/sshd"), "/usr/sbin/sshd");
        assert_eq!(shell_quote("a b'c"), r"'a b'\''c'");
    }
}
