//! The append-only audit log (lib/audit.sh): who ran which changing command,
//! with which arguments (secrets redacted), and the result. One JSON object per
//! line in `audit.jsonl`, rotated past `CA_AUDIT_MAX_BYTES`.

use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use crate::out::Out;
use crate::paths::{Layout, Paths};
use crate::store::{self, Lock};

const READ_VERBS: &[&str] = &[
    "ls", "show", "list", "status", "doctor", "audit", "metrics", "snippet", "inspect", "check",
    "verify", "help", "version",
];

/// `audit_wanted`: does this command line change anything?
pub fn wanted(args: &[String]) -> bool {
    let cmd = args.first().map_or("", String::as_str);
    let rest = args.get(1..).unwrap_or(&[]);
    let v1 = rest.first().map_or("", String::as_str);
    if rest
        .iter()
        .any(|a| matches!(a.as_str(), "--dry-run" | "--help" | "-h"))
    {
        return false;
    }
    if matches!(
        cmd,
        "" | "help" | "--help" | "-h" | "version" | "--version" | "-v" | "template" | "tui"
    ) {
        return false;
    }
    if READ_VERBS.contains(&cmd) {
        return false;
    }
    if cmd == "update" && rest.iter().any(|a| a == "--check") {
        return false;
    }
    if cmd == "ha" && !matches!(v1, "standby" | "adopt" | "promote") {
        return false;
    }
    // every five minutes, and it changes nothing of the CA
    if cmd == "link" && v1 == "run" {
        return false;
    }
    if matches!(
        cmd,
        "node"
            | "service"
            | "cert"
            | "route"
            | "pki"
            | "trust"
            | "notify"
            | "profile"
            | "ledger"
            | "crl"
            | "export"
            | "link"
    ) {
        if v1.is_empty() {
            return false;
        }
        if READ_VERBS.contains(&v1) && !rest.iter().any(|a| a == "--install") {
            return false;
        }
    }
    true
}

/// A shell glob with `*` only.
fn glob(p: &[u8], s: &[u8]) -> bool {
    match p.split_first() {
        None => s.is_empty(),
        Some((b'*', rest)) => (0..=s.len()).any(|i| s.get(i..).is_some_and(|t| glob(rest, t))),
        Some((c, rest)) => s
            .split_first()
            .is_some_and(|(h, t)| h == c && glob(rest, t)),
    }
}

/// The arguments as recorded: a value given to a password, token or secret
/// flag is replaced by «redacted» (`--pass-file <path>` is kept).
pub fn redact(args: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut redact_next = false;
    for a in args {
        if redact_next {
            out.push("«redacted»".to_owned());
            redact_next = false;
            continue;
        }
        let b = a.as_bytes();
        let with_eq = [&b"--*pass*=*"[..], b"--*token*=*", b"--*secret*=*"]
            .iter()
            .any(|p| glob(p, b));
        let bare = [&b"--*pass*"[..], b"--*token*", b"--*secret*"]
            .iter()
            .any(|p| glob(p, b));
        if with_eq {
            let name = a.split('=').next().unwrap_or("");
            if name.ends_with("-file") {
                out.push(a.clone());
            } else {
                out.push(format!("{name}=«redacted»"));
            }
        } else if bare {
            out.push(a.clone());
            if !a.ends_with("-file") {
                redact_next = true;
            }
        } else {
            out.push(a.clone());
        }
    }
    out
}

/// The name of a user id, from /etc/passwd.
pub fn user_name(uid: u32) -> Option<String> {
    let text = std::fs::read_to_string("/etc/passwd").ok()?;
    text.lines().find_map(|l| {
        let f: Vec<&str> = l.split(':').collect();
        if f.get(2)?.parse::<u32>().ok()? == uid {
            Some((*f.first()?).to_owned())
        } else {
            None
        }
    })
}

fn effective_user() -> String {
    user_name(rustix::process::geteuid().as_raw()).unwrap_or_default()
}

/// `_audit_who`: (user, via) — sudo, systemd or a login.
fn who() -> (String, &'static str) {
    let env = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
    match (env("INVOCATION_ID"), env("SUDO_USER")) {
        (_, Some(u)) => (u, "sudo"),
        (Some(_), None) => (effective_user(), "systemd"),
        (None, None) => {
            // logname: the login uid of this session, else whoever runs it
            let login = std::fs::read_to_string("/proc/self/loginuid")
                .ok()
                .and_then(|s| s.trim().parse::<u32>().ok())
                .filter(|&u| u != u32::MAX)
                .and_then(user_name);
            (login.unwrap_or_else(effective_user), "login")
        }
    }
}

fn env_num(key: &str, default: u64) -> Option<u64> {
    match std::env::var(key) {
        Ok(v) if !v.is_empty() => {
            if v.chars().all(|c| c.is_ascii_digit()) {
                v.parse().ok()
            } else {
                None
            }
        }
        _ => Some(default),
    }
}

fn numbered(file: &Path, i: u64) -> PathBuf {
    let mut s = file.as_os_str().to_owned();
    s.push(format!(".{i}"));
    PathBuf::from(s)
}

/// `_audit_rotate`: past the size limit the file becomes .1, older ones move up.
fn rotate(file: &Path, out: &Out) {
    let (Some(max), Some(keep)) = (
        env_num("CA_AUDIT_MAX_BYTES", 5_242_880),
        env_num("CA_AUDIT_KEEP", 5),
    ) else {
        return;
    };
    if keep < 1 {
        return;
    }
    let size = |f: &Path| std::fs::metadata(f).map_or(0, |m| m.len());
    if !file.is_file() || size(file) < max {
        return;
    }
    let mut lock_path = file.as_os_str().to_owned();
    lock_path.push(".lock");
    let Some(_lock) = Lock::try_acquire(Path::new(&lock_path)) else {
        return;
    };
    if size(file) < max {
        return;
    }
    let _ = std::fs::remove_file(numbered(file, keep));
    for i in (1..keep).rev() {
        let from = numbered(file, i);
        if from.is_file() {
            let _ = std::fs::rename(&from, numbered(file, i + 1));
        }
    }
    if std::fs::rename(file, numbered(file, 1)).is_err() {
        out.warn(&format!(
            "audit: could not rotate {} (append-only?) — it keeps growing",
            file.display()
        ));
    }
}

/// `audit_log`: append one entry. Never fails the caller.
pub fn log(paths: &Paths, out: &Out, rc: u8, args: &[String], detail: Option<Value>) {
    let file = &paths.audit_file;
    let cmd = args.first().map_or("", String::as_str);
    let mut rest: &[String] = args.get(1..).unwrap_or(&[]);
    let mut verb = cmd.to_owned();
    if matches!(
        cmd,
        "node"
            | "service"
            | "cert"
            | "route"
            | "pki"
            | "trust"
            | "notify"
            | "ha"
            | "profile"
            | "ledger"
            | "crl"
            | "export"
            | "link"
    ) {
        verb = format!("{cmd} {}", rest.first().map_or("", String::as_str));
        rest = rest.get(1..).unwrap_or(&[]);
    }
    let (user, via) = who();
    if let Some(dir) = file.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    rotate(file, out);
    let existed = file.exists();
    let mut entry = json!({
        "ts": crate::time::Utc::from_unix(crate::time::now()).iso(), "user": user, "via": via,
        "verb": verb, "args": redact(rest), "exit": rc,
        "result": if rc == 0 { "ok" } else { "fail" }, "version": crate::VERSION,
    });
    // `detail` is what the command itself says it did. It is never filled in from state.json: a run
    // that fails before it starts would then report the counts of the run before it.
    if let (Some(d), Some(o)) = (detail, entry.as_object_mut()) {
        o.insert("detail".into(), d);
    }
    let line = format!("{}\n", crate::json::compact(&entry));
    let written = std::fs::OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o666)
        .open(file)
        .and_then(|mut f| f.write_all(line.as_bytes()));
    if written.is_err() {
        out.warn(&format!("audit: could not write {}", file.display()));
        return;
    }
    if !existed
        && store::is_root()
        && paths.layout == Layout::Fhs
        && let Some((uid, gid)) = account(&paths.ca_user)
    {
        store::chown_ids(file, uid, gid);
    }
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o600));
}

/// uid and gid of an account, from /etc/passwd.
pub fn account(name: &str) -> Option<(u32, u32)> {
    let text = std::fs::read_to_string("/etc/passwd").ok()?;
    text.lines().find_map(|l| {
        let f: Vec<&str> = l.split(':').collect();
        if *f.first()? != name {
            return None;
        }
        Some((f.get(2)?.parse().ok()?, f.get(3)?.parse().ok()?))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| (*x).to_owned()).collect()
    }

    #[test]
    fn what_is_audited() {
        assert!(wanted(&s(&["node", "add", "x"])));
        assert!(!wanted(&s(&["node", "ls"])));
        assert!(!wanted(&s(&["node"])));
        assert!(wanted(&s(&["route", "snippet", "web", "--install"])));
        assert!(!wanted(&s(&["route", "snippet", "web"])));
        assert!(!wanted(&s(&["cert", "add", "x", "--dry-run"])));
        assert!(!wanted(&s(&["status"])));
        assert!(wanted(&s(&["renew", "--all"])));
        assert!(!wanted(&s(&["ha", "sync"])));
        assert!(wanted(&s(&["ha", "promote"])));
        assert!(!wanted(&s(&["update", "--check"])));
        assert!(wanted(&s(&["completion", "bash"])));
        assert!(wanted(&s(&["frobnicate"])));
    }

    #[test]
    fn secrets_are_redacted() {
        assert_eq!(
            redact(&s(&[
                "x",
                "--pass",
                "hunter2",
                "--pass-file",
                "/p",
                "--token=abc",
                "--pass-file=/q",
                "--secret"
            ])),
            s(&[
                "x",
                "--pass",
                "«redacted»",
                "--pass-file",
                "/p",
                "--token=«redacted»",
                "--pass-file=/q",
                "--secret"
            ])
        );
        // the glob quirk: "pass" after the "=" still marks the next value
        assert_eq!(
            redact(&s(&["--x=pass", "v"])),
            s(&["--x=pass", "«redacted»"])
        );
    }
}
