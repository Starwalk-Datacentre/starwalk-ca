//! Putting staged certs live, safely: a port of `lib/remote/activate.sh` (agent
//! mode) into the agent itself.
//!
//! Installs the staged `<id>.crt.tmp` / `<id>.key.tmp` (and `root_ca.crt.tmp`, `ca.crl.tmp`),
//! then validate → reload → health. If a step fails, the previous files come
//! back (and the service is reloaded again once it may have picked up the new
//! ones), so a bad cert or config never stays live. The replaced set is kept as
//! `<file>.prev` for `rollback`, which swaps current and `.prev`.
//!
//! Output: `STEP|<step>|ok|skip|fail|<detail>` lines, then `RESULT|ok|-` or
//! `RESULT|fail|<step>`. Exit codes: 2 install, 10 validate, 11 reload,
//! 12 health.

use std::collections::BTreeSet;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use ca_agent::{Layout, exists, is_file, last_line, priv_command, run_merged, with_suffix};

use crate::say;

/// One `activate` or `rollback`, as the agent checked it.
#[derive(Debug)]
pub(crate) struct Plan {
    pub(crate) service: String,
    pub(crate) template: String,
    pub(crate) dir: PathBuf,
    pub(crate) key_mode: u32,
    pub(crate) cert_mode: u32,
    pub(crate) combined: bool,
    /// the template has a validate command
    pub(crate) validate: bool,
    pub(crate) health: String,
    /// the template names an owner for keys
    pub(crate) own: bool,
    pub(crate) rollback: bool,
    pub(crate) ids: Vec<String>,
}

/// The files every service of the node shares, and what a person calls them.
pub(crate) const SHARED: [(&str, &str); 2] = [
    ("root_ca.crt", "trust bundle"),
    ("ca.crl", "revocation list"),
];

const INSTALL: u8 = 2;
const VALIDATE: u8 = 10;
const RELOAD: u8 = 11;
const HEALTH: u8 = 12;

fn step(name: &str, state: &str, detail: &str) {
    say(&format!("STEP|{name}|{state}|{detail}"));
}

fn result(ok: bool, what: &str, code: u8) -> u8 {
    say(&format!("RESULT|{}|{what}", if ok { "ok" } else { "fail" }));
    code
}

fn mv(from: &Path, to: &Path) -> bool {
    std::fs::rename(from, to).is_ok()
}

fn chmod(p: &Path, mode: u32) -> bool {
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).is_ok()
}

impl Plan {
    fn file(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    /// `priv <step>` through the root helper: status and merged output.
    fn helper(&self, lay: &Layout, verb: &str) -> (i32, String) {
        run_merged(priv_command(lay, &[verb, &self.service, &self.template]))
    }

    fn reload(&self, lay: &Layout) -> (bool, String) {
        let (rc, out) = self.helper(lay, "reload");
        (rc == 0, out)
    }
}

/// Run the plan; the exit code.
pub(crate) fn run(lay: &Layout, p: &Plan) -> u8 {
    // ── what will be touched ──
    let mut files = Vec::new();
    for id in &p.ids {
        if p.rollback {
            if !is_file(&p.file(&format!("{id}.crt.prev"))) {
                step("rollback", "fail", &format!("{id}: no previous version"));
                return result(false, "rollback", INSTALL);
            }
        } else if !(is_file(&p.file(&format!("{id}.crt.tmp")))
            && is_file(&p.file(&format!("{id}.key.tmp"))))
        {
            step("install", "fail", &format!("{id}: staged files missing"));
            return result(false, "install", INSTALL);
        }
        files.push(p.file(&format!("{id}.crt")));
        files.push(p.file(&format!("{id}.key")));
        if p.combined {
            files.push(p.file(&format!("{id}.pem")));
        }
    }
    // (a rollback leaves them: an older list would let a revoked certificate in again)
    let shared: Vec<(&str, &str)> = SHARED
        .into_iter()
        .filter(|(name, _)| !p.rollback && is_file(&p.file(&format!("{name}.tmp"))))
        .collect();
    files.extend(shared.iter().map(|(name, _)| p.file(name)));

    if p.rollback {
        // swap current <-> .prev, so a second rollback goes forward again
        for f in &files {
            let prev = with_suffix(f, ".prev");
            if !exists(&prev) {
                continue;
            }
            if exists(f) {
                let swap = with_suffix(f, ".swap");
                let _ = mv(f, &swap) && mv(&prev, f) && mv(&swap, &prev);
            } else {
                mv(&prev, f);
            }
        }
        step(
            "rollback",
            "ok",
            &format!("{} cert(s) back to their previous version", p.ids.len()),
        );
        let (ok, out) = p.reload(lay);
        if ok {
            step("reload", "ok", "@reload");
            return result(true, "-", 0);
        }
        step("reload", "fail", &last_line(&out));
        return result(false, "reload", RELOAD);
    }

    // ── move the current set aside as .prev (rename: works whoever owns the key) ──
    let mut had = BTreeSet::new();
    for f in &files {
        let _ = std::fs::remove_file(with_suffix(f, ".prev.new"));
        if exists(f) {
            had.insert(f.clone());
        }
    }
    let restore = || {
        for f in &files {
            if had.contains(f) {
                let prev = with_suffix(f, ".prev");
                let old = with_suffix(f, ".prev.old");
                if exists(&prev) {
                    mv(&prev, f);
                }
                if exists(&old) {
                    mv(&old, &prev);
                }
            } else {
                let _ = std::fs::remove_file(f);
            }
        }
        step("rollback", "ok", "previous certs restored");
    };

    if !install_all(lay, p, &files, &had, &shared) {
        restore();
        return result(false, "install", INSTALL);
    }
    let mut what: Vec<String> = Vec::new();
    if !p.ids.is_empty() {
        what.push(format!("{} cert(s)", p.ids.len()));
    }
    // with certs, the trust bundle goes along every time and is not worth a word
    what.extend(
        shared
            .iter()
            .filter(|(name, _)| p.ids.is_empty() || *name != "root_ca.crt")
            .map(|(_, label)| (*label).to_owned()),
    );
    step("install", "ok", &what.join(", "));

    // ── validate ──
    if p.validate {
        let (rc, out) = p.helper(lay, "validate");
        match rc {
            0 => step("validate", "ok", "validate"),
            125 => step("validate", "skip", "no validate command"),
            126 => {
                step(
                    "validate",
                    "fail",
                    "the agent's root helper cannot run (sudo rule /etc/sudoers.d/ca-agent missing?)",
                );
                restore();
                return result(false, "validate", VALIDATE);
            }
            127 => step("validate", "skip", "not installed: @validate"),
            _ => {
                step("validate", "fail", &last_line(&out));
                restore();
                return result(false, "validate", VALIDATE);
            }
        }
    } else {
        step("validate", "skip", "no validate command");
    }

    // ── reload ──
    let (ok, out) = p.reload(lay);
    if !ok {
        step("reload", "fail", &last_line(&out));
        restore();
        return result(false, "reload", RELOAD);
    }
    step("reload", "ok", "reload");

    // ── health ──
    if let Some(mut cmd) = ca_agent::command_line(&p.health) {
        let mut out = String::new();
        let mut healthy = false;
        for _ in 0..3 {
            std::thread::sleep(std::time::Duration::from_secs(1));
            let (rc, o) = run_merged(clone_command(&mut cmd));
            out = o;
            if rc == 0 {
                healthy = true;
                break;
            }
        }
        if !healthy {
            let shown = if out.is_empty() {
                format!("{} failed", p.health)
            } else {
                out
            };
            step("health", "fail", &last_line(&shown));
            restore();
            if !p.reload(lay).0 {
                step("reload", "fail", "reload after rollback failed");
            }
            return result(false, "health", HEALTH);
        }
        step("health", "ok", &p.health);
    }

    // the try succeeded: drop the older generation
    for f in &files {
        let _ = std::fs::remove_file(with_suffix(f, ".prev.old"));
    }
    result(true, "-", 0)
}

/// A fresh copy of a command (a `Command` runs once per spawn of its own).
fn clone_command(c: &mut std::process::Command) -> std::process::Command {
    let mut n = std::process::Command::new(c.get_program());
    n.args(c.get_args());
    for (k, v) in c.get_envs() {
        match v {
            Some(v) => n.env(k, v),
            None => n.env_remove(k),
        };
    }
    n
}

fn install_all(
    lay: &Layout,
    p: &Plan,
    files: &[PathBuf],
    had: &BTreeSet<PathBuf>,
    shared: &[(&str, &str)],
) -> bool {
    // keep one older generation while the new one is tried
    for f in files.iter().filter(|f| had.contains(*f)) {
        let prev = with_suffix(f, ".prev");
        if exists(&prev) && !mv(&prev, &with_suffix(f, ".prev.old")) {
            return false;
        }
        if !mv(f, &prev) {
            return false;
        }
    }
    for id in &p.ids {
        let crt_tmp = p.file(&format!("{id}.crt.tmp"));
        let key_tmp = p.file(&format!("{id}.key.tmp"));
        if !(chmod(&crt_tmp, p.cert_mode) && chmod(&key_tmp, p.key_mode)) {
            return false;
        }
        let pem_tmp = p.file(&format!("{id}.pem.tmp"));
        if p.combined && !write_combined(&crt_tmp, &key_tmp, &pem_tmp, p.key_mode) {
            return false;
        }
        if !(mv(&crt_tmp, &p.file(&format!("{id}.crt")))
            && mv(&key_tmp, &p.file(&format!("{id}.key"))))
        {
            return false;
        }
        if p.combined && !mv(&pem_tmp, &p.file(&format!("{id}.pem"))) {
            return false;
        }
    }
    for (name, _) in shared {
        let tmp = p.file(&format!("{name}.tmp"));
        if !(chmod(&tmp, 0o644) && mv(&tmp, &p.file(name))) {
            return false;
        }
    }
    if p.own && !p.ids.is_empty() {
        let mut args = vec!["own", p.service.as_str(), p.template.as_str()];
        args.extend(p.ids.iter().map(String::as_str));
        let ok = priv_command(lay, &args)
            .stdin(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if !ok {
            return false;
        }
    }
    true
}

/// `<id>.pem.tmp`: the cert, then the key (created 0600, then the key's mode).
fn write_combined(crt: &Path, key: &Path, pem: &Path, mode: u32) -> bool {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let (Ok(c), Ok(k)) = (std::fs::read(crt), std::fs::read(key)) else {
        return false;
    };
    let _ = std::fs::remove_file(pem);
    let Ok(mut f) = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(pem)
    else {
        return false;
    };
    f.write_all(&c).is_ok() && f.write_all(&k).is_ok() && chmod(pem, mode)
}
