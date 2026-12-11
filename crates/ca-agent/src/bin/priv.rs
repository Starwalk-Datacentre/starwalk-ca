//! `ca-agent-priv` — the root half of the node agent, and the only command the
//! cert user may run with sudo:
//!
//! ```text
//! cert ALL=(root) NOPASSWD: /usr/local/lib/ca-agent/ca-agent-priv
//!
//! validate <service> <template>          the template's 'validate' (exit 125: none defined)
//! reload   <service> <template>          the template's 'reload'
//! own      <service> <template> <id>...  chown the key (and pem) to the template's owner/group
//! config-install <service> <template> <name> <staged-file>
//!                                        a config file into the template's include_dir
//!                                        (allow_config = yes; the directory comes from the
//!                                        root-owned template, never from the caller)
//! config-restore <service> <template> <name>   undo the last config-install of <name>
//! self-update <bundle>                   allow_self_update = yes only
//! ```
//!
//! The commands come from root-owned template files on this node only
//! (`/etc/ca-agent/services/<service>.conf`, then the shipped `<template>.conf`);
//! a caller chooses which service, never what runs. A template that is not
//! owned by root or is writable by group or others is refused. Commands are
//! split on blanks and executed directly: there is no shell. A port of
//! `node/agent/ca-agent-priv` (1.2.x), same arguments, output and exit codes.

use std::io::Write as _;
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use ca_agent::{
    Layout, PATH, conf_get, valid_config_name, valid_id_shape, valid_name, with_suffix,
};
use ca_core::exit;

/// A refusal: printed as `ca-agent-priv: <why>` on stderr, with this exit code.
struct Fail(String, u8);

fn fail<T>(msg: impl Into<String>, code: u8) -> Result<T, Fail> {
    Err(Fail(msg.into(), code))
}

fn main() -> ExitCode {
    rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o022));
    let lay = Layout::from_env("SUDO_USER");
    let args: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    match run(&lay, &args) {
        Ok(code) => ExitCode::from(code),
        Err(Fail(msg, code)) => {
            let _ = writeln!(std::io::stderr(), "ca-agent-priv: {msg}");
            ExitCode::from(code)
        }
    }
}

fn arg(args: &[String], i: usize) -> &str {
    args.get(i).map_or("", String::as_str)
}

/// Root-owned, a regular file (not a link), not writable by group or others.
/// Not checked in tests, which run unprivileged.
fn trusted(lay: &Layout, f: &Path) -> bool {
    if lay.is_test() {
        return true;
    }
    std::fs::symlink_metadata(f)
        .is_ok_and(|m| m.file_type().is_file() && m.uid() == 0 && m.mode() & 0o022 == 0)
}

fn run(lay: &Layout, args: &[String]) -> Result<u8, Fail> {
    match arg(args, 0) {
        verb @ ("validate" | "reload" | "own") => service_step(lay, verb, args),
        verb @ ("config-install" | "config-restore") => config(lay, verb, args),
        "self-update" => self_update(lay, args),
        _ => fail(
            "usage: ca-agent-priv validate|reload|own <service> <template> [id...] | config-install|config-restore … | self-update <bundle>",
            exit::USAGE,
        ),
    }
}

fn service_step(lay: &Layout, verb: &str, args: &[String]) -> Result<u8, Fail> {
    let (svc, tpl) = (arg(args, 1), arg(args, 2));
    if !(valid_name(svc) && valid_name(tpl)) {
        return fail("bad service/template name", exit::USAGE);
    }
    let mut file = None;
    for c in lay.template_candidates(svc, tpl) {
        if !ca_agent::is_file(&c) {
            continue;
        }
        if !trusted(lay, &c) {
            return fail(
                format!(
                    "{} is not root-owned or is writable by others — refusing",
                    c.display()
                ),
                exit::PRECOND,
            );
        }
        file = Some(c);
        break;
    }
    let Some(f) = file else {
        return fail(
            format!("no service template for '{svc}' ('{tpl}')"),
            exit::PRECOND,
        );
    };

    if verb == "own" {
        return own(lay, &f, args.get(3..).unwrap_or_default());
    }

    let Some(cmd) = conf_get(&f, verb) else {
        return fail(format!("unsafe '{verb}' in {}", f.display()), exit::PRECOND);
    };
    let Some(mut c) = ca_agent::command_line(&cmd) else {
        if verb == "validate" {
            return Ok(125);
        }
        return fail(
            format!("no reload command in {}", f.display()),
            exit::PRECOND,
        );
    };
    // replaces this process, as `exec` does; returns only if it could not start
    let e = c.exec();
    let prog = ca_agent::words(&cmd).first().copied().unwrap_or("");
    let (code, _) = ca_agent::spawn_failure(prog, &e);
    // what bash's `exec` prints, then its status (127 not found, 126 otherwise)
    let me = std::env::args_os()
        .next()
        .map(|a| a.to_string_lossy().into_owned())
        .unwrap_or_else(|| "ca-agent-priv".into());
    let why = if code == 127 {
        "not found".to_owned()
    } else {
        e.to_string()
    };
    let _ = writeln!(std::io::stderr(), "{me}: exec: {prog}: {why}");
    Ok(u8::try_from(code).unwrap_or(exit::FAIL))
}

/// `chown <owner>[:<group>]` on each id's .key and .pem, not following links.
/// Like the Bash helper, a chown that fails is reported and does not change the
/// exit status.
fn own(lay: &Layout, f: &Path, ids: &[String]) -> Result<u8, Fail> {
    let owner = conf_get(f, "owner").unwrap_or_default();
    let group = conf_get(f, "group").unwrap_or_default();
    if owner.is_empty() {
        return Ok(exit::OK);
    }
    let group_ok = group.is_empty() || ca_agent::valid_account(&group);
    if !(ca_agent::valid_account(&owner) && group_ok) {
        return fail(format!("bad owner/group in {}", f.display()), exit::PRECOND);
    }
    let cert_dir = lay.cert_dir();
    let uid = ca_agent::account_id("/etc/passwd", &owner);
    let gid = if group.is_empty() {
        None
    } else {
        ca_agent::account_id("/etc/group", &group)
    };
    for id in ids {
        if !valid_id_shape(id) {
            return fail("bad cert id", exit::USAGE);
        }
        for ext in ["key", "pem"] {
            let p = cert_dir.join(format!("{id}.{ext}"));
            let regular = std::fs::symlink_metadata(&p).is_ok_and(|m| m.file_type().is_file());
            if !regular {
                continue;
            }
            let why = match (uid, gid.is_some() || group.is_empty()) {
                (None, _) => Some(format!("invalid user: '{owner}'")),
                (_, false) => Some(format!("invalid group: '{owner}:{group}'")),
                (Some(u), true) => rustix::fs::chownat(
                    rustix::fs::CWD,
                    &p,
                    Some(rustix::fs::Uid::from_raw(u)),
                    gid.map(rustix::fs::Gid::from_raw),
                    rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
                )
                .err()
                .map(|e| format!("changing ownership of '{}': {e}", p.display())),
            };
            if let Some(why) = why {
                let _ = writeln!(std::io::stderr(), "chown: {why}");
            }
        }
    }
    Ok(exit::OK)
}

fn config(lay: &Layout, verb: &str, args: &[String]) -> Result<u8, Fail> {
    if !lay.allows("allow_config") {
        return fail("installing config is disabled", exit::PRECOND);
    }
    let (svc, tpl, name) = (arg(args, 1), arg(args, 2), arg(args, 3));
    if !(valid_name(svc) && valid_name(tpl)) {
        return fail("bad service/template name", exit::USAGE);
    }
    if !valid_config_name(name) {
        return fail("bad config file name", exit::USAGE);
    }
    let mut dir = String::new();
    for c in lay.template_candidates(svc, tpl) {
        if !ca_agent::is_file(&c) {
            continue;
        }
        if !trusted(lay, &c) {
            return fail(
                format!(
                    "{} is not root-owned or is writable by others — refusing",
                    c.display()
                ),
                exit::PRECOND,
            );
        }
        dir = conf_get(&c, "include_dir").unwrap_or_default();
        if !dir.is_empty() {
            break;
        }
    }
    let dir_ok = dir.len() > 1
        && dir.starts_with('/')
        && dir
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._/-".contains(&b))
        && !dir.contains("..");
    if !dir_ok {
        return fail(
            format!("no usable include_dir in the '{svc}' template on this node"),
            exit::PRECOND,
        );
    }
    let dir = PathBuf::from(format!("{}{dir}", lay.root));
    let target = dir.join(name);
    let prev = with_suffix(&target, ".prev");

    if verb == "config-restore" {
        if ca_agent::is_file(&prev) {
            let _ = std::fs::rename(&prev, &target);
        } else {
            let _ = std::fs::remove_file(&target);
        }
        return Ok(exit::OK);
    }

    let staged = arg(args, 4);
    let staging = format!("{}/var/lib/ca-agent/staging/", lay.root);
    let staged_ok = staged.starts_with(&staging)
        && !staged.contains("..")
        && std::fs::symlink_metadata(staged).is_ok_and(|m| m.file_type().is_file());
    if !staged_ok {
        return fail("bad staged file", exit::USAGE);
    }
    let new = std::fs::read(staged).map_err(|e| Fail(format!("{staged}: {e}"), exit::FAIL))?;
    mkdir_p(&dir).map_err(|e| Fail(format!("{}: {e}", dir.display()), exit::FAIL))?;
    let shown = target
        .to_string_lossy()
        .strip_prefix(&lay.root)
        .map(str::to_owned)
        .unwrap_or_default();
    let had = ca_agent::is_file(&target);
    if had && std::fs::read(&target).is_ok_and(|old| old == new) {
        println!("UNCHANGED|{shown}");
        return Ok(exit::OK);
    }
    let state = if had {
        copy_preserving(&target, &prev)
            .map_err(|e| Fail(format!("{}: {e}", prev.display()), exit::FAIL))?;
        "replaced"
    } else {
        let _ = std::fs::remove_file(&prev);
        "new"
    };
    let owner = (!lay.is_test()).then_some((0, 0));
    write_file(&target, &new, 0o644, owner)
        .map_err(|e| Fail(format!("{}: {e}", target.display()), exit::FAIL))?;
    println!("INSTALLED|{shown}|{state}");
    Ok(exit::OK)
}

/// `install -d -m 0755`: missing parents too; the last directory gets 0755.
fn mkdir_p(dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755))
}

/// A file replaced through a temporary renamed over it, with this mode (and
/// owner).
fn write_file(p: &Path, data: &[u8], mode: u32, owner: Option<(u32, u32)>) -> std::io::Result<()> {
    let tmp = with_suffix(p, &format!(".ca-agent.{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let res = (|| {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        if let Some((u, g)) = owner {
            rustix::fs::fchown(
                &f,
                Some(rustix::fs::Uid::from_raw(u)),
                Some(rustix::fs::Gid::from_raw(g)),
            )?;
        }
        f.set_permissions(std::fs::Permissions::from_mode(mode))?;
        std::fs::rename(&tmp, p)
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    res
}

/// `cp -p`: contents, mode, owner and times.
fn copy_preserving(from: &Path, to: &Path) -> std::io::Result<()> {
    let meta = std::fs::metadata(from)?;
    let data = std::fs::read(from)?;
    write_file(
        to,
        &data,
        meta.mode() & 0o7777,
        Some((meta.uid(), meta.gid())),
    )?;
    let ts = |s: i64, ns: i64| rustix::fs::Timespec {
        tv_sec: s,
        tv_nsec: ns,
    };
    let times = rustix::fs::Timestamps {
        last_access: ts(meta.atime(), meta.atime_nsec()),
        last_modification: ts(meta.mtime(), meta.mtime_nsec()),
    };
    let _ = rustix::fs::utimensat(
        rustix::fs::CWD,
        to,
        &times,
        rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
    );
    Ok(())
}

fn self_update(lay: &Layout, args: &[String]) -> Result<u8, Fail> {
    if !lay.allows("allow_self_update") {
        return fail("self-update disabled", exit::PRECOND);
    }
    let b = arg(args, 1);
    let regular =
        !b.is_empty() && std::fs::symlink_metadata(b).is_ok_and(|m| m.file_type().is_file());
    if !regular {
        return fail("no bundle", exit::USAGE);
    }
    // the bundle is an installer script (docs/agent-protocol.md, "Versions")
    let e = Command::new("bash")
        .arg(b)
        .arg("--self-update")
        .env("PATH", PATH)
        .exec();
    let (code, msg) = ca_agent::spawn_failure("bash", &e);
    fail(msg, u8::try_from(code).unwrap_or(exit::FAIL))
}
