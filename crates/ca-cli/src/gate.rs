//! Who may run what, and the drop to the unprivileged `ca` user
//! (`core_privilege_gate` in lib/core.sh).
//!
//! In the FHS layout the CA's state belongs to the `ca` account. Root runs
//! the root-only commands as root; every other command drops to `ca` here,
//! in-process, after opening what only root may read (`--pass-file` files),
//! instead of re-executing itself through `setpriv` like the Bash version.
//!
//! The drop changes the calling thread's credentials (raw Linux system calls),
//! so it must happen while the process has one thread: before anything else
//! starts. `main` calls it first.

use std::fs::File;

use ca_core::exit;
use ca_core::paths::Layout;
use rustix::process::{Gid, Uid};

/// Commands that stay root (`CA_ROOT_COMMANDS`).
const ROOT_COMMANDS: &str = " init upgrade update migrate backup restore uninstall pki:use-intermediate pki:root ha:standby ha:adopt ha:recv profile:new profile:set profile:rm profile:reset link:add link:send link:rm link:remove link:delete ";

/// Files root opened for a command that runs as `ca` afterwards: `--pass-file`.
#[derive(Debug, Default)]
pub(crate) struct Opened {
    pub files: Vec<(String, File)>,
}

/// An account from /etc/passwd.
#[derive(Debug)]
struct Account {
    uid: u32,
    gid: u32,
}

fn passwd_lookup(pred: &dyn Fn(&str, u32) -> bool) -> Option<(String, Account)> {
    let text = std::fs::read_to_string("/etc/passwd").ok()?;
    text.lines().find_map(|l| {
        let f: Vec<&str> = l.split(':').collect();
        let (name, uid, gid) = (f.first()?, f.get(2)?.parse().ok()?, f.get(3)?.parse().ok()?);
        pred(name, uid).then(|| ((*name).to_owned(), Account { uid, gid }))
    })
}

fn user_name(uid: u32) -> Option<String> {
    passwd_lookup(&|_, u| u == uid).map(|(n, _)| n)
}

/// The gid of the group with this name, and every group listing `user` as a member.
fn groups(group: &str, user: &str) -> (Option<u32>, Vec<u32>) {
    let Ok(text) = std::fs::read_to_string("/etc/group") else {
        return (None, Vec::new());
    };
    let mut named = None;
    let mut member_of = Vec::new();
    for l in text.lines() {
        let f: Vec<&str> = l.split(':').collect();
        let (Some(name), Some(Ok(gid))) = (f.first(), f.get(2).map(|g| g.parse::<u32>())) else {
            continue;
        };
        if *name == group {
            named = Some(gid);
        }
        if f.get(3).is_some_and(|m| m.split(',').any(|u| u == user)) {
            member_of.push(gid);
        }
    }
    (named, member_of)
}

/// Make this process harder to inspect, for every command: not dumpable (no
/// core files, no ptrace by the same user) and a core size limit of 0. The CA
/// key is decrypted in this process's memory.
pub(crate) fn harden_process() {
    let _ = rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable);
    let zero = rustix::process::Rlimit {
        current: Some(0),
        maximum: Some(0),
    };
    let _ = rustix::process::setrlimit(rustix::process::Resource::Core, zero);
}

/// A `ca` that this program started after dropping privileges carries `CA_PRIV_DROPPED`, so that it
/// does not go through the gate again. The mark counts only when the process really is the `ca`
/// account: setting the variable in any other process gets no gate skipped.
fn privilege_dropped(marked: bool, is_ca_user: bool) -> bool {
    marked && is_ca_user
}

/// Decide whether this command may run as this user, and drop root to the
/// `ca` user where the command does not need root. `Err` carries the exit code
/// (the message has been printed).
pub(crate) fn gate(ctx: &mut crate::Ctx, args: &[String]) -> Result<(), u8> {
    if ctx.paths.layout != Layout::Fhs {
        return Ok(());
    }
    let cmd = args.first().map_or("", String::as_str);
    let euid = rustix::process::geteuid().as_raw();
    let ca_user = ctx.paths.ca_user.clone();
    let is_ca_user = || user_name(euid).is_some_and(|n| n == ca_user);
    let marked = std::env::var_os("CA_PRIV_DROPPED").is_some_and(|v| !v.is_empty());
    if privilege_dropped(marked, is_ca_user()) {
        return Ok(());
    }
    let die = |ctx: &crate::Ctx, msg: &str| {
        ctx.out.err(msg);
        Err(exit::PRECOND)
    };

    // the TUI only starts other ca commands, and each of those passes this gate itself
    if cmd == "tui" {
        if euid == 0 || is_ca_user() {
            return Ok(());
        }
        return die(
            ctx,
            &format!("Run the TUI as root (sudo ca tui) or as the '{ca_user}' user"),
        );
    }
    let key = if matches!(cmd, "pki" | "ha" | "profile" | "link") {
        format!("{cmd}:{}", args.get(1).map_or("", String::as_str))
    } else {
        cmd.to_owned()
    };
    if ROOT_COMMANDS.contains(&format!(" {key} ")) {
        if euid != 0 {
            let all = args.join(" ");
            return die(ctx, &format!("'ca {all}' must run as root: sudo ca {all}"));
        }
        return Ok(());
    }
    // root sends too, and does its own dropping. As `ca` it only makes what is to be sent
    if key == "link:run" && euid == 0 {
        return Ok(());
    }
    if matches!(
        cmd,
        "" | "help" | "--help" | "-h" | "version" | "--version" | "-v"
    ) || is_ca_user()
        // reads the files it is given and a public key, and nothing of this host
        || (cmd == "export" && args.get(1).is_some_and(|v| v == "verify"))
    {
        return Ok(());
    }
    if euid != 0 {
        return die(
            ctx,
            &format!("Run ca as root (sudo ca {cmd} ...) or as the '{ca_user}' user"),
        );
    }
    let Some((_, account)) = passwd_lookup(&|n, _| n == ca_user) else {
        return die(
            ctx,
            &format!("System user '{ca_user}' is missing — re-run install.sh"),
        );
    };

    // open what only root can read, before dropping
    let mut want = false;
    for a in args {
        let path = if want {
            want = false;
            a.as_str()
        } else if a == "--pass-file" {
            want = true;
            continue;
        } else if let Some(p) = a.strip_prefix("--pass-file=") {
            p
        } else {
            continue;
        };
        match File::open(path) {
            Ok(f) => ctx.opened.files.push((path.to_owned(), f)),
            Err(_) => {
                let shown = if a.starts_with("--pass-file=") {
                    a.clone()
                } else {
                    format!("--pass-file {path}")
                };
                ctx.out.err(&format!("Cannot read {shown}"));
                return Err(exit::USAGE);
            }
        }
    }

    // the commands that sign: renew, doctor (checks the key), cert revoke, crl build and profile apply
    // (which re-issue via 'ca renew') get the sealed passphrase decrypted for the ca user
    let sub = args.get(1).map_or("", String::as_str);
    if (matches!(cmd, "renew" | "doctor")
        || (cmd, sub) == ("cert", "revoke")
        || (cmd, sub) == ("crl", "build")
        || (cmd, sub) == ("profile", "apply"))
        && ctx.paths.credstore.is_file()
        && let Some(s) = ca_core::secret::creds_decrypt(&ctx.paths.credstore)
        && !s.is_empty()
    {
        ca_core::secret::hand_down(s);
    }

    drop_to(ctx, &ca_user, &account)
}

/// Root is done with what only root can do: go on as the `ca` account. In a single directory there is
/// one account, and nothing changes. `Err` carries the exit code.
pub(crate) fn become_ca(ctx: &mut crate::Ctx) -> Result<(), u8> {
    if ctx.paths.layout != Layout::Fhs || !rustix::process::geteuid().is_root() {
        return Ok(());
    }
    let user = ctx.paths.ca_user.clone();
    let Some((_, account)) = passwd_lookup(&|n, _| n == user) else {
        ctx.out.err(&format!(
            "System user '{user}' is missing — re-run install.sh"
        ));
        return Err(exit::PRECOND);
    };
    drop_to(ctx, &user, &account)
}

/// Can the `ca` user read this file, through every folder above it? Asked by opening it with that
/// user's rights, in a thread of its own: on Linux a thread has a user of its own, so the rest of the
/// program stays root. Yes, too, where there is only one account.
pub(crate) fn ca_can_read(paths: &ca_core::paths::Paths, file: &std::path::Path) -> bool {
    if paths.layout != Layout::Fhs || !rustix::process::geteuid().is_root() {
        return true;
    }
    let user = &paths.ca_user;
    let Some((_, account)) = passwd_lookup(&|n, _| n == user) else {
        return true;
    };
    std::thread::scope(|s| {
        s.spawn(|| take_ids(user, &account).is_err() || File::open(file).is_ok())
            .join()
            .unwrap_or(true)
    })
}

/// Make the calling thread this account: its groups, its gid and its uid. Gives the gid, or what failed.
fn take_ids(user: &str, account: &Account) -> Result<u32, &'static str> {
    let (named_gid, mut supplementary) = groups(user, user);
    let gid = named_gid.unwrap_or(account.gid);
    if !supplementary.contains(&account.gid) {
        supplementary.push(account.gid);
    }
    let supplementary: Vec<Gid> = supplementary.into_iter().map(Gid::from_raw).collect();
    // order matters: groups and gid while still root, the uid last
    rustix::thread::set_thread_groups(&supplementary).map_err(|_| "groups")?;
    let g = Gid::from_raw(gid);
    rustix::thread::set_thread_res_gid(g, g, g).map_err(|_| "gid")?;
    let u = Uid::from_raw(account.uid);
    rustix::thread::set_thread_res_uid(u, u, u).map_err(|_| "uid")?;
    Ok(gid)
}

fn drop_to(ctx: &mut crate::Ctx, user: &str, account: &Account) -> Result<(), u8> {
    let fail = |ctx: &crate::Ctx, what: &str| {
        ctx.out
            .err(&format!("Could not switch to the '{user}' user ({what})"));
        Err(exit::PRECOND)
    };
    let gid = match take_ids(user, account) {
        Ok(gid) => gid,
        Err(what) => return fail(ctx, what),
    };
    // setuid away from root empties the permitted and effective capability
    // sets; the inheritable set must be cleared by hand (setpriv --inh-caps=-all)
    let none = rustix::thread::CapabilitySet::empty();
    let caps = rustix::thread::CapabilitySets {
        effective: none,
        permitted: none,
        inheritable: none,
    };
    if rustix::thread::set_capabilities(None, caps).is_err() {
        return fail(ctx, "capabilities");
    }
    // and it can never get them back through a setuid binary
    if rustix::thread::set_no_new_privs(true).is_err() {
        return fail(ctx, "no_new_privs");
    }
    if rustix::process::geteuid().as_raw() != account.uid
        || rustix::process::getegid().as_raw() != gid
    {
        return fail(ctx, "verification");
    }
    let home = ctx.paths.data_dir.to_string_lossy().into_owned();
    ctx.child_env = vec![
        ("HOME".into(), home),
        ("USER".into(), user.to_owned()),
        ("LOGNAME".into(), user.to_owned()),
        ("CA_PRIV_DROPPED".into(), "1".into()),
    ];
    Ok(())
}

/// `chown <user>:<user>`: the account's uid and the gid of the group of that
/// name (its primary group if there is none). None if the account is missing.
pub(crate) fn user_group_ids(user: &str) -> Option<(u32, u32)> {
    let (_, a) = passwd_lookup(&|n, _| n == user)?;
    let (named, _) = groups(user, user);
    Some((a.uid, named.unwrap_or(a.gid)))
}

/// The gid of a group by name (`chown root:<group>`).
pub(crate) fn group_id(group: &str) -> Option<u32> {
    groups(group, "").0
}

#[cfg(test)]
mod tests {
    use super::privilege_dropped;

    #[test]
    fn the_drop_mark_counts_only_for_the_ca_account() {
        assert!(privilege_dropped(true, true));
        // anyone else who sets the variable gets no gate skipped
        assert!(!privilege_dropped(true, false));
        assert!(!privilege_dropped(false, true));
        assert!(!privilege_dropped(false, false));
    }
}
