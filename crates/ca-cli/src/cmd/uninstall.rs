//! `ca uninstall` (commands/uninstall.sh): remove an `install.sh` installation.
//! Keeps the CA (`/etc/ca`, `/var/lib/ca`) unless `--purge`: re-installing
//! later picks it straight back up. Package installs use apt/dnf remove.

use std::path::{Path, PathBuf};

use ca_core::json::json;
use ca_core::{Fail, exit};

use super::{confirm, die, flag, print_json};
use crate::Ctx;
use crate::spec::Parsed;

fn prefix() -> PathBuf {
    std::env::var("CA_PREFIX")
        .ok()
        .filter(|v| !v.is_empty())
        .map_or_else(|| PathBuf::from("/opt/starwalk-ca"), PathBuf::from)
}

fn old_prefix() -> PathBuf {
    std::env::var("CA_OLD_PREFIX")
        .ok()
        .filter(|v| !v.is_empty())
        .map_or_else(|| PathBuf::from("/opt/ca-control-plane"), PathBuf::from)
}

fn has_systemd() -> bool {
    Path::new("/run/systemd/system").is_dir() && ca_core::secret::have("systemctl")
}

fn systemctl(args: &[&str]) -> bool {
    std::process::Command::new("systemctl")
        .args(args)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// A plain, visible prompt (`read -rp`), None without a terminal.
fn prompt_line(prompt: &str) -> Option<String> {
    use std::io::{BufRead as _, IsTerminal as _, Write as _};
    if !std::io::stdin().is_terminal() {
        return None;
    }
    let mut err = std::io::stderr();
    let _ = err.write_all(prompt.as_bytes());
    let _ = err.flush();
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line).ok()?;
    Some(line.trim_end_matches('\n').to_owned())
}

/// Remove a symlink whose target is under `prefix` or `old_prefix`.
fn remove_link_under(link: &Path, prefix: &Path, old_prefix: &Path) {
    let Ok(target) = std::fs::read_link(link) else {
        return;
    };
    if target.starts_with(prefix) || target.starts_with(old_prefix) {
        let _ = std::fs::remove_file(link);
    }
}

/// `cmd_uninstall`
pub(super) fn uninstall(ctx: &mut Ctx, p: &Parsed) -> Result<u8, Fail> {
    let purge = flag(p, "PURGE");
    let prefix = prefix();
    let old_prefix = old_prefix();

    let real =
        std::fs::canonicalize(&ctx.paths.code_dir).unwrap_or_else(|_| ctx.paths.code_dir.clone());
    let under = |base: &Path| real.starts_with(base.join("releases"));
    if !(under(&prefix) || under(&old_prefix)) {
        if real.starts_with("/usr/lib/starwalk-ca") {
            return Err(die(
                exit::PRECOND,
                "Installed from a package — use: apt remove starwalk-ca (or dnf remove starwalk-ca)",
            ));
        }
        return Err(die(
            exit::PRECOND,
            format!(
                "Running from {}, not an install.sh installation",
                real.display()
            ),
        ));
    }

    let links = super::link::folder(&ctx.paths);
    let o = &ctx.out;
    o.say("");
    o.say(&format!(
        "  Will remove: {}, /usr/bin/ca, shell completions, ca-renew, ca-ha and ca-link services/timers, sysusers/tmpfiles entries",
        prefix.display()
    ));
    if purge {
        o.say(&format!(
            "  {}AND DELETE THE CA:{} {} {} {} /run/ca and the '{}' and '{}' users",
            o.red(),
            o.reset(),
            ctx.paths.config_dir.display(),
            ctx.paths.data_dir.display(),
            links.root().display(),
            ctx.paths.ca_user,
            super::link::ACCOUNT
        ));
        o.say(
            "  The root key and every node key are destroyed. Take a backup first: sudo ca backup",
        );
    } else {
        o.say(&format!(
            "  Keeps:       {} {} (re-install to pick the CA back up)",
            ctx.paths.config_dir.display(),
            ctx.paths.data_dir.display()
        ));
    }
    o.say("");
    if p.dry_run {
        o.say("[dry-run] nothing removed");
        return Ok(exit::OK);
    }
    let question = if purge {
        "Uninstall and purge the CA?"
    } else {
        "Uninstall?"
    };
    if !confirm(ctx, p, question)? {
        ctx.out.say("Aborted.");
        return Ok(exit::OK);
    }
    if purge && !p.yes {
        let typed = prompt_line("  Type PURGE to delete the CA permanently: ").unwrap_or_default();
        if typed != "PURGE" {
            ctx.out.say("Aborted.");
            return Ok(exit::OK);
        }
    }

    if has_systemd() {
        let mut was = Vec::new();
        for unit in ["ca-renew.timer", "ca-ha.timer", super::link::TIMER] {
            if std::process::Command::new("systemctl")
                .args(["is-enabled", "--quiet", unit])
                .status()
                .is_ok_and(|s| s.success())
            {
                was.push(unit);
            }
        }
        if !purge && ctx.paths.data_dir.is_dir() && !was.is_empty() {
            let text: String = was.iter().map(|u| format!("{u}\n")).collect();
            let _ = std::fs::write(ctx.paths.data_dir.join(".timers-enabled"), text);
        }
        systemctl(&[
            "disable",
            "--now",
            "ca-renew.timer",
            "ca-ha.timer",
            super::link::TIMER,
        ]);
        systemctl(&["stop", "ca-renew.service", "ca-ha.service"]);
        systemctl(&["stop", "ca-link.service", "ca-export.service"]);
    }
    for f in [
        "/etc/systemd/system/ca-renew.service",
        "/etc/systemd/system/ca-renew.timer",
        "/etc/systemd/system/ca-ha.service",
        "/etc/systemd/system/ca-ha.timer",
        "/etc/systemd/system/ca-export.service",
        "/etc/systemd/system/ca-link.service",
        "/etc/systemd/system/ca-link.timer",
    ] {
        let _ = std::fs::remove_file(f);
    }
    let _ = std::fs::remove_dir_all("/etc/systemd/system/ca-renew.service.d");
    let _ = std::fs::remove_dir_all("/etc/systemd/system/ca-renew.timer.d");
    if Path::new("/run/systemd/system").is_dir() {
        let _ = std::process::Command::new("systemctl")
            .arg("daemon-reload")
            .status();
    }
    for link in [
        "/usr/bin/ca",
        "/usr/bin/ca-link",
        "/usr/local/bin/ca",
        "/usr/share/bash-completion/completions/ca",
        "/usr/local/share/zsh/site-functions/_ca",
        "/usr/share/zsh/site-functions/_ca",
        "/usr/share/fish/vendor_completions.d/ca.fish",
    ] {
        remove_link_under(Path::new(link), &prefix, &old_prefix);
    }
    for f in [
        "/etc/sysusers.d/starwalk-ca.conf",
        "/etc/tmpfiles.d/starwalk-ca.conf",
        "/etc/sysusers.d/ca-control-plane.conf",
        "/etc/tmpfiles.d/ca-control-plane.conf",
    ] {
        let _ = std::fs::remove_file(f);
    }
    let _ = std::fs::remove_dir_all(&prefix);
    let _ = std::fs::remove_dir_all(&old_prefix);
    ctx.out.ok("Software removed");

    if purge {
        let _ = std::fs::remove_dir_all(&ctx.paths.config_dir);
        let _ = links.remove();
        let _ = std::fs::remove_dir_all(&ctx.paths.data_dir);
        let _ = std::fs::remove_dir_all("/run/ca");
        for user in [ctx.paths.ca_user.as_str(), super::link::ACCOUNT] {
            if ca_core::audit::account(user).is_some() {
                let _ = std::process::Command::new("userdel")
                    .arg(user)
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status();
            }
        }
        ctx.out.ok("CA purged");
        // the directory the audit log lives in is gone: an entry for this run would bring it back
        ctx.audit = Some(false);
    } else {
        ctx.out.say(&format!(
            "    CA kept in {} and {}",
            ctx.paths.config_dir.display(),
            ctx.paths.data_dir.display()
        ));
    }
    if ctx.out.json {
        print_json(ctx, &json!({"ok": true, "purged": purge}));
    }
    Ok(exit::OK)
}
