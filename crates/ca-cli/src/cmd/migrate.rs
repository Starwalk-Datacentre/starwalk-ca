//! `ca migrate --layout | --registry` (commands/migrate.sh).
//!
//! `--layout` moves a v0.1/0.2 install (`/opt/ca`, `/root/.step`,
//! `/etc/cron.d/ca-renewal`) into the FHS layout run by the `ca` user.
//! `--registry` upgrades the registry to schema 2 now (any command does it
//! on first use; this one shows the diff with `--dry-run`). Nothing is
//! deleted: the old tree is renamed to `/opt/ca.migrated-<time>`.

use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use ca_core::conf::Config;
use ca_core::json::{self, Value, get, json};
use ca_core::paths::{Layout, Paths};
use ca_core::time::{Utc, now};
use ca_core::{Fail, VERSION, exit};

use super::{confirm, die, flag, print_json, usage};
use crate::Ctx;
use crate::spec::{CommandSpec, Parsed};

/// `cmd_migrate`
pub(super) fn migrate(ctx: &mut Ctx, spec: &CommandSpec, p: &Parsed) -> Result<u8, Fail> {
    let layout = flag(p, "LAYOUT");
    let reg = flag(p, "REG");
    if layout && reg {
        return Err(usage(ctx, spec, "Give --layout or --registry, not both"));
    }
    if reg {
        return migrate_registry(ctx, p);
    }
    if !layout {
        return Err(usage(
            ctx,
            spec,
            "Nothing to do: pass --layout or --registry",
        ));
    }
    migrate_layout(ctx, p)
}

fn migrate_registry(ctx: &mut Ctx, p: &Parsed) -> Result<u8, Fail> {
    if !ctx.paths.registry.is_file() {
        return Err(die(
            exit::PRECOND,
            format!("Registry not found: {}", ctx.paths.registry.display()),
        ));
    }
    let raw = std::fs::read(&ctx.paths.registry).unwrap_or_default();
    let doc = json::parse(&String::from_utf8_lossy(&raw)).unwrap_or(Value::Null);
    let schema = get(&doc, "schema").map_or(1, |v| v.as_i64().unwrap_or(1));
    if schema == 2 {
        if ctx.out.json {
            print_json(
                ctx,
                &json!({"ok": true, "schema": schema, "changed": false}),
            );
        } else {
            ctx.out.ok(&format!(
                "Registry is already schema {schema} — nothing to do"
            ));
        }
        return Ok(exit::OK);
    }
    if schema != 1 {
        return Err(die(
            exit::PRECOND,
            format!("Registry schema {schema} is not one this ca can migrate"),
        ));
    }
    if p.dry_run {
        let tpls = ctx.template_names("services");
        ctx.out.say("[dry-run] registry schema 1 → 2:");
        let new = ca_core::upgrade::v1_to_v2(&doc, &tpls);
        let d = ca_core::diff::unified(
            &json::pretty_sorted(&doc),
            &json::pretty_sorted(&new),
            "registry (schema 1)",
            "registry (schema 2)",
        );
        let indented: String = d.lines().map(|l| format!("    {l}\n")).collect();
        ctx.out.stderr(&indented);
        if ctx.out.json {
            print_json(ctx, &json!({"dry_run": true, "from": 1, "to": 2}));
        }
        return Ok(exit::OK);
    }
    // the shared upgrade-on-first-use path (registry_upgrade_v1); it prints its own messages
    ca_core::registry::require(&ctx.paths)?;
    if ctx.out.json {
        print_json(
            ctx,
            &json!({"ok": true, "from": 1, "schema": 2, "changed": true}),
        );
    }
    Ok(exit::OK)
}

// ── --layout ─────────────────────────────────────────────────────────────────

fn has_systemd() -> bool {
    Path::new("/run/systemd/system").is_dir() && ca_core::secret::have("systemctl")
}

/// `cp -p`: copy with the source's mode, flushed.
fn copy_p(src: &Path, dst: &Path) -> std::io::Result<()> {
    let data = std::fs::read(src)?;
    let mode = std::fs::metadata(src)?.permissions().mode() & 0o7777;
    std::fs::write(dst, &data)?;
    std::fs::set_permissions(dst, std::fs::Permissions::from_mode(mode))
}

/// Replace every occurrence of `from` with `to` in every regular file under
/// `dir` that contains it (`grep -rlF "$from" | xargs sed -i "s|$from|$to|g"`).
fn rewrite_paths_under(dir: &Path, from: &str, to: &str) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for e in rd.flatten() {
        let path = e.path();
        let Ok(m) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if m.is_dir() {
            rewrite_paths_under(&path, from, to);
        } else if m.is_file()
            && let Ok(text) = std::fs::read_to_string(&path)
            && text.contains(from)
        {
            let _ = std::fs::write(&path, text.replace(from, to));
        }
    }
}

/// A `Paths` whose `conf` points straight at the legacy `ca.conf`, for
/// `Config::load_over` (the safe parser, never sourced): the single-directory
/// layout, rooted at `leg`.
fn legacy_paths(leg: &Path) -> Paths {
    let leg = leg.to_path_buf();
    Paths::resolve(
        &move |k| {
            if k == "CA_HOME" {
                Some(leg.display().to_string())
            } else {
                std::env::var(k).ok()
            }
        },
        &|p| p.is_file(),
    )
}

fn io_fail(what: &Path, e: &std::io::Error) -> Fail {
    die(exit::FAIL, format!("Cannot write {}: {e}", what.display()))
}

#[allow(clippy::too_many_lines)]
fn migrate_layout(ctx: &mut Ctx, p: &Parsed) -> Result<u8, Fail> {
    let leg = ctx.paths.legacy_dir.clone();
    let etc = ctx.paths.etc_dir.clone();
    let state = ctx.paths.state_dir.clone();
    let cron = PathBuf::from("/etc/cron.d/ca-renewal");
    let credstore = etc.join("credstore/ca-pass.cred");

    if !leg.join("config/ca.conf").is_file() {
        return Err(die(
            exit::PRECOND,
            format!("No v0.1/0.2 install found in {}", leg.display()),
        ));
    }
    if etc.join("ca.conf").is_file() {
        return Err(die(
            exit::PRECOND,
            format!(
                "{}/ca.conf already exists — this host already uses the new layout",
                etc.display()
            ),
        ));
    }
    let Some((_, ca_gid)) = ca_core::audit::account(&ctx.paths.ca_user) else {
        return Err(die(
            exit::PRECOND,
            format!(
                "System user '{}' missing — run install.sh from the new release first",
                ctx.paths.ca_user
            ),
        ));
    };

    // the legacy config, with the same safe parser (never sourced)
    let old_conf = Config::load_over(
        &legacy_paths(&leg),
        &|w| ctx.out.warn(w),
        Config::from_env(),
    )?;
    let old_cert = old_conf.get("CA_CERT").to_owned();
    let old_chain = old_conf.get("CA_CHAIN").to_owned();
    let old_key = old_conf.get("CA_KEY_ENC").to_owned();
    let old_pass = old_conf.get("CA_PASS_FILE").to_owned();
    let nodes_json = leg.join("config/nodes.json");
    for f in [&old_cert, &old_key, &old_pass] {
        if f.is_empty() || !Path::new(f).is_file() {
            let shown = if f.is_empty() {
                "CA_PASS_FILE (unset)".to_owned()
            } else {
                f.clone()
            };
            return Err(die(
                exit::PRECOND,
                format!("Expected file missing: {shown}"),
            ));
        }
    }
    if !nodes_json.is_file() {
        return Err(die(
            exit::PRECOND,
            format!("Expected file missing: {}", nodes_json.display()),
        ));
    }
    let step_src = old_cert
        .strip_suffix("/certs/root_ca.crt")
        .map(str::to_owned)
        .unwrap_or_default();

    let systemd = has_systemd();
    let store = if systemd && ca_core::secret::have("systemd-creds") {
        "systemd-creds"
    } else {
        "file"
    };

    let now_dt = Utc::from_unix(now());
    let ts = format!(
        "{}T{}Z",
        now_dt.ymd_compact(),
        now_dt.iso().get(11..19).unwrap_or("").replace(':', "")
    );
    let moved = PathBuf::from(format!("{}.migrated-{ts}", leg.display()));
    let nodes_raw = std::fs::read(&nodes_json).unwrap_or_default();
    let nodes_doc = json::parse(&String::from_utf8_lossy(&nodes_raw)).unwrap_or(json!({}));
    let n_nodes = get(&nodes_doc, "nodes")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    let n_routes = get(&nodes_doc, "routes")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);

    let o = &ctx.out;
    o.say("");
    o.say(&format!("  Migration plan ({} → FHS):", leg.display()));
    o.say(&format!(
        "    registry      {}/config/nodes.json ({n_nodes} nodes, {n_routes} routes) → {}/registry.json",
        leg.display(), state.display()
    ));
    o.say(&format!(
        "    node keys     {}/keys/*_ed25519 → {}/keys/  (registry paths rewritten)",
        leg.display(),
        state.display()
    ));
    o.say(&format!(
        "    host keys     {}/config/known_hosts → {}/known_hosts",
        leg.display(),
        state.display()
    ));
    if !step_src.is_empty() {
        o.say(&format!(
            "    step PKI      {step_src} → {}/pki  (copied; original left in place)",
            state.display()
        ));
    }
    o.say(&format!(
        "    CA key        {old_key} → {}/keys/root_ca_key.enc",
        state.display()
    ));
    o.say(&format!(
        "    passphrase    {old_pass} → {}",
        if store == "systemd-creds" {
            format!("sealed with systemd-creds ({})", credstore.display())
        } else {
            format!("{}/secrets/ca-pass", state.display())
        }
    ));
    o.say(&format!(
        "    config        {}/ca.conf (paths rewritten)",
        etc.display()
    ));
    o.say(&format!(
        "    scheduling    {} → ca-renew.timer{}",
        cron.display(),
        if systemd {
            String::new()
        } else {
            " (no systemd: timer not enabled)".to_owned()
        }
    ));
    o.say(&format!(
        "    old tree      {} → {}  (kept for rollback)",
        leg.display(),
        moved.display()
    ));
    o.say("");

    if p.dry_run {
        ctx.out.say("[dry-run] nothing changed");
        if ctx.out.json {
            print_json(
                ctx,
                &json!({"dry_run": true, "nodes": n_nodes, "routes": n_routes, "passphrase_store": store, "step_pki": step_src}),
            );
        }
        return Ok(exit::OK);
    }
    if !confirm(ctx, p, "Migrate now?")? {
        ctx.out.say("Aborted.");
        return Ok(exit::OK);
    }

    // no renewal may run while we copy: take the legacy locks (cron uses them)
    let _renew_lock =
        ca_core::store::Lock::acquire(&leg.join("config/.renew.lock"), Duration::from_secs(120))
            .map_err(|_| {
                die(
                    exit::PRECOND,
                    "A renewal is still running — try again in a minute",
                )
            })?;
    let _reg_lock =
        ca_core::store::Lock::acquire(&leg.join("config/.registry.lock"), Duration::from_secs(30))
            .map_err(|_| {
                die(
                    exit::PRECOND,
                    "The registry is locked by another ca process",
                )
            })?;

    let mut staged: Vec<PathBuf> = Vec::new();
    let r = (|| -> Result<(), Fail> {
        // ── copy state ──
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o750)
            .create(&etc)
            .map_err(|e| io_fail(&etc, &e))?;
        if ca_core::store::is_root() {
            ca_core::store::chown_ids(&etc, 0, ca_gid);
        }
        for d in [
            &state,
            &state.join("keys"),
            &state.join("issued"),
            &state.join("secrets"),
        ] {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(d)
                .map_err(|e| io_fail(d, &e))?;
        }
        staged.push(state.clone());
        staged.push(etc.join("ca.conf"));

        if let Ok(rd) = std::fs::read_dir(leg.join("keys")) {
            for e in rd.flatten() {
                let f = e.path();
                if f.is_file()
                    && let Some(name) = f.file_name()
                {
                    let _ = copy_p(&f, &state.join("keys").join(name));
                }
            }
        }
        let kh_src = leg.join("config/known_hosts");
        if kh_src.is_file() {
            let _ = copy_p(&kh_src, &state.join("known_hosts"));
        }
        if !state.join("known_hosts").is_file() {
            let _ = std::fs::write(state.join("known_hosts"), b"");
        }

        let keys_prefix = format!("{}/", leg.join("keys").display());
        let new_prefix = format!("{}/", state.join("keys").display());
        let mut doc = nodes_doc.clone();
        if let Some(nodes) = doc.get_mut("nodes").and_then(Value::as_array_mut) {
            for n in nodes {
                if let Some(o) = n.as_object_mut()
                    && let Some(key) = o.get("key").and_then(Value::as_str)
                    && let Some(rest) = key.strip_prefix(&keys_prefix)
                {
                    o.insert("key".into(), Value::String(format!("{new_prefix}{rest}")));
                }
            }
        }
        if let Some(o) = doc.as_object_mut()
            && !o.contains_key("routes")
        {
            o.insert("routes".into(), json!([]));
        }
        let reg_path = state.join("registry.json");
        std::fs::write(&reg_path, json::compact(&doc)).map_err(|e| io_fail(&reg_path, &e))?;
        let _ = std::fs::set_permissions(&reg_path, std::fs::Permissions::from_mode(0o600));
        let st_src = leg.join("config/state.json");
        if st_src.is_file() {
            let _ = copy_p(&st_src, &state.join("state.json"));
        }
        ctx.out.ok("Registry and node keys copied");

        let new_cert;
        if !step_src.is_empty() {
            let dst = state.join("pki");
            let _ = std::fs::remove_dir_all(&dst);
            super::backup::copy_tree(Path::new(&step_src), &dst).map_err(|e| io_fail(&dst, &e))?;
            rewrite_paths_under(&dst.join("config"), &step_src, &dst.display().to_string());
            new_cert = dst.join("certs/root_ca.crt");
            ctx.out.ok(&format!("step PKI copied to {}", dst.display()));
        } else {
            let certs_dir = state.join("pki/certs");
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&certs_dir)
                .map_err(|e| io_fail(&certs_dir, &e))?;
            new_cert = certs_dir.join("root_ca.crt");
            copy_p(Path::new(&old_cert), &new_cert).map_err(|e| io_fail(&new_cert, &e))?;
        }
        let new_chain = if old_chain.is_empty() || old_chain == old_cert {
            new_cert.clone()
        } else {
            let dst = state.join("pki/certs/ca_chain.crt");
            copy_p(Path::new(&old_chain), &dst).map_err(|e| io_fail(&dst, &e))?;
            dst
        };
        let key_name = Path::new(&old_key).file_name().map_or_else(
            || "root_ca_key.enc".to_owned(),
            |n| n.to_string_lossy().into_owned(),
        );
        let new_key = state.join("keys").join(&key_name);
        if !new_key.is_file() {
            copy_p(Path::new(&old_key), &new_key).map_err(|e| io_fail(&new_key, &e))?;
        }

        // ── passphrase ──
        let old_pass_secret = ca_core::secret::read_secret(Path::new(&old_pass))
            .ok_or_else(|| die(exit::PRECOND, format!("Cannot read {old_pass}")))?;
        let mut pass_line = String::new();
        if store == "systemd-creds" {
            let cdir = credstore.parent().unwrap_or(Path::new("/"));
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(cdir)
                .map_err(|e| io_fail(cdir, &e))?;
            if !ca_core::secret::creds_encrypt(&old_pass_secret, &credstore) {
                return Err(die(exit::FAIL, "systemd-creds encrypt failed"));
            }
            let _ = std::fs::set_permissions(&credstore, std::fs::Permissions::from_mode(0o600));
            staged.push(credstore.clone());
        } else {
            let pf = state.join("secrets/ca-pass");
            let line = zeroize::Zeroizing::new(format!("{}\n", old_pass_secret.as_str()));
            std::fs::write(&pf, line.as_bytes()).map_err(|e| io_fail(&pf, &e))?;
            let _ = std::fs::set_permissions(&pf, std::fs::Permissions::from_mode(0o600));
            pass_line = format!("CA_PASS_FILE=\"{}\"\n", pf.display());
        }

        // the copied key must still open with the stored passphrase
        let key_bytes = std::fs::read(&new_key).map_err(|e| io_fail(&new_key, &e))?;
        if ca_pki::keys::load_file_bytes(&key_bytes, old_pass_secret.as_bytes()).is_err() {
            return Err(die(
                exit::FAIL,
                format!(
                    "The CA key in {} does not decrypt with the existing passphrase — nothing switched",
                    state.display()
                ),
            ));
        }
        drop(old_pass_secret);

        // ── config ──
        let mut conf_text = format!(
            "# ca.conf — migrated from {} by ca {VERSION} on {}\n",
            leg.display(),
            Utc::from_unix(now()).iso()
        );
        for (key, val) in [
            ("CA_NAME", old_conf.get("CA_NAME")),
            ("CA_DNS", old_conf.get("CA_DNS")),
            ("CA_PROVISIONER", old_conf.get("CA_PROVISIONER")),
        ] {
            if !val.is_empty() {
                conf_text.push_str(&format!("{key}=\"{val}\"\n"));
            }
        }
        conf_text.push_str(&format!(
            "CA_CERT=\"{}\"\nCA_CHAIN=\"{}\"\nCA_KEY_ENC=\"{}\"\n",
            new_cert.display(),
            new_chain.display(),
            new_key.display()
        ));
        conf_text.push_str(&format!("CA_PASS_STORE=\"{store}\"\n"));
        conf_text.push_str(&pass_line);
        let remote_cert_dir = if old_conf.get("REMOTE_CERT_DIR").is_empty() {
            "/etc/certs"
        } else {
            old_conf.get("REMOTE_CERT_DIR")
        };
        conf_text.push_str(&format!(
            "LOCAL_CERT_DIR=\"{}\"\nREMOTE_CERT_DIR=\"{remote_cert_dir}\"\n",
            state.join("issued").display()
        ));
        let conf_path = etc.join("ca.conf");
        std::fs::write(&conf_path, &conf_text).map_err(|e| io_fail(&conf_path, &e))?;

        std::fs::DirBuilder::new()
            .recursive(true)
            .create("/run/ca")
            .map_err(|e| io_fail(Path::new("/run/ca"), &e))?;

        // ownership and systemd wiring (helpers shared with ca init): point them at the new tree
        ctx.paths.layout = Layout::Fhs;
        ctx.paths.config_dir = etc.clone();
        ctx.paths.data_dir = state.clone();
        ctx.paths.run_dir = PathBuf::from("/run/ca");
        ctx.paths.conf = conf_path.clone();
        ctx.paths.credstore = credstore.clone();
        super::init::fix_ownership(ctx)?;
        if store == "systemd-creds" {
            super::init::credential_dropin(&credstore);
        }
        if !get(&doc, "nodes").is_some_and(Value::is_array) {
            return Err(die(exit::FAIL, "Migrated registry is not valid"));
        }
        ctx.out
            .ok(&format!("Config written: {}", conf_path.display()));

        // ── switch over ──
        staged.clear(); // past this point, keep the new tree even if something below fails
        if cron.is_file() {
            let _ = copy_p(&cron, &leg.join("config/cron.d-ca-renewal.bak"));
            let _ = std::fs::remove_file(&cron);
            ctx.out.ok(&format!(
                "Removed {} (copy kept in the migrated tree)",
                cron.display()
            ));
        }
        std::fs::rename(&leg, &moved).map_err(|e| io_fail(&moved, &e))?;
        ctx.out.ok(&format!("Old tree kept at {}", moved.display()));
        if systemd {
            let _ = std::process::Command::new("systemctl")
                .arg("daemon-reload")
                .status();
            let enabled = std::process::Command::new("systemctl")
                .args(["enable", "--now", "ca-renew.timer"])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .is_ok_and(|s| s.success());
            if enabled {
                ctx.out.ok("ca-renew.timer enabled");
            } else {
                ctx.out.warn("Could not enable ca-renew.timer — run install.sh from this release, then: systemctl enable --now ca-renew.timer");
            }
        }
        Ok(())
    })();

    if let Err(f) = r {
        for s in &staged {
            let _ = std::fs::remove_dir_all(s);
            let _ = std::fs::remove_file(s);
        }
        ctx.out.err(&format!(
            "Migration failed — partial copies removed; {} is untouched",
            leg.display()
        ));
        return Err(f);
    }

    if ctx.out.json {
        print_json(
            ctx,
            &json!({"ok": true, "migrated_from": leg.display().to_string(), "kept_at": moved.display().to_string(), "passphrase_store": store}),
        );
        return Ok(exit::OK);
    }
    ctx.out.say(&format!(
        "\n════════════════════════════════════════════════════════\n  Migrated to the FHS layout.\n\n  Check it:      sudo ca list && sudo ca renew --all --dry-run\n  First renew:   sudo systemctl start ca-renew.service && journalctl -u ca-renew -n 30\n  Old files:     {}  (delete once you are happy)\n\n  To roll back:\n    sudo systemctl disable --now ca-renew.timer\n    sudo mv {} {}.rolled-back-{ts} && sudo mv {} {}.rolled-back-{ts}\n    sudo mv {} {}\n    sudo cp {}/config/cron.d-ca-renewal.bak {}\n════════════════════════════════════════════════════════",
        moved.display(), etc.display(), etc.display(), state.display(), state.display(), moved.display(), leg.display(), leg.display(), cron.display()
    ));
    Ok(exit::OK)
}
