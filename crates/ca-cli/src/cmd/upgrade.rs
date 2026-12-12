//! `ca upgrade` / `ca update` (commands/upgrade.sh, commands/update.sh): move
//! an install to another release.
//!
//! Tarball installs switch to another release directory. Package installs
//! (.deb/.rpm) get that release's package from GitHub, installed with
//! `apt-get` or `dnf`/`yum` — there is no package repository yet. Either way
//! the download is checked against `SHA256SUMS` (and its sigstore signature
//! when `cosign` is installed) before anything runs, and state is
//! snapshotted first. With no version named, `ca update` finds the newest
//! release and comes back through here.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use ca_core::archive::{self, Entry, Tree};
use ca_core::json::{self, Value, get, json};
use ca_core::time::{Utc, now};
use ca_core::{Fail, VERSION, exit};

use super::{confirm, die, flag, print_json, usage};
use crate::Ctx;
use crate::spec::{CommandSpec, Parsed};

const RENAMED_IN: &str = "1.2.0"; // the first release called Starwalk CA
const RUST_FROM: &str = "2.0.0"; // the first release built from this workspace, not Bash

fn env_path(key: &str, default: &str) -> PathBuf {
    std::env::var(key)
        .ok()
        .filter(|v| !v.is_empty())
        .map_or_else(|| PathBuf::from(default), PathBuf::from)
}

fn prefix() -> PathBuf {
    env_path("CA_PREFIX", "/opt/starwalk-ca")
}
fn old_prefix() -> PathBuf {
    env_path("CA_OLD_PREFIX", "/opt/ca-control-plane")
}
fn release_repo() -> String {
    std::env::var("CA_RELEASE_REPO")
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "Starwalk-Datacentre/starwalk-ca".to_owned())
}
fn snapshot_dir() -> PathBuf {
    env_path("CA_SNAPSHOT_DIR", "/var/backups/starwalk-ca")
}
fn old_snapshot_dir() -> PathBuf {
    env_path("CA_OLD_SNAPSHOT_DIR", "/var/backups/ca-control-plane")
}
fn package_dir() -> PathBuf {
    env_path("CA_PACKAGE_DIR", "/usr/lib/starwalk-ca")
}

fn require_cmd(progs: &[&str]) -> Result<(), Fail> {
    let missing: Vec<&str> = progs
        .iter()
        .copied()
        .filter(|p| !ca_core::secret::have(p))
        .collect();
    if missing.is_empty() {
        Ok(())
    } else {
        Err(die(
            exit::PRECOND,
            format!("Missing required command(s): {}", missing.join(" ")),
        ))
    }
}

// ── version strings ─────────────────────────────────────────────────────────

fn valid_version(s: &str) -> bool {
    let mut parts = s.splitn(3, '.');
    let (Some(a), Some(b), Some(c)) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    if !a.bytes().all(|b| b.is_ascii_digit())
        || a.is_empty()
        || !b.bytes().all(|b| b.is_ascii_digit())
        || b.is_empty()
    {
        return false;
    }
    let (c_num, suffix) = c
        .split_once(['.', '-'])
        .map_or((c, None), |(n, s)| (n, Some(s)));
    if c_num.is_empty() || !c_num.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    match suffix {
        None => true,
        Some(s) => !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.'),
    }
}

/// `sort -V`: alternating runs of digits (compared numerically) and
/// non-digits (compared as text).
fn version_cmp(a: &str, b: &str) -> std::cmp::Ordering {
    fn split(s: &str) -> Vec<(bool, String)> {
        let mut out = Vec::new();
        let mut cur = String::new();
        let mut cur_digit = false;
        for c in s.chars() {
            let is_digit = c.is_ascii_digit();
            if cur.is_empty() {
                cur_digit = is_digit;
                cur.push(c);
            } else if is_digit == cur_digit {
                cur.push(c);
            } else {
                out.push((cur_digit, std::mem::take(&mut cur)));
                cur_digit = is_digit;
                cur.push(c);
            }
        }
        if !cur.is_empty() {
            out.push((cur_digit, cur));
        }
        out
    }
    let (pa, pb) = (split(a), split(b));
    for i in 0..pa.len().max(pb.len()) {
        match (pa.get(i), pb.get(i)) {
            (Some((da, sa)), Some((db, sb))) => {
                let ord = if *da && *db {
                    let na: u128 = sa.parse().unwrap_or(0);
                    let nb: u128 = sb.parse().unwrap_or(0);
                    na.cmp(&nb)
                } else {
                    sa.cmp(sb)
                };
                if ord != std::cmp::Ordering::Equal {
                    return ord;
                }
            }
            (Some(_), None) => return std::cmp::Ordering::Greater,
            (None, Some(_)) => return std::cmp::Ordering::Less,
            (None, None) => unreachable!(),
        }
    }
    std::cmp::Ordering::Equal
}

/// `_upgrade_newer <a> <b>`: is `a` newer than `b`?
fn newer(a: &str, b: &str) -> bool {
    a != b && version_cmp(a, b) == std::cmp::Ordering::Greater
}

/// `_upgrade_before_rename`: released while the project was still CA-Control-Plane.
fn before_rename(v: &str) -> bool {
    v != RENAMED_IN && version_cmp(v, RENAMED_IN) == std::cmp::Ordering::Less
}

/// Is `v` a Rust build (2.0.0 or later)? Bash releases ship one
/// architecture-independent tarball; a Rust release's `ca` is a compiled
/// static binary, so its tarball is one per architecture.
fn is_rust_release(v: &str) -> bool {
    v == RUST_FROM || version_cmp(v, RUST_FROM) != std::cmp::Ordering::Less
}

/// `uname -m`'s own spelling of the architecture this binary was built for
/// (matches the embedded agent's and the release workflow's own naming).
fn arch() -> &'static str {
    std::env::consts::ARCH
}

// ── curl ─────────────────────────────────────────────────────────────────────

/// A probe: stdout captured, stderr silenced, None on a non-zero exit.
fn curl_capture(args: &[&str]) -> Option<String> {
    let out = std::process::Command::new("curl")
        .args(args)
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(
        String::from_utf8_lossy(&out.stdout)
            .trim_end_matches('\n')
            .to_owned(),
    )
}

/// A download (`-o <file>`): stdout/stderr pass through, as a direct `curl` call would.
fn curl_download(args: &[&str]) -> bool {
    std::process::Command::new("curl")
        .args(args)
        .status()
        .is_ok_and(|s| s.success())
}

/// `_upgrade_latest`: the newest release (not a pre-release) of `repo`.
/// `releases/latest`'s redirect costs no API quota; the API is the fallback.
fn latest(repo: &str) -> Option<String> {
    let url = curl_capture(&[
        "-fsSIL",
        "--max-time",
        "30",
        "-o",
        "/dev/null",
        "-w",
        "%{url_effective}",
        &format!("https://github.com/{repo}/releases/latest"),
    ]);
    let mut tag = url
        .as_deref()
        .and_then(|u| u.split_once("/releases/tag/"))
        .map(|(_, t)| t.to_owned())
        .unwrap_or_default();
    if tag.is_empty() {
        let body = curl_capture(&[
            "-fsSL",
            "--max-time",
            "30",
            &format!("https://api.github.com/repos/{repo}/releases/latest"),
        ])
        .unwrap_or_default();
        tag = json::parse(&body)
            .and_then(|d| {
                get(&d, "tag_name")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            })
            .unwrap_or_default();
    }
    let tag = tag.strip_prefix('v').unwrap_or(&tag).to_owned();
    valid_version(&tag).then_some(tag)
}

/// `_upgrade_fetch_sums <version> <dir> [signer]`: the release's SHA256SUMS
/// into `dir`, its sigstore signature checked when cosign is installed.
fn fetch_sums(
    ctx: &Ctx,
    repo: &str,
    version: &str,
    dir: &Path,
    signer: Option<&str>,
) -> Result<(), Fail> {
    let base = format!("https://github.com/{repo}/releases/download/v{version}");
    let sums_path = dir.join("SHA256SUMS");
    if !curl_download(&[
        "-fsSL",
        "-o",
        &sums_path.to_string_lossy(),
        &format!("{base}/SHA256SUMS"),
    ]) {
        return Err(die(
            exit::FAIL,
            format!("Download failed: {base}/SHA256SUMS"),
        ));
    }
    if ca_core::secret::have("cosign") {
        let sig_path = dir.join("SHA256SUMS.sigstore.json");
        if !curl_download(&[
            "-fsSL",
            "-o",
            &sig_path.to_string_lossy(),
            &format!("{base}/SHA256SUMS.sigstore.json"),
        ]) {
            return Err(die(exit::FAIL, "Release has no signature bundle"));
        }
        let signer = signer.unwrap_or(repo);
        let ok = std::process::Command::new("cosign")
            .arg("verify-blob")
            .arg("--bundle")
            .arg(&sig_path)
            .arg("--certificate-identity-regexp")
            .arg(format!(
                "^https://github.com/{signer}/\\.github/workflows/release\\.yml@refs/tags/v"
            ))
            .arg("--certificate-oidc-issuer")
            .arg("https://token.actions.githubusercontent.com")
            .arg(&sums_path)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if !ok {
            return Err(die(
                exit::FAIL,
                "SHA256SUMS signature does not verify — refusing to upgrade",
            ));
        }
        ctx.out.ok("Release signature verified (sigstore)");
    } else {
        ctx.out
            .warn("cosign not installed: checksums verified, signature not checked");
    }
    Ok(())
}

/// `_upgrade_check_sum <file> <SHA256SUMS> [expected]`
fn check_sum(ctx: &Ctx, file: &Path, sums_path: &Path, expected: Option<&str>) -> Result<(), Fail> {
    let fname = file
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let data = std::fs::read(file)
        .map_err(|e| die(exit::FAIL, format!("Cannot read {}: {e}", file.display())))?;
    let actual = ca_pki::keys::sha256_hex(&data).to_ascii_lowercase();
    let expected = match expected {
        Some(e) => e.to_owned(),
        None => {
            let sums_text = std::fs::read_to_string(sums_path).unwrap_or_default();
            sums_text
                .lines()
                .find_map(|l| {
                    let mut it = l.split_whitespace();
                    let sha = it.next()?;
                    let name = it.next()?;
                    (name == fname || name == format!("*{fname}")).then(|| sha.to_owned())
                })
                .ok_or_else(|| {
                    die(
                        exit::FAIL,
                        format!("{fname} is not listed in {}", sums_path.display()),
                    )
                })?
        }
    };
    if actual != expected.to_ascii_lowercase() {
        return Err(die(
            exit::FAIL,
            format!("Checksum mismatch for {fname} — refusing to install it"),
        ));
    }
    ctx.out.ok("Checksum verified");
    Ok(())
}

// ── install kind ─────────────────────────────────────────────────────────────

fn dpkg_installed() -> bool {
    std::process::Command::new("dpkg-query")
        .args(["-W", "-f=${db:Status-Status}", "starwalk-ca"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .is_some_and(|o| String::from_utf8_lossy(&o.stdout).trim() == "installed")
}

fn rpm_installed() -> bool {
    ca_core::secret::have("rpm")
        && std::process::Command::new("rpm")
            .args(["-q", "starwalk-ca"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
}

/// `_upgrade_install_kind`: tarball (install.sh release), deb/rpm (the
/// package), `package` (a package neither dpkg nor rpm owns) or `source`.
fn install_kind(ctx: &Ctx) -> &'static str {
    let real =
        std::fs::canonicalize(&ctx.paths.code_dir).unwrap_or_else(|_| ctx.paths.code_dir.clone());
    let real_s = real.to_string_lossy().into_owned();
    let pkg = package_dir();
    let pkg_s = std::fs::canonicalize(&pkg)
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| pkg.to_string_lossy().into_owned());
    let (prefix, old_prefix) = (prefix(), old_prefix());
    if real_s.starts_with(&format!("{}/releases/", prefix.display()))
        || real_s.starts_with(&format!("{}/releases/", old_prefix.display()))
    {
        return "tarball";
    }
    if real_s == pkg_s
        || real_s.starts_with(&format!("{pkg_s}/"))
        || real_s.starts_with("/usr/lib/starwalk-ca")
        || real_s.starts_with("/usr/lib/ca-control-plane")
    {
        if dpkg_installed() {
            return "deb";
        }
        if rpm_installed() {
            return "rpm";
        }
        return "package";
    }
    "source"
}

fn require_tarball_install(ctx: &Ctx) -> Result<(), Fail> {
    let real =
        std::fs::canonicalize(&ctx.paths.code_dir).unwrap_or_else(|_| ctx.paths.code_dir.clone());
    let real_s = real.to_string_lossy().into_owned();
    let (prefix, old_prefix) = (prefix(), old_prefix());
    if real_s.starts_with(&format!("{}/releases/", prefix.display()))
        || real_s.starts_with(&format!("{}/releases/", old_prefix.display()))
    {
        return Ok(());
    }
    if real_s.starts_with("/usr/lib/starwalk-ca") || real_s.starts_with("/usr/lib/ca-control-plane")
    {
        return Err(die(
            exit::PRECOND,
            "Installed from a package that neither dpkg nor rpm knows — reinstall it",
        ));
    }
    Err(die(
        exit::PRECOND,
        format!(
            "Running from {real_s}, not an install.sh release — update the checkout and re-run install.sh"
        ),
    ))
}

// ── links, swapping releases, running an installer ──────────────────────────

fn remove_link_under(link: &Path, prefix: &Path, old_prefix: &Path) {
    let Ok(target) = std::fs::read_link(link) else {
        return;
    };
    if target.starts_with(prefix) || target.starts_with(old_prefix) {
        let _ = std::fs::remove_file(link);
    }
}

fn completion_links() {
    let prefix = prefix();
    if prefix.join("current/completions").is_dir() {
        return;
    }
    let old_prefix = old_prefix();
    for link in [
        "/usr/share/bash-completion/completions/ca",
        "/usr/local/share/zsh/site-functions/_ca",
    ] {
        remove_link_under(Path::new(link), &prefix, &old_prefix);
    }
}

/// `_upgrade_swap <from> <to>`: move a real directory and leave a link where it was.
fn swap(from: &Path, to: &Path) -> Result<(), Fail> {
    let from_is_plain_dir =
        std::fs::symlink_metadata(from).is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink());
    if !from_is_plain_dir {
        return Ok(());
    }
    if std::fs::symlink_metadata(to).is_ok_and(|m| m.file_type().is_symlink()) {
        let _ = std::fs::remove_file(to);
    }
    if std::fs::symlink_metadata(to).is_ok() {
        return Err(die(
            exit::PRECOND,
            format!(
                "Both {} and {} exist — move one of them away, then run this again",
                from.display(),
                to.display()
            ),
        ));
    }
    let fail = || {
        die(
            exit::FAIL,
            format!("Could not move {} to {}", from.display(), to.display()),
        )
    };
    std::fs::rename(from, to).map_err(|_| fail())?;
    std::os::unix::fs::symlink(to, from).map_err(|_| fail())?;
    Ok(())
}

fn run_bash_script(script: &Path, args: &[&str]) -> bool {
    std::process::Command::new("bash")
        .arg(script)
        .args(args)
        .stdout(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// `_upgrade_install <release dir>`: run that release's installer. One from
/// before the rename only knows the old paths, so the directories move back
/// first; the links left at the new paths keep this running command working.
fn install_release(dir: &Path) -> bool {
    let text = std::fs::read_to_string(dir.join("install.sh")).unwrap_or_default();
    let is_old = text
        .lines()
        .any(|l| l == "PREFIX=\"/opt/ca-control-plane\"");
    if !is_old {
        return run_bash_script(&dir.join("install.sh"), &["--no-deps"]);
    }
    let (prefix, old_prefix) = (prefix(), old_prefix());
    let (snap, old_snap) = (snapshot_dir(), old_snapshot_dir());
    if swap(&prefix, &old_prefix).is_err() {
        return false;
    }
    let _ = swap(&snap, &old_snap);
    let mut dir = dir.to_path_buf();
    if let Ok(rest) = dir.strip_prefix(&prefix) {
        dir = old_prefix.join(rest);
    }
    if !run_bash_script(&dir.join("install.sh"), &["--no-deps"]) {
        let _ = swap(&old_prefix, &prefix);
        let _ = swap(&old_snap, &snap);
        return false;
    }
    let sys_etc = std::env::var("CA_SYSTEM_ETC")
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "/etc".to_owned());
    let _ = std::fs::remove_file(format!("{sys_etc}/sysusers.d/starwalk-ca.conf"));
    let _ = std::fs::remove_file(format!("{sys_etc}/tmpfiles.d/starwalk-ca.conf"));
    true
}

// ── snapshot, prune ──────────────────────────────────────────────────────────

fn ts_now() -> String {
    let d = Utc::from_unix(now());
    format!(
        "{}T{}Z",
        d.ymd_compact(),
        d.iso().get(11..19).unwrap_or("").replace(':', "")
    )
}

fn collect_into(dir: &Path, rel: &str, tree: &mut Tree) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<_> = rd.flatten().collect();
    entries.sort_by_key(std::fs::DirEntry::file_name);
    for e in entries {
        let name = e.file_name().to_string_lossy().into_owned();
        let r = format!("{rel}/{name}");
        let Ok(m) = std::fs::symlink_metadata(e.path()) else {
            continue;
        };
        let mode = m.permissions().mode() & 0o777;
        if m.is_dir() {
            tree.insert(
                r.clone(),
                Entry {
                    dir: true,
                    mode,
                    mtime: 0,
                    data: Vec::new(),
                },
            );
            collect_into(&e.path(), &r, tree);
        } else if m.is_file()
            && let Ok(data) = std::fs::read(e.path())
        {
            tree.insert(
                r,
                Entry {
                    dir: false,
                    mode,
                    mtime: 0,
                    data,
                },
            );
        }
    }
}

/// Local, same-host snapshot of state (not a portable backup: sealed
/// credentials stay sealed). Keeps the newest 5.
fn snapshot(ctx: &Ctx, from: &str, to: &str) -> Result<PathBuf, Fail> {
    let dir = snapshot_dir();
    std::fs::create_dir_all(&dir)
        .map_err(|e| die(exit::FAIL, format!("Could not snapshot state: {e}")))?;
    let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
    let path = dir.join(format!("pre-upgrade-{from}-to-{to}-{}.tar", ts_now()));
    let mut tree = Tree::new();
    for p in [&ctx.paths.etc_dir, &ctx.paths.state_dir] {
        if p.is_dir() {
            let rel = p.to_string_lossy().trim_start_matches('/').to_owned();
            if !rel.is_empty() && !tree.contains_key(&rel) {
                tree.insert(
                    rel.clone(),
                    Entry {
                        dir: true,
                        mode: 0o755,
                        mtime: 0,
                        data: Vec::new(),
                    },
                );
                collect_into(p, &rel, &mut tree);
            }
        }
    }
    let data = archive::tar(&tree, 0o755, 0, (0, 0));
    std::fs::write(&path, data).map_err(|e| {
        die(
            exit::FAIL,
            format!("Could not snapshot state to {}: {e}", path.display()),
        )
    })?;
    // keep the newest 5
    if let Ok(rd) = std::fs::read_dir(&dir) {
        let mut files: Vec<(PathBuf, std::time::SystemTime)> = rd
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with("pre-upgrade-"))
            .filter_map(|e| Some((e.path(), e.metadata().ok()?.modified().ok()?)))
            .collect();
        files.sort_by_key(|f| std::cmp::Reverse(f.1));
        for (p, _) in files.into_iter().skip(5) {
            let _ = std::fs::remove_file(p);
        }
    }
    let _ = ctx;
    Ok(path)
}

/// Keep current, previous and the two newest others.
fn prune(prefix: &Path) {
    let cur = std::fs::read_link(prefix.join("current")).ok().map(|p| {
        p.to_string_lossy()
            .trim_start_matches("releases/")
            .to_owned()
    });
    let prev = std::fs::read_link(prefix.join("previous")).ok().map(|p| {
        p.to_string_lossy()
            .trim_start_matches("releases/")
            .to_owned()
    });
    let releases_dir = prefix.join("releases");
    let Ok(rd) = std::fs::read_dir(&releases_dir) else {
        return;
    };
    let mut entries: Vec<(PathBuf, std::time::SystemTime)> = rd
        .flatten()
        .filter_map(|e| Some((e.path(), e.metadata().ok()?.modified().ok()?)))
        .collect();
    entries.sort_by_key(|e| std::cmp::Reverse(e.1));
    let keep: Vec<String> = entries
        .iter()
        .take(2)
        .filter_map(|(p, _)| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .collect();
    for (path, _) in &entries {
        let Some(name) = path.file_name().map(|n| n.to_string_lossy().into_owned()) else {
            continue;
        };
        if Some(&name) == cur.as_ref() || Some(&name) == prev.as_ref() || keep.contains(&name) {
            continue;
        }
        let _ = std::fs::remove_dir_all(path);
    }
}

// ── extracting a downloaded tarball ──────────────────────────────────────────

/// Write a [`Tree`] under `root` on disk (the tarball's own modes; owner and
/// mtimes are not this archive's business).
fn unpack_tree(tree: &Tree, root: &Path) -> std::io::Result<()> {
    for (p, e) in tree {
        let target = root.join(p);
        if e.dir {
            std::fs::create_dir_all(&target)?;
        } else {
            if let Some(parent) = target.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(&target, &e.data)?;
        }
        let _ = std::fs::set_permissions(&target, std::fs::Permissions::from_mode(e.mode));
    }
    Ok(())
}

/// `tar -xzf <tarball>`, then the top-level directory holding `install.sh`
/// (`find -mindepth 2 -maxdepth 2 -name install.sh`).
fn extract_release(tarball: &Path, work: &Path) -> Result<PathBuf, Fail> {
    let data = std::fs::read(tarball).map_err(|e| {
        die(
            exit::FAIL,
            format!("Cannot read {}: {e}", tarball.display()),
        )
    })?;
    let gz = archive::gunzip(&data, 1 << 30).map_err(|_| die(exit::FAIL, "Not a valid tarball"))?;
    let tree = archive::untar(
        &gz,
        archive::Limits {
            max_bytes: 1 << 30,
            max_entries: 200_000,
        },
    )
    .map_err(|_| die(exit::FAIL, "Not a valid tarball"))?;
    unpack_tree(&tree, work)
        .map_err(|e| die(exit::FAIL, format!("Cannot unpack the tarball: {e}")))?;
    let top = tree
        .keys()
        .filter_map(|p| {
            let (dir, file) = p.rsplit_once('/')?;
            (file == "install.sh" && !dir.contains('/')).then(|| dir.to_owned())
        })
        .next();
    let Some(top) = top else {
        return Err(die(
            exit::FAIL,
            "Tarball does not contain a Starwalk CA release",
        ));
    };
    let top = work.join(top);
    if !top.join("lib/core.sh").is_file() {
        return Err(die(
            exit::FAIL,
            "Tarball does not contain a Starwalk CA release",
        ));
    }
    Ok(top)
}

fn release_version(top: &Path) -> Option<String> {
    let text = std::fs::read_to_string(top.join("lib/core.sh")).ok()?;
    text.lines()
        .find_map(|l| {
            l.strip_prefix("CA_VERSION=\"")
                .and_then(|r| r.strip_suffix('"'))
        })
        .map(str::to_owned)
}

// ── package installs ─────────────────────────────────────────────────────────

/// `_upgrade_package <deb|rpm> <version> [force]`
fn install_package(
    ctx: &mut Ctx,
    p: &Parsed,
    kind: &str,
    version: &str,
    force: bool,
) -> Result<u8, Fail> {
    let version = version.strip_prefix('v').unwrap_or(version).to_owned();
    let current = VERSION.to_owned();
    if !valid_version(&version) {
        return Err(die(exit::USAGE, format!("Not a version: {version}")));
    }
    if before_rename(&version) {
        return Err(die(
            exit::PRECOND,
            "Releases before 1.2.0 were packaged as ca-control-plane, and installing one would replace this package and leave the renewal timer disabled. Install it by hand if you must (docs/migration.md), then: sudo systemctl enable --now ca-renew.timer",
        ));
    }
    if version == current && !force {
        ctx.out
            .ok(&format!("Already on {version} (use --force to reinstall)"));
        if ctx.out.json {
            print_json(
                ctx,
                &json!({"ok": true, "from": current, "to": current, "changed": false}),
            );
        }
        return Ok(exit::OK);
    }
    require_cmd(&["curl"])?;
    let repo = release_repo();
    if kind == "deb" {
        require_cmd(&["apt-get", "dpkg-deb"])?;
    } else {
        require_cmd(&["rpm"])?;
    }
    let pm = if kind == "rpm" {
        if ca_core::secret::have("dnf") {
            "dnf"
        } else if ca_core::secret::have("yum") {
            "yum"
        } else {
            return Err(die(exit::PRECOND, "Neither dnf nor yum is installed"));
        }
    } else {
        ""
    };

    let work = tempdir()?;
    let _cleanup = Cleanup(work.clone());
    let _ = std::fs::set_permissions(&work, std::fs::Permissions::from_mode(0o755));
    ctx.out.info(&format!(
        "Downloading the v{version} {kind} package from {repo}..."
    ));
    fetch_sums(ctx, &repo, &version, &work, None)?;
    let sums_text = std::fs::read_to_string(work.join("SHA256SUMS")).unwrap_or_default();
    let asset = sums_text
        .lines()
        .filter_map(|l| l.split_whitespace().nth(1))
        .map(|f| f.strip_prefix('*').unwrap_or(f))
        .find(|f| package_asset_matches(f, kind, &version, arch()))
        .map(str::to_owned);
    let Some(asset) = asset else {
        return Err(die(
            exit::FAIL,
            format!("Release v{version} has no {kind} package"),
        ));
    };
    let file = work.join(&asset);
    if !curl_download(&[
        "-fsSL",
        "-o",
        &file.to_string_lossy(),
        &format!("https://github.com/{repo}/releases/download/v{version}/{asset}"),
    ]) {
        return Err(die(exit::FAIL, format!("Download failed: {asset}")));
    }
    check_sum(ctx, &file, &work.join("SHA256SUMS"), None)?;
    let _ = std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644));

    // it must be the package it claims to be
    let (name, pv) = if kind == "deb" {
        (dpkg_field(&file, "Package"), dpkg_field(&file, "Version"))
    } else {
        (rpm_field(&file, "%{NAME}"), rpm_field(&file, "%{VERSION}"))
    };
    if name.as_deref() != Some("starwalk-ca") {
        return Err(die(
            exit::FAIL,
            format!(
                "{asset} is not the starwalk-ca package (it says '{}') — refusing to install it",
                name.unwrap_or_else(|| "nothing".to_owned())
            ),
        ));
    }
    let pv = pv.unwrap_or_default();
    let bare_version = version.split(['-', '+']).next().unwrap_or(&version);
    if !pv.replace('~', "-").starts_with(bare_version) {
        return Err(die(
            exit::FAIL,
            format!("{asset} is version '{pv}', not {version} — refusing to install it"),
        ));
    }

    let how = if version == current {
        "reinstall"
    } else if newer(&current, &version) {
        "downgrade"
    } else {
        "upgrade"
    };
    let (verb, done) = match how {
        "downgrade" => ("Downgrade", "Downgraded"),
        "reinstall" => ("Reinstall", "Reinstalled"),
        _ => ("Upgrade", "Upgraded"),
    };
    ctx.out
        .say(&format!("  {verb}: {current} → {version} ({kind} package)"));
    if p.dry_run {
        ctx.out.say("[dry-run] verified, nothing installed");
        return Ok(exit::OK);
    }
    if !confirm(ctx, p, &format!("Install {version}?"))? {
        ctx.out.say("Aborted.");
        return Ok(exit::OK);
    }

    let snap = snapshot(ctx, &current, &version)?;
    let log = work.join("install.log");
    let rc = if kind == "deb" {
        let mut a = vec!["install", "-y", "-q", "--allow-downgrades"];
        if how == "reinstall" {
            a.push("--reinstall");
        }
        a.push(file.to_str().unwrap_or_default());
        run_logged(
            "apt-get",
            &a,
            &log,
            Some(("DEBIAN_FRONTEND", "noninteractive")),
        )
    } else {
        let op = if how == "downgrade" {
            "downgrade"
        } else if how == "reinstall" {
            "reinstall"
        } else {
            "install"
        };
        run_logged(
            pm,
            &[op, "-y", "-q", file.to_str().unwrap_or_default()],
            &log,
            None,
        )
    };
    if rc != 0 {
        if let Ok(tail) = std::fs::read_to_string(&log) {
            ctx.out.stderr(&tail_lines(&tail, 20));
        }
        return Err(die(
            exit::FAIL,
            format!(
                "Installing {asset} failed — still on {current}. Snapshot: {}",
                snap.display()
            ),
        ));
    }
    ctx.out
        .ok(&format!("{done} {current} → {version} ({kind} package)"));
    ctx.out
        .say(&format!("    State snapshot: {}", snap.display()));
    ctx.out
        .say(&format!("    To go back: sudo ca upgrade {current}"));
    if ctx.out.json {
        print_json(
            ctx,
            &json!({"ok": true, "from": current, "to": version, "changed": true, "package": kind, "snapshot": snap.display().to_string()}),
        );
    }
    Ok(exit::OK)
}

/// Is `name` the release's package for this install? 1.2.x shipped one
/// architecture-independent package (`starwalk-ca_<v>_all.deb`,
/// `starwalk-ca-<v>-1.noarch.rpm`). 2.0 and later ship a compiled `ca`, so one
/// package per architecture, named the way nfpm names them
/// (`starwalk-ca_<v>_amd64.deb`, `starwalk-ca-<v>-1.x86_64.rpm`).
fn package_asset_matches(name: &str, kind: &str, version: &str, arch: &str) -> bool {
    let (deb_arch, rpm_arch) = if is_rust_release(version) {
        match arch {
            "x86_64" => ("amd64", "x86_64"),
            "aarch64" => ("arm64", "aarch64"),
            _ => return false,
        }
    } else {
        ("all", "noarch")
    };
    let (prefix, suffix) = if kind == "deb" {
        ("starwalk-ca_", format!("_{deb_arch}.deb"))
    } else {
        ("starwalk-ca-", format!(".{rpm_arch}.rpm"))
    };
    name.len() > prefix.len() + suffix.len()
        && name.starts_with(prefix)
        && name.ends_with(&suffix)
        && !name[prefix.len()..name.len() - suffix.len()].contains(['/', ' '])
}

fn dpkg_field(file: &Path, field: &str) -> Option<String> {
    let out = std::process::Command::new("dpkg-deb")
        .args(["-f", file.to_str()?, field])
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim_end().to_owned())
}

fn rpm_field(file: &Path, qf: &str) -> Option<String> {
    let out = std::process::Command::new("rpm")
        .args(["-qp", "--qf", qf, file.to_str()?])
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim_end().to_owned())
}

fn run_logged(prog: &str, args: &[&str], log: &Path, env: Option<(&str, &str)>) -> i32 {
    let mut cmd = std::process::Command::new(prog);
    cmd.args(args);
    if let Some((k, v)) = env {
        cmd.env(k, v);
    }
    let Ok(f) = std::fs::File::create(log) else {
        return 1;
    };
    let Ok(f2) = f.try_clone() else { return 1 };
    cmd.stdout(f).stderr(f2);
    cmd.status().ok().and_then(|s| s.code()).unwrap_or(1)
}

fn tail_lines(text: &str, n: usize) -> String {
    let lines: Vec<&str> = text.lines().collect();
    lines
        .get(lines.len().saturating_sub(n)..)
        .unwrap_or(&lines)
        .iter()
        .map(|l| format!("{l}\n"))
        .collect()
}

struct Cleanup(PathBuf);
impl Drop for Cleanup {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// `mktemp -d`: a fresh, uniquely named directory under the system temp dir.
fn tempdir() -> Result<PathBuf, Fail> {
    let base = std::env::temp_dir();
    let pid = std::process::id();
    for n in 0..1000u32 {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let p = base.join(format!("ca-upgrade-{pid}-{n}-{nanos:x}"));
        if std::fs::create_dir(&p).is_ok() {
            return Ok(p);
        }
    }
    Err(die(exit::FAIL, "Could not make a temporary directory"))
}

// ── the two commands ─────────────────────────────────────────────────────────

/// Everything `cmd_upgrade` does once a target is known (an explicit
/// `VERSION`/`--file`, or the one `ca update` resolved): kind dispatch,
/// `--rollback`/`--list`, download or `--file`, verify, confirm, install.
#[allow(clippy::too_many_arguments)]
fn upgrade_core(
    ctx: &mut Ctx,
    p: &Parsed,
    version_arg: &str,
    file: &str,
    sha: &str,
    checksums: &str,
    rollback: bool,
    list: bool,
    force: bool,
) -> Result<u8, Fail> {
    let kind = install_kind(ctx);
    if kind == "deb" || kind == "rpm" {
        if rollback {
            return Err(die(
                exit::PRECOND,
                "A package install keeps one version: go back by installing the one you want: sudo ca upgrade <version>",
            ));
        }
        if !file.is_empty() {
            let msg = if kind == "deb" {
                "--file is for tarball installs; install a downloaded package with: sudo apt install ./<file>.deb"
            } else {
                "--file is for tarball installs; install a downloaded package with: sudo dnf install ./<file>.rpm"
            };
            return Err(die(exit::USAGE, msg));
        }
        if list {
            ctx.out
                .say(&format!("  {VERSION} (installed {kind} package)"));
            if ctx.out.json {
                print_json(
                    ctx,
                    &json!({"current": VERSION, "previous": Value::Null, "releases": [VERSION], "package": kind}),
                );
            }
            return Ok(exit::OK);
        }
        return install_package(ctx, p, kind, version_arg, force);
    }

    require_tarball_install(ctx)?;
    let prefix = prefix();
    let read_rel = |name: &str| -> String {
        std::fs::read_link(prefix.join(name))
            .ok()
            .map(|p| {
                p.to_string_lossy()
                    .trim_start_matches("releases/")
                    .to_owned()
            })
            .unwrap_or_default()
    };
    let current = read_rel("current");
    let previous = read_rel("previous");

    if list {
        let mut names: Vec<String> = std::fs::read_dir(prefix.join("releases"))
            .map(|rd| {
                rd.flatten()
                    .filter_map(|e| e.file_name().into_string().ok())
                    .collect()
            })
            .unwrap_or_default();
        names.sort();
        for r in &names {
            let mark = if *r == current {
                " (current)"
            } else if *r == previous {
                " (previous)"
            } else {
                ""
            };
            ctx.out.say(&format!("  {r}{mark}"));
        }
        if ctx.out.json {
            print_json(
                ctx,
                &json!({"current": current, "previous": previous, "releases": names}),
            );
        }
        return Ok(exit::OK);
    }

    if rollback {
        if previous.is_empty()
            || !prefix
                .join("releases")
                .join(&previous)
                .join("install.sh")
                .is_file()
        {
            return Err(die(exit::PRECOND, "No previous release to roll back to"));
        }
        ctx.out.say(&format!("  Roll back: {current} → {previous}"));
        if p.dry_run {
            ctx.out.say("[dry-run] nothing changed");
            return Ok(exit::OK);
        }
        if !confirm(ctx, p, &format!("Roll back to {previous}?"))? {
            ctx.out.say("Aborted.");
            return Ok(exit::OK);
        }
        let snap = snapshot(ctx, &current, &previous)?;
        if !install_release(&prefix.join("releases").join(&previous)) {
            return Err(die(exit::FAIL, "Rollback installer failed"));
        }
        completion_links();
        ctx.out.ok(&format!(
            "Rolled back to {previous} (snapshot: {})",
            snap.display()
        ));
        if ctx.out.json {
            print_json(ctx, &json!({"ok": true, "from": current, "to": previous}));
        }
        return Ok(exit::OK);
    }

    let work = tempdir()?;
    let _cleanup = Cleanup(work.clone());

    let tarball: PathBuf;
    let mut checksums_path = checksums.to_owned();
    if !file.is_empty() {
        if !Path::new(file).is_file() {
            return Err(die(exit::USAGE, format!("Cannot read {file}")));
        }
        tarball = PathBuf::from(file);
        if sha.is_empty() && checksums_path.is_empty() {
            let candidate = Path::new(file)
                .parent()
                .unwrap_or(Path::new("."))
                .join("SHA256SUMS");
            if candidate.is_file() {
                checksums_path = candidate.to_string_lossy().into_owned();
            }
        }
        if sha.is_empty() && checksums_path.is_empty() {
            return Err(die(
                exit::USAGE,
                "Give --sha256 or --checksums: release tarballs are never installed unverified",
            ));
        }
    } else {
        let v = version_arg.strip_prefix('v').unwrap_or(version_arg);
        if !valid_version(v) {
            return Err(die(exit::USAGE, format!("Not a version: {v}")));
        }
        require_cmd(&["curl"])?;
        let repo = release_repo();
        let base = format!("https://github.com/{repo}/releases/download/v{v}");
        let (asset, signer) = if before_rename(v) {
            let signer = (repo == "Starwalk-Datacentre/starwalk-ca").then(|| {
                "(Starwalk-Datacentre/starwalk-ca|Starwalk-Datacentre/CA-Control-Plane)".to_owned()
            });
            (format!("ca-control-plane-{v}.tar.gz"), signer)
        } else if is_rust_release(v) {
            (format!("starwalk-ca-{v}-{}.tar.gz", arch()), None)
        } else {
            (format!("starwalk-ca-{v}.tar.gz"), None)
        };
        let tb = work.join(&asset);
        ctx.out.info(&format!("Downloading v{v} from {repo}..."));
        if !curl_download(&[
            "-fsSL",
            "-o",
            &tb.to_string_lossy(),
            &format!("{base}/{asset}"),
        ]) {
            return Err(die(exit::FAIL, format!("Download failed: {base}/{asset}")));
        }
        fetch_sums(ctx, &repo, v, &work, signer.as_deref())?;
        checksums_path = work.join("SHA256SUMS").to_string_lossy().into_owned();
        tarball = tb;
    }

    check_sum(
        ctx,
        &tarball,
        Path::new(&checksums_path),
        (!sha.is_empty()).then_some(sha),
    )?;

    let top = extract_release(&tarball, &work)?;
    let Some(new) = release_version(&top) else {
        return Err(die(exit::FAIL, "Cannot read the release version"));
    };
    if new == current && !force {
        ctx.out
            .ok(&format!("Already on {new} (use --force to reinstall)"));
        return Ok(exit::OK);
    }

    ctx.out.say(&format!("  Upgrade: {current} → {new}"));
    if p.dry_run {
        ctx.out.say("[dry-run] verified, nothing installed");
        return Ok(exit::OK);
    }
    if !confirm(ctx, p, &format!("Install {new}?"))? {
        ctx.out.say("Aborted.");
        return Ok(exit::OK);
    }

    let snap = snapshot(ctx, &current, &new)?;
    if !install_release(&top) {
        return Err(die(
            exit::FAIL,
            format!(
                "Installer for {new} failed — still on {current}. Snapshot: {}",
                snap.display()
            ),
        ));
    }
    completion_links();
    prune(&prefix);
    ctx.out.ok(&format!(
        "Upgraded {current} → {new} (rollback: sudo ca upgrade --rollback)"
    ));
    ctx.out
        .say(&format!("    State snapshot: {}", snap.display()));
    if ctx.out.json {
        print_json(
            ctx,
            &json!({"ok": true, "from": current, "to": new, "snapshot": snap.display().to_string()}),
        );
    }
    Ok(exit::OK)
}

/// `cmd_upgrade`
pub(super) fn upgrade(ctx: &mut Ctx, spec: &CommandSpec, p: &Parsed) -> Result<u8, Fail> {
    let version_arg = p.get("VERSION").to_owned();
    let file = p.get("FILE").to_owned();
    let sha = p.get("SHA").to_owned();
    let checksums = p.get("CHECKSUMS").to_owned();
    let rollback = flag(p, "ROLLBACK");
    let list = flag(p, "LIST");
    let force = flag(p, "FORCE");

    if version_arg.is_empty() && file.is_empty() && !rollback && !list {
        if !sha.is_empty() || !checksums.is_empty() {
            return Err(usage(ctx, spec, "--sha256 and --checksums go with --file"));
        }
        return update_with_force(ctx, spec, p, force);
    }
    upgrade_core(
        ctx,
        p,
        &version_arg,
        &file,
        &sha,
        &checksums,
        rollback,
        list,
        force,
    )
}

/// `cmd_update`
pub(super) fn update(ctx: &mut Ctx, spec: &CommandSpec, p: &Parsed) -> Result<u8, Fail> {
    update_with_force(ctx, spec, p, flag(p, "FORCE"))
}

fn update_with_force(
    ctx: &mut Ctx,
    spec: &CommandSpec,
    p: &Parsed,
    force: bool,
) -> Result<u8, Fail> {
    let check = flag(p, "CHECK");
    require_cmd(&["curl"])?;

    let current = VERSION.to_owned();
    let repo = release_repo();
    let Some(latest_v) = latest(&repo) else {
        return Err(die(
            exit::FAIL,
            format!(
                "Could not find the newest release of {repo} on GitHub (no network, or GitHub unreachable). A given release: sudo ca upgrade <version>"
            ),
        ));
    };
    let available = newer(&latest_v, &current);
    let ahead = newer(&current, &latest_v);
    let notes = format!("https://github.com/{repo}/releases/tag/v{latest_v}");
    let kind = install_kind(ctx);

    if check {
        if ctx.out.json {
            print_json(
                ctx,
                &json!({"current": current, "latest": latest_v, "update_available": available, "install": kind, "release_notes": notes}),
            );
        } else if available {
            ctx.out
                .say(&format!("  Update available: {current} → {latest_v}"));
            ctx.out.say(&format!("    Release notes: {notes}"));
            ctx.out.say("    Install it:    sudo ca update");
        } else if ahead {
            ctx.out.ok(&format!(
                "Ahead of the newest release ({current}; newest is {latest_v})"
            ));
        } else {
            ctx.out.ok(&format!("Up to date ({current})"));
        }
        return Ok(exit::OK);
    }

    match kind {
        "tarball" | "deb" | "rpm" => {}
        "package" => {
            return Err(die(
                exit::PRECOND,
                "Installed from a package that neither dpkg nor rpm knows — reinstall it",
            ));
        }
        _ => {
            let real = std::fs::canonicalize(&ctx.paths.code_dir)
                .unwrap_or_else(|_| ctx.paths.code_dir.clone());
            return Err(die(
                exit::PRECOND,
                format!(
                    "Running from {}, not an installed release — update the checkout and re-run install.sh",
                    real.display()
                ),
            ));
        }
    }
    if ahead || (!available && !force) {
        if ahead {
            ctx.out.ok(&format!(
                "Ahead of the newest release ({current}; newest is {latest_v}) — nothing to do"
            ));
        } else {
            ctx.out.ok(&format!("Up to date ({current})"));
        }
        if ctx.out.json {
            print_json(
                ctx,
                &json!({"ok": true, "from": current, "to": current, "latest": latest_v, "changed": false}),
            );
        }
        return Ok(exit::OK);
    }

    if available {
        ctx.out.say(&format!(
            "  Newest release: {latest_v} (installed: {current}) — notes: {notes}"
        ));
    }
    // --yes, --dry-run and --json are global and carry over
    let _ = spec;
    upgrade_core(ctx, p, &latest_v, "", "", "", false, false, force)
}

#[cfg(test)]
mod tests {
    use super::{is_rust_release, package_asset_matches};

    #[test]
    fn package_asset_is_per_architecture_from_2_0_0() {
        // 1.2.x: one package for every architecture
        assert!(package_asset_matches(
            "starwalk-ca_1.2.2_all.deb",
            "deb",
            "1.2.2",
            "x86_64"
        ));
        assert!(package_asset_matches(
            "starwalk-ca-1.2.2-1.noarch.rpm",
            "rpm",
            "1.2.2",
            "aarch64"
        ));
        assert!(!package_asset_matches(
            "starwalk-ca_1.2.2_amd64.deb",
            "deb",
            "1.2.2",
            "x86_64"
        ));
        // 2.0 and later: the package built for this machine, never another architecture's
        assert!(package_asset_matches(
            "starwalk-ca_2.0.1_amd64.deb",
            "deb",
            "2.0.1",
            "x86_64"
        ));
        assert!(package_asset_matches(
            "starwalk-ca_2.0.1_arm64.deb",
            "deb",
            "2.0.1",
            "aarch64"
        ));
        assert!(package_asset_matches(
            "starwalk-ca-2.0.1-1.x86_64.rpm",
            "rpm",
            "2.0.1",
            "x86_64"
        ));
        assert!(package_asset_matches(
            "starwalk-ca-2.0.1-1.aarch64.rpm",
            "rpm",
            "2.0.1",
            "aarch64"
        ));
        assert!(!package_asset_matches(
            "starwalk-ca_2.0.1_arm64.deb",
            "deb",
            "2.0.1",
            "x86_64"
        ));
        assert!(!package_asset_matches(
            "starwalk-ca-2.0.1-1.aarch64.rpm",
            "rpm",
            "2.0.1",
            "x86_64"
        ));
        assert!(!package_asset_matches(
            "starwalk-ca_2.0.1_all.deb",
            "deb",
            "2.0.1",
            "x86_64"
        ));
        assert!(!package_asset_matches(
            "starwalk-ca_2.0.1_amd64.deb",
            "deb",
            "2.0.1",
            "riscv64"
        ));
        // other release files, and names with a path or a space in them
        assert!(!package_asset_matches(
            "starwalk-ca-2.0.1-x86_64.tar.gz",
            "rpm",
            "2.0.1",
            "x86_64"
        ));
        assert!(!package_asset_matches(
            "starwalk-ca_2.0.1_amd64.deb",
            "rpm",
            "2.0.1",
            "x86_64"
        ));
        assert!(!package_asset_matches(
            "starwalk-ca_x/y_amd64.deb",
            "deb",
            "2.0.1",
            "x86_64"
        ));
        assert!(!package_asset_matches(
            "starwalk-ca_ _amd64.deb",
            "deb",
            "2.0.1",
            "x86_64"
        ));
        assert!(!package_asset_matches(
            "starwalk-ca__amd64.deb",
            "deb",
            "2.0.1",
            "x86_64"
        ));
    }

    #[test]
    fn is_rust_release_gates_on_2_0_0() {
        assert!(!is_rust_release("1.2.2"));
        assert!(!is_rust_release("1.9.9"));
        assert!(is_rust_release("2.0.0"));
        // a pre-release still fetches the per-architecture asset: it is a Rust build
        assert!(is_rust_release("2.0.0-beta.1"));
        assert!(is_rust_release("2.0.1"));
        assert!(is_rust_release("3.0.0"));
    }
}
