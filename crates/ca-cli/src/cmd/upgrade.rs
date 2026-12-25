//! `ca upgrade` / `ca update` (commands/upgrade.sh, commands/update.sh): move
//! an install to another release, 2.0.0 or later.
//!
//! Tarball installs switch to another release directory. Package installs
//! (.deb/.rpm) get that release's package from GitHub, installed with
//! `apt-get` or `dnf`/`yum`: there is no package repository yet, and this is
//! the part a repository would replace. Either way the download is checked
//! against `SHA256SUMS` (and its sigstore signature when `cosign` is
//! installed) before anything runs, and state is snapshotted first. With no
//! version named, `ca update` finds the newest release and comes back
//! through here.
//!
//! What a release must look like for this to work, and so what every release
//! keeps shipping while 2.x installs exist (packaging/release-tarball.sh,
//! packaging/build-packages.sh):
//!
//! - `starwalk-ca-<v>-<arch>.tar.gz`, unpacking to `starwalk-ca-<v>/` with
//!   `install.sh`, `lib/core.sh` (its `CA_VERSION="<v>"` line names the
//!   release) and `ca`, the static binary for that architecture;
//! - `starwalk-ca_<v>_<amd64|arm64>.deb` and `starwalk-ca-<v>-1.<arch>.rpm`;
//! - `SHA256SUMS` listing them, signed by `.github/workflows/release.yml`.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use ca_core::archive::{self, Entry, Tree};
use ca_core::json::{self, Value, get, json};
use ca_core::time::{Utc, now};
use ca_core::{Fail, VERSION, exit};

use super::{confirm, die, flag, print_json, usage};
use crate::Ctx;
use crate::spec::{CommandSpec, Parsed};

/// The oldest release `ca upgrade` installs: the first one built from this
/// workspace. Earlier releases were Bash, with other file names and layouts.
const OLDEST: &str = "2.0.0";

fn env_path(key: &str, default: &str) -> PathBuf {
    std::env::var(key)
        .ok()
        .filter(|v| !v.is_empty())
        .map_or_else(|| PathBuf::from(default), PathBuf::from)
}

fn prefix() -> PathBuf {
    env_path("CA_PREFIX", "/opt/starwalk-ca")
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

/// Can `ca upgrade` install `v`? 2.0.0 and later only (a pre-release of a
/// later version too: `sort -V` puts 2.0.1-beta.1 after 2.0.0).
fn supported(v: &str) -> bool {
    v == OLDEST || version_cmp(v, OLDEST) != std::cmp::Ordering::Less
}

fn require_supported(v: &str) -> Result<(), Fail> {
    if supported(v) {
        Ok(())
    } else {
        Err(die(
            exit::PRECOND,
            format!("{v} is older than {OLDEST}: ca upgrade installs {OLDEST} and later"),
        ))
    }
}

/// `uname -m`'s own spelling of the architecture this binary was built for
/// (matches the embedded agent's and the release workflow's own naming).
fn arch() -> &'static str {
    std::env::consts::ARCH
}

/// ELF `e_machine` for an architecture releases are built for.
fn elf_machine(arch: &str) -> Option<u16> {
    match arch {
        "x86_64" => Some(62),
        "aarch64" => Some(183),
        _ => None,
    }
}

/// Is `bin` a compiled `ca` this machine can run? Installing one built for
/// another architecture would leave `/usr/bin/ca` unable to start, and with it
/// `ca upgrade --rollback`, so an unpacked release is checked before anything
/// is installed.
fn runs_here(bin: &Path, arch: &str) -> bool {
    let mut head = [0u8; 20];
    let read = std::fs::File::open(bin)
        .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut head))
        .is_ok();
    read && head[..4] == *b"\x7fELF"
        && elf_machine(arch) == Some(u16::from_le_bytes([head[18], head[19]]))
}

// ── curl ─────────────────────────────────────────────────────────────────────

/// A connection that does not open within 10 s is dropped. GitHub's download host answers on several
/// addresses. Where one of them does not answer, curl waits a minute or more on it before it tries
/// the next, and the download looks stuck.
const CURL_CONNECT: [&str; 2] = ["--connect-timeout", "10"];

/// For a download as well: tried up to 3 more times, and dropped when it stalls for a minute.
const CURL_RETRY: [&str; 8] = [
    "--retry",
    "3",
    "--retry-delay",
    "2",
    "--speed-limit",
    "1024",
    "--speed-time",
    "60",
];

/// A probe: stdout captured, stderr silenced, None on a non-zero exit.
fn curl_capture(args: &[&str]) -> Option<String> {
    let out = std::process::Command::new("curl")
        .args(CURL_CONNECT)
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
        .args(CURL_CONNECT)
        .args(CURL_RETRY)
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

/// How far the `cosign` on this host can be trusted with the signature. Before 2.6.5, and from
/// 3.0.0 to 3.1.2, it can be fooled by a swapped signature file, whoever it is told to expect
/// (GHSA-fx35-mq7g-6g98). `get.sh` and `node/get.sh` have the same rule (`cosign_ready`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cosign {
    /// Has the fix.
    Fixed,
    /// 2.4 to 2.6.4: safe when told to read only the newer signature format.
    NewFormatOnly,
    /// Not trusted with the check.
    Unsafe,
}

/// What `cosign version` and `cosign verify-blob --help` say about it. 2.4 to 2.6.4 are known by
/// having `--new-bundle-format` switched off, not by their number: the packages of Debian and Ubuntu
/// give their version as `devel`. From 3.0 on the option is switched on and does not help.
fn cosign_kind(version: &str, help: &str) -> Cosign {
    let mut parts = version
        .strip_prefix('v')
        .unwrap_or(version)
        .splitn(3, '.')
        .map(|p| {
            let digits = p.bytes().take_while(u8::is_ascii_digit).count();
            p.get(..digits).and_then(|d| d.parse::<u32>().ok())
        });
    let mut next = || parts.next().flatten();
    if let (Some(major), Some(minor), Some(patch)) = (next(), next(), next()) {
        let v = (major, minor, patch);
        if v >= (3, 1, 3) || (major == 2 && v >= (2, 6, 5)) {
            return Cosign::Fixed;
        }
        if major == 3 {
            return Cosign::Unsafe;
        }
    }
    if help.contains("--new-bundle-format=false") {
        Cosign::NewFormatOnly
    } else {
        Cosign::Unsafe
    }
}

/// What a `cosign` command prints (stdout, then stderr), or nothing when it cannot run.
fn cosign_says(args: &[&str]) -> String {
    std::process::Command::new("cosign")
        .args(args)
        .output()
        .map(|o| {
            let mut text = String::from_utf8_lossy(&o.stdout).into_owned();
            text.push_str(&String::from_utf8_lossy(&o.stderr));
            text
        })
        .unwrap_or_default()
}

/// The version `cosign version` gives, without its `v`; empty when it gives none.
fn cosign_version(said: &str) -> &str {
    said.lines()
        .find_map(|l| l.trim_start().strip_prefix("GitVersion:"))
        .map_or("", |v| v.trim().trim_start_matches('v'))
}

/// `_upgrade_fetch_sums <version> <dir>`: the release's SHA256SUMS into
/// `dir`, its sigstore signature checked with `cosign`. Without cosign the release cannot be
/// verified and is refused: the checksum list comes from the same place as the release, so it
/// shows the download is whole and nothing about who built it. `--allow-unsigned` accepts that
/// knowingly.
fn fetch_sums(ctx: &Ctx, p: &Parsed, repo: &str, version: &str, dir: &Path) -> Result<(), Fail> {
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
        let said = cosign_says(&["version"]);
        let version = cosign_version(&said);
        let kind = cosign_kind(version, &cosign_says(&["verify-blob", "--help"]));
        if kind == Cosign::Unsafe {
            let which = if version.starts_with(|c: char| c.is_ascii_digit()) {
                format!("({version})")
            } else {
                "gives no version number, and some versions".to_owned()
            };
            return Err(die(
                exit::PRECOND,
                format!(
                    "The cosign on this host {which} can be fooled by a swapped signature file (GHSA-fx35-mq7g-6g98), so this release cannot be verified. Install cosign 3.1.3 or later, or 2.6.5 or later, and run this again"
                ),
            ));
        }
        let sig_path = dir.join("SHA256SUMS.sigstore.json");
        if !curl_download(&[
            "-fsSL",
            "-o",
            &sig_path.to_string_lossy(),
            &format!("{base}/SHA256SUMS.sigstore.json"),
        ]) {
            return Err(die(exit::FAIL, "Release has no signature bundle"));
        }
        let ok = std::process::Command::new("cosign")
            .arg("verify-blob")
            .args((kind == Cosign::NewFormatOnly).then_some("--new-bundle-format"))
            .arg("--bundle")
            .arg(&sig_path)
            .arg("--certificate-identity-regexp")
            .arg(format!(
                "^https://github.com/{repo}/\\.github/workflows/release\\.yml@refs/tags/v"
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
    } else if flag(p, "ALLOW_UNSIGNED") {
        ctx.out.warn(
            "cosign is not installed and --allow-unsigned was given: the release is checked against its SHA256SUMS only, a list that comes from the same place as the release and says nothing about who built it",
        );
    } else {
        return Err(die(
            exit::PRECOND,
            "cosign is not installed, so this release cannot be verified. Install cosign and run this again. Only if you trust the download and the network it came over, add --allow-unsigned: the checksum list comes from the same place as the release and says nothing about who built it",
        ));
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
    if real_s.starts_with(&format!("{}/releases/", prefix().display())) {
        return "tarball";
    }
    if real_s == pkg_s
        || real_s.starts_with(&format!("{pkg_s}/"))
        || real_s.starts_with("/usr/lib/starwalk-ca")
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
    if real_s.starts_with(&format!("{}/releases/", prefix().display())) {
        return Ok(());
    }
    if real_s.starts_with("/usr/lib/starwalk-ca") {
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

// ── running a release's installer ───────────────────────────────────────────

/// `_upgrade_install <release dir>`: run that release's own installer, which
/// copies it into `releases/<version>` and flips `current` (and `previous`).
fn install_release(dir: &Path) -> bool {
    std::process::Command::new("bash")
        .arg(dir.join("install.sh"))
        .arg("--no-deps")
        .stdout(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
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
    require_supported(&version)?;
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
    fetch_sums(ctx, p, &repo, &version, &work)?;
    let sums_text = std::fs::read_to_string(work.join("SHA256SUMS")).unwrap_or_default();
    let asset = sums_text
        .lines()
        .filter_map(|l| l.split_whitespace().nth(1))
        .map(|f| f.strip_prefix('*').unwrap_or(f))
        .find(|f| package_asset_matches(f, kind, arch()))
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

/// Is `name` the release's package for this install? `ca` is a compiled
/// binary, so there is one package per architecture, named the way nfpm names
/// them (`starwalk-ca_<v>_amd64.deb`, `starwalk-ca-<v>-1.x86_64.rpm`).
fn package_asset_matches(name: &str, kind: &str, arch: &str) -> bool {
    let (deb_arch, rpm_arch) = match arch {
        "x86_64" => ("amd64", "x86_64"),
        "aarch64" => ("arm64", "aarch64"),
        _ => return false,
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
        require_supported(v)?;
        require_cmd(&["curl"])?;
        let repo = release_repo();
        let base = format!("https://github.com/{repo}/releases/download/v{v}");
        let asset = format!("starwalk-ca-{v}-{}.tar.gz", arch());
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
        fetch_sums(ctx, p, &repo, v, &work)?;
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
    require_supported(&new)?;
    if !runs_here(&top.join("ca"), arch()) {
        return Err(die(
            exit::FAIL,
            format!(
                "The {new} tarball's ca does not run on this machine ({}): use starwalk-ca-{new}-{}.tar.gz",
                arch(),
                arch()
            ),
        ));
    }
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
    use super::{Cosign, cosign_kind, cosign_version, package_asset_matches, runs_here, supported};

    #[test]
    fn a_cosign_that_can_be_fooled_is_not_trusted_with_the_signature() {
        // as `cosign verify-blob --help` writes the option: 2.4 to 2.6, 3.0, and the rest
        let off = "    --new-bundle-format=false:\n\toutput bundle in new format";
        let on = "    --new-bundle-format=true:\n\toutput bundle in new format";
        let none = "    --trusted-root='':\n\tRequires --new-bundle-format to be set.";
        for v in [
            "2.6.5",
            "v2.6.5",
            "2.6.6",
            "2.6.10",
            "2.7.0",
            "2.10.0",
            "3.1.3",
            "v3.1.3",
            "3.1.10",
            "3.2.0",
            "3.10.0",
            "4.0.0",
            "10.0.0",
            "3.1.6-1",
            "v3.1.3+dirty",
        ] {
            assert_eq!(cosign_kind(v, none), Cosign::Fixed, "{v}");
        }
        for v in ["v2.4.0", "2.5.3", "2.6.4", "2.6.0", "devel", "", "unknown"] {
            assert_eq!(cosign_kind(v, off), Cosign::NewFormatOnly, "{v}");
        }
        for v in ["3.0.0", "v3.0.6", "3.1.0", "3.1.2", "v3.1.2-1", "3.1.2+x"] {
            // whatever its help says
            assert_eq!(cosign_kind(v, off), Cosign::Unsafe, "{v}");
        }
        for v in ["devel", "", "2.3.0", "1.13.6", "2.6.4", "3", "3.x.9"] {
            assert_eq!(cosign_kind(v, on), Cosign::Unsafe, "{v}");
            assert_eq!(cosign_kind(v, none), Cosign::Unsafe, "{v}");
        }
    }

    #[test]
    fn the_version_is_read_from_what_cosign_prints() {
        let said = "  ____\ncosign: A tool\n\nGitVersion:    v3.1.6\nGitCommit:     252f10a\n";
        assert_eq!(cosign_version(said), "3.1.6");
        assert_eq!(cosign_version("GitVersion:    devel\n"), "devel");
        assert_eq!(cosign_version("no version here"), "");
    }

    #[test]
    fn package_asset_is_the_one_for_this_architecture() {
        for (name, kind, arch) in [
            ("starwalk-ca_2.0.1_amd64.deb", "deb", "x86_64"),
            ("starwalk-ca_2.0.1_arm64.deb", "deb", "aarch64"),
            ("starwalk-ca-2.0.1-1.x86_64.rpm", "rpm", "x86_64"),
            ("starwalk-ca-2.0.1-1.aarch64.rpm", "rpm", "aarch64"),
        ] {
            assert!(package_asset_matches(name, kind, arch), "{name}");
        }
        for (name, kind, arch) in [
            // another architecture's package, never this one's
            ("starwalk-ca_2.0.1_arm64.deb", "deb", "x86_64"),
            ("starwalk-ca-2.0.1-1.aarch64.rpm", "rpm", "x86_64"),
            ("starwalk-ca_2.0.1_amd64.deb", "deb", "riscv64"),
            // 1.2.x's architecture-independent packages
            ("starwalk-ca_1.2.2_all.deb", "deb", "x86_64"),
            ("starwalk-ca-1.2.2-1.noarch.rpm", "rpm", "aarch64"),
            // other release files, and names with a path or a space in them
            ("starwalk-ca-2.0.1-x86_64.tar.gz", "rpm", "x86_64"),
            ("starwalk-ca_2.0.1_amd64.deb", "rpm", "x86_64"),
            ("starwalk-ca_x/y_amd64.deb", "deb", "x86_64"),
            ("starwalk-ca_ _amd64.deb", "deb", "x86_64"),
            ("starwalk-ca__amd64.deb", "deb", "x86_64"),
        ] {
            assert!(!package_asset_matches(name, kind, arch), "{name} on {arch}");
        }
    }

    #[test]
    fn only_2_0_0_and_later_are_installed() {
        for v in ["0.3.0", "1.1.2", "1.2.2", "1.99.0"] {
            assert!(!supported(v), "{v}");
        }
        for v in ["2.0.0", "2.0.1", "2.0.1-beta.1", "2.10.0", "3.0.0"] {
            assert!(supported(v), "{v}");
        }
    }

    #[test]
    fn a_binary_runs_here_only_if_it_is_elf_for_this_architecture() {
        let dir = std::env::temp_dir().join(format!("ca-upgrade-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let elf = |machine: u16| {
            let mut h = vec![0u8; 64];
            h[..4].copy_from_slice(b"\x7fELF");
            h[18..20].copy_from_slice(&machine.to_le_bytes());
            h
        };
        let write = |name: &str, data: &[u8]| {
            let p = dir.join(name);
            std::fs::write(&p, data).unwrap();
            p
        };
        let x86 = write("x86", &elf(62));
        let arm = write("arm", &elf(183));
        let script = write("script", b"#!/bin/bash\necho a Bash ca\n");
        assert!(runs_here(&x86, "x86_64") && !runs_here(&x86, "aarch64"));
        assert!(runs_here(&arm, "aarch64") && !runs_here(&arm, "x86_64"));
        assert!(!runs_here(&script, "x86_64") && !runs_here(&dir.join("missing"), "x86_64"));
        assert!(!runs_here(&x86, "riscv64"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
