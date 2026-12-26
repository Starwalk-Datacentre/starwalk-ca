//! `ca backup`, `ca restore` (commands/backup.sh, restore.sh).
//!
//! The archive inside is what 1.2.x writes: a tar.gz of
//!
//! - `etc/ca.conf`
//! - `state/…`: the data directory except `issued`, `secrets`, `backups`, `run`
//!   (and `config/ca.conf` in a single-directory layout)
//! - `secrets/ca-pass`: the CA passphrase (a systemd credential is bound to its
//!   host, so it travels unsealed and `ca restore` seals it again)
//! - `meta.json`, `SHA256SUMS`
//!
//! around which 2.0 puts an authenticated envelope by default (`--format v2`;
//! `--format legacy` writes 1.2.x's `openssl enc`, for a rollback). `ca restore`
//! reads both. Unlike 1.2.x, the archive is built and unpacked in memory: the
//! passphrase is never written to a temporary directory, and nothing is put
//! on disk before every check has passed. What it unpacks is held to the rules
//! of `ca_core::archive` (regular files and directories only, no `..`).

use std::io::{Read as _, Write as _};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use ca_core::archive::{self, Entry, Limits, Tree};
use ca_core::conf::Config;
use ca_core::json::{self, Value, json};
use ca_core::paths::Layout;
use ca_core::secret::{self, Secret};
use ca_core::time::{Utc, now};
use ca_core::{Fail, VERSION, exit};
use ca_pki::backup::{self as envelope, Format};
use zeroize::Zeroizing;

use super::{confirm, die, flag, print_json};
use crate::Ctx;
use crate::spec::Parsed;

/// The archive layout (`CA_BACKUP_FORMAT`), the same in both envelopes.
const BACKUP_FORMAT: i64 = 1;
/// Largest archive read (encrypted) and unpacked.
const MAX_ARCHIVE: usize = 512 << 20;

/// `_backup_passphrase <file> [confirm]`
fn backup_passphrase(file: &str, confirm_twice: bool) -> Result<Secret, Fail> {
    let p = if file.is_empty() {
        if !std::io::IsTerminal::is_terminal(&std::io::stdin()) {
            return Err(die(exit::USAGE, "No terminal: give --passphrase-file"));
        }
        let p = secret::prompt_hidden("  Backup passphrase: ", true).unwrap_or_default();
        if confirm_twice {
            let p2 =
                secret::prompt_hidden("  Confirm backup passphrase: ", true).unwrap_or_default();
            if *p != *p2 {
                return Err(die(exit::USAGE, "Passphrases do not match"));
            }
        }
        p
    } else {
        secret::read_secret(Path::new(file))
            .ok_or_else(|| die(exit::USAGE, format!("Cannot read --passphrase-file {file}")))?
    };
    if confirm_twice && p.chars().count() < 12 {
        return Err(die(
            exit::USAGE,
            "Backup passphrase must be at least 12 characters",
        ));
    }
    Ok(p)
}

fn mtime_of(m: &std::fs::Metadata) -> i64 {
    m.mtime()
}

/// The data directory as `tar --exclude=… -cf - .` takes it: every regular file
/// and directory (symlinks and special files are left out and reported).
fn collect(
    dir: &Path,
    rel: &str,
    excluded: &[&str],
    tree: &mut Tree,
    skipped: &mut Vec<String>,
) -> std::io::Result<()> {
    let mut entries: Vec<_> = std::fs::read_dir(dir)?.flatten().collect();
    entries.sort_by_key(std::fs::DirEntry::file_name);
    for e in entries {
        let name = e.file_name().to_string_lossy().into_owned();
        let r = if rel.is_empty() {
            name.clone()
        } else {
            format!("{rel}/{name}")
        };
        if excluded.contains(&r.as_str()) {
            continue;
        }
        let m = std::fs::symlink_metadata(e.path())?;
        let mode = m.permissions().mode() & 0o777;
        if m.is_dir() {
            tree.insert(
                format!("state/{r}"),
                Entry {
                    dir: true,
                    mode,
                    mtime: mtime_of(&m),
                    data: Vec::new(),
                },
            );
            collect(&e.path(), &r, excluded, tree, skipped)?;
        } else if m.is_file() {
            tree.insert(
                format!("state/{r}"),
                Entry {
                    dir: false,
                    mode,
                    mtime: mtime_of(&m),
                    data: std::fs::read(e.path())?,
                },
            );
        } else {
            skipped.push(r);
        }
    }
    Ok(())
}

fn dir_entry(mode: u32, mtime: i64) -> Entry {
    Entry {
        dir: true,
        mode,
        mtime,
        data: Vec::new(),
    }
}

/// `find . -type f ! -name SHA256SUMS | sort | xargs sha256sum`
fn sha256sums(tree: &Tree) -> String {
    let mut s = String::new();
    for (p, e) in tree {
        if e.dir || p == "SHA256SUMS" || p.ends_with("/SHA256SUMS") {
            continue;
        }
        s.push_str(&format!(
            "{}  ./{p}\n",
            ca_pki::keys::sha256_hex(&e.data).to_ascii_lowercase()
        ));
    }
    s
}

/// `du -h <file>`: the space the file takes on disk, as du rounds it.
fn du_h(path: &Path) -> String {
    let bytes = std::fs::metadata(path).map_or(0, |m| m.blocks() * 512);
    human(bytes)
}

fn human(bytes: u64) -> String {
    const UNITS: [&str; 6] = ["K", "M", "G", "T", "P", "E"];
    if bytes < 1024 {
        return bytes.to_string();
    }
    let mut scale: u64 = 1;
    let mut unit = 0usize;
    while bytes >= 1024 * scale && unit < UNITS.len() {
        scale *= 1024;
        unit += 1;
    }
    let u = UNITS.get(unit.saturating_sub(1)).copied().unwrap_or("E");
    // du rounds up: one decimal below 10, whole numbers above
    let tenths = (bytes * 10).div_ceil(scale);
    if tenths < 100 {
        format!("{}.{}{u}", tenths / 10, tenths % 10)
    } else {
        let whole = bytes.div_ceil(scale);
        if whole >= 1024 && unit < UNITS.len() {
            format!("1.0{}", UNITS.get(unit).copied().unwrap_or("E"))
        } else {
            format!("{whole}{u}")
        }
    }
}

/// `cmd_backup`
pub(super) fn backup(ctx: &mut Ctx, p: &Parsed) -> Result<u8, Fail> {
    let output = p.get("OUTPUT").to_owned();
    let paths = ctx.paths.clone();
    if paths.layout == Layout::Legacy {
        return Err(die(
            exit::PRECOND,
            "Move the v0.1/0.2 install first: sudo ca migrate --layout",
        ));
    }
    if !paths.conf.is_file() {
        return Err(die(
            exit::PRECOND,
            format!("No CA here ({} missing)", paths.conf.display()),
        ));
    }
    if output == "-" && std::io::IsTerminal::is_terminal(&std::io::stdout()) {
        return Err(die(
            exit::USAGE,
            "Refusing to write a binary archive to a terminal",
        ));
    }
    if output != "-" && Path::new(&output).exists() {
        return Err(die(
            exit::USAGE,
            format!("{output} exists — refusing to overwrite"),
        ));
    }
    let format = match p.get("FORMAT") {
        "v2" | "" => Format::V2,
        "legacy" => Format::Legacy,
        other => {
            return Err(die(
                exit::USAGE,
                format!("--format must be v2 or legacy, not '{other}'"),
            ));
        }
    };
    let conf = Config::load(&paths, &|w| ctx.out.warn(w))?;
    let bpass = backup_passphrase(p.get("PASS_FILE"), true)?;

    let capass: Secret = if conf.get("CA_PASS_STORE") == "systemd-creds" {
        secret::creds_decrypt(&paths.credstore).ok_or_else(|| {
            die(
                exit::FAIL,
                format!("Cannot unseal {}", paths.credstore.display()),
            )
        })?
    } else {
        secret::read_secret(Path::new(conf.get("CA_PASS_FILE")))
            .ok_or_else(|| die(exit::FAIL, "Cannot read the CA passphrase (CA_PASS_FILE)"))?
    };

    // ── the archive, in memory ──
    let t = now();
    let mut tree = Tree::new();
    tree.insert("etc".into(), dir_entry(0o755, t));
    let cm = std::fs::metadata(&paths.conf).map_err(|e| {
        die(
            exit::FAIL,
            format!("Cannot read {}: {e}", paths.conf.display()),
        )
    })?;
    tree.insert(
        "etc/ca.conf".into(),
        Entry {
            dir: false,
            mode: cm.permissions().mode() & 0o777,
            mtime: mtime_of(&cm),
            data: std::fs::read(&paths.conf).unwrap_or_default(),
        },
    );
    let dm = std::fs::metadata(&paths.data_dir).map_err(|e| {
        die(
            exit::FAIL,
            format!("Cannot read {}: {e}", paths.data_dir.display()),
        )
    })?;
    tree.insert(
        "state".into(),
        dir_entry(dm.permissions().mode() & 0o777, mtime_of(&dm)),
    );
    let mut skipped = Vec::new();
    collect(
        &paths.data_dir,
        "",
        &[
            "issued",
            "secrets",
            "backups",
            "run",
            "config/ca.conf",
            // the ledger's head belongs to the host that wrote it (a restored copy of it would
            // hide that the ledger was rolled back)
            "ledger.head",
            // the export key is this host's own: a CA restored elsewhere signs with a new one
            super::export::DIR,
            // and so is a link to a platform (in a single directory; elsewhere it is not in here)
            "link",
        ],
        &mut tree,
        &mut skipped,
    )
    .map_err(|e| die(exit::FAIL, format!("Reading the CA's files failed: {e}")))?;
    for s in &skipped {
        ctx.out.warn(&format!(
            "Not backed up (not a regular file or directory): {}",
            paths.data_dir.join(s).display()
        ));
    }
    tree.insert("secrets".into(), dir_entry(0o755, t));
    tree.insert(
        "secrets/ca-pass".into(),
        Entry {
            dir: false,
            mode: 0o600,
            mtime: t,
            data: format!("{}\n", capass.as_str()).into_bytes(),
        },
    );
    drop(capass);
    let host = rustix::system::uname()
        .nodename()
        .to_string_lossy()
        .into_owned();
    let meta = json!({"format": BACKUP_FORMAT, "ca_version": VERSION, "created": Utc::from_unix(t).iso(),
                      "host": host, "layout": paths.layout.as_str(), "ca_name": conf.get("CA_NAME")});
    tree.insert(
        "meta.json".into(),
        Entry {
            dir: false,
            mode: 0o644,
            mtime: t,
            data: json::pretty(&meta).into_bytes(),
        },
    );
    let sums = sha256sums(&tree);
    tree.insert(
        "SHA256SUMS".into(),
        Entry {
            dir: false,
            mode: 0o644,
            mtime: t,
            data: sums.into_bytes(),
        },
    );

    if ctx.out.json && output == "-" {
        return Err(die(
            exit::USAGE,
            "--json cannot be combined with --output -",
        ));
    }
    let tgz = Zeroizing::new(archive::gzip(&archive::tar(&tree, 0o700, t, (0, 0))));
    drop(tree);
    let sealed = match format {
        Format::V2 => envelope::seal_v2(&tgz, bpass.as_bytes()),
        Format::Legacy => envelope::seal_legacy(&tgz, bpass.as_bytes()),
    }
    .map_err(|_| die(exit::FAIL, "Writing the backup failed"))?;
    drop(bpass);
    let written = if output == "-" {
        let mut o = std::io::stdout().lock();
        o.write_all(&sealed).and_then(|()| o.flush())
    } else {
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&output)
            .and_then(|mut f| f.write_all(&sealed).and_then(|()| f.sync_all()))
    };
    if written.is_err() {
        if output != "-" {
            let _ = std::fs::remove_file(&output);
        }
        return Err(die(exit::FAIL, "Writing the backup failed"));
    }

    if ctx.out.json {
        print_json(
            ctx,
            &json!({"ok": true, "output": output, "format": BACKUP_FORMAT, "ca_version": VERSION}),
        );
        return Ok(exit::OK);
    }
    if output == "-" {
        return Ok(exit::OK);
    }
    let o = &ctx.out;
    let what = match format {
        Format::V2 => "encrypted",
        Format::Legacy => "encrypted, the 1.2.x format",
    };
    o.ok(&format!(
        "Backup written: {output} ({}, {what})",
        du_h(Path::new(&output))
    ));
    o.say("    It contains the CA passphrase: store it like the passphrase itself.");
    o.say(&format!(
        "    Test it now:  sudo ca restore --input {output} --verify-only"
    ));
    Ok(exit::OK)
}

/// `sed -n 's/^KEY="\(.*\)"$/\1/p'` over a ca.conf text: the last match.
fn conf_value(text: &str, key: &str) -> String {
    let pre = format!("{key}=\"");
    text.split('\n')
        .rev()
        .find_map(|l| l.strip_prefix(&pre).and_then(|r| r.strip_suffix('"')))
        .unwrap_or("")
        .to_owned()
}

/// An archive that has passed every check.
struct Checked {
    tree: Tree,
    meta: Value,
}

fn read_input(input: &str) -> Result<Vec<u8>, Fail> {
    let mut buf = Vec::new();
    let r = if input == "-" {
        std::io::stdin()
            .lock()
            .take(MAX_ARCHIVE as u64 + 1)
            .read_to_end(&mut buf)
    } else {
        std::fs::File::open(input)
            .and_then(|f| f.take(MAX_ARCHIVE as u64 + 1).read_to_end(&mut buf))
    };
    if r.is_err() || buf.len() > MAX_ARCHIVE {
        return Err(die(
            exit::FAIL,
            "Cannot decrypt the archive — wrong passphrase or not a ca backup",
        ));
    }
    Ok(buf)
}

/// Decrypt, unpack and check an archive: everything `cmd_restore` checks before
/// it changes anything.
fn check_archive(ctx: &Ctx, data: &[u8], bpass: &[u8]) -> Result<Checked, Fail> {
    let undecryptable = || {
        die(
            exit::FAIL,
            "Cannot decrypt the archive — wrong passphrase or not a ca backup",
        )
    };
    let (_, tgz) = envelope::open(data, bpass).map_err(|_| undecryptable())?;
    let raw = Zeroizing::new(archive::gunzip(&tgz, MAX_ARCHIVE).map_err(|_| undecryptable())?);
    drop(tgz);
    let tree = archive::untar(
        &raw,
        Limits {
            max_bytes: MAX_ARCHIVE,
            max_entries: 100_000,
        },
    )
    .map_err(|e| die(exit::FAIL, format!("Refusing to restore: {e}")))?;
    drop(raw);
    let file = |p: &str| tree.get(p).filter(|e| !e.dir).map(|e| e.data.as_slice());
    let (Some(meta_raw), Some(sums)) = (file("meta.json"), file("SHA256SUMS")) else {
        return Err(die(exit::FAIL, "Not a ca backup (meta.json missing)"));
    };
    // every file is listed and matches (1.2.x checked only the listed ones)
    let sums_fail = || {
        die(
            exit::FAIL,
            "Backup contents fail their checksums — refusing to restore",
        )
    };
    // reported as `sha256sum -c --quiet` reports them
    let mut listed = std::collections::BTreeSet::new();
    let (mut mismatched, mut unreadable) = (0usize, 0usize);
    for line in String::from_utf8_lossy(sums).lines() {
        let (hex, shown) = line.split_once("  ").ok_or_else(sums_fail)?;
        let path = archive::norm_path(shown).ok_or_else(sums_fail)?;
        match file(&path) {
            Some(data) if hex.eq_ignore_ascii_case(&ca_pki::keys::sha256_hex(data)) => {}
            Some(_) => {
                ctx.out.data(&format!("{shown}: FAILED\n"));
                mismatched += 1;
            }
            None => {
                ctx.out.data(&format!("{shown}: FAILED open or read\n"));
                unreadable += 1;
            }
        }
        listed.insert(path);
    }
    let s = |n: usize| if n == 1 { "" } else { "s" };
    if unreadable > 0 {
        ctx.out.stderr(&format!(
            "sha256sum: WARNING: {unreadable} listed file{} could not be read\n",
            s(unreadable)
        ));
    }
    if mismatched > 0 {
        ctx.out.stderr(&format!(
            "sha256sum: WARNING: {mismatched} computed checksum{} did NOT match\n",
            s(mismatched)
        ));
    }
    // 1.2.x checked only the files listed; a file the list leaves out is refused too
    let unlisted: Vec<&String> = tree
        .iter()
        .filter(|(p, e)| !e.dir && *p != "SHA256SUMS" && !listed.contains(*p))
        .map(|(p, _)| p)
        .collect();
    for p in &unlisted {
        ctx.out.data(&format!("./{p}: not listed in SHA256SUMS\n"));
    }
    if mismatched + unreadable + unlisted.len() > 0 {
        return Err(sums_fail());
    }
    let meta: Value = serde_json::from_slice(meta_raw)
        .map_err(|_| die(exit::FAIL, "Not a ca backup (meta.json unreadable)"))?;
    let fmt = json::get(&meta, "format").map_or(String::new(), json::tostring);
    if fmt != BACKUP_FORMAT.to_string() {
        return Err(die(
            exit::FAIL,
            format!("Unsupported backup format {fmt} (this ca understands {BACKUP_FORMAT})"),
        ));
    }
    let layout = json::get(&meta, "layout").map_or(String::new(), json::tostring);
    if layout != ctx.paths.layout.as_str() {
        return Err(die(
            exit::FAIL,
            format!(
                "Backup is from a '{layout}' layout; this host uses '{}'",
                ctx.paths.layout.as_str()
            ),
        ));
    }

    // the CA key in the archive must open with the passphrase in the archive
    let conf_text = String::from_utf8_lossy(file("etc/ca.conf").unwrap_or_default()).into_owned();
    let data_prefix = format!("{}/", ctx.paths.data_dir.display());
    let rel = |p: &str| p.strip_prefix(&data_prefix).unwrap_or(p).to_owned();
    let pass = file("secrets/ca-pass")
        .and_then(secret::first_line)
        .ok_or_else(|| die(exit::FAIL, "Backup has no CA passphrase (secrets/ca-pass)"))?;
    let key_enc = conf_value(&conf_text, "CA_KEY_ENC");
    let int_key = conf_value(&conf_text, "CA_INTERMEDIATE_KEY");
    // with the root key taken offline (no CA_KEY_ENC), the intermediate key is
    // what signs: check that one (1.2.x could not restore such a backup)
    let (key_rel, key_name) = if key_enc.is_empty() && !int_key.is_empty() {
        (rel(&int_key), "intermediate key")
    } else {
        (rel(&key_enc), "CA key")
    };
    let Some(key) = file(&format!("state/{key_rel}")) else {
        return Err(die(
            exit::FAIL,
            format!("Backup has no {key_name} at {key_rel}"),
        ));
    };
    if ca_pki::keys::load_file_bytes(key, pass.as_bytes()).is_err() {
        return Err(die(
            exit::FAIL,
            format!(
                "The {key_name} in the backup does not open with its passphrase — archive is damaged"
            ),
        ));
    }
    Ok(Checked { tree, meta })
}

/// Write the archive's `state/` into the data directory, as `tar -xpf` does:
/// directories made, files replaced (never written through an existing link),
/// modes and times kept.
fn unpack_state(tree: &Tree, data_dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    for (p, e) in tree {
        let Some(rel) = p.strip_prefix("state/") else {
            continue;
        };
        let target = data_dir.join(rel);
        if e.dir {
            match std::fs::symlink_metadata(&target) {
                Ok(m) if m.is_dir() => {}
                Ok(_) => {
                    std::fs::remove_file(&target)?;
                    std::fs::DirBuilder::new().mode(0o700).create(&target)?;
                }
                Err(_) => std::fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(&target)?,
            }
        } else {
            if let Some(parent) = target.parent() {
                std::fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(parent)?;
            }
            let tmp = ca_core::store::stage(&target, ".restore.", &e.data)?;
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(e.mode))?;
            set_mtime(&tmp, e.mtime);
            std::fs::rename(&tmp, &target).inspect_err(|_| {
                let _ = std::fs::remove_file(&tmp);
            })?;
        }
    }
    // directory modes and times last, as tar does
    for (p, e) in tree.iter().rev() {
        if let Some(rel) = p.strip_prefix("state/")
            && e.dir
        {
            let target = data_dir.join(rel);
            let _ = std::fs::set_permissions(&target, std::fs::Permissions::from_mode(e.mode));
            set_mtime(&target, e.mtime);
        }
    }
    if let Some(e) = tree.get("state") {
        let _ = std::fs::set_permissions(data_dir, std::fs::Permissions::from_mode(e.mode));
    }
    Ok(())
}

fn set_mtime(p: &Path, mtime: i64) {
    let t =
        std::time::UNIX_EPOCH + std::time::Duration::from_secs(u64::try_from(mtime).unwrap_or(0));
    if let Ok(f) = std::fs::File::options().read(true).open(p) {
        let _ = f.set_times(std::fs::FileTimes::new().set_accessed(t).set_modified(t));
    }
}

/// `cp -a <dir> <dest>`: a copy of a directory tree (links copied as links).
pub(super) fn copy_tree(src: &Path, dst: &Path) -> std::io::Result<()> {
    let m = std::fs::symlink_metadata(src)?;
    if m.is_dir() {
        std::fs::create_dir(dst)?;
        for e in std::fs::read_dir(src)?.flatten() {
            copy_tree(&e.path(), &dst.join(e.file_name()))?;
        }
        std::fs::set_permissions(dst, m.permissions())?;
        let _ = rustix::fs::chown(
            dst,
            Some(rustix::fs::Uid::from_raw(m.uid())),
            Some(rustix::fs::Gid::from_raw(m.gid())),
        );
    } else if m.file_type().is_symlink() {
        std::os::unix::fs::symlink(std::fs::read_link(src)?, dst)?;
    } else if m.is_file() {
        std::fs::copy(src, dst)?;
        let _ = rustix::fs::chown(
            dst,
            Some(rustix::fs::Uid::from_raw(m.uid())),
            Some(rustix::fs::Gid::from_raw(m.gid())),
        );
    }
    set_mtime(dst, m.mtime());
    Ok(())
}

fn has_systemd() -> bool {
    Path::new("/run/systemd/system").is_dir() && secret::have("systemctl")
}

/// `cmd_restore`
pub(super) fn restore(ctx: &mut Ctx, p: &Parsed) -> Result<u8, Fail> {
    let paths = ctx.paths.clone();
    if paths.layout == Layout::Legacy {
        return Err(die(
            exit::PRECOND,
            format!(
                "A v0.1/0.2 install is present in {} — migrate or remove it first",
                paths.legacy_dir.display()
            ),
        ));
    }
    let input = p.get("INPUT").to_owned();
    if input != "-" && std::fs::File::open(&input).is_err() {
        return Err(die(exit::USAGE, format!("Cannot read {input}")));
    }
    let bpass = backup_passphrase(p.get("PASS_FILE"), false)?;
    let data = read_input(&input)?;
    let checked = check_archive(ctx, &data, bpass.as_bytes())?;
    drop(bpass);
    drop(data);
    let meta = &checked.meta;
    let m = |k: &str| json::get(meta, k).map_or(String::new(), json::tostring);
    let (created, ca_name, from_version) = (m("created"), m("ca_name"), m("ca_version"));
    let tree = &checked.tree;
    let reg_rel = paths
        .registry
        .strip_prefix(&paths.data_dir)
        .map_or_else(|_| PathBuf::new(), Path::to_path_buf);
    let n_nodes = tree
        .get(&format!("state/{}", reg_rel.display()))
        .and_then(|e| serde_json::from_slice::<Value>(&e.data).ok())
        .and_then(|r| json::get(&r, "nodes").map(json_length))
        .map_or_else(|| "?".to_owned(), |n| n.to_string());
    let shown = if ca_name.is_empty() {
        "unnamed CA"
    } else {
        &ca_name
    };
    let o = &ctx.out;
    o.say("");
    o.say(&format!(
        "  Backup:   {shown} · ca {from_version} · created {created}"
    ));
    o.say(&format!("  Contents: CA key ok, {n_nodes} nodes"));
    if flag(p, "VERIFY_ONLY") {
        o.ok("Archive verified — nothing changed");
        if o.json {
            print_json(
                ctx,
                &json!({"ok": true, "verified": true, "ca_name": ca_name, "created": created, "nodes": n_nodes}),
            );
        }
        return Ok(exit::OK);
    }

    let ts = Utc::from_unix(now());
    let ts = format!(
        "{}T{}Z",
        ts.ymd_compact(),
        ts.iso().get(11..19).unwrap_or("").replace(':', "")
    );
    let shown2 = if ca_name.is_empty() { "CA" } else { &ca_name };
    let existing = std::fs::read(&paths.conf).is_ok_and(|b| {
        String::from_utf8_lossy(&b)
            .split('\n')
            .any(|l| l.starts_with("CA_CERT="))
    });
    // where the host's own data went, if it had any: its ledger is weighed against the backup's
    let mut aside_dir: Option<PathBuf> = None;
    if existing {
        if !flag(p, "FORCE") {
            return Err(die(
                exit::PRECOND,
                "A CA already exists here. Use --force to move it aside and restore over it.",
            ));
        }
        if !confirm(
            ctx,
            p,
            &format!("Move the existing CA aside (*.pre-restore-{ts}) and restore?"),
        )? {
            ctx.out.say("Aborted.");
            return Ok(exit::OK);
        }
        if secret::have("systemctl") {
            let _ = std::process::Command::new("systemctl")
                .args(["stop", "ca-renew.timer"])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();
        }
        let aside = PathBuf::from(format!("{}.pre-restore-{ts}", paths.data_dir.display()));
        std::fs::rename(&paths.data_dir, &aside).map_err(|e| {
            die(
                exit::FAIL,
                format!("Cannot move {} aside: {e}", paths.data_dir.display()),
            )
        })?;
        if !paths.config_dir.starts_with(&paths.data_dir) {
            let caside = PathBuf::from(format!("{}.pre-restore-{ts}", paths.config_dir.display()));
            copy_tree(&paths.config_dir, &caside).map_err(|e| {
                die(
                    exit::FAIL,
                    format!("Cannot copy {} aside: {e}", paths.config_dir.display()),
                )
            })?;
        }
        ctx.out
            .warn(&format!("Existing CA moved to {}", aside.display()));
        aside_dir = Some(aside);
    } else if !confirm(ctx, p, &format!("Restore '{shown2}' onto this host?"))? {
        ctx.out.say("Aborted.");
        return Ok(exit::OK);
    }

    let io = |what: &Path, e: std::io::Error| {
        die(exit::FAIL, format!("Cannot write {}: {e}", what.display()))
    };
    for d in [&paths.data_dir, &paths.config_dir] {
        std::fs::create_dir_all(d).map_err(|e| io(d, e))?;
    }
    unpack_state(tree, &paths.data_dir).map_err(|e| io(&paths.data_dir, e))?;
    for d in [
        paths.data_dir.join("issued"),
        paths.data_dir.join("secrets"),
        paths.run_dir.clone(),
    ] {
        std::fs::create_dir_all(&d).map_err(|e| io(&d, e))?;
    }

    // seal the passphrase again for this host, and point ca.conf at it
    let systemd = has_systemd();
    let store = if paths.layout == Layout::Fhs && systemd && secret::have("systemd-creds") {
        "systemd-creds"
    } else {
        "file"
    };
    let conf_src = tree
        .get("etc/ca.conf")
        .map(|e| String::from_utf8_lossy(&e.data).into_owned())
        .unwrap_or_default();
    let mut conf: String = conf_src
        .split_inclusive('\n')
        .filter(|l| !l.starts_with("CA_PASS_FILE=") && !l.starts_with("CA_PASS_STORE="))
        .collect();
    if !conf.is_empty() && !conf.ends_with('\n') {
        conf.push('\n');
    }
    let pass = tree
        .get("secrets/ca-pass")
        .and_then(|e| secret::first_line(&e.data))
        .unwrap_or_default();
    if store == "systemd-creds" {
        let cdir = paths.credstore.parent().unwrap_or(Path::new("/"));
        std::fs::create_dir_all(cdir).map_err(|e| io(cdir, e))?;
        let _ = std::fs::set_permissions(cdir, std::fs::Permissions::from_mode(0o700));
        if !secret::creds_encrypt(&pass, &paths.credstore) {
            return Err(die(exit::FAIL, "systemd-creds encrypt failed"));
        }
        let _ = std::fs::set_permissions(&paths.credstore, std::fs::Permissions::from_mode(0o600));
        conf.push_str("CA_PASS_STORE=\"systemd-creds\"\n");
    } else {
        let pf = paths.data_dir.join("secrets/ca-pass");
        let line = Zeroizing::new(format!("{}\n", pass.as_str()));
        let tmp =
            ca_core::store::stage(&pf, ".restore.", line.as_bytes()).map_err(|e| io(&pf, e))?;
        std::fs::rename(&tmp, &pf).map_err(|e| io(&pf, e))?;
        conf.push_str(&format!(
            "CA_PASS_STORE=\"file\"\nCA_PASS_FILE=\"{}\"\n",
            pf.display()
        ));
    }
    drop(pass);
    let mode = super::init::umask_mode(0o666);
    let tmp = ca_core::store::stage(&paths.conf, ".restore.", conf.as_bytes())
        .map_err(|e| io(&paths.conf, e))?;
    let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode));
    std::fs::rename(&tmp, &paths.conf).map_err(|e| io(&paths.conf, e))?;

    super::init::fix_ownership(ctx)?;
    // whose ledger goes on: this host's own, if it goes further than the backup's; else the
    // backup's, with a record that names both heads and what was kept
    let conf_now = Config::load(&paths, &|_| {}).unwrap_or_else(|_| Config::from_env());
    let ledger_kept = match ca_pki::ledger::after_restore(
        &paths,
        &ctx.out,
        super::ledger::epoch(&paths),
        aside_dir.as_deref(),
        &super::ledger::known(&paths, &conf_now),
    ) {
        Ok(r) => Some(r),
        Err(e) => {
            ctx.out.warn(&format!(
                "The ledger was not settled after the restore: {e}"
            ));
            None
        }
    };
    if store == "systemd-creds" {
        super::init::credential_dropin(&paths.credstore);
    }
    let o = &ctx.out;
    o.ok(&format!("Restored '{shown2}' (passphrase: {store})"));
    match ledger_kept.map(|r| (r.kept, r.salvaged)) {
        Some((ca_pki::ledger::Kept::Host, _)) => {
            o.say("    Ledger: this host's own was kept; it goes further than the backup's");
        }
        Some((ca_pki::ledger::Kept::Backup, n)) => o.say(&format!(
            "    Ledger: the backup's is in place, with a 'restored' record that names both heads ({n} line(s) of this host's were kept as seeded records)"
        )),
        _ => {}
    }
    // the list and the registry are the backup's, the ledger may know more; before the timer,
    // which can run a renewal as soon as it is enabled
    super::crl::after_restore(ctx, &conf_now);
    // what was just written as root goes back to the CA's user
    super::init::fix_ownership(ctx)?;
    if !flag(p, "NO_TIMER") && systemd && paths.layout == Layout::Fhs {
        let _ = std::process::Command::new("systemctl")
            .arg("daemon-reload")
            .status();
        let enabled = std::process::Command::new("systemctl")
            .args(["enable", "--now", "ca-renew.timer"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if !enabled {
            ctx.out.warn("Could not enable ca-renew.timer");
        }
    }
    o.say("    Check it:  sudo ca list && sudo ca renew --all --dry-run");
    if o.json {
        print_json(
            ctx,
            &json!({"ok": true, "restored": true, "ca_name": ca_name, "passphrase_store": store}),
        );
    }
    Ok(exit::OK)
}

/// jq's `length`
fn json_length(v: &Value) -> usize {
    match v {
        Value::Array(a) => a.len(),
        Value::Object(o) => o.len(),
        Value::String(s) => s.chars().count(),
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn du_rounding() {
        assert_eq!(human(0), "0");
        assert_eq!(human(4096), "4.0K");
        assert_eq!(human(8192), "8.0K");
        assert_eq!(human(10_240), "10K");
        assert_eq!(human(12_288), "12K");
        assert_eq!(human(9 * 1024 + 1), "9.1K");
        assert_eq!(human(1_048_576), "1.0M");
        assert_eq!(human(1_048_575), "1.0M");
    }
}
