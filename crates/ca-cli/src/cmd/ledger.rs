//! `ca ledger show` and `ca ledger accept-loss`, and what the commands that sign and revoke hand to
//! the ledger (`ca_pki::ledger`): the record of every signature and revocation.

use std::path::{Path, PathBuf};

use ca_core::conf::Config;
use ca_core::json::{self, Map, Value, json};
use ca_core::paths::Paths;
use ca_core::{Fail, exit};
use ca_pki::ledger::{self, Known, Writer};
use ca_pki::x509::{Cert, pem_blocks};

use super::{confirm, die, flag, print_json};
use crate::Ctx;
use crate::spec::Parsed;

/// The HA epoch of this control plane: what the ledger's records say they were written under.
pub(crate) fn epoch(paths: &Paths) -> u64 {
    ca_core::registry::require(paths)
        .ok()
        .and_then(|r| crate::remote::epoch(&r.doc).parse().ok())
        .unwrap_or(0)
}

/// The CA certificates this host knows: the root, the intermediate, the trust bundle.
fn ca_certs(conf: &Config) -> Vec<Cert> {
    let mut v: Vec<Cert> = ["CA_CERT", "CA_INTERMEDIATE_CERT"]
        .iter()
        .filter_map(|k| Cert::load(Path::new(conf.get(k))))
        .collect();
    if let Ok(t) = std::fs::read(conf.get("CA_CHAIN")) {
        v.extend(
            pem_blocks(&String::from_utf8_lossy(&t))
                .into_iter()
                .filter_map(Cert::from_der),
        );
    }
    v
}

/// A string key, if it holds text.
fn text<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    json::get(v, key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
}

/// What `state.json` and the certificates stored beside it say has been signed and revoked: the
/// ledger writes down (as `seeded`) what it has no line for. The issuer of a certificate is read
/// from the stored certificate itself, which must be the one state describes; it is never guessed.
pub(crate) fn known(paths: &Paths, conf: &Config) -> Known {
    let st = ca_core::state::State::load(paths);
    let cas = ca_certs(conf);
    let dir = PathBuf::from(conf.get("LOCAL_CERT_DIR"));
    let mut k = Known::default();
    if let Some(certs) = json::get(&st.doc, "certs").and_then(Value::as_object) {
        for (id, c) in certs {
            let Some(serial) = text(c, "serial") else {
                continue;
            };
            let mut b = Map::new();
            b.insert("id".into(), json!(id));
            for key in [
                "serial",
                "node",
                "service",
                "profile",
                "not_before",
                "not_after",
                "sha256",
            ] {
                if let Some(v) = text(c, key) {
                    b.insert(key.into(), json!(v));
                }
            }
            if !dir.as_os_str().is_empty()
                && let Some(leaf) = Cert::load(&dir.join(format!("{id}.crt")))
                && leaf.serial_hex() == serial
                && let Some(ca) = cas.iter().find(|ca| leaf.signed_by(ca))
            {
                b.insert("issuer".into(), json!(ca.sha256_fingerprint()));
            }
            k.certs.push(Value::Object(b));
        }
    }
    if let Some(list) = json::get(&st.doc, "revoked").and_then(Value::as_array) {
        for r in list {
            let Some(serial) = text(r, "serial") else {
                continue;
            };
            let mut b = Map::new();
            b.insert("serial".into(), json!(serial));
            for (from, to) in [
                ("id", "id"),
                ("not_after", "not_after"),
                ("at", "revoked_at"),
                ("reason", "reason"),
                ("replaced_by", "replaced_by"),
            ] {
                if let Some(v) = text(r, from) {
                    b.insert(to.into(), json!(v));
                }
            }
            k.revoked.push(Value::Object(b));
        }
    }
    k
}

/// Open the ledger for writing, the way every command that signs or revokes does.
pub(crate) fn writer<'a>(ctx: &'a Ctx, conf: &Config, epoch: u64) -> Result<Writer<'a>, String> {
    Writer::open(&ctx.paths, &ctx.out, epoch, &known(&ctx.paths, conf))
}

/// Write a `revoked` record for every live serial the ledger knows for each of `ids`, or for the
/// one `serial` asked for. Returns how many were written. Err: nothing was revoked, and says why.
pub(crate) fn revoke(
    ctx: &Ctx,
    ids: &[String],
    serial: Option<&str>,
    by: &str,
    reason: Option<&str>,
) -> Result<usize, String> {
    // without a configuration there are no stored certificates to read an issuer from: not an error
    let conf = Config::load(&ctx.paths, &|_| {}).unwrap_or_else(|_| Config::from_env());
    let mut w = writer(ctx, &conf, epoch(&ctx.paths))?;
    let mut targets = Vec::new();
    match serial {
        Some(s) => match w.serial(s) {
            Some(have) if ids.contains(&have.id) => {
                if !w.is_revoked(s) {
                    targets.push(have.clone());
                }
            }
            Some(have) => {
                return Err(format!(
                    "serial {s} belongs to cert '{}', not '{}'",
                    have.id,
                    ids.first().map_or("", String::as_str)
                ));
            }
            None => {
                return Err(format!(
                    "the ledger does not know serial {s}: a certificate signed before the ledger began is known only by the current serial of its id"
                ));
            }
        },
        None => {
            for id in ids {
                targets.extend(w.live_serials(id));
            }
        }
    }
    let at = ca_core::time::Utc::from_unix(ca_core::time::now()).iso();
    for t in &targets {
        let mut b = Map::new();
        b.insert("serial".into(), json!(t.serial));
        if let Some(i) = &t.issuer {
            b.insert("issuer".into(), json!(i));
        }
        if let Some(n) = &t.not_after {
            b.insert("not_after".into(), json!(n));
        }
        b.insert("id".into(), json!(t.id));
        if let Some(r) = reason {
            b.insert("reason".into(), json!(r));
        }
        b.insert("revoked_at".into(), json!(at));
        b.insert("by".into(), json!(by));
        w.append("revoked", Value::Object(b))?;
    }
    Ok(targets.len())
}

/// The latest end of the CA certificates this host holds: how long a revocation with no end date for
/// its certificate is kept.
fn keep_until(conf: &Config) -> Option<i64> {
    ["CA_CERT", "CA_INTERMEDIATE_CERT"]
        .iter()
        .filter_map(|k| Cert::load(Path::new(conf.get(k))))
        .map(|c| c.not_after())
        .max()
}

/// How many dropped lines make a compaction worth it. A test build can lower it (CA_TEST_COMPACT_MIN).
fn min_gain() -> usize {
    #[cfg(feature = "test-backend")]
    if let Some(n) = std::env::var("CA_TEST_COMPACT_MIN")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
    {
        return n;
    }
    ledger::MIN_GAIN
}

/// The time that decides what has expired: the clock, except that a test build can set it.
fn clock() -> i64 {
    super::crl::clock(ca_core::time::now())
}

/// What `ca renew` does at the end of every run: compact the ledger when it is worth it. Never
/// fails the caller, and is silent about a ledger that is stopped (`ca doctor` says so).
pub(crate) fn compact_if_due(ctx: &Ctx, conf: &Config) {
    if ledger::problem_now(&ctx.paths).is_some() {
        return;
    }
    match ledger::compact(
        &ctx.paths,
        epoch(&ctx.paths),
        clock(),
        keep_until(conf),
        min_gain(),
    ) {
        Ok(Some(c)) => {
            ctx.out.info(&format!(
                "Ledger compacted: {} line(s) moved to the archive, {} carried over",
                c.moved, c.carried
            ));
            ca_core::audit::log(
                &ctx.paths,
                &ctx.out,
                0,
                &["ledger".to_owned(), "compact".to_owned()],
                Some(json!({"segment": c.segment, "moved": c.moved, "carried": c.carried})),
            );
        }
        Ok(None) => {}
        Err(e) => {
            ctx.out.warn(&format!("The ledger was not compacted: {e}"));
            ca_core::audit::log(
                &ctx.paths,
                &ctx.out,
                1,
                &["ledger".to_owned(), "compact".to_owned()],
                None,
            );
        }
    }
}

/// After revocations were written: make the revocation list current now, not at the next run, and
/// send it to the nodes with a service that reads it. Never fails the caller (a list that cannot be
/// made or sent is a warning).
pub(crate) fn refresh_list(ctx: &Ctx) {
    if let Ok(conf) = Config::load(&ctx.paths, &|_| {}) {
        super::crl_keep_current(ctx, &conf, None);
        super::crl::deliver_now(ctx, &conf);
    }
}

// ── ca ledger show ──────────────────────────────────────────────────────────

/// `ca ledger show`: what the ledger holds, and whether it is fit to sign with.
pub(super) fn show(ctx: &mut Ctx, _p: &Parsed) -> Result<u8, Fail> {
    let i = ledger::inspect(&ctx.paths);
    let path = ledger::ledger_path(&ctx.paths);
    let counts: Map<String, Value> = i
        .counts
        .iter()
        .map(|(k, v)| (k.clone(), json!(v)))
        .collect();
    let ok = i.problem.is_none();
    if ctx.out.json {
        print_json(
            ctx,
            &json!({
                "ok": ok,
                "path": path.display().to_string(),
                "present": i.present,
                "ca_id": i.ca_id,
                "records": i.records,
                "first_seq": i.first_seq,
                "last": i.last.as_ref().map(ledger::Head::json),
                "head": i.head_file.as_ref().map(ledger::Head::json),
                "counts": Value::Object(counts),
                "torn_tail": i.torn_tail,
                "last_record": i.last_record,
                "problem": i.problem,
                "salvage": i.salvage.as_ref().map(|(f, r, c)| json!({"file": f, "revocations": r, "certs": c})),
            }),
        );
        return Ok(if ok { exit::OK } else { exit::FAIL });
    }
    let mut t = String::new();
    t.push_str(&format!("Ledger   {}\n", path.display()));
    if !i.present && i.head_file.is_none() {
        t.push_str("         none yet: it starts with the first certificate this CA signs\n");
    } else {
        t.push_str(&format!(
            "CA id    {}\n",
            i.ca_id.as_deref().unwrap_or("(unknown)")
        ));
        let kinds: Vec<String> = i.counts.iter().map(|(k, v)| format!("{k} {v}")).collect();
        t.push_str(&format!(
            "Records  {} ({})\n",
            i.records,
            if kinds.is_empty() {
                "none".to_owned()
            } else {
                kinds.join(", ")
            }
        ));
        if let Some(l) = &i.last_record {
            t.push_str(&format!(
                "Last     #{} {} {} {}\n",
                l.get("seq").and_then(Value::as_u64).unwrap_or(0),
                text(l, "event").unwrap_or("?"),
                text(l, "ts").unwrap_or(""),
                text(l, "id").unwrap_or("")
            ));
        }
        match (&i.last, &i.head_file) {
            (Some(l), Some(h)) if l == h => {
                t.push_str(&format!(
                    "Head     #{} matches this host's head file\n",
                    h.seq
                ));
            }
            (_, Some(h)) => {
                t.push_str(&format!("Head     this host's head file says #{}\n", h.seq))
            }
            (_, None) => t.push_str("Head     none: this host does not write the ledger\n"),
        }
        if i.torn_tail {
            t.push_str(
                "         the file ends in an unfinished line; the next write cuts it off\n",
            );
        }
        if let Some((file, revs, certs)) = &i.salvage {
            t.push_str(&format!(
                "Kept     {file} holds {revs} revocation(s) and {certs} certificate(s) this chain lacks: sudo ca ledger salvage\n"
            ));
        }
    }
    match &i.problem {
        None => t.push_str("Status   ok\n"),
        Some(why) => {
            t.push_str(&format!("Status   STOPPED: {why}\n"));
            t.push_str(
                "         nothing is signed or revoked until a person looks. If the loss is real and accepted: sudo ca ledger accept-loss\n",
            );
        }
    }
    ctx.out.stdout(&t);
    Ok(if ok { exit::OK } else { exit::FAIL })
}

// ── ca ledger accept-loss ───────────────────────────────────────────────────

/// `ca ledger accept-loss`: the way out of a stopped ledger. The damaged file is kept, not
/// replaced; the new chain says what it replaces.
pub(super) fn accept_loss(ctx: &mut Ctx, p: &Parsed) -> Result<u8, Fail> {
    let i = ledger::inspect(&ctx.paths);
    let force = flag(p, "FORCE");
    if i.problem.is_none() && !force {
        return Err(die(
            exit::PRECOND,
            "The ledger is not damaged: there is no loss to accept (ca ledger show)",
        ));
    }
    let why = i.problem.clone().unwrap_or_else(|| "forced".to_owned());
    ctx.out.say(&format!("The ledger stopped signing: {why}"));
    ctx.out.say("Accepting the loss means:");
    ctx.out
        .say("  - the damaged file is kept in the ledger archive, not deleted or replaced;");
    ctx.out.say(
        "  - a new chain begins with a 'restored' record that names the head the old one had;",
    );
    ctx.out.say(
        "  - every certificate and revocation state.json knows is written to it as 'seeded' (not seen at signing).",
    );
    ctx.out.say(
        "  Certificates signed, and revocations made, after the last good record are not in the new chain.",
    );
    if p.dry_run {
        ctx.out.say("[dry-run] nothing changed");
        return Ok(exit::OK);
    }
    if !confirm(ctx, p, "Accept the loss and start a new ledger?")? {
        ctx.out.say("Aborted.");
        return Ok(exit::OK);
    }
    let conf = Config::load(&ctx.paths, &|w| ctx.out.warn(w))?;
    let done = ledger::accept_loss(
        &ctx.paths,
        &ctx.out,
        epoch(&ctx.paths),
        &known(&ctx.paths, &conf),
        force,
    )
    .map_err(|m| die(exit::FAIL, m))?;
    if ctx.out.json {
        print_json(
            ctx,
            &json!({
                "ok": true,
                "kept_as": done.kept_as,
                "previous_head": done.previous_head.as_ref().map(ledger::Head::json),
                "seeded": done.seeded,
            }),
        );
        return Ok(exit::OK);
    }
    ctx.out.ok(&format!(
        "A new ledger was started{}; {} record(s) seeded from state.json",
        done.kept_as.as_deref().map_or(String::new(), |k| format!(
            " (the old one is kept as {}/{k})",
            ledger::archive_dir(&ctx.paths).display()
        )),
        done.seeded
    ));
    Ok(exit::OK)
}

// ── ca ledger compact ───────────────────────────────────────────────────────

/// `ca ledger compact`: move what no longer matters out of the active file (`renew` does this by
/// itself when it is worth it). Nothing is deleted: the lines go to the archive, untouched.
pub(super) fn compact(ctx: &mut Ctx, p: &Parsed) -> Result<u8, Fail> {
    let conf =
        Config::load(&ctx.paths, &|w| ctx.out.warn(w)).unwrap_or_else(|_| Config::from_env());
    if p.dry_run {
        ctx.out.say("[dry-run] nothing changed");
        return Ok(exit::OK);
    }
    let done = ledger::compact(
        &ctx.paths,
        epoch(&ctx.paths),
        clock(),
        keep_until(&conf),
        if flag(p, "FORCE") { 0 } else { min_gain() },
    )
    .map_err(|m| die(exit::FAIL, m))?;
    if ctx.out.json {
        print_json(
            ctx,
            &json!({"ok": true, "compacted": done.is_some(),
                    "segment": done.as_ref().map(|c| c.segment.clone()),
                    "moved": done.as_ref().map(|c| c.moved),
                    "carried": done.as_ref().map(|c| c.carried)}),
        );
        return Ok(exit::OK);
    }
    match done {
        Some(c) => ctx.out.ok(&format!(
            "{} line(s) moved to {}/{}; {} carried over, {} line(s) in the active file",
            c.moved,
            ledger::archive_dir(&ctx.paths).display(),
            c.segment,
            c.carried,
            c.kept
        )),
        None => ctx.out.say(
            "Nothing to compact: not enough of the ledger has expired (--force compacts anyway)",
        ),
    }
    Ok(exit::OK)
}

// ── ca ledger salvage ───────────────────────────────────────────────────────

/// The newest ledger kept from an earlier role: `<archive>/replaced-<time>.jsonl`.
fn newest_replaced(paths: &Paths) -> Option<PathBuf> {
    let dir = ledger::archive_dir(paths);
    let name = std::fs::read_dir(&dir)
        .ok()?
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("replaced-"))
        .max()?;
    Some(dir.join(name))
}

/// `ca ledger salvage`: write what a kept ledger holds and this chain lacks as `seeded` records
/// (`source: salvage`), the revocations first. Only on the host that writes.
pub(super) fn salvage(ctx: &mut Ctx, p: &Parsed) -> Result<u8, Fail> {
    let file = match p.get("FILE") {
        "" => newest_replaced(&ctx.paths).ok_or_else(|| {
            die(
                exit::PRECOND,
                "No ledger is kept from an earlier role (there is nothing in the archive named replaced-*); name one with --file",
            )
        })?,
        f => PathBuf::from(f),
    };
    if !file.is_file() {
        return Err(die(
            exit::PRECOND,
            format!("{} is not a file", file.display()),
        ));
    }
    let m = ledger::missing_from(&ctx.paths, &file).map_err(|e| die(exit::FAIL, e))?;
    ctx.out.say(&format!(
        "{} holds {} revocation(s) and {} certificate(s) this chain does not{}",
        file.display(),
        m.revocations.len(),
        m.certs.len(),
        if m.verified {
            ""
        } else {
            " (its own chain does not verify: they are read line by line and marked unverified)"
        }
    ));
    if m.revocations.is_empty() && m.certs.is_empty() {
        return Ok(exit::OK);
    }
    if p.dry_run {
        ctx.out.say("[dry-run] nothing changed");
        return Ok(exit::OK);
    }
    if !confirm(ctx, p, "Write them to the ledger as seeded records?")? {
        ctx.out.say("Aborted.");
        return Ok(exit::OK);
    }
    let conf = Config::load(&ctx.paths, &|_| {}).unwrap_or_else(|_| Config::from_env());
    let done = ledger::salvage(
        &ctx.paths,
        &ctx.out,
        epoch(&ctx.paths),
        &file,
        &known(&ctx.paths, &conf),
    )
    .map_err(|e| die(exit::FAIL, format!("Nothing was written: {e}")))?;
    if done.revocations > 0 {
        refresh_list(ctx);
    }
    if ctx.out.json {
        print_json(
            ctx,
            &json!({"ok": true, "revocations": done.revocations, "certs": done.certs, "verified": done.verified}),
        );
        return Ok(exit::OK);
    }
    ctx.out.ok(&format!(
        "{} revocation(s) and {} certificate(s) written to the ledger",
        done.revocations, done.certs
    ));
    Ok(exit::OK)
}
