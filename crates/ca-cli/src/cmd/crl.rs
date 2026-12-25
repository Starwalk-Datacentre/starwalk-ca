//! `ca crl show|build`: the certificate revocation list the CA makes, and the step `ca renew` and
//! `ca cert revoke` take to keep it current.
//!
//! The list is made from the revocations in the ledger (`docs/ledger.md`), never from state.json, and
//! never from a ledger that cannot be trusted: a ledger that does not verify, is shorter than its head
//! or is missing while its head says it existed gives no list at all (an empty list would tell every
//! service that nothing is revoked). It is signed by the CA that signs the leaf certificates (the
//! intermediate while one is in use, else the root) with the key `ca renew` already decrypts for its
//! run, and holds the revocations of that CA's certificates (and those whose issuer the ledger does
//! not know). It is made when a revocation is not on it yet, when it is past half its life, when it
//! is damaged, and when another CA signs now. The list sits at `<data dir>/crl/ca.crl`; a renewal and
//! `ca trust push` send it to the nodes whose agent takes one (`Sending`).

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use ca_core::conf::Config;
use ca_core::json::{Value, get, json};
use ca_core::state::State;
use ca_core::templates::Templates;
use ca_core::time::{Utc, now, parse_iso};
use ca_core::{Fail, exit};
use ca_pki::crl::{Crl, CrlSpec, RevokedSpec, crl_pem, issue_crl, serial_from_hex};
use ca_pki::ledger;
use ca_pki::x509::Cert;

use super::{die, print_json};
use crate::Ctx;
use crate::notifier::state_write;
use crate::renew::signer::{self, Signer};
use crate::spec::Parsed;

/// A list stays valid a week longer than the longest certificate it can hold an entry for, so a CA
/// host that stops renewing loses its certificates before its services start rejecting everyone for
/// an expired list. Never less than the default profile's lifetime plus that week (14 days).
const GRACE: i64 = 7 * 86_400;

/// How long a list made now is valid: the longest lifetime among the profiles the certificates use,
/// plus a week.
fn validity(ctx: &Ctx) -> i64 {
    let tpl = Templates::new(&ctx.paths);
    let lifetime = |name: &str| {
        tpl.profile(name)
            .ok()
            .and_then(|p| get(&p, "lifetime_s").and_then(Value::as_i64))
    };
    let used = ca_core::registry::require(&ctx.paths)
        .map(|r| r.all_certs())
        .unwrap_or_default();
    let longest = used
        .iter()
        .filter_map(|c| lifetime(&ca_core::json::get_or(c, "profile", "default")))
        .max()
        .unwrap_or(0);
    longest.max(lifetime("default").unwrap_or(7 * 86_400)) + GRACE
}

/// The time the list goes by: the clock, except in test builds, where `CA_TEST_NOW` sets it so the
/// tests can age a list without waiting a week.
pub(super) fn clock(real: i64) -> i64 {
    #[cfg(feature = "test-backend")]
    if let Some(t) = std::env::var("CA_TEST_NOW")
        .ok()
        .and_then(|v| v.parse::<i64>().ok())
    {
        return t;
    }
    real
}

/// Where the CA keeps its list.
pub(crate) fn path(ctx: &Ctx) -> PathBuf {
    ctx.paths.data_dir.join("crl").join("ca.crl")
}

/// A serial as upper case hex without leading zeros, as `ca cert show` and a read CRL give it.
fn hex_of(serial: &[u8]) -> String {
    let hex: String = serial
        .iter()
        .skip_while(|b| **b == 0)
        .map(|b| format!("{b:02X}"))
        .collect();
    if hex.is_empty() { "00".into() } else { hex }
}

/// What the ledger says belongs on the list, and how many revocations it left out because another CA
/// signed those certificates. Every revoked serial whose certificate has not expired by itself, once
/// each, for this CA: one whose issuer the ledger knows to be another CA is not on this CA's list,
/// one whose issuer it does not know goes on every list (an extra serial on a list is harmless:
/// serials are random). A revocation with no end date for the certificate stays until the latest
/// end of the CA certificates this host holds, since a profile's lifetime can change after the
/// signing. Err: the ledger cannot be trusted, and no list may be made.
fn entries(
    conf: &Config,
    paths: &ca_core::paths::Paths,
    at: i64,
) -> Result<(Vec<RevokedSpec>, usize), String> {
    let all = ledger::revocations(paths)?;
    let me = signing_cert(conf).map(|c| c.sha256_fingerprint());
    let ca_ends = ["CA_CERT", "CA_INTERMEDIATE_CERT"]
        .iter()
        .filter_map(|k| Cert::load(Path::new(conf.get(k))))
        .map(|c| c.not_after())
        .max();
    let mut out: Vec<RevokedSpec> = Vec::new();
    let mut other = 0usize;
    for r in all {
        let Some(serial) = serial_from_hex(&r.serial) else {
            continue;
        };
        let ends = r.not_after.as_deref().and_then(parse_iso).or(ca_ends);
        if ends.is_some_and(|t| t <= at) || out.iter().any(|e| hex_of(&e.serial) == hex_of(&serial))
        {
            continue;
        }
        if let (Some(i), Some(m)) = (&r.issuer, &me)
            && i != m
        {
            other += 1;
            continue;
        }
        let when = r.revoked_at.as_deref().and_then(parse_iso).unwrap_or(at);
        out.push(RevokedSpec { serial, at: when });
    }
    Ok((out, other))
}

/// The certificate of the CA that signs now (public, so no key is needed to read it).
fn signing_cert(conf: &Config) -> Option<Cert> {
    let inter = conf.get("CA_INTERMEDIATE_CERT");
    let file = if inter.is_empty() {
        conf.get("CA_CERT")
    } else {
        inter
    };
    Cert::load(Path::new(file))
}

/// Why a list has to be made now.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Why {
    First,
    Entries,
    Aging,
    Issuer,
    Damaged,
    Forced,
    Restored,
}

impl Why {
    fn words(self) -> &'static str {
        match self {
            Self::First => "a certificate was revoked",
            Self::Entries => "the revocations changed",
            Self::Aging => "the list is past half its life",
            Self::Issuer => "another CA signs now",
            Self::Damaged => "the list was unreadable",
            Self::Forced => "asked for",
            Self::Restored => "the CA was restored",
        }
    }
}

/// Does the list need making now? Cheap: no key is read. Err: the ledger cannot be trusted.
fn due(ctx: &Ctx, conf: &Config, at: i64) -> Result<Option<Why>, String> {
    let (want, _) = entries(conf, &ctx.paths, at)?;
    let file = path(ctx);
    if !file.exists() {
        return Ok((!want.is_empty()).then_some(Why::First));
    }
    let Some(have) = Crl::load(&file) else {
        return Ok(Some(Why::Damaged));
    };
    let listed: BTreeSet<String> = have.revoked().into_iter().map(|(s, _)| s).collect();
    let needed: BTreeSet<String> = want.iter().map(|e| hex_of(&e.serial)).collect();
    if listed != needed {
        return Ok(Some(Why::Entries));
    }
    let (made, next) = (have.this_update(), have.next_update().unwrap_or(0));
    if at >= made + (next - made) / 2 {
        return Ok(Some(Why::Aging));
    }
    if signing_cert(conf).is_some_and(|c| !have.signed_by(&c)) {
        return Ok(Some(Why::Issuer));
    }
    Ok(None)
}

/// A list that was just made.
pub(crate) struct Built {
    pub number: u64,
    pub entries: usize,
    pub next_update: i64,
    pub why: Why,
}

impl Built {
    fn line(&self) -> String {
        format!(
            "CRL {} made ({}): {} revoked, valid until {}",
            self.number,
            self.why.words(),
            self.entries,
            Utc::from_unix(self.next_update).iso()
        )
    }
}

fn write_file(file: &Path, data: &[u8]) -> Result<(), Fail> {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = file.parent().unwrap_or_else(|| Path::new("."));
    let cannot = |e: std::io::Error| {
        die(
            exit::PRECOND,
            format!("Cannot write {}: {e}", file.display()),
        )
    };
    std::fs::create_dir_all(dir).map_err(cannot)?;
    let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755));
    let tmp = dir.join(".ca.crl.tmp");
    std::fs::write(&tmp, data).map_err(cannot)?;
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644)).map_err(cannot)?;
    std::fs::rename(&tmp, file).map_err(cannot)
}

/// Make the list if it is due (or `force`), with the signer of this run or, when there is none, one
/// set up now. Ok(None): nothing to do.
pub(crate) fn refresh(
    ctx: &Ctx,
    conf: &Config,
    signer: Option<&Signer>,
    force: bool,
) -> Result<Option<Built>, Fail> {
    let at = clock(now());
    let why = if force {
        Some(Why::Forced)
    } else {
        due(ctx, conf, at).map_err(untrusted)?
    };
    let Some(why) = why else {
        return Ok(None);
    };
    let owned;
    let signer = match signer {
        Some(s) => s,
        None => {
            owned = signer::setup(&ctx.paths, conf, &ctx.out)?;
            &owned
        }
    };
    let built = issue(ctx, conf, signer, why, at)?;
    super::ha_push_after_change(ctx);
    Ok(Some(built))
}

fn untrusted(e: String) -> Fail {
    die(
        exit::PRECOND,
        format!("the ledger cannot be trusted, so no list is made: {e} (ca ledger show)"),
    )
}

/// Sign a list of what the ledger says is revoked, write it and record its number in state.
fn issue(ctx: &Ctx, conf: &Config, signer: &Signer, why: Why, at: i64) -> Result<Built, Fail> {
    let st = State::load(&ctx.paths).doc;
    let (want, _) = entries(conf, &ctx.paths, at).map_err(untrusted)?;
    let file = path(ctx);
    let before = Crl::load(&file).and_then(|c| c.number()).unwrap_or(0);
    let recorded = get(&st, "crl")
        .and_then(|c| get(c, "number"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    // never less than the last one plus one, and never less than the time: a list whose file and
    // record were both lost still outranks every list made before it
    let number = (before.max(recorded) + 1).max(u64::try_from(at).unwrap_or(0));
    let valid = validity(ctx);
    let spec = CrlSpec {
        number,
        this_update: at,
        next_update: at + valid,
        revoked: want.clone(),
    };
    let der = issue_crl(&signer.issuer, &spec)
        .map_err(|e| die(exit::PRECOND, format!("Could not make the CRL: {e}")))?;
    write_file(&file, crl_pem(&der).as_bytes())?;
    let issuer = Cert::from_der(signer.issuer.cert_der.clone())
        .map(|c| c.sha256_fingerprint())
        .unwrap_or_default();
    let record = json!({
        "number": number,
        "this_update": Utc::from_unix(at).iso(),
        "next_update": Utc::from_unix(at + valid).iso(),
        "revoked": want.len(),
        "issuer": issuer,
    });
    state_write(&ctx.paths, &ctx.out, false, move |doc| {
        if let Some(o) = doc.as_object_mut() {
            o.insert("crl".into(), record);
        }
    });
    Ok(Built {
        number,
        entries: want.len(),
        next_update: at + valid,
        why,
    })
}

/// What `ca renew` and `ca cert revoke` do: keep the list current, say so when it was made, and
/// never fail the caller: a list that cannot be made is a warning, not a failed renewal.
pub(crate) fn keep_current(ctx: &Ctx, conf: &Config, signer: Option<&Signer>) {
    match refresh(ctx, conf, signer, false) {
        Ok(Some(b)) => ctx.out.ok(&b.line()),
        Ok(None) => {}
        Err(f) => ctx
            .out
            .warn(&format!("CRL not made: {}", f.msg.trim_end_matches('.'))),
    }
}

/// What `ca restore` does with the list, once the ledger is settled. The list and the registry it
/// unpacked are the backup's, while the ledger may hold revocations made since (the host's own goes
/// on when it goes further). So the list is made anew from the ledger, with a number that is at
/// least the time, and the certificates the registry shows as current that are revoked are named.
/// Nothing is sent to another host, and nothing here fails the restore.
pub(super) fn after_restore(ctx: &Ctx, conf: &Config) {
    // a standby makes no list and issues nothing
    if ca_core::ha::blocks_changes(&ca_core::ha::role(&ctx.paths)) {
        return;
    }
    let at = clock(now());
    match entries(conf, &ctx.paths, at) {
        Err(e) => ctx.out.warn(&format!("CRL not made: {e} (ca ledger show)")),
        // nothing revoked and no list ever made: there is none to set right
        Ok((want, _)) if want.is_empty() && !path(ctx).exists() => {}
        Ok(_) => match signer::setup(&ctx.paths, conf, &ctx.out)
            .and_then(|s| issue(ctx, conf, &s, Why::Restored, at))
        {
            Ok(b) => ctx.out.ok(&b.line()),
            Err(f) => ctx.out.warn(&format!(
                "CRL not made: {} (make it with: sudo ca crl build)",
                f.msg.trim_end_matches('.')
            )),
        },
    }
    let stale = revoked_but_current(ctx, at);
    for (id, node, serial) in &stale {
        ctx.out.warn(&format!(
            "{id} on {node}: serial {serial} is revoked, and the restored registry shows it as current"
        ));
    }
    if !stale.is_empty() {
        ctx.out
            .say("    Give each a new certificate: sudo ca renew --cert <id>");
        ctx.out.say(
            "    If you removed one after the backup, remove it again: ca cert rm, ca route rm or ca node rm",
        );
    }
}

/// The certificates whose current serial in state.json is revoked in the ledger, as (id, node,
/// serial). One that has ended by itself is left out.
fn revoked_but_current(ctx: &Ctx, at: i64) -> Vec<(String, String, String)> {
    let key = |serial: &str| serial_from_hex(serial).map(|s| hex_of(&s));
    let revoked: BTreeSet<String> = ledger::revocations(&ctx.paths)
        .unwrap_or_default()
        .iter()
        .filter(|r| {
            r.not_after
                .as_deref()
                .and_then(parse_iso)
                .is_none_or(|t| t > at)
        })
        .filter_map(|r| key(&r.serial))
        .collect();
    let st = State::load(&ctx.paths).doc;
    let current = |id: &str| {
        get(&st, "certs")
            .and_then(|c| get(c, id))
            .and_then(|c| get(c, "serial"))
            .and_then(Value::as_str)
    };
    ca_core::registry::require(&ctx.paths)
        .map(|r| r.all_certs())
        .unwrap_or_default()
        .iter()
        .filter_map(|c| {
            let id = ca_core::json::get_or(c, "id", "");
            let serial = current(&id)?.to_owned();
            revoked
                .contains(&key(&serial)?)
                .then(|| (id, ca_core::json::get_or(c, "node", ""), serial))
        })
        .collect()
}

/// Does `ca renew` have a reason to set up the signer for the list alone?
pub(crate) fn needs_signer(ctx: &Ctx, conf: &Config) -> bool {
    // with a ledger that cannot be trusted nothing can be made, so there is no reason for a signer
    due(ctx, conf, clock(now())).is_ok_and(|w| w.is_some())
}

/// The list as a node is sent it: with the certificate of the CA that signed it, which the node's
/// trust bundle need not hold.
pub(crate) struct Sending {
    /// as the agent's `hello` gives it
    pub number: String,
    pub payload: Vec<u8>,
}

/// What to send the nodes now. None: there is no list, or none that a node would take.
pub(crate) fn sending(ctx: &Ctx, conf: &Config) -> Option<Sending> {
    let list = Crl::load(&path(ctx))?;
    let maker = signing_cert(conf).filter(|c| list.signed_by(c))?;
    if list.next_update().is_none_or(|t| t <= clock(now())) {
        return None;
    }
    let mut payload = list.to_pem();
    payload.push_str(&ca_pki::issue::cert_pem(maker.der()));
    Some(Sending {
        number: list.number()?.to_string(),
        payload: payload.into_bytes(),
    })
}

impl Sending {
    /// Does a node that answered `hello` with these facts take a list, and lack this one?
    pub(crate) fn wanted(&self, hello: &Value) -> bool {
        takes(hello)
            && get(hello, "crl_number").and_then(Value::as_str) != Some(self.number.as_str())
    }
}

/// Does the agent that answered `hello` with these facts take a list?
pub(crate) fn takes(hello: &Value) -> bool {
    get(hello, "caps")
        .and_then(Value::as_str)
        .is_some_and(|c| c.split(',').any(|c| c == "crl"))
}

/// What `ca doctor` says of the list on a node that answered `hello` with these facts: the level, the
/// message and what to do. An old list on a node is as it should be until its next renewal; one that
/// has ended makes every service that reads it refuse every client.
pub(crate) fn on_node(node: &str, hello: &Value, list: &Sending) -> (&'static str, String, String) {
    const SOON: i64 = 3 * 86_400;
    let push = format!("sudo ca trust push --node {node}");
    if !takes(hello) {
        return (
            "info",
            format!("{node}: its agent does not take the revocation list"),
            format!("ca node upgrade {node}"),
        );
    }
    let has = get(hello, "crl_number").and_then(Value::as_str);
    let until = get(hello, "crl_until")
        .and_then(Value::as_str)
        .and_then(|t| t.parse::<i64>().ok());
    let ends = |t: i64| Utc::from_unix(t).iso();
    let at = clock(now());
    match (has, until) {
        (None, _) => (
            "info",
            format!("{node} has no revocation list yet"),
            format!("its next renewal brings it; now: {push}"),
        ),
        (Some(_), Some(t)) if t <= at => (
            "warn",
            format!(
                "{node}: its revocation list ended on {}, so a service that reads it refuses every client",
                ends(t)
            ),
            push,
        ),
        (Some(_), Some(t)) if t <= at + SOON => (
            "warn",
            format!("{node}: its revocation list ends on {}", ends(t)),
            push,
        ),
        (Some(_), Some(_)) if !list.wanted(hello) => (
            "ok",
            format!("{node} has the current revocation list"),
            String::new(),
        ),
        (Some(_), Some(t)) => (
            "info",
            format!(
                "{node} has an older revocation list (valid until {})",
                ends(t)
            ),
            format!("its next renewal brings the current one; now: {push}"),
        ),
        (Some(_), None) => (
            "warn",
            format!("{node}: its revocation list cannot be read"),
            push,
        ),
    }
}

/// The state of the list for `ca doctor` and the metrics. None: there is no list and none is wanted.
pub(crate) struct Health {
    /// `ok`, `warn` or `fail`
    pub level: &'static str,
    pub message: String,
    pub hint: String,
    pub number: u64,
    pub next_update: i64,
    pub entries: usize,
}

pub(crate) fn health(ctx: &Ctx, conf: &Config, at: i64) -> Option<Health> {
    let at = clock(at);
    let file = path(ctx);
    let (wanted, other) = match entries(conf, &ctx.paths, at) {
        Ok((w, other)) => (w.len(), other),
        // no list and a ledger that cannot be trusted: `ca doctor` already says so under PKI/ledger
        Err(_) if !file.exists() => return None,
        Err(e) => {
            return Some(Health {
                level: "fail",
                message: format!(
                    "the list cannot be kept current: the ledger cannot be trusted ({e})"
                ),
                hint: "ca ledger show".into(),
                number: 0,
                next_update: 0,
                entries: 0,
            });
        }
    };
    if !file.exists() {
        return (wanted > 0).then(|| Health {
            level: "warn",
            message: format!("{wanted} revoked certificate(s) are not on a list yet"),
            hint: "sudo ca crl build (ca renew does it on its next run)".into(),
            number: 0,
            next_update: 0,
            entries: 0,
        });
    }
    let Some(crl) = Crl::load(&file) else {
        return Some(Health {
            level: "fail",
            message: format!("the CRL is unreadable: {}", file.display()),
            hint: "sudo ca crl build".into(),
            number: 0,
            next_update: 0,
            entries: 0,
        });
    };
    let (made, next) = (crl.this_update(), crl.next_update().unwrap_or(0));
    let number = crl.number().unwrap_or(0);
    let listed = crl.revoked().len();
    let when = Utc::from_unix(next).iso();
    let (level, message, hint) = if next <= at {
        (
            "fail",
            format!("the CRL expired on {when}"),
            "sudo ca crl build; if ca renew has been failing, find out why: ca status",
        )
    } else if at >= made + (next - made) / 2 {
        (
            "warn",
            format!("the CRL is past half its life (valid until {when})"),
            "ca renew refreshes it; check the timer and the last run: ca status",
        )
    } else if signing_cert(conf).is_some_and(|c| !crl.signed_by(&c)) {
        (
            "warn",
            "the CRL was made by another CA than the one that signs now".to_owned(),
            "sudo ca crl build",
        )
    } else if listed != wanted {
        (
            "warn",
            format!("the CRL lists {listed} certificate(s), the ledger says {wanted}"),
            "sudo ca crl build (ca renew does it on its next run)",
        )
    } else {
        let others = if other > 0 {
            format!(
                "; {other} more were signed by another CA than the one that signs now, and are on no list until they expire"
            )
        } else {
            String::new()
        };
        (
            "ok",
            format!("CRL {number} lists {listed} certificate(s), valid until {when}{others}"),
            "",
        )
    };
    Some(Health {
        level,
        message,
        hint: hint.to_owned(),
        number,
        next_update: next,
        entries: listed,
    })
}

/// `ca crl show`
pub(super) fn show(ctx: &mut Ctx, p: &Parsed) -> Result<u8, Fail> {
    let _ = p;
    ca_core::registry::require(&ctx.paths)?;
    let file = path(ctx);
    let crl = Crl::load(&file);
    if file.exists() && crl.is_none() {
        return Err(die(
            exit::PRECOND,
            format!(
                "{} is not a CRL: sudo ca crl build makes a new one",
                file.display()
            ),
        ));
    }
    let at = clock(now());
    let Some(crl) = crl else {
        if ctx.out.json {
            print_json(ctx, &json!({"file": null, "crl": null}));
        } else {
            ctx.out.say(
                "No CRL yet. One is made when a certificate is revoked (ca cert revoke), or with: sudo ca crl build",
            );
        }
        return Ok(exit::OK);
    };
    let iso = |t: i64| Utc::from_unix(t).iso();
    let next = crl.next_update().unwrap_or(0);
    let status = if next <= at {
        "expired"
    } else if at >= crl.this_update() + (next - crl.this_update()) / 2 {
        "aging"
    } else {
        "current"
    };
    let revoked = crl.revoked();
    if ctx.out.json {
        let list: Vec<Value> = revoked
            .iter()
            .map(|(s, t)| json!({"serial": s, "at": iso(*t)}))
            .collect();
        print_json(
            ctx,
            &json!({
                "file": file.display().to_string(),
                "issuer": crl.issuer(),
                "number": crl.number(),
                "this_update": iso(crl.this_update()),
                "next_update": iso(next),
                "status": status,
                "revoked": list,
            }),
        );
        return Ok(exit::OK);
    }
    let mut t = format!(
        "CRL {}\n  file       {}\n  issuer     {}\n  made       {}\n  next       {}  ({status})\n  revoked    {}\n",
        crl.number().map_or_else(|| "?".into(), |n| n.to_string()),
        file.display(),
        crl.issuer(),
        iso(crl.this_update()),
        iso(next),
        revoked.len()
    );
    for (serial, when) in &revoked {
        t.push_str(&format!("    {serial}  revoked {}\n", iso(*when)));
    }
    ctx.out.data(&t);
    Ok(exit::OK)
}

/// `ca crl build`
pub(super) fn build(ctx: &mut Ctx, p: &Parsed) -> Result<u8, Fail> {
    let _ = p;
    ca_core::registry::require(&ctx.paths)?;
    let conf = Config::load(&ctx.paths, &|w| ctx.out.warn(w))?;
    let built = refresh(ctx, &conf, None, true)?;
    let Some(b) = built else {
        return Ok(exit::OK);
    };
    if ctx.out.json {
        print_json(
            ctx,
            &json!({"number": b.number, "revoked": b.entries,
                    "next_update": Utc::from_unix(b.next_update).iso(),
                    "file": path(ctx).display().to_string()}),
        );
        return Ok(exit::OK);
    }
    ctx.out.ok(&format!(
        "CRL {} made: {} revoked, valid until {}",
        b.number,
        b.entries,
        Utc::from_unix(b.next_update).iso()
    ));
    ctx.out.say(&format!("  {}", path(ctx).display()));
    Ok(exit::OK)
}
