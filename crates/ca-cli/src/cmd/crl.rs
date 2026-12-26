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
//! is damaged, when another CA signs now, and when another host made a newer one (`superseded_by`).
//! The list sits at `<data dir>/crl/ca.crl`; a renewal and `ca trust push` send it to the nodes whose
//! agent takes one (`Sending`).
//!
//! A service that checks revocation wants a list from every CA in a chain, and refuses every client
//! when one is missing or has ended. So with an intermediate the root has a list too, which it signs
//! while its key is on this host and once more, for a year, when the key leaves (`pki root export`),
//! and a CA that stops signing leaves a list for the certificates it issued (`switch`). Those lists
//! sit in `<data dir>/pki/crl`, which a standby and a backup hold, since they may be impossible to
//! make again. The nodes of routes that check revocation (`readers`) get a new list at once.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use ca_core::conf::Config;
use ca_core::json::{Value, get, json, truthy};
use ca_core::registry::{Registry, route_apps, route_outreach};
use ca_core::state::State;
use ca_core::store::Lock;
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

/// The root's list while an intermediate signs: its key may be offline, so it lasts a year.
const ROOT_LIFE: i64 = 365 * 86_400;

/// When `ca doctor` starts to say that the root's list ends.
const ROOT_SOON: i64 = 60 * 86_400;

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
    entries_of(signing_cert(conf).as_ref(), conf, paths, at)
}

/// The same for the list of the CA with this certificate.
fn entries_of(
    ca: Option<&Cert>,
    conf: &Config,
    paths: &ca_core::paths::Paths,
    at: i64,
) -> Result<(Vec<RevokedSpec>, usize), String> {
    let all = ledger::revocations(paths)?;
    let me = ca.map(Cert::sha256_fingerprint);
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

/// Does an intermediate sign now?
fn by_intermediate(conf: &Config) -> bool {
    !conf.get("CA_INTERMEDIATE_CERT").is_empty()
}

fn root_cert(conf: &Config) -> Option<Cert> {
    Cert::load(Path::new(conf.get("CA_CERT")))
}

/// The configuration under which the root signs, with this key file or its own.
fn as_root(conf: &Config, key: &str) -> Config {
    let mut c = conf.clone();
    c.set("CA_INTERMEDIATE_CERT", "");
    c.set("CA_INTERMEDIATE_KEY", "");
    if !key.is_empty() {
        c.set("CA_KEY_ENC", key);
    }
    c
}

/// Where the lists are that this host may not be able to make again.
fn kept_dir(ctx: &Ctx) -> PathBuf {
    ctx.paths.data_dir.join("pki").join("crl")
}

fn root_file(ctx: &Ctx) -> PathBuf {
    kept_dir(ctx).join("root.crl")
}

/// The root's own list for the time an intermediate signs, if it is there and holds at `at`.
fn root_list(ctx: &Ctx, conf: &Config, at: i64) -> Option<(Crl, Cert)> {
    let root = root_cert(conf)?;
    let list = Crl::load(&root_file(ctx))?;
    (list.signed_by(&root) && list.next_update().is_some_and(|t| t > at)).then_some((list, root))
}

/// The lists that CAs left when they stopped signing, the one that ends last first. Each file holds
/// the list and the certificate of its CA.
fn left_lists(ctx: &Ctx, at: i64) -> Vec<(Crl, Cert)> {
    let mut out: Vec<(Crl, Cert)> = std::fs::read_dir(kept_dir(ctx))
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.file_name() != "root.crl")
        .filter_map(|e| std::fs::read(e.path()).ok())
        .filter_map(|b| {
            let text = String::from_utf8_lossy(&b).into_owned();
            Some((Crl::first_pem(&text)?, Cert::first_pem(&text)?))
        })
        .filter(|(l, c)| l.signed_by(c) && l.next_update().is_some_and(|t| t > at))
        .collect();
    out.sort_by_key(|(l, _)| std::cmp::Reverse(l.next_update()));
    out
}

/// The services that read the list, by node: those of the routes that check revocation, and those of
/// routes that did when the node was last sent one. A service whose configuration still names the
/// list refuses every client once it ends, so a node goes on getting it after its route is changed.
fn readers(reg: &Registry, state: &Value) -> BTreeMap<String, BTreeSet<String>> {
    let mut out: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for r in reg
        .routes()
        .iter()
        .filter(|r| truthy(get(r, "check_revocation")))
    {
        for m in route_outreach(r).iter().chain(&route_apps(r)) {
            out.entry(ca_core::json::get_or(m, "node", ""))
                .or_default()
                .insert(ca_core::json::get_or(r, "service", "nginx"));
        }
    }
    let known = get(state, "nodes").and_then(Value::as_object);
    for (node, facts) in known.into_iter().flatten() {
        let services = get(facts, "crl")
            .and_then(|c| get(c, "services"))
            .and_then(Value::as_array);
        for s in services.into_iter().flatten().filter_map(Value::as_str) {
            if super::service::exists(reg, node, s) {
                out.entry(node.clone()).or_default().insert(s.to_owned());
            }
        }
    }
    out.retain(|n, _| reg.node(n).is_some());
    out
}

fn readers_now(ctx: &Ctx) -> BTreeMap<String, BTreeSet<String>> {
    ca_core::registry::require(&ctx.paths)
        .map(|reg| readers(&reg, &State::load(&ctx.paths).doc))
        .unwrap_or_default()
}

/// Does a service on this node read the list?
pub(crate) fn read_on(ctx: &Ctx, node: &str) -> bool {
    readers_now(ctx).contains_key(node)
}

/// Why a list has to be made now.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Why {
    First,
    Read,
    Entries,
    Aging,
    Issuer,
    Damaged,
    Forced,
    Restored,
    Superseded,
}

impl Why {
    fn words(self) -> &'static str {
        match self {
            Self::First => "a certificate was revoked",
            Self::Read => "a route checks revocation",
            Self::Entries => "the revocations changed",
            Self::Aging => "the list is past half its life",
            Self::Issuer => "another CA signs now",
            Self::Damaged => "the list was unreadable",
            Self::Forced => "asked for",
            Self::Restored => "the CA was restored",
            Self::Superseded => "the list on this host was not the newest",
        }
    }
}

/// Does the list need making now? Cheap: no key is read. Err: the ledger cannot be trusted.
fn due(ctx: &Ctx, conf: &Config, at: i64) -> Result<Option<Why>, String> {
    let (want, _) = entries(conf, &ctx.paths, at)?;
    let file = path(ctx);
    if !file.exists() {
        return Ok(if !want.is_empty() {
            Some(Why::First)
        } else {
            // a service that reads the list cannot start without one, even an empty one
            (!readers_now(ctx).is_empty()).then_some(Why::Read)
        });
    }
    let Some(have) = Crl::load(&file) else {
        return Ok(Some(Why::Damaged));
    };
    if superseded_by(ctx, &have).is_some() {
        return Ok(Some(Why::Superseded));
    }
    if let Some(why) = outdated(&have, &want, at) {
        return Ok(Some(why));
    }
    if signing_cert(conf).is_some_and(|c| !have.signed_by(&c)) {
        return Ok(Some(Why::Issuer));
    }
    Ok(None)
}

/// The number of the list that was made last, as state.json has it.
fn recorded(ctx: &Ctx) -> Option<u64> {
    get(&State::load(&ctx.paths).doc, "crl")
        .and_then(|c| get(c, "number"))
        .and_then(Value::as_u64)
}

/// The number of a newer list than this one, made on another host. state.json goes to the standby and
/// comes back from it, the list stays on the host that made it. So after a takeover and back this host
/// still has the list it made before, and every node that got the newer one refuses it.
fn superseded_by(ctx: &Ctx, have: &Crl) -> Option<u64> {
    recorded(ctx).filter(|last| have.number().is_none_or(|n| n < *last))
}

/// A list that does not hold what it should, or is past half its life.
fn outdated(have: &Crl, want: &[RevokedSpec], at: i64) -> Option<Why> {
    let listed: BTreeSet<String> = have.revoked().into_iter().map(|(s, _)| s).collect();
    let needed: BTreeSet<String> = want.iter().map(|e| hex_of(&e.serial)).collect();
    if listed != needed {
        return Some(Why::Entries);
    }
    let (made, next) = (have.this_update(), have.next_update().unwrap_or(0));
    (at >= made + (next - made) / 2).then_some(Why::Aging)
}

/// Does the root's own list need making, and can it be? Only where a service reads the lists, an
/// intermediate signs, and the root key is on this host.
fn root_due(ctx: &Ctx, conf: &Config, at: i64) -> Option<Why> {
    let key = conf.get("CA_KEY_ENC");
    if !by_intermediate(conf) || key.is_empty() || !Path::new(key).is_file() {
        return None;
    }
    let root = root_cert(conf)?;
    if readers_now(ctx).is_empty() {
        return None;
    }
    let (want, _) = entries_of(Some(&root), conf, &ctx.paths, at).ok()?;
    match root_list(ctx, conf, at) {
        None => Some(Why::Read),
        Some((have, _)) => outdated(&have, &want, at),
    }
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

/// The number for the next list: never less than the last one plus one, and never less than the time:
/// a list whose file and record were both lost still outranks every list made before it. One count
/// for the lists of every CA here, since a CA's list may move from one file to another.
fn next_number(ctx: &Ctx, at: i64) -> u64 {
    let kept = left_lists(ctx, 0).into_iter().map(|(l, _)| l);
    let last = [Crl::load(&path(ctx)), Crl::load(&root_file(ctx))]
        .into_iter()
        .flatten()
        .chain(kept)
        .filter_map(|l| l.number())
        .chain(recorded(ctx))
        .max()
        .unwrap_or(0);
    (last + 1).max(u64::try_from(at).unwrap_or(0))
}

/// Make a list that is kept in `<data dir>/pki/crl`: the root's, or the one a CA leaves behind. The
/// signer is the one `conf` sets up.
fn issue_kept(
    ctx: &Ctx,
    conf: &Config,
    file: &Path,
    valid: i64,
    why: Why,
    at: i64,
) -> Result<Built, Fail> {
    let signer = signer::setup(&ctx.paths, conf, &ctx.out)?;
    let maker = signing_cert(conf);
    let (revoked, _) = entries_of(maker.as_ref(), conf, &ctx.paths, at).map_err(untrusted)?;
    let spec = CrlSpec {
        number: next_number(ctx, at),
        this_update: at,
        next_update: at + valid,
        revoked,
    };
    let der = issue_crl(&signer.issuer, &spec)
        .map_err(|e| die(exit::PRECOND, format!("Could not make the CRL: {e}")))?;
    let text = crl_pem(&der) + &ca_pki::issue::cert_pem(&signer.issuer.cert_der);
    write_file(file, text.as_bytes())?;
    Ok(Built {
        number: spec.number,
        entries: spec.revoked.len(),
        next_update: spec.next_update,
        why,
    })
}

/// Make the root's own list, valid for a year.
fn issue_root(ctx: &Ctx, conf: &Config, key: &str, why: Why, at: i64) -> Result<Built, Fail> {
    let b = issue_kept(
        ctx,
        &as_root(conf, key),
        &root_file(ctx),
        ROOT_LIFE,
        why,
        at,
    )?;
    ctx.out.ok(&format!("The root's own {}", b.line()));
    Ok(b)
}

/// Sign a list of what the ledger says is revoked, write it and record its number in state.
fn issue(ctx: &Ctx, conf: &Config, signer: &Signer, why: Why, at: i64) -> Result<Built, Fail> {
    let (want, _) = entries(conf, &ctx.paths, at).map_err(untrusted)?;
    let file = path(ctx);
    let number = next_number(ctx, at);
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
    let at = clock(now());
    if let Some(why) = root_due(ctx, conf, at) {
        match issue_root(ctx, conf, "", why, at) {
            Ok(_) => super::ha_push_after_change(ctx),
            Err(f) => ctx.out.warn(&format!(
                "The root's own CRL was not made: {}",
                f.msg.trim_end_matches('.')
            )),
        }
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
    let at = clock(now());
    due(ctx, conf, at).is_ok_and(|w| w.is_some()) || root_due(ctx, conf, at).is_some()
}

/// The lists as a node is sent them: with the certificates of the CAs that signed them, which the
/// node's trust bundle need not hold.
pub(crate) struct Sending {
    /// as the agent's `hello` gives it: the number of each list
    pub number: String,
    pub payload: Vec<u8>,
}

/// As many lists as a node takes.
const MAX_LISTS: usize = 4;

/// What to send the nodes now: the list of the CA that signs, with an intermediate the root's, and
/// those of CAs that signed before. None: there is no list, or none that a node would take (one that
/// has ended, or that a newer one replaced), or a service reads the lists and would refuse every
/// client, since the root's is missing.
pub(crate) fn sending(ctx: &Ctx, conf: &Config) -> Option<Sending> {
    let at = clock(now());
    let list = Crl::load(&path(ctx))?;
    let maker = signing_cert(conf).filter(|c| list.signed_by(c))?;
    if list.next_update().is_none_or(|t| t <= at) || superseded_by(ctx, &list).is_some() {
        return None;
    }
    let mut lists = vec![(list, maker)];
    if by_intermediate(conf) {
        match root_list(ctx, conf, at) {
            Some(root) => lists.push(root),
            None if !readers_now(ctx).is_empty() => return None,
            None => {}
        }
    }
    for (l, c) in left_lists(ctx, at) {
        if lists.len() < MAX_LISTS && !lists.iter().any(|(_, m)| m.spki_der() == c.spki_der()) {
            lists.push((l, c));
        }
    }
    let numbers: Option<Vec<String>> = lists
        .iter()
        .map(|(l, _)| l.number().map(|n| n.to_string()))
        .collect();
    let mut payload: String = lists.iter().map(|(l, _)| l.to_pem()).collect();
    payload.extend(lists.iter().map(|(_, c)| ca_pki::issue::cert_pem(c.der())));
    Some(Sending {
        number: numbers?.join(","),
        payload: payload.into_bytes(),
    })
}

/// After `ca trust push` gave a node the lists and reloaded these services. A node none of whose
/// services read them is not noted: that would make it one that does.
pub(super) fn pushed(ctx: &Ctx, node: &str, number: &str, reloaded: &BTreeSet<String>) {
    if let Some(services) = readers_now(ctx).get(node).filter(|s| s.is_subset(reloaded)) {
        record(ctx, node, number, services);
    }
}

/// Note in state.json which lists a node has, and which of its services read them.
fn record(ctx: &Ctx, node: &str, number: &str, services: &BTreeSet<String>) {
    let (node, rec) = (
        node.to_owned(),
        json!({"number": number, "services": services.iter().collect::<Vec<_>>()}),
    );
    state_write(&ctx.paths, &ctx.out, false, move |doc| {
        let nodes = doc.as_object_mut().map(|o| {
            o.entry("nodes")
                .or_insert_with(|| Value::Object(ca_core::json::Map::new()))
        });
        if let Some(nodes) = nodes.and_then(Value::as_object_mut)
            && let Some(facts) = nodes
                .entry(node)
                .or_insert_with(|| Value::Object(ca_core::json::Map::new()))
                .as_object_mut()
        {
            facts.insert("crl".into(), rec);
        }
    });
}

/// Send the lists to every node with a service that reads them and that lacks the current ones, and
/// reload those services. A node that cannot be reached is tried again by every `ca renew`. Returns
/// the nodes that did not get them. The caller holds the renew lock.
pub(crate) fn deliver(ctx: &Ctx, conf: &Config) -> Vec<String> {
    let Ok(reg) = ca_core::registry::require(&ctx.paths) else {
        return Vec::new();
    };
    let st = State::load(&ctx.paths).doc;
    let readers = readers(&reg, &st);
    if readers.is_empty() {
        return Vec::new();
    }
    let Some(list) = sending(ctx, conf) else {
        ctx.out.warn(
            "There is no complete revocation list to send, and routes check revocation: ca doctor says what is missing",
        );
        return readers.into_keys().collect();
    };
    let mut failed = Vec::new();
    for (node, services) in readers {
        let has = get(&st, "nodes")
            .and_then(|n| get(n, &node))
            .and_then(|n| get(n, "crl"));
        let current = has.and_then(|c| get(c, "number")).and_then(Value::as_str)
            == Some(list.number.as_str());
        let told = |s: &String| {
            has.and_then(|c| get(c, "services"))
                .and_then(Value::as_array)
                .is_some_and(|a| a.iter().any(|x| x.as_str() == Some(s)))
        };
        if current && services.iter().all(told) {
            continue;
        }
        match super::trust::send_list(ctx, &reg, &node, &services, &list) {
            Ok(()) => {
                record(ctx, &node, &list.number, &services);
                let names: Vec<&str> = services.iter().map(String::as_str).collect();
                ctx.out.ok(&format!(
                    "{node} has the revocation list, number {} (reloaded: {})",
                    list.number,
                    names.join(", ")
                ));
            }
            Err(why) => {
                ctx.out.warn(&format!(
                    "{node} did not get the revocation list, and accepts what was revoked since its last one: {why}. Every ca renew tries again"
                ));
                failed.push(node);
            }
        }
    }
    failed
}

/// The same from a command that does not hold the renew lock.
pub(crate) fn deliver_now(ctx: &Ctx, conf: &Config) -> Vec<String> {
    if readers_now(ctx).is_empty() {
        return Vec::new();
    }
    match Lock::acquire(&ctx.paths.renew_lock, std::time::Duration::from_secs(30)) {
        Ok(_held) => deliver(ctx, conf),
        Err(_) => {
            ctx.out.warn(
                "Another 'ca renew' is running, so the revocation list was not sent now: the next one sends it",
            );
            readers_now(ctx).into_keys().collect()
        }
    }
}

/// May a route of this service check revocation? Err says what is in the way.
pub(super) fn can_check(
    ctx: &Ctx,
    conf: &Config,
    tpl: &Templates,
    service: &str,
) -> Result<(), Fail> {
    let no = |m: String| Err(die(exit::PRECOND, m));
    for role in ["outreach", "app"] {
        let text = tpl.find("snippets", &format!("{service}/{role}"));
        if !text.is_some_and(|f| f.text.contains("{{#check_revocation}}")) {
            return no(format!(
                "The snippet '{service}/{role}' has no {{{{#check_revocation}}}} part, so its config would not check revocation (the shipped nginx and haproxy snippets have one)"
            ));
        }
    }
    let mut signers = vec![signing_cert(conf)];
    if by_intermediate(conf) {
        signers.push(root_cert(conf));
    }
    for c in signers {
        let Some(c) = c else {
            return no("The certificate of the CA cannot be read (ca doctor)".into());
        };
        if !c.may_sign_lists() {
            return no(format!(
                "The certificate of '{}' does not allow it to sign a revocation list (its key usage has no cRLSign), so a service that checks one would refuse every client",
                c.subject()
            ));
        }
    }
    let key = conf.get("CA_KEY_ENC");
    let root_key = !key.is_empty() && Path::new(key).is_file();
    if by_intermediate(conf) && !root_key && root_list(ctx, conf, clock(now())).is_none() {
        return no(ROOT_MISSING.into());
    }
    Ok(())
}

const ROOT_MISSING: &str = "With an intermediate, a service that checks revocation also needs a list from the root, and the root key is not on this host. Make it once a year with the exported key: sudo ca crl build --root-key <file>";

/// Before another CA signs (`new` instead of `old`): the services that check revocation refuse a
/// certificate of a CA they have no list of. So the CA that stops leaves a list that outlives its
/// certificates, the new one makes its first, and both are on every node that reads them before
/// anything is signed. Err: a node did not get them, and nothing may be switched.
pub(super) fn switch(ctx: &Ctx, old: &Config, new: &Config) -> Result<(), Fail> {
    let same = signing_cert(old).map(|c| c.sha256_fingerprint())
        == signing_cert(new).map(|c| c.sha256_fingerprint());
    if same || readers_now(ctx).is_empty() {
        return Ok(());
    }
    can_sign(new)?;
    let at = clock(now());
    if by_intermediate(old) {
        let name = signing_cert(old)
            .map(|c| c.sha256_fingerprint().replace(':', "").to_ascii_lowercase())
            .unwrap_or_default();
        let file = kept_dir(ctx).join(format!("{}.crl", name.get(..16).unwrap_or(&name)));
        issue_kept(ctx, old, &file, validity(ctx), Why::Issuer, at)?;
    } else {
        issue_root(ctx, old, "", Why::Issuer, at)?;
    }
    if let Some(why) = root_due(ctx, new, at) {
        issue_root(ctx, new, "", why, at)?;
    }
    if by_intermediate(new) && root_list(ctx, new, at).is_none() {
        return Err(die(exit::PRECOND, ROOT_MISSING));
    }
    let signer = signer::setup(&ctx.paths, new, &ctx.out)?;
    let b = issue(ctx, new, &signer, Why::Issuer, at)?;
    ctx.out.ok(&b.line());
    let failed = deliver_now(ctx, new);
    if failed.is_empty() {
        return Ok(());
    }
    Err(die(
        exit::FAIL,
        format!(
            "Nothing was switched: {} check(s) revocation and did not get the new CA's list, so new certificates would be refused there. Try again once each can be reached",
            failed.join(", ")
        ),
    ))
}

fn can_sign(conf: &Config) -> Result<(), Fail> {
    let c = signing_cert(conf);
    if c.as_ref().is_some_and(Cert::may_sign_lists) {
        return Ok(());
    }
    Err(die(
        exit::PRECOND,
        "Routes check revocation, and the certificate of the CA that would sign does not allow it to sign a revocation list (its key usage has no cRLSign)",
    ))
}

/// Before the root key leaves this host: its list for the year to come. Without a reader it is made
/// as well, since this is the moment the key is here, but then a failure is only worth a warning.
pub(super) fn before_root_leaves(ctx: &Ctx, conf: &Config) -> Result<(), Fail> {
    if !root_cert(conf).is_some_and(|c| c.may_sign_lists()) {
        return Ok(());
    }
    match issue_root(ctx, conf, "", Why::Forced, clock(now())) {
        Ok(_) => Ok(()),
        Err(f) if readers_now(ctx).is_empty() => {
            ctx.out.warn(&format!(
                "The root's own CRL was not made: {}",
                f.msg.trim_end_matches('.')
            ));
            Ok(())
        }
        Err(f) => Err(f),
    }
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
/// message and what to do. An old list on a node is as it should be until its next renewal, unless a
/// route there checks revocation (`reads`); one that has ended makes every service that reads it
/// refuse every client.
pub(crate) fn on_node(
    node: &str,
    hello: &Value,
    list: &Sending,
    reads: bool,
) -> (&'static str, String, String) {
    let (level, message, hint) = has_list(node, hello, list);
    match level {
        "info" if reads => (
            "warn",
            format!("{message}, and a route there checks revocation"),
            hint,
        ),
        "warn" if reads => ("fail", message, hint),
        _ => (level, message, hint),
    }
}

fn has_list(node: &str, hello: &Value, list: &Sending) -> (&'static str, String, String) {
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

/// The state of the list for `ca doctor` and the metrics. None: there is no list and none is wanted,
/// or this host makes none (a standby may still have one from when it was the primary).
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
    if ca_core::ha::blocks_changes(&ca_core::ha::role(&ctx.paths)) {
        return None;
    }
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
        let message = if wanted > 0 {
            format!("{wanted} revoked certificate(s) are not on a list yet")
        } else if readers_now(ctx).is_empty() {
            return None;
        } else {
            "a route checks revocation, and there is no list yet".to_owned()
        };
        return Some(Health {
            level: "warn",
            message,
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
    let (level, message, hint) = if let Some(last) = superseded_by(ctx, &crl) {
        (
            "warn",
            format!(
                "CRL {number} is not the newest: {last} was made after it, and a node that has that one refuses this one"
            ),
            "sudo ca crl build (ca renew does it on its next run)",
        )
    } else if next <= at {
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

/// The state of the root's own list, which a service needs beside the intermediate's. None: the root
/// signs itself, or no list was made and no service reads one.
pub(crate) fn root_health(ctx: &Ctx, conf: &Config, at: i64) -> Option<Health> {
    let at = clock(at);
    if !by_intermediate(conf) {
        return None;
    }
    let read = !readers_now(ctx).is_empty();
    let list =
        Crl::load(&root_file(ctx)).filter(|l| root_cert(conf).is_some_and(|c| l.signed_by(&c)));
    if list.is_none() && !read {
        return None;
    }
    let next = list.as_ref().and_then(Crl::next_update).unwrap_or(0);
    let when = Utc::from_unix(next).iso();
    let key = conf.get("CA_KEY_ENC");
    let hint = if !key.is_empty() && Path::new(key).is_file() {
        "sudo ca renew --due makes it"
    } else {
        "sudo ca crl build --root-key <the key file you exported>"
    };
    let refused = "every service that checks revocation refuses every client";
    let (level, message) = if list.is_none() {
        (
            "fail",
            format!("there is no revocation list of the root, so {refused}"),
        )
    } else if next <= at && read {
        (
            "fail",
            format!("the root's own CRL ended on {when}, so {refused}"),
        )
    } else if next <= at + ROOT_SOON {
        ("warn", format!("the root's own CRL ends on {when}"))
    } else {
        ("ok", format!("the root's own CRL is valid until {when}"))
    };
    Some(Health {
        level,
        message,
        hint: if level == "ok" {
            String::new()
        } else {
            hint.to_owned()
        },
        number: list.as_ref().and_then(Crl::number).unwrap_or(0),
        next_update: next,
        entries: list.map_or(0, |l| l.revoked().len()),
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
    ca_core::registry::require(&ctx.paths)?;
    let conf = Config::load(&ctx.paths, &|w| ctx.out.warn(w))?;
    let root_key = p.get("ROOT_KEY");
    if !root_key.is_empty() {
        if !by_intermediate(&conf) {
            return Err(die(
                exit::PRECOND,
                "The root signs here, so its list is the one 'ca crl build' makes: leave out --root-key",
            ));
        }
        issue_root(ctx, &conf, root_key, Why::Forced, clock(now()))?;
    }
    let built = refresh(ctx, &conf, None, true)?;
    let Some(b) = built else {
        return Ok(exit::OK);
    };
    deliver_now(ctx, &conf);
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
