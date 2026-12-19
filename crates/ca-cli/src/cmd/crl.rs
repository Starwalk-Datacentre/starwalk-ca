//! `ca crl show|build`: the certificate revocation list the CA makes, and the step `ca renew` and
//! `ca cert revoke` take to keep it current.
//!
//! The list is made from the revocation records `ca cert revoke` writes to state.json, signed by the
//! CA that signs the leaf certificates (the intermediate while one is in use, else the root) with the
//! key `ca renew` already decrypts for its run. It is made when a revocation is not on it yet, when
//! it is past half its life, when it is damaged, and when another CA signs now. Nothing here reaches
//! a node: the list sits at `<data dir>/crl/ca.crl`.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use ca_core::conf::Config;
use ca_core::json::{Value, get, json};
use ca_core::state::State;
use ca_core::time::{Utc, now, parse_iso};
use ca_core::{Fail, exit};
use ca_pki::crl::{Crl, CrlSpec, RevokedSpec, crl_pem, issue_crl, serial_from_hex};
use ca_pki::x509::Cert;

use super::{die, print_json};
use crate::Ctx;
use crate::notifier::state_write;
use crate::renew::signer::{self, Signer};
use crate::spec::Parsed;

/// How long a list is valid: longer than the longest certificate, so a CA host that stops renewing
/// loses its certificates before its services start rejecting everyone for an expired list.
pub(crate) const VALIDITY: i64 = 14 * 86_400;

/// The time the list goes by: the clock, except in test builds, where `CA_TEST_NOW` sets it so the
/// tests can age a list without waiting a week.
fn clock(real: i64) -> i64 {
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

/// What the revocation records say belongs on the list: every revoked serial whose certificate has
/// not expired by itself, once each.
fn entries(st: &Value, at: i64) -> Vec<RevokedSpec> {
    let Some(list) = get(st, "revoked").and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut out: Vec<RevokedSpec> = Vec::new();
    for r in list {
        let Some(serial) = get(r, "serial")
            .and_then(Value::as_str)
            .and_then(serial_from_hex)
        else {
            continue;
        };
        let expired = get(r, "not_after")
            .and_then(Value::as_str)
            .and_then(parse_iso)
            .is_some_and(|t| t <= at);
        if expired || out.iter().any(|e| hex_of(&e.serial) == hex_of(&serial)) {
            continue;
        }
        let when = get(r, "at")
            .and_then(Value::as_str)
            .and_then(parse_iso)
            .unwrap_or(at);
        out.push(RevokedSpec { serial, at: when });
    }
    out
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
        }
    }
}

/// Does the list need making now? Cheap: no key is read.
fn due(ctx: &Ctx, conf: &Config, st: &Value, at: i64) -> Option<Why> {
    let want = entries(st, at);
    let file = path(ctx);
    if !file.exists() {
        return (!want.is_empty()).then_some(Why::First);
    }
    let Some(have) = Crl::load(&file) else {
        return Some(Why::Damaged);
    };
    let listed: BTreeSet<String> = have.revoked().into_iter().map(|(s, _)| s).collect();
    let needed: BTreeSet<String> = want.iter().map(|e| hex_of(&e.serial)).collect();
    if listed != needed {
        return Some(Why::Entries);
    }
    let (made, next) = (have.this_update(), have.next_update().unwrap_or(0));
    if at >= made + (next - made) / 2 {
        return Some(Why::Aging);
    }
    if signing_cert(conf).is_some_and(|c| !have.signed_by(&c)) {
        return Some(Why::Issuer);
    }
    None
}

/// A list that was just made.
pub(crate) struct Built {
    pub number: u64,
    pub entries: usize,
    pub next_update: i64,
    pub why: Why,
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
    let st = State::load(&ctx.paths).doc;
    let why = if force {
        Some(Why::Forced)
    } else {
        due(ctx, conf, &st, at)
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
    let want = entries(&st, at);
    let file = path(ctx);
    let before = Crl::load(&file).and_then(|c| c.number()).unwrap_or(0);
    let recorded = get(&st, "crl")
        .and_then(|c| get(c, "number"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let number = before.max(recorded) + 1;
    let spec = CrlSpec {
        number,
        this_update: at,
        next_update: at + VALIDITY,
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
        "next_update": Utc::from_unix(at + VALIDITY).iso(),
        "revoked": want.len(),
        "issuer": issuer,
    });
    state_write(&ctx.paths, &ctx.out, false, move |doc| {
        if let Some(o) = doc.as_object_mut() {
            o.insert("crl".into(), record);
        }
    });
    super::ha_push_after_change(ctx);
    Ok(Some(Built {
        number,
        entries: want.len(),
        next_update: at + VALIDITY,
        why,
    }))
}

/// What `ca renew` and `ca cert revoke` do: keep the list current, say so when it was made, and
/// never fail the caller: a list that cannot be made is a warning, not a failed renewal.
pub(crate) fn keep_current(ctx: &Ctx, conf: &Config, signer: Option<&Signer>) {
    match refresh(ctx, conf, signer, false) {
        Ok(Some(b)) => ctx.out.ok(&format!(
            "CRL {} made ({}): {} revoked, valid until {}",
            b.number,
            b.why.words(),
            b.entries,
            Utc::from_unix(b.next_update).iso()
        )),
        Ok(None) => {}
        Err(f) => ctx
            .out
            .warn(&format!("CRL not made: {}", f.msg.trim_end_matches('.'))),
    }
}

/// Does `ca renew` have a reason to set up the signer for the list alone?
pub(crate) fn needs_signer(ctx: &Ctx, conf: &Config) -> bool {
    due(ctx, conf, &State::load(&ctx.paths).doc, clock(now())).is_some()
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
    let st = State::load(&ctx.paths).doc;
    let file = path(ctx);
    let wanted = entries(&st, at).len();
    if !file.exists() {
        return (wanted > 0).then(|| Health {
            level: "warn",
            message: format!("{wanted} revoked certificate(s) are not on a CRL yet"),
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
            format!("the CRL lists {listed} certificate(s), the revocation records say {wanted}"),
            "sudo ca crl build (ca renew does it on its next run)",
        )
    } else {
        (
            "ok",
            format!("CRL {number} lists {listed} certificate(s), valid until {when}"),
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
