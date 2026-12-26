//! `ca export`: a signed picture of the CA for a reader outside it.
//!
//! What a reader gets is put together here from an explicit list of fields. A field that is not on a
//! list is not in the picture, whatever is added to the registry or to the state later. What never
//! belongs in it: keys and where they are, the passphrase, alert addresses, service commands, SSH
//! user names, and text a node wrote (`last_error`; `failed_step` goes in its place).
//!
//! The key that signs it is its own: it signs these files and nothing else. It is made on this host
//! the first time it is needed and stays here. A backup and a standby do not get it, so a CA that was
//! restored or promoted signs with a new one, and two hosts never sign with the same.

use std::collections::BTreeMap;
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;

use ca_core::conf::Config;
use ca_core::json::{self, Map, Value, get, json, truthy};
use ca_core::paths::Paths;
use ca_core::registry::{Registry, route_apps, route_outreach};
use ca_core::state::State;
use ca_core::store;
use ca_core::templates::Templates;
use ca_core::time::Utc;
use ca_core::{Fail, exit};
use ca_pki::crl::Crl;
use ca_pki::keys::{KeyType, PrivateKey};
use ca_pki::sshsig::PublicKey;
use ca_pki::x509::Cert;

use super::{classify, die, print_json};
use crate::Ctx;

// ── The key ─────────────────────────────────────────────────────────────────

/// The folder of the export key, inside the data folder. `ca backup` leaves it out by this name.
pub(super) const DIR: &str = "export";

fn key_file(paths: &Paths) -> PathBuf {
    paths.data_dir.join(DIR).join("key.pem")
}

/// The key of this host, if it has one. A file that is there and is not a key is an error and is
/// never replaced: readers have pinned the key it held.
fn read_key(paths: &Paths) -> Result<Option<PrivateKey>, Fail> {
    let file = key_file(paths);
    let text = match std::fs::read_to_string(&file) {
        Ok(t) => zeroize::Zeroizing::new(t),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(die(
                exit::PRECOND,
                format!("Cannot read {}: {e}", file.display()),
            ));
        }
    };
    match ca_pki::keys::load_pem(&text, b"") {
        Ok(k) if k.key_type() == KeyType::Ed25519 => Ok(Some(k)),
        _ => Err(die(
            exit::PRECOND,
            format!(
                "{} is not an Ed25519 key. It is not replaced by itself, because readers know this CA by it. To start again with a new key, remove the file and give the new one to every reader (ca export key)",
                file.display()
            ),
        )),
    }
}

/// The key of this host, made now if there is none; and whether it was made.
pub(super) fn own_key(paths: &Paths) -> Result<(PrivateKey, bool), Fail> {
    if let Some(k) = read_key(paths)? {
        return Ok((k, false));
    }
    let file = key_file(paths);
    let cannot = |e: std::io::Error| {
        die(
            exit::PRECOND,
            format!("Cannot write {}: {e}", file.display()),
        )
    };
    let dir = file.parent().unwrap_or(&paths.data_dir);
    std::fs::create_dir_all(dir).map_err(cannot)?;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).map_err(cannot)?;
    let key = PrivateKey::generate(KeyType::Ed25519)
        .map_err(|e| die(exit::FAIL, format!("Cannot make the export key: {e}")))?;
    let pem = zeroize::Zeroizing::new(ca_pki::pem::encode("PRIVATE KEY", key.pkcs8_der()));
    let (tmp, mut f) = store::temp_in(dir, ".key.").map_err(cannot)?;
    // a link, not a rename: it fails when another process has just made the key, and that one stays
    let done = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))
        .and_then(|()| f.write_all(pem.as_bytes()))
        .and_then(|()| f.sync_all())
        .and_then(|()| std::fs::hard_link(&tmp, &file));
    let _ = std::fs::remove_file(&tmp);
    match done {
        Ok(()) => Ok((key, true)),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let k = read_key(paths)?
                .ok_or_else(|| die(exit::FAIL, "The export key was removed while it was read"))?;
            Ok((k, false))
        }
        Err(e) => Err(cannot(e)),
    }
}

/// Remove the key, and with it the readers and their counts. For a host that becomes a standby.
pub(super) fn forget(paths: &Paths) {
    let _ = std::fs::remove_dir_all(paths.data_dir.join(DIR));
}

/// `ca export key`: the public key, to hand to a reader. Makes the key the first time.
pub(super) fn key(ctx: &mut Ctx) -> Result<u8, Fail> {
    ca_core::registry::require(&ctx.paths)?;
    let (key, made) = own_key(&ctx.paths)?;
    // the log records the making of the key, not each look at it
    ctx.audit = Some(made);
    let public =
        PublicKey::of(&key).map_err(|e| die(exit::FAIL, format!("The export key: {e}")))?;
    if ctx.out.json {
        print_json(
            ctx,
            &json!({"key": public.to_string(), "fingerprint": public.fingerprint(), "made": made}),
        );
        return Ok(exit::OK);
    }
    if made {
        // not on standard output, which holds the key
        ctx.out.stderr(&format!(
            "{} Made the export key of this host. It signs exports and nothing else\n",
            ctx.out.mark(ca_core::render::Mark::Success)
        ));
    }
    ctx.out
        .data(&format!("{public}\n{}\n", public.fingerprint()));
    Ok(exit::OK)
}

// ── What a reader gets ──────────────────────────────────────────────────────

/// What a reader is shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Shows {
    /// The CA itself, and none of its certificates, nodes and routes.
    Own,
    All,
}

impl Shows {
    pub(super) fn word(self) -> &'static str {
        match self {
            Self::Own => "own",
            Self::All => "all",
        }
    }

    pub(super) fn from_word(w: &str) -> Option<Self> {
        match w {
            "own" => Some(Self::Own),
            "all" => Some(Self::All),
            _ => None,
        }
    }
}

/// These keys of `v`, in this order. One that is missing is null.
fn pick(v: &Value, keys: &[&str]) -> Map<String, Value> {
    keys.iter()
        .map(|k| ((*k).to_owned(), get(v, k).cloned().unwrap_or(Value::Null)))
        .collect()
}

fn iso(t: i64) -> Value {
    Value::from(Utc::from_unix(t).iso())
}

/// What a snapshot has besides the registry and the state.
pub(super) struct Found<'a> {
    /// the results of `ca doctor`
    pub(super) checks: &'a [Value],
    /// who signed what, as the ledger knows it: fingerprints by serial
    pub(super) issuers: &'a BTreeMap<String, String>,
}

/// The state of the CA, for a reader that is shown `shows`.
pub(super) fn state_of(
    paths: &Paths,
    conf: &Config,
    reg: &Registry,
    st: &State,
    found: &Found<'_>,
    shows: Shows,
    at: i64,
) -> Value {
    let mut body = Map::new();
    body.insert("pki".into(), pki(conf, st, shows, at));
    body.insert("trust".into(), trust(conf));
    body.insert("lists".into(), lists(paths, conf, shows));
    body.insert("doctor".into(), doctor(found.checks, shows));
    if shows == Shows::All {
        body.insert("certs".into(), certs(paths, reg, st, found.issuers, at));
        body.insert("nodes".into(), nodes(reg, st));
        body.insert("routes".into(), routes(reg));
    }
    Value::Object(body)
}

/// As `ca pki status --json`, without the paths of the files.
fn pki(conf: &Config, st: &State, shows: Shows, at: i64) -> Value {
    let ca = |k: &str| {
        Cert::load(std::path::Path::new(conf.get(k))).map_or(Value::Null, |c| {
            json!({"subject": c.subject(), "not_after": iso(c.not_after()),
                   "fingerprint": c.sha256_fingerprint(), "days_left": (c.not_after() - at) / 86_400})
        })
    };
    let by_intermediate = !conf.get("CA_INTERMEDIATE_CERT").is_empty();
    let mut m = Map::new();
    m.insert(
        "signing".into(),
        Value::from(if by_intermediate {
            "intermediate"
        } else {
            "root"
        }),
    );
    m.insert("root".into(), ca("CA_CERT"));
    m.insert("intermediate".into(), ca("CA_INTERMEDIATE_CERT"));
    let key = conf.get("CA_KEY_ENC");
    m.insert(
        "root_key_online".into(),
        Value::from(!key.is_empty() && std::path::Path::new(key).is_file()),
    );
    // how many certificates there are is what a reader of `own` is not told
    if shows == Shows::All {
        let mut by: BTreeMap<String, u64> = BTreeMap::new();
        for c in get(&st.doc, "certs")
            .and_then(Value::as_object)
            .into_iter()
            .flat_map(Map::values)
        {
            let who = get(c, "signed_by")
                .filter(|v| truthy(Some(v)))
                .map_or_else(|| "root".to_owned(), json::tostring);
            *by.entry(who).or_default() += 1;
        }
        m.insert("certs_by_signer".into(), json!(by));
    }
    Value::Object(m)
}

/// The certificates of the trust bundle.
fn trust(conf: &Config) -> Value {
    let text = std::fs::read(conf.get("CA_CHAIN")).unwrap_or_default();
    super::pki::certs_in(&String::from_utf8_lossy(&text))
        .iter()
        .map(|c| {
            json!({"subject": c.subject(), "sha256": c.sha256_fingerprint(),
                   "not_after": iso(c.not_after()), "ca": c.is_ca()})
        })
        .collect()
}

/// The revocation lists this host holds: the CA's own, and those kept for the other CAs of a chain.
/// The serials on them stay behind; a reader of `all` is told how many there are.
fn lists(paths: &Paths, conf: &Config, shows: Shows) -> Value {
    let bundle = std::fs::read(conf.get("CA_CHAIN")).unwrap_or_default();
    let mut makers = super::pki::certs_in(&String::from_utf8_lossy(&bundle));
    makers.extend(
        ["CA_CERT", "CA_INTERMEDIATE_CERT"]
            .iter()
            .filter_map(|k| Cert::load(std::path::Path::new(conf.get(k)))),
    );
    let mut files = vec![paths.data_dir.join("crl").join("ca.crl")];
    let mut kept: Vec<PathBuf> = std::fs::read_dir(paths.data_dir.join("pki").join("crl"))
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .collect();
    kept.sort();
    files.extend(kept);
    files
        .iter()
        .filter_map(|f| Crl::load(f))
        .map(|l| {
            let mut m = Map::new();
            m.insert("issuer".into(), l.issuer().into());
            let maker = makers.iter().find(|c| l.signed_by(c));
            m.insert(
                "issuer_sha256".into(),
                json!(maker.map(Cert::sha256_fingerprint)),
            );
            m.insert("number".into(), json!(l.number()));
            m.insert("this_update".into(), iso(l.this_update()));
            m.insert("next_update".into(), json!(l.next_update().map(iso)));
            if shows == Shows::All {
                m.insert("entries".into(), json!(l.revoked().len()));
            }
            Value::Object(m)
        })
        .collect()
}

/// Each check by name with its result. Its message and hint stay behind: they can quote a node. A
/// check of a node has the node's name in its id, so a reader of `own` does not get those.
fn doctor(checks: &[Value], shows: Shows) -> Value {
    checks
        .iter()
        .filter(|c| {
            shows == Shows::All || get(c, "section").and_then(Value::as_str) != Some("Nodes")
        })
        .map(|c| Value::Object(pick(c, &["section", "id", "status"])))
        .collect()
}

fn certs(
    paths: &Paths,
    reg: &Registry,
    st: &State,
    issuers: &BTreeMap<String, String>,
    at: i64,
) -> Value {
    let all = reg.all_certs();
    // the status and the failed step by the same rules as `ca status`
    let status = classify(&all, st, &Templates::new(paths), at);
    all.iter()
        .zip(&status)
        .map(|(c, now)| {
            let mut m = pick(
                c,
                &[
                    "id", "node", "service", "type", "route", "role", "group", "enabled",
                    "profile", "cn", "sans",
                ],
            );
            let kept = st.cert(get(c, "id").unwrap_or(&Value::Null));
            m.extend(pick(&kept, &["serial", "signed_by"]));
            let issuer = get(&kept, "serial")
                .and_then(Value::as_str)
                .and_then(|s| issuers.get(s));
            m.insert("issuer_sha256".into(), json!(issuer));
            m.extend(pick(&kept, &["not_before", "not_after", "sha256"]));
            m.extend(pick(
                now,
                &[
                    "last_success",
                    "last_attempt",
                    "failed_step",
                    "failures",
                    "status",
                ],
            ));
            Value::Object(m)
        })
        .collect()
}

/// A node as it is registered, and what the last contact with it found.
fn nodes(reg: &Registry, st: &State) -> Value {
    let seen = st.nodes();
    reg.nodes()
        .iter()
        .map(|n| {
            let mut m = pick(
                n,
                &[
                    "name",
                    "ip",
                    "ssh_port",
                    "host_key_fp",
                    "distro_family",
                    "agent",
                ],
            );
            let last = get(n, "name")
                .and_then(Value::as_str)
                .and_then(|n| get(&seen, n))
                .unwrap_or(&Value::Null);
            m.extend(pick(last, &["reachable", "last_seen", "last_check"]));
            Value::Object(m)
        })
        .collect()
}

/// A route with the nodes on both ends. It can have several on each.
fn routes(reg: &Registry) -> Value {
    let names = |members: Vec<Value>| -> Value {
        members
            .iter()
            .map(|m| get(m, "node").cloned().unwrap_or(Value::Null))
            .collect()
    };
    reg.routes()
        .iter()
        .map(|r| {
            let mut m = pick(r, &["name", "domain"]);
            m.insert("outreach_nodes".into(), names(route_outreach(r)));
            m.insert("app_nodes".into(), names(route_apps(r)));
            Value::Object(m)
        })
        .collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// A CA folder with one node, certificate and route, removed again when dropped.
    struct Home(PathBuf, Paths);

    impl Drop for Home {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// Every field that must stay behind holds a word with this in it, and so does every field that
    /// no list here knows.
    const SECRET: &str = "PLANTED";

    fn home(tag: &str) -> Home {
        let dir = std::env::temp_dir().join(format!("ca-export-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("config")).unwrap();
        let home = dir.to_string_lossy().into_owned();
        let paths = Paths::resolve(&|k| (k == "CA_HOME").then(|| home.clone()), &|p| {
            p.is_file()
        });
        let x = |s: &str| format!("{SECRET}-{s}");
        let reg = json!({
            "schema": 2,
            "nodes": [{"name": "app-01", "ip": "10.0.0.2", "ssh_port": 22, "cert_user": x("user"),
                       "key": x("key-path"), "agent": "2.4.0", "distro_family": "debian",
                       "host_key_fp": ["SHA256:abc"], "later": x("node"),
                       "services": [{"name": "nginx", "template": "nginx", "reload": x("reload")}]}],
            "certs": [{"id": "c1", "node": "app-01", "service": "nginx", "type": "server", "cn": "a.test",
                       "sans": ["a.test"], "profile": "default", "enabled": true, "later": x("cert")}],
            "routes": [{"name": "web", "domain": "web.test", "service": "nginx", "app_port": 443,
                        "app_cert_name": "app_web", "profile": "default", "enabled": true, "later": x("route"),
                        "outreach_members": [{"node": "app-01", "cert": "o"}],
                        "app_members": [{"node": "app-01", "cert": "a", "ip": "10.0.0.2"}]}],
        });
        std::fs::write(&paths.registry, json::pretty(&reg)).unwrap();
        let st = json!({
            "schema": 1,
            "certs": {"c1": {"serial": "0A", "signed_by": "root", "not_after": "2027-01-01T00:00:00Z",
                             "last_attempt": "2026-12-26T00:00:00Z", "last_error": x("node-output"),
                             "failed_step": "reload", "failures": 2, "later": x("state")}},
            "nodes": {"app-01": {"reachable": false, "last_check": "2026-12-26T00:00:00Z", "last_error": x("ssh-output")}},
            "later": x("top"),
        });
        std::fs::write(&paths.state_file, json::pretty(&st)).unwrap();
        std::fs::write(
            &paths.conf,
            format!("CA_NAME=\"T\"\nCA_PASS_FILE=\"{0}\"\nCA_KEY_ENC=\"{0}\"\nNOTIFY_WEBHOOK_URL=\"{0}\"\n", x("conf")),
        )
        .unwrap();
        Home(dir, paths)
    }

    fn body(h: &Home, shows: Shows) -> Value {
        let conf = Config::load(&h.1, &|_| {}).unwrap();
        let reg = ca_core::registry::require(&h.1).unwrap();
        let checks = [
            json!({"section": "PKI", "id": "root_cert", "status": "ok", "message": SECRET, "hint": SECRET}),
            json!({"section": "Nodes", "id": "app-01.reach", "status": "fail", "message": SECRET, "hint": SECRET}),
        ];
        let st = State::load(&h.1);
        let issuers = BTreeMap::from([("0A".to_owned(), "AA:BB".to_owned())]);
        state_of(
            &h.1,
            &conf,
            &reg,
            &st,
            &Found {
                checks: &checks,
                issuers: &issuers,
            },
            shows,
            1_800_000_000,
        )
    }

    #[test]
    fn nothing_that_must_stay_behind_is_in_it() {
        let h = home("secrets");
        // the words are really there to be found
        for f in [&h.1.registry, &h.1.state_file, &h.1.conf] {
            assert!(
                std::fs::read_to_string(f).unwrap().contains(SECRET),
                "{f:?}"
            );
        }
        // and the records that hold them are read: none was dropped on the way
        let all = body(&h, Shows::All);
        let ids: Vec<&Value> = all["certs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| &c["id"])
            .collect();
        assert!(ids.contains(&&json!("c1")), "{ids:?}");
        assert_eq!(
            (
                all["nodes"].as_array().unwrap().len(),
                all["routes"].as_array().unwrap().len()
            ),
            (1, 1)
        );
        let kept = json::pretty(&State::load(&h.1).doc);
        for w in ["node-output", "ssh-output", "state", "top"] {
            assert!(kept.contains(&format!("{SECRET}-{w}")), "{w} was not read");
        }
        let raw = std::fs::read_to_string(&h.1.registry).unwrap();
        for w in ["user", "key-path", "node", "reload", "cert", "route"] {
            assert!(
                raw.contains(&format!("{SECRET}-{w}")),
                "{w} was not planted"
            );
        }
        for shows in [Shows::All, Shows::Own] {
            let text = json::pretty(&body(&h, shows));
            assert!(!text.contains(SECRET), "{shows:?}: {text}");
            assert!(!text.contains(&*h.0.to_string_lossy()), "a path: {text}");
        }
    }

    #[test]
    fn a_reader_of_all_gets_the_state_by_name() {
        let b = body(&home("all"), Shows::All);
        let certs = b["certs"].as_array().unwrap();
        // the certificate added by hand and the two of the route
        assert_eq!(certs.len(), 3, "{certs:?}");
        let c1 = certs.iter().find(|c| c["id"] == "c1").unwrap();
        assert_eq!(c1["serial"], "0A");
        assert_eq!(c1["issuer_sha256"], "AA:BB");
        // one that was never signed has none
        let o = certs.iter().find(|c| c["id"] != "c1").unwrap();
        assert_eq!(o.get("issuer_sha256"), Some(&Value::Null));
        assert_eq!(c1["failed_step"], "reload");
        assert_eq!(c1["failures"], 2);
        assert_eq!(b["nodes"][0]["name"], "app-01");
        assert_eq!(b["nodes"][0]["reachable"], false);
        assert_eq!(b["nodes"][0]["last_check"], "2026-12-26T00:00:00Z");
        assert_eq!(b["nodes"][0]["last_seen"], Value::Null);
        assert_eq!(b["nodes"][0]["host_key_fp"][0], "SHA256:abc");
        assert_eq!(b["routes"][0]["outreach_nodes"], json!(["app-01"]));
        assert_eq!(b["doctor"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn a_reader_of_own_is_not_told_of_nodes_certificates_or_routes() {
        let b = body(&home("own"), Shows::Own);
        let keys: Vec<&String> = b.as_object().unwrap().keys().collect();
        assert_eq!(keys, ["pki", "trust", "lists", "doctor"]);
        let text = json::pretty(&b);
        for word in [
            "app-01",
            "web",
            "c1",
            "a.test",
            "10.0.0.2",
            "certs_by_signer",
        ] {
            assert!(!text.contains(word), "{word}: {text}");
        }
    }

    #[test]
    fn the_key_is_made_once_and_a_damaged_one_is_not_replaced() {
        let h = home("key");
        assert!(read_key(&h.1).unwrap().is_none());
        let (first, made) = own_key(&h.1).unwrap();
        let (again, made_again) = own_key(&h.1).unwrap();
        assert!(made && !made_again && first.pkcs8_der() == again.pkcs8_der());
        let mode = |p: PathBuf| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(key_file(&h.1)), 0o600);
        assert_eq!(mode(h.1.data_dir.join(DIR)), 0o700);
        assert_eq!(
            std::fs::read_dir(h.1.data_dir.join(DIR)).unwrap().count(),
            1
        );
        std::fs::write(key_file(&h.1), "junk").unwrap();
        assert!(own_key(&h.1).is_err());
        assert_eq!(std::fs::read_to_string(key_file(&h.1)).unwrap(), "junk");
    }
}
