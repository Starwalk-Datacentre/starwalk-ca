//! Running the jobs (lib/renew.sh `renew_run` … `_renew_stage`).
//!
//! Per node: one `hello` (the fencing check) and the trust bundle; per
//! service: every cert staged (CSR on the node → verified and signed here →
//! staged), then ONE `activate`. A failure ends only its cert, batch or
//! node; a failed member of a rolling group halts the rest of the group.
//! Jobs run on their own threads; with `--parallel 1` progress streams live,
//! otherwise each job's log is printed when it ends.

use std::cell::RefCell;
use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Duration;

use ca_core::conf::Config;
use ca_core::json::{self, Value, json};
use ca_core::out::Out;
use ca_core::paths::Paths;
use ca_core::registry::Registry;
use ca_core::templates::Templates;
use ca_core::time::{Utc, now};
use ca_pki::issue::{self, Eku, LeafSpec};
use ca_pki::keys::{KeyType, PrivateKey};
use ca_ssh::client::{Auth, Dest, Options, Output, shell_quote};
use ca_ssh::conn::Conn;

use super::plan::{Batch, Job, s};
use super::signer::Signer;
use crate::notifier::{Notifier, state_write};

/// The legacy nodes' activation script, run there with `bash -s`.
const ACTIVATE_SH: &str = include_str!("../../../../lib/remote/activate.sh");

/// Everything the jobs share (read-only).
pub(super) struct Env<'a> {
    pub paths: &'a Paths,
    pub conf: &'a Config,
    pub reg: &'a Registry,
    pub out: &'a Out,
    pub signer: &'a Signer,
    pub epoch: String,
    pub local_cert_dir: PathBuf,
    pub remote_cert_dir: String,
    pub ssh: Options,
    pub retries: u32,
    pub retry_delay: u64,
}

impl Env<'_> {
    fn notifier(&self) -> Notifier<'_> {
        Notifier {
            paths: self.paths,
            conf: self.conf,
            out: self.out,
            dry_run: false,
        }
    }

    fn node(&self, name: &str) -> Option<&Value> {
        self.reg.node(name)
    }

    fn is_agent(&self, name: &str) -> bool {
        self.node(name)
            .is_some_and(|n| json::truthy(json::get(n, "agent")))
    }
}

// ── Output of one job ───────────────────────────────────────────────────────

/// A job's output: live, or kept until the job ends. `err` lines are also
/// kept apart: the last one becomes a failure's reason (`$CA_ERRLOG`).
pub(super) struct Log<'a> {
    out: &'a Out,
    buf: Option<RefCell<String>>,
    errlog: RefCell<String>,
}

impl<'a> Log<'a> {
    pub(super) fn new(out: &'a Out, buffered: bool) -> Self {
        Self {
            out,
            buf: buffered.then(|| RefCell::new(String::new())),
            errlog: RefCell::new(String::new()),
        }
    }

    pub(super) fn into_text(self) -> String {
        self.buf.map(RefCell::into_inner).unwrap_or_default()
    }

    fn push(&self, line: &str) {
        if let Some(b) = &self.buf {
            let mut b = b.borrow_mut();
            b.push_str(line);
            b.push('\n');
        }
    }

    pub(super) fn say(&self, line: &str) {
        if self.out.quiet {
            return;
        }
        if self.buf.is_some() {
            self.push(line);
        } else {
            self.out.say(line);
        }
    }

    pub(super) fn info(&self, msg: &str) {
        self.say(&format!("{}[*]{} {msg}", self.out.cyan(), self.out.reset()));
    }

    pub(super) fn ok(&self, msg: &str) {
        self.say(&format!(
            "{}[✓]{} {msg}",
            self.out.green(),
            self.out.reset()
        ));
    }

    pub(super) fn warn(&self, msg: &str) {
        if self.buf.is_some() {
            self.push(&format!(
                "{}[!]{} {msg}",
                self.out.yellow(),
                self.out.reset()
            ));
        } else {
            self.out.warn(msg);
        }
    }

    pub(super) fn err(&self, msg: &str) {
        {
            let mut e = self.errlog.borrow_mut();
            e.push_str(msg);
            e.push('\n');
        }
        if self.buf.is_some() {
            self.push(&format!("{}[✗]{} {msg}", self.out.red(), self.out.reset()));
        } else {
            self.out.err(msg);
        }
    }

    /// Text a program wrote to stderr, passed through.
    fn raw_stderr(&self, text: &str) {
        if text.is_empty() {
            return;
        }
        if let Some(b) = &self.buf {
            b.borrow_mut().push_str(text);
        } else {
            self.out.stderr(text);
        }
    }

    /// `: > "$CA_ERRLOG"`
    fn reset_err(&self) {
        self.errlog.borrow_mut().clear();
    }

    /// `_renew_last_err`: the last non-blank line, at most 500 bytes.
    fn last_err(&self) -> String {
        cut(ca_proto::last_line(&self.errlog.borrow()), 500)
    }
}

/// `cut -c1-N` (on a character boundary).
fn cut(s: &str, n: usize) -> String {
    if s.len() <= n {
        return s.to_owned();
    }
    let mut i = n;
    while !s.is_char_boundary(i) {
        i -= 1;
    }
    s.get(..i).unwrap_or("").to_owned()
}

// ── The connection to one node ──────────────────────────────────────────────

/// One node's connection, opened on first use and again after a broken one
/// (OpenSSH's ControlMaster did the same).
struct Link<'e> {
    name: String,
    env: &'e Env<'e>,
    conn: RefCell<Option<Conn>>,
}

impl<'e> Link<'e> {
    fn new(env: &'e Env<'e>, name: &str) -> Self {
        Self {
            name: name.to_owned(),
            env,
            conn: RefCell::new(None),
        }
    }

    fn dest_auth(&self) -> (Dest, Auth) {
        let null = Value::Null;
        let n = self.env.node(&self.name).unwrap_or(&null);
        let port = json::get(n, "ssh_port")
            .filter(|v| json::truthy(Some(v)))
            .map_or_else(|| "22".to_owned(), json::tostring);
        let user = json::get(n, "cert_user")
            .filter(|v| json::truthy(Some(v)))
            .map_or_else(|| "cert".to_owned(), json::tostring);
        (
            Dest {
                host: s(n, "ip"),
                port: port.parse().unwrap_or(22),
                user,
            },
            Auth::Key(PathBuf::from(s(n, "key"))),
        )
    }

    fn with_conn(&self, f: impl FnOnce(&Conn) -> Output) -> Output {
        let mut slot = self.conn.borrow_mut();
        if slot.is_none() {
            let (dest, auth) = self.dest_auth();
            match Conn::open(&dest, &auth, &self.env.ssh) {
                Ok(c) => *slot = Some(c),
                Err(f) => {
                    return Output {
                        stdout: Vec::new(),
                        stderr: format!("{}\n", f.message).into_bytes(),
                        code: f.code,
                    };
                }
            }
        }
        let out = slot.as_ref().map_or_else(Output::default, f);
        if out.code == ca_ssh::client::EXIT_SSH {
            *slot = None;
        }
        out
    }

    /// `node_ssh <node> <command>`
    fn exec(&self, command: &str, stdin: &[u8]) -> Output {
        self.with_conn(|c| c.exec(command, stdin))
    }

    /// `node_scp <node> <data> <remote path>`
    fn scp(&self, data: &[u8], mode: u32, remote: &str) -> Output {
        self.with_conn(|c| c.scp_put(data, mode, remote))
    }

    /// `node_close`
    fn close(&self) {
        self.conn.borrow_mut().take();
    }
}

/// An agent request's outcome: its reply, or the exit code (reason logged).
struct Reply {
    stdout: String,
    code: i32,
    /// what `agent_call` printed to stderr, in order (`err`/`warn`)
    notes: Vec<(bool, String)>,
}

/// `agent_call` without printing: the reply and the notes it would print.
fn agent_raw(link: &Link, words: &[&str], payload: &[u8]) -> Reply {
    let line = match ca_proto::request(&link.env.epoch, words) {
        Ok(l) => l,
        Err(bad) => {
            return Reply {
                stdout: String::new(),
                code: 64,
                notes: vec![(true, format!("agent request: refusing argument '{bad}'"))],
            };
        }
    };
    let verb = words.first().copied().unwrap_or("");
    let stdin = if ca_proto::takes_payload(verb) {
        payload
    } else {
        b""
    };
    let o = link.exec(&line, stdin);
    let stdout = String::from_utf8_lossy(&o.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&o.stderr);
    let sshmsg = ca_proto::last_line(&stderr).to_owned();
    let rc = o.code;
    let node = &link.name;
    let mut notes = Vec::new();
    let code = if let Some(reason) = ca_proto::err_reason(&stdout) {
        notes.push((true, format!("agent on {node}: {reason}")));
        if rc != 0 { rc } else { 1 }
    } else if rc != 0 {
        let why = if sshmsg.is_empty() {
            ca_proto::last_line(&stdout).to_owned()
        } else {
            sshmsg
        };
        notes.push((
            true,
            format!("agent on {node}: ssh failed (exit {rc}): {why}"),
        ));
        rc
    } else {
        if !sshmsg.is_empty() {
            notes.push((false, format!("agent on {node}: {sshmsg}")));
        }
        0
    };
    Reply {
        stdout,
        code,
        notes,
    }
}

/// `agent_call <node> <words...>`: the reply, or the exit code.
fn agent_call(log: &Log, link: &Link, words: &[&str], payload: &[u8]) -> Result<String, i32> {
    let r = agent_raw(link, words, payload);
    for (is_err, m) in &r.notes {
        if *is_err {
            log.err(m);
        } else {
            log.warn(m);
        }
    }
    if r.code == 0 {
        Ok(r.stdout)
    } else {
        Err(r.code)
    }
}

/// `retry_transient`: again (with growing pauses) after ssh trouble (255).
fn retry<T>(
    env: &Env,
    log: &Log,
    what: Option<&str>,
    mut f: impl FnMut() -> Result<T, i32>,
) -> Result<T, i32> {
    let mut delay = env.retry_delay;
    let mut n = 0;
    loop {
        match f() {
            Err(255) if n < env.retries => {
                n += 1;
                let prefix = what.map(|w| format!("{w}: ")).unwrap_or_default();
                log.warn(&format!(
                    "{prefix}ssh trouble (exit 255) — retry {n}/{} in {delay}s",
                    env.retries
                ));
                std::thread::sleep(Duration::from_secs(delay));
                delay = delay.saturating_mul(3);
            }
            r => return r,
        }
    }
}

// ── Results ─────────────────────────────────────────────────────────────────

/// `{id, node, service, route, role, group}` of a cert.
fn head(cert: &Value) -> json::Map<String, Value> {
    let mut m = json::Map::new();
    for k in ["id", "node", "service", "route", "role", "group"] {
        m.insert(
            k.to_owned(),
            json::get(cert, k).cloned().unwrap_or(Value::Null),
        );
    }
    m
}

/// What one job produced.
#[derive(Default)]
pub(super) struct JobOut {
    pub results: Vec<Value>,
}

impl JobOut {
    fn has(&self, id: &str) -> bool {
        self.results.iter().any(|r| s(r, "id") == id)
    }

    /// `_renew_result`
    fn result(&mut self, cert: &Value, ok: bool, rc: i32, err: &str, facts: Option<&Value>) {
        let mut m = head(cert);
        m.insert("ok".into(), Value::Bool(ok));
        m.insert("exit_code".into(), Value::from(rc));
        if ok {
            if let Some(Value::Object(f)) = facts {
                m = json::merge(m, f.clone());
            }
        } else {
            m.insert("error".into(), Value::from(err));
        }
        self.results.push(Value::Object(m));
    }

    /// `_renew_fail`: the result, and the failure in state.json.
    fn fail(&mut self, env: &Env, cert: &Value, rc: i32, err: &str) {
        self.result(cert, false, rc, err, None);
        cert_fail(env, &s(cert, "id"), err);
    }

    /// `_renew_halted_groups`: {group: node that failed first}
    fn halted_groups(&self) -> HashMap<String, String> {
        let mut h = HashMap::new();
        for r in &self.results {
            let failed = matches!(json::get(r, "ok"), Some(Value::Bool(false)));
            let halted = json::truthy(json::get(r, "halted"));
            if failed && !halted && json::get(r, "group").is_some_and(|g| !g.is_null()) {
                h.entry(s(r, "group")).or_insert_with(|| s(r, "node"));
            }
        }
        h
    }
}

/// `state_cert_fail`
pub(super) fn cert_fail(env: &Env, id: &str, err: &str) {
    let (id, err, ts) = (id.to_owned(), err.to_owned(), Utc::from_unix(now()).iso());
    state_write(env.paths, env.out, false, move |doc| {
        let cur = cert_entry(doc, &id);
        let failures = json::get(&cur, "failures")
            .and_then(Value::as_i64)
            .unwrap_or(0)
            + 1;
        let mut m = cur.as_object().cloned().unwrap_or_default();
        m.insert("last_attempt".into(), Value::from(ts));
        m.insert("last_error".into(), Value::from(err));
        m.insert("failures".into(), Value::from(failures));
        set_cert_entry(doc, &id, Value::Object(m));
    });
}

/// `state_cert_ok`
fn cert_ok(env: &Env, id: &str, facts: &Value) {
    let (id, facts, ts) = (id.to_owned(), facts.clone(), Utc::from_unix(now()).iso());
    state_write(env.paths, env.out, false, move |doc| {
        let cur = cert_entry(doc, &id)
            .as_object()
            .cloned()
            .unwrap_or_default();
        let mut m = json::merge(cur, facts.as_object().cloned().unwrap_or_default());
        m.insert("last_attempt".into(), Value::from(ts.clone()));
        m.insert("last_success".into(), Value::from(ts));
        m.insert("last_error".into(), Value::Null);
        m.insert("failures".into(), Value::from(0));
        set_cert_entry(doc, &id, Value::Object(m));
    });
}

fn cert_entry(doc: &Value, id: &str) -> Value {
    json::get(doc, "certs")
        .and_then(|c| json::get(c, id))
        .filter(|v| json::truthy(Some(v)))
        .cloned()
        .unwrap_or_else(|| json!({}))
}

fn set_cert_entry(doc: &mut Value, id: &str, v: Value) {
    if let Some(o) = doc.as_object_mut() {
        let certs = o
            .entry("certs")
            .or_insert_with(|| Value::Object(json::Map::new()));
        if !certs.is_object() {
            *certs = Value::Object(json::Map::new());
        }
        if let Some(c) = certs.as_object_mut() {
            c.insert(id.to_owned(), v);
        }
    }
}

/// `state_node_seen <node> <ok> [error]`
fn node_seen(env: &Env, node: &str, ok: bool, err: &str) {
    let (node, err, ts) = (node.to_owned(), err.to_owned(), Utc::from_unix(now()).iso());
    state_write(env.paths, env.out, false, move |doc| {
        let Some(o) = doc.as_object_mut() else {
            return;
        };
        let nodes = o
            .entry("nodes")
            .or_insert_with(|| Value::Object(json::Map::new()));
        if !nodes.is_object() {
            *nodes = Value::Object(json::Map::new());
        }
        let Some(nodes) = nodes.as_object_mut() else {
            return;
        };
        let mut m = nodes
            .get(&node)
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        m.insert("reachable".into(), Value::Bool(ok));
        m.insert("last_check".into(), Value::from(ts.clone()));
        if ok {
            m.insert("last_seen".into(), Value::from(ts));
            m.insert("last_error".into(), Value::Null);
        } else {
            m.insert("last_error".into(), Value::from(err));
        }
        nodes.insert(node, Value::Object(m));
    });
}

// ── One cert ────────────────────────────────────────────────────────────────

/// `_renew_stage`: issue one cert and stage it on the node. Err is the exit
/// code (255: ssh trouble, retried by the caller).
fn stage(env: &Env, tpl: &Templates, log: &Log, link: &Link, cert: &Value) -> Result<Value, i32> {
    let (id, node, cn, profile) = (
        s(cert, "id"),
        s(cert, "node"),
        s(cert, "cn"),
        s(cert, "profile"),
    );
    let Ok(prof) = tpl.profile(&profile) else {
        log.err(&format!("{id}: profile '{profile}' is unusable"));
        return Err(1);
    };
    let sans: Vec<String> = json::get(cert, "sans")
        .and_then(Value::as_array)
        .map(|a| a.iter().map(json::tostring).collect())
        .unwrap_or_default();
    let mut names = vec![cn.clone()];
    names.extend(sans.iter().cloned());
    if let Err(e) = ca_core::templates::names_check(&prof, &names) {
        log.err(&format!("{id}: {e}"));
        return Err(1);
    }
    let mut eku = s(&prof, "eku");
    if eku == "auto" {
        eku = s(cert, "type");
    }
    let key_type = s(&prof, "key_type");
    let life = json::get(&prof, "lifetime_s")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    let (Some(eku_v), Some(kt)) = (Eku::from_profile(&eku), KeyType::from_profile(&key_type))
    else {
        log.err(&format!("{id}: profile '{profile}' is unusable"));
        return Err(1);
    };
    let mode = env.signer.mode;
    let agent = env.is_agent(&node);
    let cert_file = env.local_cert_dir.join(format!("{id}.crt"));
    let key_file = env.local_cert_dir.join(format!("{id}.key"));
    let t = now();
    let spec = LeafSpec {
        cn: cn.clone(),
        sans,
        eku: eku_v,
        not_before: t,
        not_after: t.saturating_add(life),
        serial: None,
    };

    let mut legacy_key: Option<zeroize::Zeroizing<String>> = None;
    let der = if agent {
        // the key is made on the node; only the CSR comes here, only the cert goes back
        let reply = agent_call(log, link, &["csr", &id, &key_type, &cn], b"")?;
        let Some(pem) = ca_proto::csr_pem(&reply) else {
            log.err(&format!("{id}: no CSR in the agent's reply"));
            return Err(1);
        };
        let csr = ca_pki::csr::parse_pem(&pem)
            .and_then(|c| c.check_type(kt).map(|()| c))
            .map_err(|e| {
                log.err(&format!(
                    "failed to sign {id}: the node's CSR was refused: {e}"
                ));
                1
            })?;
        issue::issue_leaf(&env.signer.issuer, &csr.spki, csr.key_type, &spec).map_err(|e| {
            log.err(&format!("failed to sign {id}: {e}"));
            1
        })?
    } else {
        let key = PrivateKey::generate(kt).map_err(|e| {
            log.err(&format!("failed to issue {id}: {e}"));
            1
        })?;
        let der =
            issue::issue_leaf(&env.signer.issuer, &key.spki_der(), kt, &spec).map_err(|e| {
                log.err(&format!("failed to issue {id}: {e}"));
                1
            })?;
        legacy_key = Some(zeroize::Zeroizing::new(ca_pki::pem::encode(
            "PRIVATE KEY",
            key.pkcs8_der(),
        )));
        der
    };
    let mut pem = issue::cert_pem(&der);
    if mode == "intermediate" {
        // the intermediate-signed leaf travels with its intermediate
        pem.push_str(&issue::cert_pem(&env.signer.issuer.cert_der));
    }
    if let Err(e) = write_atomic(&cert_file, pem.as_bytes(), None) {
        log.err(&format!("{id}: cannot write {}: {e}", cert_file.display()));
        return Err(1);
    }
    if let Some(k) = &legacy_key {
        if let Err(e) = write_atomic(&key_file, k.as_bytes(), Some(0o600)) {
            log.err(&format!("{id}: cannot write {}: {e}", key_file.display()));
            return Err(1);
        }
    } else if key_file.exists() {
        // private keys from the pre-agent era do not belong on the control plane
        crate::cmd::shred_file(&key_file);
    }

    let c = ca_pki::x509::Cert::from_der(der).ok_or_else(|| {
        log.err(&format!("{id}: the new certificate does not parse"));
        1
    })?;
    let facts = json!({
        "serial": c.serial_hex(),
        "not_before": Utc::from_unix(c.not_before()).iso(),
        "not_after": Utc::from_unix(c.not_after()).iso(),
        "sha256": c.sha256_fingerprint(),
        "node": node, "service": s(cert, "service"), "profile": profile, "signed_by": mode,
    });
    log.say(&format!(
        "    [issued]  {id}  cn={cn}  eku={eku}  {key_type}  until {}  (signed by the {mode} CA)",
        s(&facts, "not_after")
    ));

    if agent {
        agent_call(log, link, &["stage", &id], pem.as_bytes())?;
        log.say(&format!(
            "    [staged]  {id} -> {node} (key generated on the node)"
        ));
    } else {
        let dir = &env.remote_cert_dir;
        scp(
            log,
            link,
            pem.as_bytes(),
            0o644,
            &format!("{dir}/{id}.crt.tmp"),
        )?;
        let k = legacy_key.as_ref().map_or(&b""[..], |k| k.as_bytes());
        scp(log, link, k, 0o600, &format!("{dir}/{id}.key.tmp"))?;
        log.say(&format!(
            "    [staged]  {id} -> {node}:{dir} (legacy node: key made here — run 'ca node upgrade {node}')"
        ));
    }
    Ok(facts)
}

/// `jq -r .<k>`: a missing or null field reads "null".
fn jq_raw(v: &Value, k: &str) -> String {
    json::tostring(json::get(v, k).unwrap_or(&Value::Null))
}

/// `node_scp` under `set -e`: on failure its stderr shows and the step ends.
fn scp(log: &Log, link: &Link, data: &[u8], mode: u32, remote: &str) -> Result<(), i32> {
    let o = link.scp(data, mode, remote);
    log.raw_stderr(&String::from_utf8_lossy(&o.stderr));
    if o.code == 0 { Ok(()) } else { Err(o.code) }
}

fn write_atomic(path: &std::path::Path, data: &[u8], mode: Option<u32>) -> std::io::Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let tmp = path.with_extension(match path.extension() {
        Some(e) => format!("{}.new", e.to_string_lossy()),
        None => "new".to_owned(),
    });
    let _ = std::fs::remove_file(&tmp);
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    if let Some(m) = mode {
        o.mode(m);
    }
    let r = o
        .open(&tmp)
        .and_then(|mut f| f.write_all(data).and_then(|()| f.sync_all()))
        .and_then(|()| std::fs::rename(&tmp, path));
    if r.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    r
}

/// `_renew_stage_retry`
fn stage_retry(
    env: &Env,
    tpl: &Templates,
    log: &Log,
    link: &Link,
    cert: &Value,
) -> Result<Value, i32> {
    let id = s(cert, "id");
    let mut delay = env.retry_delay;
    let mut n = 0;
    loop {
        log.reset_err();
        match stage(env, tpl, log, link, cert) {
            Err(255) if n < env.retries => {
                n += 1;
                log.warn(&format!(
                    "{id}: ssh trouble (exit 255) — retry {n}/{} in {delay}s",
                    env.retries
                ));
                std::thread::sleep(Duration::from_secs(delay));
                delay = delay.saturating_mul(3);
            }
            r => return r,
        }
    }
}

// ── One node, one service ───────────────────────────────────────────────────

/// `_renew_node_prepare`: reachable? (agent: hello, then the trust bundle)
fn prepare(env: &Env, log: &Log, link: &Link) -> Result<(), i32> {
    if env.node(&link.name).is_none() {
        log.err(&format!("Node '{}' not found in registry", link.name));
        return Err(1);
    }
    if env.is_agent(&link.name) {
        retry(env, log, None, || {
            agent_call(log, link, &["hello"], b"").map(drop)
        })?;
        retry(env, log, None, || {
            agent_call(log, link, &["trust"], &env.signer.chain_pem).map(drop)
        })?;
        Ok(())
    } else {
        // the output (retry notes included) is captured; only the last line is told
        let quiet = Log::new(env.out, true);
        let o = retry(env, &quiet, None, || {
            let o = link.exec("true", b"");
            if o.code == 0 {
                Ok(o)
            } else {
                quiet.raw_stderr(&String::from_utf8_lossy(&o.stdout));
                quiet.raw_stderr(&String::from_utf8_lossy(&o.stderr));
                Err(o.code)
            }
        });
        match o {
            Ok(_) => Ok(()),
            Err(rc) => {
                let text = quiet.into_text();
                log.err(&format!(
                    "{}: unreachable: {}",
                    link.name,
                    ca_proto::last_line(&text)
                ));
                let _ = rc;
                Err(255)
            }
        }
    }
}

/// `_renew_node_report`: remember the contact; tell someone when a node drops
/// off (255: ssh could not reach it, 124: it never finished answering) or is back.
fn node_report(env: &Env, log: &Log, node: &str, rc: i32, err: &str) {
    let n = env.notifier();
    let warn = |m: &str| log.warn(m);
    let details = json!({"node": node});
    if rc == 255 || rc == 124 {
        node_seen(env, node, false, err);
        n.problem(
            &format!("node:{node}"),
            "node_unreachable",
            "critical",
            &format!("{node} is unreachable: {err}"),
            &details,
            &warn,
        );
    } else {
        node_seen(env, node, true, "");
        if n.clear(&format!("node:{node}")) {
            n.send(
                "node_recovered",
                "info",
                &format!("{node} is reachable again"),
                &details,
                &warn,
            );
        }
    }
}

/// `_renew_batch`: stage every cert of one service, then activate once.
fn batch(
    env: &Env,
    tpl: &Templates,
    log: &Log,
    link: &Link,
    b: &Batch,
    res: &mut JobOut,
) -> Result<(), i32> {
    let node = &link.name;
    let service = &b.service;
    log.say("");
    let ids: Vec<String> = b.certs.iter().map(|c| s(c, "id")).collect();
    log.info(&format!("{node} / {service}  ({})", ids.join(", ")));

    let svc = match crate::cmd::service_json(env.reg, tpl, node, service) {
        Ok(v) => v,
        Err(e) => {
            log.err(&e);
            return Err(1);
        }
    };
    let agent = env.is_agent(node);
    if agent {
        let override_set = env
            .node(node)
            .and_then(|n| json::get(n, "services"))
            .and_then(Value::as_array)
            .and_then(|a| a.iter().find(|x| s(x, "name") == *service))
            .is_some_and(|x| json::truthy(json::get(x, "reload")) && !s(x, "reload").is_empty());
        if override_set {
            log.warn(&format!(
                "{node}/{service}: the reload override is not used on agent nodes — the node's own template decides (/etc/ca-agent/services/{service}.conf)"
            ));
        }
    } else if !json::truthy(json::get(&svc, "reload")) || s(&svc, "reload").is_empty() {
        log.err(&format!(
            "Service '{service}' on '{node}' has no reload command — set one: ca service set {service} --node {node} --reload '<cmd>'"
        ));
        return Err(1);
    }

    let mut staged: Vec<(Value, Value)> = Vec::new();
    for cert in &b.certs {
        match stage_retry(env, tpl, log, link, cert) {
            Ok(facts) => staged.push((cert.clone(), facts)),
            Err(rc) => {
                let e = log.last_err();
                let e = if e.is_empty() {
                    format!("staging failed (exit {rc})")
                } else {
                    e
                };
                res.fail(env, cert, rc, &e);
                log.say(&format!(
                    "    [skip]    {} not staged — the rest of the batch continues",
                    s(cert, "id")
                ));
            }
        }
    }
    if staged.is_empty() {
        return Ok(());
    }
    let staged_ids: Vec<String> = staged.iter().map(|(c, _)| s(c, "id")).collect();

    // ── activate: install → validate → reload → health, rollback on failure ──
    let (out, arc) = if agent {
        let template = jq_raw(&svc, "template");
        let mut words: Vec<&str> = vec!["activate", service, &template];
        words.extend(staged_ids.iter().map(String::as_str));
        let r = agent_raw(link, &words, b"");
        // `out="$(agent_call ... 2>&1)"`: the notes end up in the text, not on screen
        let mut text = r.stdout.clone();
        if !text.is_empty() && !text.ends_with('\n') {
            text.push('\n');
        }
        for (is_err, m) in &r.notes {
            if *is_err {
                {
                    let mut e = log.errlog.borrow_mut();
                    e.push_str(m);
                    e.push('\n');
                }
                text.push_str(&format!("{}[✗]{} {m}\n", env.out.red(), env.out.reset()));
            } else {
                text.push_str(&format!("{}[!]{} {m}\n", env.out.yellow(), env.out.reset()));
            }
        }
        (text, r.code)
    } else {
        let dir = &env.remote_cert_dir;
        scp(
            log,
            link,
            &env.signer.chain_pem,
            0o644,
            &format!("{dir}/root_ca.crt.tmp"),
        )?;
        // `bash -s -- $(ssh_q dir key_mode cert_mode format validate reload health ids...)`
        let mut args = vec![
            "bash".to_owned(),
            "-s".to_owned(),
            "--".to_owned(),
            shell_quote(dir),
        ];
        for k in [
            "key_mode",
            "cert_mode",
            "format",
            "validate",
            "reload",
            "health",
        ] {
            args.push(shell_quote(&jq_raw(&svc, k)));
        }
        args.extend(staged_ids.iter().map(|i| shell_quote(i)));
        let o = link.exec(&args.join(" "), ACTIVATE_SH.as_bytes());
        let mut text = String::from_utf8_lossy(&o.stdout).into_owned();
        if !text.is_empty() && !text.ends_with('\n') {
            text.push('\n');
        }
        text.push_str(&String::from_utf8_lossy(&o.stderr));
        (text, o.code)
    };
    for st in ca_proto::steps(&out) {
        match st.result.as_str() {
            "ok" if st.detail.is_empty() => log.say(&format!("    [{}] ok", st.step)),
            "ok" => log.say(&format!("    [{}] ok  {}", st.step, st.detail)),
            "skip" => log.say(&format!("    [{}] skipped: {}", st.step, st.detail)),
            "fail" => log.say(&format!("    [{}] FAILED: {}", st.step, st.detail)),
            _ => {}
        }
    }

    let result = ca_proto::result_line(&out);
    if result == Some("RESULT|ok|-") && arc == 0 {
        let validated = out.lines().any(|l| l.starts_with("STEP|validate|ok"));
        for (cert, facts) in &staged {
            let facts = ca_core::registry::with(facts, "validated", Value::Bool(validated));
            res.result(cert, true, 0, "", Some(&facts));
            cert_ok(env, &s(cert, "id"), &facts);
        }
        log.ok(&format!(
            "{node}/{service}: {} cert(s) active",
            staged.len()
        ));
        return Ok(());
    }

    let detail = match result {
        Some(r) if r != "RESULT|ok|-" => {
            let step = r.strip_prefix("RESULT|fail|").unwrap_or(r);
            let d = out
                .lines()
                .rev()
                .find(|l| {
                    l.strip_prefix("STEP|")
                        .and_then(|x| x.strip_prefix(step))
                        .is_some_and(|x| x.starts_with("|fail|"))
                })
                .map(|l| l.splitn(4, '|').nth(3).unwrap_or("").to_owned())
                .unwrap_or_default();
            if d.is_empty() {
                format!("{step} failed (previous certs restored)")
            } else {
                format!("{step} failed: {d} (previous certs restored)")
            }
        }
        _ => format!("activation failed: {}", ca_proto::last_line(&out)),
    };
    log.err(&format!("{node}/{service}: {detail}"));
    for (cert, _) in &staged {
        res.fail(env, cert, if arc != 0 { arc } else { 1 }, &detail);
    }
    Ok(())
}

// ── One job ─────────────────────────────────────────────────────────────────

/// `_renew_job`: its nodes in turn.
pub(super) fn job(env: &Env, log: &Log, job: &Job) -> JobOut {
    let tpl = Templates::new(env.paths);
    let mut res = JobOut::default();
    for np in &job.nodes {
        let node = &np.node;
        let link = Link::new(env, node);
        let mut prepared = false;
        let (mut prep_rc, mut prep_err) = (0, String::new());
        for b in &np.batches {
            // `_renew_drop_halted`
            let halted = res.halted_groups();
            let mut b = b.clone();
            if !halted.is_empty() {
                let (stop, keep): (Vec<Value>, Vec<Value>) = b.certs.into_iter().partition(|c| {
                    json::get(c, "group").is_some_and(|g| !g.is_null())
                        && halted.contains_key(&s(c, "group"))
                });
                for c in stop {
                    let g = s(&c, "group");
                    let mut m = head(&c);
                    m.insert("ok".into(), Value::Bool(false));
                    m.insert("halted".into(), Value::Bool(true));
                    m.insert("exit_code".into(), Value::from(0));
                    m.insert(
                        "error".into(),
                        Value::from(format!(
                            "group {g} halted: {} failed first — kept its current cert, retried next run",
                            halted.get(&g).map_or("", String::as_str)
                        )),
                    );
                    res.results.push(Value::Object(m));
                }
                b.certs = keep;
            }
            if b.certs.is_empty() {
                continue;
            }

            if !prepared {
                prepared = true;
                log.reset_err();
                log.say("");
                log.say(&format!("── {node} ──"));
                if let Err(rc) = prepare(env, log, &link) {
                    prep_rc = rc;
                    let e = log.last_err();
                    prep_err = if e.is_empty() {
                        format!("node preparation failed (exit {rc})")
                    } else {
                        e
                    };
                    log.err(&format!(
                        "{node}: {prep_err} — its certs are skipped this run"
                    ));
                }
                node_report(env, log, node, prep_rc, &prep_err);
            }
            if prep_rc != 0 {
                for c in &b.certs {
                    res.fail(env, c, prep_rc, &prep_err);
                }
                continue;
            }

            log.reset_err();
            let rc = match batch(env, &tpl, log, &link, &b, &mut res) {
                Ok(()) => 0,
                Err(rc) => rc,
            };
            // certs of the batch without a result fail with the batch's last error
            for c in &b.certs {
                if res.has(&s(c, "id")) {
                    continue;
                }
                let e = log.last_err();
                let e = if e.is_empty() {
                    format!("batch failed (exit {rc})")
                } else {
                    e
                };
                res.fail(env, c, if rc != 0 { rc } else { 1 }, &e);
            }
            if rc != 0 {
                log.say("");
                log.err(&format!(
                    "{node}/{} failed (exit {rc}) — continuing",
                    b.service
                ));
            }
        }
        link.close();
    }
    res
}

/// `renew_run`: every job, up to `parallel` at a time. Results come back in
/// the order 1.2.x collected them (its `job.*` files, sorted as text).
pub(super) fn run(env: &Env, plan: &[Job], parallel: usize) -> Vec<(usize, Option<JobOut>)> {
    let mut done: Vec<(usize, Option<JobOut>)> = Vec::new();
    if parallel == 1 {
        for j in plan {
            let log = Log::new(env.out, false);
            done.push((j.id, Some(job(env, &log, j))));
        }
    } else {
        std::thread::scope(|scope| {
            let (tx, rx) = std::sync::mpsc::channel::<usize>();
            let mut handles = HashMap::new();
            let mut queue = plan.iter();
            let mut running = 0;
            loop {
                while running < parallel {
                    let Some(j) = queue.next() else { break };
                    let tx = tx.clone();
                    let h = scope.spawn(move || {
                        let log = Log::new(env.out, true);
                        let r = job(env, &log, j);
                        let text = log.into_text();
                        let _ = tx.send(j.id);
                        (r, text)
                    });
                    handles.insert(j.id, h);
                    running += 1;
                }
                if running == 0 {
                    break;
                }
                let Ok(id) = rx.recv() else { break };
                running -= 1;
                if let Some(h) = handles.remove(&id) {
                    match h.join() {
                        Ok((r, text)) => {
                            env.out.data(&text);
                            done.push((id, Some(r)));
                        }
                        Err(_) => done.push((id, None)),
                    }
                }
            }
            // a worker that died without reporting
            for (id, h) in handles.drain() {
                match h.join() {
                    Ok((r, text)) => {
                        env.out.data(&text);
                        done.push((id, Some(r)));
                    }
                    Err(_) => done.push((id, None)),
                }
            }
        });
    }
    done.sort_by_key(|(id, _)| id.to_string());
    done
}
