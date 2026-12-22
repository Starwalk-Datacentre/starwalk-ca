//! Talking to nodes, for every command that does: one connection per node,
//! opened on first use (lib/ssh.sh `node_ssh`, `node_scp`, `node_close`), and
//! agent requests with lib/agent.sh `agent_call`'s error and warning rules.

use std::cell::RefCell;
use std::path::{Path, PathBuf};

use ca_core::json::{self, Value};
use ca_core::paths::Paths;
use ca_ssh::client::{Auth, Dest, EXIT_SSH, HostKeys, Options, Output};
use ca_ssh::conn::Conn;

/// `<field> // <default>` of a registry entry, as text.
fn field_or(n: &Value, key: &str, default: &str) -> String {
    json::get(n, key)
        .filter(|v| json::truthy(Some(v)))
        .map_or_else(|| default.to_owned(), json::tostring)
}

/// This control plane's epoch (`.epoch // 1`): raised by HA promotion, it
/// fences an old primary out of the nodes.
pub(crate) fn epoch(reg_doc: &Value) -> String {
    field_or(reg_doc, "epoch", "1")
}

/// The ssh options of key-based connections (`_ssh_opts`). A host is trusted only when its key is
/// pinned in known_hosts, on every path that signs, writes to a node or only looks: nothing here
/// pins a key on first contact. The pins are made by `ca node add`, `node pin`, `node set` and
/// `ha standby add`, after the operator has seen the fingerprint.
pub(crate) fn options(paths: &Paths) -> Options {
    Options::from_env(paths.known_hosts.clone(), HostKeys::Strict)
}

/// `_ssh_prepare`: the run directory, and an empty known_hosts if none.
pub(crate) fn prepare(paths: &Paths) {
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
    let _ = std::fs::create_dir_all(&paths.run_dir);
    let _ = std::fs::set_permissions(&paths.run_dir, std::fs::Permissions::from_mode(0o700));
    if let Some(d) = paths.known_hosts.parent() {
        let _ = std::fs::create_dir_all(d);
    }
    if !paths.known_hosts.is_file() {
        let _ = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(&paths.known_hosts);
    }
}

/// Where a registry node is reached, and with which key (`_node_target`).
pub(crate) fn node_target(n: &Value) -> (Dest, Auth) {
    let port = field_or(n, "ssh_port", "22");
    (
        Dest {
            host: json::get(n, "ip").map(json::tostring).unwrap_or_default(),
            port: port.parse().unwrap_or(22),
            user: field_or(n, "cert_user", "cert"),
        },
        Auth::Key(PathBuf::from(
            json::get(n, "key").map(json::tostring).unwrap_or_default(),
        )),
    )
}

/// A connection to one node, opened on first use and dropped when ssh
/// reports trouble (exit 255), so the next request connects again.
#[derive(Debug)]
pub(crate) struct Link {
    /// the node's registry name (what messages say)
    pub name: String,
    dest: Dest,
    auth: Auth,
    opts: Options,
    epoch: String,
    conn: RefCell<Option<Conn>>,
}

impl Link {
    pub(crate) fn new(name: &str, dest: Dest, auth: Auth, opts: Options, epoch: &str) -> Self {
        Self {
            name: name.to_owned(),
            dest,
            auth,
            opts,
            epoch: epoch.to_owned(),
            conn: RefCell::new(None),
        }
    }

    /// To a registry node (`node_ssh <name>`).
    pub(crate) fn node(name: &str, n: &Value, opts: &Options, epoch: &str) -> Self {
        let (dest, auth) = node_target(n);
        Self::new(name, dest, auth, opts.clone(), epoch)
    }

    fn with_conn(&self, f: impl FnOnce(&Conn) -> Output) -> Output {
        let mut slot = self.conn.borrow_mut();
        if slot.is_none() {
            match Conn::open(&self.dest, &self.auth, &self.opts) {
                Ok(c) => *slot = Some(c),
                Err(e) => {
                    return Output {
                        stdout: Vec::new(),
                        stderr: format!("{}\n", e.message).into_bytes(),
                        code: e.code,
                    };
                }
            }
        }
        let out = slot.as_ref().map_or_else(Output::default, f);
        if out.code == EXIT_SSH {
            *slot = None;
        }
        out
    }

    /// Run a command there, `stdin` as its input.
    pub(crate) fn exec(&self, command: &str, stdin: &[u8]) -> Output {
        self.with_conn(|c| c.exec(command, stdin))
    }

    /// Upload a file (`node_scp`).
    pub(crate) fn scp(&self, data: &[u8], mode: u32, remote: &str) -> Output {
        self.with_conn(|c| c.scp_put(data, mode, remote))
    }

    /// `node_close`: the next request connects again.
    pub(crate) fn close(&self) {
        self.conn.borrow_mut().take();
    }
}

/// An agent request's outcome: its reply, or the exit code with the reason.
#[derive(Debug)]
pub(crate) struct Reply {
    pub stdout: String,
    pub code: i32,
    /// what `agent_call` prints to stderr, in order: (is it an error, message)
    pub notes: Vec<(bool, String)>,
}

/// `agent_call <node> <words...>` without printing: the reply, and the
/// messages it would print.
pub(crate) fn agent_raw(link: &Link, words: &[&str], payload: &[u8]) -> Reply {
    let line = match ca_proto::request(&link.epoch, words) {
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

/// `agent_hello`: the agent's `AGENT|<key>|<value>` facts as an object.
pub(crate) fn hello_json(reply: &str) -> Value {
    let mut m = json::Map::new();
    for (k, v) in ca_proto::hello_facts(reply) {
        m.insert(k, Value::String(v));
    }
    Value::Object(m)
}

/// A registry path as a `Path` (`.key` of a node).
pub(crate) fn key_path(n: &Value) -> Option<&Path> {
    match json::get(n, "key") {
        Some(Value::String(s)) if !s.is_empty() => Some(Path::new(s.as_str())),
        _ => None,
    }
}

/// `tcp_probe <host> <port> [timeout]`: does anything listen there?
/// (`CA_SKIP_TCP_PROBE=1` skips it: tests, or networks where only ssh gets through.)
pub(crate) fn tcp_probe(host: &str, port: &str, secs: u64) -> bool {
    use std::net::{TcpStream, ToSocketAddrs as _};
    if std::env::var_os("CA_SKIP_TCP_PROBE").is_some_and(|v| !v.is_empty()) {
        return true;
    }
    let Ok(port) = port.parse::<u16>() else {
        return false;
    };
    let Ok(addrs) = (host, port).to_socket_addrs() else {
        return false;
    };
    let t = std::time::Duration::from_secs(secs);
    addrs
        .into_iter()
        .any(|a| TcpStream::connect_timeout(&a, t).is_ok())
}

/// `state_node_seen <node> <ok> [error] [clock-skew]`: what the last contact
/// with a node showed.
pub(crate) fn node_seen(
    paths: &Paths,
    out: &ca_core::out::Out,
    node: &str,
    ok: bool,
    err: &str,
    skew: Option<i64>,
) {
    use ca_core::time::{Utc, now};
    let (node, err, ts) = (node.to_owned(), err.to_owned(), Utc::from_unix(now()).iso());
    crate::notifier::state_write(paths, out, false, move |doc| {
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
        if let Some(s) = skew {
            m.insert("clock_skew_s".into(), Value::from(s));
        }
        nodes.insert(node, Value::Object(m));
    });
}

/// `peer_ssh "$(ca_epoch) <verb>" </dev/null 2>&1` to the HA standby named in
/// role.json (pinned host key only): whether it ran, and what it printed.
pub(crate) fn peer_call(
    paths: &Paths,
    role_json: &Value,
    epoch: &str,
    verb: &str,
    stdin: &[u8],
) -> (i32, String) {
    let peer = json::get(role_json, "peer").cloned().unwrap_or(Value::Null);
    let host = field_or(&peer, "host", "");
    let key = field_or(&peer, "key", "");
    if host.is_empty() || key.is_empty() {
        return (1, "[✗] No HA peer configured (ca ha status)\n".into());
    }
    prepare(paths);
    let dest = Dest {
        host,
        port: field_or(&peer, "port", "22").parse().unwrap_or(22),
        user: field_or(&peer, "user", "root"),
    };
    let link = Link::new(
        "ha-peer",
        dest,
        Auth::Key(PathBuf::from(key)),
        options(paths),
        epoch,
    );
    let o = link.exec(&format!("{epoch} {verb}"), stdin);
    link.close();
    let mut text = String::from_utf8_lossy(&o.stdout).into_owned();
    if !text.is_empty() && !text.ends_with('\n') {
        text.push('\n');
    }
    text.push_str(&String::from_utf8_lossy(&o.stderr));
    (o.code, text)
}

/// `ha_reply <reply> <key>`: the first `HA|<key>|<value>` line's value.
pub(crate) fn ha_reply<'a>(reply: &'a str, key: &str) -> &'a str {
    let prefix = format!("HA|{key}|");
    reply
        .lines()
        .find_map(|l| l.strip_prefix(prefix.as_str()))
        .unwrap_or("")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_host_key_is_never_trusted_on_first_contact() {
        let paths = Paths::resolve(&|_| None, &|_| false);
        assert_eq!(options(&paths).host_keys, HostKeys::Strict);
    }
}
