//! Telling a human (lib/notify.sh): webhooks and mail, and the bookkeeping
//! that reports a problem once, repeats it every `NOTIFY_REPEAT_HOURS` while
//! it lasts and sends a recovery notice when it ends.
//!
//! Sending never fails the caller: an undelivered message is a warning.
//! Webhook URLs travel only inside this process (1.2.x kept them out of argv
//! with a curl config descriptor); mail goes to `mail`, `mailx` or
//! `sendmail -t`, whichever is installed, with the address checked first.

use std::io::Write as _;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::Duration;

use ca_core::conf::Config;
use ca_core::json::{self, Value, json};
use ca_core::paths::Paths;
use ca_core::state::{self, State};
use ca_core::time::{Utc, now, parse_iso};

pub(crate) const ALL_EVENTS: &[&str] = &[
    "renew_failed",
    "renew_recovered",
    "expiring_soon",
    "node_unreachable",
    "node_recovered",
    "ha_stale",
    "ha_promoted",
    "ha_fenced",
    "test",
];

/// Serializes this process's state.json read-modify-writes (the flock in
/// `state::write` covers other processes).
pub(crate) static STATE_GUARD: Mutex<()> = Mutex::new(());

/// `state_write`, serialized with the other threads of this run.
pub(crate) fn state_write(
    paths: &Paths,
    out: &ca_core::out::Out,
    dry_run: bool,
    change: impl FnOnce(&mut Value),
) {
    let _g = STATE_GUARD.lock();
    state::write(paths, out, dry_run, change);
}

pub(crate) struct Notifier<'a> {
    pub paths: &'a Paths,
    pub conf: &'a Config,
    pub out: &'a ca_core::out::Out,
    pub dry_run: bool,
}

/// `notify_destinations`: webhook URLs, then `mail:<address>`.
pub(crate) fn destinations(conf: &Config) -> Vec<String> {
    let mut d: Vec<String> = conf
        .get("NOTIFY_WEBHOOKS")
        .split_ascii_whitespace()
        .map(str::to_owned)
        .collect();
    if !conf.get("NOTIFY_MAIL").is_empty() {
        d.push(format!("mail:{}", conf.get("NOTIFY_MAIL")));
    }
    d
}

/// `notify_mask`: a URL without its path or query, which often hold the secret.
pub(crate) fn mask(d: &str) -> String {
    let rest = d.strip_prefix("text+").unwrap_or(d);
    let scheme = if rest.starts_with("https://") {
        "https://"
    } else if rest.starts_with("http://") {
        "http://"
    } else {
        return d.to_owned();
    };
    let prefix_len = d.len() - rest.len() + scheme.len();
    let tail = d.get(prefix_len..).unwrap_or("");
    let host_len = tail.find(['/', '?']).unwrap_or(tail.len());
    if host_len == 0 {
        return d.to_owned();
    }
    format!("{}/…", d.get(..prefix_len + host_len).unwrap_or(d))
}

/// `NOTIFY_URL_RE`: `^(text\+)?https?://[A-Za-z0-9._~:/?&=%#@+,;-]+$`
pub(crate) fn url_ok(d: &str) -> bool {
    let rest = d.strip_prefix("text+").unwrap_or(d);
    let rest = rest
        .strip_prefix("https://")
        .or_else(|| rest.strip_prefix("http://"));
    rest.is_some_and(|r| {
        !r.is_empty()
            && r.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._~:/?&=%#@+,;-".contains(&b))
    })
}

/// `^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+$`
fn mail_ok(to: &str) -> bool {
    let Some((local, domain)) = to.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && !domain.is_empty()
        && local
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._%+-".contains(&b))
        && domain
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b))
}

fn which(prog: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|d| d.join(prog))
        .find(|p| {
            use std::os::unix::fs::PermissionsExt as _;
            p.metadata()
                .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        })
}

fn hostname() -> String {
    let n = rustix::system::uname();
    let n = n.nodename().to_string_lossy().into_owned();
    if n.is_empty() { "ca".to_owned() } else { n }
}

fn pipe_to(mut c: Command, input: &[u8]) -> bool {
    c.stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let Ok(mut child) = c.spawn() else {
        return false;
    };
    if let Some(mut w) = child.stdin.take() {
        let _ = w.write_all(input);
    }
    child.wait().is_ok_and(|s| s.success())
}

impl Notifier<'_> {
    pub(crate) fn configured(&self) -> bool {
        !destinations(self.conf).is_empty()
    }

    /// `notify_event_enabled`
    pub(crate) fn event_enabled(&self, event: &str) -> bool {
        if !ALL_EVENTS.contains(&event) {
            return false;
        }
        let list = self.conf.get("NOTIFY_EVENTS");
        list.is_empty() || list.split_ascii_whitespace().any(|e| e == event)
    }

    /// `notify_send`: to every destination now. True if one accepted it, or
    /// if there is nothing to send to. Warnings go to `warn`.
    pub(crate) fn send(
        &self,
        event: &str,
        severity: &str,
        summary: &str,
        details: &Value,
        warn: &dyn Fn(&str),
    ) -> bool {
        if self.dry_run || !self.event_enabled(event) || !self.configured() {
            return true;
        }
        let host = hostname();
        let body = json!({
            "event": event, "severity": severity, "summary": summary,
            "text": format!("[{host}] {summary}"), "content": format!("[{host}] {summary}"),
            "host": host, "time": Utc::from_unix(now()).iso(), "version": ca_core::VERSION,
            "details": details,
        });
        let (mut sent, mut failed) = (0, 0);
        for dest in destinations(self.conf) {
            if self.one(&dest, event, severity, summary, &body, &host, warn) {
                sent += 1;
            } else {
                failed += 1;
                warn(&format!(
                    "notify: could not deliver '{event}' to {}",
                    mask(&dest)
                ));
            }
        }
        sent > 0 || failed == 0
    }

    #[allow(clippy::too_many_arguments)]
    fn one(
        &self,
        dest: &str,
        event: &str,
        severity: &str,
        summary: &str,
        body: &Value,
        host: &str,
        warn: &dyn Fn(&str),
    ) -> bool {
        if let Some(to) = dest.strip_prefix("mail:") {
            if !mail_ok(to) {
                return false;
            }
            for mailer in ["mail", "mailx"] {
                if let Some(m) = which(mailer) {
                    let details = json::compact(json::get(body, "details").unwrap_or(&Value::Null));
                    let mut c = Command::new(m);
                    c.args(["-s", &format!("[ca@{host}] {event}: {summary}"), to]);
                    return pipe_to(c, format!("{summary}\n\n{details}\n").as_bytes());
                }
            }
            if let Some(m) = which("sendmail") {
                let mut c = Command::new(m);
                c.arg("-t");
                let msg =
                    format!("To: {to}\nSubject: [ca@{host}] {event}: {summary}\n\n{summary}\n");
                return pipe_to(c, msg.as_bytes());
            }
            return false;
        }
        if !url_ok(dest) {
            warn("notify: ignoring malformed webhook URL");
            return false;
        }
        let timeout = Duration::from_secs(10);
        #[cfg(feature = "test-backend")]
        if let Some(curl) = std::env::var_os("CA_HTTP_TEST_BACKEND").filter(|v| !v.is_empty()) {
            return test_curl(&curl, dest, event, severity, body, host);
        }
        if let Some(url) = dest.strip_prefix("text+") {
            let prio = match severity {
                "critical" => "urgent",
                "warning" => "high",
                _ => "default",
            };
            let title = format!("ca {event}");
            crate::http::post(
                url,
                &[
                    ("Title", &title),
                    ("Priority", prio),
                    ("Tags", severity),
                    ("Content-Type", "application/x-www-form-urlencoded"),
                ],
                format!("[{host}] {summary}\n").as_bytes(),
                timeout,
            )
            .is_ok()
        } else {
            crate::http::post(
                dest,
                &[("Content-Type", "application/json")],
                json::compact(body).as_bytes(),
                timeout,
            )
            .is_ok()
        }
    }

    /// `_notify_at`: when the problem `key` was reported, if it was.
    fn at(&self, key: &str) -> Option<String> {
        let v = if key.starts_with("ha:") {
            let f = self.paths.ha_dir.join("notified.json");
            std::fs::read_to_string(f)
                .ok()
                .and_then(|t| json::parse(&t))
                .and_then(|d| json::get(&d, key).and_then(|e| json::get(e, "at")).cloned())
        } else {
            let st = State::load(self.paths);
            json::get(&st.get("notified"), key)
                .and_then(|e| json::get(e, "at"))
                .cloned()
        };
        v.filter(|v| json::truthy(Some(v)))
            .map(|v| json::tostring(&v))
    }

    /// `notify_due`: not reported within the last `NOTIFY_REPEAT_HOURS`.
    pub(crate) fn due(&self, key: &str) -> bool {
        if !self.configured() {
            return false;
        }
        let hours = self
            .conf
            .get("NOTIFY_REPEAT_HOURS")
            .parse::<i64>()
            .ok()
            .filter(|_| {
                let h = self.conf.get("NOTIFY_REPEAT_HOURS");
                !h.is_empty() && h.bytes().all(|b| b.is_ascii_digit())
            })
            .unwrap_or(6);
        let Some(last) = self.at(key) else {
            return true;
        };
        now() - parse_iso(&last).unwrap_or(0) >= hours.saturating_mul(3600)
    }

    /// `notify_mark`: "ha:*" keys live in the (never replicated) ha
    /// directory, since a standby's state.json is replaced by every sync and
    /// it may not write it; everything else goes in state.json.
    pub(crate) fn mark(&self, key: &str, event: &str) {
        let ts = Utc::from_unix(now()).iso();
        if key.starts_with("ha:") {
            let mut current = ca_core::ha::ha_file(self.paths, "notified.json");
            if !current.is_object() {
                current = Value::Object(json::Map::new());
            }
            if let Some(o) = current.as_object_mut() {
                o.insert(key.to_owned(), json!({"at": ts, "event": event}));
            }
            ca_core::ha::write_json(self.paths, "notified.json", &current);
            return;
        }
        let (k, e) = (key.to_owned(), event.to_owned());
        state_write(self.paths, self.out, self.dry_run, move |doc| {
            set_notified(doc, &k, Some(json!({"at": ts, "event": e})));
        });
    }

    /// `notify_clear`: the problem is over; true if it had been reported.
    pub(crate) fn clear(&self, key: &str) -> bool {
        if self.at(key).is_none() {
            return false;
        }
        if key.starts_with("ha:") {
            let mut current = ca_core::ha::ha_file(self.paths, "notified.json");
            if let Some(o) = current.as_object_mut() {
                o.shift_remove(key);
            }
            ca_core::ha::write_json(self.paths, "notified.json", &current);
            return true;
        }
        let k = key.to_owned();
        state_write(self.paths, self.out, self.dry_run, move |doc| {
            set_notified(doc, &k, None);
        });
        true
    }

    /// `notify_problem`: one problem, deduplicated; only a delivered message counts.
    pub(crate) fn problem(
        &self,
        key: &str,
        event: &str,
        severity: &str,
        summary: &str,
        details: &Value,
        warn: &dyn Fn(&str),
    ) {
        if !self.event_enabled(event) || !self.due(key) {
            return;
        }
        if self.send(event, severity, summary, details, warn) {
            self.mark(key, event);
        }
    }
}

/// Test builds only: `CA_HTTP_TEST_BACKEND=<fake curl>` gets the request as
/// lib/notify.sh hands it to curl (the URL in a `-K` file, the body on stdin).
#[cfg(feature = "test-backend")]
fn test_curl(
    curl: &std::ffi::OsStr,
    dest: &str,
    event: &str,
    severity: &str,
    body: &Value,
    host: &str,
) -> bool {
    let summary = json::get(body, "summary")
        .map(json::tostring)
        .unwrap_or_default();
    let (url, headers, data): (&str, Vec<String>, String) =
        if let Some(u) = dest.strip_prefix("text+") {
            let prio = match severity {
                "critical" => "urgent",
                "warning" => "high",
                _ => "default",
            };
            (
                u,
                vec![
                    format!("Title: ca {event}"),
                    format!("Priority: {prio}"),
                    format!("Tags: {severity}"),
                ],
                format!("[{host}] {summary}\n"),
            )
        } else {
            (
                dest,
                vec!["Content-Type: application/json".to_owned()],
                json::compact(body),
            )
        };
    let kfile = std::env::temp_dir().join(format!("ca-curl-k.{}.{}", std::process::id(), now()));
    if std::fs::write(&kfile, format!("url = \"{url}\"\n")).is_err() {
        return false;
    }
    let mut c = Command::new(curl);
    c.args(["-fsS", "--max-time", "10", "-X", "POST", "-K"])
        .arg(&kfile);
    for h in &headers {
        c.args(["-H", h]);
    }
    c.args(["--data-binary", "@-"]);
    let ok = pipe_to(c, data.as_bytes());
    let _ = std::fs::remove_file(&kfile);
    ok
}

/// `.notified[$k] = v` or `del(.notified[$k])`.
fn set_notified(doc: &mut Value, key: &str, v: Option<Value>) {
    let Some(obj) = doc.as_object_mut() else {
        return;
    };
    match v {
        Some(v) => {
            let n = obj
                .entry("notified")
                .or_insert_with(|| Value::Object(json::Map::new()));
            if !n.is_object() {
                *n = Value::Object(json::Map::new());
            }
            if let Some(m) = n.as_object_mut() {
                m.insert(key.to_owned(), v);
            }
        }
        None => {
            if let Some(m) = obj.get_mut("notified").and_then(Value::as_object_mut) {
                m.shift_remove(key);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks() {
        assert!(url_ok("https://hooks.example/abc"));
        assert!(url_ok("text+https://ntfy.sh/topic"));
        assert!(!url_ok("https://bad host/"));
        assert!(!url_ok("ftp://x/"));
        assert!(mail_ok("ops@example.com"));
        assert!(!mail_ok("ops@example.com -X/tmp/x"));
        assert!(!mail_ok("@example.com"));
        assert_eq!(
            mask("text+https://ntfy.sh/secret"),
            "text+https://ntfy.sh/…"
        );
        assert_eq!(mask("mail:ops@example.com"), "mail:ops@example.com");
    }

    #[test]
    fn notified_map() {
        let mut d = json!({"schema": 1});
        set_notified(&mut d, "cert:a", Some(json!({"at": "x"})));
        assert_eq!(
            json::compact(&d),
            r#"{"schema":1,"notified":{"cert:a":{"at":"x"}}}"#
        );
        set_notified(&mut d, "cert:a", None);
        assert_eq!(json::compact(&d), r#"{"schema":1,"notified":{}}"#);
    }
}
