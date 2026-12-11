//! Service templates, cert profiles and snippet sets (lib/templates.sh).
//!
//! The shipped templates are compiled in (embedded.rs) and shown under their
//! release path, `<code dir>/templates/<kind>/...`; a file with the same path
//! under the template directory (`/etc/ca/templates`) overrides one. `.conf`
//! files are parsed, never executed: one `key = value` per line, known keys only,
//! values limited to plain words.

use std::path::PathBuf;

use serde_json::{Map, Value, json};

use crate::conf::{is_space, lines};
use crate::embedded::SHIPPED;
use crate::paths::Paths;

const SERVICE_KEYS: &[&str] = &[
    "description",
    "validate",
    "reload",
    "health",
    "format",
    "owner",
    "group",
    "key_mode",
    "cert_mode",
    "default_port",
    "include_dir",
];
const PROFILE_KEYS: &[&str] = &[
    "description",
    "lifetime",
    "renew_before",
    "key_type",
    "eku",
    "san_patterns",
];

/// One template file, wherever it came from.
#[derive(Debug, Clone)]
pub struct TplFile {
    /// the path the Bash version shows for it
    pub path: String,
    pub text: String,
    pub is_override: bool,
}

/// Template lookup for one host.
#[derive(Debug, Clone)]
pub struct Templates {
    pub code_dir: PathBuf,
    pub override_dir: PathBuf,
}

fn ext(kind: &str) -> &'static str {
    if kind == "snippets" { ".tmpl" } else { ".conf" }
}

/// `^[A-Za-z0-9][A-Za-z0-9._-]*$`
pub fn plain_name(s: &str) -> bool {
    let mut cs = s.chars();
    cs.next().is_some_and(|c| c.is_ascii_alphanumeric())
        && cs.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// A template name: a plain name, or `<service>/<role>` for snippets.
fn valid_tpl_name(name: &str) -> bool {
    match name.split_once('/') {
        Some((a, b)) => plain_name(a) && plain_name(b),
        None => plain_name(name),
    }
}

impl Templates {
    pub fn new(paths: &Paths) -> Self {
        Self {
            code_dir: paths.code_dir.clone(),
            override_dir: paths.template_dir.clone(),
        }
    }

    fn shipped_dir(&self) -> PathBuf {
        self.code_dir.join("templates")
    }

    fn is_override_path(&self, p: &str) -> bool {
        p.starts_with(&format!("{}/", self.override_dir.display()))
    }

    /// `tpl_path`: the override if there is one, else the shipped template.
    pub fn find(&self, kind: &str, name: &str) -> Option<TplFile> {
        if !valid_tpl_name(name) {
            return None;
        }
        let rel = format!("{kind}/{name}{}", ext(kind));
        let local = self.override_dir.join(&rel);
        if local.is_file() {
            let path = local.to_string_lossy().into_owned();
            let text = std::fs::read(&local)
                .map(|b| String::from_utf8_lossy(&b).into_owned())
                .unwrap_or_default();
            return Some(TplFile {
                is_override: self.is_override_path(&path),
                path,
                text,
            });
        }
        SHIPPED.iter().find(|(p, _)| *p == rel).map(|(_, text)| {
            let path = self.shipped_dir().join(&rel).to_string_lossy().into_owned();
            TplFile {
                is_override: self.is_override_path(&path),
                path,
                text: (*text).to_owned(),
            }
        })
    }

    /// `tpl_names`: shipped and local names of one kind, sorted (C collation), unique.
    pub fn names(&self, kind: &str) -> Vec<String> {
        let mut names: Vec<String> = crate::embedded::shipped_names(kind)
            .into_iter()
            .map(str::to_owned)
            .collect();
        if let Ok(rd) = std::fs::read_dir(self.override_dir.join(kind)) {
            for e in rd.flatten() {
                let name = e.file_name().to_string_lossy().into_owned();
                // globs skip dot files; -f and -d follow symlinks
                if name.starts_with('.') {
                    continue;
                }
                let p = e.path();
                if kind == "snippets" {
                    if p.is_dir() {
                        names.push(name);
                    }
                } else if let Some(n) = name.strip_suffix(".conf").filter(|_| p.is_file()) {
                    names.push(n.to_owned());
                }
            }
        }
        names.sort();
        names.dedup();
        names
    }

    /// A snippet set: where it lives and its roles (file names without .tmpl, C order).
    pub fn snippet_set(&self, name: &str) -> (String, bool, Vec<String>) {
        let local = self.override_dir.join("snippets").join(name);
        let mut files: Vec<String>;
        let path;
        if local.is_dir() {
            path = local.to_string_lossy().into_owned();
            files = std::fs::read_dir(&local)
                .map(|rd| {
                    rd.flatten()
                        .map(|e| e.file_name().to_string_lossy().into_owned())
                        .filter(|n| !n.starts_with('.') && n.ends_with(".tmpl"))
                        .collect()
                })
                .unwrap_or_default();
        } else {
            path = self
                .shipped_dir()
                .join("snippets")
                .join(name)
                .to_string_lossy()
                .into_owned();
            let prefix = format!("snippets/{name}/");
            files = SHIPPED
                .iter()
                .filter_map(|(p, _)| p.strip_prefix(&prefix))
                .filter(|f| !f.contains('/') && f.ends_with(".tmpl"))
                .map(str::to_owned)
                .collect();
        }
        files.sort();
        let roles = files
            .iter()
            .filter_map(|f| f.strip_suffix(".tmpl"))
            .map(str::to_owned)
            .collect();
        let is_override = self.is_override_path(&path);
        (path, is_override, roles)
    }

    /// `tpl_service`: a service template as JSON with its defaults, or the error line.
    pub fn service(&self, name: &str) -> Result<Value, String> {
        let f = self
            .find("services", name)
            .ok_or_else(|| format!("No service template '{name}' (see: ca template ls)"))?;
        let parsed = conf_json(&f, SERVICE_KEYS)?;
        let base = json!({"name": name, "validate": "", "reload": "", "health": "",
                          "format": "separate", "key_mode": "0600", "cert_mode": "0644"});
        let j = crate::json::merge(base.as_object().cloned().unwrap_or_default(), parsed);
        let s = |k: &str| j.get(k).and_then(Value::as_str).unwrap_or("");
        if !matches!(s("format"), "separate" | "combined") {
            return Err(format!(
                "{}: format must be 'separate' or 'combined'",
                f.path
            ));
        }
        if !octal_mode(s("key_mode")) || !octal_mode(s("cert_mode")) {
            return Err(format!(
                "{}: key_mode/cert_mode must be octal modes like 0600",
                f.path
            ));
        }
        Ok(Value::Object(j))
    }

    /// `tpl_profile`: a cert profile with lifetime_s and renew_before_s, or the error line.
    pub fn profile(&self, name: &str) -> Result<Value, String> {
        let f = self
            .find("profiles", name)
            .ok_or_else(|| format!("No cert profile '{name}' (see: ca template ls)"))?;
        let j = profile_check(&f)?;
        let head = json!({"name": name});
        Ok(crate::json::merge_values(&head, &j))
    }
}

fn octal_mode(s: &str) -> bool {
    let d = s.strip_prefix('0').filter(|r| r.len() == 3).unwrap_or(s);
    d.len() == 3 && d.chars().all(|c| ('0'..='7').contains(&c))
}

/// `tpl_conf_json`: the file as an object of strings, in file order; rejects
/// unknown keys, malformed lines and unsafe values with the line number.
pub fn conf_json(f: &TplFile, allowed: &[&str]) -> Result<Map<String, Value>, String> {
    let mut out = Map::new();
    for (i, raw) in lines(&f.text).enumerate() {
        let n = i + 1;
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        let rest = line.trim_start_matches(is_space);
        if rest.is_empty() || rest.starts_with('#') {
            continue;
        }
        let key_len = rest
            .chars()
            .take_while(|c| c.is_ascii_lowercase() || *c == '_')
            .count();
        let (key, after) = rest.split_at(key_len);
        let after = after.trim_start_matches(is_space);
        let Some(val) = after.strip_prefix('=').filter(|_| !key.is_empty()) else {
            return Err(format!("{}:{n}: expected 'key = value'", f.path));
        };
        let val = val.trim_start_matches(is_space).trim_end_matches(is_space);
        if !allowed.contains(&key) {
            return Err(format!("{}:{n}: unknown key '{key}'", f.path));
        }
        let ok = match key {
            "description" => !val.chars().any(char::is_control),
            "san_patterns" => val
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || " ._:/,*-".contains(c)),
            _ => val
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || " ._:/=,@+-".contains(c)),
        };
        if !ok {
            return Err(if key == "description" {
                format!("{}:{n}: control characters in 'description'", f.path)
            } else {
                format!("{}:{n}: unsafe characters in '{key}'", f.path)
            });
        }
        out.insert(key.to_owned(), Value::String(val.to_owned()));
    }
    Ok(out)
}

/// `dur_seconds`: `30s`, `15m`, `25h`, `7d` or plain seconds (1–7 digits).
pub fn dur_seconds(s: &str) -> Option<i64> {
    let (num, unit) = match s.char_indices().last() {
        Some((i, c)) if matches!(c, 's' | 'm' | 'h' | 'd') => (s.get(..i)?, c),
        _ => (s, 's'),
    };
    if num.is_empty() || num.len() > 7 || !num.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let n: i64 = num.parse().ok()?;
    Some(match unit {
        'm' => n * 60,
        'h' => n * 3600,
        'd' => n * 86_400,
        _ => n,
    })
}

/// `_tpl_profile_check`
fn profile_check(f: &TplFile) -> Result<Value, String> {
    let parsed = conf_json(f, PROFILE_KEYS)?;
    let base =
        json!({"lifetime": "7d", "renew_before": "56h", "key_type": "ec-p256", "eku": "auto"});
    let mut j = crate::json::merge(base.as_object().cloned().unwrap_or_default(), parsed);
    let s =
        |j: &Map<String, Value>, k: &str| j.get(k).and_then(Value::as_str).unwrap_or("").to_owned();
    let life =
        dur_seconds(&s(&j, "lifetime")).ok_or_else(|| format!("{}: bad lifetime", f.path))?;
    let before = dur_seconds(&s(&j, "renew_before"))
        .ok_or_else(|| format!("{}: bad renew_before", f.path))?;
    if before >= life {
        return Err(format!(
            "{}: renew_before must be shorter than lifetime",
            f.path
        ));
    }
    if life < 3600 {
        return Err(format!("{}: lifetime must be at least 1h", f.path));
    }
    if !matches!(
        s(&j, "key_type").as_str(),
        "ec-p256" | "ec-p384" | "rsa-2048" | "rsa-3072" | "rsa-4096" | "ed25519"
    ) {
        return Err(format!(
            "{}: key_type must be ec-p256, ec-p384, rsa-2048, rsa-3072, rsa-4096 or ed25519",
            f.path
        ));
    }
    if !matches!(s(&j, "eku").as_str(), "auto" | "server" | "client" | "both") {
        return Err(format!(
            "{}: eku must be auto, server, client or both",
            f.path
        ));
    }
    let raw = s(&j, "san_patterns");
    let mut pats = Vec::new();
    // IFS=, read -ra: a trailing empty field is dropped; the rest are trimmed below
    let fields: Vec<&str> = raw.strip_suffix(',').unwrap_or(&raw).split(',').collect();
    for p in fields {
        let p = p.trim_matches(is_space).to_ascii_lowercase();
        if p.is_empty() {
            continue;
        }
        if !pattern_ok(&p) {
            return Err(format!(
                "{}: san_patterns: '{p}' is not a name, *.domain, IPv4 address or IPv4 CIDR",
                f.path
            ));
        }
        pats.push(Value::String(p));
    }
    j.insert("lifetime_s".into(), json!(life));
    j.insert("renew_before_s".into(), json!(before));
    j.insert("san_patterns".into(), Value::Array(pats));
    Ok(Value::Object(j))
}

/// `[a-z0-9_]([a-z0-9_.-]*[a-z0-9_])?`
fn dns_label_run(s: &str) -> bool {
    let edge = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_';
    let (Some(first), Some(last)) = (s.chars().next(), s.chars().last()) else {
        return false;
    };
    edge(first) && edge(last) && s.chars().all(|c| edge(c) || c == '.' || c == '-')
}

/// `_tpl_pattern_ok`: a name, `*.domain`, an IPv4 address or CIDR, or an IPv6 address.
pub fn pattern_ok(p: &str) -> bool {
    if let Some(rest) = p.strip_prefix("*.") {
        return dns_label_run(rest);
    }
    let (ip, prefix) = match p.split_once('/') {
        Some((a, b)) => (a, Some(b)),
        None => (p, None),
    };
    let octets: Vec<&str> = ip.split('.').collect();
    let ipv4_shape = octets.len() == 4
        && octets
            .iter()
            .all(|o| (1..=3).contains(&o.len()) && o.chars().all(|c| c.is_ascii_digit()));
    let prefix_shape =
        prefix.is_none_or(|b| (1..=2).contains(&b.len()) && b.chars().all(|c| c.is_ascii_digit()));
    if ipv4_shape && prefix_shape {
        let pre_ok = prefix.is_none_or(|b| b.parse::<u32>().is_ok_and(|v| v <= 32));
        return pre_ok
            && octets
                .iter()
                .all(|o| o.parse::<u32>().is_ok_and(|v| v <= 255));
    }
    if !p.is_empty()
        && p.contains(':')
        && p.chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase() || c == ':')
    {
        return true;
    }
    dns_label_run(p)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(text: &str) -> TplFile {
        TplFile {
            path: "/t/p.conf".into(),
            text: text.into(),
            is_override: false,
        }
    }

    #[test]
    fn durations() {
        assert_eq!(dur_seconds("7d"), Some(604_800));
        assert_eq!(dur_seconds("56h"), Some(201_600));
        assert_eq!(dur_seconds("90"), Some(90));
        assert_eq!(dur_seconds("12345678"), None);
        assert_eq!(dur_seconds("d"), None);
        assert_eq!(dur_seconds("1w"), None);
    }

    #[test]
    fn profile_parse_and_order() {
        let j = profile_check(&file("# x\ndescription = 7-day certs\nlifetime = 7d\n"))
            .unwrap_or_default();
        assert_eq!(
            crate::json::compact(&j),
            r#"{"lifetime":"7d","renew_before":"56h","key_type":"ec-p256","eku":"auto","description":"7-day certs","lifetime_s":604800,"renew_before_s":201600,"san_patterns":[]}"#
        );
        let j =
            profile_check(&file("san_patterns = *.Example.com, 10.0.0.0/8,\n")).unwrap_or_default();
        assert_eq!(j["san_patterns"], json!(["*.example.com", "10.0.0.0/8"]));
        assert!(profile_check(&file("lifetime = 1h\nrenew_before = 2h")).is_err());
        assert!(profile_check(&file("bogus = 1")).is_err());
        assert!(profile_check(&file("eku = $(id)")).is_err());
        assert!(profile_check(&file("san_patterns = 10.0.0.0/33")).is_err());
    }

    #[test]
    fn patterns() {
        for ok in [
            "a",
            "*.example.com",
            "10.0.0.1",
            "10.0.0.0/8",
            "fd00::1",
            "a_b.c-d",
        ] {
            assert!(pattern_ok(ok), "{ok}");
        }
        for bad in ["*.", "-a", "a-", "256.1.1.1", "1.2.3.4/40", "*a.b"] {
            assert!(!pattern_ok(bad), "{bad}");
        }
    }
}
