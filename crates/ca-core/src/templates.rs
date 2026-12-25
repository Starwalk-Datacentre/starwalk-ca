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

    /// `_snippet_parts <service> <role>`: the include-file parts a service has for a
    /// role (`snippets/<service>/<role>.<part>.inc.tmpl`, shipped and local), sorted, unique.
    pub fn snippet_parts(&self, service: &str, role: &str) -> Vec<String> {
        let head = format!("{role}.");
        let part = |f: &str| -> Option<String> {
            // the glob "<role>.*.inc.tmpl", then ${f#<role>.} and ${f%.inc.tmpl}
            (f.len() >= head.len() + ".inc.tmpl".len())
                .then(|| f.strip_prefix(&head)?.strip_suffix(".inc.tmpl"))
                .flatten()
                .map(str::to_owned)
        };
        let prefix = format!("snippets/{service}/");
        let mut parts: Vec<String> = SHIPPED
            .iter()
            .filter_map(|(p, _)| p.strip_prefix(&prefix))
            .filter(|f| !f.contains('/'))
            .filter_map(part)
            .collect();
        let local = self.override_dir.join("snippets").join(service);
        if let Ok(rd) = std::fs::read_dir(&local) {
            for e in rd.flatten() {
                let name = e.file_name().to_string_lossy().into_owned();
                if e.path().is_file()
                    && let Some(p) = part(&name)
                {
                    parts.push(p);
                }
            }
        }
        parts.sort();
        parts.dedup();
        parts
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

impl Templates {
    /// `tpl_shipped`: the shipped template's display path, if there is one.
    pub fn shipped_path(&self, kind: &str, name: &str) -> Option<String> {
        let rel = format!("{kind}/{name}{}", ext(kind));
        SHIPPED
            .iter()
            .any(|(p, _)| *p == rel)
            .then(|| self.shipped_dir().join(&rel).to_string_lossy().into_owned())
    }

    /// `tpl_override`: the local override's path, if there is one.
    pub fn override_path(&self, kind: &str, name: &str) -> Option<PathBuf> {
        let p = self
            .override_dir
            .join(format!("{kind}/{name}{}", ext(kind)));
        p.is_file().then_some(p)
    }

    /// `tpl_lock` path (`CA_TEMPLATE_LOCK`, default `<run dir>/templates.lock`).
    pub fn lock_path(paths: &Paths) -> PathBuf {
        std::env::var("CA_TEMPLATE_LOCK")
            .ok()
            .filter(|v| !v.is_empty())
            .map_or_else(|| paths.run_dir.join("templates.lock"), PathBuf::from)
    }
}

fn ip4_int(s: &str) -> Option<i64> {
    let mut v: i64 = 0;
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    for (i, p) in parts.iter().enumerate() {
        let o: i64 = p.parse().ok()?;
        v += o << (24 - 8 * i);
    }
    Some(v)
}

fn ipv4_shaped(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() == 4
        && parts
            .iter()
            .all(|p| (1..=3).contains(&p.len()) && p.chars().all(|c| c.is_ascii_digit()))
}

/// `tpl_name_allowed`: may this profile sign `name`?
pub fn name_allowed(profile: &Value, name: &str) -> bool {
    let name = name.to_lowercase();
    let pats: Vec<String> = profile
        .get("san_patterns")
        .and_then(Value::as_array)
        .map(|a| a.iter().map(crate::json::tostring).collect())
        .unwrap_or_default();
    if pats.is_empty() {
        return true;
    }
    for p in &pats {
        if let Some(rest) = p.strip_prefix('*') {
            // ?*".example.com": at least one character, then the domain
            if name.len() > rest.len() && name.ends_with(rest) {
                return true;
            }
        } else if let Some((net, bits)) = p.split_once('/') {
            if !ipv4_shaped(&name) {
                continue;
            }
            let bits: i64 = bits.parse().unwrap_or(0);
            if bits == 0 {
                return true;
            }
            let mask = (0xFFFF_FFFF_i64 << (32 - bits)) & 0xFFFF_FFFF;
            if let (Some(a), Some(b)) = (ip4_int(&name), ip4_int(net))
                && a & mask == b & mask
            {
                return true;
            }
        } else if &name == p {
            return true;
        }
    }
    false
}

/// `tpl_names_check`: the profile may sign every (non-empty) name, or the reason not.
pub fn names_check(profile: &Value, names: &[String]) -> Result<(), String> {
    for n in names.iter().filter(|n| !n.is_empty()) {
        if !name_allowed(profile, n) {
            let pats: Vec<String> = profile
                .get("san_patterns")
                .and_then(Value::as_array)
                .map(|a| a.iter().map(crate::json::tostring).collect())
                .unwrap_or_default();
            return Err(format!(
                "'{n}' is not allowed by profile '{}' (san_patterns: {})",
                profile
                    .get("name")
                    .map_or(String::new(), crate::json::tostring),
                pats.join(", ")
            ));
        }
    }
    Ok(())
}

/// `tpl_render`: fill `{{var}}` placeholders and expand `{{#app}}`, `{{#outreach}}`
/// and `{{#pool}}` blocks. Every value must be a plain word, so registry data
/// cannot inject configuration. Errors are the Bash messages.
pub fn render(f: &TplFile, vars: &Value) -> Result<String, String> {
    fn scalars_ok(v: &Value) -> bool {
        match v {
            Value::Array(a) => a.iter().all(scalars_ok),
            Value::Object(o) => o.values().all(scalars_ok),
            other => crate::json::tostring(other)
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "._:/@*,-".contains(c)),
        }
    }
    if !scalars_ok(vars) {
        return Err(format!(
            "Refusing to render {}: a value contains unsafe characters",
            f.path
        ));
    }
    let lines: Vec<&str> = lines(&f.text).collect();
    let mut out = Vec::new();
    block(f, &lines, vars, 0, lines.len(), &mut out)?;
    Ok(out.join("\n"))
}

/// `^[[:space:]]*\{\{<mark>([a-z_]+)\}\}[[:space:]]*$`: the block name of a tag line.
fn tag(line: &str, mark: char) -> Option<&str> {
    let t = line.trim_matches(is_space);
    let inner = t
        .strip_prefix("{{")?
        .strip_suffix("}}")?
        .strip_prefix(mark)?;
    (!inner.is_empty() && inner.chars().all(|c| c.is_ascii_lowercase() || c == '_'))
        .then_some(inner)
}

fn block(
    f: &TplFile,
    lines: &[&str],
    vars: &Value,
    mut i: usize,
    end: usize,
    out: &mut Vec<String>,
) -> Result<(), String> {
    while i < end {
        let line = lines.get(i).copied().unwrap_or("");
        // {{#name}} opens a block, {{^name}} one for when the name does not hold
        let unless = tag(line, '^').is_some();
        if let Some(name) = tag(line, '#').or_else(|| tag(line, '^')) {
            let mut depth = 1;
            let mut j = i + 1;
            while j < end {
                let l = lines.get(j).copied().unwrap_or("");
                if tag(l, '#').or_else(|| tag(l, '^')) == Some(name) {
                    depth += 1;
                }
                if tag(l, '/') == Some(name) {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                j += 1;
            }
            if j >= end {
                return Err(format!("{}: {{{{#{name}}}}} is never closed", f.path));
            }
            match name {
                "app" | "outreach" if !unless => {
                    let members = vars
                        .get(format!("{name}_members"))
                        .and_then(Value::as_array)
                        .cloned()
                        .unwrap_or_default();
                    for m in &members {
                        block(f, lines, &crate::json::merge_values(vars, m), i + 1, j, out)?;
                    }
                }
                "pool" if !unless => {
                    let count = match vars.get("app_count") {
                        Some(v) if crate::json::truthy(Some(v)) => v.as_f64().unwrap_or(0.0),
                        _ => 1.0,
                    };
                    if count > 1.0 {
                        block(f, lines, vars, i + 1, j, out)?;
                    }
                }
                "check_revocation" => {
                    if crate::json::truthy(vars.get(name)) != unless {
                        block(f, lines, vars, i + 1, j, out)?;
                    }
                }
                _ => {
                    let mark = if unless { '^' } else { '#' };
                    return Err(format!("{}: unknown block {{{{{mark}{name}}}}}", f.path));
                }
            }
            i = j + 1;
            continue;
        }
        out.push(fill_line(f, line, vars)?);
        i += 1;
    }
    Ok(())
}

/// One line: every `{{name}}` must have a value.
fn fill_line(f: &TplFile, line: &str, vars: &Value) -> Result<String, String> {
    // placeholders as `grep -o '{{[a-z_]*}}'` finds them (an empty name counts)
    let mut names: Vec<String> = Vec::new();
    let mut rest = line;
    while let Some(p) = rest.find("{{") {
        let after = &rest[p + 2..];
        let n: String = after
            .chars()
            .take_while(|c| c.is_ascii_lowercase() || *c == '_')
            .collect();
        if after[n.len()..].starts_with("}}") {
            names.push(n.clone());
            rest = &after[n.len() + 2..];
        } else {
            rest = &rest[p + 1..];
        }
    }
    names.sort();
    names.dedup();
    let missing: Vec<&str> = names
        .iter()
        .filter(|n| vars.get(n.as_str()).is_none_or(Value::is_null))
        .map(String::as_str)
        .collect();
    if !missing.is_empty() {
        return Err(format!(
            "{}: no value for placeholder(s): {}",
            f.path,
            missing.join(",")
        ));
    }
    let mut s = String::new();
    let mut rest = line;
    while let Some(p) = rest.find("{{") {
        let after = &rest[p + 2..];
        let n: String = after
            .chars()
            .take_while(|c| c.is_ascii_lowercase() || *c == '_')
            .collect();
        if !n.is_empty() && after[n.len()..].starts_with("}}") {
            s.push_str(&rest[..p]);
            s.push_str(
                &vars
                    .get(n.as_str())
                    .map_or(String::new(), crate::json::tostring),
            );
            rest = &after[n.len() + 2..];
        } else {
            s.push_str(&rest[..p + 1]);
            rest = &rest[p + 1..];
        }
    }
    s.push_str(rest);
    Ok(s)
}

/// The profile file `ca profile new|set` writes (`tpl_profile_write`).
pub fn profile_file_text(name: &str, v: &Value) -> String {
    let g = |k: &str| v.get(k).map_or(String::new(), crate::json::tostring);
    let mut t = format!("# cert profile: {name} — managed with ca profile\n");
    let d = g("description");
    if d.is_empty() {
        t.push_str("# (no description)\n");
    } else {
        t.push_str(&format!("description  = {d}\n"));
    }
    t.push_str(&format!("lifetime     = {}\n", g("lifetime")));
    t.push_str(&format!("renew_before = {}\n", g("renew_before")));
    t.push_str(&format!("key_type     = {}\n", g("key_type")));
    t.push_str(&format!("eku          = {}\n", g("eku")));
    let sp = g("san_patterns");
    if !sp.is_empty() {
        t.push_str(&format!("san_patterns  = {sp}\n"));
    }
    t
}

/// `_tpl_profile_check` on text that is not installed yet (the staged file).
pub fn profile_check_text(path: &str, text: &str) -> Result<Value, String> {
    profile_check(&TplFile {
        path: path.to_owned(),
        text: text.to_owned(),
        is_override: true,
    })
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

    use crate::testutil::Dir;

    #[test]
    fn every_shipped_template_and_profile_parses() {
        let d = Dir::new("tpl-shipped");
        let t = Templates::new(&d.paths());
        let services = t.names("services");
        assert!(!services.is_empty());
        for n in &services {
            assert!(
                t.service(n).is_ok(),
                "service template {n}: {:?}",
                t.service(n)
            );
        }
        let profiles = t.names("profiles");
        assert!(!profiles.is_empty());
        for n in &profiles {
            assert!(t.profile(n).is_ok(), "profile {n}: {:?}", t.profile(n));
        }
        let nginx = t.service("nginx").expect("nginx");
        assert_eq!(nginx["validate"], json!("nginx -t -q"));
        assert_eq!(nginx["reload"], json!("systemctl reload nginx"));
        assert_eq!(nginx["format"], json!("separate"));
        let default = t.profile("default").expect("default");
        assert_eq!(default["lifetime_s"], json!(604_800));
        assert_eq!(default["renew_before_s"], json!(201_600));
    }

    #[test]
    fn the_service_parser_rejects_shell_syntax_unknown_keys_and_malformed_lines() {
        let keys = SERVICE_KEYS;
        for (text, want) in [
            ("reload = systemctl reload x; rm -rf /", "unsafe"),
            ("reload = $(id)", "unsafe"),
            ("reload = `id`", "unsafe"),
            ("reload = a > /etc/passwd", "unsafe"),
            ("reload = a | b", "unsafe"),
            ("reload = a & b", "unsafe"),
            ("reload = \"quoted\"", "unsafe"),
            ("reload = a\\b", "unsafe"),
            ("execute = id", "unknown key"),
            ("RELOAD = x", "expected 'key = value'"),
            ("just words", ":1:"),
            ("reload", "expected 'key = value'"),
            ("= x", "expected 'key = value'"),
        ] {
            let e = conf_json(&file(text), keys).expect_err(text);
            assert!(e.contains(want), "{text}: {e}");
        }
        // the line number is the line of the fault
        let e = conf_json(&file("reload = ok\n\nvalidate = a; b\n"), keys).expect_err("bad");
        assert!(e.contains(":3:"), "{e}");
        let ok = conf_json(
            &file("# comment\n\nreload = systemctl reload x   \nvalidate =\n"),
            keys,
        )
        .expect("parses");
        assert_eq!(
            crate::json::compact(&Value::Object(ok)),
            r#"{"reload":"systemctl reload x","validate":""}"#
        );
    }

    #[test]
    fn a_service_template_with_a_bad_format_or_mode_is_refused() {
        let d = Dir::new("tpl-service");
        let paths = d.paths();
        let dir = paths.template_dir.join("services");
        std::fs::create_dir_all(&dir).ok();
        let t = Templates::new(&paths);
        for (text, want) in [
            ("format = tar", "format"),
            ("key_mode = 0900", "octal"),
            ("cert_mode = rw-r--r--", "octal"),
        ] {
            std::fs::write(dir.join("bad.conf"), text).ok();
            let e = t.service("bad").expect_err(text);
            assert!(e.contains(want), "{text}: {e}");
        }
    }

    #[test]
    fn a_profile_with_an_unknown_key_type_or_a_bad_renew_window_is_refused() {
        let e = profile_check(&file("lifetime = 24h\nrenew_before = 2d\n")).expect_err("order");
        assert!(e.contains("shorter"), "{e}");
        let e = profile_check(&file("key_type = dsa-1024\n")).expect_err("key type");
        assert!(e.contains("key_type"), "{e}");
        let e = profile_check(&file("lifetime = 7w\n")).expect_err("duration");
        assert!(e.contains("lifetime"), "{e}");
    }

    #[test]
    fn a_profile_survives_being_written_and_read_back() {
        let v = json!({"description": "14-day certs", "lifetime": "14d", "renew_before": "48h",
                       "key_type": "ec-p384", "eku": "server", "san_patterns": "app.test, 10.0.0.0/8"});
        let text = profile_file_text("mine", &v);
        let j = profile_check_text("/t/mine.conf", &text).expect("valid");
        assert_eq!(j["lifetime"], json!("14d"));
        assert_eq!(j["renew_before"], json!("48h"));
        assert_eq!(j["key_type"], json!("ec-p384"));
        assert_eq!(j["eku"], json!("server"));
        assert_eq!(j["lifetime_s"], json!(1_209_600));
        assert_eq!(j["renew_before_s"], json!(172_800));
        assert_eq!(j["san_patterns"], json!(["app.test", "10.0.0.0/8"]));
        // nothing to say about the description or the patterns: no lines for them
        let bare =
            json!({"lifetime": "7d", "renew_before": "56h", "key_type": "ec-p256", "eku": "auto"});
        let j =
            profile_check_text("/t/bare.conf", &profile_file_text("bare", &bare)).expect("valid");
        assert_eq!(j["san_patterns"], json!([]));
        // a broken one does not get past the check
        let broken =
            json!({"lifetime": "7d", "renew_before": "10d", "key_type": "ec-p256", "eku": "auto"});
        let e = profile_check_text("/t/x.conf", &profile_file_text("x", &broken)).expect_err("bad");
        assert!(e.contains("shorter"), "{e}");
        let bad_san = json!({"lifetime": "24h", "renew_before": "8h", "key_type": "ec-p256",
                             "eku": "auto", "san_patterns": "not a name!"});
        let e =
            profile_check_text("/t/y.conf", &profile_file_text("y", &bad_san)).expect_err("bad");
        assert!(e.contains("san_patterns"), "{e}");
    }

    #[test]
    fn a_local_override_wins_and_a_name_cannot_leave_the_directory() {
        let d = Dir::new("tpl-override");
        let paths = d.paths();
        let dir = paths.template_dir.join("services");
        std::fs::create_dir_all(&dir).ok();
        let t = Templates::new(&paths);
        let shipped = t.find("services", "nginx").expect("shipped nginx");
        assert!(!shipped.is_override);
        std::fs::write(
            dir.join("nginx.conf"),
            "reload = systemctl restart nginx\nvalidate = nginx -t\n",
        )
        .ok();
        let f = t.find("services", "nginx").expect("override");
        assert!(f.is_override);
        assert_eq!(
            t.service("nginx").expect("parses")["reload"],
            json!("systemctl restart nginx")
        );
        for bad in [
            "../../etc/passwd",
            "../nginx",
            "..",
            ".",
            "/etc/passwd",
            "a/b/c",
            "nginx/",
            "",
            "-x",
            ".hidden",
            "ng inx",
            "nginx\n",
        ] {
            assert!(t.find("services", bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn rendering_fills_placeholders_and_refuses_unsafe_or_missing_values() {
        let f = file("listen {{port}};\nserver_name {{name}};\n");
        assert_eq!(
            render(&f, &json!({"port": "8443", "name": "app.test"})).expect("renders"),
            "listen 8443;\nserver_name app.test;"
        );
        let e = render(&f, &json!({"port": "8443"})).expect_err("name is missing");
        assert!(e.contains("name"), "{e}");
        for evil in [
            "8443; include /etc/shadow",
            "a\nb",
            "$(id)",
            "`id`",
            "a b",
            "x{{y}}",
            "a\"b",
            "a'b",
            "a\\b",
            "a|b",
            "a>b",
        ] {
            let e = render(&f, &json!({"port": evil, "name": "x"})).expect_err(evil);
            assert!(e.contains("unsafe"), "{evil:?}: {e}");
        }
        // an unsafe value anywhere in the data is refused, even if the template never uses it
        let e = render(
            &f,
            &json!({"port": "1", "name": "x", "extra": ["ok", {"k": "no way"}]}),
        )
        .expect_err("nested");
        assert!(e.contains("unsafe"), "{e}");
    }

    #[test]
    fn the_revocation_block_and_its_opposite() {
        let f = file(
            "{{#app}}\n{{#check_revocation}}\n{{node}} checks\n{{/check_revocation}}\n{{^check_revocation}}\n{{node}} does not\n{{/check_revocation}}\n{{/app}}\nend\n",
        );
        let with = |v: Value| {
            render(
                &f,
                &json!({"app_members": [{"node": "n1"}, {"node": "n2"}], "check_revocation": v}),
            )
        };
        assert_eq!(
            with(json!(true)).as_deref(),
            Ok("n1 checks\nn2 checks\nend")
        );
        assert_eq!(
            with(json!(false)).as_deref(),
            Ok("n1 does not\nn2 does not\nend")
        );
        assert_eq!(
            with(Value::Null).as_deref(),
            Ok("n1 does not\nn2 does not\nend")
        );
        // the opposite is for this one name, and a block that is never closed is said to be
        for (text, why) in [
            ("{{^pool}}\nx\n{{/pool}}\n", "unknown block {{^pool}}"),
            ("{{^check_revocation}}\nx\n", "never closed"),
        ] {
            let e = render(&file(text), &json!({})).expect_err(text);
            assert!(e.contains(why), "{e}");
        }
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
