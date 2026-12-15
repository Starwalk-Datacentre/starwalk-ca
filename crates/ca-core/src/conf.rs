//! `ca.conf` and `ca.local.conf`: parsed, never sourced (`core_load_config`).
//!
//! Only `KEY="value"` and `KEY=value` lines with known keys are accepted; quotes,
//! `$`, backticks and backslashes are not allowed in values, so a tampered
//! config cannot smuggle anything into a command. As in Bash, a key that the
//! files do not set keeps the value it has in the environment.

use std::collections::HashMap;
use std::path::Path;

use crate::paths::Paths;
use crate::{Fail, exit};

/// The keys ca.conf may set (`CA_CONFIG_KEYS`).
pub const KEYS: &[&str] = &[
    "CA_NAME",
    "CA_DNS",
    "CA_PORT",
    "CA_PROVISIONER",
    "CA_CERT",
    "CA_CHAIN",
    "CA_KEY_ENC",
    "CA_PASS_FILE",
    "CA_PASS_STORE",
    "CA_INTERMEDIATE_CERT",
    "CA_INTERMEDIATE_KEY",
    "CA_METRICS_FILE",
    "NOTIFY_WEBHOOKS",
    "NOTIFY_MAIL",
    "NOTIFY_EVENTS",
    "NOTIFY_REPEAT_HOURS",
    "HA_AUTO_PROMOTE",
    "HA_STALE_MINUTES",
    "HA_PROMOTE_AFTER_MINUTES",
    "LOCAL_CERT_DIR",
    "REMOTE_CERT_DIR",
];

/// Configuration values by key. Unset keys read as "".
#[derive(Debug, Clone, Default)]
pub struct Config {
    vals: HashMap<String, String>,
}

impl Config {
    /// What the environment says before any file is read.
    pub fn from_env() -> Self {
        let mut vals = HashMap::new();
        for k in KEYS {
            if let Ok(v) = std::env::var(k) {
                vals.insert((*k).to_owned(), v);
            }
        }
        Self { vals }
    }

    /// The value of a key, "" if unset.
    pub fn get(&self, key: &str) -> &str {
        self.vals.get(key).map_or("", String::as_str)
    }

    /// Set a key (tests, and the defaults below).
    pub fn set(&mut self, key: &str, val: &str) {
        self.vals.insert(key.to_owned(), val.to_owned());
    }

    /// `core_load_config`: ca.conf, then ca.local.conf, then the defaults.
    pub fn load(paths: &Paths, warn: &dyn Fn(&str)) -> Result<Self, Fail> {
        Self::load_over(paths, warn, Self::from_env())
    }

    /// `core_load_config` on top of values a command set first (it overwrote the
    /// environment's for those keys before loading).
    pub fn load_over(paths: &Paths, warn: &dyn Fn(&str), base: Self) -> Result<Self, Fail> {
        let mut c = base;
        if !paths.conf.is_file() {
            return Err(Fail::new(
                exit::PRECOND,
                format!(
                    "CA config not found: {} — has install.sh been run?",
                    paths.conf.display()
                ),
            ));
        }
        c.parse_file(&paths.conf, warn)?;
        if paths.local_conf.is_file() {
            c.parse_file(&paths.local_conf, warn)?;
        }
        // installs before v0.1.1 never wrote CA_CHAIN: nodes get the signing cert
        if c.get("CA_CHAIN").is_empty() {
            let cert = c.get("CA_CERT").to_owned();
            c.set("CA_CHAIN", &cert);
        }
        if c.get("LOCAL_CERT_DIR").is_empty() {
            c.set(
                "LOCAL_CERT_DIR",
                &paths.data_dir.join("issued").to_string_lossy(),
            );
        }
        if c.get("REMOTE_CERT_DIR").is_empty() {
            c.set("REMOTE_CERT_DIR", "/etc/certs");
        }
        Ok(c)
    }

    fn parse_file(&mut self, file: &Path, warn: &dyn Fn(&str)) -> Result<(), Fail> {
        let bytes = std::fs::read(file).map_err(|_| {
            Fail::new(
                exit::PRECOND,
                format!(
                    "CA config not found: {} — has install.sh been run?",
                    file.display()
                ),
            )
        })?;
        let text = String::from_utf8_lossy(&bytes);
        let name = file.display();
        for (i, line) in lines(&text).enumerate() {
            let n = i + 1;
            match parse_line(line) {
                Line::Skip => {}
                Line::Pair(k, v) => {
                    if KEYS.contains(&k) {
                        self.set(k, v);
                    } else {
                        warn(&format!("{name}:{n}: unknown key '{k}' ignored"));
                    }
                }
                Line::Bad => {
                    return Err(Fail::new(
                        exit::PRECOND,
                        format!(
                            "{name}:{n}: not a KEY=\"value\" line (quotes, $, ` and \\ are not allowed in values)"
                        ),
                    ));
                }
            }
        }
        Ok(())
    }
}

/// `core_conf_set`: set `key="val"` in a config file, in place of its first
/// line for that key (later ones are dropped), or appended. Same checks as Bash:
/// a known key, a value of `[A-Za-z0-9._/:@+-]` only, a writable directory.
pub fn conf_set(file: &Path, key: &str, val: &str) -> Result<(), Fail> {
    if !KEYS.contains(&key) {
        return Err(Fail::new(
            exit::PRECOND,
            format!("Not a ca.conf key: {key}"),
        ));
    }
    if !val
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"._/:@+-".contains(&b))
    {
        return Err(Fail::new(
            exit::PRECOND,
            format!("Unsafe value for {key}: '{val}'"),
        ));
    }
    if !file.is_file() {
        return Err(Fail::new(
            exit::PRECOND,
            format!("CA config not found: {}", file.display()),
        ));
    }
    let dir = file.parent().unwrap_or(Path::new("."));
    if rustix::fs::access(dir, rustix::fs::Access::WRITE_OK).is_err() {
        return Err(Fail::new(
            exit::PRECOND,
            format!("Cannot write {} — run as root: sudo ca ...", dir.display()),
        ));
    }
    rewrite(file, |lines| {
        let mut out = Vec::new();
        let mut done = false;
        for l in lines {
            if has_key(l, key) {
                if !done {
                    out.push(format!("{key}=\"{val}\""));
                    done = true;
                }
            } else {
                out.push((*l).to_owned());
            }
        }
        if !done {
            out.push(format!("{key}=\"{val}\""));
        }
        out
    })
}

/// `core_conf_unset`: remove every line that sets `key`.
pub fn conf_unset(file: &Path, key: &str) -> Result<(), Fail> {
    if !KEYS.contains(&key) {
        return Err(Fail::new(
            exit::PRECOND,
            format!("Not a ca.conf key: {key}"),
        ));
    }
    let dir = file.parent().unwrap_or(Path::new("."));
    if !file.is_file() || rustix::fs::access(dir, rustix::fs::Access::WRITE_OK).is_err() {
        return Err(Fail::new(
            exit::PRECOND,
            format!("Cannot write {} — run as root: sudo ca ...", file.display()),
        ));
    }
    rewrite(file, |lines| {
        lines
            .iter()
            .filter(|l| !has_key(l, key))
            .map(|l| (*l).to_owned())
            .collect()
    })
}

/// awk's `$0 ~ "^[[:space:]]*" k "="`.
fn has_key(line: &str, key: &str) -> bool {
    line.trim_start_matches(is_space)
        .strip_prefix(key)
        .is_some_and(|r| r.starts_with('='))
}

/// awk over a file: its lines through `edit`, each printed with a newline, to a
/// `<file>.XXXXXX` temporary with the file's mode (else 0640) and owner, renamed
/// over it.
fn rewrite(file: &Path, edit: impl FnOnce(&[&str]) -> Vec<String>) -> Result<(), Fail> {
    use std::os::unix::fs::PermissionsExt;
    let fail =
        |e: std::io::Error| Fail::new(exit::FAIL, format!("Cannot write {}: {e}", file.display()));
    let bytes = std::fs::read(file).map_err(fail)?;
    let text = String::from_utf8_lossy(&bytes);
    let lines: Vec<&str> = lines(&text).collect();
    let mut out = String::new();
    for l in edit(&lines) {
        out.push_str(&l);
        out.push('\n');
    }
    let name = file
        .file_name()
        .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
    let tmp = crate::store::stage(file, &format!("{name}."), out.as_bytes()).map_err(fail)?;
    let mode = std::fs::metadata(file).map_or(0o640, |m| m.permissions().mode() & 0o7777);
    let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode));
    crate::store::chown_like(&tmp, file);
    std::fs::rename(&tmp, file).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        fail(e)
    })
}

/// Lines as `while read -r line || [[ -n $line ]]` sees them: split on \n, the
/// last line counts even without a newline, NUL bytes vanish.
pub fn lines(text: &str) -> impl Iterator<Item = &str> {
    let body = text.strip_suffix('\n').unwrap_or(text);
    let empty = text.is_empty();
    body.split('\n').filter(move |_| !empty)
}

/// `[[:space:]]` in the POSIX locale.
pub fn is_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\u{b}' | '\u{c}' | '\r')
}

/// Does this text parse as a config file (`core_load_config`'s syntax check,
/// run on text not yet on disk — the HA payload's `ca.conf`, before it
/// replaces anything)? An unknown key is only a warning there, so it still
/// counts as parsing here; only a line that isn't `KEY="value"` or `KEY=value`
/// fails it.
pub fn parses(text: &str) -> bool {
    lines(text).all(|l| !matches!(parse_line(l), Line::Bad))
}

enum Line<'a> {
    Skip,
    Pair(&'a str, &'a str),
    Bad,
}

fn parse_line(line: &str) -> Line<'_> {
    let line = line.trim_start_matches('\0');
    let rest = line.trim_start_matches(is_space);
    if rest.is_empty() || rest.starts_with('#') {
        return Line::Skip;
    }
    // KEY: [A-Z_][A-Z0-9_]*
    let key_len = rest
        .char_indices()
        .take_while(|&(i, c)| c == '_' || c.is_ascii_uppercase() || (i > 0 && c.is_ascii_digit()))
        .count();
    let (key, after) = rest.split_at(key_len);
    let Some(val) = after.strip_prefix('=').filter(|_| !key.is_empty()) else {
        return Line::Bad;
    };
    let tail_ok = |t: &str| t.chars().all(is_space);
    if let Some(q) = val.strip_prefix('"') {
        // "([^"$`\\]*)"[[:space:]]*
        if let Some(end) = q.find(['"', '$', '`', '\\']) {
            let (inner, tail) = q.split_at(end);
            if let Some(tail) = tail.strip_prefix('"')
                && tail_ok(tail)
            {
                return Line::Pair(key, inner);
            }
        }
        return Line::Bad;
    }
    // ([^"'$`\\[:space:]]*)[[:space:]]*
    let end = val
        .find(|c: char| matches!(c, '"' | '\'' | '$' | '`' | '\\') || is_space(c))
        .unwrap_or(val.len());
    let (word, tail) = val.split_at(end);
    if tail_ok(tail) {
        Line::Pair(key, word)
    } else {
        Line::Bad
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair(l: &str) -> Option<(String, String)> {
        match parse_line(l) {
            Line::Pair(k, v) => Some((k.into(), v.into())),
            _ => None,
        }
    }

    #[test]
    fn lines_as_bash_reads_them() {
        assert_eq!(
            pair(r#"CA_NAME="Golden CA""#),
            Some(("CA_NAME".into(), "Golden CA".into()))
        );
        assert_eq!(
            pair("  CA_PORT=9000  \r"),
            Some(("CA_PORT".into(), "9000".into()))
        );
        assert_eq!(pair("CA_CERT="), Some(("CA_CERT".into(), String::new())));
        assert_eq!(pair(r#"X1="a" "#), Some(("X1".into(), "a".into())));
        assert!(matches!(parse_line("   # comment"), Line::Skip));
        assert!(matches!(parse_line(""), Line::Skip));
        for bad in [
            r#"CA_NAME="$(id)""#,
            "CA_NAME=a b",
            "CA_NAME='x'",
            "ca_name=x",
            "1A=x",
            r#"CA_NAME="a"b"#,
            "CA_NAME=`id`",
            r"CA_NAME=a\b",
            "export CA_NAME=x",
        ] {
            assert!(matches!(parse_line(bad), Line::Bad), "{bad}");
        }
        let v: Vec<&str> = lines("a\nb").collect();
        assert_eq!(v, ["a", "b"]);
        assert_eq!(lines("a\n").count(), 1);
        assert_eq!(lines("").count(), 0);
    }

    use crate::testutil::Dir;
    use std::cell::RefCell;

    /// Load `ca.conf` made of `text` (and `ca.local.conf` of `local`, if given), as `ca` does,
    /// from nothing but the files. Returns the result and the warnings.
    fn load(text: Option<&str>, local: Option<&str>) -> (Result<Config, Fail>, Vec<String>, Dir) {
        let d = Dir::new("conf");
        let paths = d.paths();
        if let Some(t) = text {
            std::fs::write(&paths.conf, t).ok();
        }
        if let Some(t) = local {
            std::fs::write(&paths.local_conf, t).ok();
        }
        let warned = RefCell::new(Vec::new());
        let r = Config::load_over(
            &paths,
            &|m| warned.borrow_mut().push(m.to_owned()),
            Config::default(),
        );
        (r, warned.into_inner(), d)
    }

    #[test]
    fn quoted_and_bare_values_load() {
        let (r, warned, _d) = load(
            Some(
                "CA_NAME=\"Starwalk Test CA\"\nCA_CERT=/root/ca.crt\n# comment\n\nREMOTE_CERT_DIR=\"/etc/certs\"\n",
            ),
            None,
        );
        let c = r.expect("loads");
        assert_eq!(c.get("CA_NAME"), "Starwalk Test CA");
        assert_eq!(c.get("CA_CERT"), "/root/ca.crt");
        assert_eq!(c.get("REMOTE_CERT_DIR"), "/etc/certs");
        assert!(warned.is_empty(), "{warned:?}");
    }

    #[test]
    fn ca_chain_falls_back_to_ca_cert() {
        // installs before v0.1.1 never wrote CA_CHAIN
        let (r, _, _d) = load(Some("CA_CERT=\"/root/ca.crt\"\n"), None);
        assert_eq!(r.expect("loads").get("CA_CHAIN"), "/root/ca.crt");
        let (r, _, _d) = load(Some("CA_CERT=\"/a\"\nCA_CHAIN=\"/b\"\n"), None);
        assert_eq!(r.expect("loads").get("CA_CHAIN"), "/b");
    }

    #[test]
    fn shell_in_a_config_is_refused_not_run() {
        let d = Dir::new("conf-shell");
        let pwned = d.0.join("pwned");
        for text in [
            format!("CA_NAME=\"$(touch {})\"\n", pwned.display()),
            format!("CA_NAME=`touch {}`\n", pwned.display()),
            format!("touch {}\n", pwned.display()),
            format!("CA_NAME=x; touch {}\n", pwned.display()),
            format!("CA_NAME=\"x\" && touch {}\n", pwned.display()),
            "export CA_NAME=x\n".to_owned(),
            "CA_NAME=${HOME}\n".to_owned(),
        ] {
            let (r, _, _d2) = load(Some(&text), None);
            let e = r.expect_err(&text);
            assert_eq!(e.code, exit::PRECOND, "{text}");
            assert!(e.msg.contains(":1:"), "{}", e.msg);
        }
        assert!(!pwned.exists());
    }

    #[test]
    fn unknown_keys_are_ignored_with_a_warning() {
        let before = std::env::var("PATH").ok();
        let (r, warned, _d) = load(Some("PATH=\"/evil\"\nCA_CERT=\"/c\"\n"), None);
        let c = r.expect("loads");
        assert_eq!(c.get("PATH"), "", "an unknown key is not stored");
        assert_eq!(c.get("CA_CERT"), "/c");
        assert!(
            warned.iter().any(|w| w.contains("unknown key 'PATH'")),
            "{warned:?}"
        );
        assert_eq!(std::env::var("PATH").ok(), before);
    }

    #[test]
    fn a_missing_config_is_a_precondition_failure() {
        let (r, _, _d) = load(None, None);
        let e = r.expect_err("no ca.conf");
        assert_eq!(e.code, exit::PRECOND);
        assert!(e.msg.contains("CA config not found"), "{}", e.msg);
    }

    #[test]
    fn the_local_file_wins_and_is_just_as_strict() {
        let (r, _, _d) = load(
            Some("CA_NAME=\"one\"\nCA_PORT=9000\n"),
            Some("CA_NAME=\"two\"\n"),
        );
        let c = r.expect("loads");
        assert_eq!(c.get("CA_NAME"), "two");
        assert_eq!(c.get("CA_PORT"), "9000");
        let (r, _, _d) = load(Some("CA_NAME=\"one\"\n"), Some("CA_NAME=\"$(id)\"\n"));
        assert_eq!(r.expect_err("bad local file").code, exit::PRECOND);
    }

    #[test]
    fn directories_have_defaults() {
        let (r, _, d) = load(Some("CA_NAME=\"x\"\n"), None);
        let c = r.expect("loads");
        assert_eq!(c.get("REMOTE_CERT_DIR"), "/etc/certs");
        assert!(
            c.get("LOCAL_CERT_DIR").ends_with("/issued"),
            "{}",
            c.get("LOCAL_CERT_DIR")
        );
        drop(d);
    }

    #[test]
    fn set_and_unset_like_awk() {
        let dir = std::env::temp_dir().join(format!("ca-conf-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let f = dir.join("ca.conf");
        std::fs::write(
            &f,
            "# c\nCA_NAME=\"x\"\n  CA_KEY_ENC=\"/a\"\nCA_KEY_ENC=\"/b\"\nCA_KEY_ENC_X=1",
        )
        .ok();
        assert!(conf_set(&f, "CA_KEY_ENC", "/c").is_ok());
        assert_eq!(
            std::fs::read_to_string(&f).ok().as_deref(),
            Some("# c\nCA_NAME=\"x\"\nCA_KEY_ENC=\"/c\"\nCA_KEY_ENC_X=1\n")
        );
        assert!(conf_set(&f, "CA_INTERMEDIATE_KEY", "/k").is_ok());
        assert!(conf_unset(&f, "CA_KEY_ENC").is_ok());
        assert_eq!(
            std::fs::read_to_string(&f).ok().as_deref(),
            Some("# c\nCA_NAME=\"x\"\nCA_KEY_ENC_X=1\nCA_INTERMEDIATE_KEY=\"/k\"\n")
        );
        assert!(conf_set(&f, "CA_NAME", "a b").is_err());
        assert!(conf_set(&f, "NOPE", "a").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
