//! The node agent protocol (docs/agent-protocol.md), the control plane's side:
//! building requests and reading replies, as lib/agent.sh and lib/renew.sh do.
//!
//! A reply is lines of `|`-separated fields ending in `OK` or `ERR <reason>`.
//! Everything in it comes from a node that may be compromised: it is only ever
//! matched against fixed shapes here, never executed or trusted for paths.

/// `AGENT_WORD_RE`: `^[A-Za-z0-9._:,*-]+$`.
pub fn valid_word(w: &str) -> bool {
    !w.is_empty()
        && w.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:,*-".contains(&b))
}

/// `valid_agent_version`: `^[A-Za-z0-9._+-]{1,64}$` (it is stored in the registry).
pub fn valid_agent_version(v: &str) -> bool {
    (1..=64).contains(&v.len())
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
}

/// Verbs that read a payload on stdin; the others get none.
pub fn takes_payload(verb: &str) -> bool {
    matches!(verb, "stage" | "trust" | "crl" | "self-update" | "config")
}

/// The request line `<epoch> <verb> [args...]`, or the word that is refused
/// (`agent request: refusing argument '<w>'`, exit 64).
pub fn request(epoch: &str, words: &[&str]) -> Result<String, String> {
    if let Some(bad) = words.iter().find(|w| !valid_word(w)) {
        return Err((*bad).to_owned());
    }
    let mut line = epoch.to_owned();
    for w in words {
        line.push(' ');
        line.push_str(w);
    }
    Ok(line)
}

/// The reason of the first `ERR ` line, if the agent refused.
pub fn err_reason(reply: &str) -> Option<&str> {
    reply.lines().find_map(|l| l.strip_prefix("ERR "))
}

/// The last non-blank line (`grep -v '^[[:space:]]*$' | tail -1`).
pub fn last_line(text: &str) -> &str {
    text.lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("")
}

/// `hello`'s `AGENT|<key>|<value>` facts, in order; a key seen twice keeps
/// its last value (jq's `add` of one-key objects).
pub fn hello_facts(reply: &str) -> Vec<(String, String)> {
    let mut facts: Vec<(String, String)> = Vec::new();
    for l in reply.lines() {
        let mut f = l.split('|');
        if f.next() != Some("AGENT") {
            continue;
        }
        let key = f.next().unwrap_or("").to_owned();
        let val = f.next().unwrap_or("").to_owned();
        if let Some(slot) = facts.iter_mut().find(|(k, _)| *k == key) {
            slot.1 = val;
        } else {
            facts.push((key, val));
        }
    }
    facts
}

/// The CSR in a `csr` reply: the lines from `BEGIN` to `END CERTIFICATE
/// REQUEST` (sed's range), or None.
pub fn csr_pem(reply: &str) -> Option<String> {
    let mut out = String::new();
    let mut inside = false;
    for l in reply.lines() {
        if !inside && l.contains("-----BEGIN CERTIFICATE REQUEST-----") {
            inside = true;
        }
        if inside {
            out.push_str(l);
            out.push('\n');
            if l.contains("-----END CERTIFICATE REQUEST-----") {
                inside = false;
            }
        }
    }
    (!out.is_empty()).then_some(out)
}

/// One `STEP|<step>|<ok|skip|fail>|<detail>` line of `activate`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    pub step: String,
    pub result: String,
    pub detail: String,
}

/// Every `STEP|` line, as `IFS='|' read -r _ st res detail` splits it.
pub fn steps(reply: &str) -> Vec<Step> {
    reply
        .lines()
        .filter_map(|l| l.strip_prefix("STEP|"))
        .map(|rest| {
            let mut f = rest.splitn(3, '|');
            Step {
                step: f.next().unwrap_or("").to_owned(),
                result: f.next().unwrap_or("").to_owned(),
                detail: f.next().unwrap_or("").to_owned(),
            }
        })
        .collect()
}

/// The last `RESULT|` line, if any.
pub fn result_line(reply: &str) -> Option<&str> {
    reply.lines().rev().find(|l| l.starts_with("RESULT|"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn words_and_requests() {
        assert!(valid_word("web.example-1:a,b*"));
        assert!(
            !valid_word("") && !valid_word("a b") && !valid_word("$(id)") && !valid_word("a/b")
        );
        assert_eq!(
            request("7", &["csr", "web", "ec-p256", "*.x.test"]).unwrap(),
            "7 csr web ec-p256 *.x.test"
        );
        assert_eq!(request("7", &["stage", "a;b"]).unwrap_err(), "a;b");
        assert!(
            valid_agent_version("1.3.0+ab12cd34")
                && !valid_agent_version("1 2")
                && !valid_agent_version("")
        );
        assert!(takes_payload("trust") && takes_payload("crl") && !takes_payload("hello"));
    }

    #[test]
    fn replies() {
        let r = "AGENT|version|1.3\nAGENT|epoch|4\nAGENT|version|1.4\nOK\n";
        assert_eq!(
            hello_facts(r),
            vec![
                ("version".into(), "1.4".into()),
                ("epoch".into(), "4".into())
            ]
        );
        assert_eq!(
            err_reason("x\nERR no staged key\nERR other\n"),
            Some("no staged key")
        );
        assert_eq!(err_reason("OK\n"), None);
        assert_eq!(last_line("a\n\n  \n"), "a");
        let csr = "CSR|web\n-----BEGIN CERTIFICATE REQUEST-----\nAAA\n-----END CERTIFICATE REQUEST-----\nOK\n";
        assert_eq!(
            csr_pem(csr).unwrap(),
            "-----BEGIN CERTIFICATE REQUEST-----\nAAA\n-----END CERTIFICATE REQUEST-----\n"
        );
        assert_eq!(csr_pem("OK\n"), None);
        let act =
            "STEP|install|ok|2 files\nSTEP|validate|fail|nginx: bad|x\nRESULT|fail|validate\n";
        let s = steps(act);
        assert_eq!(s.len(), 2);
        assert_eq!(s[1].detail, "nginx: bad|x");
        assert_eq!(result_line(act), Some("RESULT|fail|validate"));
    }
}
