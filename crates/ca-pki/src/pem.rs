//! PEM blocks, with the headers of the legacy (OpenSSL "traditional")
//! encrypted format: `Proc-Type: 4,ENCRYPTED` and `DEK-Info: <cipher>,<iv>`.

use ca_core::b64;

/// One PEM block.
#[derive(Debug, Clone)]
pub struct Block {
    pub label: String,
    pub headers: Vec<(String, String)>,
    pub der: Vec<u8>,
}

impl Block {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
}

/// Every PEM block in a text, in order. Blocks that do not decode are skipped.
pub fn parse(text: &str) -> Vec<Block> {
    let mut out = Vec::new();
    let mut lines = text.lines();
    while let Some(line) = lines.next() {
        let Some(label) = line
            .trim()
            .strip_prefix("-----BEGIN ")
            .and_then(|l| l.strip_suffix("-----"))
        else {
            continue;
        };
        let end = format!("-----END {label}-----");
        let mut headers = Vec::new();
        let mut body = String::new();
        let mut closed = false;
        let mut in_headers = true;
        for l in lines.by_ref() {
            let l = l.trim();
            if l == end {
                closed = true;
                break;
            }
            if in_headers {
                if let Some((k, v)) = l.split_once(':') {
                    headers.push((k.trim().to_owned(), v.trim().to_owned()));
                    continue;
                }
                in_headers = false;
                if l.is_empty() {
                    continue;
                }
            }
            body.push_str(l);
        }
        if !closed {
            break;
        }
        if let Some(der) = b64::decode(&body) {
            out.push(Block {
                label: label.to_owned(),
                headers,
                der,
            });
        }
    }
    out
}

/// A PEM block as Go and OpenSSL write it: 64-column base64.
pub fn encode(label: &str, der: &[u8]) -> String {
    let b = b64::encode(der, true);
    let mut s = format!("-----BEGIN {label}-----\n");
    for chunk in b.as_bytes().chunks(64) {
        s.push_str(&String::from_utf8_lossy(chunk));
        s.push('\n');
    }
    s.push_str(&format!("-----END {label}-----\n"));
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn headers_and_body() {
        let t = "x\n-----BEGIN EC PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,00ff\n\nZm9v\n-----END EC PRIVATE KEY-----\n";
        let b = parse(t);
        assert_eq!(b.len(), 1);
        assert_eq!(b.first().map(|b| b.label.as_str()), Some("EC PRIVATE KEY"));
        assert_eq!(
            b.first().and_then(|b| b.header("DEK-Info")),
            Some("AES-256-CBC,00ff")
        );
        assert_eq!(b.first().map(|b| b.der.clone()), Some(b"foo".to_vec()));
        let e = encode("CERTIFICATE", &[0u8; 60]);
        assert!(e.lines().nth(1).is_some_and(|l| l.len() == 64));
        assert_eq!(parse(&e).first().map(|b| b.der.len()), Some(60));
    }
}
