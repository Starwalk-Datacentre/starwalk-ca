//! Input validation. Names become file names, registry keys and parts of
//! requests to nodes, so the rules are strict and ASCII-only. They match
//! `valid_*` in lib/core.sh exactly.

fn is_alnum(c: u8) -> bool {
    c.is_ascii_alphanumeric()
}

/// `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`
pub fn name(s: &str) -> bool {
    let b = s.as_bytes();
    matches!(b.first(), Some(&c) if is_alnum(c))
        && b.len() <= 128
        && b.iter()
            .all(|&c| is_alnum(c) || matches!(c, b'.' | b'_' | b'-'))
}

/// `^[A-Za-z0-9][A-Za-z0-9.:-]{0,252}$`
pub fn host(s: &str) -> bool {
    let b = s.as_bytes();
    matches!(b.first(), Some(&c) if is_alnum(c))
        && b.len() <= 253
        && b.iter()
            .all(|&c| is_alnum(c) || matches!(c, b'.' | b':' | b'-'))
}

/// `^[a-z_][a-z0-9_-]{0,31}$`
pub fn user(s: &str) -> bool {
    let b = s.as_bytes();
    matches!(b.first(), Some(&c) if c.is_ascii_lowercase() || c == b'_')
        && b.len() <= 32
        && b.iter()
            .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'_' | b'-'))
}

/// One to five digits, 1–65535.
pub fn port(s: &str) -> bool {
    (1..=5).contains(&s.len())
        && s.bytes().all(|c| c.is_ascii_digit())
        && s.parse::<u32>().is_ok_and(|n| (1..=65535).contains(&n))
}

/// `^[0-9]+$`
pub fn int(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert!(name("web-1") && name("a") && name("outreach_web.example.com"));
        assert!(!name("") && !name("-x") && !name(".x") && !name("a b") && !name("a/b"));
        assert!(!name("é") && !name("a\n"));
        assert!(name(&"a".repeat(128)) && !name(&"a".repeat(129)));
    }

    #[test]
    fn hosts_users_ports_ints() {
        assert!(host("10.0.0.5") && host("fe80::1") && host("web.example.com"));
        assert!(!host("") && !host("-a") && !host("a_b") && !host("a b"));
        assert!(user("cert") && user("_x") && user("bootstrap-1a2b3c4d"));
        assert!(!user("Root") && !user("1x") && !user(&"a".repeat(33)));
        assert!(port("22") && port("65535") && port("00022"));
        assert!(!port("0") && !port("65536") && !port("") && !port("123456") && !port("2a"));
        assert!(int("0") && int("0042") && !int("") && !int("-1") && !int("1.5"));
    }
}
