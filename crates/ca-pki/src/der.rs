//! Minimal, strict DER: a writer for what this crate builds (certificates,
//! encrypted keys) and a reader for what it must parse, including CSRs sent by
//! nodes — so the reader never panics, accepts only definite minimal lengths,
//! and checks that every structure is consumed exactly.

/// Tags used here.
pub mod tag {
    pub const BOOLEAN: u8 = 0x01;
    pub const INTEGER: u8 = 0x02;
    pub const BIT_STRING: u8 = 0x03;
    pub const OCTET_STRING: u8 = 0x04;
    pub const NULL: u8 = 0x05;
    pub const OID: u8 = 0x06;
    pub const UTF8_STRING: u8 = 0x0c;
    pub const PRINTABLE_STRING: u8 = 0x13;
    pub const IA5_STRING: u8 = 0x16;
    pub const UTC_TIME: u8 = 0x17;
    pub const GENERALIZED_TIME: u8 = 0x18;
    pub const SEQUENCE: u8 = 0x30;
    pub const SET: u8 = 0x31;
}

// ── writing ─────────────────────────────────────────────────────────────────

/// One TLV.
pub fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let n = value.len();
    if n < 0x80 {
        out.push(u8::try_from(n).unwrap_or(0));
    } else {
        let bytes: Vec<u8> = n
            .to_be_bytes()
            .into_iter()
            .skip_while(|b| *b == 0)
            .collect();
        out.push(0x80 | u8::try_from(bytes.len()).unwrap_or(0));
        out.extend(bytes);
    }
    out.extend_from_slice(value);
    out
}

/// SEQUENCE of already-encoded parts.
pub fn seq(parts: &[&[u8]]) -> Vec<u8> {
    tlv(tag::SEQUENCE, &parts.concat())
}

/// INTEGER from big-endian unsigned bytes (minimal, positive).
pub fn uint(be: &[u8]) -> Vec<u8> {
    let trimmed: &[u8] = match be.iter().position(|b| *b != 0) {
        Some(i) => be.get(i..).unwrap_or(&[]),
        None => &[0],
    };
    let mut v = Vec::with_capacity(trimmed.len() + 1);
    if trimmed.first().is_some_and(|b| b & 0x80 != 0) {
        v.push(0);
    }
    v.extend_from_slice(trimmed);
    tlv(tag::INTEGER, &v)
}

/// INTEGER from a small number.
pub fn small_uint(n: u64) -> Vec<u8> {
    uint(&n.to_be_bytes())
}

/// OBJECT IDENTIFIER from its dotted form (only constants of this crate).
pub fn oid(dotted: &str) -> Vec<u8> {
    let arcs: Vec<u64> = dotted.split('.').filter_map(|a| a.parse().ok()).collect();
    let mut body = Vec::new();
    if let (Some(a), Some(b)) = (arcs.first(), arcs.get(1)) {
        push_base128(&mut body, a * 40 + b);
    }
    for a in arcs.iter().skip(2) {
        push_base128(&mut body, *a);
    }
    tlv(tag::OID, &body)
}

fn push_base128(out: &mut Vec<u8>, mut v: u64) {
    let mut tmp = vec![u8::try_from(v & 0x7f).unwrap_or(0)];
    v >>= 7;
    while v > 0 {
        tmp.push(0x80 | u8::try_from(v & 0x7f).unwrap_or(0));
        v >>= 7;
    }
    tmp.reverse();
    out.extend(tmp);
}

/// BIT STRING with no unused bits.
pub fn bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut v = vec![0];
    v.extend_from_slice(bytes);
    tlv(tag::BIT_STRING, &v)
}

/// A named-bit BIT STRING as Go encodes it: trailing zero bytes dropped, the
/// unused bits of the last byte counted.
pub fn named_bits(bytes: &[u8]) -> Vec<u8> {
    let used = bytes.iter().rposition(|b| *b != 0).map_or(0, |i| i + 1);
    let body = bytes.get(..used).unwrap_or(&[]);
    let unused = body
        .last()
        .map_or(0, |b| u8::try_from(b.trailing_zeros()).unwrap_or(0));
    let mut v = vec![unused];
    v.extend_from_slice(body);
    tlv(tag::BIT_STRING, &v)
}

pub fn octets(bytes: &[u8]) -> Vec<u8> {
    tlv(tag::OCTET_STRING, bytes)
}

pub fn null() -> Vec<u8> {
    vec![tag::NULL, 0]
}

pub fn boolean(b: bool) -> Vec<u8> {
    vec![tag::BOOLEAN, 1, if b { 0xff } else { 0 }]
}

/// Context-specific constructed [n] around encoded content.
pub fn explicit(n: u8, inner: &[u8]) -> Vec<u8> {
    tlv(0xa0 | n, inner)
}

// ── reading ─────────────────────────────────────────────────────────────────

/// The largest structure accepted from outside (a CSR, a key file).
pub const MAX_INPUT: usize = 64 * 1024;

/// A cursor over DER bytes.
#[derive(Debug, Clone, Copy)]
pub struct Reader<'a> {
    buf: &'a [u8],
}

/// One element: its tag, its value, and the whole TLV.
#[derive(Debug, Clone, Copy)]
pub struct Tlv<'a> {
    pub tag: u8,
    pub value: &'a [u8],
    pub raw: &'a [u8],
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Option<Self> {
        (buf.len() <= MAX_INPUT).then_some(Self { buf })
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// The next TLV, whatever its tag.
    pub fn any(&mut self) -> Option<Tlv<'a>> {
        let tag = *self.buf.first()?;
        if tag & 0x1f == 0x1f {
            return None; // multi-byte tags never occur in what is parsed here
        }
        let first = *self.buf.get(1)?;
        let (len, hdr) = if first < 0x80 {
            (usize::from(first), 2)
        } else {
            let n = usize::from(first & 0x7f);
            if n == 0 || n > 4 {
                return None; // indefinite or absurd lengths
            }
            let bytes = self.buf.get(2..2 + n)?;
            if bytes.first() == Some(&0) {
                return None; // not minimal
            }
            let len = bytes
                .iter()
                .fold(0usize, |acc, b| (acc << 8) | usize::from(*b));
            if len < 0x80 {
                return None; // long form for a short length
            }
            (len, 2 + n)
        };
        let end = hdr.checked_add(len)?;
        let raw = self.buf.get(..end)?;
        let value = raw.get(hdr..)?;
        self.buf = self.buf.get(end..)?;
        Some(Tlv { tag, value, raw })
    }

    /// The next TLV, which must have this tag.
    pub fn expect(&mut self, tag: u8) -> Option<Tlv<'a>> {
        let t = self.any()?;
        (t.tag == tag).then_some(t)
    }

    /// The next TLV if it has this tag (an OPTIONAL element).
    pub fn optional(&mut self, tag: u8) -> Option<Tlv<'a>> {
        if self.buf.first() == Some(&tag) {
            self.any()
        } else {
            None
        }
    }

    /// Descend into a SEQUENCE.
    pub fn sequence(&mut self) -> Option<Reader<'a>> {
        Reader::new(self.expect(tag::SEQUENCE)?.value)
    }

    /// An OBJECT IDENTIFIER, dotted.
    pub fn oid(&mut self) -> Option<String> {
        oid_string(self.expect(tag::OID)?.value)
    }

    /// A non-negative INTEGER as minimal big-endian bytes (strict DER).
    pub fn uint(&mut self) -> Option<&'a [u8]> {
        let v = self.expect(tag::INTEGER)?.value;
        match v {
            [] => None,
            [0, next, ..] if next & 0x80 == 0 => None, // not minimal
            [0, rest @ ..] if !rest.is_empty() => Some(rest),
            [b, ..] if b & 0x80 != 0 => None, // negative
            _ => Some(v),
        }
    }

    /// A small non-negative INTEGER.
    pub fn small_uint(&mut self) -> Option<u64> {
        let b = self.uint()?;
        if b.len() > 8 {
            return None;
        }
        Some(b.iter().fold(0u64, |acc, x| (acc << 8) | u64::from(*x)))
    }

    /// A BIT STRING with no unused bits.
    pub fn bit_string(&mut self) -> Option<&'a [u8]> {
        match self.expect(tag::BIT_STRING)?.value {
            [0, rest @ ..] => Some(rest),
            _ => None,
        }
    }

    pub fn octets(&mut self) -> Option<&'a [u8]> {
        Some(self.expect(tag::OCTET_STRING)?.value)
    }

    /// Nothing may follow.
    pub fn end(&self) -> Option<()> {
        self.buf.is_empty().then_some(())
    }
}

/// Dotted form of an OID's content bytes.
pub fn oid_string(body: &[u8]) -> Option<String> {
    let mut arcs: Vec<u64> = Vec::new();
    let mut v: u64 = 0;
    let mut started = false;
    for &b in body {
        if !started && b == 0x80 {
            return None; // non-minimal arc
        }
        started = true;
        v = v.checked_mul(128)?.checked_add(u64::from(b & 0x7f))?;
        if b & 0x80 == 0 {
            if arcs.is_empty() {
                let first = (v / 40).min(2);
                arcs.push(first);
                arcs.push(v - first * 40);
            } else {
                arcs.push(v);
            }
            v = 0;
            started = false;
        }
    }
    if started || arcs.is_empty() {
        return None;
    }
    Some(
        arcs.iter()
            .map(u64::to_string)
            .collect::<Vec<_>>()
            .join("."),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_like_go() {
        assert_eq!(named_bits(&[0x80, 0]), vec![3, 2, 7, 0x80]); // digitalSignature
        assert_eq!(named_bits(&[0x06]), vec![3, 2, 1, 0x06]); // keyCertSign, cRLSign
        assert_eq!(named_bits(&[0xa0]), vec![3, 2, 5, 0xa0]); // + keyEncipherment
        assert_eq!(uint(&[0x80]), vec![2, 2, 0, 0x80]);
        assert_eq!(uint(&[0, 0, 5]), vec![2, 1, 5]);
        assert_eq!(
            oid("1.2.840.10045.2.1"),
            vec![6, 7, 0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1]
        );
        assert_eq!(tlv(4, &[0; 200]).get(..3), Some(&[4u8, 0x81, 200][..]));
    }

    #[test]
    fn reads_strictly() {
        let s = seq(&[&small_uint(5), &oid("2.5.29.17")]);
        let mut r = Reader::new(&s)
            .and_then(|mut r| r.sequence())
            .unwrap_or_else(|| Reader::new(&[]).unwrap_or(Reader { buf: &[] }));
        assert_eq!(r.small_uint(), Some(5));
        assert_eq!(r.oid().as_deref(), Some("2.5.29.17"));
        assert!(r.end().is_some());
        // non-minimal length, indefinite length, truncated, negative
        assert!(
            Reader::new(&[0x04, 0x81, 0x05, 1, 2, 3, 4, 5])
                .and_then(|mut r| r.any())
                .is_none()
        );
        assert!(
            Reader::new(&[0x30, 0x80, 0, 0])
                .and_then(|mut r| r.any())
                .is_none()
        );
        assert!(
            Reader::new(&[0x04, 0x05, 1])
                .and_then(|mut r| r.any())
                .is_none()
        );
        assert!(
            Reader::new(&[0x02, 0x01, 0x80])
                .and_then(|mut r| r.uint())
                .is_none()
        );
        assert!(
            Reader::new(&[0x02, 0x02, 0x00, 0x01])
                .and_then(|mut r| r.uint())
                .is_none()
        );
    }
}
