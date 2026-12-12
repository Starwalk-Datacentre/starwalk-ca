//! tar and gzip, for `ca backup`/`ca restore` (and the HA payload): what GNU
//! `tar -czf` writes and reads, held in memory.
//!
//! Reading treats the archive as hostile: only regular files and directories
//! (no links, devices or FIFOs), relative paths without `..`, sizes checked
//! against the data actually present, a cap on the total size and on the number
//! of entries, and gzip's CRC and length verified. Anything else is refused,
//! never skipped.

use std::collections::BTreeMap;

use miniz_oxide::deflate::compress_to_vec;
use miniz_oxide::inflate::decompress_to_vec_with_limit;

/// Why an archive was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bad(pub String);

impl std::fmt::Display for Bad {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

fn bad(msg: impl Into<String>) -> Bad {
    Bad(msg.into())
}

/// One entry: a regular file (`data`) or a directory (`dir`).
#[derive(Clone, PartialEq, Eq)]
pub struct Entry {
    pub dir: bool,
    /// permission bits only (setuid, setgid and sticky are dropped)
    pub mode: u32,
    pub mtime: i64,
    pub data: Vec<u8>,
}

impl std::fmt::Debug for Entry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // contents may be secret
        f.debug_struct("Entry")
            .field("dir", &self.dir)
            .field("mode", &format_args!("{:o}", self.mode))
            .field("len", &self.data.len())
            .finish_non_exhaustive()
    }
}

/// An archive: normalized relative paths (`etc/ca.conf`, no `./`) to entries,
/// in byte order of their paths.
pub type Tree = BTreeMap<String, Entry>;

/// Limits on what is read.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// total uncompressed size
    pub max_bytes: usize,
    pub max_entries: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_bytes: 512 << 20,
            max_entries: 100_000,
        }
    }
}

// ── gzip ─────────────────────────────────────────────────────────────────────

fn crc32(data: &[u8]) -> u32 {
    let mut table = [0u32; 256];
    for (i, t) in (0u32..).zip(table.iter_mut()) {
        let mut c = i;
        for _ in 0..8 {
            c = if c & 1 == 1 {
                0xEDB8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
        }
        *t = c;
    }
    let mut c = 0xFFFF_FFFFu32;
    for &b in data {
        let i = usize::from(u8::try_from((c ^ u32::from(b)) & 0xFF).unwrap_or(0));
        c = table.get(i).copied().unwrap_or(0) ^ (c >> 8);
    }
    c ^ 0xFFFF_FFFF
}

/// gzip, as `gzip -6` (one member, no name, mtime 0, OS unix).
pub fn gzip(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3];
    out.extend_from_slice(&compress_to_vec(data, 6));
    out.extend_from_slice(&crc32(data).to_le_bytes());
    #[allow(clippy::cast_possible_truncation)] // ISIZE is the length mod 2^32
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out
}

/// gunzip one member, at most `max` bytes out; its CRC and length must match
/// and nothing may follow it.
pub fn gunzip(gz: &[u8], max: usize) -> Result<Vec<u8>, Bad> {
    let not = || bad("not gzip data");
    if gz.get(..3) != Some(&[0x1f, 0x8b, 8]) {
        return Err(not());
    }
    let flags = *gz.get(3).ok_or_else(not)?;
    if flags & 0xE0 != 0 {
        return Err(bad("gzip: reserved flags set"));
    }
    let mut pos = 10usize;
    if flags & 0x04 != 0 {
        let lo = usize::from(*gz.get(pos).ok_or_else(not)?);
        let hi = usize::from(*gz.get(pos + 1).ok_or_else(not)?);
        pos += 2 + lo + hi * 256;
    }
    for f in [0x08, 0x10] {
        if flags & f != 0 {
            let rest = gz.get(pos..).ok_or_else(not)?;
            let nul = rest.iter().position(|&b| b == 0).ok_or_else(not)?;
            pos += nul + 1;
        }
    }
    if flags & 0x02 != 0 {
        pos += 2;
    }
    if gz.len() < pos + 8 {
        return Err(not());
    }
    let body = gz.get(pos..gz.len() - 8).ok_or_else(not)?;
    let trailer = gz.get(gz.len() - 8..).ok_or_else(not)?;
    // the deflate stream must end exactly where the trailer begins
    let (data, used) = inflate_exact(body, max)?;
    if used != body.len() {
        return Err(bad("gzip: data after the end of the stream"));
    }
    let crc = u32::from_le_bytes(
        trailer
            .get(..4)
            .and_then(|b| b.try_into().ok())
            .ok_or_else(not)?,
    );
    let isize = u32::from_le_bytes(
        trailer
            .get(4..)
            .and_then(|b| b.try_into().ok())
            .ok_or_else(not)?,
    );
    #[allow(clippy::cast_possible_truncation)]
    if crc != crc32(&data) || isize != data.len() as u32 {
        return Err(bad("gzip: checksum mismatch"));
    }
    Ok(data)
}

/// Inflate a raw deflate stream; returns the data and how many input bytes the
/// stream used.
fn inflate_exact(body: &[u8], max: usize) -> Result<(Vec<u8>, usize), Bad> {
    use miniz_oxide::inflate::TINFLStatus;
    use miniz_oxide::inflate::core::{DecompressorOxide, decompress, inflate_flags};
    let data = decompress_to_vec_with_limit(body, max).map_err(|e| match e.status {
        TINFLStatus::HasMoreOutput => bad("archive larger than allowed"),
        _ => bad("gzip: corrupt data"),
    })?;
    // find where the stream ended: run the core decompressor once more over
    // the input into a buffer of the known size
    let mut d = DecompressorOxide::new();
    let mut out = vec![0u8; data.len().max(1)];
    let (status, used, _) = decompress(
        &mut d,
        body,
        &mut out,
        0,
        inflate_flags::TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF,
    );
    if status != TINFLStatus::Done {
        return Err(bad("gzip: corrupt data"));
    }
    Ok((data, used))
}

// ── tar ──────────────────────────────────────────────────────────────────────

const BLOCK: usize = 512;

/// A path as stored in an archive, normalized: `./a/b/` → `a/b`. None if it
/// is absolute, has `..` or empty components after the leading `./`, or holds
/// a control character.
pub fn norm_path(raw: &str) -> Option<String> {
    if raw.starts_with('/') || raw.chars().any(char::is_control) {
        return None;
    }
    let mut parts = Vec::new();
    let mut rest = raw;
    while let Some(r) = rest.strip_prefix("./") {
        rest = r;
    }
    let rest = rest.trim_end_matches('/');
    if rest.is_empty() || rest == "." {
        return Some(String::new());
    }
    for c in rest.split('/') {
        if c.is_empty() || c == "." || c == ".." {
            return None;
        }
        parts.push(c);
    }
    Some(parts.join("/"))
}

fn octal(field: &[u8]) -> Option<u64> {
    // GNU base-256 for large numbers
    if field.first().is_some_and(|b| b & 0x80 != 0) {
        let mut v: u64 = u64::from(field.first()? & 0x7f);
        for &b in field.get(1..)? {
            v = v.checked_mul(256)?.checked_add(u64::from(b))?;
        }
        return Some(v);
    }
    let s: Vec<u8> = field
        .iter()
        .copied()
        .take_while(|&b| b != 0)
        .filter(|&b| b != b' ')
        .collect();
    if s.is_empty() {
        return Some(0);
    }
    let mut v: u64 = 0;
    for b in s {
        if !(b'0'..=b'7').contains(&b) {
            return None;
        }
        v = v.checked_mul(8)?.checked_add(u64::from(b - b'0'))?;
    }
    Some(v)
}

fn cstr(field: &[u8]) -> String {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    String::from_utf8_lossy(field.get(..end).unwrap_or(&[])).into_owned()
}

fn checksum_ok(h: &[u8]) -> bool {
    let Some(stored) = h.get(148..156).and_then(octal) else {
        return false;
    };
    let sum: u64 = h
        .iter()
        .enumerate()
        .map(|(i, &b)| {
            if (148..156).contains(&i) {
                32
            } else {
                u64::from(b)
            }
        })
        .sum();
    sum == stored
}

/// One entry as `tar -tzvf` would list it: its resolved name (GNU long names
/// and pax paths already applied, `./` kept), and the type character tar
/// puts in its header (`-` for a regular file is the NUL/'0' byte here, `d`
/// is `'5'`, anything else — symlink, device, FIFO — is some other byte).
/// For callers, like the HA payload, that must judge a name or a type before
/// deciding whether the archive is even safe to unpack with [`untar`].
pub fn list(data: &[u8]) -> Result<Vec<(String, u8)>, Bad> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    let mut long_name: Option<String> = None;
    let mut pax_path: Option<String> = None;
    loop {
        let Some(h) = data.get(pos..pos + BLOCK) else {
            return Err(bad("tar: truncated archive"));
        };
        if h.iter().all(|&b| b == 0) {
            if data.get(pos..).is_some_and(|r| r.iter().all(|&b| b == 0)) {
                break;
            }
            return Err(bad("tar: data after the end of the archive"));
        }
        if !checksum_ok(h) {
            return Err(bad("tar: header checksum mismatch"));
        }
        let size = h
            .get(124..136)
            .and_then(octal)
            .and_then(|s| usize::try_from(s).ok())
            .ok_or_else(|| bad("tar: bad size"))?;
        let body_start = pos + BLOCK;
        let body = data
            .get(
                body_start
                    ..body_start
                        .checked_add(size)
                        .ok_or_else(|| bad("tar: bad size"))?,
            )
            .ok_or_else(|| bad("tar: truncated entry"))?;
        pos = body_start + size.div_ceil(BLOCK) * BLOCK;
        let kind = *h.get(156).unwrap_or(&0);
        match kind {
            b'L' => {
                if size > 4096 {
                    return Err(bad("tar: long name too long"));
                }
                long_name = Some(cstr(body));
                continue;
            }
            b'x' => {
                if size > 65_536 {
                    return Err(bad("tar: pax header too long"));
                }
                pax_path = pax_field(body, "path")?;
                continue;
            }
            b'g' => continue,
            _ => {}
        }
        let raw = if let Some(p) = pax_path.take() {
            long_name = None;
            p
        } else if let Some(p) = long_name.take() {
            p
        } else {
            let name = cstr(h.get(0..100).unwrap_or(&[]));
            let magic = h.get(257..263).unwrap_or(&[]);
            let prefix = if magic == b"ustar\0" {
                cstr(h.get(345..500).unwrap_or(&[]))
            } else {
                String::new()
            };
            if prefix.is_empty() {
                name
            } else {
                format!("{prefix}/{name}")
            }
        };
        out.push((raw, kind));
    }
    Ok(out)
}

/// Read a tar archive (ustar, GNU or pax headers) into a tree.
pub fn untar(data: &[u8], lim: Limits) -> Result<Tree, Bad> {
    let mut tree = Tree::new();
    let mut pos = 0usize;
    let mut long_name: Option<String> = None;
    let mut pax_path: Option<String> = None;
    let mut total = 0usize;
    loop {
        let Some(h) = data.get(pos..pos + BLOCK) else {
            return Err(bad("tar: truncated archive"));
        };
        if h.iter().all(|&b| b == 0) {
            // end of archive: what follows may only be zeros
            if data.get(pos..).is_some_and(|r| r.iter().all(|&b| b == 0)) {
                break;
            }
            return Err(bad("tar: data after the end of the archive"));
        }
        if !checksum_ok(h) {
            return Err(bad("tar: header checksum mismatch"));
        }
        let size = h
            .get(124..136)
            .and_then(octal)
            .and_then(|s| usize::try_from(s).ok())
            .ok_or_else(|| bad("tar: bad size"))?;
        let body_start = pos + BLOCK;
        let body = data
            .get(
                body_start
                    ..body_start
                        .checked_add(size)
                        .ok_or_else(|| bad("tar: bad size"))?,
            )
            .ok_or_else(|| bad("tar: truncated entry"))?;
        pos = body_start + size.div_ceil(BLOCK) * BLOCK;
        let kind = *h.get(156).unwrap_or(&0);
        match kind {
            b'L' => {
                if size > 4096 {
                    return Err(bad("tar: long name too long"));
                }
                long_name = Some(cstr(body));
                continue;
            }
            b'x' => {
                if size > 65_536 {
                    return Err(bad("tar: pax header too long"));
                }
                pax_path = pax_field(body, "path")?;
                continue;
            }
            b'g' => continue,
            _ => {}
        }
        let raw = if let Some(p) = pax_path.take() {
            long_name = None;
            p
        } else if let Some(p) = long_name.take() {
            p
        } else {
            let name = cstr(h.get(0..100).unwrap_or(&[]));
            let magic = h.get(257..263).unwrap_or(&[]);
            let prefix = if magic == b"ustar\0" {
                cstr(h.get(345..500).unwrap_or(&[]))
            } else {
                String::new()
            };
            if prefix.is_empty() {
                name
            } else {
                format!("{prefix}/{name}")
            }
        };
        let path = norm_path(&raw).ok_or_else(|| bad(format!("tar: unsafe path '{raw}'")))?;
        let mode = h
            .get(100..108)
            .and_then(octal)
            .and_then(|m| u32::try_from(m & 0o777).ok())
            .ok_or_else(|| bad("tar: bad mode"))?;
        let mtime = h
            .get(136..148)
            .and_then(octal)
            .and_then(|t| i64::try_from(t).ok())
            .unwrap_or(0);
        let dir = match kind {
            b'0' | 0 | b'7' => false,
            b'5' => true,
            other => {
                return Err(bad(format!(
                    "tar: '{raw}' is not a regular file or directory (type {})",
                    char::from(other)
                )));
            }
        };
        if dir && size != 0 {
            return Err(bad("tar: directory with data"));
        }
        if path.is_empty() {
            if !dir {
                return Err(bad("tar: a file without a name"));
            }
            continue;
        }
        total = total.saturating_add(size);
        if total > lim.max_bytes || tree.len() >= lim.max_entries {
            return Err(bad("archive larger than allowed"));
        }
        // a path may not appear twice, nor sit under a file
        if tree.contains_key(&path) {
            return Err(bad(format!("tar: '{path}' appears twice")));
        }
        let mut anc = path.as_str();
        while let Some((parent, _)) = anc.rsplit_once('/') {
            if tree.get(parent).is_some_and(|e| !e.dir) {
                return Err(bad(format!("tar: '{path}' is under a file")));
            }
            anc = parent;
        }
        tree.insert(
            path,
            Entry {
                dir,
                mode,
                mtime,
                data: body.to_vec(),
            },
        );
    }
    // a directory listed after a file of the same prefix, or files with no
    // directory entry, are fine; a directory entry must not have been a file
    Ok(tree)
}

/// A field of a pax extended header (`<len> <key>=<value>\n` records).
fn pax_field(body: &[u8], key: &str) -> Result<Option<String>, Bad> {
    let mut rest = body;
    let mut found = None;
    while !rest.is_empty() {
        let sp = rest
            .iter()
            .position(|&b| b == b' ')
            .ok_or_else(|| bad("tar: bad pax header"))?;
        let len: usize = std::str::from_utf8(rest.get(..sp).unwrap_or(&[]))
            .ok()
            .and_then(|s| s.parse().ok())
            .filter(|&l| l > sp + 1 && l <= rest.len())
            .ok_or_else(|| bad("tar: bad pax header"))?;
        let rec = rest
            .get(sp + 1..len)
            .ok_or_else(|| bad("tar: bad pax header"))?;
        let rec = rec
            .strip_suffix(b"\n")
            .ok_or_else(|| bad("tar: bad pax header"))?;
        if let Some(eq) = rec.iter().position(|&b| b == b'=')
            && rec.get(..eq) == Some(key.as_bytes())
        {
            found = Some(String::from_utf8_lossy(rec.get(eq + 1..).unwrap_or(&[])).into_owned());
        }
        rest = rest.get(len..).unwrap_or(&[]);
    }
    Ok(found)
}

fn put_octal(h: &mut [u8], at: usize, width: usize, v: u64) {
    let s = format!("{v:0w$o}", w = width - 1);
    if let Some(f) = h.get_mut(at..at + width - 1) {
        let b = s.as_bytes();
        let start = b.len().saturating_sub(width - 1);
        f.copy_from_slice(b.get(start..).unwrap_or(&[]));
    }
}

fn header(
    name: &[u8],
    kind: u8,
    mode: u32,
    size: u64,
    mtime: i64,
    owner: (u32, u32),
) -> [u8; BLOCK] {
    let mut h = [0u8; BLOCK];
    if let Some(f) = h.get_mut(..name.len().min(100)) {
        f.copy_from_slice(name.get(..name.len().min(100)).unwrap_or(&[]));
    }
    put_octal(&mut h, 100, 8, u64::from(mode));
    put_octal(&mut h, 108, 8, u64::from(owner.0));
    put_octal(&mut h, 116, 8, u64::from(owner.1));
    put_octal(&mut h, 124, 12, size);
    put_octal(&mut h, 136, 12, u64::try_from(mtime.max(0)).unwrap_or(0));
    if let Some(f) = h.get_mut(148..156) {
        f.fill(b' ');
    }
    if let Some(b) = h.get_mut(156) {
        *b = kind;
    }
    // GNU tar's own magic ("ustar  \0"), as `tar -c` writes by default
    if let Some(f) = h.get_mut(257..265) {
        f.copy_from_slice(b"ustar  \0");
    }
    let sum: u64 = h.iter().map(|&b| u64::from(b)).sum();
    let s = format!("{sum:06o}\0 ");
    if let Some(f) = h.get_mut(148..156) {
        f.copy_from_slice(s.as_bytes());
    }
    h
}

fn push_padded(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(data);
    let pad = (BLOCK - data.len() % BLOCK) % BLOCK;
    out.resize(out.len() + pad, 0);
}

/// Write a tree as GNU tar does from `tar -cf - .`: a `./` entry, then every
/// entry under `./`, directories with a trailing slash, names longer than 100
/// bytes in GNU long-name records. `owner` is the uid and gid written.
pub fn tar(tree: &Tree, root_mode: u32, root_mtime: i64, owner: (u32, u32)) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&header(b"./", b'5', root_mode, 0, root_mtime, owner));
    for (path, e) in tree {
        let mut name = format!("./{path}");
        if e.dir {
            name.push('/');
        }
        let nb = name.as_bytes();
        if nb.len() > 100 {
            let mut long = nb.to_vec();
            long.push(0);
            out.extend_from_slice(&header(
                b"././@LongLink",
                b'L',
                0o644,
                long.len() as u64,
                0,
                (0, 0),
            ));
            push_padded(&mut out, &long);
        }
        let (kind, size) = if e.dir {
            (b'5', 0)
        } else {
            (b'0', e.data.len() as u64)
        };
        out.extend_from_slice(&header(nb, kind, e.mode, size, e.mtime, owner));
        if !e.dir {
            push_padded(&mut out, &e.data);
        }
    }
    // two zero blocks, padded to GNU tar's 10 KiB record
    out.resize(out.len() + 2 * BLOCK, 0);
    let rec = 20 * BLOCK;
    out.resize(out.len().div_ceil(rec) * rec, 0);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(data: &[u8]) -> Entry {
        Entry {
            dir: false,
            mode: 0o600,
            mtime: 1_800_000_000,
            data: data.to_vec(),
        }
    }

    #[test]
    fn round_trip() {
        let mut t = Tree::new();
        t.insert(
            "etc".into(),
            Entry {
                dir: true,
                mode: 0o755,
                mtime: 1,
                data: vec![],
            },
        );
        t.insert("etc/ca.conf".into(), file(b"CA_NAME=\"x\"\n"));
        let long = format!("state/{}", "d/".repeat(60) + "f");
        t.insert(long.clone(), file(&[7u8; 1000]));
        let tgz = gzip(&tar(&t, 0o700, 1, (0, 0)));
        let back = gunzip(&tgz, 1 << 20).and_then(|b| untar(&b, Limits::default()));
        assert_eq!(back.as_ref().ok(), Some(&t));
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn hostile_archives_are_refused() {
        let ok_tree = |name: &str, kind: u8| {
            let mut out = header(name.as_bytes(), kind, 0o644, 0, 0, (0, 0)).to_vec();
            out.resize(out.len() + 2 * BLOCK, 0);
            untar(&out, Limits::default())
        };
        for p in ["/etc/passwd", "../x", "a/../../x", "a//b", "a/./b", "x\ny"] {
            assert!(ok_tree(p, b'0').is_err(), "{p}");
        }
        for k in *b"12346" {
            assert!(ok_tree("x", k).is_err(), "type {k}");
        }
        assert!(ok_tree("./a/b", b'0').is_ok());
        // a file twice, a file under a file
        let mut out = header(b"a", b'0', 0o644, 0, 0, (0, 0)).to_vec();
        out.extend_from_slice(&header(b"a/b", b'0', 0o644, 0, 0, (0, 0)));
        out.resize(out.len() + 2 * BLOCK, 0);
        assert!(untar(&out, Limits::default()).is_err());
        // a size beyond the data, a bad checksum, garbage after the end
        let mut out = header(b"a", b'0', 0o644, 4096, 0, (0, 0)).to_vec();
        out.resize(out.len() + BLOCK, 0);
        assert!(untar(&out, Limits::default()).is_err());
        let mut h = header(b"a", b'0', 0o644, 0, 0, (0, 0)).to_vec();
        if let Some(b) = h.get_mut(0) {
            *b = b'b';
        }
        h.resize(h.len() + 2 * BLOCK, 0);
        assert!(untar(&h, Limits::default()).is_err());
        let mut out = header(b"a", b'0', 0o644, 0, 0, (0, 0)).to_vec();
        out.resize(out.len() + 2 * BLOCK, 0);
        out.push(1);
        assert!(untar(&out, Limits::default()).is_err());
        // setuid bits are dropped
        let mut out = header(b"a", b'0', 0o4755, 0, 0, (0, 0)).to_vec();
        out.resize(out.len() + 2 * BLOCK, 0);
        assert_eq!(
            untar(&out, Limits::default())
                .ok()
                .and_then(|t| t.get("a").map(|e| e.mode)),
            Some(0o755)
        );
        // limits
        let mut t = Tree::new();
        t.insert("big".into(), file(&vec![0u8; 10_000]));
        let raw = tar(&t, 0o700, 0, (0, 0));
        let small = Limits {
            max_bytes: 1000,
            max_entries: 10,
        };
        assert!(untar(&raw, small).is_err());
        assert!(gunzip(&gzip(&raw), 1000).is_err());
        // gzip: a flipped bit, trailing data
        let mut gz = gzip(b"hello world");
        let n = gz.len();
        if let Some(b) = gz.get_mut(n - 9) {
            *b ^= 1;
        }
        assert!(gunzip(&gz, 100).is_err());
        let mut gz = gzip(b"hello world");
        gz.extend_from_slice(b"junk");
        assert!(gunzip(&gz, 100).is_err());
        assert!(gunzip(b"garbage", 100).is_err());
    }
}
