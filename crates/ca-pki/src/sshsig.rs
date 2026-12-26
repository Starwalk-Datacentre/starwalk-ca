//! SSH signatures over a file, as `ssh-keygen -Y sign` writes them (OpenSSH's
//! `PROTOCOL.sshsig`), so anyone can check what the CA signs with OpenSSH alone.
//!
//! Signing is Ed25519. Verifying also takes security keys: `sk-ssh-ed25519` and
//! `sk-ecdsa-sha2-nistp256`, whose signature says whether the key was touched.
//!
//! A signature file is untrusted input. Its size comes first, then its shape, then
//! the namespace, then the key, then the math. The key always comes from the
//! caller's own list, never from the file. There is one accepted form: a file that
//! OpenSSH would read but not write is refused, and so are a reserved field with
//! something in it and any hash but SHA-512.
//!
//! An ECDSA signature has a twin that verifies too, so the bytes of a signature say
//! nothing about whether something was seen before. Use the digest of the message.

use aws_lc_rs::digest::{SHA256, SHA512, digest};
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED, ED25519, UnparsedPublicKey};
use ca_core::b64;

use crate::keys::{KeyError, KeyType, PrivateKey};

/// The largest signature file that is read.
pub const MAX_FILE: usize = 4096;

const BEGIN: &str = "-----BEGIN SSH SIGNATURE-----\n";
const END: &str = "-----END SSH SIGNATURE-----\n";
const MAGIC: &[u8] = b"SSHSIG";
const HASH: &[u8] = b"sha512";

const ED: &str = "ssh-ed25519";
const SK_ED: &str = "sk-ssh-ed25519@openssh.com";
const SK_P256: &str = "sk-ecdsa-sha2-nistp256@openssh.com";

/// Why a signature was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    TooLarge,
    /// The file, the namespace or the math is wrong.
    BadSignature,
    /// The key that signed is not one of the trusted ones.
    UnknownSigner,
}

impl Refusal {
    /// The fixed word for it, the same in every program that reads these files.
    pub fn code(self) -> &'static str {
        match self {
            Self::TooLarge => "too_large",
            Self::BadSignature => "bad_signature",
            Self::UnknownSigner => "unknown_signer",
        }
    }
}

/// SSH's wire format, read from the front.
struct Wire<'a>(&'a [u8]);

impl<'a> Wire<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(n)?;
        self.0 = rest;
        Some(head)
    }

    fn byte(&mut self) -> Option<u8> {
        self.take(1)?.first().copied()
    }

    fn uint32(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(self.take(4)?.try_into().ok()?))
    }

    fn string(&mut self) -> Option<&'a [u8]> {
        let n = self.uint32()?;
        self.take(usize::try_from(n).ok()?)
    }

    /// A positive number in its shortest form, below 2^256.
    fn scalar(&mut self) -> Option<[u8; 32]> {
        let digits = match self.string()? {
            [0, rest @ ..] if rest.first()? >= &0x80 => rest,
            all @ [1..=0x7f, ..] => all,
            _ => return None,
        };
        let mut out = [0; 32];
        out.get_mut(32usize.checked_sub(digits.len())?..)?
            .copy_from_slice(digits);
        Some(out)
    }

    fn end(&self) -> Option<()> {
        self.0.is_empty().then_some(())
    }
}

fn put(out: &mut Vec<u8>, b: &[u8]) {
    // everything written here is far below 4 GiB
    out.extend_from_slice(&u32::try_from(b.len()).unwrap_or(u32::MAX).to_be_bytes());
    out.extend_from_slice(b);
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Kind {
    Ed25519,
    /// With the hash of the application the key was made for.
    SkEd25519([u8; 32]),
    SkP256([u8; 32]),
}

/// A public key to check signatures against.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKey {
    kind: Kind,
    /// The key as the crypto library takes it: 32 bytes, or a point of 65.
    raw: Vec<u8>,
    /// The key as SSH writes it, which is what a signature is compared with.
    blob: Vec<u8>,
}

impl PublicKey {
    /// From OpenSSH's one line form, `<type> <base64> [comment]`. `None` for a key of any other type.
    pub fn from_openssh(line: &str) -> Option<Self> {
        let mut words = line.split_ascii_whitespace();
        let name = words.next()?;
        let key = Self::from_blob(b64::decode(words.next()?)?)?;
        (key.type_name() == name).then_some(key)
    }

    /// The public half of an Ed25519 key.
    pub fn of(key: &PrivateKey) -> Result<Self, KeyError> {
        let spki = key.spki_der();
        // an Ed25519 SubjectPublicKeyInfo ends with the 32 bytes of the key
        match (key.key_type(), spki.last_chunk::<32>()) {
            (KeyType::Ed25519, Some(raw)) => {
                let mut blob = Vec::new();
                put(&mut blob, ED.as_bytes());
                put(&mut blob, raw);
                Ok(Self {
                    kind: Kind::Ed25519,
                    raw: raw.to_vec(),
                    blob,
                })
            }
            _ => Err(KeyError::Unsupported(
                "SSH signatures are made with an Ed25519 key".into(),
            )),
        }
    }

    fn from_blob(blob: Vec<u8>) -> Option<Self> {
        let mut w = Wire(&blob);
        let (raw, kind) = match std::str::from_utf8(w.string()?).ok()? {
            ED => (w.string()?, Kind::Ed25519),
            SK_ED => (w.string()?, Kind::SkEd25519(sha256(w.string()?))),
            SK_P256 if w.string()? == b"nistp256" => {
                (w.string()?, Kind::SkP256(sha256(w.string()?)))
            }
            _ => return None,
        };
        w.end()?;
        let whole = match kind {
            Kind::SkP256(_) => raw.len() == 65 && raw.first() == Some(&4),
            _ => raw.len() == 32,
        };
        let raw = raw.to_vec();
        whole.then_some(Self { kind, raw, blob })
    }

    fn type_name(&self) -> &'static str {
        match self.kind {
            Kind::Ed25519 => ED,
            Kind::SkEd25519(_) => SK_ED,
            Kind::SkP256(_) => SK_P256,
        }
    }

    /// Check the signature part of the file over `data`.
    fn check(&self, signature: &[u8], data: &[u8]) -> Option<Option<Touch>> {
        let mut w = Wire(signature);
        if w.string()? != self.type_name().as_bytes() {
            return None;
        }
        let inner = w.string()?;
        let (application, p256) = match &self.kind {
            Kind::Ed25519 => {
                w.end()?;
                UnparsedPublicKey::new(&ED25519, &self.raw)
                    .verify(data, inner)
                    .ok()?;
                return Some(None);
            }
            Kind::SkEd25519(a) => (a, false),
            Kind::SkP256(a) => (a, true),
        };
        let touch = Touch {
            flags: w.byte()?,
            counter: w.uint32()?,
        };
        w.end()?;
        // what the security key signed: it never sees the data itself
        let mut signed = application.to_vec();
        signed.push(touch.flags);
        signed.extend_from_slice(&touch.counter.to_be_bytes());
        signed.extend_from_slice(&sha256(data));
        if p256 {
            let mut n = Wire(inner);
            let fixed = [n.scalar()?, n.scalar()?].concat();
            n.end()?;
            UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &self.raw).verify(&signed, &fixed)
        } else {
            UnparsedPublicKey::new(&ED25519, &self.raw).verify(&signed, inner)
        }
        .ok()?;
        Some(Some(touch))
    }
}

impl PublicKey {
    /// `SHA256:...`, as `ssh-keygen -l` shows the key.
    pub fn fingerprint(&self) -> String {
        format!("SHA256:{}", b64::encode(&sha256(&self.blob), false))
    }
}

/// OpenSSH's one line form, without a comment.
impl std::fmt::Display for PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {}", self.type_name(), b64::encode(&self.blob, true))
    }
}

/// What a security key says about the moment it signed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Touch {
    flags: u8,
    /// How often the key has signed, as it counts itself.
    pub counter: u32,
}

impl Touch {
    /// Someone touched the key.
    pub fn touched(self) -> bool {
        self.flags & 1 != 0
    }

    /// The key also checked a PIN or a fingerprint.
    pub fn verified(self) -> bool {
        self.flags & 4 != 0
    }
}

/// A signature that holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Signed<'k> {
    /// Which of the trusted keys made it.
    pub key: &'k PublicKey,
    /// Set for a security key. Nothing here asks for a touch: that is for the caller to decide.
    pub touch: Option<Touch>,
}

fn sha256(b: &[u8]) -> [u8; 32] {
    let mut out = [0; 32];
    out.copy_from_slice(digest(&SHA256, b).as_ref());
    out
}

/// The text form: base64 in lines of 70 characters.
fn armor(blob: &[u8]) -> String {
    let mut out = String::from(BEGIN);
    for line in b64::encode(blob, true).as_bytes().chunks(70) {
        out.push_str(&String::from_utf8_lossy(line));
        out.push('\n');
    }
    out.push_str(END);
    out
}

/// The blob in a signature file, if the file is exactly what [`armor`] writes for it.
fn unarmor(file: &[u8]) -> Result<Vec<u8>, Refusal> {
    if file.len() > MAX_FILE {
        return Err(Refusal::TooLarge);
    }
    std::str::from_utf8(file)
        .ok()
        .and_then(|t| t.strip_prefix(BEGIN)?.strip_suffix(END))
        .and_then(b64::decode)
        .filter(|blob| !blob.is_empty() && armor(blob).as_bytes() == file)
        .ok_or(Refusal::BadSignature)
}

struct Blob<'a> {
    key: &'a [u8],
    namespace: &'a [u8],
    reserved: &'a [u8],
    hash: &'a [u8],
    signature: &'a [u8],
}

fn read_blob(blob: &[u8]) -> Option<Blob<'_>> {
    let mut w = Wire(blob);
    if w.take(MAGIC.len())? != MAGIC || w.uint32()? != 1 {
        return None;
    }
    let out = Blob {
        key: w.string()?,
        namespace: w.string()?,
        reserved: w.string()?,
        hash: w.string()?,
        signature: w.string()?,
    };
    w.end()?;
    Some(out)
}

/// What is signed for `message`: the namespace is part of it.
fn signed_data(namespace: &str, message: &[u8]) -> Vec<u8> {
    let mut out = MAGIC.to_vec();
    for part in [
        namespace.as_bytes(),
        b"",
        HASH,
        digest(&SHA512, message).as_ref(),
    ] {
        put(&mut out, part);
    }
    out
}

/// Check the signature `file` over the exact bytes of `message`, made for `namespace` by one of the
/// `trusted` keys.
pub fn verify<'k>(
    message: &[u8],
    file: &[u8],
    namespace: &str,
    trusted: &'k [PublicKey],
) -> Result<Signed<'k>, Refusal> {
    let blob = unarmor(file)?;
    let parts = read_blob(&blob)
        .filter(|b| {
            !namespace.is_empty()
                && b.namespace == namespace.as_bytes()
                && b.reserved.is_empty()
                && b.hash == HASH
        })
        .ok_or(Refusal::BadSignature)?;
    let key = trusted
        .iter()
        .find(|k| k.blob == parts.key)
        .ok_or(Refusal::UnknownSigner)?;
    let touch = key
        .check(parts.signature, &signed_data(namespace, message))
        .ok_or(Refusal::BadSignature)?;
    Ok(Signed { key, touch })
}

/// The key a signature file says it was made with. Nothing is checked by this: it is for a caller that
/// knows a key by its fingerprint, and then hands it to [`verify`].
pub fn claimed_key(file: &[u8]) -> Result<PublicKey, Refusal> {
    let blob = unarmor(file)?;
    read_blob(&blob)
        .and_then(|b| PublicKey::from_blob(b.key.to_vec()))
        .ok_or(Refusal::BadSignature)
}

/// Sign `message` for `namespace` with an Ed25519 key. Returns the signature file.
pub fn sign(key: &PrivateKey, message: &[u8], namespace: &str) -> Result<String, KeyError> {
    let public = PublicKey::of(key)?;
    let mut signature = Vec::new();
    put(&mut signature, ED.as_bytes());
    put(&mut signature, &key.sign(&signed_data(namespace, message))?);
    let mut blob = MAGIC.to_vec();
    blob.extend_from_slice(&1u32.to_be_bytes());
    for part in [&public.blob, namespace.as_bytes(), b"", HASH, &signature] {
        put(&mut blob, part);
    }
    Ok(armor(&blob))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};

    fn cases(group: &str, ext: &str) -> Vec<PathBuf> {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures/sshsig")
            .join(group);
        let mut all: Vec<_> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().is_some_and(|e| e == ext))
            .collect();
        all.sort();
        all
    }

    fn read(p: &Path, ext: &str) -> Vec<u8> {
        fs::read(p.with_extension(ext)).unwrap()
    }

    fn text(p: &Path, ext: &str) -> String {
        String::from_utf8(read(p, ext)).unwrap()
    }

    /// Every case of a group gives its verdict; returns how many there were.
    fn run(group: &str, ext: &str, verdict: impl Fn(&Path) -> Result<String, Refusal>) -> usize {
        let all = cases(group, ext);
        for p in &all {
            let got = match verdict(p) {
                Ok(s) => format!("accept{s}\n"),
                Err(r) => format!("refuse {}\n", r.code()),
            };
            assert_eq!(got, text(p, "verdict"), "{}", p.display());
        }
        all.len()
    }

    fn whole(p: &Path) -> Result<String, Refusal> {
        let keys: Vec<_> = text(p, "keys")
            .lines()
            .map(|l| PublicKey::from_openssh(l).unwrap())
            .collect();
        let file = read(p, "sig");
        verify(&read(p, "msg"), &file, &text(p, "ns"), &keys).map(|s| match s.touch {
            None => String::new(),
            Some(t) => format!(" flags={} counter={}", t.flags, t.counter),
        })
    }

    fn digest_of(b: &[u8]) -> String {
        format!(
            " sha256:{}",
            crate::keys::sha256_hex(b).to_ascii_lowercase()
        )
    }

    #[test]
    fn the_shared_cases_give_their_verdicts() {
        assert_eq!(run("horizon/sshsig", "sig", whole), 55);
        assert_eq!(run("p256", "sig", whole), 39);
        let file = |p: &Path| unarmor(&read(p, "in")).map(|b| digest_of(&b));
        assert_eq!(run("horizon/sshsig-file", "in", file), 59);
        let blob = |p: &Path| {
            let b = read(p, "in");
            read_blob(&b).ok_or(Refusal::BadSignature)?;
            Ok(digest_of(&b))
        };
        assert_eq!(run("horizon/sshsig-blob", "in", blob), 29);
    }

    #[test]
    fn a_touch_and_a_pin_are_told_apart() {
        for (flags, touched, verified) in [
            (0, false, false),
            (1, true, false),
            (4, false, true),
            (5, true, true),
        ] {
            let t = Touch { flags, counter: 0 };
            assert_eq!((t.touched(), t.verified()), (touched, verified));
        }
    }

    #[test]
    fn a_key_is_read_only_in_the_form_it_is_written() {
        for p in cases("p256", "keys")
            .iter()
            .chain(&cases("horizon/sshsig", "keys"))
        {
            for line in text(p, "keys").lines() {
                let key = PublicKey::from_openssh(line).unwrap();
                assert_eq!(key.to_string(), line);
                assert_eq!(
                    PublicKey::from_openssh(&format!("{line} a comment")).as_ref(),
                    Some(&key)
                );
                let (name, body) = line.split_once(' ').unwrap();
                let blob = b64::decode(body).unwrap();
                let short = b64::encode(blob.split_last().unwrap().1, true);
                let long = b64::encode(&[blob.as_slice(), &[0]].concat(), true);
                let other = if name == ED { SK_ED } else { ED };
                for bad in [
                    format!("{name} {short}"),
                    format!("{name} {long}"),
                    format!("{other} {body}"),
                    name.to_owned(),
                    String::new(),
                ] {
                    assert_eq!(PublicKey::from_openssh(&bad), None, "{bad}");
                }
            }
        }
        // a point in its short form, and an ordinary P-256 key
        let point = |name: &str, q: &[u8]| {
            let mut b = Vec::new();
            for part in [name.as_bytes(), b"nistp256", q, b"ssh:"] {
                put(&mut b, part);
            }
            PublicKey::from_openssh(&format!("{name} {}", b64::encode(&b, true)))
        };
        assert!(point(SK_P256, &[4; 65]).is_some());
        assert_eq!(point(SK_P256, &[2; 33]), None);
        assert_eq!(point(SK_P256, &[2; 65]), None);
        assert_eq!(point("ecdsa-sha2-nistp256", &[4; 65]), None);
    }

    #[test]
    fn only_the_namespace_message_and_key_it_was_made_for() {
        let key = PrivateKey::generate(KeyType::Ed25519).unwrap();
        let other = PrivateKey::generate(KeyType::Ed25519).unwrap();
        let (a, b) = (
            [PublicKey::of(&key).unwrap()],
            [PublicKey::of(&other).unwrap()],
        );
        let file = sign(&key, b"text", "one").unwrap();
        let f = file.as_bytes();
        assert_eq!(
            verify(b"text", f, "one", &a),
            Ok(Signed {
                key: &a[0],
                touch: None
            })
        );
        assert_eq!(verify(b"text", f, "two", &a), Err(Refusal::BadSignature));
        assert_eq!(verify(b"texT", f, "one", &a), Err(Refusal::BadSignature));
        assert_eq!(verify(b"text", f, "one", &b), Err(Refusal::UnknownSigner));
        assert_eq!(verify(b"text", f, "one", &[]), Err(Refusal::UnknownSigner));
        // no namespace is not a namespace
        let none = sign(&key, b"text", "").unwrap();
        assert_eq!(
            verify(b"text", none.as_bytes(), "", &a),
            Err(Refusal::BadSignature)
        );
        let ec = PrivateKey::generate(KeyType::EcP256).unwrap();
        assert!(matches!(
            sign(&ec, b"text", "one"),
            Err(KeyError::Unsupported(_))
        ));
    }

    fn ssh_keygen(args: &[&str], stdin: &Path) -> bool {
        Command::new("ssh-keygen")
            .args(args)
            .stdin(fs::File::open(stdin).unwrap())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap()
            .success()
    }

    /// OpenSSH checks what this signs, and this checks what OpenSSH signs.
    #[test]
    fn openssh_agrees() {
        if Command::new("ssh-keygen").arg("-?").output().is_err() {
            assert!(std::env::var_os("CI").is_none(), "ssh-keygen is missing");
            return;
        }
        let d = std::env::temp_dir().join(format!("ca-sshsig-{}", std::process::id()));
        fs::create_dir_all(&d).unwrap();
        let at = |n: &str| d.join(n);
        let s = |p: &Path| p.to_str().unwrap().to_owned();
        let (msg, sig, allowed) = (at("msg"), at("msg.sig"), at("allowed"));
        let check = |ns: &str| {
            let (a, g) = (s(&allowed), s(&sig));
            let args = ["-Y", "verify", "-f", &a, "-I", "ca", "-n", ns, "-s", &g];
            ssh_keygen(&args, &msg)
        };

        let key = PrivateKey::generate(KeyType::Ed25519).unwrap();
        fs::write(&allowed, format!("ca {}\n", PublicKey::of(&key).unwrap())).unwrap();
        // the longer the namespace, the further along the last line of base64 ends
        for n in (1..=120).step_by(7) {
            let ns = "n".repeat(n);
            fs::write(&msg, "x".repeat(n)).unwrap();
            fs::write(&sig, sign(&key, "x".repeat(n).as_bytes(), &ns).unwrap()).unwrap();
            assert!(check(&ns), "{n}");
            assert!(!check("another"));
        }
        fs::write(&msg, "changed").unwrap();
        assert!(!check(&"n".repeat(120)));

        let own = s(&at("key"));
        assert!(ssh_keygen(
            &["-q", "-t", "ed25519", "-N", "", "-f", &own],
            Path::new("/dev/null")
        ));
        let public =
            [PublicKey::from_openssh(&fs::read_to_string(at("key.pub")).unwrap()).unwrap()];
        for body in ["", "one line\n", "\0\u{ff}\r\n"] {
            fs::write(&msg, body).unwrap();
            let _ = fs::remove_file(&sig);
            assert!(ssh_keygen(
                &["-Y", "sign", "-f", &own, "-n", "one", &s(&msg)],
                Path::new("/dev/null")
            ));
            let file = fs::read(&sig).unwrap();
            assert!(verify(body.as_bytes(), &file, "one", &public).is_ok());
            assert!(verify(body.as_bytes(), &file, "two", &public).is_err());
        }

        // and on the P-256 cases, but for a number with a zero byte too many, which OpenSSH takes
        for p in cases("p256", "sig") {
            let lines: String = text(&p, "keys")
                .lines()
                .map(|l| format!("ca {l}\n"))
                .collect();
            fs::write(&allowed, lines).unwrap();
            let (a, g) = (s(&allowed), s(&p));
            let ns = text(&p, "ns");
            let args = ["-Y", "verify", "-f", &a, "-I", "ca", "-n", &ns, "-s", &g];
            let stricter = g.ends_with("-with-a-zero-byte-too-many.sig");
            assert_eq!(
                ssh_keygen(&args, &p.with_extension("msg")),
                whole(&p).is_ok() || stricter,
                "{g}"
            );
        }
        fs::remove_dir_all(&d).unwrap();
    }
}
