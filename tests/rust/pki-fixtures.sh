#!/bin/bash
# tests/rust/pki-fixtures.sh — the Rust PKI (crates/ca-pki) with the keys and certificates of a real
# 1.2.2 CA (tests/fixtures/ca-1.2.2, written by 1.2.2 with step), checked with openssl alone:
#
#   - 1.2.2's root key (openssl enc around step's encrypted PEM) and intermediate key open and
#     belong to their certificates; a wrong passphrase is refused;
#   - keys 2.0 writes open with exactly the commands 1.2.x uses, so a rollback stays possible;
#   - for every key type and EKU, a cert signed from a node's CSR verifies against the 1.2.2 root
#     through the 1.2.2 intermediate and has the shape the profiles promise (not a CA, digital
#     signature only, the right EKU, the SANs, the intermediate in its bundle);
#   - CA certificates made by the Rust code chain together;
#   - CSRs that must be refused are refused.
#
#   PKITOOL=target/x86_64-unknown-linux-musl/release/examples/pkitool bash tests/rust/pki-fixtures.sh
# Needs openssl and tar. Touches nothing outside a temporary directory.

set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
[[ -n "${PKITOOL:-}" ]] || { echo "set PKITOOL to the pkitool binary (cargo build -p ca-pki --example pkitool)" >&2; exit 64; }
PKITOOL="$(readlink -f "$PKITOOL")"
W="$(mktemp -d)"; trap 'rm -rf "$W"' EXIT
umask 077
cd "$W" || exit 1
mkdir bin st; ln -s "$PKITOOL" bin/pkitool; export PATH="$W/bin:$PATH"
tar -xzf "$ROOT/tests/fixtures/ca-1.2.2/state.tar.gz" -C st
printf 'fixture-ca-passphrase\n' > pass
P="$W/pass"
ROOT_CRT="$W/st/pki/certs/root_ca.crt" INT_CRT="$W/st/pki/certs/intermediate_ca.crt"
ROOT_KEY="$W/st/keys/root_ca_key.enc" INT_KEY="$W/st/pki/secrets/intermediate_ca_key"

pass=0 fail=0
ok()  { echo "[✓] $*"; pass=$((pass + 1)); }
bad() { echo "[✗] $*"; fail=$((fail + 1)); }
check() { local label="$1"; shift; if "$@" > out.txt 2>&1; then ok "$label"; else bad "$label: $(tail -2 out.txt | tr '\n' ' ')"; fi; }
refused() { local label="$1"; shift; if "$@" > out.txt 2>&1; then bad "$label: accepted"; else ok "$label ($(tail -1 out.txt))"; fi; }
text() { openssl x509 -in "$1" -noout -text; }
has() { local label="$1" file="$2"; shift 2; local t; t="$(text "$file")"; local p; for p in "$@"; do [[ "$t" == *"$p"* ]] || { bad "$label: no '$p'"; return; }; done; ok "$label"; }
lacks() { local label="$1" file="$2"; shift 2; local t; t="$(text "$file")"; local p; for p in "$@"; do [[ "$t" != *"$p"* ]] || { bad "$label: has '$p'"; return; }; done; ok "$label"; }

echo "--- 1.2.2's keys"
check "root key (openssl enc around step's encrypted PEM) opens and belongs to the root cert" pkitool check "$ROOT_KEY" "$P" "$ROOT_CRT"
check "intermediate key (step's encrypted PEM) opens and belongs to its cert" pkitool check "$INT_KEY" "$P" "$INT_CRT"
echo wrong > wrong.pass
refused "a wrong passphrase is refused" pkitool check "$INT_KEY" wrong.pass "$INT_CRT"
refused "a key that is not the cert's is refused" pkitool check "$INT_KEY" "$P" "$ROOT_CRT"

echo "--- keys 2.0 writes, opened the way 1.2.x opens them"
pkitool rewrap "$INT_KEY" "$P" int.p8.pem
check "intermediate as PKCS#8: openssl pkey (1.2.x's renew) opens it, same public key" \
  bash -c "[ \"\$(openssl pkey -in int.p8.pem -passin file:$P -pubout)\" = \"\$(openssl x509 -in $INT_CRT -noout -pubkey)\" ]"
pkitool rewrap "$ROOT_KEY" "$P" root.enc enc
check "root as openssl enc around PKCS#8: 1.2.x's openssl enc -d | openssl pkey opens it" \
  bash -c "openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -d -in root.enc -pass file:$P -out root.raw && [ \"\$(openssl pkey -in root.raw -passin file:$P -pubout)\" = \"\$(openssl x509 -in $ROOT_CRT -noout -pubkey)\" ]; rc=\$?; rm -f root.raw; exit \$rc"
check "PKCS#8 is PBES2 with PBKDF2-HMAC-SHA256, 600000 iterations, AES-256-CBC" \
  bash -c "openssl asn1parse -in int.p8.pem > a.txt && grep -q PBES2 a.txt && grep -q hmacWithSHA256 a.txt && grep -q aes-256-cbc a.txt && grep -q ':0927C0' a.txt"
check "keys 2.0 wrote open in the Rust code again" pkitool check root.enc "$P" "$ROOT_CRT"
for kt in ec-p256 ec-p384 ed25519 rsa-2048; do
  pkitool genkey "$kt" "$P" "gen-$kt.pem"
  check "a generated $kt key opens with openssl pkey" openssl pkey -in "gen-$kt.pem" -passin "file:$P" -noout
done

echo "--- leaf certs signed with 1.2.2's intermediate"
now="$(date +%s)"
for kt in ec-p256 ec-p384 ed25519 rsa-2048 rsa-3072; do
  case "$kt" in   # as the node agent makes its key
    ec-p256) gen=(-algorithm EC -pkeyopt ec_paramgen_curve:P-256 -pkeyopt ec_param_enc:named_curve) ;;
    ec-p384) gen=(-algorithm EC -pkeyopt ec_paramgen_curve:P-384 -pkeyopt ec_param_enc:named_curve) ;;
    ed25519) gen=(-algorithm ED25519) ;;
    rsa-*)   gen=(-algorithm RSA -pkeyopt "rsa_keygen_bits:${kt#rsa-}") ;;
  esac
  openssl genpkey "${gen[@]}" -out "$kt.key" 2>/dev/null
  for cn in app_web api.fixture.test; do
    openssl req -new -key "$kt.key" -subj "/CN=$cn" -out "$kt.csr"
    for eku in server client both; do
      pkitool sign "$kt.csr" "$kt" "$INT_CRT" "$INT_KEY" "$P" "$cn" "$eku" "$cn,172.30.0.12,fd00::12" \
        "$((now - 60))" "$((now + 604800))" "$(printf '%x' $((now % 1000000 + 7)))" > leaf.crt
      l="$kt $eku cn=$cn"
      check "$l: verifies against the 1.2.2 root, through the 1.2.2 intermediate" \
        openssl verify -CAfile "$ROOT_CRT" -untrusted "$INT_CRT" leaf.crt
      has "$l: not a CA, a digital signature key usage, the SANs" leaf.crt \
        "CA:FALSE" "Digital Signature" "DNS:$cn" "IP Address:172.30.0.12" "IP Address:FD00:0:0:0:0:0:0:12"
      check "$l: the subject is the CN" bash -c "openssl x509 -in leaf.crt -noout -subject | grep -q -- '$cn'"
      lacks "$l: no certificate-signing or CRL-signing usage" leaf.crt "Certificate Sign" "CRL Sign"
      case "$eku" in
        server) has "$l: server EKU only" leaf.crt "TLS Web Server Authentication"; lacks "$l: no client EKU" leaf.crt "TLS Web Client Authentication" ;;
        client) has "$l: client EKU only" leaf.crt "TLS Web Client Authentication"; lacks "$l: no server EKU" leaf.crt "TLS Web Server Authentication" ;;
        both)   has "$l: both EKUs" leaf.crt "TLS Web Server Authentication" "TLS Web Client Authentication" ;;
      esac
      check "$l: the bundle's second cert is the intermediate" \
        bash -c "diff <(awk '/BEGIN/{n++} n==2' leaf.crt) <(openssl x509 -in $INT_CRT)"
    done
  done
  refused "a $kt CSR for a profile of another key type" pkitool csr "$kt.csr" "$([[ $kt == ed25519 ]] && echo ec-p256 || echo ed25519)"
done

echo "--- CA certificates made by the Rust code"
check "a Rust root and intermediate verify as a chain" bash -c \
  "pkitool ca $ROOT_KEY $P 'Fixture CA' 'Fixture CA Root CA' 1 $((now - 60)) $((now + 31536000)) > r.crt && pkitool ca $INT_KEY $P 'Fixture CA' 'Fixture CA Intermediate CA' 0 $((now - 60)) $((now + 31536000)) r.crt $ROOT_KEY > i.crt && openssl verify -CAfile r.crt i.crt"
has "the Rust root: a CA with path length 1, signs certificates and CRLs" r.crt "CA:TRUE, pathlen:1" "Certificate Sign" "CRL Sign"
has "the Rust intermediate: a CA with path length 0" i.crt "CA:TRUE, pathlen:0" "Certificate Sign"

echo "--- CSRs that must be refused"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -pkeyopt ec_param_enc:named_curve -out k.pem 2>/dev/null
openssl req -new -key k.pem -subj /CN=x -outform DER -out c.der
# flip every bit of one byte inside the signature: always a change (writing a zero left a valid CSR
# in 1 of 256 runs, when that byte already was zero)
cp c.der t.der; pos=$(( $(stat -c %s t.der) - 3 ))
printf "$(printf '\\x%02x' $(( $(od -An -tu1 -j "$pos" -N1 t.der | tr -d ' ') ^ 255 )))" | dd of=t.der bs=1 seek="$pos" conv=notrunc status=none
openssl req -inform DER -in t.der -out tampered.csr 2>/dev/null || { printf -- '-----BEGIN CERTIFICATE REQUEST-----\n%s\n-----END CERTIFICATE REQUEST-----\n' "$(base64 -w64 t.der)" > tampered.csr; }
refused "a CSR whose signature does not verify" pkitool csr tampered.csr ec-p256
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:1024 -out r1024.pem 2>/dev/null
openssl req -new -key r1024.pem -subj /CN=x -out r1024.csr
refused "an RSA-1024 CSR" pkitool csr r1024.csr rsa-2048
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-521 -pkeyopt ec_param_enc:named_curve -out p521.pem 2>/dev/null
openssl req -new -key p521.pem -subj /CN=x -out p521.csr
refused "a P-521 CSR" pkitool csr p521.csr ec-p256
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out r2048.pem 2>/dev/null
openssl req -new -key r2048.pem -subj /CN=x -sigopt rsa_padding_mode:pss -out pss.csr
refused "an RSA-PSS signed CSR" pkitool csr pss.csr rsa-2048
openssl req -new -key r2048.pem -subj /CN=x -out r2048.csr
refused "an RSA-2048 CSR for an rsa-3072 profile" pkitool csr r2048.csr rsa-3072
printf 'garbage\n' > junk.csr
refused "garbage" pkitool csr junk.csr ec-p256

echo "pass=$pass fail=$fail"
(( fail == 0 ))
