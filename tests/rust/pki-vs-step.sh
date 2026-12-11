#!/bin/bash
# tests/rust/pki-vs-step.sh — the Rust PKI (crates/ca-pki) against step and openssl,
# with the keys and certificates of a real 1.2.2 CA, in the golden lab:
#
#   - 1.2.2's root key (openssl enc around step's encrypted PEM) and intermediate key
#     open, and belong to their certificates; a wrong passphrase is refused;
#   - keys 2.0 writes open with exactly the commands 1.2.x uses (rollback stays possible);
#   - for every key type and EKU, a cert signed by the Rust code from a node's CSR has a
#     TBSCertificate byte-identical to the one step signs from the same CSR with the
#     template lib/renew.sh uses (given step's serial and validity), and it verifies;
#   - CA certs made by the Rust code are byte-identical to step's for the same key;
#   - CSRs that must be refused are refused.
#
#   PKITOOL=target/x86_64-unknown-linux-musl/release/examples/pkitool bash tests/rust/pki-vs-step.sh
# Needs the lab up (KEEP_LAB=1 bash tests/golden/capture.sh).

set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
dc() { docker compose -p cagolden -f "$ROOT/tests/lab/docker-compose.yml" "$@"; }
[[ -n "${PKITOOL:-}" ]] || { echo "set PKITOOL to the pkitool binary (cargo build -p ca-pki --example pkitool)" >&2; exit 64; }
[[ -n "$(dc ps -q cp 2>/dev/null)" ]] || { echo "the golden lab is not running" >&2; exit 3; }
docker cp "$PKITOOL" "$(dc ps -q cp)":/usr/local/bin/pkitool

dc exec -T cp bash -s <<'IN_LAB'
set -uo pipefail
W=/root/pkitest; rm -rf "$W"; mkdir -p "$W"; cd "$W" || exit 1
umask 077
P=/root/.capass
ROOT_CRT=/var/lib/ca/pki/certs/root_ca.crt INT_CRT=/var/lib/ca/pki/certs/intermediate_ca.crt
ROOT_KEY=/var/lib/ca/keys/root_ca_key.enc INT_KEY=/var/lib/ca/pki/secrets/intermediate_ca_key
CODE="$(dirname "$(readlink -f "$(command -v ca)")")"
pass=0 fail=0
ok()  { echo "[✓] $*"; pass=$((pass + 1)); }
bad() { echo "[✗] $*"; fail=$((fail + 1)); }
check() { local label="$1"; shift; if "$@" > out.txt 2>&1; then ok "$label"; else bad "$label: $(tail -2 out.txt | tr '\n' ' ')"; fi; }
refused() { local label="$1"; shift; if "$@" > out.txt 2>&1; then bad "$label: accepted"; else ok "$label ($(tail -1 out.txt))"; fi; }
der_of() { openssl x509 -in "$1" -outform DER; }
# the TBSCertificate of a DER certificate: it starts at byte 4 (30 82 hh ll)
tbs() { local b; read -ra b <<< "$(head -c 8 "$1" | od -An -tu1)"; dd if="$1" bs=1 skip=4 count=$((4 + b[6] * 256 + b[7])) status=none; }
epoch() { date -u -d "$(openssl x509 -in "$1" -noout "-$2" | cut -d= -f2)" +%s; }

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

echo "--- leaf certs: Rust and step, from the same CSR"
openssl pkey -in "$INT_KEY" -passin "file:$P" -out int.plain
for kt in ec-p256 ec-p384 ed25519 rsa-2048 rsa-3072; do
  case "$kt" in   # as the node agent makes its key (node/agent/ca-agent, csr)
    ec-p256) gen=(-algorithm EC -pkeyopt ec_paramgen_curve:P-256 -pkeyopt ec_param_enc:named_curve) ;;
    ec-p384) gen=(-algorithm EC -pkeyopt ec_paramgen_curve:P-384 -pkeyopt ec_param_enc:named_curve) ;;
    ed25519) gen=(-algorithm ED25519) ;;
    rsa-*)   gen=(-algorithm RSA -pkeyopt "rsa_keygen_bits:${kt#rsa-}") ;;
  esac
  openssl genpkey "${gen[@]}" -out "$kt.key" 2>/dev/null
  for cn in app_web api.golden.test; do
    openssl req -new -key "$kt.key" -subj "/CN=$cn" -out "$kt.csr"
    for eku in server client both; do
      (source "$CODE/lib/core.sh"; source "$CODE/lib/templates.sh"; source "$CODE/lib/renew.sh"
       _renew_sign_template "{\"cn\":\"$cn\",\"sans\":[\"$cn\",\"172.30.0.12\",\"fd00::12\"]}" "$eku") > leaf.tpl
      step certificate sign "$kt.csr" "$INT_CRT" int.plain --template leaf.tpl --not-after 604800s --bundle > step.crt 2>/dev/null
      serial="$(openssl x509 -in step.crt -noout -serial | cut -d= -f2)"
      pkitool sign "$kt.csr" "$kt" "$INT_CRT" "$INT_KEY" "$P" "$cn" "$eku" "$cn,172.30.0.12,fd00::12" \
        "$(epoch step.crt startdate)" "$(epoch step.crt enddate)" "$serial" > rust.crt
      der_of step.crt > step.der; der_of rust.crt > rust.der
      tbs step.der > step.tbs; tbs rust.der > rust.tbs
      if cmp -s step.tbs rust.tbs; then ok "$kt $eku cn=$cn: TBSCertificate byte-identical to step's"
      else bad "$kt $eku cn=$cn: differs from step's"; diff <(openssl x509 -in step.crt -noout -text) <(openssl x509 -in rust.crt -noout -text) | head -10; fi
      check "$kt $eku cn=$cn: verifies against the root, through the intermediate" \
        openssl verify -CAfile "$ROOT_CRT" -untrusted "$INT_CRT" rust.crt
      check "$kt $eku cn=$cn: the bundle's second cert is the intermediate, as step's" \
        bash -c "diff <(awk '/BEGIN/{n++} n==2' step.crt) <(awk '/BEGIN/{n++} n==2' rust.crt)"
    done
  done
  refused "a $kt CSR for a profile of another key type" pkitool csr "$kt.csr" "$([[ $kt == ed25519 ]] && echo ec-p256 || echo ed25519)"
done
shred -u int.plain 2>/dev/null || rm -f int.plain

echo "--- CA certs: Rust and step, same key"
for c in root intermediate; do
  crt="$ROOT_CRT" key="$ROOT_KEY" cn="Golden CA Root CA" pl=1 issuer=()
  [[ $c == intermediate ]] && crt="$INT_CRT" key="$INT_KEY" cn="Golden CA Intermediate CA" pl=0 issuer=("$ROOT_CRT" "$ROOT_KEY")
  SERIAL="$(openssl x509 -in "$crt" -noout -serial | cut -d= -f2)" pkitool ca "$key" "$P" "Golden CA" "$cn" "$pl" \
    "$(epoch "$crt" startdate)" "$(epoch "$crt" enddate)" "${issuer[@]}" > rust-ca.crt
  der_of "$crt" > step.der; der_of rust-ca.crt > rust.der; tbs step.der > step.tbs; tbs rust.der > rust.tbs
  if cmp -s step.tbs rust.tbs; then ok "$c CA: TBSCertificate byte-identical to step ca init's"
  else bad "$c CA differs"; diff <(openssl x509 -in "$crt" -noout -text) <(openssl x509 -in rust-ca.crt -noout -text) | head -10; fi
done
check "a Rust root and intermediate verify as a chain" bash -c \
  "SERIAL= pkitool ca $ROOT_KEY $P 'Golden CA' 'Golden CA Root CA' 1 1700000000 2100000000 > r.crt && pkitool ca $INT_KEY $P 'Golden CA' 'Golden CA Intermediate CA' 0 1700000000 2100000000 r.crt $ROOT_KEY > i.crt && openssl verify -CAfile r.crt i.crt"

echo "--- CSRs that must be refused"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -pkeyopt ec_param_enc:named_curve -out k.pem 2>/dev/null
openssl req -new -key k.pem -subj /CN=x -outform DER -out c.der
cp c.der t.der; printf '\x00' | dd of=t.der bs=1 seek=$(( $(stat -c %s t.der) - 3 )) conv=notrunc status=none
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

cd /; rm -rf "$W"
echo "pass=$pass fail=$fail"
(( fail == 0 ))
IN_LAB
