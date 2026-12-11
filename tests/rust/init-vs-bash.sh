#!/bin/bash
# tests/rust/init-vs-bash.sh — `ca init` of the Bash ca (1.2.2) and of another ca (the
# Rust one) side by side, each from nothing, on this host. Compared after normalizing
# time, keys and serials: what they print, the exit code, every file they leave (mode,
# owner) and ca.conf. Then the CA the Rust ca made is opened the way 1.2.x opens it
# (openssl enc | openssl pkey, openssl pkey -passin) and checked by 1.2.x's own
# `ca pki use-intermediate`, so a rollback keeps working.
#
#   CA_BIN=<rust ca> bash tests/rust/init-vs-bash.sh
#
# DESTRUCTIVE: deletes /etc/ca, /var/lib/ca and /run/ca. Run it only in the golden
# lab's cp container (or a throwaway machine) with the Bash ca installed.
#
# Deliberate differences, normalized here: 1.2.x said "Creating PKI with step..."
# and kept step-ca's server files (pki/config, pki/db, pki/templates), which nothing
# reads; 2.0 makes the PKI itself.

set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
[[ -n "${CA_BIN:-}" ]] || { echo "set CA_BIN to the ca to compare" >&2; exit 64; }
[[ $EUID -eq 0 ]] || { echo "run as root (in the lab's cp container)" >&2; exit 64; }
command -v ca >/dev/null || { echo "the Bash ca is not installed" >&2; exit 3; }
CODE="$(dirname "$(readlink -f "$(command -v ca)")")"
install -m 0755 "$CA_BIN" "$CODE/ca-under-test"
OTHER="$CODE/ca-under-test"
W="$(mktemp -d)"; trap 'rm -rf "$W"' EXIT
umask 022

pass=0 fail=0
ok()  { echo "[✓] $*"; pass=$((pass + 1)); }
bad() { echo "[✗] $*"; fail=$((fail + 1)); }
wipe() { rm -rf /etc/ca /var/lib/ca /run/ca /root/exp; rm -f /etc/systemd/system/ca-renew.service.d/10-credential.conf; }

printf 'correct horse battery\n' > "$W/pass"; chmod 600 "$W/pass"
printf 'short\n' > "$W/short"
printf 'name = "Answers CA"\n# a comment\ndns = ca.answers.test\npassphrase-file = %s\nno-timer = yes\n' "$W/pass" > "$W/answers"
printf 'name = x\nbogus = 1\n' > "$W/answers-bad"
printf 'name = x\nno-timer = maybe\n' > "$W/answers-yn"

# what a run leaves behind
after() {
  echo "## tree"
  find /etc/ca /var/lib/ca /run/ca \( -path '/var/lib/ca/pki/config*' -o -path '/var/lib/ca/pki/db*' -o -path '/var/lib/ca/pki/templates*' \) -prune -o -printf '%p %m %u:%g %y\n' 2>/dev/null | sort
  echo "## conf"; sed -E 's/(written by ca init) [^ ]+ on [0-9TZ:-]+/\1 <V> on <TS>/' /etc/ca/ca.conf 2>/dev/null
  echo "## registry"; cat /var/lib/ca/registry.json 2>/dev/null
  echo "## state"; cat /var/lib/ca/state.json 2>/dev/null
  echo "## ca-pass"; [[ -f /var/lib/ca/secrets/ca-pass ]] && cmp -s /var/lib/ca/secrets/ca-pass "$W/pass" && echo same-as-given
  echo "## certs"
  for c in root_ca intermediate_ca; do
    f=/var/lib/ca/pki/certs/$c.crt
    [[ -f $f ]] || continue
    openssl x509 -in "$f" -noout -text | sed -E -e '/Serial Number/,+1d' -e '/(Not Before|Not After)/d' \
      -e '/pub:|^ +[0-9A-Fa-f:]+$|Signature Value|Key Identifier|keyid:/d'
    echo "lifetime $(( $(date -d "$(openssl x509 -in "$f" -noout -enddate | cut -d= -f2)" +%s) - $(date -d "$(openssl x509 -in "$f" -noout -startdate | cut -d= -f2)" +%s) ))"
  done
}

norm() {
  sed -E -e 's/\b[0-9a-f]{64}\b/<HEX64>/g' -e 's/ca-[0-9]{8}\.cabackup/ca-<DATE>.cabackup/' \
         -e 's/Creating PKI with step\.\.\./Creating the PKI.../' \
         -e "s/(Plaintext-path root key kept at [^ ]+) \(.*\)/\1 (...)/" \
         -e 's/(^|[ "])(C|O|OU|CN) = /\1\2=/g' -e 's/, (C|O|OU|CN) = /, \1=/g'
}

run() {  # <label> <init arguments...>
  local label="$1"; shift
  local a b
  wipe; a="$(NO_COLOR=1 ca init "$@" 2>&1 < /dev/null; echo "[exit $?]"; after)"
  wipe; b="$(NO_COLOR=1 "$OTHER" init "$@" 2>&1 < /dev/null; echo "[exit $?]"; after)"
  a="$(norm <<< "$a")"; b="$(norm <<< "$b")"
  if [[ "$a" == "$b" ]]; then ok "$label"
  else bad "$label: ca init $*"; diff <(echo "$a") <(echo "$b") | head -40; fi
}

echo "--- side by side"
run plain --name "Golden CA" --dns ca.golden.test --passphrase-file "$W/pass" --yes
run json --name "Golden CA" --dns ca.golden.test --passphrase-file "$W/pass" --yes --json
run quiet --name "Golden CA" --dns ca.golden.test --passphrase-file "$W/pass" --yes -q
run default-dns --name "Golden CA" --passphrase-file "$W/pass" --yes --no-timer
run provisioner --name "Ünïcode Lab" --dns ca.x.test --provisioner pki@x.test --passphrase-file "$W/pass" --yes
run keep-root --name "Golden CA" --dns ca.golden.test --passphrase-file "$W/pass" --keep-plaintext-root --yes
run renew-at --name "Golden CA" --dns ca.golden.test --passphrase-file "$W/pass" --renew-at 48h --yes
run store-file --name "Golden CA" --passphrase-file "$W/pass" --passphrase-store file --yes
run answers --answers "$W/answers" --yes
run answers-flag-wins --answers "$W/answers" --name "Flag CA" --yes
run answers-bad --answers "$W/answers-bad" --yes
run answers-yn --answers "$W/answers-yn" --yes
run answers-missing --answers "$W/nope" --yes
run no-name --passphrase-file "$W/pass" --yes
run bad-name --name 'a$b' --passphrase-file "$W/pass" --yes
run bad-store --name x --passphrase-store tpm --passphrase-file "$W/pass" --yes
run bad-prov --name x --provisioner nobody --passphrase-file "$W/pass" --yes
run bad-dns --name x --dns 'bad host' --passphrase-file "$W/pass" --yes
run short-pass --name x --passphrase-file "$W/short" --yes
run no-passfile --name x --passphrase-file "$W/nope" --yes
run no-terminal --name x --yes
run no-confirm --name x --passphrase-file "$W/pass"
# a CA is there already
wipe; ca init --name "Golden CA" --passphrase-file "$W/pass" --yes >/dev/null 2>&1
a="$(NO_COLOR=1 ca init --name x --passphrase-file "$W/pass" --yes 2>&1; echo "[exit $?]")"
b="$(NO_COLOR=1 "$OTHER" init --name x --passphrase-file "$W/pass" --yes 2>&1; echo "[exit $?]")"
[[ "$a" == "$b" ]] && ok "an existing CA is refused" || bad "an existing CA: $a | $b"
sed -i '/^CA_CERT=/d' /etc/ca/ca.conf
a="$(NO_COLOR=1 ca init --name x --passphrase-file "$W/pass" --yes 2>&1; echo "[exit $?]")"
b="$(NO_COLOR=1 "$OTHER" init --name x --passphrase-file "$W/pass" --yes 2>&1; echo "[exit $?]")"
[[ "$a" == "$b" ]] && ok "an existing PKI is refused" || bad "an existing PKI: $a | $b"

echo "--- the Rust CA, opened the way 1.2.x opens it"
wipe; "$OTHER" init --name "Golden CA" --dns ca.golden.test --passphrase-file "$W/pass" --yes >/dev/null 2>&1
P="$W/pass" R=/var/lib/ca/pki/certs/root_ca.crt I=/var/lib/ca/pki/certs/intermediate_ca.crt
check() { local l="$1"; shift; if "$@" > "$W/out" 2>&1; then ok "$l"; else bad "$l: $(tail -2 "$W/out" | tr '\n' ' ')"; fi; }
check "the chain verifies" openssl verify -CAfile "$R" "$I"
check "root key: openssl enc -d | openssl pkey opens it, and it is the root cert's" bash -c \
  "openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -d -in /var/lib/ca/keys/root_ca_key.enc -pass file:$P -out $W/r.pem && \
   [ \"\$(openssl pkey -in $W/r.pem -passin file:$P -pubout)\" = \"\$(openssl x509 -in $R -noout -pubkey)\" ]"
check "intermediate key: openssl pkey -passin opens it, and it is the intermediate's" bash -c \
  "[ \"\$(openssl pkey -in /var/lib/ca/pki/secrets/intermediate_ca_key -passin file:$P -pubout)\" = \"\$(openssl x509 -in $I -noout -pubkey)\" ]"
check "keys are PKCS#8 PBES2 (PBKDF2-SHA256, AES-256-CBC), not step's MD5 PEM" bash -c \
  "openssl asn1parse -in /var/lib/ca/pki/secrets/intermediate_ca_key | grep -q hmacWithSHA256 && ! grep -q Proc-Type /var/lib/ca/pki/secrets/intermediate_ca_key"
check "1.2.x's ca pki status reads it" ca pki status
check "1.2.x's ca pki use-intermediate accepts its intermediate and key" ca pki use-intermediate --yes
check "step signs a leaf with the Rust intermediate" bash -c \
  "openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out $W/l.key 2>/dev/null && \
   openssl req -new -key $W/l.key -subj /CN=leaf -out $W/l.csr && \
   openssl pkey -in /var/lib/ca/pki/secrets/intermediate_ca_key -passin file:$P -out $W/i.plain && \
   step certificate sign $W/l.csr $I $W/i.plain --not-after 24h > $W/l.crt 2>/dev/null && \
   openssl verify -CAfile $R -untrusted $I $W/l.crt; rc=\$?; rm -f $W/i.plain; exit \$rc"
check "the root key from 'ca pki root export' (Rust) opens with 1.2.x's commands" bash -c \
  "mkdir -p /root/exp && $OTHER pki root export --output /root/exp/k.enc >/dev/null && \
   openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -d -in /root/exp/k.enc -pass file:$P | openssl pkey -passin file:$P -noout"
wipe
echo "pass=$pass fail=$fail"
(( fail == 0 ))
