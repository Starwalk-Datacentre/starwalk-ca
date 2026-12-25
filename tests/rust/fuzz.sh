#!/bin/bash
# tests/rust/fuzz.sh — run every fuzz target (fuzz/), each seeded with real inputs: request
# lines from docs/agent-protocol.md, and certificate chains and CA bundles made here by
# openssl. Fails on the first crash, leak, timeout or failed assertion; libFuzzer leaves
# the input that did it in fuzz/artifacts/<target>/.
#
#   bash tests/rust/fuzz.sh [seconds per target, default 60] [target...]
#
# Needs a nightly toolchain and cargo-fuzz:
#   rustup toolchain install nightly --profile minimal && cargo +nightly install cargo-fuzz --locked

set -uo pipefail
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SECS="${1:-60}"; shift 2>/dev/null
[[ "$SECS" =~ ^[0-9]+$ ]] || { echo "fuzz: seconds must be a number"; exit 2; }
cd "$REPO/fuzz" || exit 2
mapfile -t TARGETS < <(if (( $# )); then printf '%s\n' "$@"; else cargo +nightly fuzz list; fi)
(( ${#TARGETS[@]} )) || { echo "fuzz: no targets (is cargo-fuzz installed?)"; exit 2; }

S="$(mktemp -d)"
trap 'rm -rf "$S"' EXIT

# a root, an intermediate under it, and a leaf under that, for every key type a CA uses
seed_pki() {
  local d="$S/pki" k
  mkdir -p "$d"
  for k in ec rsa ed25519; do
    case "$k" in
      ec) opt=(-newkey ec -pkeyopt ec_paramgen_curve:P-256) ;;
      rsa) opt=(-newkey rsa:2048) ;;
      ed25519) opt=(-newkey ed25519) ;;
    esac
    openssl req -x509 -nodes "${opt[@]}" -keyout "$d/$k-root.key" -out "$d/$k-root.crt" -days 3 \
      -subj "/CN=Fuzz Root $k" -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign 2>/dev/null
    openssl req -new -nodes "${opt[@]}" -keyout "$d/$k-int.key" -out "$d/$k-int.csr" -subj "/CN=Fuzz Int $k" 2>/dev/null
    printf 'basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n' > "$d/ca.ext"
    openssl x509 -req -in "$d/$k-int.csr" -CA "$d/$k-root.crt" -CAkey "$d/$k-root.key" -set_serial 2 -days 3 \
      -extfile "$d/ca.ext" -out "$d/$k-int.crt" 2>/dev/null
    openssl req -new -nodes "${opt[@]}" -keyout "$d/$k-leaf.key" -out "$d/$k-leaf.csr" -subj "/CN=web.test" 2>/dev/null
    printf 'subjectAltName=DNS:web.test,IP:192.0.2.1\nextendedKeyUsage=serverAuth,clientAuth\n' > "$d/leaf.ext"
    openssl x509 -req -in "$d/$k-leaf.csr" -CA "$d/$k-int.crt" -CAkey "$d/$k-int.key" -set_serial 0x1f2e3d -days 3 \
      -extfile "$d/leaf.ext" -out "$d/$k-leaf.crt" 2>/dev/null
    printf '[ca]\ndefault_ca = d\n[d]\ndatabase = %s\ncrlnumber = %s\ndefault_md = %s\n' "$d/index" "$d/number" \
      "$([[ $k == ed25519 ]] && echo null || echo sha256)" > "$d/ca.cnf"
    : > "$d/index"; echo 10 > "$d/number"
    openssl ca -gencrl -config "$d/ca.cnf" -cert "$d/$k-int.crt" -keyfile "$d/$k-int.key" -crldays 3 -out "$d/$k-int.crl" 2>/dev/null
  done
}

seed() {   # <target> <dir>
  local d="$2" k i=0
  mkdir -p "$d"
  case "$1" in
    agent_request)
      for r in "1 hello" "42 csr web ec-p256 web.test" "42 csr wild rsa-2048 *.example.test" "7 stage web" \
               "7 trust" "7 activate web nginx /etc/certs 640 644 0 nginx -t,systemctl reload nginx" \
               "7 rollback web" "7 remove web" "7 inventory web db" "7 config web site.conf" "000000009 self-update"; do
        printf '%s' "$r" > "$d/$i"; i=$((i + 1))
      done ;;
    agent_stage)
      for k in ec rsa ed25519; do
        { cat "$S/pki/$k-leaf.crt" "$S/pki/$k-int.crt"; printf '\0'; cat "$S/pki/$k-root.crt"; } > "$d/$k-chain"
        { cat "$S/pki/$k-leaf.crt"; printf '\0'; cat "$S/pki/$k-int.crt" "$S/pki/$k-root.crt"; } > "$d/$k-bundle"
      done ;;
    agent_trust)
      for k in ec rsa ed25519; do
        cat "$S/pki/$k-root.crt" > "$d/$k-root"
        cat "$S/pki/$k-int.crt" "$S/pki/$k-root.crt" > "$d/$k-int-root"
      done ;;
    agent_crl)
      for k in ec rsa ed25519; do
        { cat "$S/pki/$k-int.crl" "$S/pki/$k-int.crt"; printf '\0'; cat "$S/pki/$k-root.crt"; printf '\0'; cat "$S/pki/$k-int.crl"; } > "$d/$k-again"
        { cat "$S/pki/$k-int.crl"; printf '\0'; cat "$S/pki/$k-int.crt" "$S/pki/$k-root.crt"; } > "$d/$k-first"
      done ;;
    pki_csr)
      for k in ec rsa ed25519; do
        cp "$S/pki/$k-int.csr" "$d/$k-int-der" 2>/dev/null
        cp "$S/pki/$k-leaf.csr" "$d/$k-leaf-der" 2>/dev/null
      done ;;
    pki_sshsig)
      for i in "$REPO"/tests/fixtures/sshsig/{p256,horizon/*}/*.{sig,keys,in}; do
        [[ ! -f "$i" ]] || cp "$i" "$d/$(basename "${i%/*}")-${i##*/}"
      done ;;
    archive_tar)
      local t="$S/archive"; rm -rf "$t"; mkdir -p "$t/a/b"
      echo hello > "$t/a/file.txt"; echo world > "$t/a/b/other.txt"
      tar -C "$t" -czf "$d/small.tar.gz" a
      ( cd "$t" && tar -czf "$d/single-file.tar.gz" a/file.txt ) ;;
  esac
}

seed_pki
cargo +nightly fuzz build >/dev/null 2>&1 || cargo +nightly fuzz build || exit 1
fail=0
for t in "${TARGETS[@]}"; do
  seed "$t" "$S/seeds/$t"
  mkdir -p "corpus/$t"
  if cargo +nightly fuzz run "$t" "corpus/$t" "$S/seeds/$t" -- -max_total_time="$SECS" -max_len=65536 \
       -rss_limit_mb=2048 -timeout=10 -print_final_stats=1 > "$S/$t.log" 2>&1; then
    printf 'fuzz: %-14s clean, %s runs in %ss, coverage %s\n' "$t" \
      "$(sed -n 's/^stat::number_of_executed_units: *//p' "$S/$t.log")" "$SECS" \
      "$(grep -oE 'cov: [0-9]+' "$S/$t.log" | tail -1 | cut -d' ' -f2)"
  else
    echo "fuzz: $t FAILED"; tail -40 "$S/$t.log"; fail=1
  fi
done
exit "$fail"
