#!/bin/bash
# tests/rust/agent-vs-bash.sh — the Rust node agent side by side with the 1.2.x Bash
# agent (node/agent): every request below runs against each, under a relocated root
# (CA_AGENT_TEST_ROOT), and the transcripts — exit code, stdout, stderr and the files
# left behind — must be identical once the parts that differ by nature (fresh keys,
# CSRs, times) are normalized. Also runs both root helpers (ca-agent-priv).
#
#   CA_AGENT_RUST=<dir with ca-agent, ca-agent-priv> bash tests/rust/agent-vs-bash.sh
#
# Needs bash and openssl (to make the test CA and sign the agents' CSRs). Changes
# nothing outside its own temporary directory, except the "system" part: with
# CA_AGENT_SYSTEM=1, run as root on a host without /etc/ca-agent, it also checks the
# root helpers' refusal of untrusted templates against the real paths, then removes
# what it made.

set -uo pipefail
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
RUST="${CA_AGENT_RUST:?CA_AGENT_RUST=<dir with the Rust ca-agent and ca-agent-priv>}"
RUST="$(cd "$RUST" && pwd)"
W="$(mktemp -d)"
trap 'rm -rf -- "$W"' EXIT
unset SSH_CONNECTION SSH_ORIGINAL_COMMAND SUDO_USER

# ── a test CA (shared, so both transcripts see the same trust bundle) ──
mkca() {   # <dir> <cn> [<issuer dir>] — a CA (an intermediate when an issuer is given)
  mkdir -p "$1"
  if [[ -z "${3:-}" ]]; then
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$1/ca.key" -out "$1/ca.crt" \
      -subj "/CN=$2" -days 3 -addext basicConstraints=critical,CA:TRUE -addext keyUsage=keyCertSign >/dev/null 2>&1
  else
    openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$1/ca.key" -out "$1/ca.csr" \
      -subj "/CN=$2" >/dev/null 2>&1
    printf 'basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=keyCertSign\n' > "$1/ext"
    openssl x509 -req -in "$1/ca.csr" -CA "$3/ca.crt" -CAkey "$3/ca.key" -set_serial 77 -days 3 \
      -extfile "$1/ext" -out "$1/ca.crt" >/dev/null 2>&1
  fi
}
mkca "$W/ca" "Test Root"
mkca "$W/sub" "Test Sub" "$W/ca"
mkca "$W/evil" "Evil Root"
for _ in $(seq 17); do cat "$W/ca/ca.crt"; done > "$W/seventeen.pem"
cat "$W/ca/ca.crt" "$W/evil/ca.crt" > "$W/two-roots.pem"
printf -- '-----BEGIN CERTIFICATE-----\nnot base64 at all\n-----END CERTIFICATE-----\n' > "$W/garbage.pem"
cat "$W/ca/ca.crt" "$W/garbage.pem" > "$W/ca-and-garbage.pem"
: > "$W/empty"

# ── one node per agent ──
setup_node() {   # <root> <agent dir> <files...>
  local R="$1" lib="$1/usr/local/lib/ca-agent"
  mkdir -p "$lib/templates/services" "$R/etc/ca-agent/services" "$R/var/lib/ca-agent" "$R/etc/certs" "$R/srv/inc"
  cp "$REPO/lib/remote/activate.sh" "$lib/"
  cp "$2"/ca-agent "$2"/ca-agent-priv "$lib/"
  cp "$REPO"/templates/services/*.conf "$lib/templates/services/"
  echo 9.9.9 > "$lib/VERSION"
  printf 'cert_dir = /etc/certs\nallow_self_update = no\n' > "$R/etc/ca-agent/agent.conf"
  touch "$R/valid"
  local s="$R/etc/ca-agent/services"
  printf 'validate = test -e %s/valid\nreload = true\nhealth = true\nformat = separate\n' "$R" > "$s/fake.conf"
  printf 'validate = test -e %s/valid\nreload = true\nformat = combined\nkey_mode = 0640\ncert_mode = 644\nowner = root\ngroup = root\n' "$R" > "$s/combo.conf"
  printf 'reload = false\n' > "$s/badreload.conf"
  printf 'reload = true\nhealth = false\n' > "$s/sick.conf"
  printf 'reload = true\nhealth = no-such-health-cmd\n' > "$s/nohealth.conf"
  printf 'validate = no-such-validator --check\nreload = true\n' > "$s/novalidator.conf"
  printf 'validate =\nreload = true\n' > "$s/emptyvalidate.conf"
  printf 'reload = true\nformat = weird\n' > "$s/badformat.conf"
  printf 'reload = true\nkey_mode = 0999\n' > "$s/badmode.conf"
  printf 'reload = systemctl reload x; id\n' > "$s/unsafe.conf"
  printf 'validate = test -e %s/valid\nreload = true\ninclude_dir = /srv/inc\nhealth = true\n' "$R" > "$s/web.conf"
  printf 'reload = true\ninclude_dir = /srv/../etc\n' > "$s/dotdot.conf"
  printf 'reload = true\nowner = Bad\n' > "$s/badowner.conf"
  printf 'validate = true\nreload = false\ninclude_dir = /srv/inc\n' > "$s/increload.conf"
  printf 'validate = true\nreload = true\nhealth = false\ninclude_dir = /srv/inc\n' > "$s/incsick.conf"
  printf 'validate = no-such-validator\nreload = true\ninclude_dir = /srv/inc\n' > "$s/incnoval.conf"
}
B="$W/bash" R="$W/rust"
setup_node "$B" "$REPO/node/agent"
setup_node "$R" "$RUST"

# ── transcript helpers (AG, ROOT and PRIV are set per agent) ──
norm() {
  sed -E -e 's/^(AGENT\|time\|)[0-9]+$/\1<now>/' -e 's/^(TIME\|)[0-9]+$/\1<now>/' \
         -e 's/^(CERT\|[^|]*\|)-?[0-9]+\|[^|]*\|/\1<hours>|<not-after>|/' \
         -e "s#$ROOT#<root>#g" -e 's/line [0-9]+: //' \
         -e 's#^(STEP\|health\|fail\|)<root>/usr/local/lib/ca-agent/activate.sh: #\1#'
  # (bash names its script before "command not found"; 2.0 has no activate.sh to name)
}

# csr_summary <text> — what a CSR in a reply says, instead of its random bytes
csr_summary() {
  local f="$W/x.csr"
  sed -n '/BEGIN CERTIFICATE REQUEST/,/END CERTIFICATE REQUEST/p' <<< "$1" > "$f"
  [[ -s "$f" ]] || return 0
  printf '<CSR %s; %s; %s>\n' \
    "$(openssl req -in "$f" -noout -subject 2>&1 | sed 's/ = /=/g')" \
    "$(openssl req -in "$f" -noout -verify 2>&1 | grep -io 'verify ok\|verify failure' | tr '[:upper:]' '[:lower:]')" \
    "$(openssl req -in "$f" -noout -text 2>/dev/null | grep -oE 'Public-Key: \([0-9]+ bit\)|ED25519 Public-Key|NIST CURVE: P-[0-9]+' | paste -sd' ' -)"
}

t() {   # <label> <stdin file or -> <request words...>
  local label="$1" in="$2" out rc
  shift 2
  [[ "$in" == - ]] && in=/dev/null
  out="$(env ${ENVX:-} "$AG" "$@" < "$in" 2> "$W/err")"; rc=$?
  {
    echo "== $label [exit $rc]"
    csr_summary "$out"
    sed '/BEGIN CERTIFICATE REQUEST/,/END CERTIFICATE REQUEST/d' <<< "$out"
    [[ -s "$W/err" ]] && { echo "-- stderr"; cat "$W/err"; }
  } | norm
}

p() {   # <label> <args...> — the root helper
  local label="$1" out rc
  shift
  out="$("$PRIV" "$@" < /dev/null 2>&1)"; rc=$?
  printf '== priv %s [exit %s]\n%s\n' "$label" "$rc" "$out" | norm
}

state() {   # the files the node holds, with modes; what certs and keys they are
  echo "-- state"
  local f
  while IFS= read -r f; do
    case "$f" in
      */usr/local/lib/*) continue ;;
      # 1.2.x copies stdin to these before checking it, and leaves them when the
      # check fails; 2.0 checks the payload in memory and leaves nothing
      */var/lib/ca-agent/staging/*.crt|*/var/lib/ca-agent/staging/config-*) continue ;;
    esac
    local rel="${f#"$ROOT"}" mode
    mode="$(stat -c %a "$f")"
    case "$f" in
      *.crt*|*.pem*)
        echo "$rel $mode $(openssl x509 -in "$f" -noout -subject -issuer -serial 2>/dev/null | sed 's/ = /=/g' | paste -sd' ' -)$(grep -c 'BEGIN CERT' "$f") cert(s)$(grep -q 'PRIVATE KEY' "$f" && echo ' +key')" ;;
      *.key*)
        echo "$rel $mode $(openssl pkey -in "$f" -noout -text_pub 2>/dev/null | head -1)" ;;
      *) echo "$rel $mode $(sed "s#$ROOT#<root>#g" "$f" | sha256sum | cut -c1-12)" ;;
    esac
  done < <(find "$ROOT" -type f | LC_ALL=C sort)
}

issue() {   # <id> <cn> <key type> [<signing CA dir>] — csr from the agent, signed, into $W/<id>.crt
  local ca="${4:-$W/ca}"
  "$AG" "9 csr $1 $3 $2" | sed -n '/BEGIN CERTIFICATE REQUEST/,/END CERTIFICATE REQUEST/p' > "$W/$1.csr"
  openssl x509 -req -in "$W/$1.csr" -CA "$ca/ca.crt" -CAkey "$ca/ca.key" -set_serial "${SERIAL:-4660}" \
    -days 1 -out "$W/$1.crt" >/dev/null 2>&1
}

scenario() {
  # ── requests ──
  t hello - "1 hello"
  t hello-no-epoch - "hello"
  t semicolon - "1 hello; id"
  t subshell - '1 csr $(id) x y'
  t pipe - "1 hello | id"
  t empty -
  t epoch-only - "1"
  t epoch-10-digits - "1234567890 hello"
  t epoch-negative - "-1 hello"
  t unknown-verb - "1 shell"
  t many-spaces - "1    hello   "
  ENVX="SSH_CONNECTION=1.2.3.4" t ssh-no-command - "1 hello"
  ENVX="SSH_CONNECTION=1.2.3.4 SSH_ORIGINAL_COMMAND=1;id" t ssh-bad-command -

  # ── epoch fencing ──
  t raise - "5 hello"
  t fenced - "4 hello"
  t fenced-csr - "4 csr a ec-p256 a"
  t leading-zeros - "007 hello"
  t same - "7 version"
  echo "garbage" > "$ROOT/var/lib/ca-agent/epoch"
  t garbage-epoch - "1 hello"
  echo "0009" > "$ROOT/var/lib/ca-agent/epoch"
  t padded-seen - "8 hello"
  t padded-seen-equal - "9 hello"

  # ── csr ──
  for kt in ec-p256 ec-p384 ed25519 rsa-2048; do t "csr-$kt" - "9 csr k-$kt $kt k.test"; done
  t csr-wildcard - "9 csr wild ec-p256 *.example.test"
  t csr-traversal - "9 csr ../../etc/passwd ec-p256 x"
  t csr-root-ca - "9 csr root_ca ec-p256 x"
  t csr-dotdot - "9 csr a..b ec-p256 x"
  t csr-no-cn - "9 csr web ec-p256"
  t csr-bad-cn - "9 csr web ec-p256 -bad"
  t csr-dsa - "9 csr web dsa-1024 web.test"
  t csr-rsa-1024 - "9 csr web rsa-1024 web.test"
  t csr-long-id - "9 csr $(printf 'a%.0s' $(seq 129)) ec-p256 x"
  state

  # ── trust and stage ──
  issue web web.test ec-p256
  t stage-no-trust "$W/web.crt" "9 stage web"
  t trust-empty "$W/empty" "9 trust"
  t trust-leaf "$W/web.crt" "9 trust"
  t trust-seventeen "$W/seventeen.pem" "9 trust"
  t trust-garbage "$W/garbage.pem" "9 trust"
  t trust-ok "$W/ca/ca.crt" "9 trust"
  t stage-no-key "$W/web.crt" "9 stage nokey"
  t stage-empty "$W/empty" "9 stage web"
  t stage-garbage "$W/garbage.pem" "9 stage web"
  issue other other.test ec-p256
  t stage-other-key "$W/other.crt" "9 stage web"
  issue evil evil.test ec-p256 "$W/evil"
  t stage-other-ca "$W/evil.crt" "9 stage evil"
  issue sub sub.test ec-p384 "$W/sub"
  t stage-sub-alone "$W/sub.crt" "9 stage sub"
  cat "$W/sub.crt" "$W/sub/ca.crt" > "$W/sub-chain.pem"
  t stage-sub-with-chain "$W/sub-chain.pem" "9 stage sub"
  t stage-ok "$W/web.crt" "9 stage web"
  t stage-again "$W/web.crt" "9 stage web"
  for kt in ed25519 rsa-2048; do
    issue "s-$kt" s.test "$kt"; t "stage-$kt" "$W/s-$kt.crt" "9 stage s-$kt"
  done
  state

  # ── activate / rollback ──
  t activate-ok - "9 activate fake generic web"
  first="$(sha256sum < "$ROOT/etc/certs/web.crt")"
  SERIAL=4661 issue web web.test ec-p256; t stage-2 "$W/web.crt" "9 stage web"
  rm "$ROOT/valid"
  t activate-validate-fails - "9 activate fake generic web"
  [[ "$(sha256sum < "$ROOT/etc/certs/web.crt")" == "$first" ]] && echo "(old cert kept)"
  touch "$ROOT/valid"
  SERIAL=4662 issue web web.test ec-p256; t stage-3 "$W/web.crt" "9 stage web"
  t activate-2 - "9 activate fake generic web"
  t rollback - "9 rollback fake generic web"
  t rollback-forward - "9 rollback fake generic web"
  t rollback-none - "9 rollback fake generic nothere"
  t rollback-no-ids - "9 rollback fake generic"
  t activate-not-staged - "9 activate fake generic nothere"
  t activate-no-ids-nothing-staged - "9 activate fake generic"
  t activate-bad-id - "9 activate fake generic ok bad..id"
  t activate-bad-name - "9 activate fa..ke generic web"
  t activate-no-template - "9 activate nosuch nosuch web"
  t activate-shipped-no-reload - "9 activate myapp generic web"
  t activate-bad-format - "9 activate badformat x web"
  t activate-bad-mode - "9 activate badmode x web"
  t activate-unsafe-reload - "9 activate unsafe x web"
  state
  SERIAL=4663 issue c c.test ec-p256; t stage-c "$W/c.crt" "9 stage c"
  t activate-combined - "9 activate combo x c"
  SERIAL=4664 issue c c.test ec-p256; t stage-c2 "$W/c.crt" "9 stage c"
  t activate-reload-fails - "9 activate badreload x c"
  SERIAL=4670 issue c c.test ec-p256; t stage-c4 "$W/c.crt" "9 stage c"
  t activate-health-fails - "9 activate sick x c"
  SERIAL=4671 issue c c.test ec-p256; t stage-c5 "$W/c.crt" "9 stage c"
  t activate-health-missing - "9 activate nohealth x c"
  SERIAL=4672 issue c c.test ec-p256; t stage-c6 "$W/c.crt" "9 stage c"
  t activate-validator-missing - "9 activate novalidator x c"
  t rollback-combined - "9 rollback combo x c"
  SERIAL=4665 issue c c.test ec-p256; t stage-c3 "$W/c.crt" "9 stage c"
  t activate-empty-validate - "9 activate emptyvalidate x c"
  state
  # a new trust bundle on its own, then one whose validate fails
  t trust-two "$W/two-roots.pem" "9 trust"
  t activate-trust-only - "9 activate fake generic"
  cat "$W/ca/ca.crt" "$W/sub/ca.crt" > "$W/bundle2.pem"
  t trust-bundle2 "$W/bundle2.pem" "9 trust"
  rm "$ROOT/valid"
  t activate-trust-validate-fails - "9 activate fake generic"
  touch "$ROOT/valid"
  state

  # ── inventory / remove ──
  t inventory - "9 inventory"
  t inventory-services - "9 inventory nosuchsvc bad..x"
  t remove - "9 remove web"
  t remove-bad - "9 remove ../x"
  t remove-root-ca - "9 remove root_ca"
  t inventory-after - "9 inventory"

  # ── config ──
  printf 'server { listen 443; }\n' > "$W/site.conf"
  printf 'server { listen 8443; }\n' > "$W/site2.conf"
  printf 'bad\001byte\n' > "$W/ctrl.conf"
  printf 'crlf\r\n' > "$W/crlf.conf"
  t config-disabled "$W/site.conf" "9 config web web site.conf"
  printf 'cert_dir = /etc/certs\nallow_config = yes\n' > "$ROOT/etc/ca-agent/agent.conf"
  t config-new "$W/site.conf" "9 config web web site.conf"
  t config-unchanged "$W/site.conf" "9 config web web site.conf"
  t config-replaced "$W/site2.conf" "9 config web web site.conf"
  rm "$ROOT/valid"
  t config-validate-fails "$W/site.conf" "9 config web web site.conf"
  touch "$ROOT/valid"
  t config-ctrl "$W/ctrl.conf" "9 config web web ctrl.conf"
  t config-crlf "$W/crlf.conf" "9 config web web crlf.conf"
  t config-empty "$W/empty" "9 config web web e.conf"
  t config-bad-name "$W/site.conf" "9 config web web site.txt"
  t config-dotdot-name "$W/site.conf" "9 config web web a..b.conf"
  t config-no-template "$W/site.conf" "9 config nosuch nosuch site.conf"
  t config-no-include-dir "$W/site.conf" "9 config fake fake site.conf"
  t config-dotdot-dir "$W/site.conf" "9 config dotdot dotdot site.conf"
  t config-reload-fails "$W/site.conf" "9 config increload increload new.conf"
  t config-health-fails "$W/site.conf" "9 config incsick incsick new2.conf"
  t config-validator-missing "$W/site.conf" "9 config incnoval incnoval new3.conf"
  state

  # ── self-update ──
  t self-update-disabled "$W/site.conf" "9 self-update"

  # ── the root helper directly ──
  p usage
  p usage-bad-verb shell
  p validate-bad-name validate 'a b' x
  p validate-no-template validate nosuch nosuch
  p validate fake generic
  p validate-run validate fake generic
  p validate-empty validate emptyvalidate x
  p validate-missing-key validate sick x
  p validate-not-installed validate novalidator x
  p reload-unsafe reload unsafe x
  p reload-false reload badreload x
  p own-no-owner own fake generic web
  p own-bad-owner own badowner x web
  p own-bad-id own combo x ../x
  p own-ok own combo x c
  p config-install-bad-staged config-install web web z.conf /etc/passwd
  p config-install-traversal config-install web web z.conf "$ROOT/var/lib/ca-agent/staging/../../../../etc/passwd"
  p config-restore config-restore web web site.conf
  p self-update-disabled self-update /nonexistent
  printf 'cert_dir = /etc/certs\nallow_self_update = yes\n' > "$ROOT/etc/ca-agent/agent.conf"
  p config-disabled config-install web web site.conf x
  p self-update-no-bundle self-update /nonexistent
  printf 'echo "bundle ran with $*"\n' > "$ROOT/var/lib/ca-agent/staging/b.sh"
  p self-update-runs self-update "$ROOT/var/lib/ca-agent/staging/b.sh"
  state
}

run_for() {   # <root> — the whole scenario against that node's agent
  ROOT="$1" AG="$1/usr/local/lib/ca-agent/ca-agent" PRIV="$1/usr/local/lib/ca-agent/ca-agent-priv"
  export CA_AGENT_TEST_ROOT="$1"
  scenario
}

run_for "$B" > "$W/bash.txt"
run_for "$R" > "$W/rust.txt"

# ── the root helpers against the real paths: untrusted templates are refused ──
system_part() {   # <priv>
  local s=/etc/ca-agent/services f
  for f in group-writable world-writable not-root symlink good; do
    printf 'validate = true\nreload = true\n' > "$s/catest-$f.conf"
  done
  chmod 664 "$s/catest-group-writable.conf"; chmod 646 "$s/catest-world-writable.conf"
  chown 1:1 "$s/catest-not-root.conf"
  rm "$s/catest-symlink.conf"; ln -s "$s/catest-good.conf" "$s/catest-symlink.conf"
  for f in group-writable world-writable not-root symlink good; do
    printf '== system %s [exit ' "$f"
    out="$(SUDO_USER=tester "$1" validate "catest-$f" none 2>&1)"; echo "$?]"; echo "$out"
  done
}
if [[ "${CA_AGENT_SYSTEM:-}" == 1 ]]; then
  if [[ "$(id -u)" == 0 && ! -e /etc/ca-agent ]]; then
    mkdir -p /etc/ca-agent/services
    system_part "$REPO/node/agent/ca-agent-priv" >> "$W/bash.txt"
    system_part "$RUST/ca-agent-priv" >> "$W/rust.txt"
    rm -rf /etc/ca-agent
  else
    echo "(system part skipped: needs root and no /etc/ca-agent)"
  fi
fi

# deliberate difference: 2.0 refuses a trust bundle holding a block that is not a
# certificate (1.2.x stages it, and every later `stage` on that node then fails)
got=""
for who in bash rust; do
  root="$W/$who"; export CA_AGENT_TEST_ROOT="$root"
  got+="$who: $("$root/usr/local/lib/ca-agent/ca-agent" "9 trust" < "$W/ca-and-garbage.pem"; echo "[exit $?]")"$'\n'
done
want=$'bash: OK\n[exit 0]\nrust: ERR the bundle holds something that is not a certificate\n[exit 1]\n'
if [[ "$got" != "$want" ]]; then
  echo "trust with a garbage block: unexpected:"; echo "$got"; exit 1
fi

# key files: what the Rust agent writes is byte for byte what openssl writes back for the
# same key (nginx, haproxy and postgres load them through openssl), with the ASN.1 shape
# of a key from `openssl genpkey` of that type
shape() { openssl asn1parse -in "$1" | sed -E 's/^ *[0-9]+:d=([0-9]+) +hl= *[0-9]+ l= *[0-9]+ /\1 /; s/:[0-9A-F]{8,}$/:HEX/'; }
export CA_AGENT_TEST_ROOT="$W/rust"
for kt in ec-p256 ec-p384 ed25519 rsa-2048 rsa-3072 rsa-4096; do
  "$W/rust/usr/local/lib/ca-agent/ca-agent" "9 csr kf-$kt $kt kf.test" > /dev/null || { echo "key format: csr $kt failed"; exit 1; }
  k="$W/rust/var/lib/ca-agent/staging/kf-$kt.key"
  openssl pkey -in "$k" -out "$W/kf.pem" || { echo "key format: openssl can not read the $kt key"; exit 1; }
  cmp -s "$k" "$W/kf.pem" || { echo "key format: openssl re-encodes the $kt key differently"; exit 1; }
  case "$kt" in
    ec-*) openssl genpkey -algorithm EC -pkeyopt "ec_paramgen_curve:P-${kt#ec-p}" -pkeyopt ec_param_enc:named_curve -out "$W/ref.pem" ;;
    ed25519) openssl genpkey -algorithm ED25519 -out "$W/ref.pem" ;;
    rsa-*) openssl genpkey -algorithm RSA -pkeyopt "rsa_keygen_bits:${kt#rsa-}" -out "$W/ref.pem" 2>/dev/null ;;
  esac
  [[ "$(shape "$k")" == "$(shape "$W/ref.pem")" ]] || { echo "key format: the $kt key is not shaped like openssl's"; diff <(shape "$k") <(shape "$W/ref.pem"); exit 1; }
  [[ "$(stat -c %a "$k")" == 600 ]] || { echo "key format: the $kt key is not 0600"; exit 1; }
done

pass=$(grep -c '^== ' "$W/bash.txt")
if diff -u "$W/bash.txt" "$W/rust.txt" > "$W/diff"; then
  echo "agent-vs-bash: $pass requests, transcripts identical; key files match openssl for 6 key types"
  [[ -n "${KEEP:-}" ]] && cp "$W/bash.txt" "$KEEP"
  exit 0
fi
cat "$W/diff"
echo "agent-vs-bash: transcripts differ ($(grep -c '^[-+]== ' "$W/diff") of $pass requests)"
exit 1
