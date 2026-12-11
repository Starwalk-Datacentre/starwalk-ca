#!/bin/bash
# tests/rust/agent-system.sh — the node agent installed for real, Bash (1.2.x) and Rust
# side by side: root-owned code in /usr/local/lib/ca-agent, a 'cert' user, the one sudo
# rule for ca-agent-priv, root-owned service templates (and two that must be refused),
# and each request run the way sshd runs the forced command: as the cert user, with
# SSH_CONNECTION set and the request in SSH_ORIGINAL_COMMAND. The transcripts (replies,
# exit codes, and the files left behind with their modes and owners) must be identical.
#
#   CA_AGENT_RUST=<dir with ca-agent, ca-agent-priv> bash tests/rust/agent-system.sh
#
# DESTRUCTIVE: run as root on a throwaway host (a lab container, a CI runner) that has
# no agent: it refuses to start if /usr/local/lib/ca-agent, /etc/ca-agent,
# /var/lib/ca-agent, /etc/certs or /etc/sudoers.d/ca-agent exist, and removes all of
# them (and the cert user, if it made it) when done.

set -uo pipefail
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
RUST="$(cd "${CA_AGENT_RUST:?CA_AGENT_RUST=<dir with the Rust ca-agent and ca-agent-priv>}" && pwd)"
LIB=/usr/local/lib/ca-agent ETC=/etc/ca-agent STATE=/var/lib/ca-agent CERTS=/etc/certs
SUDOERS=/etc/sudoers.d/ca-agent T=/run/ca-agent-test

[[ "$(id -u)" == 0 ]] || { echo "agent-system: run as root (on a throwaway host)"; exit 2; }
for p in "$LIB" "$ETC" "$STATE" "$CERTS" "$SUDOERS"; do
  [[ -e "$p" ]] && { echo "agent-system: $p exists — refusing to touch this host"; exit 2; }
done
for c in sudo visudo openssl useradd; do
  command -v "$c" >/dev/null || { echo "agent-system: needs $c"; exit 2; }
done
id daemon >/dev/null 2>&1 || { echo "agent-system: needs a 'daemon' user"; exit 2; }

W="$(mktemp -d)"
chmod 755 "$W"
made_user=false
if ! id cert >/dev/null 2>&1; then useradd -m -s /bin/bash cert; made_user=true; fi
cleanup() {
  rm -rf -- "$LIB" "$LIB.prev" "$ETC" "$STATE" "$CERTS" "$SUDOERS" "$T" "$W"
  [[ "$made_user" == true ]] && userdel -r cert 2>/dev/null
  return 0
}
trap cleanup EXIT

# a test CA
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$W/ca.key" -out "$W/ca.crt" \
  -subj "/CN=System Test Root" -days 3 -addext basicConstraints=critical,CA:TRUE -addext keyUsage=keyCertSign >/dev/null 2>&1
printf 'server { listen 443; }\n' > "$W/site.conf"

install_agent() {   # <dir with ca-agent, ca-agent-priv> — the layout install-agent.sh makes
  rm -rf -- "$LIB" "$ETC" "$STATE" "$CERTS" "$T"
  install -d -o root -g root -m 0755 "$LIB" "$LIB/templates" "$LIB/templates/services"
  install -o root -g root -m 0755 "$1/ca-agent" "$1/ca-agent-priv" "$LIB/"
  install -o root -g root -m 0644 "$REPO/lib/remote/activate.sh" "$LIB/"
  echo "9.9.9" > "$LIB/VERSION"; chmod 644 "$LIB/VERSION"
  install -o root -g root -m 0644 "$REPO"/templates/services/*.conf "$LIB/templates/services/"
  install -d -o root -g root -m 0755 "$ETC" "$ETC/services"
  printf 'cert_dir = /etc/certs\nallow_self_update = no\nallow_config = yes\n' > "$ETC/agent.conf"
  chmod 0644 "$ETC/agent.conf"
  install -d -o root -g root -m 0755 "$CERTS"; chown cert "$CERTS"
  install -d -o cert -g "$(id -gn cert)" -m 0700 "$STATE"
  printf 'cert ALL=(root) NOPASSWD: %s\n' "$LIB/ca-agent-priv" > "$W/sudoers"
  visudo -cf "$W/sudoers" >/dev/null && install -o root -g root -m 0440 "$W/sudoers" "$SUDOERS"
  mkdir -p "$T"; touch "$T/valid"
  local s="$ETC/services"
  printf 'validate = test -e %s/valid\nreload = true\nhealth = true\nformat = combined\nkey_mode = 0640\nowner = daemon\ngroup = daemon\ninclude_dir = %s/inc\n' "$T" "$T" > "$s/demo.conf"
  printf 'validate = true\nreload = true\n' > "$s/loose.conf"
  printf 'validate = true\nreload = true\n' > "$s/theirs.conf"
  chmod 644 "$s/demo.conf"; chmod 666 "$s/loose.conf"; chmod 644 "$s/theirs.conf"; chown cert "$s/theirs.conf"
}

norm() {
  sed -E -e 's/^(AGENT\|time\|)[0-9]+$/\1<now>/' -e 's/^(TIME\|)[0-9]+$/\1<now>/' \
         -e 's/^(CERT\|[^|]*\|)-?[0-9]+\|[^|]*\|/\1<hours>|<not-after>|/' -e 's/line [0-9]+: //' \
         -e 's#^(STEP\|health\|fail\|)/usr/local/lib/ca-agent/activate.sh: #\1#'
}

req() {   # <label> <stdin file or -> <request> [env...] — as sshd runs the forced command
  local label="$1" in="$2" r="$3" out rc
  shift 3
  [[ "$in" == - ]] && in=/dev/null
  out="$(cd / && sudo -u cert env -i PATH=/usr/bin:/bin SSH_CONNECTION="10.9.9.9 50000 10.9.9.1 22" \
          SSH_ORIGINAL_COMMAND="$r" "$@" "$LIB/ca-agent" < "$in" 2> "$W/err")"; rc=$?
  {
    echo "== $label [exit $rc]"
    if grep -q 'BEGIN CERTIFICATE REQUEST' <<< "$out"; then
      sed -n '/BEGIN CERTIFICATE REQUEST/,/END CERTIFICATE REQUEST/p' <<< "$out" > "$W/last.csr"
      echo "<CSR $(openssl req -in "$W/last.csr" -noout -verify -subject 2>&1 | grep -v '^Certificate request self-signature' | sed 's/ = /=/g' | paste -sd' ' -)>"
    fi
    sed '/BEGIN CERTIFICATE REQUEST/,/END CERTIFICATE REQUEST/d' <<< "$out"
    [[ -s "$W/err" ]] && { echo "-- stderr"; cat "$W/err"; }
  } | norm
}

sign() {   # <id> <serial> — the CSR from the last reply, signed by the test CA, into $W/<id>.crt
  openssl x509 -req -in "$W/last.csr" -CA "$W/ca.crt" -CAkey "$W/ca.key" -set_serial "$2" -days 1 \
    -out "$W/$1.crt" >/dev/null 2>&1
}

state() {
  echo "-- state"
  find "$CERTS" "$STATE" "$T" -type f -print0 2>/dev/null | LC_ALL=C sort -z \
    | xargs -0 -r stat -c '%n %a %U:%G' | sed "s#^$T#<t>#"
}

scenario() {
  req hello - "1 hello"
  req test-root-ignored - "1 hello" CA_AGENT_TEST_ROOT=/nonexistent
  req csr - "1 csr web ec-p256 web.test"; sign web 4096
  req trust "$W/ca.crt" "1 trust"
  req stage "$W/web.crt" "1 stage web"
  req activate - "1 activate demo demo web"
  state
  req csr-2 - "1 csr web ec-p256 web.test"; sign web 4097
  req stage-2 "$W/web.crt" "1 stage web"
  rm "$T/valid"
  req activate-validate-fails - "1 activate demo demo web"
  touch "$T/valid"
  req csr-2b - "1 csr web ec-p256 web.test"; sign web 4100
  req stage-2b "$W/web.crt" "1 stage web"
  req activate-2 - "1 activate demo demo web"
  req rollback - "1 rollback demo demo web"
  state
  req csr-3 - "1 csr web ec-p256 web.test"; sign web 4098
  req stage-3 "$W/web.crt" "1 stage web"
  req activate-loose-template - "1 activate loose loose web"
  req csr-4 - "1 csr web ec-p256 web.test"; sign web 4099
  req stage-4 "$W/web.crt" "1 stage web"
  req activate-cert-owned-template - "1 activate theirs theirs web"
  req config - "1 config demo demo site.conf"
  req config-new "$W/site.conf" "1 config demo demo site.conf"
  req config-unchanged "$W/site.conf" "1 config demo demo site.conf"
  req config-loose-template "$W/site.conf" "1 config loose loose x.conf"
  req inventory - "1 inventory demo"
  req raise - "7 hello"
  req fenced - "6 inventory"
  req self-update-disabled "$W/site.conf" "7 self-update"
  req remove - "7 remove web"
  state
  echo "-- epoch $(stat -c '%a %U' "$STATE/epoch") $(cat "$STATE/epoch")"
}

install_agent "$REPO/node/agent"; scenario > "$W/bash.txt"
install_agent "$RUST";             scenario > "$W/rust.txt"

n=$(grep -c '^== ' "$W/bash.txt")
if diff -u "$W/bash.txt" "$W/rust.txt"; then
  echo "agent-system: $n requests through sshd's forced-command path and sudo, transcripts identical"
  [[ -n "${KEEP:-}" ]] && cp "$W/rust.txt" "$KEEP"
  exit 0
fi
echo "agent-system: transcripts differ"
exit 1
