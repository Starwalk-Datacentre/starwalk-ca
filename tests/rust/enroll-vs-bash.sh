#!/bin/bash
# tests/rust/enroll-vs-bash.sh — `ca node add` by the Bash ca (1.2.x) and by the Rust ca
# side by side, for real: node/install.sh opens the enrollment window on this host, each
# ca enrolls it (host key pinning, the password login, distro detection, the agent bundle
# installed through sudo, the hello over the new key on the node's regular sshd, closing
# the window, the registry entry). What each prints, its exit code and the registry entry
# must be identical once the random user name, keys, dates and agent versions are taken
# out: for a plain run, --json, --quiet with --host-key-fp, dry runs, a wrong password and
# a wrong --host-key-fp.
# Then, with the Rust ca and the 2.0 agent it installed: a cert issued and activated on
# the node (checked with openssl), node pin, node upgrade (same release, self-update off,
# then a real self-update to a new release) and node set to a new address.
#
#   CA_BIN=<Rust ca built with the node agent inside> bash tests/rust/enroll-vs-bash.sh
#
# DESTRUCTIVE: run as root on a throwaway host (a lab container, a CI runner). It refuses
# to start if an agent, /etc/certs, a 'cert' user or ports 2222/2022 are there, runs an
# sshd of its own on 127.0.0.1-2:2022 (the node's "regular" sshd) and removes what it
# made when done.

set -uo pipefail
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
RUST="${CA_BIN:?CA_BIN=<the Rust ca, built with CA_AGENT_EMBED>}"
BASH_CA="$REPO/ca"
PORT=2022

[[ "$(id -u)" == 0 ]] || { echo "enroll-vs-bash: run as root (on a throwaway host)"; exit 2; }
for p in /usr/local/lib/ca-agent /etc/ca-agent /var/lib/ca-agent /etc/certs /etc/sudoers.d/ca-agent /run/ca-bootstrap; do
  [[ -e "$p" ]] && { echo "enroll-vs-bash: $p exists — refusing to touch this host"; exit 2; }
done
id cert >/dev/null 2>&1 && { echo "enroll-vs-bash: a 'cert' user exists — refusing"; exit 2; }
for pt in 2222 "$PORT"; do
  (exec 3<>"/dev/tcp/127.0.0.1/$pt") 2>/dev/null && { echo "enroll-vs-bash: port $pt is in use"; exit 2; }
done
for c in sudo visudo openssl useradd sshpass ssh ssh-keyscan setfacl jq; do
  command -v "$c" >/dev/null || { echo "enroll-vs-bash: needs $c"; exit 2; }
done
ls /etc/ssh/ssh_host_*_key >/dev/null 2>&1 || ssh-keygen -A >/dev/null

W="$(mktemp -d)"
chmod 755 "$W"
cleanup() {
  [[ -s "$W/sshd.pid" ]] && kill "$(cat "$W/sshd.pid")" 2>/dev/null
  [[ -f /run/ca-bootstrap/cleanup.sh ]] && bash /run/ca-bootstrap/cleanup.sh >/dev/null 2>&1
  local u
  for u in $(awk -F: '/^bootstrap-[0-9a-f]{8}:/{print $1}' /etc/passwd); do userdel -r "$u" 2>/dev/null; done
  id cert >/dev/null 2>&1 && userdel -r cert 2>/dev/null
  rm -rf -- /usr/local/lib/ca-agent /usr/local/lib/ca-agent.prev /etc/ca-agent /var/lib/ca-agent /etc/certs \
    /etc/sudoers.d/ca-agent /etc/sudoers.d/bootstrap-window /run/ca-bootstrap "$W"
  return 0
}
trap cleanup EXIT

# the node's regular sshd: the host's own keys (the window's sshd presents them too)
mkdir -p /run/sshd
{
  printf 'Port %s\nListenAddress 127.0.0.1\nListenAddress 127.0.0.2\nPidFile %s\n' "$PORT" "$W/sshd.pid"
  printf 'PasswordAuthentication no\nKbdInteractiveAuthentication no\nPubkeyAuthentication yes\nUsePAM yes\n'
  printf 'PermitRootLogin no\nAllowUsers cert\nStrictModes no\n'
  for k in /etc/ssh/ssh_host_*_key; do echo "HostKey $k"; done
} > "$W/sshd_config"
SSHD="$(command -v sshd || echo /usr/sbin/sshd)"
"$SSHD" -t -f "$W/sshd_config" || { echo "enroll-vs-bash: sshd config does not validate"; exit 1; }
"$SSHD" -f "$W/sshd_config"
for _ in 1 2 3 4 5 6 7 8 9 10; do (exec 3<>"/dev/tcp/127.0.0.1/$PORT") 2>/dev/null && break; sleep 0.3; done

pass=0 fail=0
check() {   # <what> <command...>
  if "${@:2}"; then pass=$((pass + 1)); else fail=$((fail + 1)); echo "FAIL  $1"; fi
}
FP="$(ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub | awk '{print $2}')"

# enroll <impl> <ca> <case> [flags...] — a fresh window, a fresh control plane, then node add
enroll() {
  local impl="$1" ca="$2" case="$3"; shift 3
  local out user pw
  out="$(bash "$REPO/node/install.sh" 2>&1)" || { echo "$out"; return 1; }
  user="$(grep -o 'bootstrap-[0-9a-f]\{8\}' <<< "$out" | head -1)"
  pw="$(sed -n "s/.*printf '%s\\\\n' '\([^']*\)' > \/root\/bootstrap.pass.*/\1/p" <<< "$out")"
  [[ -n "$user" && -n "$pw" ]] || { echo "enroll-vs-bash: could not parse installer output"; echo "$out"; return 1; }
  [[ -n "${WRONG_PASS:-}" ]] && pw="$WRONG_PASS"
  (umask 077; printf '%s\n' "$pw" > "$W/bootstrap.pass")
  export CA_HOME="$W/home-$impl"
  rm -rf "$CA_HOME"; mkdir -p "$CA_HOME/config" "$CA_HOME/keys"
  echo '{"schema":2,"nodes":[],"routes":[],"certs":[]}' > "$CA_HOME/config/nodes.json"
  local t="$W/$case.$impl"
  "$ca" node add web-01 --ip 127.0.0.1 --port 2222 --user "$user" --pass-file "$W/bootstrap.pass" \
    --ssh-port "$PORT" "$@" > "$t.out" 2> "$t.err" < /dev/null
  echo "exit $?" >> "$t.out"
  jq -S '.nodes[0] // {} | if .agent then .agent = "<agent>" else . end
         | if .enrolled_at then .enrolled_at = "<t>" else . end | if .key then .key |= sub(".*/"; "") else . end' \
    "$CA_HOME/config/nodes.json" >> "$t.out"
  ls "$CA_HOME/keys" >> "$t.out"
  sed -i -e "s/$user/<buser>/g" -e 's/SHA256:[A-Za-z0-9+\/]*/<fp>/g' -e 's/[0-9-]*T[0-9:]*Z/<t>/g' \
    -e 's/[0-9][0-9.]*\(-[a-z0-9.]*\)\?+[0-9a-f]\{8\}/<agent>/g' -e "s#$CA_HOME#<home>#g" "$t.out" "$t.err"
}

side_by_side() {   # <case> [flags...]
  local case="$1"; shift
  enroll bash "$BASH_CA" "$case" "$@" || { fail=$((fail + 1)); echo "FAIL  $case: Bash enrollment did not run"; return; }
  enroll rust "$RUST" "$case" "$@" || { fail=$((fail + 1)); echo "FAIL  $case: Rust enrollment did not run"; return; }
  check "$case: stdout, exit code, registry entry" diff "$W/$case.bash.out" "$W/$case.rust.out"
  check "$case: stderr" diff "$W/$case.bash.err" "$W/$case.rust.err"
}

side_by_side plain --yes
side_by_side json --yes --json
side_by_side quiet -q --host-key-fp "$FP"
side_by_side dry-run --dry-run
side_by_side dry-run-json --dry-run --json
WRONG_PASS=not-the-password side_by_side wrong-password --yes
side_by_side wrong-fp --host-key-fp SHA256:AAAAnotthekeyAAAA

# ── the Rust ca and the 2.0 agent, for real ─────────────────────────────────
enroll rust "$RUST" final --yes
CA="$RUST"
export CA_HOME="$W/home-rust"
check "enrolled" grep -qx 'exit 0' "$W/final.rust.out"
check "the window is closed" bash -c '! (exec 3<>/dev/tcp/127.0.0.1/2222) 2>/dev/null'
check "a native agent on the node" bash -c '[[ "$(head -c 4 /usr/local/lib/ca-agent/ca-agent)" == $'"'"'\x7fELF'"'"' ]]'
# the window's cleanup stops its sshd first and removes the account a moment later (userdel -r
# is not instant on a busy runner), so wait for it rather than look once
check "the bootstrap account is gone" bash -c 'for _ in $(seq 1 20); do grep -q "^bootstrap-" /etc/passwd || exit 0; sleep 0.5; done; exit 1'
check "the CA key is the agent's forced command" grep -q '^command="/usr/local/lib/ca-agent/ca-agent",restrict ssh-ed25519 ' /home/cert/.ssh/authorized_keys
check "OpenSSH reads the generated key" bash -c "ssh-keygen -y -f '$CA_HOME/keys/web-01_ed25519' | cmp -s - <(cut -d' ' -f1,2,3 '$CA_HOME/keys/web-01_ed25519.pub')"

(umask 077; head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$W/capass")
printf 'name = "Enroll Test CA"\ndns = ca.enroll.test\npassphrase-file = %s\n' "$W/capass" > "$W/init.answers"
check "ca init" bash -c "'$CA' init --answers '$W/init.answers' --yes >/dev/null 2>&1"
printf 'description = test\nreload = /bin/true\nformat = separate\nkey_mode = 0600\ncert_mode = 0644\n' \
  > /etc/ca-agent/services/generic.conf
"$CA" service add generic --node web-01 --reload true -q
"$CA" cert add app.test --node web-01 --service generic --type server --cn app.test --san 127.0.0.1 -q
check "renew issues and activates on the node" "$CA" renew --due -q
check "the cert chains to the CA" bash -c 'openssl verify -CAfile /etc/certs/root_ca.crt -untrusted /etc/certs/app.test.crt /etc/certs/app.test.crt >/dev/null'
check "the key on the node matches the cert" bash -c 'cmp -s <(openssl x509 -in /etc/certs/app.test.crt -noout -pubkey) <(openssl pkey -in /etc/certs/app.test.key -pubout)'

check "node pin: already pinned" bash -c "'$CA' node pin web-01 | grep -q 'already pinned'"
check "node pin --reset with the fingerprint" "$CA" node pin web-01 --reset --host-key-fp "$FP" --yes -q
check "node upgrade: already at this release" bash -c "'$CA' node upgrade web-01 --yes | grep -q 'already at'"
mkdir -p "$CA_HOME/config/templates/services"
printf 'description = ours\nreload = /bin/true\n' > "$CA_HOME/config/templates/services/ours.conf"
check "node upgrade: refused while self-update is off" bash -c "'$CA' node upgrade web-01 --yes 2>&1 | grep -q 'self-update is disabled'"
sed -i 's/^allow_self_update.*/allow_self_update = yes/' /etc/ca-agent/agent.conf
check "node upgrade: self-update to the new release" "$CA" node upgrade web-01 --yes -q
check "the node runs the new release" bash -c "[[ \"\$(cat /usr/local/lib/ca-agent/VERSION)\" == \"\$(jq -r '.nodes[0].agent' '$CA_HOME/config/nodes.json')\" ]]"
check "the override travelled with it" test -f /usr/local/lib/ca-agent/templates/services/ours.conf
check "node set: to 127.0.0.2, the same host key" "$CA" node set web-01 --ip 127.0.0.2 --yes -q
check "the registry follows" bash -c "[[ \"\$(jq -r '.nodes[0].ip' '$CA_HOME/config/nodes.json')\" == 127.0.0.2 ]]"
check "renew at the new address" "$CA" renew --cert app.test -q

echo "== enroll-vs-bash: $pass passed, $fail failed =="
if (( fail )); then
  for f in "$W"/*.bash.out; do
    c="$(basename "$f" .bash.out)"
    diff -u "$W/$c.bash.out" "$W/$c.rust.out" | head -30
    diff -u "$W/$c.bash.err" "$W/$c.rust.err" | head -30
  done
fi
(( fail == 0 ))
