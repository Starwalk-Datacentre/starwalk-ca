#!/usr/bin/env bats
# ca node set: a node moved to a new address or ssh port.
# Real agent behind a fake ssh; ssh-keyscan answers with a per-host key from $FAKE/hostkeys.

load helpers

setup() {
  setup_ca_home
  seed_nodes outreach-01 app-01
  make_pki
  setup_fake_nodes 10.0.0.1 10.0.0.2 10.0.0.9
  agent_nodes
  "$CA" route add web --domain web.test --outreach outreach-01 --app app-01 --app-ip 10.0.0.2 -q
  mkdir -p "$FAKE/hostkeys"
  cat > "$FAKE/bin/ssh-keyscan" <<'STUB'
#!/bin/bash
host="${*: -1}"
f="$FAKE/hostkeys/$host.pub"
[[ -f "$f" ]] || exit 0
echo "$host $(cut -d' ' -f1,2 "$f")"
STUB
  chmod +x "$FAKE/bin/ssh-keyscan"
  hostkey a; hostkey b
  KH="$CA_HOME/config/known_hosts"; rm -f "$KH"
  pin 10.0.0.1 a; pin 10.0.0.2 b
}

hostkey() { ssh-keygen -q -t ed25519 -N "" -f "$FAKE/hostkeys/$1" -C ""; }
serve() { cp "$FAKE/hostkeys/$2.pub" "$FAKE/hostkeys/$1.pub"; }     # serve <ip> <key>: that host presents key <key>
pin() { serve "$1" "$2"; echo "$1 $(cut -d' ' -f1,2 "$FAKE/hostkeys/$2.pub")" >> "$KH"; }
fp() { ssh-keygen -lf "$FAKE/hostkeys/$1.pub" | awk '{print $2}'; }

@test "node set: same host key at the new address → pin, route app address and registry follow" {
  serve 10.0.0.9 b
  run --separate-stderr "$CA" node set app-01 --ip 10.0.0.9 --yes
  [ "$status" -eq 0 ]
  [[ "$output" == *"10.0.0.2:22  →  10.0.0.9:22"* ]]
  [[ "$output" == *"routes whose app address moves with it: web"* ]]
  [[ "$output" == *"certs naming the old address"*"app_web"* ]]
  [[ "$output" == *"ca renew --cert app_web"* ]]
  [[ "$output" == *"agent answers at the new address"* ]]
  [ "$(registry -r '.nodes[] | select(.name == "app-01") | .ip')" = 10.0.0.9 ]
  [ "$(registry -r '.routes[0] | (.app_members // [{ip: .app_ip}])[0].ip')" = 10.0.0.9 ]
  [ "$(registry -r '.nodes[] | select(.name == "app-01") | .host_key_fp')" = "$(fp b)" ]
  grep -q '^10.0.0.9 ssh-ed25519 ' "$KH"
  ! grep -q '^10.0.0.2 ' "$KH"                        # nothing else used the old address
  grep -q '^10.0.0.1 ' "$KH"                          # the other node's pin is untouched
  # the cert now names the new address, and renewal reaches the node there
  "$CA" cert show app_web --json | jq -e '.sans | index("10.0.0.9") != null and index("10.0.0.2") == null' >/dev/null
  "$CA" renew --cert app_web -q
  [ -s "$FAKE/nodes/10.0.0.9/etc/certs/app_web.crt" ]
  "$CA" audit --json | jq -e 'map(select(.verb == "node set")) | length == 1' >/dev/null
}

@test "node set: a different host key is refused unless --host-key-fp names it" {
  hostkey c; serve 10.0.0.9 c
  run --separate-stderr "$CA" node set app-01 --ip 10.0.0.9 --yes
  [ "$status" -eq 3 ]
  [[ "$stderr" == *"different host key than the one pinned"* ]]
  [[ "$stderr" == *"$(fp c)"* ]]
  [ "$(registry -r '.nodes[] | select(.name == "app-01") | .ip')" = 10.0.0.2 ]
  ! grep -q '^10.0.0.9 ' "$KH"
  run --separate-stderr "$CA" node set app-01 --ip 10.0.0.9 --host-key-fp SHA256:wrong --yes
  [ "$status" -eq 3 ]; [[ "$stderr" == *"matches none of them"* ]]
  run "$CA" node set app-01 --ip 10.0.0.9 --host-key-fp "$(fp c)" --yes
  [ "$status" -eq 0 ]; [[ "$output" == *"NEW, matches --host-key-fp"* ]]
  [ "$(ssh-keygen -F 10.0.0.9 -f "$KH" -l | awk '!/^#/ {print $3}')" = "$(fp c)" ]
}

@test "node set: dry run, no-op, usage, port-only and unreachable addresses" {
  serve 10.0.0.9 b
  before="$(registry -S .)"
  run "$CA" node set app-01 --ip 10.0.0.9 --dry-run
  [ "$status" -eq 0 ]; [[ "$output" == *"[dry-run] nothing changed"* ]]
  [ "$(registry -S .)" = "$before" ]; ! grep -q '^10.0.0.9 ' "$KH"
  run --separate-stderr "$CA" node set app-01 --ip 10.0.0.9 --dry-run --json
  echo "$output" | jq -e '.host_key == "same" and .routes == ["web"] and .to.ip == "10.0.0.9"' >/dev/null
  run "$CA" node set app-01 --ip 10.0.0.2 --yes
  [ "$status" -eq 0 ]; [[ "$output" == *"already at 10.0.0.2:22"* ]]
  run "$CA" node set app-01 --yes
  [ "$status" -eq 64 ]
  run "$CA" node set nope --ip 10.0.0.9 --yes
  [ "$status" -eq 3 ]
  run --separate-stderr "$CA" node set app-01 --ip 10.0.0.77 --yes
  [ "$status" -eq 3 ]; [[ "$stderr" == *"No SSH host key from 10.0.0.77:22"* ]]
  # a new ssh port on the same address: routes and certs stay, the pin moves to [ip]:port
  run "$CA" node set app-01 --ssh-port 2222 --yes
  [ "$status" -eq 0 ]
  [[ "$output" != *"routes whose app address"* && "$output" != *"reissue"* ]]
  [ "$(registry -r '.nodes[] | select(.name == "app-01") | .ssh_port')" = 2222 ]
  grep -q '^\[10.0.0.2\]:2222 ssh-ed25519 ' "$KH"
}

@test "node set: two nodes on one host — the old pin stays until the last one moves; clashes are refused" {
  # both nodes on 10.0.0.1 (one box), like outreach + app on a lab machine
  jq '(.nodes[] | select(.name == "app-01") | .ip) = "10.0.0.1"' "$CA_HOME/config/nodes.json" > "$BATS_TEST_TMPDIR/r" \
    && mv "$BATS_TEST_TMPDIR/r" "$CA_HOME/config/nodes.json"
  serve 10.0.0.9 a
  "$CA" node set outreach-01 --ip 10.0.0.9 --yes -q
  grep -q '^10.0.0.1 ' "$KH"                          # app-01 still uses it
  "$CA" node set app-01 --ip 10.0.0.9 --yes -q
  ! grep -q '^10.0.0.1 ' "$KH"
  [ "$(grep -c '^10.0.0.9 ' "$KH")" -eq 1 ]           # one pin line, not one per node
  # moving onto an address another node holds with a different key
  serve 10.0.0.2 b; pin 10.0.0.2 b
  hostkey c; serve 10.0.0.2 c
  run --separate-stderr "$CA" node set app-01 --ip 10.0.0.2 --host-key-fp "$(fp c)" --yes
  [ "$status" -eq 0 ]                                 # nothing enrolled there now: the stale pin is replaced
  [ "$(ssh-keygen -F 10.0.0.2 -f "$KH" -l | awk '!/^#/ {print $3}')" = "$(fp c)" ]
  hostkey d; serve 10.0.0.2 d                         # re-keyed while app-01's pin says c
  run --separate-stderr "$CA" node set outreach-01 --ip 10.0.0.2 --host-key-fp "$(fp d)" --yes
  [ "$status" -eq 3 ]; [[ "$stderr" == *"app-01 is enrolled at 10.0.0.2:22 with a different pinned host key"* ]]
}
