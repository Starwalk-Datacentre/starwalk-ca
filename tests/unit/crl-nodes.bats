#!/usr/bin/env bats
# The certificate revocation list on the nodes: sent with a renewal and with a trust push, to nodes whose
# agent takes one, and what ca doctor says of it. The list itself is tests/unit/crl.bats, and what a node
# refuses is tests/unit/agent.bats.

load helpers

setup() {
  setup_ca_home
  seed_nodes outreach-01 app-01
  make_pki
  setup_fake_nodes 10.0.0.1 10.0.0.2
  setup_fake_curl
  agent_nodes
  "$CA" route add web --domain web.test --outreach outreach-01 --app app-01 --app-ip 10.0.0.2 -q
  "$CA" renew --all -q
  CRL="$CA_HOME/crl/ca.crl"
  CERT="$FAKE/nodes/10.0.0.2/etc/certs/app_web.crt"
}

# revoke_app: replace app_web, keeping the certificate that was revoked as old.crt
revoke_app() { cp "$CERT" "$BATS_TEST_TMPDIR/old.crt"; "$CA" cert revoke app_web --yes -q; }
shownr() { "$CA" crl show --json 2>/dev/null | jq -r "$1"; }
later() { echo $(( $(date +%s) + $1 * 86400 )); }
serial_of() { openssl x509 -in "$1" -noout -serial | cut -d= -f2; }

N1() { echo "$FAKE/nodes/10.0.0.1/etc/certs/ca.crl"; }
N2() { echo "$FAKE/nodes/10.0.0.2/etc/certs/ca.crl"; }
node_check() { "$CA" doctor --json 2>/dev/null | jq -r --arg id "$1.crl" '[.checks[] | select(.id == $id) | "\(.status) \(.message)"] | first // "absent"'; }

@test "the renewal that a revocation runs brings the list to that node; the others get it with theirs" {
  [ ! -e "$(N2)" ]
  revoke_app
  cmp "$CRL" "$(N2)"                                               # only the list: no certificate in the file
  [ "$(stat -c %a "$(N2)")" = 644 ]
  serial="$(serial_of "$BATS_TEST_TMPDIR/old.crt")"
  [[ "$(openssl crl -in "$(N2)" -noout -text)" == *"Serial Number: $serial"* ]]
  [ ! -e "$(N1)" ]
  [[ "$(node_check outreach-01)" == "info outreach-01 has no revocation list yet"* ]]
  [[ "$(node_check app-01)" == "ok "* ]]
  run "$CA" renew --all; [ "$status" -eq 0 ]
  [[ "$output" == *"[staged]  the revocation list, number $(shownr .number) -> outreach-01"* ]]
  [[ "$output" != *"-> app-01"*"the revocation list"*"-> app-01"* ]]
  cmp "$CRL" "$(N1)"
  # nothing new: nothing is sent
  run "$CA" renew --all; [ "$status" -eq 0 ]; [[ "$output" != *"the revocation list"* ]]
}

@test "trust push brings the list to every node now, and doctor says who has an older one" {
  revoke_app; "$CA" renew --all -q
  "$CA" crl build -q
  [[ "$(node_check app-01)" == "info app-01 has an older revocation list"* ]]
  run "$CA" trust push --all
  [ "$status" -eq 0 ]; [[ "$output" == *"[staged] the revocation list, number $(shownr .number)"* && "$output" == *"[install] ok  trust bundle, revocation list"* ]]
  cmp "$CRL" "$(N1)"; cmp "$CRL" "$(N2)"
  [[ "$(node_check app-01)" == "ok "* ]]
}

@test "a node that does not take the list keeps the one it has and is renewed all the same" {
  revoke_app
  crt="$(serial_of "$CERT")"
  # the node has a list of this CA with a higher number: ours is older, as after a restore from a backup
  openssl_crl "$(N2)" "$PKI/int.crt" "$PKI/int.key" 7FFFFFFFFFFFFF -crldays 14 -passin "file:$PKI/pass"
  high="$(cat "$(N2)")"
  run "$CA" renew --cert app_web; echo "$output"
  [ "$status" -eq 0 ]; [[ "$output" == *"app-01: the revocation list was not taken, the renewal goes on"*"newer revocation list"* ]]
  [ "$(cat "$(N2)")" = "$high" ]; [ "$(serial_of "$CERT")" != "$crt" ]
}

@test "a node whose agent does not take a list is left alone, and doctor says so" {
  # an agent from before the list: it neither lists the capability nor knows the request
  for ip in 10.0.0.1 10.0.0.2; do
    lib="$FAKE/nodes/$ip/usr/local/lib/ca-agent"
    mv "$lib/ca-agent" "$lib/ca-agent.real"
    cat > "$lib/ca-agent" <<AGENT
#!/bin/bash
case "\$1" in *" crl") echo "ERR unknown verb 'crl'"; exit 64 ;; esac
"$lib/ca-agent.real" "\$@" | sed '/^AGENT|caps|/s/,crl//'; exit "\${PIPESTATUS[0]}"
AGENT
    chmod +x "$lib/ca-agent"
  done
  run "$CA" cert revoke app_web --yes; [ "$status" -eq 0 ]
  [[ "$output" != *"unknown verb"* && "$output" != *"not taken"* ]]
  [ -s "$CRL" ]; [ ! -e "$(N2)" ]
  [[ "$(node_check app-01)" == "info app-01: its agent does not take the revocation list"* ]]
  run "$CA" trust push --all; [ "$status" -eq 0 ]; [[ "$output" != *"revocation list"* ]]
}

@test "doctor warns when the list on a node is about to end, and when it has" {
  revoke_app
  export CA_TEST_NOW="$(later 12)"; "$CA" crl build -q             # the CA's own list is fresh, the node's is not
  [[ "$(node_check app-01)" == "warn app-01: its revocation list ends on "* ]]
  export CA_TEST_NOW="$(later 15)"; "$CA" crl build -q
  [[ "$(node_check app-01)" == "warn app-01: its revocation list ended on "*"refuses every client" ]]
  echo junk > "$(N2)"
  [[ "$(node_check app-01)" == "warn app-01: its revocation list cannot be read" ]]
}
