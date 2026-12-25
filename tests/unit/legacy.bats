#!/usr/bin/env bats
# Legacy (pre-agent) nodes in the renewal engine: the key is made on the control plane,
# cert and key go over scp, activate.sh runs over ssh with `bash -s`. The fake ssh and
# scp run here, against a local "remote" cert directory.

load helpers

setup() {
  setup_ca_home
  seed_nodes legacy-01 agent-01
  make_pki
  setup_fake_nodes 10.0.0.1 10.0.0.2
  legacy_nodes 10.0.0.1
  jq '.nodes |= map(if .name == "agent-01" then . + {agent: "9.9.9"} else . end)' "$CA_HOME/config/nodes.json" > "$BATS_TEST_TMPDIR/r"
  mv "$BATS_TEST_TMPDIR/r" "$CA_HOME/config/nodes.json"
  RDIR="$BATS_TEST_TMPDIR/remote"; mkdir -p "$RDIR"
  sed -i "s#^REMOTE_CERT_DIR=.*#REMOTE_CERT_DIR=\"$RDIR\"#" "$CA_HOME/config/ca.conf"
  "$CA" service add app --node legacy-01 --template generic --reload true -q
  "$CA" cert add app.test --node legacy-01 --service app --type server -q
}

@test "a legacy node: key made here, cert and key by scp, one activation" {
  run "$CA" renew --all --parallel 1
  [ "$status" -eq 0 ]; [[ "$output" == *"1 renewed, 0 failed"* ]]
  [[ "$output" == *"legacy node: key made here — run 'ca node upgrade legacy-01'"* ]]
  [[ "$output" == *"[install] ok"* && "$output" == *"[reload] ok  true"* ]]
  [ "$(stat -c %a "$RDIR/app.test.key")" = 600 ]; [ "$(stat -c %a "$RDIR/app.test.crt")" = 644 ]
  [ -f "$RDIR/root_ca.crt" ]
  openssl verify -CAfile "$PKI/root.crt" -untrusted "$RDIR/app.test.crt" "$RDIR/app.test.crt" >/dev/null
  [ "$(openssl x509 -in "$RDIR/app.test.crt" -noout -pubkey)" = "$(openssl pkey -in "$RDIR/app.test.key" -pubout)" ]
  [ "$(stat -c %a "$CA_HOME/issued/app.test.key")" = 600 ]
  [ "$(state -c '.certs["app.test"] | [.signed_by, .node, .service, .failures, .last_error]')" = '["intermediate","legacy-01","app",0,null]' ]
  # nothing left staged
  [ -z "$(find "$RDIR" -name '*.tmp')" ]
}

@test "agent and legacy nodes renew in one run" {
  "$CA" cert add web.test --node agent-01 --service nginx --type server -q
  run "$CA" renew --all
  [ "$status" -eq 0 ]; [[ "$output" == *"2 renewed, 0 failed"* ]]
  [ -f "$RDIR/app.test.crt" ]; [ -f "$FAKE/nodes/10.0.0.2/etc/certs/web.test.crt" ]
  [ ! -e "$CA_HOME/issued/web.test.key" ]
}

@test "a failing reload restores the previous certs and is recorded" {
  "$CA" renew --all -q
  cp "$RDIR/app.test.crt" "$BATS_TEST_TMPDIR/before.crt"
  "$CA" service set app --node legacy-01 --reload false -q
  run "$CA" renew --all
  [ "$status" -eq 2 ]; [[ "$output" == *"reload failed (previous certs restored)"* ]]
  cmp "$RDIR/app.test.crt" "$BATS_TEST_TMPDIR/before.crt"
  [ "$(state -c '.certs["app.test"] | [.failures, (.last_error | test("reload failed")), .failed_step]')" = '[1,true,"reload"]' ]
}

@test "a legacy service without a reload command fails before anything is issued" {
  jq '.nodes[0].services |= map(if .name == "app" then del(.reload) else . end)' "$CA_HOME/config/nodes.json" > "$BATS_TEST_TMPDIR/r"
  mv "$BATS_TEST_TMPDIR/r" "$CA_HOME/config/nodes.json"
  run "$CA" renew --all
  [ "$status" -eq 2 ]
  [[ "$output" == *"has no reload command — set one: ca service set app --node legacy-01 --reload '<cmd>'"* ]]
  [ ! -e "$RDIR/app.test.crt" ]
}

@test "an unreachable legacy node fails its certs with ssh's message" {
  touch "$FAKE/down.10.0.0.1"
  run "$CA" renew --all
  [ "$status" -eq 2 ]
  [[ "$output" == *"legacy-01: unreachable: ssh: connect to host 10.0.0.1 port 22: Connection refused"* ]]
  [ "$(state -c '.nodes["legacy-01"].reachable')" = false ]
  [ "$(state -r '.certs["app.test"].last_error')" = "legacy-01: unreachable: ssh: connect to host 10.0.0.1 port 22: Connection refused" ]
}
