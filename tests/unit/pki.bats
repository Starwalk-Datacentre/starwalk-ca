#!/usr/bin/env bats
# ca pki, ca trust and the ca.conf writers

load helpers

setup() { setup_ca_home; seed_nodes outreach-01 app-01; }

@test "core_conf_set replaces or appends one key and keeps the rest" {
  load_libs
  printf '# c\nCA_NAME="x"\nCA_CERT="/a/b"\n' > "$CA_HOME/config/ca.conf"
  core_conf_set CA_CERT /c/d
  core_conf_set CA_INTERMEDIATE_CERT /e/f
  [ "$(cat "$CA_HOME/config/ca.conf")" = $'# c\nCA_NAME="x"\nCA_CERT="/c/d"\nCA_INTERMEDIATE_CERT="/e/f"' ]
  core_conf_unset CA_INTERMEDIATE_CERT
  [ "$(cat "$CA_HOME/config/ca.conf")" = $'# c\nCA_NAME="x"\nCA_CERT="/c/d"' ]
  run core_conf_set NOT_A_KEY x;          [ "$status" -eq 3 ]
  run core_conf_set CA_CERT '/a b;rm';     [ "$status" -eq 3 ]
}

@test "pki status: root signing, then intermediate" {
  make_pki root
  run --separate-stderr "$CA" pki status --json
  [ "$status" -eq 0 ]; [ "$(jq -r .signing <<< "$output")" = root ]; [ "$(jq -r .root_key_online <<< "$output")" = true ]
  make_pki
  run --separate-stderr "$CA" pki status --json
  [ "$(jq -r .signing <<< "$output")" = intermediate ]
  [[ "$(jq -r .intermediate.subject <<< "$output")" == *"Test Intermediate"* ]]
}

@test "pki use-intermediate checks the chain and the key, then switches; --revert goes back" {
  make_pki root
  mkdir -p "$CA_HOME/pki/certs" "$CA_HOME/pki/secrets"
  cp "$PKI/int.crt" "$CA_HOME/pki/certs/intermediate_ca.crt"; cp "$PKI/int.key" "$CA_HOME/pki/secrets/intermediate_ca_key"
  run "$CA" pki use-intermediate --dry-run;  [ "$status" -eq 0 ]; ! grep -q CA_INTERMEDIATE "$CA_HOME/config/ca.conf"
  run "$CA" pki use-intermediate </dev/null; [ "$status" -eq 64 ]                # needs --yes without a terminal
  run "$CA" pki use-intermediate --yes
  [ "$status" -eq 0 ]; [[ "$output" == *"ssl_verify_depth"* && "$output" == *"one intermediate"* ]]
  grep -q "^CA_INTERMEDIATE_CERT=\"$CA_HOME/pki/certs/intermediate_ca.crt\"" "$CA_HOME/config/ca.conf"
  run "$CA" pki use-intermediate --revert;   [ "$status" -eq 0 ]
  ! grep -q CA_INTERMEDIATE "$CA_HOME/config/ca.conf"
  # a cert from another CA is refused
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$PKI/o.key" -out "$PKI/o.crt" -subj "/CN=Other" -days 3 \
    -addext basicConstraints=critical,CA:TRUE >/dev/null 2>&1
  run "$CA" pki use-intermediate --yes --cert "$PKI/o.crt" --key "$PKI/o.key"
  [ "$status" -eq 3 ]; [[ "$output" == *"does not chain"* ]]
}

@test "pki root export: verified copy, never inside the CA dirs, --remove needs the intermediate" {
  make_pki root
  run "$CA" pki root export --output "$BATS_TEST_TMPDIR/offline.enc"
  [ "$status" -eq 0 ]; cmp "$PKI/root_ca_key.enc" "$BATS_TEST_TMPDIR/offline.enc"
  [ "$(stat -c %a "$BATS_TEST_TMPDIR/offline.enc")" = 600 ]
  run "$CA" pki root export --output "$BATS_TEST_TMPDIR/offline.enc";  [ "$status" -eq 3 ]; [[ "$output" == *"already exists"* ]]
  run "$CA" pki root export --output "$CA_HOME/config/x.enc";            [ "$status" -eq 3 ]; [[ "$output" == *"not offline"* ]]
  run "$CA" pki root export --output "$BATS_TEST_TMPDIR/two.enc" --remove --yes
  [ "$status" -eq 3 ]; [[ "$output" == *"still signs"* ]]; [ -f "$PKI/root_ca_key.enc" ]
  make_pki; echo "key" > "$PKI/root_ca_key.enc"
  printf 'CA_KEY_ENC="%s"\n' "$PKI/root_ca_key.enc" >> "$CA_HOME/config/ca.conf"
  run "$CA" pki root export --output "$BATS_TEST_TMPDIR/three.enc" --remove --yes
  [ "$status" -eq 0 ]; [ ! -e "$PKI/root_ca_key.enc" ]; [ -f "$BATS_TEST_TMPDIR/three.enc" ]
  ! grep -q CA_KEY_ENC "$CA_HOME/config/ca.conf"
  run --separate-stderr "$CA" pki status --json
  [ "$(jq -r .root_key_online <<< "$output")" = false ]
}

@test "trust show lists the bundle" {
  make_pki
  run --separate-stderr "$CA" trust show --json
  [ "$status" -eq 0 ]; [ "$(jq -c '.certs | map(.ca)' <<< "$output")" = '[true]' ]
}

@test "trust push reaches agent nodes, reloads their services, and skips legacy nodes" {
  make_pki
  setup_fake_nodes 10.0.0.1 10.0.0.2
  agent_nodes
  jq '.nodes[1] |= del(.agent)' "$CA_HOME/config/nodes.json" > "$BATS_TEST_TMPDIR/r" && mv "$BATS_TEST_TMPDIR/r" "$CA_HOME/config/nodes.json"
  "$CA" cert add c1 --node outreach-01 --service nginx --type server --san c1.test -q
  run "$CA" trust push --all --dry-run
  [ "$status" -eq 0 ]; [[ "$output" == *"outreach-01"* && "$output" == *"No agent on: app-01"* ]]
  run "$CA" trust push --all
  [ "$status" -eq 0 ]; [[ "$output" == *"reloaded with the new trust bundle"* ]]
  cmp "$PKI/root.crt" "$FAKE/nodes/10.0.0.1/etc/certs/root_ca.crt"
  run "$CA" trust push;                        [ "$status" -eq 64 ]
  run "$CA" trust push --node app-01;          [ "$status" -eq 3 ]; [[ "$output" == *"No agent nodes"* ]]
  touch "$FAKE/down.10.0.0.1"
  run "$CA" trust push --node outreach-01;     [ "$status" -eq 2 ]
}
