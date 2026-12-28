#!/usr/bin/env bats
# ca pki, ca trust and the ca.conf writers

load helpers

setup() { setup_ca_home; seed_nodes outreach-01 app-01; }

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

@test "pki use-intermediate refuses a key without a passphrase, and the command it prints encrypts it" {
  make_pki root
  mkdir -p "$CA_HOME/pki/secrets"; cp "$CA_HOME/config/ca.conf" "$BATS_TEST_TMPDIR/before"
  local form cmd new="$CA_HOME/pki/secrets/plain.key.enc"
  for form in pkey ec; do   # PRIVATE KEY, and EC PRIVATE KEY
    openssl "$form" -in "$PKI/int.key" -passin "file:$PKI/pass" -out "$PKI/plain.key" 2>/dev/null
    ! grep -q ENCRYPTED "$PKI/plain.key"
    run "$CA" pki use-intermediate --yes --cert "$PKI/int.crt" --key "$PKI/plain.key"; echo "$output"
    [ "$status" -eq 3 ]; [[ "$output" == *"has no passphrase"* ]]
    run "$CA" pki use-intermediate --dry-run --cert "$PKI/int.crt" --key "$PKI/plain.key"; [ "$status" -eq 3 ]
    cmp "$CA_HOME/config/ca.conf" "$BATS_TEST_TMPDIR/before"
  done
  # an empty passphrase protects nothing either
  openssl pkcs8 -topk8 -v2 aes-256-cbc -in "$PKI/plain.key" -out "$PKI/empty.key" -passout pass:
  run "$CA" pki use-intermediate --yes --cert "$PKI/int.crt" --key "$PKI/empty.key"; echo "$output"
  [ "$status" -eq 3 ]; [[ "$output" == *"has no passphrase"* ]]
  # the command as it is printed
  run "$CA" pki use-intermediate --yes --cert "$PKI/int.crt" --key "$PKI/plain.key"
  cmd="$(grep -o 'openssl pkcs8 .*' <<< "$output")"; [[ "$cmd" == *" -out $new" ]]
  [[ "$output" == *"ca pki use-intermediate --cert $PKI/int.crt --key $new" ]]
  $cmd -passout "file:$PKI/pass"
  [ "$(stat -c %a "$new")" = 600 ]; grep -q 'BEGIN ENCRYPTED PRIVATE KEY' "$new"
  run "$CA" pki use-intermediate --yes --cert "$PKI/int.crt" --key "$new"; echo "$output"; [ "$status" -eq 0 ]
  grep -q "^CA_INTERMEDIATE_KEY=\"$new\"" "$CA_HOME/config/ca.conf"
  # a file that is there already is not written over
  run "$CA" pki use-intermediate --yes --cert "$PKI/int.crt" --key "$PKI/plain.key"
  [ "$status" -eq 3 ]; [[ "$output" == *" -out $new.2"$'\n'* ]]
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

@test "trust push reloads every service on a node, not only the first" {
  make_pki
  setup_fake_nodes 10.0.0.1
  agent_nodes
  jq '.nodes[0].services += [{name: "second", template: "nginx"}]' "$CA_HOME/config/nodes.json" > "$BATS_TEST_TMPDIR/r" && mv "$BATS_TEST_TMPDIR/r" "$CA_HOME/config/nodes.json"
  local t="$FAKE/nodes/10.0.0.1/etc/ca-agent/services"
  sed "s|^reload = .*|reload = touch $FAKE/reloaded-first|" "$t/nginx.conf" > "$t/x" && mv "$t/x" "$t/nginx.conf"
  sed "s|^reload = .*|reload = touch $FAKE/reloaded-second|" "$t/nginx.conf" > "$t/second.conf"
  "$CA" cert add c1 --node outreach-01 --service nginx --type server --san c1.test -q
  "$CA" cert add c2 --node outreach-01 --service second --type server --san c2.test -q
  run "$CA" trust push --node outreach-01
  echo "$output"
  [ "$status" -eq 0 ]
  [[ "$output" == *"outreach-01/nginx reloaded"* && "$output" == *"outreach-01/second reloaded"* ]]
  [ -e "$FAKE/reloaded-first" ]; [ -e "$FAKE/reloaded-second" ]
}

@test "trust show --pin prints the lines a node's root.pin holds: the hash of each root's key, as openssl gives it" {
  make_pki
  want="sha256:$(openssl x509 -in "$PKI/root.crt" -pubkey -noout | openssl pkey -pubin -outform DER | openssl dgst -sha256 -r | cut -d' ' -f1)"
  run --separate-stderr "$CA" trust show --pin
  [ "$status" -eq 0 ]; [ "$output" = "$want  # CN=Test Root" ]
  run --separate-stderr "$CA" trust show --pin --json
  [ "$(jq -c .pins <<< "$output")" = "[\"$want\"]" ]
  # a bundle of an intermediate and the root pins the root only
  cat "$PKI/int.crt" "$PKI/root.crt" > "$PKI/chain.pem"; echo "CA_CHAIN=\"$PKI/chain.pem\"" >> "$CA_HOME/config/ca.conf"
  run --separate-stderr "$CA" trust show --pin; [ "$output" = "$want  # CN=Test Root" ]
  # no root in the bundle: nothing to pin, and it says so
  cp "$PKI/int.crt" "$PKI/chain.pem"
  run "$CA" trust show --pin; [ "$status" -eq 3 ]; [[ "$output" == *"No self-signed CA certificate"* ]]
}
