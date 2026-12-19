#!/usr/bin/env bats
# The certificate revocation list: made from the revocation records, signed by the CA that signs the
# leaves, read and checked by openssl, kept current by ca renew and ca cert revoke. A test build
# lets CA_TEST_NOW set the time the list goes by, so a list can be aged without waiting.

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
  cat "$PKI/root.crt" "$PKI/int.crt" > "$BATS_TEST_TMPDIR/bundle.pem"
}

# revoke_app: replace app_web, keeping the certificate that was revoked as old.crt
revoke_app() { cp "$CERT" "$BATS_TEST_TMPDIR/old.crt"; "$CA" cert revoke app_web --yes -q; }
shown() { "$CA" crl show --json 2>/dev/null | jq -c "$1"; }
checks() { "$CA" doctor --json 2>/dev/null | jq -r --arg id "$1" '[.checks[] | select(.id == $id) | .status] | first // "absent"'; }
later() { echo $(( $(date +%s) + $1 * 86400 )); }

@test "there is no list until a certificate is revoked, and nothing complains" {
  run "$CA" crl show;  [ "$status" -eq 0 ]; [[ "$output" == *"No CRL yet"* ]]
  [ "$(shown '[.file, .crl]')" = '[null,null]' ]
  run "$CA" renew --due -q; [ ! -e "$CRL" ]
  [ "$(checks crl)" = absent ]
  run "$CA" metrics; [[ "$output" != *"ca_crl_"* ]]
}

@test "revoking a certificate puts its serial on a list that openssl reads and checks" {
  revoke_app
  [ -s "$CRL" ]
  [ "$(stat -c %a "$CRL")" = 644 ]
  old="$(openssl x509 -in "$BATS_TEST_TMPDIR/old.crt" -noout -serial | cut -d= -f2)"
  text="$(openssl crl -in "$CRL" -noout -text)"
  [[ "$text" == *"Serial Number: $old"* ]]
  [[ "$text" == *"Issuer: CN = Test Intermediate"* || "$text" == *"Issuer: CN=Test Intermediate"* ]]
  [[ "$(sed -n '/CRL Number/{n;p;}' <<< "$text" | tr -d ' ')" = 1 ]]
  [[ "$text" == *"Version 2 (0x1)"* ]]
  # signed by the intermediate: openssl checks the signature against its certificate
  run openssl crl -in "$CRL" -noout -CAfile "$PKI/int.crt"; [ "$status" -eq 0 ]
  # the revoked certificate is refused, the one that replaced it is not
  run openssl verify -crl_check -CAfile "$BATS_TEST_TMPDIR/bundle.pem" -CRLfile "$CRL" "$BATS_TEST_TMPDIR/old.crt"
  [ "$status" -ne 0 ]; [[ "$output" == *"certificate revoked"* ]]
  run openssl verify -crl_check -CAfile "$BATS_TEST_TMPDIR/bundle.pem" -CRLfile "$CRL" "$CERT"
  [ "$status" -eq 0 ]; [[ "$output" == *": OK" ]]
}

@test "crl show reads the list back" {
  revoke_app
  [ "$(shown '[.number, (.revoked | length), .status]')" = '[1,1,"current"]' ]
  run "$CA" crl show
  [[ "$output" == *"CRL 1"* && "$output" == *"revoked    1"* && "$output" == *"(current)"* ]]
}

@test "ca renew keeps it current: nothing to do when nothing changed, a new number when a revocation was added" {
  revoke_app
  [ "$(shown .number)" = 1 ]
  run "$CA" renew --due -q; [ "$(shown .number)" = 1 ]
  revoke_app
  [ "$(shown '[.number, (.revoked | length)]')" = '[2,2]' ]
}

@test "ca renew refreshes a list that is past half its life, even when no certificate is due" {
  revoke_app
  # the revoked certificate would run for years, so the entry stays and only the age matters
  jq '.revoked[0].not_after = "2099-01-01T00:00:00Z"' "$CA_HOME/config/state.json" > "$BATS_TEST_TMPDIR/s" && mv "$BATS_TEST_TMPDIR/s" "$CA_HOME/config/state.json"
  [ "$(checks crl)" = ok ]
  export CA_TEST_NOW="$(later 8)"
  [ "$(checks crl)" = warn ]
  run "$CA" renew --due; [ "$status" -eq 0 ]; [[ "$output" == *"CRL 2 made (the list is past half its life): 1 revoked"* ]]
  [ "$(shown '[.number, (.revoked | length)]')" = '[2,1]' ]; [ "$(checks crl)" = ok ]
  # a list nobody refreshed is a failure once it has expired
  export CA_TEST_NOW="$(later 30)"
  [ "$(checks crl)" = fail ]
}

@test "an entry is dropped once its certificate has expired by itself" {
  revoke_app
  jq '.revoked[0].not_after = "2020-01-01T00:00:00Z"' "$CA_HOME/config/state.json" > "$BATS_TEST_TMPDIR/s" && mv "$BATS_TEST_TMPDIR/s" "$CA_HOME/config/state.json"
  run "$CA" renew --due -q
  [ "$(shown '[.number, (.revoked | length)]')" = '[2,0]' ]
  run openssl crl -in "$CRL" -noout -text; [[ "$output" == *"No Revoked Certificates"* ]]
}

@test "doctor notices a revocation that is not on the list, and a list that is damaged" {
  revoke_app
  [ "$(checks crl)" = ok ]
  jq '.revoked += [{"id": "x", "serial": "ABCDEF01", "not_after": "2099-01-01T00:00:00Z", "at": "2026-12-01T00:00:00Z"}]' \
    "$CA_HOME/config/state.json" > "$BATS_TEST_TMPDIR/s" && mv "$BATS_TEST_TMPDIR/s" "$CA_HOME/config/state.json"
  [ "$(checks crl)" = warn ]
  run "$CA" renew --due -q; [ "$(checks crl)" = ok ]
  echo "not a crl" > "$CRL"
  [ "$(checks crl)" = fail ]
  run "$CA" crl show; [ "$status" -eq 3 ]; [[ "$output" == *"is not a CRL"* ]]
  # building makes a new one and the number carries on from what state recorded
  run "$CA" crl build; [ "$status" -eq 0 ]
  [ "$(shown .number)" = 3 ]; [ "$(checks crl)" = ok ]
}

@test "crl build makes an empty list when nothing is revoked, and the number only goes up" {
  run "$CA" crl build; [ "$status" -eq 0 ]; [[ "$output" == *"CRL 1 made: 0 revoked"* ]]
  run openssl crl -in "$CRL" -noout -text; [[ "$output" == *"No Revoked Certificates"* ]]
  run --separate-stderr "$CA" crl build --json
  [ "$(jq -c '[.number, .revoked]' <<< "$output")" = '[2,0]' ]
  run "$CA" metrics
  [[ "$output" == *"ca_crl_number 2"* && "$output" == *"ca_crl_entries 0"* ]]
  [[ "$output" =~ ca_crl_next_update_timestamp_seconds\ [0-9]{10} ]]
}
