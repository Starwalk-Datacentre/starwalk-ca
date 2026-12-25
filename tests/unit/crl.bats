#!/usr/bin/env bats
# The certificate revocation list: made from the ledger's revocations (never from state.json, never
# from a ledger that cannot be trusted), signed by the CA that signs the leaves, read and checked by
# openssl, kept current by ca renew and ca cert revoke. A test build lets CA_TEST_NOW set the time
# the list goes by, so a list can be aged without waiting.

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
  CRL="$CA_HOME/crl/ca.crl"; L="$CA_HOME/pki/ledger.jsonl"
  CERT="$FAKE/nodes/10.0.0.2/etc/certs/app_web.crt"
  cat "$PKI/root.crt" "$PKI/int.crt" > "$BATS_TEST_TMPDIR/bundle.pem"
  START="$(date +%s)"
}

# revoke_app: replace app_web, keeping the certificate that was revoked as old.crt
revoke_app() { cp "$CERT" "$BATS_TEST_TMPDIR/old.crt"; "$CA" cert revoke app_web --yes -q; }
shown() { "$CA" crl show --json 2>/dev/null | jq -c "$1"; }
shownr() { "$CA" crl show --json 2>/dev/null | jq -r "$1"; }
checks() { "$CA" doctor --json 2>/dev/null | jq -r --arg id "$1" '[.checks[] | select(.id == $id) | .status] | first // "absent"'; }
later() { echo $(( $(date +%s) + $1 * 86400 )); }
iso() { date -u -d "$1" +%s; }
# the days a list made now is valid for
days() { echo $(( ( $(iso "$(shownr .next_update)") - $(iso "$(shownr .this_update)") ) / 86400 )); }
serial_of() { openssl x509 -in "$1" -noout -serial | cut -d= -f2; }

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
  old="$(serial_of "$BATS_TEST_TMPDIR/old.crt")"
  text="$(openssl crl -in "$CRL" -noout -text)"
  [[ "$text" == *"Serial Number: $old"* ]]
  [[ "$text" == *"Issuer: CN = Test Intermediate"* || "$text" == *"Issuer: CN=Test Intermediate"* ]]
  [ "$(sed -n '/CRL Number/{n;p;}' <<< "$text" | tr -d ' ')" -ge "$START" ]       # the number is at least the time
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
  [ "$(shown '[(.number >= '"$START"'), (.revoked | length), .status]')" = '[true,1,"current"]' ]
  run "$CA" crl show
  [[ "$output" == *"revoked    1"* && "$output" == *"(current)"* ]]
}

@test "ca renew keeps it current: nothing to do when nothing changed, a new number when a revocation was added" {
  revoke_app
  n="$(shownr .number)"
  run "$CA" renew --due -q; [ "$(shownr .number)" = "$n" ]
  revoke_app
  [ "$(shown '[(.number > '"$n"'), (.revoked | length)]')" = '[true,2]' ]
}

@test "every unexpired certificate of the id is on the list, not only the current one" {
  a="$(serial_of "$CERT")"
  "$CA" renew --all -q; cp "$CERT" "$BATS_TEST_TMPDIR/b.crt"; b="$(serial_of "$CERT")"
  [ "$a" != "$b" ]
  "$CA" cert revoke app_web --yes -q
  c="$(serial_of "$CERT")"
  [ "$("$CA" crl show --json 2>/dev/null | jq -c --arg a "$a" --arg b "$b" --arg c "$c" '[(.revoked | map(.serial) | sort == ([$a, $b] | sort)), (.revoked | map(.serial) | index($c) == null)]')" = '[true,true]' ]
}

@test "the number never goes down, and is at least the time, even when what recorded it is lost" {
  revoke_app
  n="$(shownr .number)"
  rm -f "$CRL" "$CA_HOME/config/state.json"                       # the file and the record of its number are gone
  run "$CA" crl build; [ "$status" -eq 0 ]
  [ "$(shownr .number)" -gt "$n" ] || [ "$(shownr .number)" -ge "$START" ]
  m="$(shownr .number)"
  run "$CA" crl build; [ "$(shownr .number)" -gt "$m" ]            # two builds in one second still differ
}

@test "the list comes from the ledger: losing state.json does not give an empty list" {
  revoke_app
  old="$(serial_of "$BATS_TEST_TMPDIR/old.crt")"
  [ "$(shown '.revoked | map(.serial)')" = "[\"$old\"]" ]
  echo '{ damaged' > "$CA_HOME/config/state.json"
  run "$CA" crl build; [ "$status" -eq 0 ]
  [ "$(shown '.revoked | map(.serial)')" = "[\"$old\"]" ]
  rm "$CA_HOME/config/state.json"
  run "$CA" crl build; [ "$status" -eq 0 ]
  [ "$(shown '.revoked | map(.serial)')" = "[\"$old\"]" ]
}

@test "a ledger that cannot be trusted gives no list, and never an empty one" {
  revoke_app
  n="$(shownr .number)"; before="$(cat "$CRL")"
  sed -i '1s/"event"/"evenT"/' "$L"                                # any change to a line breaks the chain
  run "$CA" crl build
  [ "$status" -eq 3 ]; [[ "$output" == *"the ledger cannot be trusted, so no list is made"* ]]
  [ "$(cat "$CRL")" = "$before" ]; [ "$(shownr .number)" = "$n" ]
  [ "$(checks crl)" = fail ]
  # no list at all yet: still not an empty one
  rm "$CRL"
  run "$CA" crl build
  [ "$status" -eq 3 ]; [ ! -e "$CRL" ]
}

@test "a list is valid for the longest profile in use plus a week" {
  run "$CA" crl build; [ "$status" -eq 0 ]
  [ "$(days)" = 14 ]                                               # the default profile: 7 days
  "$CA" profile apply long --route web --yes -q                    # 30 days
  "$CA" crl build -q
  [ "$(days)" = 37 ]
}

@test "ca renew refreshes a list that is past half its life, even when no certificate is due" {
  "$CA" crl build -q
  [ "$(checks crl)" = ok ]
  export CA_TEST_NOW="$(later 8)"
  [ "$(checks crl)" = warn ]
  run "$CA" renew --due; [ "$status" -eq 0 ]; [[ "$output" == *"made (the list is past half its life): 0 revoked"* ]]
  [ "$(checks crl)" = ok ]
  # a list nobody refreshed is a failure once it has expired
  export CA_TEST_NOW="$(later 40)"
  [ "$(checks crl)" = fail ]
}

@test "an entry stays while its certificate is valid, and goes when the certificate has expired by itself" {
  revoke_app
  export CA_TEST_NOW="$(later 3)"
  run "$CA" renew --due -q
  [ "$(shown '.revoked | length')" = 1 ]
  n="$(shownr .number)"
  export CA_TEST_NOW="$(later 8)"                                  # the revoked certificate ran for 7 days
  run "$CA" renew --due -q
  [ "$(shown '[(.number > '"$n"'), (.revoked | length)]')" = '[true,0]' ]
  run openssl crl -in "$CRL" -noout -text; [[ "$output" == *"No Revoked Certificates"* ]]
}

@test "doctor notices a revocation that is not on the list, and a list that is damaged" {
  "$CA" crl build -q
  cp "$CRL" "$BATS_TEST_TMPDIR/none.crl"
  revoke_app
  [ "$(checks crl)" = ok ]
  cp "$BATS_TEST_TMPDIR/none.crl" "$CRL"                           # the list as it was before the revocation
  [ "$(checks crl)" = warn ]
  run "$CA" renew --due -q; [ "$(checks crl)" = ok ]
  n="$(shownr .number)"
  echo "not a crl" > "$CRL"
  [ "$(checks crl)" = fail ]
  run "$CA" crl show; [ "$status" -eq 3 ]; [[ "$output" == *"is not a CRL"* ]]
  # building makes a new one and the number carries on
  run "$CA" crl build; [ "$status" -eq 0 ]
  [ "$(shown '(.number > '"$n"')')" = true ]; [ "$(checks crl)" = ok ]
}

@test "a revocation of another CA's certificate is not on this CA's list; one with no known issuer is" {
  revoke_app
  old="$(serial_of "$BATS_TEST_TMPDIR/old.crt")"
  [ "$(shown '.revoked | map(.serial)')" = "[\"$old\"]" ]
  make_pki root                                                    # another CA signs now (a new root, no intermediate)
  run "$CA" crl build; [ "$status" -eq 0 ]
  [ "$(shown '.revoked | length')" = 0 ]
  run --separate-stderr "$CA" doctor --json
  [[ "$(jq -r '[.checks[] | select(.id == "crl")][0].message' <<< "$output")" == *"signed by another CA"* ]]
  # a revocation the ledger knows no issuer for (it came from state.json) goes on every list
  rm "$L" "$CA_HOME/ledger.head"
  jq '.revoked = [{"id":"old","serial":"0B0B","not_after":"2099-01-01T00:00:00Z","at":"2026-01-01T00:00:00Z","reason":"lost","replaced_by":null,"removed":true}]' \
    "$CA_HOME/config/state.json" > "$BATS_TEST_TMPDIR/s" && mv "$BATS_TEST_TMPDIR/s" "$CA_HOME/config/state.json"
  "$CA" renew --all -q                                             # the first write seeds the ledger from state.json
  run "$CA" crl build; [ "$status" -eq 0 ]
  [ "$(shown '.revoked | map(.serial)')" = '["0B0B"]' ]
}

@test "crl build makes an empty list when nothing is revoked, and the number only goes up" {
  run "$CA" crl build; [ "$status" -eq 0 ]; [[ "$output" == *" made: 0 revoked"* ]]
  run openssl crl -in "$CRL" -noout -text; [[ "$output" == *"No Revoked Certificates"* ]]
  n="$(shownr .number)"
  run --separate-stderr "$CA" crl build --json
  [ "$(jq -c '[(.number > '"$n"'), .revoked]' <<< "$output")" = '[true,0]' ]
  run "$CA" metrics
  [[ "$output" =~ ca_crl_number\ [0-9]+ && "$output" == *"ca_crl_entries 0"* ]]
  [[ "$output" =~ ca_crl_next_update_timestamp_seconds\ [0-9]{10} ]]
}

@test "removing a cert, a route or a node puts what it revoked on the list at once" {
  "$CA" cert add c1 --node app-01 --service nginx --type server --san c1.test -q
  "$CA" renew --cert c1 -q
  c1="$(serial_of "$FAKE/nodes/10.0.0.2/etc/certs/c1.crt")"
  run "$CA" cert rm c1 --yes
  [ "$status" -eq 0 ]
  [ "$(shown '.revoked | map(.serial) | index("'"$c1"'") != null')" = true ]
  a="$(serial_of "$CERT")"; o="$(serial_of "$FAKE/nodes/10.0.0.1/etc/certs/outreach_web.test.crt")"
  run "$CA" route rm web --yes
  [ "$status" -eq 0 ]
  [ "$(shown '[.revoked[].serial] | (index("'"$a"'") != null) and (index("'"$o"'") != null)')" = true ]
  "$CA" cert add c2 --node app-01 --service nginx --type server --san c2.test -q
  "$CA" renew --cert c2 -q
  c2="$(serial_of "$FAKE/nodes/10.0.0.2/etc/certs/c2.crt")"
  run "$CA" node rm app-01 --with-routes --yes
  [ "$status" -eq 0 ]
  [ "$(shown '.revoked | map(.serial) | index("'"$c2"'") != null')" = true ]
  [ "$(checks crl)" = ok ]
}

@test "crl show and route check are not in the audit log; crl build is" {
  "$CA" crl show >/dev/null; "$CA" route check web >/dev/null || true
  "$CA" crl build -q
  run --separate-stderr "$CA" audit --json
  [ "$(jq -r '[.[] | select(.verb == "crl show" or .verb == "route check")] | length' <<< "$output")" = 0 ]
  [ "$(jq -r '[.[] | select(.verb == "crl build")] | length' <<< "$output")" = 1 ]
}

# the intermediate key moves into the data directory, as ca init keeps it, so that a backup can open it
backupable() {
  cp "$PKI/int.key" "$CA_HOME/keys/int.key"
  sed -i "s#^CA_INTERMEDIATE_KEY=.*#CA_INTERMEDIATE_KEY=\"$CA_HOME/keys/int.key\"#" "$CA_HOME/config/ca.conf"
  BPASS="$BATS_TEST_TMPDIR/bpass"; printf 'backup passphrase 123\n' > "$BPASS"; ARCHIVE="$BATS_TEST_TMPDIR/out.cabackup"
}
take_backup() { "$CA" backup --output "$ARCHIVE" --passphrase-file "$BPASS"; }
restore_over() { "$CA" restore --input "$ARCHIVE" --passphrase-file "$BPASS" --force --yes; }

@test "a restore of a backup made before a revocation makes the list again and names the certificate" {
  backupable; take_backup
  revoke_app
  before="$(shownr .number)"; old="$(serial_of "$BATS_TEST_TMPDIR/old.crt")"
  run restore_over
  [ "$status" -eq 0 ]
  [[ "$output" == *"made (the CA was restored): 1 revoked"* ]]
  [[ "$output" == *"app_web on app-01: serial"*"is revoked, and the restored registry shows it as current"* ]]
  [[ "$output" != *"outreach_web.test on"* ]]
  [[ "$output" == *"sudo ca renew --cert <id>"* ]]
  [ "$(shownr .number)" -ge "$before" ]
  run openssl verify -crl_check -CAfile "$BATS_TEST_TMPDIR/bundle.pem" -CRLfile "$CRL" "$BATS_TEST_TMPDIR/old.crt"
  [ "$status" -ne 0 ]; [[ "$output" == *"certificate revoked"* ]]
  [ "$(checks crl)" != warn ]
  # what it says to run gives the certificate a serial that is not revoked
  run "$CA" renew --cert app_web; [ "$status" -eq 0 ]
  [[ "$(openssl crl -in "$CRL" -noout -text)" != *"$(serial_of "$CERT")"* ]]
  ARCHIVE="$BATS_TEST_TMPDIR/again.cabackup"; take_backup
  run restore_over
  [ "$status" -eq 0 ]; [[ "$output" != *"is revoked, and"* ]]
}

@test "a restore of a backup made before a route was removed names both of its certificates" {
  backupable; take_backup
  "$CA" route rm web --yes -q
  run restore_over
  [ "$status" -eq 0 ]
  [[ "$output" == *"made (the CA was restored): 2 revoked"* ]]
  [[ "$output" == *"app_web on app-01: serial"* && "$output" == *"outreach_web.test on outreach-01: serial"* ]]
  [[ "$output" == *"remove it again: ca cert rm, ca route rm or ca node rm"* ]]
}

@test "a restore on a new host makes the list again from the backup's ledger, and names nothing that was replaced" {
  backupable
  revoke_app
  take_backup
  rm -rf "$CA_HOME"
  run "$CA" restore --input "$ARCHIVE" --passphrase-file "$BPASS" --yes
  [ "$status" -eq 0 ]
  [[ "$output" == *"made (the CA was restored): 1 revoked"* ]]
  [[ "$output" != *"is revoked, and"* ]]
  [[ "$(openssl crl -in "$CRL" -noout -text)" == *"Serial Number: $(serial_of "$BATS_TEST_TMPDIR/old.crt")"* ]]
}

@test "a restore of a CA that has revoked nothing makes no list and says nothing of one" {
  backupable; take_backup
  run restore_over
  [ "$status" -eq 0 ]
  [[ "$output" != *"CRL"* && "$output" != *"is revoked"* ]]
  [ ! -e "$CRL" ]
}
