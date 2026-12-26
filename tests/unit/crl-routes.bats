#!/usr/bin/env bats
# Routes that check revocation (ca route add|set --check-revocation): the config that names the list,
# the list sent at once to the nodes whose services read it, the root's own list beside the
# intermediate's, and a change of the signing CA. The list itself is tests/unit/crl.bats.

load helpers

setup() {
  setup_ca_home
  seed_nodes outreach-01 app-01
  setup_fake_nodes 10.0.0.1 10.0.0.2
  setup_fake_curl
  agent_nodes
  CONF="$CA_HOME/config/ca.conf"; OUT="$FAKE/nodes/10.0.0.1/etc/certs"; APP="$FAKE/nodes/10.0.0.2/etc/certs"
}

# pki <root|intermediate>: a CA whose root may sign lists, and that has its root key here
pki() {
  ROOT_USAGE=keyCertSign,cRLSign make_pki root
  [[ "$1" == root ]] || printf 'CA_INTERMEDIATE_CERT="%s"\nCA_INTERMEDIATE_KEY="%s"\n' "$PKI/int.crt" "$PKI/int.key" >> "$CONF"
}
add() { "$CA" route add web --domain web.test --outreach outreach-01 --app app-01 --app-ip 10.0.0.2 -q "$@"; }
lists() { grep -c 'BEGIN X509 CRL' "$1/ca.crl" 2>/dev/null || true; }
# accepts <dir on the node> <cert>: what a service there that checks the list says of a client
accepts() {
  openssl verify -crl_check_all -CAfile "$PKI/root.crt" -untrusted "$PKI/int.crt" -CRLfile "$1/ca.crl" "$2" 2>&1 | grep -o 'OK$\|revoked\|unable to get certificate CRL\|has expired' | head -1
}
check() { "$CA" doctor --json 2>/dev/null | jq -r --arg id "$1" '[.checks[] | select(.id == $id) | "\(.status) \(.message)"] | first // "absent"'; }
later() { echo $(( $(date +%s) + $1 * 86400 )); }
number() { "$CA" crl show --json 2>/dev/null | jq -r .number; }
# on_node <dir on the node>: the number of the first list there, which is the one of the CA that signs
on_node() { printf '%d\n' "0x$(openssl crl -in "$1/ca.crl" -noout -crlnumber | cut -d= -f2 | sed 's/^0x//')"; }

@test "a route checks revocation only when asked: the config of both ends names the list, for nginx and haproxy" {
  pki root; add
  run "$CA" route snippet web; [ "$status" -eq 0 ]; [[ "$output" != *crl* && "$output" != *'{{'* ]]
  run "$CA" route set web --check-revocation; echo "$output"
  [ "$status" -eq 0 ]; [[ "$output" == *"ca renew --route web"*"ca route snippet web"* ]]
  run "$CA" route snippet web
  [[ "$output" == *"proxy_ssl_crl                 /etc/certs/ca.crl;"*"ssl_crl                 /etc/certs/ca.crl;"* ]]
  run "$CA" route snippet web --install --dry-run
  [ "$(grep -c 'ssl_crl  *\/etc\/certs\/ca.crl;' <<< "$output")" -eq 2 ]
  [[ "$("$CA" route show web)" == *"checked on both ends"* ]]
  "$CA" route add hap --domain hap.test --outreach outreach-01 --app app-01 --app-ip 10.0.0.2 --service haproxy --check-revocation -q
  [ "$("$CA" route snippet hap | grep -c 'ca-file /etc/certs/root_ca.crt crl-file /etc/certs/ca.crl verify required')" -eq 2 ]
  [ "$("$CA" route snippet hap | grep -c 'verify required')" -eq 2 ]
  run "$CA" route set web; [ "$status" -eq 64 ]
  run "$CA" route set web --check-revocation --no-check-revocation; [ "$status" -eq 64 ]
}

@test "the check is refused where it would shut every client out: a CA that may not sign lists, no list of the root, a template without it" {
  make_pki                                                          # its root has no cRLSign
  run add --check-revocation; [ "$status" -eq 3 ]; [[ "$output" == *"Test Root"*"no cRLSign"* ]]
  ! "$CA" route show web -q
  pki intermediate; sed -i '/^CA_KEY_ENC/d' "$CONF"
  run add --check-revocation; [ "$status" -eq 3 ]; [[ "$output" == *"ca crl build --root-key"* ]]
  run "$CA" crl build --root-key "$PKI/root_ca_key.enc"; [ "$status" -eq 0 ]
  add --check-revocation
  mkdir -p "$CA_HOME/config/templates/snippets/nginx"
  grep -v check_revocation "$REPO_ROOT/templates/snippets/nginx/app.tmpl" | grep -v crl > "$CA_HOME/config/templates/snippets/nginx/app.tmpl"
  run "$CA" route set web --check-revocation; [ "$status" -eq 3 ]; [[ "$output" == *"nginx/app"*"would not check revocation"* ]]
  run "$CA" route snippet web --role app; [ "$status" -eq 0 ]; [[ "$output" == *"this config does not check revocation"* ]]
}

@test "with an intermediate both ends get two lists before anything is revoked, and a revoked client is refused at once at the other end" {
  pki intermediate; add --check-revocation
  run "$CA" renew --route web; echo "$output"; [ "$status" -eq 0 ]
  [ "$(lists "$OUT")" = 2 ]; [ "$(lists "$APP")" = 2 ]
  cp "$OUT/outreach_web.test.crt" "$BATS_TEST_TMPDIR/old.crt"
  [ "$(accepts "$APP" "$BATS_TEST_TMPDIR/old.crt")" = OK ]
  : > "$FAKE/calls"
  run "$CA" cert revoke outreach_web.test --yes; echo "$output"; [ "$status" -eq 0 ]
  [[ "$output" == *"app-01 has the revocation list, number "*"(reloaded: nginx)"* ]]
  [ "$(accepts "$APP" "$BATS_TEST_TMPDIR/old.crt")" = revoked ]
  [ "$(accepts "$APP" "$OUT/outreach_web.test.crt")" = OK ]
  grep -q '^10.0.0.2 .* activate nginx nginx$' "$FAKE/calls"
  # both have it now: the timer has nothing to send
  : > "$FAKE/calls"; "$CA" renew --due -q; [ ! -s "$FAKE/calls" ]
  [[ "$(check app-01.crl)" == "ok "* && "$(check root_crl)" == "ok "* ]]
}

@test "a node that cannot be reached is named, and gets the list from the next run of the timer" {
  pki intermediate; add --check-revocation; "$CA" renew --route web -q
  cp "$OUT/outreach_web.test.crt" "$BATS_TEST_TMPDIR/old.crt"
  touch "$FAKE/down.10.0.0.2"
  run --separate-stderr "$CA" cert revoke outreach_web.test --yes --json
  [ "$status" -eq 0 ]; [ "$(jq -c .nodes_without_list <<< "$output")" = '["app-01"]' ]
  [[ "$stderr" == *"app-01 did not get the revocation list"*"Every ca renew tries again"* ]]
  [ "$(accepts "$APP" "$BATS_TEST_TMPDIR/old.crt")" = OK ]
  rm "$FAKE/down.10.0.0.2"
  [[ "$(check app-01.crl)" == "warn app-01 has an older revocation list"*"a route there checks revocation" ]]
  run "$CA" renew --due; [ "$status" -eq 0 ]; [[ "$output" == *"app-01 has the revocation list"* ]]
  [ "$(accepts "$APP" "$BATS_TEST_TMPDIR/old.crt")" = revoked ]
}

@test "another CA signs only once every node that checks has its list, and the certificates of the last one stay good" {
  pki root; add --check-revocation; "$CA" renew --route web -q
  [ "$(lists "$APP")" = 1 ]; cp "$OUT/outreach_web.test.crt" "$BATS_TEST_TMPDIR/by-root.crt"
  touch "$FAKE/down.10.0.0.2"
  run "$CA" pki use-intermediate --cert "$PKI/int.crt" --key "$PKI/int.key" --yes; echo "$output"
  [ "$status" -eq 1 ]; [[ "$output" == *"Nothing was switched: app-01"* ]]; ! grep -q CA_INTERMEDIATE "$CONF"
  rm "$FAKE/down.10.0.0.2"
  run "$CA" pki use-intermediate --cert "$PKI/int.crt" --key "$PKI/int.key" --yes; echo "$output"
  [ "$status" -eq 0 ]; grep -q CA_INTERMEDIATE_CERT "$CONF"
  [ "$(lists "$APP")" = 2 ]; [ "$(accepts "$APP" "$BATS_TEST_TMPDIR/by-root.crt")" = OK ]
  "$CA" renew --route web -q
  [ "$(accepts "$APP" "$OUT/outreach_web.test.crt")" = OK ]; cp "$OUT/outreach_web.test.crt" "$BATS_TEST_TMPDIR/by-int.crt"
  # and back: the intermediate leaves a list for the certificates it issued
  run "$CA" pki use-intermediate --revert; echo "$output"; [ "$status" -eq 0 ]
  "$CA" renew --route web -q
  [ "$(accepts "$APP" "$BATS_TEST_TMPDIR/by-int.crt")" = OK ]; [ "$(accepts "$APP" "$OUT/outreach_web.test.crt")" = OK ]
  [[ "$(openssl x509 -in "$OUT/outreach_web.test.crt" -noout -issuer)" == *"Test Root"* ]]
}

@test "the root's own list: made for a year when the root key leaves, and doctor says in time that it ends" {
  pki intermediate; add --check-revocation; "$CA" renew --route web -q
  run "$CA" pki root export --output "$BATS_TEST_TMPDIR/root.enc" --remove --yes; echo "$output"
  [ "$status" -eq 0 ]; [[ "$output" == *"The root's own CRL "*"Root key removed"* ]]
  [ "$(openssl crl -in "$CA_HOME/pki/crl/root.crl" -noout -checkend $((364*86400)) 2>/dev/null; date -d "$(openssl crl -in "$CA_HOME/pki/crl/root.crl" -noout -nextupdate | cut -d= -f2)" +%s)" -gt "$(later 364)" ]
  "$CA" renew --due -q; [ "$(accepts "$APP" "$OUT/outreach_web.test.crt")" = OK ]
  export CA_TEST_NOW="$(later 310)"
  [[ "$(check root_crl)" == "warn the root's own CRL ends on "* ]]
  export CA_TEST_NOW="$(later 366)"
  [[ "$(check root_crl)" == "fail the root's own CRL ended on "*"refuses every client" ]]
  "$CA" crl build --root-key "$BATS_TEST_TMPDIR/root.enc" -q || true   # (the nodes refuse a list from the future)
  [[ "$(check root_crl)" == "ok "* ]]
  [ "$("$CA" metrics | grep -c '^ca_crl_root_next_update_timestamp_seconds ')" -eq 1 ]
}

@test "a route that stops checking, or goes, leaves its nodes with a list that does not run out" {
  pki intermediate; add --check-revocation; "$CA" renew --route web -q
  run "$CA" route set web --no-check-revocation; [ "$status" -eq 0 ]; [[ "$output" == *"go on getting the list"* ]]
  [[ "$("$CA" route snippet web)" != *crl* ]]
  "$CA" crl build -q; cmp <(openssl crl -in "$CA_HOME/crl/ca.crl" -outform DER) <(openssl crl -in "$APP/ca.crl" -outform DER)
  "$CA" route rm web --yes -q; "$CA" crl build -q
  cmp <(openssl crl -in "$CA_HOME/crl/ca.crl" -outform DER) <(openssl crl -in "$APP/ca.crl" -outform DER)
  # a node that is removed is forgotten: one added later under its name is sent the list again
  "$CA" node rm app-01 --yes -q
  [ "$(jq -c '.nodes."app-01".crl' "$CA_HOME/config/state.json")" = null ]
}

@test "a trust push does not make a node one whose services read the list" {
  pki intermediate; "$CA" route add web --domain web.test --outreach outreach-01 --app app-01 --app-ip 10.0.0.2 -q
  "$CA" renew --route web -q; "$CA" cert revoke app_web --yes -q
  run "$CA" trust push --all; [ "$status" -eq 0 ]; [ "$(lists "$APP")" = 1 ]
  [ "$(jq -c '[.nodes[].crl] | unique' "$CA_HOME/config/state.json")" = '[null]' ]
  [ "$(check root_crl)" = absent ]; [ ! -e "$CA_HOME/pki/crl/root.crl" ]
}

# take_over <home> <old primary's home>: the standby becomes the primary, and the old one its standby
take_over() {
  CA_HOME="$1" "$CA" ha promote --yes --force -q
  CA_HOME="$2" "$CA" ha sync --force -q 2>/dev/null || true         # learns that it is fenced
  export STB="$2" CA_HOME="$1"
  "$CA" ha standby add --host standby.test --identity "$BATS_TEST_TMPDIR/bootstrap_key" --primary-addr 10.9.9.8 --yes --force -q
}

@test "after a takeover and back the first host makes a new list: the nodes have a newer one than it kept" {
  setup_ha; pki intermediate; add --check-revocation; "$CA" renew --route web -q
  "$CA" cert revoke outreach_web.test --yes -q
  first="$CA_HOME" second="$STB"; a="$(number)"
  enroll_standby -q
  take_over "$second" "$first"
  sleep 1; run "$CA" renew --due; echo "$output"; [ "$status" -eq 0 ]
  b="$(number)"; [ "$b" -gt "$a" ]                                  # the second host made its own, with the same entries
  [ "$(on_node "$APP")" = "$b" ]
  # the first one is a standby now: its list is of no use, and nothing is said of it
  [ "$(CA_HOME="$first" check crl)" = absent ]
  take_over "$first" "$second"
  [ "$(number)" = "$a" ]                                            # the list it kept
  [[ "$(check crl)" == "warn "*"$b"* ]]
  run "$CA" trust push --all; echo "$output"; [ "$status" -eq 0 ]; [[ "$output" != *"revocation list"* ]]
  [ "$(on_node "$APP")" = "$b" ]
  sleep 1; run "$CA" renew --due; echo "$output"; [ "$status" -eq 0 ]
  [[ "$output" != *"did not get the revocation list"* ]]
  c="$(number)"; [ "$c" -gt "$b" ]; [ "$(on_node "$APP")" = "$c" ]; [ "$(on_node "$OUT")" = "$c" ]
  [[ "$(check crl)" == "ok "* && "$(check app-01.crl)" == "ok "* ]]
  # and once is enough
  : > "$FAKE/calls"; "$CA" renew --due -q; [ "$(number)" = "$c" ]; ! grep -q ' crl' "$FAKE/calls"
}
