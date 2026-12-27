#!/usr/bin/env bats
# What can go wrong between "this certificate is due" and "it is on its way to the node", and what
# is left behind each time: the message, the step in state.json, the ledger, the files and what the
# node was asked. Against the real agent behind a fake ssh (see helpers.bash).

load helpers

setup() {
  setup_ca_home
  seed_nodes app-01 old-01
  make_pki
  setup_fake_nodes 10.0.0.1 10.0.0.2
  legacy_nodes 10.0.0.2
  jq '.nodes |= map(if .name == "app-01" then . + {agent: "9.9.9"} else . end)' "$CA_HOME/config/nodes.json" > "$BATS_TEST_TMPDIR/r"
  mv "$BATS_TEST_TMPDIR/r" "$CA_HOME/config/nodes.json"
  RDIR="$BATS_TEST_TMPDIR/remote"; mkdir -p "$RDIR"
  sed -i "s#^REMOTE_CERT_DIR=.*#REMOTE_CERT_DIR=\"$RDIR\"#" "$CA_HOME/config/ca.conf"
  "$CA" service add app --node old-01 --template generic --reload true -q
  "$CA" cert add new.test --node app-01 --service nginx --type server -q
  "$CA" cert add old.test --node old-01 --service app --type server -q
  L="$CA_HOME/pki/ledger.jsonl"
}

# certificates the ledger has a line for
recorded() { if [[ -f "$L" ]]; then jq -s '[.[] | select(.event == "issued")] | length' "$L"; else echo 0; fi; }
# how often the agent node was asked for a request
asked() { grep -cE '^10\.0\.0\.1 (.* )?csr new\.test ' "$FAKE/calls" || true; }
failed() { state -c --arg id "$1" '.certs[$id] | [.failures, .failed_step, .serial]'; }
error_of() { state -r --arg id "$1" '.certs[$id].last_error'; }
nothing_sent() { [ ! -e "$FAKE/nodes/10.0.0.1/etc/certs/new.test.crt" ]; [ ! -e "$RDIR/old.test.crt" ]; [ -z "$(find "$RDIR" -name '*.tmp')" ]; }

# node_answers_csr <file>: the agent of app-01 answers `csr` with this file, and all else as it is
node_answers_csr() {
  local lib="$FAKE/nodes/10.0.0.1/usr/local/lib/ca-agent"
  cp "$1" "$FAKE/csr.reply"
  mv "$lib/ca-agent" "$lib/ca-agent.real"
  printf '#!/bin/bash\n[[ " $* " == *" csr new.test "* ]] && exec cat "%s"\nexec "%s" "$@"\n' "$FAKE/csr.reply" "$lib/ca-agent.real" > "$lib/ca-agent"
  chmod 755 "$lib/ca-agent"
}

@test "a profile that cannot be used stops the certificate before the node is asked" {
  mkdir -p "$CA_HOME/config/templates/profiles"
  p="$CA_HOME/config/templates/profiles/odd.conf"
  printf 'lifetime = 7d\nrenew_before = 56h\nkey_type = ec-p256\neku = auto\n' > "$p"
  for c in new.test old.test; do
    jq --arg c "$c" '(.certs[] | select(.id == $c)).profile = "odd"' "$CA_HOME/config/nodes.json" > "$BATS_TEST_TMPDIR/r"
    mv "$BATS_TEST_TMPDIR/r" "$CA_HOME/config/nodes.json"
  done
  printf 'lifetime = 7d\nrenew_before = 56h\nkey_type = no-such-key\neku = auto\n' > "$p"
  run "$CA" renew --all; echo "$output"
  [ "$status" -ne 0 ]
  for c in new.test old.test; do
    [[ "$output" == *"$c: profile 'odd' is unusable"* ]]
    [ "$(failed "$c")" = '[1,"settings",null]' ]
  done
  [ "$(asked)" = 0 ]; [ "$(recorded)" = 0 ]; nothing_sent
}

@test "a certificate that would outlive the CA is cut to the CA's last day, and that is said" {
  openssl x509 -req -in "$PKI/int.csr" -CA "$PKI/root.crt" -CAkey "$PKI/root.key" -set_serial 3 -days 3 \
    -extfile "$PKI/int.ext" -out "$PKI/int.crt" >/dev/null 2>&1
  end="$(date -u -d "$(openssl x509 -in "$PKI/int.crt" -noout -enddate | cut -d= -f2)" +%Y-%m-%dT%H:%M:%SZ)"
  run "$CA" renew --all; echo "$output"
  [ "$status" -eq 0 ]
  [ "$(asked)" = 1 ]   # and so the tests here that expect 0 would see a call
  for c in new.test old.test; do
    [[ "$output" == *"$c: valid until $end only, the day the signing CA expires, not the "*" its profile asks for (ca pki status shows the CA's dates)"* ]]
    [ "$(state -r --arg id "$c" '.certs[$id].not_after')" = "$end" ]
    [ "$(jq -r --arg id "$c" 'select(.event == "issued" and .id == $id) | .not_after' "$L")" = "$end" ]
  done
}

@test "a CA that is not valid yet signs nothing, and says so before the node is asked" {
  make_pki root
  sed -i "s#^REMOTE_CERT_DIR=.*#REMOTE_CERT_DIR=\"$RDIR\"#" "$CA_HOME/config/ca.conf"
  # the same root key, in a certificate that begins in ten days
  d="$BATS_TEST_TMPDIR/later"; mkdir -p "$d"; : > "$d/index"; echo 05 > "$d/serial"
  cat > "$d/cnf" <<CNF
[ca]
default_ca = d
[d]
database = $d/index
serial = $d/serial
new_certs_dir = $d
default_md = sha256
policy = p
x509_extensions = e
[p]
commonName = supplied
[e]
basicConstraints = critical,CA:TRUE
keyUsage = keyCertSign
CNF
  openssl req -new -key "$PKI/root.key" -subj "/CN=Test Root" -out "$d/csr" 2>/dev/null
  openssl ca -batch -selfsign -config "$d/cnf" -keyfile "$PKI/root.key" -in "$d/csr" -out "$PKI/root.crt" -notext \
    -startdate "$(date -u -d '+10 days' +%Y%m%d%H%M%SZ)" -enddate "$(date -u -d '+400 days' +%Y%m%d%H%M%SZ)" 2>/dev/null
  run "$CA" renew --all; echo "$output"
  [ "$status" -ne 0 ]
  for c in new.test old.test; do
    [[ "$output" == *"failed to issue $c: the signing CA is not valid until "*" (is the clock right?)"* ]]
    [ "$(failed "$c")" = '[1,"sign",null]' ]
  done
  [ "$(asked)" = 0 ]; [ "$(recorded)" = 0 ]; nothing_sent
}

@test "an answer of the node with no request in it" {
  echo 'OK|csr|here you are' > "$BATS_TEST_TMPDIR/reply"
  node_answers_csr "$BATS_TEST_TMPDIR/reply"
  run "$CA" renew --cert new.test; echo "$output"
  [ "$status" -ne 0 ]; [[ "$output" == *"new.test: no CSR in the agent's reply"* ]]
  [ "$(failed new.test)" = '[1,"request",null]' ]; [[ "$(error_of new.test)" == *"no CSR in the agent's reply"* ]]
  [ "$(recorded)" = 0 ]; nothing_sent
}

@test "a request with another kind of key than the profile asks for, or with a false signature" {
  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -keyout /dev/null -subj /CN=new.test -out "$BATS_TEST_TMPDIR/p384" 2>/dev/null
  node_answers_csr "$BATS_TEST_TMPDIR/p384"
  run "$CA" renew --cert new.test; echo "$output"
  [ "$status" -ne 0 ]; [[ "$output" == *"failed to sign new.test: the node's CSR was refused: "* ]]
  [ "$(failed new.test)" = '[1,"request",null]' ]
  # the right kind of key, but one byte of the signature is another one
  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout /dev/null -subj /CN=new.test -outform DER -out "$BATS_TEST_TMPDIR/der" 2>/dev/null
  size="$(stat -c %s "$BATS_TEST_TMPDIR/der")"; last="$(tail -c 1 "$BATS_TEST_TMPDIR/der" | od -An -tu1 | tr -d ' ')"
  { head -c $((size - 1)) "$BATS_TEST_TMPDIR/der"; printf "\\x$(printf %02x $(( last ^ 1 )))"; } > "$BATS_TEST_TMPDIR/der2"
  { echo '-----BEGIN CERTIFICATE REQUEST-----'; base64 -w 64 "$BATS_TEST_TMPDIR/der2"; echo '-----END CERTIFICATE REQUEST-----'; } > "$FAKE/csr.reply"
  run "$CA" renew --cert new.test; echo "$output"
  [ "$status" -ne 0 ]; [[ "$output" == *"failed to sign new.test: the node's CSR was refused: "* ]]
  [ "$(failed new.test)" = '[2,"request",null]' ]
  [ "$(recorded)" = 0 ]; nothing_sent
}

@test "a name that no certificate can carry: the signing itself fails" {
  # commands refuse such a name; here it was edited into the registry by hand
  jq '.certs |= map(.sans = ["1.2.3.999"])' "$CA_HOME/config/nodes.json" > "$BATS_TEST_TMPDIR/r" && mv "$BATS_TEST_TMPDIR/r" "$CA_HOME/config/nodes.json"
  run "$CA" renew --all; echo "$output"
  [ "$status" -ne 0 ]
  [[ "$output" == *"failed to sign new.test: '1.2.3.999' is not an IP address"* ]]
  [[ "$output" == *"failed to issue old.test: '1.2.3.999' is not an IP address"* ]]
  for c in new.test old.test; do [ "$(failed "$c")" = '[1,"sign",null]' ]; done
  [ "$(recorded)" = 0 ]; nothing_sent
}

@test "a new certificate that fails the CA's own check is not recorded, written or sent" {
  make_pki root
  # nodes would get the trust bundle of another root: nothing this CA signs validates against it
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout /dev/null -out "$PKI/other.crt" \
    -subj "/CN=Test Root" -days 3650 -addext basicConstraints=critical,CA:TRUE -addext keyUsage=keyCertSign >/dev/null 2>&1
  sed -i -e "s#^CA_CHAIN=.*#CA_CHAIN=\"$PKI/other.crt\"#" -e "s#^REMOTE_CERT_DIR=.*#REMOTE_CERT_DIR=\"$RDIR\"#" "$CA_HOME/config/ca.conf"
  run "$CA" renew --all; echo "$output"
  [ "$status" -ne 0 ]
  for c in new.test old.test; do
    [[ "$output" == *"failed to issue $c: the new certificate was refused and nothing was written: it does not validate against the trust bundle: "* ]]
    [ "$(failed "$c")" = '[1,"sign",null]' ]
    [ ! -e "$CA_HOME/issued/$c.crt" ]; [ ! -e "$CA_HOME/issued/$c.key" ]
  done
  [ "$(recorded)" = 0 ]; nothing_sent
}

@test "a certificate or key file that cannot be written: recorded, and not sent" {
  # a directory where the temporary file goes: also root cannot write there
  mkdir -p "$CA_HOME/issued/new.test.crt.new" "$CA_HOME/issued/old.test.key.new"
  run "$CA" renew --all; echo "$output"
  [ "$status" -ne 0 ]
  [[ "$output" == *"new.test: cannot write $CA_HOME/issued/new.test.crt: "* ]]
  [[ "$output" == *"old.test: cannot write $CA_HOME/issued/old.test.key: "* ]]
  for c in new.test old.test; do [ "$(failed "$c")" = '[1,"send",null]' ]; done
  # what was signed is in the ledger, also when it went nowhere
  [ "$(recorded)" = 2 ]; nothing_sent
}
