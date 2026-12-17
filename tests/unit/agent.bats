#!/usr/bin/env bats
# node/agent — request parsing, epoch fencing, CSR → stage → activate, rollback.
# Runs the agent locally under a relocated root (CA_AGENT_TEST_ROOT), no SSH or sudo.
# CA_AGENT_RUST=<dir with ca-agent, ca-agent-priv> runs the same tests against the Rust agent.

load helpers

setup() {
  unset SSH_CONNECTION SSH_ORIGINAL_COMMAND SUDO_USER
  R="$BATS_TEST_TMPDIR/root"
  export CA_AGENT_TEST_ROOT="$R"
  local lib="$R/usr/local/lib/ca-agent"
  mkdir -p "$lib/templates/services" "$R/etc/ca-agent/services" "$R/var/lib/ca-agent" "$R/etc/certs"
  install_test_agent "$lib"
  cp "$REPO_ROOT"/templates/services/*.conf "$lib/templates/services/"
  echo 9.9.9 > "$lib/VERSION"
  printf 'cert_dir = /etc/certs\nallow_self_update = no\n' > "$R/etc/ca-agent/agent.conf"
  # a service whose validate passes only while $R/valid exists
  touch "$R/valid"
  printf 'validate = test -e %s/valid\nreload = true\nhealth = true\nformat = separate\n' "$R" \
    > "$R/etc/ca-agent/services/fake.conf"
  # a throwaway CA to sign the agent's CSRs
  CAD="$BATS_TEST_TMPDIR/ca"; mkdir -p "$CAD"
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$CAD/ca.key" -out "$CAD/ca.crt" \
    -subj "/CN=Test CA" -days 2 -addext basicConstraints=critical,CA:TRUE -addext keyUsage=keyCertSign >/dev/null 2>&1
}

agent() { "$R/usr/local/lib/ca-agent/ca-agent" "$@"; }

# issue <id> <cn> — csr via the agent, signed by the test CA, staged
issue() {
  agent "1 csr $1 ec-p256 $2" | sed -n '/BEGIN CERTIFICATE REQUEST/,/END CERTIFICATE REQUEST/p' > "$BATS_TEST_TMPDIR/$1.csr"
  openssl x509 -req -in "$BATS_TEST_TMPDIR/$1.csr" -CA "$CAD/ca.crt" -CAkey "$CAD/ca.key" -CAcreateserial \
    -days 1 -out "$BATS_TEST_TMPDIR/$1.crt" >/dev/null 2>&1
}

@test "requests are plain words with an epoch first" {
  run agent "1 hello"
  [ "$status" -eq 0 ]; [[ "$output" == *"AGENT|version|9.9.9"* && "$output" == *"fake"* && "$output" == *$'\nOK' ]]
  run agent '1 hello; id';    [ "$status" -eq 64 ]; [[ "$output" == "ERR invalid characters"* ]]
  run agent '1 csr $(id) x y'; [ "$status" -eq 64 ]
  run agent 'hello';          [ "$status" -eq 64 ]; [[ "$output" == *"epoch"* ]]
  run agent '1 shell';        [ "$status" -eq 64 ]; [[ "$output" == *"unknown verb"* ]]
  run agent '1 csr ../../etc/passwd ec-p256 x'; [ "$status" -eq 64 ]
  run agent '1 activate nginx nginx root_ca';   [ "$status" -eq 64 ]
}

@test "hello says whether config and self-update are switched on, and what the agent can do" {
  run agent "1 hello"
  [[ "$output" == *$'\nAGENT|self_update|no\n'* && "$output" == *$'\nAGENT|config|no\n'* ]]
  printf 'cert_dir = /etc/certs\nallow_self_update = no\nallow_config = yes\n' > "$R/etc/ca-agent/agent.conf"
  run agent "1 hello"
  [[ "$output" == *$'\nAGENT|config|yes\n'* && "$output" == *$'\nAGENT|self_update|no\n'* ]]
  # the line is there, lists the verbs, and every name in it is one the agent answers
  caps="$(sed -n 's/^AGENT|caps|//p' <<< "$output")"
  [[ ",$caps," == *",hello,"* && ",$caps," == *",self-update,"* && ",$caps," == *",config,"* ]]
  [[ "$caps" =~ ^[a-z][a-z-]*(,[a-z][a-z-]*)*$ ]]
  for cap in ${caps//,/ }; do
    run agent "1 $cap"
    [[ "$output" != *"unknown verb"* ]] || { echo "caps lists '$cap', which the agent does not answer"; false; }
  done
  # and the other way: a verb that is not listed is not answered
  run agent "1 shell"; [[ "$output" == *"unknown verb"* ]]
}

@test "epoch fencing: lower epochs are refused, higher ones raise the bar" {
  run agent "5 hello";  [ "$status" -eq 0 ]
  [ "$(cat "$R/var/lib/ca-agent/epoch")" = 5 ]
  run agent "4 hello";  [ "$status" -eq 3 ]; [[ "$output" == "ERR fenced"* ]]
  run agent "4 csr a ec-p256 a"; [ "$status" -eq 3 ]
  run agent "6 hello";  [ "$status" -eq 0 ]; [ "$(cat "$R/var/lib/ca-agent/epoch")" = 6 ]
}

@test "csr keeps the private key on the node" {
  run agent "1 csr web ec-p256 web.test"
  [ "$status" -eq 0 ]; [[ "$output" == *"BEGIN CERTIFICATE REQUEST"* ]]; [[ "$output" != *"PRIVATE KEY"* ]]
  [ -f "$R/var/lib/ca-agent/staging/web.key" ]
  [ "$(stat -c %a "$R/var/lib/ca-agent/staging/web.key")" = 600 ]
  run agent "1 csr r ed25519 r.test";  [ "$status" -eq 0 ]
  run agent "1 csr r dsa-1024 r.test"; [ "$status" -eq 64 ]
}

@test "stage checks the key match and the chain to the trust bundle" {
  issue web web.test
  run agent "1 stage web" < "$BATS_TEST_TMPDIR/web.crt"
  [ "$status" -eq 1 ]; [[ "$output" == *"no trust bundle"* ]]
  run agent "1 trust" < "$BATS_TEST_TMPDIR/web.crt"            # a leaf is not a CA
  [ "$status" -eq 1 ]; [[ "$output" == *"not a CA"* ]]
  run agent "1 trust" < "$CAD/ca.crt";  [ "$status" -eq 0 ]
  issue other other.test
  run agent "1 stage web" < "$BATS_TEST_TMPDIR/other.crt"      # someone else's key
  [ "$status" -eq 1 ]; [[ "$output" == *"does not match"* ]]
  run agent "1 stage web" < "$BATS_TEST_TMPDIR/web.crt"
  [ "$status" -eq 0 ]; [[ "$output" == *"STAGED|web|"* ]]
  [ -f "$R/etc/certs/web.crt.tmp" ]; [ -f "$R/etc/certs/web.key.tmp" ]; [ ! -e "$R/var/lib/ca-agent/staging/web.key" ]
}

@test "a cert from another CA is refused" {
  agent "1 trust" < "$CAD/ca.crt" >/dev/null
  agent "1 csr web ec-p256 web.test" | sed -n '/BEGIN/,/END/p' > "$BATS_TEST_TMPDIR/web.csr"
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$BATS_TEST_TMPDIR/evil.key" \
    -out "$BATS_TEST_TMPDIR/evil.crt" -subj "/CN=Evil" -days 1 >/dev/null 2>&1
  openssl x509 -req -in "$BATS_TEST_TMPDIR/web.csr" -CA "$BATS_TEST_TMPDIR/evil.crt" -CAkey "$BATS_TEST_TMPDIR/evil.key" \
    -CAcreateserial -days 1 -out "$BATS_TEST_TMPDIR/web.crt" >/dev/null 2>&1
  run agent "1 stage web" < "$BATS_TEST_TMPDIR/web.crt"
  [ "$status" -eq 1 ]; [[ "$output" == *"does not chain"* ]]
}

@test "activate installs, validates and reloads; a failed validate restores the old cert" {
  agent "1 trust" < "$CAD/ca.crt" >/dev/null
  issue web web.test; agent "1 stage web" < "$BATS_TEST_TMPDIR/web.crt" >/dev/null
  run agent "1 activate fake generic web"
  [ "$status" -eq 0 ]; [[ "$output" == *"STEP|validate|ok"* && "$output" == *"RESULT|ok|-"* ]]
  first="$(sha256sum < "$R/etc/certs/web.crt")"

  issue web web.test; agent "1 stage web" < "$BATS_TEST_TMPDIR/web.crt" >/dev/null
  rm "$R/valid"
  run agent "1 activate fake generic web"
  [ "$status" -ne 0 ]; [[ "$output" == *"STEP|validate|fail"* && "$output" == *"RESULT|fail|validate"* ]]
  [ "$(sha256sum < "$R/etc/certs/web.crt")" = "$first" ]
  touch "$R/valid"

  issue web web.test; agent "1 stage web" < "$BATS_TEST_TMPDIR/web.crt" >/dev/null
  run agent "1 activate fake generic web"; [ "$status" -eq 0 ]
  second="$(sha256sum < "$R/etc/certs/web.crt")"
  [ "$second" != "$first" ]
  run agent "1 rollback fake generic web"
  [ "$status" -eq 0 ]; [ "$(sha256sum < "$R/etc/certs/web.crt")" = "$first" ]
  run agent "1 inventory"
  [[ "$output" == *"CERT|web|"* && "$output" == *"END"* ]]
  run agent "1 remove web"; [ "$status" -eq 0 ]; [ ! -e "$R/etc/certs/web.crt" ]; [ ! -e "$R/etc/certs/web.crt.prev" ]
}

@test "activate without cert ids puts only a staged trust bundle live" {
  run agent "1 activate fake generic";  [ "$status" -eq 64 ]; [[ "$output" == *"no cert ids"* ]]   # nothing staged
  agent "1 trust" < "$CAD/ca.crt" >/dev/null
  run agent "1 activate fake generic"
  [ "$status" -eq 0 ]; [[ "$output" == *"STEP|install|ok|trust bundle"* && "$output" == *"RESULT|ok|-"* ]]
  cmp "$CAD/ca.crt" "$R/etc/certs/root_ca.crt"
  run agent "1 rollback fake generic";  [ "$status" -eq 64 ]                                       # rollback always names certs
  # a failing validate puts the old bundle back
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$BATS_TEST_TMPDIR/n.key" -out "$BATS_TEST_TMPDIR/n.crt" \
    -subj "/CN=Next Root" -days 2 -addext basicConstraints=critical,CA:TRUE >/dev/null 2>&1
  cat "$CAD/ca.crt" "$BATS_TEST_TMPDIR/n.crt" > "$BATS_TEST_TMPDIR/bundle.pem"
  agent "1 trust" < "$BATS_TEST_TMPDIR/bundle.pem" >/dev/null
  rm "$R/valid"
  run agent "1 activate fake generic"
  [ "$status" -ne 0 ]; [[ "$output" == *"RESULT|fail|validate"* ]]
  cmp "$CAD/ca.crt" "$R/etc/certs/root_ca.crt"
}

@test "a service without a template on the node cannot be activated" {
  run agent "1 activate myapp generic x"
  [ "$status" -eq 3 ]; [[ "$output" == *"no reload command"* ]]
  run agent "1 activate nosuch nosuch x"
  [ "$status" -eq 3 ]; [[ "$output" == *"no service template"* ]]
}

@test "self-update is refused unless the node allows it" {
  run agent "1 self-update" <<< "payload"
  [ "$status" -eq 3 ]; [[ "$output" == *"disabled"* ]]
}
