#!/usr/bin/env bats
# The renewal engine: due selection, jobs and rolling groups, parallel nodes,
# retries, isolation and exit codes — against the real agent behind a fake ssh.

load helpers

setup() {
  setup_ca_home
  seed_nodes outreach-01 app-01
  make_pki
  setup_fake_nodes 10.0.0.1 10.0.0.2
  agent_nodes
  "$CA" route add web --domain web.test --outreach outreach-01 --app app-01 --app-ip 10.0.0.2 -q
}

crt_count() { grep -c 'BEGIN CERTIFICATE' "$1"; }
# the intermediate again, with <days> left: a CA that is about to end
short_intermediate() {
  openssl x509 -req -in "$PKI/int.csr" -CA "$PKI/root.crt" -CAkey "$PKI/root.key" -set_serial 3 -days "$1" \
    -extfile "$PKI/int.ext" -out "$PKI/int.crt" >/dev/null 2>&1
}
enddate() { openssl x509 -enddate -noout -in "$1" | cut -d= -f2; }

@test "renew --all issues intermediate-signed chains and records state" {
  run "$CA" renew --all --parallel 1
  [ "$status" -eq 0 ]; [[ "$output" == *"2 renewed, 0 failed"* ]]
  for n in 1:outreach_web.test 2:app_web; do
    f="$FAKE/nodes/10.0.0.${n%%:*}/etc/certs/${n#*:}.crt"
    [ "$(crt_count "$f")" -eq 2 ]                                  # leaf + intermediate
    [ -f "${f%.crt}.key" ]
    openssl verify -CAfile "$PKI/root.crt" -untrusted "$f" "$f" >/dev/null
  done
  [ "$(state '[.certs[] | .signed_by] | unique')" = '["intermediate"]' ]
  [ "$(state '.last_run | [.renewed, .failed, .halted]')" = '[2,0,0]' ]
  # keys were generated on the nodes: nothing private on the control plane
  [ -z "$(find "$CA_HOME/issued" -name '*.key')" ]
}

@test "a certificate never outlives the CA that signs it, and says so" {
  short_intermediate 3                                          # the default profile asks for 7 days
  run "$CA" renew --all --parallel 1
  [ "$status" -eq 0 ]; [[ "$output" == *"2 renewed, 0 failed"* ]]
  [[ "$output" == *"the day the signing CA expires"* ]]
  f="$FAKE/nodes/10.0.0.2/etc/certs/app_web.crt"
  [ "$(enddate "$f")" = "$(enddate "$PKI/int.crt")" ]
  openssl verify -CAfile "$PKI/root.crt" -untrusted "$f" "$f" >/dev/null
}

@test "a certificate that already ends with its CA is not issued again on every tick" {
  short_intermediate 2                                          # inside the 56h renewal window from the start
  "$CA" renew --all -q
  serial="$(state -r '.certs.app_web.serial')"
  run "$CA" renew --due
  [ "$status" -eq 0 ]; [[ "$output" == *"Nothing is due"* ]]
  [ "$(state -r '.certs.app_web.serial')" = "$serial" ]
  run --separate-stderr "$CA" renew --due --dry-run --json
  [ "$(jq -c '[.certs[].id]' <<< "$output")" = '[]' ]
}

@test "a CA that has expired issues nothing, and nothing is written" {
  short_intermediate 0                                          # ends the moment it begins
  run "$CA" renew --all
  [ "$status" -ne 0 ]; [[ "$output" == *"expired"* ]]
  [ -z "$(find "$CA_HOME/issued" -name '*.crt')" ]
}

@test "root-signed when no intermediate is configured" {
  make_pki root
  run "$CA" renew --all
  [ "$status" -eq 0 ]; [[ "$output" == *"signing with the root CA"* ]]
  [ "$(crt_count "$FAKE/nodes/10.0.0.2/etc/certs/app_web.crt")" -eq 1 ]
  [ "$(state '[.certs[].signed_by] | unique')" = '["root"]' ]
}

@test "--due skips fresh certs and renews the ones inside their window" {
  "$CA" renew --all -q
  serial_a="$(state -r '.certs.app_web.serial')"; serial_o="$(state -r '.certs["outreach_web.test"].serial')"
  run "$CA" renew --due
  [ "$status" -eq 0 ]; [[ "$output" == *"Nothing is due"* ]]
  [ "$(state -r '.certs.app_web.serial')" = "$serial_a" ]

  # 10 hours left of a 7d/56h-window cert: due
  jq --arg t "$(date -u -d '+10 hours' +%Y-%m-%dT%H:%M:%SZ)" '.certs.app_web.not_after = $t' "$CA_HOME/config/state.json" > "$BATS_TEST_TMPDIR/s"
  mv "$BATS_TEST_TMPDIR/s" "$CA_HOME/config/state.json"
  run "$CA" renew --due
  [ "$status" -eq 0 ]; [[ "$output" == *"1 renewed"* ]]
  [ "$(state -r '.certs.app_web.serial')" != "$serial_a" ]
  [ "$(state -r '.certs["outreach_web.test"].serial')" = "$serial_o" ]
}

@test "--due selects never-issued certs; combines with a selector" {
  run --separate-stderr "$CA" renew --due --dry-run --json
  [ "$status" -eq 0 ]; [ "$(jq -c '[.certs[].due_reason] | unique' <<< "$output")" = '["never issued"]' ]
  run --separate-stderr "$CA" renew --due --node app-01 --dry-run --json
  [ "$(jq -c '[.certs[].id]' <<< "$output")" = '["app_web"]' ]
}

@test "--due while another run is active exits 0; --all exits 3" {
  exec 9>"$CA_HOME/config/.renew.lock"; flock 9
  run "$CA" renew --due;  [ "$status" -eq 0 ]; [[ "$output" == *"still running"* ]]
  run "$CA" renew --all;  [ "$status" -eq 3 ]
}

@test "--parallel is validated" {
  run "$CA" renew --all --parallel 0;   [ "$status" -eq 64 ]
  run "$CA" renew --all --parallel 33;  [ "$status" -eq 64 ]
  run "$CA" renew --all --parallel x;   [ "$status" -eq 64 ]
}

@test "an unreachable node fails its certs only; exit 1, failure recorded" {
  touch "$FAKE/down.10.0.0.1"
  run "$CA" renew --all
  [ "$status" -eq 1 ]
  [[ "$output" == *"1 renewed, 1 failed"* && "$output" == *"Connection refused"* ]]
  [ "$(state -c '.certs["outreach_web.test"] | [.failures, (.last_error | length > 0), .failed_step]')" = '[1,true,"connect"]' ]
  [ "$("$CA" status --json | jq -c '[.certs[] | .failed_step]')" = '["connect",null]' ]
  [ "$(state -r '.certs.app_web.failures')" = 0 ]
  [ -f "$FAKE/nodes/10.0.0.2/etc/certs/app_web.crt" ]
  [ ! -e "$FAKE/nodes/10.0.0.1/etc/certs/outreach_web.test.crt" ]
}

@test "the step a renewal failed at is recorded by name, and forgotten once it works" {
  "$CA" renew --all -q
  step() { state -r '.certs.app_web.failed_step'; }
  [ "$(step)" = null ]
  local s t="$FAKE/nodes/10.0.0.2/etc/ca-agent/services/nginx.conf"; cp "$t" "$BATS_TEST_TMPDIR/keep"
  for s in validate reload health; do
    sed "s/^$s *=.*/$s = false/" "$BATS_TEST_TMPDIR/keep" > "$t"; grep -q "^$s = false" "$t"
    run "$CA" renew --cert app_web; echo "$output"; [ "$status" -ne 0 ]
    [ "$(step)" = "$s" ]
  done
  cp "$BATS_TEST_TMPDIR/keep" "$t"
  "$CA" renew --cert app_web -q
  [ "$(state -c '.certs.app_web | [.failures, .last_error, .failed_step]')" = '[0,null,null]' ]
  # a 2.3 standby that took over clears last_error only: then nothing is shown to have failed
  jq '.certs.app_web.failed_step = "reload"' "$CA_HOME/config/state.json" > "$BATS_TEST_TMPDIR/st"; cat "$BATS_TEST_TMPDIR/st" > "$CA_HOME/config/state.json"
  [ "$("$CA" status --json | jq -r '.certs[] | select(.id == "app_web").failed_step')" = null ]
}

@test "a node that does not answer is told once, with what to run when it is back" {
  touch "$FAKE/down.10.0.0.1"
  run "$CA" renew --all
  [ "$status" -eq 1 ]
  # the cause once in the node's section (the summary repeats it per cert), not once per try
  [ "$(grep -c 'Connection refused' <<< "$output")" -le 2 ]
  [[ "$output" == *"outreach-01 did not answer: "* && "$output" == *"(tried 3 times)"* ]]
  [[ "$output" == *"once it is back: ca renew --node outreach-01"* ]]
  # what is recorded for the cert is the cause, as before
  [[ "$(state -r '.certs["outreach_web.test"].last_error')" == "agent on outreach-01: ssh failed"* ]]
}

@test "nothing succeeding exits 2" {
  touch "$FAKE/down.10.0.0.1" "$FAKE/down.10.0.0.2"
  run "$CA" renew --all
  [ "$status" -eq 2 ]
}

@test "transient ssh failures are retried with backoff" {
  echo 2 > "$FAKE/flaky.10.0.0.1"
  run "$CA" renew --all
  [ "$status" -eq 0 ]; [[ "$output" == *"retry 1/2"* ]]
  [ -f "$FAKE/nodes/10.0.0.1/etc/certs/outreach_web.test.crt" ]
  echo 5 > "$FAKE/flaky.10.0.0.1"; CA_RETRIES=1 run "$CA" renew --all
  [ "$status" -eq 1 ]
}

@test "a failing validate rolls back that node and leaves the other renewed" {
  "$CA" renew --all -q
  before="$(sha256sum < "$FAKE/nodes/10.0.0.2/etc/certs/app_web.crt")"
  rm "$FAKE/nodes/10.0.0.2/valid"
  run "$CA" renew --all
  [ "$status" -eq 1 ]; [[ "$output" == *"validate failed"* ]]
  [ "$(sha256sum < "$FAKE/nodes/10.0.0.2/etc/certs/app_web.crt")" = "$before" ]   # old cert still served
  [ "$(state -r '.certs.app_web.failures')" = 1 ]
}

@test "a rolling group halts at its first failure; later members are untouched" {
  jq '.nodes += [{name: "n3", ip: "10.0.0.3", ssh_port: 22, cert_user: "cert", key: "/x", agent: "9.9.9",
                  services: [{name: "nginx", template: "nginx"}]}]' "$CA_HOME/config/nodes.json" > "$BATS_TEST_TMPDIR/r"
  mv "$BATS_TEST_TMPDIR/r" "$CA_HOME/config/nodes.json"
  setup_fake_nodes 10.0.0.1 10.0.0.2 10.0.0.3
  for n in outreach-01 app-01 n3; do
    "$CA" cert add "g-$n" --node "$n" --service nginx --type server --san "$n.test" --group pool -q
  done
  run --separate-stderr "$CA" renew --all --dry-run --json
  [ "$(jq -c '.jobs | map(.nodes)' <<< "$output")" = '[["outreach-01","app-01","n3"]]' ]

  rm "$FAKE/nodes/10.0.0.2/valid"                                  # the second member breaks
  run env LC_ALL=C "$CA" renew --all --parallel 4     # C locale: the plain ASCII marks
  [ "$status" -eq 1 ]
  [[ "$output" == *"! g-n3"* && "$output" == *"halted"* ]]
  [ -f "$FAKE/nodes/10.0.0.1/etc/certs/g-outreach-01.crt" ]        # first member renewed
  [ ! -e "$FAKE/nodes/10.0.0.2/etc/certs/g-app-01.crt" ]           # second rolled back
  [ ! -e "$FAKE/nodes/10.0.0.3/etc/certs/g-n3.crt" ]               # third never touched
  run grep '^10.0.0.3 ' "$FAKE/calls"; [ "$status" -ne 0 ]
  [ "$(state -c '.certs["g-n3"] // null')" = null ]                # halted is not a failure of its own
  [ "$(state -r '.certs["g-app-01"].failures')" = 1 ]
}

@test "independent nodes run side by side" {
  run --separate-stderr "$CA" renew --all --dry-run --json --parallel 2
  [ "$(jq -c '[.jobs[].nodes]' <<< "$output")" = '[["outreach-01"],["app-01"]]' ]
  run "$CA" renew --all --parallel 2
  [ "$status" -eq 0 ]; [[ "$output" == *"── outreach-01 ──"* && "$output" == *"── app-01 ──"* ]]
}

@test "the signing key is gone after a run, even a failed one" {
  touch "$FAKE/down.10.0.0.1" "$FAKE/down.10.0.0.2"
  "$CA" renew --all -q || true
  [ -z "$(find "$CA_HOME/run" -name 'key.*' 2>/dev/null)" ]
  [ -z "$(find "$CA_HOME/run" -maxdepth 1 -name 'renew.*' 2>/dev/null)" ]
}

@test "a mismatching intermediate key is refused before anything is issued" {
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -aes256 -pass "file:$PKI/pass" -out "$PKI/other.key" 2>/dev/null
  sed -i "s#int.key#other.key#" "$CA_HOME/config/ca.conf"
  run "$CA" renew --all
  [ "$status" -eq 3 ]; [[ "$output" == *"does not match"* ]]
  [ ! -e "$FAKE/calls" ]
}

@test "two nodes on one host do not share an ssh connection" {
  jq '.nodes[1].ip = "10.0.0.1"' "$CA_HOME/config/nodes.json" > "$BATS_TEST_TMPDIR/r" && mv "$BATS_TEST_TMPDIR/r" "$CA_HOME/config/nodes.json"
  run --separate-stderr "$CA" renew --all --dry-run --json
  [ "$(jq -c '.jobs | map(.nodes)' <<< "$output")" = '[["outreach-01","app-01"]]' ]
}
