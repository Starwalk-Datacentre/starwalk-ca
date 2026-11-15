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
  [ "$(state -c '.certs["outreach_web.test"] | [.failures, (.last_error | length > 0)]')" = '[1,true]' ]
  [ "$(state -r '.certs.app_web.failures')" = 0 ]
  [ -f "$FAKE/nodes/10.0.0.2/etc/certs/app_web.crt" ]
  [ ! -e "$FAKE/nodes/10.0.0.1/etc/certs/outreach_web.test.crt" ]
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
  run "$CA" renew --all --parallel 4
  [ "$status" -eq 1 ]
  [[ "$output" == *"[~] g-n3"* && "$output" == *"halted"* ]]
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

@test "retry_transient retries only on exit 255" {
  load_libs
  CA_RETRY_DELAY=0 CA_RETRIES=2
  n=0; flaky() { n=$((n + 1)); (( n >= 3 )) && return 0; return 255; }
  run retry_transient flaky; [ "$status" -eq 0 ]
  n=0; refused() { n=$((n + 1)); return 1; }
  run retry_transient refused; [ "$status" -eq 1 ]
  n=0; always() { n=$((n + 1)); return 255; }
  run retry_transient always;  [ "$status" -eq 255 ]
}

@test "renew_plan: nodes sharing a group are one job, in registry order" {
  load_libs; source "$REPO_ROOT/lib/renew.sh"
  certs='[{"id":"a","node":"n1","service":"s","group":"g"},{"id":"b","node":"n2","service":"s","group":"g"},
          {"id":"c","node":"n3","service":"s","group":null},{"id":"d","node":"n1","service":"t","group":null},
          {"id":"e","node":"n4","service":"s","group":"h"},{"id":"f","node":"n3","service":"s","group":"h"}]'
  plan="$(renew_plan "$certs" '["n4","n3","n2","n1"]')"
  # g joins n1+n2; h joins n3+n4; each job lists its nodes in registry order
  [ "$(jq -c 'map(.nodes | map(.node))' <<< "$plan")" = '[["n4","n3"],["n2","n1"]]' ]
  [ "$(jq -c '.[1].nodes[1].batches | map([.service, (.certs | map(.id))])' <<< "$plan")" = '[["s",["a"]],["t",["d"]]]' ]
}

@test "renew_plan: nodes on the same host and login are one job (they share an agent)" {
  load_libs; source "$REPO_ROOT/lib/renew.sh"
  certs='[{"id":"a","node":"web","service":"s"},{"id":"b","node":"db","service":"s"},{"id":"c","node":"other","service":"s"}]'
  targets='{"web":"10.0.0.5:22:cert","db":"10.0.0.5:22:cert","other":"10.0.0.6:22:cert"}'
  plan="$(renew_plan "$certs" '["web","db","other"]' "$targets")"
  [ "$(jq -c 'map(.nodes | map(.node))' <<< "$plan")" = '[["web","db"],["other"]]' ]
  # a different port or login is a different agent
  targets='{"web":"10.0.0.5:22:cert","db":"10.0.0.5:2222:cert","other":"10.0.0.6:22:cert"}'
  [ "$(renew_plan "$certs" '["web","db","other"]' "$targets" | jq -c 'map(.nodes | map(.node))')" = '[["web"],["db"],["other"]]' ]
}

@test "two nodes on one host do not share an ssh connection" {
  jq '.nodes[1].ip = "10.0.0.1"' "$CA_HOME/config/nodes.json" > "$BATS_TEST_TMPDIR/r" && mv "$BATS_TEST_TMPDIR/r" "$CA_HOME/config/nodes.json"
  run --separate-stderr "$CA" renew --all --dry-run --json
  [ "$(jq -c '.jobs | map(.nodes)' <<< "$output")" = '[["outreach-01","app-01"]]' ]
  load_libs
  _ssh_opts accept-new yes outreach-01; a="${SSH_OPTS[*]}"
  _ssh_opts accept-new yes app-01;      b="${SSH_OPTS[*]}"
  [ "$a" != "$b" ]; [[ "$a" == *"ControlPath=$CA_RUN_DIR/ssh-%C-"* ]]
}
