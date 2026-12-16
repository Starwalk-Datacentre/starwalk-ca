#!/usr/bin/env bats
# A compromised or broken node, as the control plane sees it: it hangs, floods one huge line or
# sends nonsense, and none of that may stop the run, hide the failure or pass for a healthy node.
# The fake node is a script (helpers.bash: $FAKE/hostile.<ip>) that answers in place of the agent.
# The same limits are exercised against the real SSH client in crates/ca-ssh (cargo test).

load helpers

setup() { setup_ca_home; }

# two enrolled agent nodes with a route between them
two_nodes() {
  seed_nodes outreach-01 app-01
  make_pki
  setup_fake_nodes 10.0.0.1 10.0.0.2
  agent_nodes
  "$CA" route add web --domain web.test --outreach outreach-01 --app app-01 --app-ip 10.0.0.2 -q
}

@test "one enormous line from a node is cut, and the failure is still recorded" {
  two_nodes
  echo 'head -c 3000000 /dev/zero | tr "\0" A; exit 255' > "$FAKE/hostile.10.0.0.1"
  run "$CA" renew --all --parallel 1
  [ "$status" -eq 1 ]
  [[ "$output" != *"Argument list too long"* && "$output" != *"worker stopped"* ]]
  [ "$(state '.nodes["outreach-01"].reachable')" = false ]
  [ -f "$FAKE/nodes/10.0.0.2/etc/certs/app_web.crt" ]
}

@test "a node that hangs fails alone: the others are still renewed, and it counts as unreachable" {
  two_nodes
  echo 'exec sleep 60' > "$FAKE/hostile.10.0.0.1"
  CA_SSH_COMMAND_TIMEOUT=8 run "$CA" renew --all --parallel 1
  [ "$status" -eq 1 ]
  [ -f "$FAKE/nodes/10.0.0.2/etc/certs/app_web.crt" ]
  [ "$(state '.nodes["outreach-01"].reachable')" = false ]
}

@test "a node that sends nonsense is reported as failing, not left out or shown as reachable" {
  two_nodes
  for ip in 10.0.0.1 10.0.0.2; do
    echo 'printf "CERT|x|not-a-number|y|z\nTIME|1\nEND\n"' > "$FAKE/hostile.$ip"
  done
  run --separate-stderr "$CA" status --live --check --json
  [ "$status" -eq 1 ]
  [ "$(jq -c '[.nodes[].error] | unique' <<< "$output")" = '["the node sent an unreadable reply"]' ]
  [ "$(jq -c '.summary.nodes | [.reachable, .unreachable]' <<< "$output")" = '[0,2]' ]
  [ "$(jq .problems <<< "$output")" -eq 2 ]
  run "$CA" status --live
  [[ "$output" == *"ssh/agent failed"* ]]; ! grep -qE "^ok +(outreach-01|app-01) " <<< "$output"
}
