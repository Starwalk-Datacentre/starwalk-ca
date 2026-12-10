#!/usr/bin/env bats
# A compromised node: what our connection lends it, and what it can send back.

load helpers

setup() {
  setup_ca_home; load_libs
  BIN="$BATS_TEST_TMPDIR/bin"; mkdir -p "$BIN"
  _ssh_prepare
}

# node_does <script> — what "ssh" does from now on
node_does() { printf '#!/bin/bash\n%s\n' "$1" > "$BIN/ssh"; chmod +x "$BIN/ssh"; PATH="$BIN:$PATH"; }

@test "whatever ssh_config on this host says, a node is lent nothing" {
  cat > "$BATS_TEST_TMPDIR/ssh_config" <<CFG
Host *
  ForwardAgent yes
  ForwardX11 yes
  ForwardX11Trusted yes
  PermitLocalCommand yes
  PreferredAuthentications gssapi-with-mic,hostbased,publickey
  LocalCommand true
  LocalForward 8080 localhost:80
  RemoteForward 9090 localhost:22
CFG
  _ssh_opts
  run ssh -G -F "$BATS_TEST_TMPDIR/ssh_config" "${SSH_OPTS[@]}" cert@node.test
  [ "$status" -eq 0 ]
  for want in 'forwardagent no' 'forwardx11 no' 'permitlocalcommand no' 'clearallforwardings yes' 'identitiesonly yes' 'preferredauthentications publickey'; do
    grep -qx "$want" <<< "$output" || { echo "missing: $want"; false; }
  done
  [ "$(grep -cE '^(local|remote)forward ' <<< "$output")" -eq 0 ]
}

@test "every kind of connection carries those options" {
  seed_nodes web-01
  node_does 'echo "$@"'
  printf '#!/bin/bash\nshift\nexec "$@"\n' > "$BIN/sshpass"; chmod +x "$BIN/sshpass"
  for out in "$(node_ssh web-01 true)" "$(key_ssh /k h 22 u true)" \
             "$(BOOTSTRAP_IDENTITY=/k bootstrap_ssh h 22 u true)" "$(bootstrap_ssh h 22 u true)"; do
    [[ "$out" == *"ForwardAgent=no"* && "$out" == *"ForwardX11=no"* && "$out" == *"ClearAllForwardings=yes"* ]]
  done
}

@test "terminal escape sequences from a node are removed, the exit code is kept" {
  node_does 'printf "ok\033]52;c;ZXZpbA==\007\033[2Jfine\r\n\302\2332J\n"; printf "\033[31mbad\n" >&2; exit 3'
  run --separate-stderr key_ssh /k h 22 u true
  [ "$status" -eq 3 ]
  [ "$output" = $'ok]52;c;ZXZpbA==[2Jfine\n2J' ]
  [ "$stderr" = '[31mbad' ]
}

@test "stdin, tabs and non-ASCII text pass through unchanged" {
  node_does 'cat; printf "\ttab — ✓ é\n"'
  out="$(echo payload | key_ssh /k h 22 u true)"
  [ "$out" = $'payload\n\ttab — ✓ é' ]
}

@test "a node that never finishes answering is dropped" {
  node_does 'echo partial; exec sleep 60'
  SECONDS=0
  CA_SSH_COMMAND_TIMEOUT=1 run --separate-stderr key_ssh /k h 22 u true
  [ "$status" -eq 124 ]
  [[ "$stderr" == *"no complete answer within 1s"* ]]
  (( SECONDS < 20 ))
}

@test "a node that floods the connection is cut off" {
  node_does 'head -c 5000000 /dev/zero | tr "\0" A'
  CA_SSH_MAX_OUTPUT=1000
  out="$(key_ssh /k h 22 u true)" || true
  [ "${#out}" -eq 1000 ]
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

# two enrolled agent nodes with a route between them
two_nodes() {
  seed_nodes outreach-01 app-01
  make_pki
  setup_fake_nodes 10.0.0.1 10.0.0.2
  agent_nodes
  "$CA" route add web --domain web.test --outreach outreach-01 --app app-01 --app-ip 10.0.0.2 -q
}

@test "a node that hangs fails alone: the others are still renewed, and it counts as unreachable" {
  two_nodes
  echo 'exec sleep 60' > "$FAKE/hostile.10.0.0.1"
  CA_SSH_COMMAND_TIMEOUT=2 run "$CA" renew --all --parallel 1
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
  [[ "$output" == *"ssh/agent failed"* && "$output" != *"✓ reachable"* ]]
}
