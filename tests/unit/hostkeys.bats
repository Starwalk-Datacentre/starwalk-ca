#!/usr/bin/env bats
# ca node pin: trust on first use, an expected fingerprint, and a host key that changes.
# ssh-keyscan is a stub that answers with the key in $FAKE/hostkeys (no network).

load helpers

setup() {
  setup_ca_home
  seed_nodes app-01
  setup_fake_nodes 10.0.0.1
  mkdir -p "$FAKE/hostkeys"
  cat > "$FAKE/bin/ssh-keyscan" <<'STUB'
#!/bin/bash
host="${*: -1}"
f="$FAKE/hostkeys/$host.pub"
[[ -f "$f" ]] || exit 0
echo "$host $(cut -d' ' -f1,2 "$f")"
STUB
  chmod +x "$FAKE/bin/ssh-keyscan"
  KH="$CA_HOME/config/known_hosts"
  rm -f "$KH"
  newkey a; serve 10.0.0.1 a
  FP="$(fp a)"
}

newkey() { rm -f "$FAKE/hostkeys/$1" "$FAKE/hostkeys/$1.pub"; ssh-keygen -q -t ed25519 -N "" -f "$FAKE/hostkeys/$1" -C ""; }
serve() { cp "$FAKE/hostkeys/$2.pub" "$FAKE/hostkeys/$1.pub"; }     # serve <ip> <key>: that host presents <key>
fp() { ssh-keygen -lf "$FAKE/hostkeys/$1.pub" | awk '{print $2}'; }
pinned() { [ -s "$KH" ] && grep -c '^10.0.0.1 ssh-ed25519 ' "$KH"; }

@test "trust on first use with --yes pins the key" {
  run "$CA" node pin app-01 --yes </dev/null
  [ "$status" -eq 0 ]
  [ "$(pinned)" = 1 ]
  [ "$(registry -r '.nodes[0].host_key_fp')" = "$FP" ]
}

@test "an expected fingerprint pins without a prompt" {
  run "$CA" node pin app-01 --host-key-fp "$FP" </dev/null
  [ "$status" -eq 0 ]
  [ "$(pinned)" = 1 ]
}

@test "a wrong expected fingerprint is refused and nothing is pinned" {
  run "$CA" node pin app-01 --host-key-fp SHA256:not-the-real-one </dev/null
  [ "$status" -ne 0 ]
  [ ! -s "$KH" ]
}

@test "no terminal, no --yes and no fingerprint: it will not trust blindly" {
  run "$CA" node pin app-01 </dev/null
  [ "$status" -eq 64 ]
  [ ! -s "$KH" ]
}

@test "pinning the same key again changes nothing" {
  "$CA" node pin app-01 --yes </dev/null
  run "$CA" node pin app-01 --yes </dev/null
  [ "$status" -eq 0 ]
  [ "$(pinned)" = 1 ]
  [ "$(grep -c . "$KH")" -eq 1 ]
}

@test "a changed host key is refused, and nothing is replaced (possible MITM)" {
  "$CA" node pin app-01 --yes </dev/null
  before="$(cat "$KH")"
  newkey b; serve 10.0.0.1 b
  run --separate-stderr "$CA" node pin app-01 --yes </dev/null
  [ "$status" -ne 0 ]
  [ "$(cat "$KH")" = "$before" ]
  # even a fingerprint that names the new key does not replace a pin by itself
  run "$CA" node pin app-01 --host-key-fp "$(fp b)" </dev/null
  [ "$status" -ne 0 ]
  [ "$(cat "$KH")" = "$before" ]
}

@test "--reset forgets the pin, and the new key is accepted only when named" {
  "$CA" node pin app-01 --yes </dev/null
  newkey b; serve 10.0.0.1 b
  run "$CA" node pin app-01 --reset --host-key-fp SHA256:wrong --yes </dev/null
  [ "$status" -ne 0 ]
  run "$CA" node pin app-01 --reset --yes --host-key-fp "$(fp b)" </dev/null
  [ "$status" -eq 0 ]
  [ "$(pinned)" = 1 ]
  grep -q "$(cut -d' ' -f2 "$FAKE/hostkeys/b.pub")" "$KH"
  ! grep -q "$(cut -d' ' -f2 "$FAKE/hostkeys/a.pub")" "$KH"
}

@test "--reset keeps the old pin until the new key is confirmed: a refusal, a silent node and a missing yes change nothing" {
  "$CA" node pin app-01 --yes </dev/null
  before="$(cat "$KH")"
  newkey b; serve 10.0.0.1 b
  run "$CA" node pin app-01 --reset --host-key-fp SHA256:wrong --yes </dev/null
  [ "$status" -ne 0 ]; [ "$(cat "$KH")" = "$before" ]
  rm "$FAKE/hostkeys/10.0.0.1.pub"                                   # the node does not answer
  run "$CA" node pin app-01 --reset --yes </dev/null
  [ "$status" -ne 0 ]; [ "$(cat "$KH")" = "$before" ]
  serve 10.0.0.1 b
  run "$CA" node pin app-01 --reset </dev/null                        # no terminal and no --yes: it will not decide
  [ "$status" -ne 0 ]; [ "$(cat "$KH")" = "$before" ]
  run "$CA" node pin app-01 --reset --yes --host-key-fp "$(fp b)" </dev/null
  [ "$status" -eq 0 ]
  ! grep -q "$(cut -d' ' -f2 "$FAKE/hostkeys/a.pub")" "$KH"
  [ "$(pinned)" = 1 ]
}

@test "doctor fails a node with no pin and does not contact it" {
  make_pki
  run "$CA" doctor --json
  [ "$(jq -r '[.checks[] | select(.id == "app-01.hostkey")][0].status' <<< "$output")" = fail ]
  [ "$(jq -r '[.checks[] | select(.id == "app-01.reach" or .id == "app-01.agent")] | length' <<< "$output")" = 0 ]
  "$CA" node pin app-01 --yes </dev/null
  run "$CA" doctor --json
  [ "$(jq -r '[.checks[] | select(.id == "app-01.hostkey")] | length' <<< "$output")" = 0 ]
}

@test "no command trusts a host key on first contact" {
  run grep -rn "AcceptNew" "$REPO_ROOT/crates/ca-cli/src"
  [ "$status" -eq 1 ]
}
