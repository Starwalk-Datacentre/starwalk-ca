#!/usr/bin/env bats
# lib/ssh.sh — host key pinning (ssh-keyscan is stubbed; no network)

load helpers

setup() {
  setup_ca_home; load_libs
  mkdir -p "$BATS_TEST_TMPDIR/bin"
  ssh-keygen -q -t ed25519 -N "" -f "$BATS_TEST_TMPDIR/hostkey"
  cat > "$BATS_TEST_TMPDIR/bin/ssh-keyscan" <<STUB
#!/bin/bash
echo "# fake keyscan"
echo "fakehost \$(cat "$BATS_TEST_TMPDIR/hostkey.pub" | cut -d' ' -f1,2)"
STUB
  chmod +x "$BATS_TEST_TMPDIR/bin/ssh-keyscan"
  PATH="$BATS_TEST_TMPDIR/bin:$PATH"
  FP="$(ssh-keygen -lf "$BATS_TEST_TMPDIR/hostkey.pub" | awk '{print $2}')"
}

rotate_host_key() {
  rm -f "$BATS_TEST_TMPDIR/hostkey" "$BATS_TEST_TMPDIR/hostkey.pub"
  ssh-keygen -q -t ed25519 -N "" -f "$BATS_TEST_TMPDIR/hostkey"
}

@test "TOFU with --yes pins the key for the bootstrap and the regular port" {
  CA_YES=true
  ssh_pin 10.0.0.1 2222 "" 22
  grep -q '^\[10.0.0.1\]:2222 ssh-ed25519 ' "$CA_KNOWN_HOSTS"
  grep -q '^10.0.0.1 ssh-ed25519 ' "$CA_KNOWN_HOSTS"
}

@test "expected fingerprint pins without a prompt" {
  run ssh_pin 10.0.0.1 22 "$FP" </dev/null
  [ "$status" -eq 0 ] && [[ "$output" == *"matches the expected fingerprint"* ]]
}

@test "wrong expected fingerprint is refused and nothing is pinned" {
  run ssh_pin 10.0.0.1 22 "SHA256:not-the-real-one"
  [ "$status" -eq 1 ] && [ ! -s "$CA_KNOWN_HOSTS" ]
}

@test "no terminal, no --yes, no fingerprint: refuses to trust blindly" {
  run ssh_pin 10.0.0.1 22 "" </dev/null
  [ "$status" -eq 64 ] && [ ! -s "$CA_KNOWN_HOSTS" ]
}

@test "re-pinning the same key is a no-op" {
  CA_YES=true; ssh_pin 10.0.0.1 22 ""
  run ssh_pin 10.0.0.1 22 ""
  [ "$status" -eq 0 ] && [[ "$output" == *"already pinned"* ]]
  [ "$(grep -c . "$CA_KNOWN_HOSTS")" -eq 1 ]
}

@test "a changed host key is refused (possible MITM)" {
  CA_YES=true; ssh_pin 10.0.0.1 22 ""
  rotate_host_key
  run ssh_pin 10.0.0.1 22 ""
  [ "$status" -eq 1 ] && [[ "$output" == *"HOST KEY CHANGED"* ]]
}

@test "unpin then pin accepts the new key" {
  CA_YES=true; ssh_pin 10.0.0.1 22 ""
  rotate_host_key
  ssh_unpin 10.0.0.1 22
  ssh_pin 10.0.0.1 22 ""
  [ "$(ssh_pinned_keys 10.0.0.1 22 | ssh_fingerprints)" = "$(ssh-keygen -lf "$BATS_TEST_TMPDIR/hostkey.pub" | awk '{print $2}')" ]
}

@test "ssh options never disable host key checking" {
  _ssh_opts
  [[ " ${SSH_OPTS[*]} " != *"StrictHostKeyChecking=no"* ]]
  [[ " ${SSH_OPTS[*]} " != *"UserKnownHostsFile=/dev/null"* ]]
  [[ " ${SSH_OPTS[*]} " == *"UserKnownHostsFile=$CA_KNOWN_HOSTS"* ]]
}

@test "ssh_q round-trips a public key line through a remote shell" {
  key="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample ca@node 1"
  # what the remote side sees after ssh joins args and bash re-splits them
  out="$(bash -c "set -- $(ssh_q cert "$key"); printf '%s|' \"\$@\"")"
  [ "$out" = "cert|$key|" ]
}

@test "key_ssh disables multiplexing instead of appending a no-op option" {
  _ssh_opts yes no
  [[ " ${SSH_OPTS[*]} " == *"ControlMaster=no"* ]] && [[ " ${SSH_OPTS[*]} " != *"ControlMaster=auto"* ]]
}
