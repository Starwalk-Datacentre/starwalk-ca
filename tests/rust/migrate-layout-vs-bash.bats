#!/usr/bin/env bats
# tests/rust/migrate-layout-vs-bash.bats — `ca migrate --layout`, Bash and Rust side by
# side: a v0.1/0.2 install (/opt/ca-style) moved into the FHS layout. No existing bats
# suite covers this verb (tests/unit/migrate.bats is --registry only), so this one does,
# against a throwaway fixture (nothing under /etc/ca, /var/lib/ca or /opt/ca is touched).
# Destructive per run, so each case: builds the fixture, snapshots it, runs Bash, captures,
# restores the snapshot, runs Rust, compares.
#
#   CA_BIN=<ca built with --features test-backend> bats tests/rust/migrate-layout-vs-bash.bats

load ../unit/helpers

setup() {
  [[ -n "${CA_BIN:-}" && -x "${CA_BIN:-}" ]] || { echo "set CA_BIN to a test build of the Rust ca" >&2; return 1; }
  LEG="$BATS_TEST_TMPDIR/opt_ca"
  ETC="$BATS_TEST_TMPDIR/etc_ca"
  STATE="$BATS_TEST_TMPDIR/var_lib_ca"
  mkdir -p "$LEG/config" "$LEG/keys"
  PKI="$BATS_TEST_TMPDIR/pki"; mkdir -p "$PKI"
  echo 'correct horse battery staple' > "$PKI/pass"
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$PKI/root.key" -out "$LEG/root.crt" \
    -subj "/CN=Test Root" -days 3650 -addext basicConstraints=critical,CA:TRUE -addext keyUsage=keyCertSign >/dev/null 2>&1
  openssl pkcs8 -topk8 -in "$PKI/root.key" -v2 aes-256-cbc -passout "file:$PKI/pass" -out "$PKI/root.pem" 2>/dev/null
  openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -in "$PKI/root.pem" -out "$LEG/root_ca_key.enc" -pass "file:$PKI/pass"
  cp "$PKI/pass" "$LEG/pass"
  printf 'CA_NAME="Legacy CA"\nCA_CERT="%s/root.crt"\nCA_CHAIN="%s/root.crt"\nCA_KEY_ENC="%s/root_ca_key.enc"\nCA_PASS_FILE="%s/pass"\n' \
    "$LEG" "$LEG" "$LEG" "$LEG" > "$LEG/config/ca.conf"
  cp "$REPO_ROOT/tests/fixtures/registry-v1.json" "$LEG/config/nodes.json"
  echo "node key material" > "$LEG/keys/outreach-01_ed25519"
  touch "$LEG/config/known_hosts"
  printf '{"schema":1}\n' > "$LEG/config/state.json"

  export CA_LEGACY_DIR="$LEG" CA_ETC_DIR="$ETC" CA_STATE_DIR="$STATE" CA_USER=ca
  export -n CA_HOME 2>/dev/null; unset CA_HOME
}

snap() {
  rm -rf "$BATS_TEST_TMPDIR/snap"; mkdir -p "$BATS_TEST_TMPDIR/snap"
  cp -a "$LEG" "$BATS_TEST_TMPDIR/snap/leg"
}
restore() {
  rm -rf "$LEG" "$ETC" "$STATE" "$LEG".migrated-* "$ETC".rolled-back-* "$STATE".rolled-back-*
  cp -a "$BATS_TEST_TMPDIR/snap/leg" "$LEG"
}
norm() {
  sed -E "s#$BATS_TEST_TMPDIR#<TMP>#g; s/[0-9]{8}T[0-9]{6}Z/<TS>/g; s/[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]+Z/<TS>/g; s/by ca [0-9][^ ]* on/by ca <VERSION> on/"
}

@test "migrate --layout: bash and rust move the legacy install identically" {
  snap
  run --separate-stderr env -u CA_BIN "$REPO_ROOT/ca" migrate --layout --yes
  b_status=$status
  echo "$output" | norm > "$BATS_TEST_TMPDIR/b.out"
  [ -f "$ETC/ca.conf" ]
  sed -E "s#$LEG#<LEG>#g; s#$ETC#<ETC>#g; s#$STATE#<STATE>#g; s/by ca [0-9][^ ]* on/by ca <VERSION> on/; s/[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]+Z/<TS>/" "$ETC/ca.conf" > "$BATS_TEST_TMPDIR/b.conf"
  jq -S 'del(.schema)' "$STATE/registry.json" > "$BATS_TEST_TMPDIR/b.reg"
  b_pass="$(cat "$STATE/secrets/ca-pass" 2>/dev/null || echo MISSING)"
  compgen -G "$LEG.migrated-*" >/dev/null

  restore
  run --separate-stderr "$CA_BIN" migrate --layout --yes
  r_status=$status
  echo "$output" | norm > "$BATS_TEST_TMPDIR/r.out"
  diff "$BATS_TEST_TMPDIR/b.out" "$BATS_TEST_TMPDIR/r.out"
  [ "$b_status" -eq "$r_status" ]
  sed -E "s#$LEG#<LEG>#g; s#$ETC#<ETC>#g; s#$STATE#<STATE>#g; s/by ca [0-9][^ ]* on/by ca <VERSION> on/; s/[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]+Z/<TS>/" "$ETC/ca.conf" > "$BATS_TEST_TMPDIR/r.conf"
  diff "$BATS_TEST_TMPDIR/b.conf" "$BATS_TEST_TMPDIR/r.conf"
  jq -S 'del(.schema)' "$STATE/registry.json" > "$BATS_TEST_TMPDIR/r.reg"
  diff "$BATS_TEST_TMPDIR/b.reg" "$BATS_TEST_TMPDIR/r.reg"
  r_pass="$(cat "$STATE/secrets/ca-pass" 2>/dev/null || echo MISSING)"
  [ "$b_pass" = "$r_pass" ]
  [ -f "$STATE/keys/outreach-01_ed25519" ]
  [ -f "$STATE/keys/root_ca_key.enc" ]
  [ -f "$STATE/pki/certs/root_ca.crt" ]
  [ ! -f "$ETC/ca.conf.old" ]
  compgen -G "$LEG.migrated-*" >/dev/null
}

@test "migrate --layout: refuses when the new layout already exists, or nothing to migrate" {
  mkdir -p "$ETC"; touch "$ETC/ca.conf"
  run "$CA_BIN" migrate --layout --yes
  [ "$status" -eq 3 ]; [[ "$output" == *"already exists"* ]]
  rm -f "$ETC/ca.conf"
  run "$CA_BIN" migrate --layout --yes --dry-run
  [ "$status" -eq 0 ]
  run "$REPO_ROOT/ca" migrate --layout --yes --dry-run
  [ "$status" -eq 0 ]
  rm -rf "$LEG"
  run "$CA_BIN" migrate --layout --yes
  [ "$status" -eq 3 ]; [[ "$output" == *"No v0.1/0.2 install"* ]]
  run "$REPO_ROOT/ca" migrate --layout --yes
  [ "$status" -eq 3 ]; [[ "$output" == *"No v0.1/0.2 install"* ]]
}

@test "migrate --layout: a step-style PKI directory is copied, and its config paths rewritten" {
  STEPSRC="$BATS_TEST_TMPDIR/dot_step"
  mkdir -p "$STEPSRC/certs" "$STEPSRC/config"
  cp "$LEG/root.crt" "$STEPSRC/certs/root_ca.crt"
  printf '{"root": "%s/certs/root_ca.crt", "note": "%s/secrets"}\n' "$STEPSRC" "$STEPSRC" > "$STEPSRC/config/ca.json"
  sed -i "s#$LEG/root.crt#$STEPSRC/certs/root_ca.crt#" "$LEG/config/ca.conf"
  snap
  cp -a "$STEPSRC" "$BATS_TEST_TMPDIR/snap/step"

  run --separate-stderr env -u CA_BIN "$REPO_ROOT/ca" migrate --layout --yes
  [ "$status" -eq 0 ]
  [ -f "$STATE/pki/certs/root_ca.crt" ]
  grep -q "$STATE/pki/secrets" "$STATE/pki/config/ca.json"
  run ! grep -q "$STEPSRC" "$STATE/pki/config/ca.json"
  [ -f "$STEPSRC/certs/root_ca.crt" ]   # the original step dir is untouched (copied, not moved)

  restore
  rm -rf "$STEPSRC"; cp -a "$BATS_TEST_TMPDIR/snap/step" "$STEPSRC"
  run --separate-stderr "$CA_BIN" migrate --layout --yes
  [ "$status" -eq 0 ]
  [ -f "$STATE/pki/certs/root_ca.crt" ]
  grep -q "$STATE/pki/secrets" "$STATE/pki/config/ca.json"
  run ! grep -q "$STEPSRC" "$STATE/pki/config/ca.json"
  [ -f "$STEPSRC/certs/root_ca.crt" ]
}
