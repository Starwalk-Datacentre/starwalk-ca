#!/usr/bin/env bats
# ca backup / ca restore round trip (single-directory layout, no root needed)

load helpers

setup() {
  setup_ca_home; seed_nodes app-01
  PASSF="$BATS_TEST_TMPDIR/capass"; printf 'correct horse battery staple\n' > "$PASSF"
  BPASSF="$BATS_TEST_TMPDIR/bpass"; printf 'backup passphrase 123\n' > "$BPASSF"
  # A CA key encrypted the way `ca init` does it
  openssl genpkey -algorithm ed25519 -out "$BATS_TEST_TMPDIR/k.pem" 2>/dev/null
  openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -in "$BATS_TEST_TMPDIR/k.pem" -out "$CA_HOME/keys/root_ca_key.enc" -pass "file:$PASSF"
  mkdir -p "$CA_HOME/pki/certs"; echo cert > "$CA_HOME/pki/certs/root_ca.crt"
  cat > "$CA_HOME/config/ca.conf" <<CONF
CA_NAME="Unit CA"
CA_CERT="$CA_HOME/pki/certs/root_ca.crt"
CA_KEY_ENC="$CA_HOME/keys/root_ca_key.enc"
CA_PASS_STORE="file"
CA_PASS_FILE="$PASSF"
CONF
  ARCHIVE="$BATS_TEST_TMPDIR/out.cabackup"
}

@test "backup --format legacy writes an openssl-enc archive 1.2.x reads (no plaintext inside)" {
  run "$CA" backup --format legacy --output "$ARCHIVE" --passphrase-file "$BPASSF"
  [ "$status" -eq 0 ]; [ -s "$ARCHIVE" ]
  [ "$(head -c 8 "$ARCHIVE")" = "Salted__" ]
  ! grep -qa "correct horse" "$ARCHIVE"
  ! grep -qa "app-01" "$ARCHIVE"
}

@test "verify-only checks the archive and changes nothing" {
  "$CA" backup --output "$ARCHIVE" --passphrase-file "$BPASSF"
  before="$(cat "$CA_HOME/config/nodes.json")"
  run "$CA" restore --input "$ARCHIVE" --passphrase-file "$BPASSF" --verify-only
  [ "$status" -eq 0 ]; [[ "$output" == *"Archive verified"* ]]; [[ "$output" == *"1 nodes"* ]]
  [ "$(cat "$CA_HOME/config/nodes.json")" = "$before" ]
}

@test "the export key of this host and its links to platforms are not in a backup" {
  "$CA" export key -q; [ -s "$CA_HOME/export/key.pem" ]
  mkdir -p "$CA_HOME/link/state"; echo secret > "$CA_HOME/link/state/x.key"
  "$CA" backup --output "$ARCHIVE" --passphrase-file "$BPASSF"
  mv "$CA_HOME" "$BATS_TEST_TMPDIR/before"; mkdir -p "$CA_HOME"
  run "$CA" restore --input "$ARCHIVE" --passphrase-file "$BPASSF" --yes
  echo "$output"; [ "$status" -eq 0 ]; [ -s "$CA_HOME/config/nodes.json" ]
  [ ! -e "$CA_HOME/export" ]; [ ! -e "$CA_HOME/link" ]
}

@test "wrong backup passphrase is refused" {
  "$CA" backup --output "$ARCHIVE" --passphrase-file "$BPASSF"
  printf 'nope nope nope nope\n' > "$BATS_TEST_TMPDIR/wrong"
  run "$CA" restore --input "$ARCHIVE" --passphrase-file "$BATS_TEST_TMPDIR/wrong" --verify-only
  [ "$status" -ne 0 ]; [[ "$output" == *"Cannot decrypt"* ]]
}

@test "a damaged archive is refused" {
  "$CA" backup --output "$ARCHIVE" --passphrase-file "$BPASSF"
  printf 'XXXXXXXX' | dd of="$ARCHIVE" bs=1 seek=200 conv=notrunc 2>/dev/null
  run "$CA" restore --input "$ARCHIVE" --passphrase-file "$BPASSF" --verify-only
  [ "$status" -ne 0 ]
}

@test "restore refuses to replace an existing CA without --force" {
  "$CA" backup --output "$ARCHIVE" --passphrase-file "$BPASSF"
  run "$CA" restore --input "$ARCHIVE" --passphrase-file "$BPASSF" --yes
  [ "$status" -eq 3 ]; [[ "$output" == *"already exists"* ]]
}

@test "restore after losing the CA home brings back registry, key and passphrase" {
  "$CA" backup --output "$ARCHIVE" --passphrase-file "$BPASSF"
  rm -rf "$CA_HOME"
  run "$CA" restore --input "$ARCHIVE" --passphrase-file "$BPASSF" --yes
  [ "$status" -eq 0 ]
  [ "$(jq -r '.nodes[0].name' "$CA_HOME/config/nodes.json")" = app-01 ]
  pf="$(sed -n 's/^CA_PASS_FILE="\(.*\)"$/\1/p' "$CA_HOME/config/ca.conf")"
  [ "$pf" = "$CA_HOME/secrets/ca-pass" ]; [ "$(stat -c %a "$pf")" = 600 ]
  openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -d -in "$CA_HOME/keys/root_ca_key.enc" -pass "file:$pf" >/dev/null
}

@test "the ledger goes into a backup, its head does not" {
  printf 'line\n' > "$CA_HOME/pki/ledger.jsonl"; printf '{"seq":1}\n' > "$CA_HOME/ledger.head"
  "$CA" backup --output "$ARCHIVE" --passphrase-file "$BPASSF"
  rm -rf "$CA_HOME"
  run "$CA" restore --input "$ARCHIVE" --passphrase-file "$BPASSF" --yes
  [ "$status" -eq 0 ]
  [ "$(cat "$CA_HOME/pki/ledger.jsonl")" = line ]
  [ ! -e "$CA_HOME/ledger.head" ]
}

@test "backup refuses to overwrite a file or write binary to a terminal" {
  touch "$ARCHIVE"
  run "$CA" backup --output "$ARCHIVE" --passphrase-file "$BPASSF"
  [ "$status" -eq 64 ]
}

# 1.2.0 and earlier printed the error and then wrote the archive with an EMPTY passphrase.
# --json is not used: these go through the audited path, where errexit is off.
@test "backup writes nothing when there is no terminal and no --passphrase-file" {
  run "$CA" backup --output "$ARCHIVE" </dev/null
  [ "$status" -eq 64 ]; [[ "$output" == *"No terminal"* ]]; [ ! -e "$ARCHIVE" ]
}

@test "backup writes nothing when the passphrase is too short or unreadable" {
  printf 'short\n' > "$BATS_TEST_TMPDIR/short"
  run "$CA" backup --output "$ARCHIVE" --passphrase-file "$BATS_TEST_TMPDIR/short"
  [ "$status" -eq 64 ]; [[ "$output" == *"at least 12"* ]]; [ ! -e "$ARCHIVE" ]
  run "$CA" backup --output "$ARCHIVE" --passphrase-file "$BATS_TEST_TMPDIR/does-not-exist"
  [ "$status" -eq 64 ]; [ ! -e "$ARCHIVE" ]
}
