#!/usr/bin/env bats
# packaging/repair-credential.sh — the timer's passphrase drop-in survives an uninstall + reinstall.

setup() {
  REPO_ROOT="$(cd "$BATS_TEST_DIRNAME/../.." && pwd)"
  R="$REPO_ROOT/packaging/repair-credential.sh"
  export CA_CONF="$BATS_TEST_TMPDIR/etc/ca.conf" CA_SYSTEMD_DIR="$BATS_TEST_TMPDIR/systemd"
  mkdir -p "$BATS_TEST_TMPDIR/etc/credstore"
  DROP="$CA_SYSTEMD_DIR/ca-renew.service.d/10-credential.conf"
}

@test "a CA sealed with systemd-creds gets its drop-in back, idempotently" {
  printf 'CA_NAME="x"\nCA_PASS_STORE="systemd-creds"\n' > "$CA_CONF"; : > "$BATS_TEST_TMPDIR/etc/credstore/ca-pass.cred"
  run sh "$R"
  [ "$status" -eq 0 ]; [[ "$output" == *"has the sealed CA passphrase again"* ]]
  grep -qxF "LoadCredentialEncrypted=ca-pass:$BATS_TEST_TMPDIR/etc/credstore/ca-pass.cred" "$DROP"
  run sh "$R"; [ "$status" -eq 0 ]; [ -z "$output" ]                      # nothing to do the second time
  rm -rf "$CA_SYSTEMD_DIR"; sh "$R" >/dev/null; [ -f "$DROP" ]             # an uninstall removed it: back again
}

@test "an explicit CA_CREDSTORE is honoured, and a wrong drop-in is corrected" {
  printf 'CA_PASS_STORE="systemd-creds"\nCA_CREDSTORE="%s/etc/other.cred"\n' "$BATS_TEST_TMPDIR" > "$CA_CONF"
  : > "$BATS_TEST_TMPDIR/etc/other.cred"
  mkdir -p "$(dirname "$DROP")"; printf '[Service]\nLoadCredentialEncrypted=ca-pass:/old/path\n' > "$DROP"
  sh "$R" >/dev/null
  grep -qxF "LoadCredentialEncrypted=ca-pass:$BATS_TEST_TMPDIR/etc/other.cred" "$DROP"
  ! grep -q /old/path "$DROP"
}

@test "nothing is written for a file-stored passphrase, no CA, or a missing credential" {
  run sh "$R"; [ "$status" -eq 0 ]; [ ! -e "$DROP" ]                       # no ca.conf at all
  printf 'CA_PASS_STORE="file"\n' > "$CA_CONF"
  run sh "$R"; [ "$status" -eq 0 ]; [ ! -e "$DROP" ]
  printf 'CA_PASS_STORE="systemd-creds"\n' > "$CA_CONF"                     # sealed, but the .cred file is gone
  run sh "$R"; [ "$status" -eq 0 ]; [[ "$output" == *"is missing"* ]]; [ ! -e "$DROP" ]
}

@test "install.sh and the package run it, and the package ships it" {
  grep -q 'repair-credential.sh' "$REPO_ROOT/install.sh"
  grep -q 'repair-credential.sh' "$REPO_ROOT/packaging/scripts/postinstall.sh"
  grep -q 'packaging/repair-credential.sh' "$REPO_ROOT/packaging/nfpm-2.0.yaml"
}
