#!/usr/bin/env bats
# core_resolve_layout, core_privilege_gate, read_secret, core_ca_passphrase

load helpers

# fresh_core [env assignments...] — source core.sh in a clean subshell and
# print the layout and key paths it resolved
fresh_core() {
  env -u CA_HOME "$@" bash -c "source '$REPO_ROOT/lib/core.sh'; echo \"\$CA_LAYOUT|\$CA_CONF|\$REGISTRY|\$CA_KNOWN_HOSTS|\$CA_RUN_DIR\""
}

setup() {
  ROOT="$BATS_TEST_TMPDIR/root"
  mkdir -p "$ROOT/etc/ca" "$ROOT/var/lib/ca" "$ROOT/opt/ca/config"
  DIRS=(CA_ETC_DIR="$ROOT/etc/ca" CA_STATE_DIR="$ROOT/var/lib/ca" CA_LEGACY_DIR="$ROOT/opt/ca")
}

@test "fresh host defaults to the FHS layout" {
  run fresh_core "${DIRS[@]}"
  [ "$output" = "fhs|$ROOT/etc/ca/ca.conf|$ROOT/var/lib/ca/registry.json|$ROOT/var/lib/ca/known_hosts|/run/ca" ]
}

@test "a v0.1/0.2 install in /opt/ca is detected as legacy" {
  touch "$ROOT/opt/ca/config/ca.conf"
  run fresh_core "${DIRS[@]}"
  [ "$output" = "legacy|$ROOT/opt/ca/config/ca.conf|$ROOT/opt/ca/config/nodes.json|$ROOT/opt/ca/config/known_hosts|$ROOT/opt/ca/run" ]
}

@test "FHS wins once /etc/ca/ca.conf exists, even with leftovers in /opt/ca" {
  touch "$ROOT/opt/ca/config/ca.conf" "$ROOT/etc/ca/ca.conf"
  run fresh_core "${DIRS[@]}"
  [[ "$output" == fhs\|* ]]
}

@test "CA_HOME selects the single-directory layout" {
  run fresh_core "${DIRS[@]}" CA_HOME="$BATS_TEST_TMPDIR/h"
  [ "$output" = "single|$BATS_TEST_TMPDIR/h/config/ca.conf|$BATS_TEST_TMPDIR/h/config/nodes.json|$BATS_TEST_TMPDIR/h/config/known_hosts|$BATS_TEST_TMPDIR/h/run" ]
}

@test "FHS: a regular user is refused before anything runs" {
  [ "$(id -u)" -ne 0 ] || skip "needs a non-root user"
  run env -u CA_HOME "${DIRS[@]}" "$CA" node ls
  [ "$status" -eq 3 ] && [[ "$output" == *"Run ca as root"* ]]
}

@test "FHS: root-only commands refuse non-root callers" {
  [ "$(id -u)" -ne 0 ] || skip "needs a non-root user"
  run env -u CA_HOME "${DIRS[@]}" "$CA" backup --output x
  [ "$status" -eq 3 ] && [[ "$output" == *"must run as root"* ]]
}

@test "help and version work for anyone" {
  run env -u CA_HOME "${DIRS[@]}" "$CA" version
  [ "$status" -eq 0 ]
}

@test "read_secret reads an inherited descriptor without reopening it" {
  setup_ca_home; load_libs
  printf 'from-fd\n' > "$BATS_TEST_TMPDIR/s"
  exec 7<"$BATS_TEST_TMPDIR/s"
  rm "$BATS_TEST_TMPDIR/s"          # reopening by path would now fail
  [ "$(read_secret /dev/fd/7)" = from-fd ]
}

@test "read_secret reads the first line of a file, without a trailing newline" {
  setup_ca_home; load_libs
  printf 'line1\nline2\n' > "$BATS_TEST_TMPDIR/s"
  [ "$(read_secret "$BATS_TEST_TMPDIR/s")" = line1 ]
  run read_secret "$BATS_TEST_TMPDIR/missing"; [ "$status" -ne 0 ]
}

@test "passphrase precedence: systemd credential dir, then CA_PASS_FILE" {
  setup_ca_home; load_libs
  mkdir -p "$BATS_TEST_TMPDIR/creds"
  printf 'from-file\n' > "$BATS_TEST_TMPDIR/pf"
  CA_PASS_FILE="$BATS_TEST_TMPDIR/pf"
  [ "$(core_ca_passphrase)" = from-file ]
  printf 'from-creds\n' > "$BATS_TEST_TMPDIR/creds/ca-pass"
  CREDENTIALS_DIRECTORY="$BATS_TEST_TMPDIR/creds"
  [ "$(core_ca_passphrase)" = from-creds ]
}

@test "sealed passphrase without root says how to get it" {
  setup_ca_home; load_libs
  CA_PASS_STORE=systemd-creds
  run core_ca_passphrase
  [ "$status" -ne 0 ] && [[ "$output" == *"sealed with systemd-creds"* ]]
}
