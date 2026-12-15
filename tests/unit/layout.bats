#!/usr/bin/env bats
# the layout (FHS or single directory), and who may run which command

load helpers

setup() {
  ROOT="$BATS_TEST_TMPDIR/root"
  mkdir -p "$ROOT/etc/ca" "$ROOT/var/lib/ca" "$ROOT/opt/ca/config"
  DIRS=(CA_ETC_DIR="$ROOT/etc/ca" CA_STATE_DIR="$ROOT/var/lib/ca" CA_LEGACY_DIR="$ROOT/opt/ca")
}

@test "FHS: a regular user is refused before anything runs" {
  [ "$(id -u)" -ne 0 ] || skip "needs a non-root user"
  run env -u CA_HOME "${DIRS[@]}" "$CA" node ls
  [ "$status" -eq 3 ]; [[ "$output" == *"Run ca as root"* ]]
}

@test "FHS: root-only commands refuse non-root callers" {
  [ "$(id -u)" -ne 0 ] || skip "needs a non-root user"
  run env -u CA_HOME "${DIRS[@]}" "$CA" backup --output x
  [ "$status" -eq 3 ]; [[ "$output" == *"must run as root"* ]]
}

@test "help and version work for anyone" {
  run env -u CA_HOME "${DIRS[@]}" "$CA" version
  [ "$status" -eq 0 ]
}
