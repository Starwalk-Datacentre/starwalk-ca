#!/usr/bin/env bats
# The rename from CA-Control-Plane to Starwalk CA (1.2.0): the pieces of `ca upgrade` that move
# between the old and new layouts, and what a package runs on its first install.
# The whole path with the real installers and packages: tests/package/rename.sh

setup() {
  REPO_ROOT="$(cd "$BATS_TEST_DIRNAME/../.." && pwd)"
  T="$BATS_TEST_TMPDIR"
  export CA_PREFIX="$T/opt/starwalk-ca" CA_OLD_PREFIX="$T/opt/ca-control-plane"
  export CA_SNAPSHOT_DIR="$T/backups/starwalk-ca" CA_OLD_SNAPSHOT_DIR="$T/backups/ca-control-plane"
  export CA_SYSTEM_ETC="$T/etc"
  mkdir -p "$CA_PREFIX/releases" "$CA_SNAPSHOT_DIR" "$T/opt"
}

up() { bash -c 'set -euo pipefail; EX_PRECOND=3; die() { echo "DIE: ${*: -1}" >&2; exit 3; }; source "$1/commands/upgrade.sh"; shift; "$@"' _ "$REPO_ROOT" "$@"; }

# release <dir> <old|new> [exit status] — a release whose installer says where it was run from
release() {
  mkdir -p "$1"
  local prefix=/opt/starwalk-ca; [[ "$2" == old ]] && prefix=/opt/ca-control-plane
  printf '#!/bin/bash\nPREFIX="%s"\necho "$0" > "%s/ran"\nexit %s\n' "$prefix" "$T" "${3:-0}" > "$1/install.sh"
}

@test "which releases are from before the rename" {
  for v in 0.9.0 1.0.0 1.1.2 1.1.99; do up _upgrade_before_rename "$v"; done
  for v in 1.2.0 1.2.1 1.10.0 2.0.0 9.9.9; do ! up _upgrade_before_rename "$v"; done
}

@test "installing a renamed release leaves the directories alone" {
  release "$CA_PREFIX/releases/1.2.0" new
  up _upgrade_install "$CA_PREFIX/releases/1.2.0"
  [ -d "$CA_PREFIX" ] && [ ! -L "$CA_PREFIX" ] && [ ! -e "$CA_OLD_PREFIX" ]
}

@test "rolling back to a release from before the rename moves the directories back, with links" {
  release "$CA_PREFIX/releases/1.1.2" old
  ln -s "$CA_PREFIX" "$CA_OLD_PREFIX"                       # as install.sh leaves them
  ln -s "$CA_SNAPSHOT_DIR" "$CA_OLD_SNAPSHOT_DIR"
  mkdir -p "$CA_SYSTEM_ETC/sysusers.d"; : > "$CA_SYSTEM_ETC/sysusers.d/starwalk-ca.conf"
  up _upgrade_install "$CA_PREFIX/releases/1.1.2"
  [ -d "$CA_OLD_PREFIX" ] && [ ! -L "$CA_OLD_PREFIX" ]
  [ "$(readlink "$CA_PREFIX")" = "$CA_OLD_PREFIX" ]
  [ -d "$CA_OLD_SNAPSHOT_DIR" ] && [ ! -L "$CA_OLD_SNAPSHOT_DIR" ]
  [ "$(cat "$T/ran")" = "$CA_OLD_PREFIX/releases/1.1.2/install.sh" ]   # run from the path it expects
  [ ! -e "$CA_SYSTEM_ETC/sysusers.d/starwalk-ca.conf" ]
}

@test "if the old installer fails, the new layout is put back" {
  release "$T/work/old" old 1
  ln -s "$CA_PREFIX" "$CA_OLD_PREFIX"
  run up _upgrade_install "$T/work/old"
  [ "$status" -ne 0 ]
  [ -d "$CA_PREFIX" ] && [ ! -L "$CA_PREFIX" ]
  [ "$(readlink "$CA_OLD_PREFIX")" = "$CA_PREFIX" ]
}

@test "two real directories are never merged or overwritten" {
  mkdir -p "$CA_OLD_PREFIX/keep"
  release "$T/work/old" old
  run up _upgrade_install "$T/work/old"
  [ "$status" -ne 0 ]; [[ "$output" == *"Both"*"exist"* ]]
  [ -d "$CA_OLD_PREFIX/keep" ] && [ -d "$CA_PREFIX/releases" ] && [ ! -e "$T/ran" ]
}

@test "package first install: timers are enabled for an existing CA, the HA one only for HA roles" {
  mkdir -p "$T/bin" "$T/run" "$T/data/ha"
  printf '#!/bin/sh\necho "$*" >> "%s/systemctl.log"\n' "$T" > "$T/bin/systemctl"; chmod +x "$T/bin/systemctl"
  r() { PATH="$T/bin:$PATH" CA_CONF="$T/ca.conf" CA_DATA_DIR="$T/data" CA_SYSTEMD_RUN_DIR="$T/run" sh "$REPO_ROOT/packaging/restore-timers.sh"; }
  r; [ ! -e "$T/systemctl.log" ]                              # no CA: nothing to do
  : > "$T/ca.conf"
  r; grep -qx 'enable --now ca-renew.timer' "$T/systemctl.log"; ! grep -q ca-ha "$T/systemctl.log"
  for role in primary standby; do
    : > "$T/systemctl.log"; echo "{\"role\": \"$role\"}" > "$T/data/ha/role.json"
    r; grep -qx 'enable --now ca-ha.timer' "$T/systemctl.log"
  done
  : > "$T/systemctl.log"; echo '{"role":"fenced"}' > "$T/data/ha/role.json"
  r; ! grep -q ca-ha "$T/systemctl.log"
}
