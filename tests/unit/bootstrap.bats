#!/usr/bin/env bats
# The enrollment window's cleanup must not depend on /run being executable: hardened Debian/Ubuntu
# hosts mount it noexec, where running /run/ca-bootstrap/cleanup.sh directly fails with
# "Permission denied" and leaves the account behind (found in the lab, 1.1.1).

@test "bootstrap window: cleanup.sh is only ever run through bash, never executed from /run" {
  # no `test -x`, no bare path as a command, ExecStopPost goes through /bin/bash
  ! grep -nE 'test -x[^;]*cleanup\.sh' node/install.sh crates/ca-cli/scripts/remote/close-bootstrap.sh
  grep -q 'ExecStopPost=-/bin/bash \$BOOTSTRAP_DIR/cleanup.sh' node/install.sh
  grep -q 'exec bash %q' node/install.sh
  ! grep -nE '(^|[ ;&|(])/run/ca-bootstrap/cleanup\.sh' crates/ca-cli/scripts/remote/close-bootstrap.sh | grep -vE 'bash |test -f|# '
}

@test "bootstrap window: nothing that gives the account its power is left in /etc after a power cut" {
  # /run is empty after every restart; the login shell and the sudo rule are there, /etc only points to them
  grep -q '^BOOTSTRAP_SHELL=/run/' node/install.sh
  [ "$(grep -c 'useradd .*"$BOOTSTRAP_USER"' node/install.sh)" = 2 ]
  [ "$(grep -c 'useradd .*-s "$BOOTSTRAP_SHELL" .*"$BOOTSTRAP_USER"' node/install.sh)" = 2 ]
  grep -qF 'write_sudoers "$BOOTSTRAP_DIR/sudoers"' node/install.sh
  [ "$(grep -cE 'write_sudoers /etc|tee /etc/sudoers' node/install.sh)" = 0 ]
  grep -qF 'ln -sfn "$BOOTSTRAP_DIR/sudoers" /etc/sudoers.d/bootstrap-window' node/install.sh
}

@test "close-bootstrap: starts the cleanup outside the window sshd's cgroup under systemd" {
  grep -q 'systemd-run .*--on-active=2 .*/bin/bash /run/ca-bootstrap/cleanup.sh' crates/ca-cli/scripts/remote/close-bootstrap.sh
  grep -q 'setsid bash /run/ca-bootstrap/cleanup.sh --delay 2' crates/ca-cli/scripts/remote/close-bootstrap.sh
}

@test "node/install.sh looks up its address without stopping: no default route, no hostname -I, or neither" {
  sed -n '/^get_primary_ip()/,/^}/p' node/install.sh > "$BATS_TEST_TMPDIR/gpi.sh"
  [ -s "$BATS_TEST_TMPDIR/gpi.sh" ]
  bin="$BATS_TEST_TMPDIR/bin"; mkdir -p "$bin"
  lookup() { run env PATH="$bin:$PATH" bash -c 'set -euo pipefail; . "$1"; A="$(get_primary_ip)"; echo "[$A]"' _ "$BATS_TEST_TMPDIR/gpi.sh"; }
  # no default route: ip fails, and so does hostname -I
  printf '#!/bin/bash\necho "RTNETLINK answers: Network is unreachable" >&2\nexit 2\n' > "$bin/ip"
  printf '#!/bin/bash\nexit 1\n' > "$bin/hostname"
  chmod +x "$bin/ip" "$bin/hostname"
  lookup
  [ "$status" -eq 0 ]; [ "$output" = "[<this-host-address>]" ]
  # no default route, but the host knows its addresses
  printf '#!/bin/bash\necho "10.0.0.9 10.0.0.10"\n' > "$bin/hostname"
  lookup
  [ "$status" -eq 0 ]; [ "$output" = "[10.0.0.9]" ]
  # a route: the address after src
  printf '#!/bin/bash\necho "1.1.1.1 via 10.0.0.1 dev eth0 src 10.0.0.7 uid 0"\n' > "$bin/ip"
  lookup
  [ "$status" -eq 0 ]; [ "$output" = "[10.0.0.7]" ]
}
