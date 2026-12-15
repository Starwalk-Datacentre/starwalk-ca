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

@test "close-bootstrap: starts the cleanup outside the window sshd's cgroup under systemd" {
  grep -q 'systemd-run .*--on-active=2 .*/bin/bash /run/ca-bootstrap/cleanup.sh' crates/ca-cli/scripts/remote/close-bootstrap.sh
  grep -q 'setsid bash /run/ca-bootstrap/cleanup.sh --delay 2' crates/ca-cli/scripts/remote/close-bootstrap.sh
}
