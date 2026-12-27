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

@test "bootstrap window: systemd starts the sshd directly, and through bash in an admin's context where SELinux is on" {
  # (a unit test of ca-agent checks that `ca-agent bootstrap` passes the same)
  sed -n '/^BOOTSTRAP_DIR=/,/^$/p;/^window_unit()/,/^}/p' node/install.sh > "$BATS_TEST_TMPDIR/unit.sh"
  unit() { run bash -c 'set -euo pipefail; BOOTSTRAP_TTL=2; . "$1"; on="$2"; selinux_on() { "$on"; }; window_unit /usr/sbin/sshd /run/ca-bootstrap/sshd_config' _ "$BATS_TEST_TMPDIR/unit.sh" "$1"; }
  unit false
  [ "$status" -eq 0 ]; [ "${#lines[@]}" -eq 13 ]
  [ "${lines[5]}" = "RuntimeMaxSec=120" ]
  [ "${lines[*]:8}" = "/usr/sbin/sshd -D -e -f /run/ca-bootstrap/sshd_config" ]
  [[ "$output" != *SELinux* ]]
  unit true
  [ "$status" -eq 0 ]; [ "${#lines[@]}" -eq 13 ]
  [ "${lines[9]}" = "SELinuxContext=unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023" ]
  [ "${lines[10]} ${lines[11]}" = "/bin/bash -c" ]
  [ "${lines[12]}" = "exec /usr/sbin/sshd -D -e -f /run/ca-bootstrap/sshd_config" ]
}

@test "bootstrap window: an sshd that does not start is explained from the journal, without the clean-up's own lines" {
  sed -n '/^BOOTSTRAP_DIR=/,/^$/p;/^window_log()/,/^}/p' node/install.sh > "$BATS_TEST_TMPDIR/log.sh"
  bin="$BATS_TEST_TMPDIR/bin"; mkdir -p "$bin"
  printf '#!/bin/bash\nexec "$@"\n' > "$bin/sudo"
  printf '#!/bin/bash\necho "$*" > "%s"\nprintf "%%s\\n" "sshd_config: Permission denied" "delete user \x27bootstrap-0a1b2c3d\x27" "removed shadow group \x27x\x27 owned by \x27x\x27" "Failed with result exit-code."\n' "$BATS_TEST_TMPDIR/asked" > "$bin/journalctl"
  chmod +x "$bin/sudo" "$bin/journalctl"
  run env PATH="$bin:$PATH" bash -c 'set -euo pipefail; . "$1"; window_log 1798360000' _ "$BATS_TEST_TMPDIR/log.sh"
  [ "$status" -eq 0 ]
  [ "$output" = "    sshd_config: Permission denied
    Failed with result exit-code." ]
  [[ "$(cat "$BATS_TEST_TMPDIR/asked")" == *"-u ca-bootstrap-sshd.service --since @1798360000"* ]]
  # a host whose journal cannot be read: nothing, and no stop
  printf '#!/bin/bash\nexit 1\n' > "$bin/journalctl"
  run env PATH="$bin:$PATH" bash -c 'set -euo pipefail; . "$1"; window_log 1; echo on' _ "$BATS_TEST_TMPDIR/log.sh"
  [ "$status" -eq 0 ]; [ "$output" = on ]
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
