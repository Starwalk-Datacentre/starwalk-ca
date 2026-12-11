#!/usr/bin/env bats
# tests/rust/uninstall-vs-bash.bats — `ca uninstall`, Bash and Rust side by side. No
# existing bats suite covers this verb.
#
# Only the non-destructive paths are run here (the refusal, and --dry-run): the command's
# real path unconditionally removes fixed system paths (/etc/systemd/system/ca-renew.*,
# /etc/sysusers.d/starwalk-ca.conf, /etc/tmpfiles.d/starwalk-ca.conf, and any of
# /usr/bin/ca, /usr/local/bin/ca, the completion links that point under --prefix) with no
# safe way to redirect them away from a real install.sh installation that happens to be on
# the same host — as this container's own is. Removing the symlinks themselves is prefix-
# scoped and safe (checked by `migrate-layout-vs-bash.bats`'s sibling cases do not apply
# here), but the fixed paths are not, so a real removal is for the lab, not this suite.
#
#   CA_BIN=<ca built with --features test-backend> bats tests/rust/uninstall-vs-bash.bats

load ../unit/helpers

setup() {
  [[ -n "${CA_BIN:-}" && -x "${CA_BIN:-}" ]] || { echo "set CA_BIN to a test build of the Rust ca" >&2; return 1; }
  PREFIX="$BATS_TEST_TMPDIR/prefix"
  OLDPREFIX="$BATS_TEST_TMPDIR/old_prefix"
  ETC="$BATS_TEST_TMPDIR/etc_ca"
  STATE="$BATS_TEST_TMPDIR/state_ca"
  REL="$PREFIX/releases/9.9.9"
  mkdir -p "$REL" "$ETC" "$STATE"
  # a real install.sh release at $REL: CA_CODE_DIR resolves to wherever the running
  # binary actually is (`readlink -f`/canonicalize for Bash and Rust alike), so a plain
  # env override does not move it there — an actual copy at that path does
  cp "$REPO_ROOT/ca" "$REL/ca"
  ln -s "$REPO_ROOT/lib" "$REL/lib"; ln -s "$REPO_ROOT/commands" "$REL/commands"; ln -s "$REPO_ROOT/templates" "$REL/templates"
  touch "$REL/install.sh"
  export CA_PREFIX="$PREFIX" CA_OLD_PREFIX="$OLDPREFIX" CA_ETC_DIR="$ETC" CA_STATE_DIR="$STATE" CA_USER=ca
  unset CA_HOME
}

norm() {
  sed -E "s#$BATS_TEST_TMPDIR#<TMP>#g"
}

@test "uninstall: refused when not run from an install.sh release" {
  # each binary runs from wherever it actually lives (the repo root for Bash, the built
  # binary's own directory for Rust) and names that path, so only the fixed wording is
  # compared, not the path (a deliberate, VERSION-like difference)
  run env -u CA_BIN "$REPO_ROOT/ca" uninstall --yes
  [ "$status" -eq 3 ]; [[ "$output" == *"not an install.sh installation"* ]]

  run "$CA_BIN" uninstall --yes
  [ "$status" -eq 3 ]; [[ "$output" == *"not an install.sh installation"* ]]
}

@test "uninstall --dry-run: the plan is shown and nothing is removed, with and without --purge" {
  # a dry run must never touch the real system paths this verb otherwise would — snapshot
  # whatever state they're in on this host (present or not; CI has no real install, this
  # container does) and require it to be exactly unchanged after, rather than assuming either
  before_link="$( [ -L /usr/bin/ca ] && readlink /usr/bin/ca || echo absent )"
  before_timer="$( [ -f /etc/systemd/system/ca-renew.timer ] && echo present || echo absent )"

  for args in "--dry-run" "--dry-run --purge"; do
    run env -u CA_BIN "$REL/ca" uninstall $args
    b_status=$status; b_out="$(echo "$output" | norm)"

    run env CA_CODE_DIR="$REL" "$CA_BIN" uninstall $args
    [ "$status" -eq "$b_status" ]
    [ "$(echo "$output" | norm)" = "$b_out" ]
    [ "$status" -eq 0 ]; [[ "$output" == *"nothing removed"* ]]
  done

  after_link="$( [ -L /usr/bin/ca ] && readlink /usr/bin/ca || echo absent )"
  after_timer="$( [ -f /etc/systemd/system/ca-renew.timer ] && echo present || echo absent )"
  [ "$after_link" = "$before_link" ]
  [ "$after_timer" = "$before_timer" ]
}
