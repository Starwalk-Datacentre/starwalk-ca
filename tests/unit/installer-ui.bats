#!/usr/bin/env bats
# The output helper the installers share (install.sh, packaging/get.sh, node/get.sh,
# node/install.sh): numbered steps, plain lines when piped, a tool's output shown only when it fails.

setup() {
  REPO_ROOT="$(cd "$BATS_TEST_DIRNAME/../.." && pwd)"
  # the helper block, as one script to source
  sed -n '/^# >>> installer output/,/^# <<< installer output/p' "$REPO_ROOT/install.sh" > "$BATS_TEST_TMPDIR/ui.sh"
}

# run <script body> with the helper: a pipe (bats captures stdout), UTF-8 unless a test sets LC_ALL
ui() {
  { echo 'set -euo pipefail'; cat "$BATS_TEST_TMPDIR/ui.sh"; cat; } > "$BATS_TEST_TMPDIR/t.sh"
  run env -u CI -u NO_COLOR LC_ALL="${LC_ALL:-C.UTF-8}" CA_UI_TOTAL="${TOTAL:-3}" bash "$BATS_TEST_TMPDIR/t.sh"
}

@test "the four installers carry the same block" {
  for f in packaging/get.sh node/get.sh node/install.sh; do
    diff <(sed -n '/^# >>> installer output/,/^# <<< installer output/p' "$REPO_ROOT/install.sh") \
         <(sed -n '/^# >>> installer output/,/^# <<< installer output/p' "$REPO_ROOT/$f")
  done
  [ -s "$BATS_TEST_TMPDIR/ui.sh" ]
}

@test "steps are numbered, with their detail, as plain lines in a pipe" {
  ui <<'S'
step "Checking this host"; stepdone "Debian 13"
step "Installing v2.1.0"; stepdone
S
  [ "$status" -eq 0 ]
  [ "${lines[0]}" = "[1/3] ✔ Checking this host  Debian 13" ]
  [ "${lines[1]}" = "[2/3] ✔ Installing v2.1.0" ]
  [ "${#lines[@]}" -eq 2 ]
  [[ "$output" != *$'\033'* && "$output" != *$'\r'* ]]     # no colour, no spinner
}

@test "without UTF-8 the marks are ASCII" {
  LC_ALL=C ui <<'S'
step "Checking"; ui_warn "slow clock"; stepdone
S
  [ "${lines[0]}" = "[1/3] + Checking" ]
  [ "${lines[1]}" = "    ! slow clock" ]
}

@test "a step's notes and warnings come under its line, not before it" {
  ui <<'S'
step "Installing"; ui_note "kept the old unit"; ui_warn "no systemd"; stepdone "done"
step "Next"; stepdone
S
  [ "${lines[0]}" = "[1/3] ✔ Installing  done" ]
  [ "${lines[1]}" = "    ● kept the old unit" ]
  [ "${lines[2]}" = "    ▲ no systemd" ]
  [ "${lines[3]}" = "[2/3] ✔ Next" ]
}

@test "the numbering carries on from the script that started this one" {
  CA_UI_STEP=3 TOTAL=7 ui <<'S'
step "Installing"; stepdone
S
  [ "${lines[0]}" = "[4/7] ✔ Installing" ]
}

@test "no numbers when the total is not known" {
  TOTAL=0 ui <<'S'
step "Installing"; stepdone
S
  [ "${lines[0]}" = "✔ Installing" ]
}

@test "quiet: a tool's output is hidden when it works" {
  ui <<'S'
step "Setting up"
quiet bash -c 'echo "Creating group ca with GID 995"; echo noise >&2'
stepdone
S
  [ "$status" -eq 0 ]
  [[ "$output" != *"Creating group"* && "$output" != *noise* ]]
}

@test "quiet: when a tool fails its output is shown, indented, and the installer stops" {
  ui <<'S'
step "Setting up"
quiet bash -c 'echo "line one"; echo "line two" >&2; exit 3'
stepdone
echo NOT-REACHED
S
  [ "$status" -eq 1 ]
  [[ "$output" == *"✖ Setting up: bash failed (exit 3)"* ]]
  [[ "$output" == *"    line one"* && "$output" == *"    line two"* ]]
  [[ "$output" != *NOT-REACHED* && "$output" != *"✔ Setting up"* ]]
}

@test "fail: one error line, exit 1" {
  ui <<'S'
fail "Run as root"
S
  [ "$status" -eq 1 ]; [ "$output" = "✖ Run as root" ]
}

@test "on a terminal the step is a spinner, then the finished line" {
  command -v script >/dev/null || skip "no script(1)"
  { echo 'set -euo pipefail'; cat "$BATS_TEST_TMPDIR/ui.sh"; echo 'step "Installing"; sleep 0.5; stepdone "ok"'; } > "$BATS_TEST_TMPDIR/t.sh"
  # util-linux and BSD script differ in how they take the command
  if script --version >/dev/null 2>&1; then
    script -qec "env -u CI TERM=xterm LC_ALL=C.UTF-8 CA_UI_TOTAL=1 bash $BATS_TEST_TMPDIR/t.sh" /dev/null > "$BATS_TEST_TMPDIR/pty.out"
  else
    script -q /dev/null env -u CI TERM=xterm LC_ALL=C.UTF-8 CA_UI_TOTAL=1 bash "$BATS_TEST_TMPDIR/t.sh" > "$BATS_TEST_TMPDIR/pty.out"
  fi
  grep -q $'\r' "$BATS_TEST_TMPDIR/pty.out"                    # the line was redrawn
  grep -q '[⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏]' "$BATS_TEST_TMPDIR/pty.out"        # a frame was shown
  grep -q 'Installing' "$BATS_TEST_TMPDIR/pty.out"
  grep -q '✔' "$BATS_TEST_TMPDIR/pty.out"
}

@test "get.sh and node/get.sh hand their step count on to the installer they run" {
  grep -q 'export CA_UI_STEP=3 CA_UI_TOTAL=7' "$REPO_ROOT/packaging/get.sh"
  grep -q 'CA_UI_STEP=2 CA_UI_TOTAL=6 bash' "$REPO_ROOT/node/get.sh"
  # install.sh has 4 steps after get.sh's 3; node/install.sh has 4 after node/get.sh's 2
  [ "$(grep -c '^step "' "$REPO_ROOT/install.sh")" -eq 4 ]
  [ "$(grep -c '^step "' "$REPO_ROOT/node/install.sh")" -eq 4 ]
  [ "$(grep -c '^step "' "$REPO_ROOT/packaging/get.sh")" -eq 3 ]
  [ "$(grep -c '^step "' "$REPO_ROOT/node/get.sh")" -eq 2 ]
}
