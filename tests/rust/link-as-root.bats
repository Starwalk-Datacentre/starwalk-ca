#!/usr/bin/env bats
# tests/rust/link-as-root.bats — ca link on an FHS install, started by root, with its two accounts:
# 'ca' has the CA and signs, 'ca-link' has the network and the link key, and neither can do what the
# other does. tests/unit/link.bats has everything that does not need two accounts.
#
# Needs root and the system users 'ca' and 'ca-link', and opens the directories up to the test (and the
# binary) for them, so it runs only when asked:
#   sudo env CA_ROOT_TESTS=1 CA_BIN=<test build of ca> bats tests/rust/link-as-root.bats
# with ca-link and examples/standin-platform beside that ca.

load ../unit/helpers

setup() {
  [[ "${CA_ROOT_TESTS:-}" == 1 ]] || skip "set CA_ROOT_TESTS=1 (and run as root) to run these"
  [[ "$(id -u)" == 0 ]] || { echo "run as root" >&2; return 1; }
  local u
  for u in ca ca-link; do id "$u" >/dev/null || { echo "needs a '$u' system user" >&2; return 1; }; done
  unset SUDO_USER SUDO_UID SUDO_GID SUDO_COMMAND PID

  # a CA made in the single-directory layout, as the suites make it, and moved to the FHS layout
  setup_ca_home
  seed_nodes outreach-01 app-01
  make_pki
  T="$BATS_TEST_TMPDIR/fhs"; E="$T/etc/ca"; V="$T/var/lib/ca"; R="$T/run/ca"; L="$T/var/lib/ca-link"
  mkdir -p "$E" "$V" "$R"
  cp "$CA_HOME/config/ca.conf" "$E/ca.conf"
  cp "$CA_HOME/config/nodes.json" "$V/registry.json"
  chown -R ca: "$V" "$R" "$PKI"
  # as the installer has them
  chown -R root:ca "$E"; chmod 750 "$E"; chmod 700 "$V" "$R"
  local d
  for d in "$T/var/lib" "$T/etc" "$T/run" "$REPO_ROOT" "$(dirname "$CA")"; do
    while [[ "$d" != / ]]; do chmod o+x "$d"; d="$(dirname "$d")"; done
  done
  FHS=(env -u CA_HOME CA_ETC_DIR="$E" CA_STATE_DIR="$V" CA_RUN_DIR="$R")
  # not the systemctl of this machine: this one writes down what it is asked, and has one timer
  SYS="$BATS_TEST_TMPDIR/systemctl"; mkdir -p "$SYS/bin"; echo inactive > "$SYS/timer"; : > "$SYS/calls"
  cat > "$SYS/bin/systemctl" <<EOF
#!/bin/bash
echo "\$*" >> "$SYS/calls"
case "\$1" in
  enable) [[ ! -e "$SYS/refuses" ]] || exit 1; echo active > "$SYS/timer" ;;
  start) echo active > "$SYS/timer" ;;
  stop) echo inactive > "$SYS/timer" ;;
  is-active) cat "$SYS/timer"; grep -qx active "$SYS/timer" ;;
  is-enabled) [[ ! -e "$SYS/turned-off" ]] ;;
esac
EOF
  chmod 755 "$SYS/bin/systemctl"; PATH="$SYS/bin:$PATH"
  P="$BATS_TEST_TMPDIR/platform"; platform "$P"; PID="${PIDS[0]}"
}

teardown() {
  local p; for p in "${PIDS[@]}"; do { kill -KILL "$p" && wait "$p"; } 2>/dev/null || true; done
  [[ -z "${MADE:-}" ]] || rmdir /run/systemd/system
}

PIDS=()
platform() {   # <folder>: a platform that waits for a pairing; its string is in STRING
  mkdir "$1"
  "$(dirname "$CA")/examples/standin-platform" "$1" --port 0 > "$1/log" 2>&1 3>&- & PIDS+=("$!")
  for _ in $(seq 100); do [[ -s "$1/log" ]] && break; sleep 0.05; done
  STRING="$(head -1 "$1/log")"
}

add() { printf '%s\n' "$STRING" | "${FHS[@]}" "$CA" link add panel "$@"; }
as() { local u="$1"; shift; setpriv --reuid="$u" --regid="$u" --init-groups "$@"; }
who() { stat -c '%U:%G %a' "$1"; }

@test "root: each account has its half of the folder, and nothing of the other's" {
  # whatever the umask of root's shell is
  ( umask 077; add --own -q; "${FHS[@]}" "$CA" link send -q )
  I="$(basename "$L"/out/*)"
  [ "$(who "$L")" = "root:root 755" ]
  [ "$(who "$L/out")" = "ca:ca-link 2750" ]; [ "$(who "$L/out/$I")" = "ca:ca-link 2750" ]
  [ "$(who "$L/state")" = "ca-link:ca 2750" ]
  for f in link.json 1.json 1.json.sig; do [ "$(who "$L/out/$I/$f")" = "ca:ca-link 640" ]; done
  [ "$(who "$L/state/$I.json")" = "ca-link:ca 640" ]
  [ "$(who "$L/state/$I.key")" = "ca-link:ca 600" ]
  [ "$(who "$V/export/readers.json")" = "ca:ca 600" ]
  [ -f "$P/1.json" ]

  # the account with the network: no file of the CA, and no way to change what it is to send
  for f in "$V/registry.json" "$V/export/key.pem" "$V/export/readers.json" "$E/ca.conf"; do
    [ -f "$f" ]; run as ca-link cat "$f"; [ "$status" -ne 0 ]
  done
  as ca-link test -r "$L/out/$I/1.json"
  for f in "$L/out/$I/link.json" "$L/out/$I" "$L/out" "$L"; do run as ca-link test -w "$f"; [ "$status" -ne 0 ]; done
  # the account with the CA: not the link key
  run as ca cat "$L/state/$I.key"; [ "$status" -ne 0 ]
  run as ca test -w "$L/state"; [ "$status" -ne 0 ]
  as ca test -r "$L/state/$I.json"
}

@test "root: the connection is made as ca-link, in no other group and with nothing in its environment" {
  # a platform that does not get to answer yet
  kill -STOP "$PID"
  add --own -q & ADD=$!
  N=""
  for _ in $(seq 100); do N="$(pgrep -u ca-link -x ca-link || true)"; [[ -n "$N" ]] && break; sleep 0.05; done
  [ -n "$N" ]
  u="$(id -u ca-link)" g="$(id -g ca-link)"
  [ "$(awk '$1 == "Uid:" || $1 == "Gid:" {print $2, $3, $4, $5}' "/proc/$N/status" | xargs)" = "$u $u $u $u $g $g $g $g" ]
  [ -z "$(awk '$1 == "Groups:" {$1 = ""; print}' "/proc/$N/status" | xargs)" ]
  [ "$(awk '$1 == "NoNewPrivs:" {print $2}' "/proc/$N/status")" = 1 ]
  [ "$(awk '$1 ~ /^Cap(Prm|Eff|Inh)/ {print $2}' "/proc/$N/status" | sort -u)" = 0000000000000000 ]
  # (root in a container may not look into it, and then this line says nothing)
  [ -z "$(cat "/proc/$N/environ" 2>/dev/null | tr '\0' '\n')" ]
  [[ "$(tr '\0' ' ' < "/proc/$N/cmdline")" != *swlink1* ]]
  # and ca itself is not root any more while it waits
  up="$(awk '$1 == "PPid:" {print $2}' "/proc/$N/status")"
  [ "$(cat "/proc/$up/comm") $(stat -c %U "/proc/$up")" = "ca ca" ]
  kill -CONT "$PID"; wait "$ADD"
  [ "$("${FHS[@]}" "$CA" link status --json | jq -r '.links[0].name')" = panel ]
}

@test "root: only root pairs, sends and removes; the ca user may look" {
  add --own -q
  run as ca "${FHS[@]}" "$CA" link send
  [ "$status" -eq 3 ]; [[ "$output" == *"must run as root"* ]]
  run as ca "${FHS[@]}" "$CA" link remove panel -y
  [ "$status" -eq 3 ]; [[ "$output" == *"must run as root"* ]]
  run as ca "${FHS[@]}" "$CA" link status
  [ "$status" -eq 0 ]; [[ "$output" == *"panel"* ]]
  "${FHS[@]}" "$CA" link rm panel -y -q
  [ -z "$(ls "$L/out")" ]; [ "$(find "$L/state" -type f ! -name send.lock | wc -l)" -eq 0 ]
  [ "$(jq -c .readers "$V/export/readers.json")" = "[]" ]
  [ "$(who "$V/export/readers.json")" = "ca:ca 600" ]
  # who did what is in the audit log, without the string
  [ "$(jq -r 'select(.result == "ok" and (.verb | startswith("link"))) | .verb' "$V/audit.jsonl" | xargs)" = "link add link rm" ]
  run ! grep -F swlink1 "$V/audit.jsonl"
}

@test "root: a pairing that fails leaves nothing, and a missing account is named" {
  STRING="${STRING%:*}:00000000000000000000000000000000"
  run add --own
  [ "$status" -eq 1 ]; [[ "$output" == *"does not take this string"* ]]
  [ -z "$(ls "$L/out")" ]; [ "$(find "$L/state" -type f ! -name send.lock | wc -l)" -eq 0 ]
  # an account that is not there: nothing is made as root instead
  run env -u CA_HOME CA_ETC_DIR="$E" CA_STATE_DIR="$V" CA_RUN_DIR="$R" CA_USER=nobody-here "$CA" link add panel --own <<< "$STRING"
  [ "$status" -eq 3 ]; [[ "$output" == *"nobody-here"* ]]
}

@test "root: what the timer starts needs no root: ca makes the snapshot, and ca-link sends it" {
  sender="$(dirname "$(readlink -f "$CA")")/ca-link"
  ( umask 077; add --own -q )
  I="$(basename "$L"/out/*)"
  as ca env -u CA_HOME "${FHS[@]:1}" bash -c 'umask 077; "$0" link run' "$CA"
  [ ! -e "$P/1.json" ]; [ "$(who "$L/out/$I/1.json")" = "ca:ca-link 640" ]
  as ca-link env -i "$sender" run "$L"
  [ -f "$P/1.json" ]; [ "$(who "$L/state/$I.json")" = "ca-link:ca 640" ]
  # nothing is due, for either
  [ -z "$(as ca "${FHS[@]}" "$CA" link run)" ]; [ -z "$(as ca-link "$sender" run "$L")" ]
  # and with cron, root does both
  "${FHS[@]}" "$CA" crl build -q; "${FHS[@]}" "$CA" link run
  [ -f "$P/2.json" ]; [ "$(who "$V/export/readers.json")" = "ca:ca 600" ]
  [ "$(find "$V" "$L/out" "$L/state" -user root | wc -l)" -eq 0 ]
}

@test "root: a pairing turns the timer on, the last one that goes turns it off, and off by hand stays off" {
  # ca looks for this folder to tell whether systemd runs here
  [[ -d /run/systemd/system ]] || { mkdir -p /run/systemd/system; MADE=1; }
  asked() { grep -c -- "^$1" "$SYS/calls" || true; }
  pair() { platform "$BATS_TEST_TMPDIR/$1"; printf '%s\n' "$STRING" | "${FHS[@]}" "$CA" link add "$1" --own; }
  rm_link() { : > "$SYS/calls"; "${FHS[@]}" "$CA" link rm "$1" -y -q; }

  # not for a pairing that failed
  good="$STRING"; STRING="${STRING%:*}:00000000000000000000000000000000"
  run add --own; [ "$status" -eq 1 ]; [ "$(asked enable)" = 0 ]
  STRING="$good"; run add --own
  [ "$status" -eq 0 ]; [[ "$output" == *"within five minutes"* ]]; [ "$(grep enable "$SYS/calls")" = "enable --now ca-link.timer" ]
  # once in the audit log, though two processes did it
  [ "$(jq -r 'select(.verb == "link add" and .result == "ok") | .verb' "$V/audit.jsonl" | wc -l)" -eq 1 ]

  # nothing runs while a link goes, and the others get theirs after it
  pair two; rm_link two
  [ "$(asked "stop ca-link.timer ca-link.service ca-export.service")" = 1 ]; [ "$(cat "$SYS/timer")" = active ]; [ "$(asked disable)" = 0 ]
  # somebody turned it off
  pair three; echo inactive > "$SYS/timer"; rm_link three; [ "$(cat "$SYS/timer")" = inactive ]
  rm_link panel; [ "$(asked "disable ca-link.timer")" = 1 ]; [ "$(asked start)" = 0 ]

  # the package on a host that has a CA: with a link this timer too, and not without
  package() { : > "$SYS/calls"; CA_CONF="$E/ca.conf" CA_DATA_DIR="$V" CA_LINK_DIR="$L" sh "$REPO_ROOT/packaging/restore-timers.sh" >/dev/null; }
  package; [ "$(asked "enable --now ca-renew.timer")" = 1 ]; [ "$(asked "enable --now ca-link.timer")" = 0 ]
  pair five; package; [ "$(asked "enable --now ca-link.timer")" = 1 ]

  # and after an upgrade: only when it is turned on and does not run, as after a time on 2.4
  upgraded() { : > "$SYS/calls"; CA_CONF="$E/ca.conf" CA_DATA_DIR="$V" CA_LINK_DIR="$L" sh "$REPO_ROOT/packaging/restore-timers.sh" upgrade; }
  echo failed > "$SYS/timer"; run upgraded
  [ "$status" -eq 0 ]; [[ "$output" == *"ca-link.timer started"* ]]; [ "$(cat "$SYS/timer")" = active ]
  run upgraded; [ -z "$output" ]; [ "$(asked start)" = 0 ]; [ "$(asked enable)" = 0 ]
  echo inactive > "$SYS/timer"; touch "$SYS/turned-off"; run upgraded
  [ -z "$output" ]; [ "$(asked start)" = 0 ]; [ "$(cat "$SYS/timer")" = inactive ]; rm "$SYS/turned-off"

  # it cannot be turned on: the pairing stands, and that is said
  touch "$SYS/refuses"; run pair four
  [ "$status" -eq 0 ]; [[ "$output" == *"Nothing is sent by itself"* ]]
}
