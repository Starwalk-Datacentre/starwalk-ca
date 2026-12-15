#!/usr/bin/env bats
# Phase 7: `ca tui`. gum is replaced by a script of answers (helpers.bash: setup_fake_gum);
# everything else — registry, state, renew, audit, HA — is the real thing behind the fake ssh.

load helpers

setup() {
  setup_ca_home
  seed_nodes outreach-01 app-01
  make_pki
  setup_fake_nodes 10.0.0.1 10.0.0.2
  setup_fake_curl
  setup_ha
  agent_nodes
  setup_fake_gum
  "$CA" route add web --domain web.test --outreach outreach-01 --app app-01 --app-ip 10.0.0.2 -q
}

tui() { run "$CA" tui --refresh 0 "$@" </dev/null; }
glog() { cat "$GUM_DIR/log"; }

# ── starting up ──

@test "tui --once prints the dashboard without gum or a terminal" {
  CA_TUI_GUM=no-such-gum run "$CA" tui --once </dev/null
  [ "$status" -eq 0 ]
  [[ "$output" == *"ca v"* && "$output" == *"standalone"* && "$output" == *"2 never issued"* ]]
  [[ "$output" == *"outreach_web.test"* || "$output" == *"outreach_"* ]]; [[ "$output" == *"app_web"* ]]
  "$CA" renew --all -q
  CA_TUI_GUM=no-such-gum run "$CA" tui --once </dev/null
  [[ "$output" == *"2 ok"* && "$output" != *"Needs attention"* ]]
  # it is a reader: no audit entry
  run --separate-stderr "$CA" audit --verb tui --json; [ "$(jq length <<< "$output")" = 0 ]
}

@test "the dashboard heads the date: EXPIRES is the time left, LAST RENEWED is the date" {
  "$CA" renew --all -q
  run "$CA" tui --once </dev/null
  [ "$status" -eq 0 ]
  [[ "$output" == *"EXPIRES"*"LAST RENEWED"* ]]
  # a cert row: the time left, then the day it was renewed
  [[ "$output" =~ in\ [0-9]+[dh]\ +[0-9]{4}-[0-9]{2}-[0-9]{2}\ [0-9]{2}:[0-9]{2} ]]
}

@test "the dashboard puts failures first and says why" {
  "$CA" renew --all -q
  touch "$FAKE/down.10.0.0.1"; "$CA" renew --all -q || true
  run "$CA" tui --once </dev/null
  [ "$status" -eq 0 ]
  [[ "$output" == *"Needs attention"* && "$output" == *"outreach-01"* && "$output" == *"failing"* ]]
}

# ── changing things, for real ──

# ── the views ──

# ── forms become the right commands ──

# ── high availability ──
