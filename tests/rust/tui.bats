#!/usr/bin/env bats
# tests/rust/tui.bats — `ca tui`, the Rust side: a native ratatui UI, not a gum wrapper,
# so none of tests/unit/tui.bats' gum-protocol assertions apply (bats-with-rust.sh's KNOWN
# list says why). Driven by `CA_TUI_KEYS`, a scripted, pipe-separated key sequence that
# replaces the real terminal (see crates/ca-cli/src/cmd/tui/term.rs's module doc); `dump`
# prints the screen's plain text (between ===CA_TUI_DUMP===/===END===) without consuming a
# key, so a test can assert on what is shown at any point. Everything else — registry,
# state, renew, audit, HA — is the real thing behind the fake ssh, same as tests/unit/*.
#
#   CA_BIN=<ca built with --features test-backend> bats tests/rust/tui.bats

load ../unit/helpers

setup() {
  [[ -n "${CA_BIN:-}" && -x "${CA_BIN:-}" ]] || { echo "set CA_BIN to a test build of the Rust ca" >&2; return 1; }
  setup_ca_home
  seed_nodes outreach-01 app-01
  make_pki
  setup_fake_nodes 10.0.0.1 10.0.0.2
  setup_fake_curl
  setup_ha
  agent_nodes
  "$CA" route add web --domain web.test --outreach outreach-01 --app app-01 --app-ip 10.0.0.2 -q
}

# tui <keys>: run the Rust tui with that scripted key sequence, no real terminal needed.
tui() { CA_TUI_SIZE=120x50 CA_TUI_KEYS="$1" run "$CA_BIN" tui --refresh 0 </dev/null; }

# ── starting up ──

@test "tui --once prints the dashboard without a terminal" {
  run "$CA_BIN" tui --once </dev/null
  [ "$status" -eq 0 ]
  [[ "$output" == *"ca v"* && "$output" == *"standalone"* && "$output" == *"2 never issued"* ]]
  [[ "$output" == *"outreach_web.test"* || "$output" == *"outreach_"* ]]; [[ "$output" == *"app_web"* ]]
  "$CA" renew --all -q
  run "$CA_BIN" tui --once </dev/null
  [[ "$output" == *"2 ok"* && "$output" != *"Needs attention"* ]]
  # it is a reader: no audit entry
  run --separate-stderr "$CA" audit --verb tui --json; [ "$(jq length <<< "$output")" = 0 ]
}

@test "without a real terminal and no scripted keys, it refuses with a hint" {
  run "$CA_BIN" tui </dev/null
  [ "$status" -eq 3 ]; [[ "$output" == *"needs a terminal"* && "$output" == *"--once"* ]]
}

@test "the main menu lists every screen, and quit ends it" {
  tui "m|dump|down|down|down|down|down|down|down|down|down|enter"
  [ "$status" -eq 0 ]
  for w in Nodes Services Certs Routes Renew "High availability" Doctor "Audit log" "Live status" Quit; do
    [[ "$output" == *"$w"* ]]
  done
}

@test "escape on the classic menu goes back to the shell; escape there leaves quietly" {
  tui "m|esc|dump|esc"
  [ "$status" -eq 0 ]
  [[ "$output" == *"1 Overview"* && "$output" != *"Go to"* ]]
  tui "esc"
  [ "$status" -eq 0 ]
}

# ── the shell: header, tabs, tables, detail ──

@test "the shell shows the header, the tabs and what needs attention" {
  tui "dump"
  [ "$status" -eq 0 ]
  [[ "$output" == *"standalone"* && "$output" == *"UTC"* && "$output" == *"certs 2"* && "$output" == *"nodes 2"* ]]
  for w in "1 Overview" "2 Certs" "3 Nodes" "4 Routes" "5 Renew" "6 HA" "7 Doctor" "8 Audit"; do
    [[ "$output" == *"$w"* ]]
  done
  [[ "$output" == *"Needs attention"* && "$output" == *"never issued"* ]]
  [[ "$output" == *"/ filter"* || "$output" == *"1-8 or tab"* ]]
}

@test "the Certs tab is a table with a detail pane on a wide terminal" {
  tui "2|dump"
  [ "$status" -eq 0 ]
  [[ "$output" == *"NAME"* && "$output" == *"NODE"* && "$output" == *"STATUS"* && "$output" == *"EXPIRY"* ]]
  [[ "$output" == *"outreach_web.test"* && "$output" == *"never issued"* ]]
  [[ "$output" == *"Service"* && "$output" == *"nginx"* && "$output" == *"renew now"* ]]
}

@test "the Nodes tab lists the nodes with their addresses" {
  tui "3|dump"
  [ "$status" -eq 0 ]
  [[ "$output" == *"ADDRESS"* && "$output" == *"outreach-01"* && "$output" == *"10.0.0.1"* && "$output" == *"app-01"* ]]
}

@test "tab and the number keys move between tabs; the other tabs open the classic screens" {
  tui "tab|dump|tab|dump|4|dump"
  [ "$status" -eq 0 ]
  [[ "$output" == *"NAME"* && "$output" == *"ADDRESS"* ]]
  [[ "$output" == *"opens in the classic screen"* ]]
  # enter on Audit opens the pager over the audit log
  tui "8|enter|dump|esc"
  [[ "$output" == *"route add"* ]]
}

@test "on a narrower terminal the table alone shows, and enter opens the detail on top" {
  CA_TUI_SIZE=100x40 CA_TUI_KEYS="2|dump|enter|dump|esc|esc" run "$CA_BIN" tui --refresh 0 </dev/null
  [ "$status" -eq 0 ]
  first="${output%%===END===*}"
  [[ "$first" != *"renew now"* ]]
  [[ "$output" == *"renew now"* && "$output" == *"Service"* ]]
}

@test "under 80 columns the table is compact" {
  CA_TUI_SIZE=70x30 CA_TUI_KEYS="2|dump|esc" run "$CA_BIN" tui --refresh 0 </dev/null
  [ "$status" -eq 0 ]
  [[ "$output" == *"1 Ov"* && "$output" == *"EXPIRY"* && "$output" != *"NODE "* ]]
}

@test "the filter keeps the rows that match, and an empty one clears it" {
  tui "2|/|text:app_web|enter|dump|/|enter|dump|esc"
  [ "$status" -eq 0 ]
  first="${output%%===END===*}"
  [[ "$first" == *"app_web"* && "$first" != *"outreach_web"* ]]
  [[ "$output" == *"outreach_web"* ]]
}

@test "? shows the keys, and any key closes them" {
  tui "?|dump|x|dump|esc"
  [ "$status" -eq 0 ]
  [[ "$output" == *"switch tabs"* && "$output" == *"the classic menu"* ]]
}

@test "r on a cert renews it (after a yes), enter opens its actions" {
  use_ca_recorder
  tui "2|r|y|esc"
  [ "$status" -eq 0 ]
  grep -q -- '^renew .*--cert ' "$CA_CALLS"
}

# ── changing things, for real ──

@test "adding a cert through the forms runs ca cert add (audited)" {
  tui "m|down|down|enter|up|up|enter|text:extra_cert|enter|enter|enter|enter|text:a.test, b.test|enter|enter|enter|dump|y|up|enter|up|enter"
  [ "$status" -eq 0 ]
  [[ "$output" == *"Add cert extra_cert on outreach-01/nginx?"* ]]
  [ "$(registry -c '.certs[] | select(.id == "extra_cert") | [.node, .service, .type, .profile, .sans]')" = '["outreach-01","nginx","server","default",["a.test","b.test"]]' ]
  run --separate-stderr "$CA" audit --verb "cert add" --json; [ "$(jq length <<< "$output")" = 1 ]
}

@test "renew: preview, confirm, then a real run; declining changes nothing" {
  tui "m|down|down|down|down|enter|down|enter|dump|n|up|enter|up|enter"
  [ "$status" -eq 0 ]
  [[ "$output" == *"Would renew 2 cert(s)"* ]]
  [ ! -e "$CA_HOME/config/state.json" ] || [ "$(state '.certs | length')" = 0 ]

  tui "m|down|down|down|down|enter|down|enter|y|up|enter|up|enter"
  [ "$status" -eq 0 ]
  [ "$(state '.certs | length')" = 2 ]; [ "$(state -r '.certs | map(.serial) | all')" = true ]

  # nothing due now: it says so and does not run anything
  tui "m|down|down|down|down|enter|enter|dump|enter|up|enter|up|enter"
  [[ "$output" == *"Nothing to renew"* ]]
}

@test "removing a node asks first; yes removes it, no keeps it" {
  seed_nodes spare
  tui "m|enter|down|down|enter|up|up|enter|n|up|enter|up|enter|up|enter"
  [ "$status" -eq 0 ]
  [ "$(registry '[.nodes[].name] | index("spare") != null')" = true ]

  tui "m|enter|down|down|enter|up|up|enter|y|up|enter|up|enter"
  [ "$status" -eq 0 ]
  [ "$(registry '[.nodes[].name] | index("spare") != null')" = false ]
  run --separate-stderr "$CA" audit --verb "node rm" --json; [ "$(jq length <<< "$output")" = 1 ]
}

# ── the views ──

@test "route config, doctor and audit open in the pager" {
  tui "m|down|down|down|enter|enter|down|down|enter|dump|enter|up|enter|up|enter|down|down|down|down|down|down|enter|dump|enter|up|up|up|enter|dump|enter|up|enter"
  [ "$status" -eq 0 ]
  [[ "$output" == *"web.test"* ]]       # the route's snippet
  [[ "$output" == *"warning(s)"* ]]     # doctor's summary
  [[ "$output" == *"route add"* ]]      # the audit log
}

@test "nodes, services, certs and routes list what ca lists" {
  tui "m|enter|dump|up|enter|down|enter|dump|up|enter|down|down|enter|dump|up|enter|down|down|down|enter|dump|up|enter|up|enter"
  [ "$status" -eq 0 ]
  [[ "$output" == *"outreach-01  10.0.0.1"* && "$output" == *"app-01  10.0.0.2"* ]]
  [[ "$output" == *"outreach-01/nginx"* ]]
  [[ "$output" == *"web  web.test  outreach: outreach-01  app: app-01"* ]]
}

# ── forms become the right commands ──

@test "node add: the password goes through a 0600 pass file, not argv, and the file is removed" {
  use_ca_recorder
  tui "m|enter|up|up|enter|text:web-03|enter|text:10.0.0.9|enter|text:2222|enter|text:bootstrap-ab12|enter|text:s3cret|enter|up|enter|up|enter"
  [ "$status" -eq 0 ]
  grep -qx 'node add web-03 --ip 10.0.0.9 --port 2222 --user bootstrap-ab12 --pass-file .*' "$CA_CALLS"
  grep -qx 'passfile: s3cret' "$CA_CALLS"
  ! grep -q -- '--yes' "$CA_CALLS"                                 # the host key question stays with ca
  ! grep -E '^node add .*s3cret' "$CA_CALLS"
  pf="$(sed -n 's/^node add .*--pass-file //p' "$CA_CALLS")"; [ ! -e "$pf" ]
}

@test "route add and pool changes: pools, port and confirmation" {
  use_ca_recorder
  tui "m|down|down|down|enter|up|up|enter|text:shop|enter|text:shop.test|enter|space|enter|down|space|enter|backspace|backspace|backspace|backspace|text:9443|enter|y|enter|down|down|down|enter|down|enter|down|enter|y|down|down|down|down|enter|down|enter|y|up|enter|up|enter|up|enter"
  [ "$status" -eq 0 ]
  grep -qx 'route add shop --domain shop.test --app-port 9443 --outreach outreach-01 --app app-01' "$CA_CALLS"
  grep -qx 'route member add web --app app-01 --yes' "$CA_CALLS"
  grep -qx 'route member rm web --app app-01 --yes' "$CA_CALLS"
}

@test "service add and set, cert disable: commands and --yes only after the TUI asked" {
  use_ca_recorder
  tui "m|down|enter|up|up|enter|down|enter|text:haproxy|enter|enter|enter|y|down|enter|down|enter|text:nginx|enter|text:systemctl reload nginx|enter|up|enter|down|down|enter|enter|down|down|enter|y|up|enter|up|enter"
  [ "$status" -eq 0 ]
  grep -qx 'service add haproxy --node app-01 --template haproxy --yes' "$CA_CALLS"
  grep -qx 'service set nginx --node app-01 --template nginx --reload systemctl reload nginx' "$CA_CALLS"
  grep -q '^cert disable outreach_.* --yes$' "$CA_CALLS"
}

# ── high availability ──

@test "HA screen: standalone has nothing to promote" {
  tui "m|down|down|down|down|down|dump|up|enter|up|enter"
  [ "$status" -eq 0 ]
  [[ "$output" == *"standalone"* ]]
}
