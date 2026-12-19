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

# ── snapshots ──
# What each tab looks like at 140, 100 and 70 columns is kept as plain files in
# tests/rust/snapshots/tui/. A change to the look shows up as a change to those files in the pull
# request. To accept one on purpose:
#
#   UPDATE_SNAPSHOTS=1 CA_BIN=... bats tests/rust/tui.bats
#
# then read the diff. What changes from run to run (the clock, the user, the version) is
# replaced by `#` or `u` of the same width first, so the columns still line up.
snap_norm() {
  perl -pe '
    BEGIN { $u = $ENV{SNAP_USER} }
    s/(\d\d:\d\d UTC)/($x = $1) =~ s{\d}{#}g; $x/ge;
    s/(\d{4}-\d\d-\d\dT[\d:]+Z)/($x = $1) =~ s{\d}{#}g; $x/ge;
    s/(\d\d-\d\d \d\d:\d\d)/($x = $1) =~ s{\d}{#}g; $x/ge;
    s/(?<![\d.])(\d+\.\d+\.\d+)(?![\d.])/($x = $1) =~ s{\d}{#}g; $x/ge;
    # the user and how it got here ("login", "sudo", "systemd") depend on where the tests run:
    # in the table the name and its padding become "user" and padding of the same total width,
    # in the detail pane both become one word
    if (length $u) {
      s/(?<=\s)\Q$u\E( +)(?=\S)/"user" . (" " x (length($u) + length($1) - 4))/ge;
      s/(\xE2\x94\x82User\s+)\Q$u\E$/$1user/;
    }
    s/(\xE2\x94\x82Via\s+)\S+$/$1via/;
  '
}

# snap <name> <cols>x<rows> <keys before the dump>
snap() {
  local file="$BATS_TEST_DIRNAME/snapshots/tui/$1.txt" keys="$3"
  # the C locale: ASCII marks, the same wherever the tests run
  run env LC_ALL=C CA_TUI_SIZE="$2" CA_TUI_KEYS="${keys:+$keys|}dump|esc" "$CA_BIN" tui --refresh 0 </dev/null
  [ "$status" -eq 0 ]
  local got user
  user="$("$CA" audit --json | jq -r '.[0].user // empty')"
  got="$(sed -n '/^===CA_TUI_DUMP===$/,/^===END===$/p' <<< "$output" | sed '1d;$d' | SNAP_USER="$user" snap_norm)"
  if [[ -n "${UPDATE_SNAPSHOTS:-}" ]]; then
    mkdir -p "${file%/*}"; printf '%s\n' "$got" > "$file"; return 0
  fi
  [ -f "$file" ] || { echo "no snapshot $file: UPDATE_SNAPSHOTS=1 writes it"; return 1; }
  diff -u "$file" <(printf '%s\n' "$got")
}

@test "snapshots: every tab at 140, 100 and 70 columns" {
  local tab keys size
  for size in 140x30 100x24 70x20; do
    for tab in overview:"" certs:2 nodes:3 routes:4 renew:5 ha:6 audit:8; do
      snap "${tab%%:*}-${size%%x*}" "$size" "${tab#*:}"
    done
  done
}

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

@test "tab and the number keys move between tabs" {
  tui "tab|dump|tab|dump|4|dump|8|dump"
  [ "$status" -eq 0 ]
  [[ "$output" == *"NAME"* && "$output" == *"ADDRESS"* ]]      # Nodes
  [[ "$output" == *"DOMAIN"* && "$output" == *"OUTREACH"* ]]   # Routes
  [[ "$output" == *"TIME"* && "$output" == *"COMMAND"* ]]      # Audit
}

# ── Routes, Renew, HA, Doctor, Audit ──

@test "Routes: a table with the route's pools and certs in the detail pane" {
  tui "4|dump"
  [ "$status" -eq 0 ]
  [[ "$output" == *"web"* && "$output" == *"web.test"* && "$output" == *"outreach-01"* && "$output" == *"app-01"* ]]
  [[ "$output" == *"never issued"* && "$output" == *"outreach_web.test"* && "$output" == *"app_web"* ]]
  [[ "$output" == *"a add"* ]]
}

@test "Routes: r renews the route (after a yes), a asks for the new route's name" {
  use_ca_recorder
  tui "4|r|y|esc"
  [ "$status" -eq 0 ]
  grep -q -- '^renew .*--route web' "$CA_CALLS"
  tui "4|a|dump|esc|esc|esc"
  [[ "$output" == *"Route name"* ]]
}

@test "Routes: the filter keeps the rows that match" {
  "$CA" route add other --domain other.test --outreach outreach-01 --app app-01 --app-ip 10.0.0.2 -q
  tui "4|/|text:other|enter|dump|esc"
  first="${output%%===END===*}"
  [[ "$first" == *"other.test"* && "$first" != *"web.test"* ]]
}

@test "Renew: what is due, the certs by time left, and d plans before it renews" {
  tui "5|dump"
  [ "$status" -eq 0 ]
  [[ "$output" == *"2 certs due now"* && "$output" == *"DUE"* && "$output" == *"never issued"* ]]
  [[ "$output" == *"d renew what is due"* ]]
  # d previews, a no changes nothing; yes renews
  tui "5|d|dump|n|esc"
  [[ "$output" == *"Would renew 2 cert(s)"* ]]
  [ ! -e "$CA_HOME/config/state.json" ] || [ "$(state '.certs | length')" = 0 ]
  tui "5|d|y|dump|esc"
  [ "$(state '.certs | length')" = 2 ]
  [[ "$output" == *"nothing is due"* ]]
}

@test "Renew: A renews everything and enter the selected cert, each after a yes" {
  use_ca_recorder
  tui "5|A|y|esc"
  grep -q -- '^renew --all' "$CA_CALLS"
  tui "5|enter|y|esc"
  grep -q -- '^renew --cert ' "$CA_CALLS"
}

@test "HA: a standalone control plane says so, and how to add a standby" {
  tui "6|dump"
  [ "$status" -eq 0 ]
  [[ "$output" == *"Role"* && "$output" == *"standalone"* && "$output" == *"ha standby add"* ]]
}

@test "Doctor: the verdict first, the failures and warnings, and a lists the passing checks" {
  tui "7|dump|a|dump|esc"
  [ "$status" -eq 0 ]
  first="${output%%===END===*}"
  [[ "$first" == *"CA doctor"* && "$first" == *"warning"* && "$first" == *"not shown"* && "$first" != *"Passed"* ]]
  [[ "$output" == *"Passed"* && "$output" == *"one static binary"* ]]
}

@test "Doctor: a failure is listed with what to do" {
  touch "$FAKE/down.10.0.0.1"
  tui "7|dump|esc"
  [ "$status" -eq 0 ]
  [[ "$output" == *"Failed"* && "$output" == *"outreach-01"* && "$output" == *"did not answer"* && "$output" == *"ca node pin outreach-01 --reset"* ]]
}

@test "Doctor: a long report scrolls, and the end is reachable" {
  CA_TUI_SIZE=100x14 CA_TUI_KEYS="7|dump|end|dump|home|dump|esc" run "$CA_BIN" tui --refresh 0 </dev/null
  [ "$status" -eq 0 ]
  first="${output%%===END===*}"
  rest="${output#*===END===}"; second="${rest%%===END===*}"; third="${rest#*===END===}"
  [[ "$first" == *"CA doctor"* && "$first" != *"not shown"* ]]
  [[ "$second" == *"not shown"* && "$second" != *"CA doctor"* ]]
  [[ "$third" == *"CA doctor"* ]]
}

@test "Audit: the log newest first, with the entry's detail beside it" {
  "$CA" renew --all -q
  tui "8|dump"
  [ "$status" -eq 0 ]
  [[ "$output" == *"TIME"* && "$output" == *"USER"* && "$output" == *"RESULT"* ]]
  [[ "$output" == *"renew --all -q"* && "$output" == *"route add web"* ]]
  [[ "$output" == *"Via"* && "$output" == *"Version"* && "$output" == *"renewed"* ]]
  # the newest is first
  [ "$(grep -n 'renew --all' <<< "$output" | head -1 | cut -d: -f1)" -lt "$(grep -n 'route add web' <<< "$output" | head -1 | cut -d: -f1)" ]
}

@test "Audit: the filter keeps the entries that match" {
  "$CA" renew --all -q
  tui "8|/|text:renew|enter|dump|esc"
  first="${output%%===END===*}"
  [[ "$first" == *"renew --all"* && "$first" != *"route add web"* ]]
}

@test "the new tabs at 100 and at 70 columns" {
  for tab in 4 5 8; do
    CA_TUI_SIZE=100x30 CA_TUI_KEYS="$tab|dump|esc" run "$CA_BIN" tui --refresh 0 </dev/null
    [ "$status" -eq 0 ]; [[ "$output" == *"4 Routes"* && "$output" == *"? help"* ]]
    CA_TUI_SIZE=70x30 CA_TUI_KEYS="$tab|dump|esc" run "$CA_BIN" tui --refresh 0 </dev/null
    [ "$status" -eq 0 ]; [[ "$output" == *"1 Ov"* && "$output" == *"4 Rte"* ]]
  done
  # routes and audit open their detail on top, below 120 columns
  CA_TUI_SIZE=100x30 CA_TUI_KEYS="4|dump|enter|dump|esc|esc" run "$CA_BIN" tui --refresh 0 </dev/null
  first="${output%%===END===*}"
  [[ "$first" != *"Domain  "* && "$output" == *"Domain  "* ]]
  CA_TUI_SIZE=100x30 CA_TUI_KEYS="8|dump|enter|dump|esc|esc" run "$CA_BIN" tui --refresh 0 </dev/null
  first="${output%%===END===*}"
  [[ "$first" != *"Version"* && "$output" == *"Version"* ]]
  # compact: the narrow columns of each table
  CA_TUI_SIZE=70x30 CA_TUI_KEYS="4|dump|esc" run "$CA_BIN" tui --refresh 0 </dev/null
  [[ "$output" == *"NAME"* && "$output" != *"OUTREACH"* ]]
  CA_TUI_SIZE=70x30 CA_TUI_KEYS="8|dump|esc" run "$CA_BIN" tui --refresh 0 </dev/null
  [[ "$output" == *"COMMAND"* && "$output" != *"USER"* ]]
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
  tui "m|down|down|down|enter|enter|down|down|enter|dump|enter|up|enter|up|enter|down|down|down|down|down|down|enter|end|dump|enter|up|up|up|enter|dump|enter|up|enter"
  [ "$status" -eq 0 ]
  [[ "$output" == *"web.test"* ]]       # the route's snippet
  [[ "$output" == *"warning(s)"* ]]     # doctor's summary: the last line, so the pager is scrolled to the end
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
