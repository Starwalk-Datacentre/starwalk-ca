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

@test "the dashboard puts failures first and says why" {
  "$CA" renew --all -q
  touch "$FAKE/down.10.0.0.1"; "$CA" renew --all -q || true
  run "$CA" tui --once </dev/null
  [ "$status" -eq 0 ]
  [[ "$output" == *"Needs attention"* && "$output" == *"outreach-01"* && "$output" == *"failing"* ]]
}

@test "without gum there is an install hint and exit 3; without a terminal too" {
  CA_TUI_GUM=no-such-gum run "$CA" tui </dev/null
  [ "$status" -eq 3 ]; [[ "$output" == *"needs gum"* && "$output" == *"--once"* ]]
  unset CA_TUI_NOTTY
  run "$CA" tui </dev/null
  [ "$status" -eq 3 ]; [[ "$output" == *"needs a terminal"* ]]
}

@test "the main menu lists every screen, and quit ends it" {
  gum_script choose:Quit
  tui; [ "$status" -eq 0 ]
  [ -z "$(gum_left)" ]
  run glog
  for w in Nodes Services Certs Routes Renew "High availability" Doctor "Audit log" "Live status" Quit; do [[ "$output" == *"$w"* ]]; done
  [[ "$output" != *EXHAUSTED* ]]
}

@test "escape on the main menu leaves quietly; a timeout refreshes" {
  gum_script choose:timeout choose:esc
  tui; [ "$status" -eq 0 ]
  [ "$(glog | grep -c '^choose|Go to')" = 2 ]
}

# ── changing things, for real ──

@test "adding a cert through the forms runs ca cert add (audited)" {
  gum_script choose:Certs "choose:+ Add" input:extra_cert choose:outreach-01 choose:nginx choose:server \
             "input:a.test, b.test" input:default input: confirm:yes choose:Back choose:Quit
  tui; [ "$status" -eq 0 ]
  [ -z "$(gum_left)" ]; [[ "$(glog)" != *EXHAUSTED* && "$(glog)" != *EXPECTED* && "$(glog)" != *"NO ITEM"* ]]
  [ "$(registry -c '.certs[] | select(.id == "extra_cert") | [.node, .service, .type, .profile, .sans]')" = '["outreach-01","nginx","server","default",["a.test","b.test"]]' ]
  run --separate-stderr "$CA" audit --verb "cert add" --json; [ "$(jq length <<< "$output")" = 1 ]
}

@test "renew: preview, confirm, then a real run; declining changes nothing" {
  gum_script choose:Renew choose:Everything confirm:no choose:Back choose:Quit
  tui; [ "$status" -eq 0 ]
  [[ "$output" == *"Would renew 2 cert(s)"* ]]
  [ ! -e "$CA_HOME/config/state.json" ] || [ "$(state '.certs | length')" = 0 ]
  gum_script choose:Renew choose:Everything confirm:yes choose:Back choose:Quit
  tui; [ "$status" -eq 0 ]
  [ "$(state '.certs | length')" = 2 ]; [ "$(state -r '.certs | map(.serial) | all')" = true ]
  # nothing due now: it says so and does not ask
  gum_script choose:Renew "choose:What is due" choose:Back choose:Quit
  : > "$GUM_DIR/log"
  tui; [[ "$output" == *"Nothing to renew"* ]]
  [[ "$(glog)" != *confirm* ]]
}

@test "removing a node asks first; yes removes it, no keeps it" {
  seed_nodes spare
  gum_script choose:Nodes choose:spare choose:Remove confirm:no choose:Back choose:Back choose:Quit
  tui; [ "$status" -eq 0 ]
  [ "$(registry '[.nodes[].name] | index("spare") != null')" = true ]
  [ -z "$(gum_left)" ]
  gum_script choose:Nodes choose:spare choose:Remove confirm:yes choose:Back choose:Quit
  tui; [ "$status" -eq 0 ]
  [ "$(registry '[.nodes[].name] | index("spare") != null')" = false ]
  [ -z "$(gum_left)" ]
  run --separate-stderr "$CA" audit --verb "node rm" --json; [ "$(jq length <<< "$output")" = 1 ]
}

# ── the views ──

@test "route config, doctor and audit open in the pager" {
  gum_script choose:Routes choose:web choose:Config choose:Back choose:Back choose:Doctor "choose:Audit log" choose:Quit
  tui; [ "$status" -eq 0 ]
  [[ "$(cat "$GUM_DIR/pager")" == *"web.test"* ]]                 # the route's snippet
  [[ "$(cat "$GUM_DIR/pager")" == *"warning(s)"* ]]               # doctor's summary
  [[ "$(cat "$GUM_DIR/pager")" == *"route add"* ]]                # the audit log
}

@test "nodes, services, certs and routes list what ca lists" {
  gum_script choose:Nodes choose:Back choose:Services choose:Back choose:Certs choose:Back choose:Routes choose:Back choose:Quit
  tui; [ "$status" -eq 0 ]
  run glog
  [[ "$output" == *"outreach-01  10.0.0.1"* && "$output" == *"app-01  10.0.0.2"* ]]
  [[ "$output" == *"outreach-01/nginx"* ]]
  [[ "$output" == *"web  web.test  outreach: outreach-01  app: app-01"* ]]
}

# ── forms become the right commands ──

@test "node add: the password goes through a 0600 pass file, not argv, and the file is removed" {
  use_ca_recorder
  gum_script choose:Nodes "choose:+ Add" input:web-03 input:10.0.0.9 input:2222 input:bootstrap-ab12 input:s3cret choose:Back choose:Quit
  tui; [ "$status" -eq 0 ]
  grep -qx 'node add web-03 --ip 10.0.0.9 --port 2222 --user bootstrap-ab12 --pass-file .*' "$CA_CALLS"
  grep -qx 'passfile: s3cret' "$CA_CALLS"
  ! grep -q -- '--yes' "$CA_CALLS"                                 # the host key question stays with ca
  ! grep -E '^node add .*s3cret' "$CA_CALLS"
  pf="$(sed -n 's/^node add .*--pass-file //p' "$CA_CALLS")"; [ ! -e "$pf" ]
}

@test "route add and pool changes: pools, port and confirmation" {
  use_ca_recorder
  gum_script choose:Routes "choose:+ Add" input:shop input:shop.test many:outreach-01 many:app-01 input:9443 confirm:yes \
             choose:Back \
             choose:Routes choose:web "choose:Add a node" choose:app choose:app-01 confirm:yes \
             "choose:Take a node" "choose:app  app-01" confirm:yes choose:Back choose:Back choose:Quit
  tui; [ "$status" -eq 0 ]
  [ -z "$(gum_left)" ]; [[ "$(glog)" != *EXHAUSTED* && "$(glog)" != *EXPECTED* && "$(glog)" != *"NO ITEM"* ]]
  grep -qx 'route add shop --domain shop.test --app-port 9443 --outreach outreach-01 --app app-01' "$CA_CALLS"
  grep -qx 'route member add web --app app-01 --yes' "$CA_CALLS"
  grep -qx 'route member rm web --app app-01 --yes' "$CA_CALLS"
}

@test "service add and set, cert disable: commands and --yes only after the TUI asked" {
  use_ca_recorder
  gum_script choose:Services "choose:+ Add" choose:app-01 input:haproxy input:haproxy input: confirm:yes \
             choose:app-01/nginx "choose:Change" input:nginx input:"systemctl reload nginx" choose:Back \
             choose:Certs choose:outreach choose:Disable confirm:yes choose:Back choose:Quit
  tui; [ "$status" -eq 0 ]
  [ -z "$(gum_left)" ]; [[ "$(glog)" != *EXHAUSTED* && "$(glog)" != *EXPECTED* && "$(glog)" != *"NO ITEM"* ]]
  grep -qx 'service add haproxy --node app-01 --template haproxy --yes' "$CA_CALLS"
  grep -qx 'service set nginx --node app-01 --template nginx --reload systemctl reload nginx' "$CA_CALLS"
  grep -q '^cert disable outreach_.* --yes$' "$CA_CALLS"
}

# ── high availability ──

@test "HA screen: standalone has nothing to promote" {
  gum_script "choose:High" choose:Back choose:Quit
  tui; [ "$status" -eq 0 ]
  [[ "$output" == *"standalone"* ]]; [[ "$(glog)" != *"Promote"* ]]
}

@test "HA screen on a standby: promoting needs the word, then takes over" {
  enroll_standby -q
  hb_age() { jq --arg t "$(date -u -d "-$1 minutes" +%Y-%m-%dT%H:%M:%SZ)" '.received_at = $t' "$STB/ha/heartbeat.json" > "$BATS_TEST_TMPDIR/hb" && mv "$BATS_TEST_TMPDIR/hb" "$STB/ha/heartbeat.json"; }
  hb_age 15
  gum_script choose:High choose:Promote input:nope choose:Back choose:Quit
  run stb tui --refresh 0 </dev/null
  [ "$status" -eq 0 ]; [[ "$output" == *"standby"* && "$output" == *"Not promoted"* ]]
  [ "$(stb ha status --json 2>/dev/null | jq -r .role)" = standby ]
  gum_script choose:High choose:Promote input:promote choose:Back choose:Quit
  run stb tui --refresh 0 </dev/null
  [ "$status" -eq 0 ]
  run --separate-stderr stb ha status --json
  [ "$(jq -r '[.role, .epoch] | join(",")' <<< "$output")" = "primary,2" ]
}
