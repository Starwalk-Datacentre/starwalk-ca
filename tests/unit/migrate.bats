#!/usr/bin/env bats
# Registry schema 1 → 2 upgrade (tests/fixtures/registry-v1.json)

load helpers

setup() {
  setup_ca_home
  cp "$REPO_ROOT/tests/fixtures/registry-v1.json" "$CA_HOME/config/nodes.json"
}

@test "first use upgrades a v1 registry in place, with a backup" {
  run --separate-stderr "$CA" list --json
  [ "$status" -eq 0 ] && [[ "$stderr" == *"upgraded to schema 2"* ]]
  [ "$(registry .schema)" = 2 ]
  ls "$CA_HOME"/config/nodes.json.v1-*.bak >/dev/null
  [ "$(jq -r '.routes[0].last_renewed' "$CA_HOME"/config/nodes.json.v1-*.bak)" = "2026-11-14T03:00:09Z" ]
}

@test "nodes keep identity; services get templates; equivalent reloads are dropped" {
  "$CA" list -q >/dev/null 2>&1
  [ "$(registry -c '[.nodes[] | [.name, .ip, .ssh_port, .key]]')" = '[["outreach-01","192.168.1.21",22,"/opt/ca/keys/outreach-01_ed25519"],["app-01","192.168.1.50",2222,"/opt/ca/keys/app-01_ed25519"]]' ]
  [ "$(registry -c '.nodes[1].services')" = '[{"name":"nginx","template":"nginx"},{"name":"authentik","template":"generic","reload":"docker restart authentik"}]' ]
  [ "$(registry -c '[.nodes[] | has("last_renewed")] | any')" = false ]
}

@test "routes keep their cert names; never-issued v1 definitions come back disabled" {
  "$CA" list -q >/dev/null 2>&1
  [ "$(registry -c '.routes[0] | [.app_cert_name, .outreach_cert, .service, .profile, has("last_renewed")]')" = '["app_entertainment","outreach_entertainment.example.com","nginx","default",false]' ]
  [ "$(registry -c '.certs | map([.id, .type, .sans, .enabled])')" = '[["app-01.internal","both",["app-01.internal","192.168.1.50"],false],["grafana.internal","server",["grafana.internal"],false]]' ]
  run --separate-stderr "$CA" renew --all --dry-run --json
  [ "$(jq -c '[.skipped, [.certs[].id]]' <<< "$output")" = '[2,["outreach_entertainment.example.com","app_entertainment"]]' ]
}

@test "route timestamps seed state.json" {
  "$CA" list -q >/dev/null 2>&1
  [ "$(state -c '.certs.app_entertainment.last_success')" = '"2026-11-14T03:00:09Z"' ]
  [ "$("$CA" route ls --json | jq -r '.[0].last_renewed')" = "2026-11-14T03:00:09Z" ]
}

@test "dry-run never writes the upgrade" {
  before="$(cat "$CA_HOME/config/nodes.json")"
  run "$CA" route add r2 --domain r2.test --outreach outreach-01 --app app-01 --app-ip 192.168.1.50 --dry-run
  [ "$status" -eq 0 ] && [[ "$output" == *"schema 1"* ]]
  [ "$(cat "$CA_HOME/config/nodes.json")" = "$before" ]
  [ ! -e "$CA_HOME/config/state.json" ]
}

@test "the upgrade is idempotent and a newer schema is refused" {
  "$CA" list -q >/dev/null 2>&1
  first="$(cat "$CA_HOME/config/nodes.json")"
  "$CA" list -q >/dev/null 2>&1
  [ "$(cat "$CA_HOME/config/nodes.json")" = "$first" ]
  jq '.schema = 9' "$CA_HOME/config/nodes.json" > "$BATS_TEST_TMPDIR/r" && mv "$BATS_TEST_TMPDIR/r" "$CA_HOME/config/nodes.json"
  run "$CA" list
  [ "$status" -eq 3 ] && [[ "$output" == *"newer"* ]]
}
