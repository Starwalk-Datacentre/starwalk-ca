#!/usr/bin/env bats
# End-to-end CLI behaviour against a temp registry (no nodes contacted)

load helpers

setup() { setup_ca_home; seed_nodes outreach-01 app-01; }

add_route() { "$CA" route add web --domain web.test --outreach outreach-01 --app app-01 --app-ip 10.0.0.2 "$@"; }

@test "version and help" {
  run "$CA" version; [ "$status" -eq 0 ] && [[ "$output" == "ca v0."* ]]
  run "$CA" help;    [ "$status" -eq 0 ] && [[ "$output" == *"node add"* ]]
}

@test "unknown command and unknown verb exit 64" {
  run "$CA" frobnicate; [ "$status" -eq 64 ]
  run "$CA" node frob;  [ "$status" -eq 64 ]
}

@test "service add / ls / rm" {
  run "$CA" service add haproxy --node app-01 --reload "sudo systemctl reload haproxy"
  [ "$status" -eq 0 ]
  [ "$("$CA" service ls --node app-01 --json | jq -c 'map(.name)')" = '["nginx","haproxy"]' ]
  run "$CA" service add haproxy --node app-01 --reload x;  [ "$status" -eq 1 ]
  run "$CA" service add x --node nope --reload x;          [ "$status" -eq 1 ]
  run "$CA" service rm haproxy --node app-01 --yes;        [ "$status" -eq 0 ]
  [ "$(registry '[.nodes[1].services[].name]')" = '["nginx"]' ]
}

@test "multi-line reload command is refused" {
  run "$CA" service add x --node app-01 --reload $'a\nb'
  [ "$status" -eq 64 ]
}

@test "route add: JSON output, duplicates and unknown nodes" {
  run --separate-stderr add_route --json
  [ "$status" -eq 0 ] && [ "$(jq -r .route.app_cert_name <<< "$output")" = app_web ]
  run add_route;  [ "$status" -eq 1 ] && [[ "$output" == *"already exists"* ]]
  run "$CA" route add other --domain web.test --outreach outreach-01 --app app-01 --app-ip 10.0.0.2
  [ "$status" -eq 1 ] && [[ "$output" == *"already has a route"* ]]
  run "$CA" route add r2 --domain r2.test --outreach ghost --app app-01 --app-ip 10.0.0.2
  [ "$status" -eq 1 ]
}

@test "legacy verbs still work and print a deprecation notice" {
  run --separate-stderr "$CA" add-route --name web --domain web.test --outreach outreach-01 --app app-01 --app-ip 10.0.0.2
  [ "$status" -eq 0 ] && [[ "$stderr" == *"deprecated"* ]] && [[ "$stderr" == *"route add"* ]]
  [ "$(registry -r '.routes[0].name')" = web ]
}

@test "dry-run changes nothing" {
  before="$(cat "$CA_HOME/config/nodes.json")"
  run add_route --dry-run
  [ "$status" -eq 0 ] && [ "$(cat "$CA_HOME/config/nodes.json")" = "$before" ]
}

@test "node rm refuses to orphan routes; --with-routes removes both" {
  add_route >/dev/null
  run "$CA" node rm app-01 --yes
  [ "$status" -eq 1 ] && [[ "$output" == *"used by 1 route"* ]]
  run --separate-stderr "$CA" node rm app-01 --with-routes --yes --json
  [ "$status" -eq 0 ] && [ "$(jq -c .routes_removed <<< "$output")" = '["web"]' ]
  [ "$(registry '[.nodes[].name]')" = '["outreach-01"]' ] && [ "$(registry '.routes')" = '[]' ]
}

@test "destructive commands need --yes without a terminal" {
  add_route >/dev/null
  run "$CA" route rm web </dev/null
  [ "$status" -eq 64 ] && [ "$(registry '.routes | length')" -eq 1 ]
}

@test "renew: selector rules and exit codes" {
  run "$CA" renew;                          [ "$status" -eq 64 ]
  run "$CA" renew --all --route web;        [ "$status" -eq 64 ]
  run "$CA" renew --route nope;             [ "$status" -eq 3 ]
  run "$CA" renew --node outreach-01;       [ "$status" -eq 3 ]   # no routes yet
}

@test "renew --dry-run lists the work without config or CA key" {
  add_route >/dev/null
  run --separate-stderr "$CA" renew --all --dry-run --json
  [ "$status" -eq 0 ] && [ "$(jq -c '.routes[0].certs' <<< "$output")" = '["outreach_web.test","app_web"]' ]
}

@test "renew refuses to overlap a running renew (exit 3)" {
  exec 9>"$CA_HOME/config/.renew.lock"; flock 9
  run "$CA" renew --all
  [ "$status" -eq 3 ] && [[ "$output" == *"already running"* ]]
}

@test "renew without config is a precondition failure (exit 3)" {
  add_route >/dev/null
  run "$CA" renew --all
  [ "$status" -eq 3 ] && [[ "$output" == *"CA config not found"* ]]
}

@test "status --json reports an unreachable node without failing" {
  jq '.nodes[0].ip = "127.0.0.1" | .nodes[0].ssh_port = 1' "$CA_HOME/config/nodes.json" > "$BATS_TEST_TMPDIR/r" && mv "$BATS_TEST_TMPDIR/r" "$CA_HOME/config/nodes.json"
  run --separate-stderr "$CA" status --node outreach-01 --json
  [ "$status" -eq 0 ] && [ "$(jq -r '.nodes[0].reachable' <<< "$output")" = false ]
}

@test "list and node show emit valid JSON" {
  add_route >/dev/null
  [ "$("$CA" list --json | jq -c '[(.nodes | length), (.routes | length)]')" = '[2,1]' ]
  [ "$("$CA" node show app-01 --json 2>/dev/null | jq -r '.routes[0].name')" = web ]
}

@test "domain and cert definitions: add, duplicate, remove" {
  run "$CA" domain add a.test --node app-01 --service nginx;      [ "$status" -eq 0 ]
  run "$CA" domain add a.test --node outreach-01 --service nginx; [ "$status" -eq 1 ]
  run "$CA" domain rm a.test --yes;                               [ "$status" -eq 0 ]
  run "$CA" cert add c1 --node app-01 --service nginx --type both --san c1.test --san 10.0.0.2; [ "$status" -eq 0 ]
  run "$CA" cert add c2 --node app-01 --service nginx --type bogus --san x;  [ "$status" -eq 64 ]
  run "$CA" cert add c3 --node app-01 --service nginx --type server;         [ "$status" -eq 64 ]
  [ "$("$CA" cert ls --json | jq -c '.[0].sans')" = '["c1.test","10.0.0.2"]' ]
}
