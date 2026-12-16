#!/usr/bin/env bats
# End-to-end CLI behaviour against a temp registry (no nodes contacted)

load helpers

setup() { setup_ca_home; seed_nodes outreach-01 app-01; }

add_route() { "$CA" route add web --domain web.test --outreach outreach-01 --app app-01 --app-ip 10.0.0.2 "$@"; }

@test "version and help" {
  run "$CA" version; [ "$status" -eq 0 ]; [[ "$output" == "ca v2."* ]]
  run "$CA" help;    [ "$status" -eq 0 ]; [[ "$output" == *"node add"* ]]
}

@test "ca help --json: every command, generated from the same table as --help" {
  run --separate-stderr "$CA" help --json
  [ "$status" -eq 0 ]
  doc="$output"
  [ "$(jq -c 'keys_unsorted' <<< "$doc")" = '["schema","version","global_flags","exit_codes","commands"]' ]
  [ "$(jq -r .schema <<< "$doc")" = 1 ]
  [ "$(jq -r .version <<< "$doc")" = "$("$CA" version | sed 's/^ca v//')" ]
  [ "$(jq '.commands | length' <<< "$doc")" -ge 60 ]
  [ "$(jq -c '[.commands[] | keys_unsorted] | unique' <<< "$doc")" = '[["path","noun","verb","description","args","flags","globals","examples"]]' ]
  [ "$(jq -c '[.commands[].flags[] | keys_unsorted] | unique' <<< "$doc")" = '[["flag","type","required","default","help"]]' ]
  # a command, its required flag and its type
  [ "$(jq -r '.commands[] | select(.path == "node add") | .flags[] | select(.flag == "--port") | "\(.type) \(.required)"' <<< "$doc")" = "port true" ]
  [ "$(jq -r '.commands[] | select(.path == "node add") | "\(.noun)|\(.verb)"' <<< "$doc")" = "node|add" ]
  # nothing internal, no placeholder the terminal help fills in
  [ "$(jq -r '[.commands[].path] | index("ha adopt")' <<< "$doc")" = null ]
  [[ "$doc" != *"{tpl:"* && "$doc" != *"{yyyymmdd}"* && "$doc" != *"(internal)"* ]]
  # every command in the plain help is in the list
  for c in "node add" "cert add" "route add" "renew" "doctor" "status" "backup" "restore" "upgrade" "tui"; do
    [ "$(jq -r --arg c "$c" '[.commands[].path] | index($c) != null' <<< "$doc")" = true ]
  done
  # the same without a config, as a user who has not installed anything, and from --help too
  run env -u CA_HOME "$CA" --help --json;  [ "$status" -eq 0 ]; [[ "$output" == *'"commands"'* ]]
  # without --json it is the overview, as before
  run "$CA" help;  [ "$status" -eq 0 ]; [[ "$output" == *"Usage:"* && "$output" != *'"commands"'* ]]
}

@test "unknown command and unknown verb exit 64" {
  run "$CA" frobnicate; [ "$status" -eq 64 ]
  run "$CA" node frob;  [ "$status" -eq 64 ]
}

@test "a name that does not exist exits 3, whatever the command" {
  add_route -q
  local c
  while IFS= read -r c; do
    [ -n "$c" ] || continue
    # shellcheck disable=SC2086  # the words are the command line
    run "$CA" $c </dev/null
    if [ "$status" -ne 3 ]; then echo "ca $c: exit $status, not 3: $output" >&2; return 1; fi
  done <<'LIST'
node show nope
node rm nope --yes
node pin nope
node set nope --ip 10.9.9.9
node upgrade nope --yes
route show nope
route rm nope --yes
route snippet nope
route add w2 --domain w2.test --outreach nope --app app-01
route add w2 --domain w2.test --outreach outreach-01 --app nope
route add w2 --domain w2.test --outreach outreach-01 --app app-01 --profile nope
cert show nope
cert rm nope --yes
cert enable nope
cert disable nope
cert add c9 --node nope --service nginx --type server
cert add c9 --node app-01 --service nope --type server
cert add c9 --node app-01 --service nginx --type server --profile nope
service add nginx --node nope
service add x --node app-01 --template nope
service set nope --node app-01 --reload true
service set nginx --node nope --reload true
service rm nope --node app-01 --yes
service ls --node nope
status --node nope
status --route nope
renew --cert nope
renew --route nope
renew --node nope
trust push --node nope
profile show nope
profile new x --from nope --yes
profile set nope --lifetime 14d --yes
profile apply nope --cert web
profile apply default --cert nope
template show --kind services --name nope
template show --kind profiles --name nope
LIST
}

@test "service add / set / ls / rm with templates" {
  run "$CA" service add haproxy --node app-01;            [ "$status" -eq 0 ]
  [ "$("$CA" service ls --node app-01 --json | jq -c 'map([.name, .template, .format])')" = '[["nginx","nginx","separate"],["haproxy","haproxy","combined"]]' ]
  run "$CA" service add haproxy --node app-01;            [ "$status" -eq 1 ]; [[ "$output" == *"already exists"* ]]
  run "$CA" service add nginx --node nope;                [ "$status" -eq 3 ]
  run "$CA" service add myapp --node app-01;              [ "$status" -eq 3 ]; [[ "$output" == *"No service template"* ]]
  run "$CA" service add myapp --node app-01 --template generic;  [ "$status" -eq 64 ]; [[ "$output" == *"--reload"* ]]
  run "$CA" service add myapp --node app-01 --template generic --reload "sudo systemctl restart myapp"
  [ "$status" -eq 0 ]; [ "$(registry -r '.nodes[1].services[2].reload')" = "systemctl restart myapp" ]
  run "$CA" service set myapp --node app-01 --reload "systemctl reload myapp"; [ "$status" -eq 0 ]
  [ "$("$CA" service ls --node app-01 --json | jq -r '.[2].reload')" = "systemctl reload myapp" ]
  run "$CA" service rm haproxy --node app-01 --yes;       [ "$status" -eq 0 ]
  [ "$(registry -c '[.nodes[1].services[].name]')" = '["nginx","myapp"]' ]
}

@test "reload overrides must be one plain command" {
  run "$CA" service add x --node app-01 --template generic --reload $'a\nb';         [ "$status" -eq 64 ]
  run "$CA" service add x --node app-01 --template generic --reload 'a; rm -rf /';    [ "$status" -eq 64 ]
  run "$CA" service add x --node app-01 --template generic --reload 'a $(id)';        [ "$status" -eq 64 ]
  run "$CA" service add x --node app-01 --template generic --reload 'a && b';         [ "$status" -eq 64 ]
}

@test "service rm is refused while a route or cert uses it" {
  add_route >/dev/null
  run "$CA" service rm nginx --node app-01 --yes
  [ "$status" -eq 1 ]; [[ "$output" == *"route web"* ]]
}

@test "route add: JSON output, duplicates and unknown nodes" {
  run --separate-stderr add_route --json
  [ "$status" -eq 0 ]; [ "$(jq -r .route.app_cert_name <<< "$output")" = app_web ]
  [ "$(jq -c '[.certs[] | [.id, .node, .type, .sans]]' <<< "$output")" = '[["outreach_web.test","outreach-01","client",["web.test","10.0.0.1"]],["app_web","app-01","server",["app_web","10.0.0.2"]]]' ]
  run add_route;  [ "$status" -eq 1 ]; [[ "$output" == *"already exists"* ]]
  run "$CA" route add other --domain web.test --outreach outreach-01 --app app-01 --app-ip 10.0.0.2
  [ "$status" -eq 1 ]; [[ "$output" == *"already has a route"* ]]
  run "$CA" route add r2 --domain r2.test --outreach ghost --app app-01 --app-ip 10.0.0.2
  [ "$status" -eq 3 ]
}

@test "the pre-0.2 verbs are gone and point at their replacements" {
  run "$CA" add-route --name web;  [ "$status" -eq 64 ]; [[ "$output" == *"removed in 1.0"* && "$output" == *"ca route add"* ]]
  run "$CA" add-node x;            [ "$status" -eq 64 ]; [[ "$output" == *"ca node add"* ]]
  run "$CA" remove x;              [ "$status" -eq 64 ]; [[ "$output" == *"ca node rm"* ]]
  run "$CA" add-cert --id c;       [ "$status" -eq 64 ]; [[ "$output" == *"ca cert add"* ]]
  run "$CA" add-service x;         [ "$status" -eq 64 ]; [[ "$output" == *"ca service add"* ]]
  run "$CA" domain add a.test;     [ "$status" -eq 64 ]; [[ "$output" == *"server cert"* ]]
  [ "$(registry '.routes | length')" = 0 ]
}

@test "dry-run changes nothing" {
  before="$(cat "$CA_HOME/config/nodes.json")"
  run add_route --dry-run
  [ "$status" -eq 0 ]; [ "$(cat "$CA_HOME/config/nodes.json")" = "$before" ]
}

@test "node rm refuses to orphan routes; --with-routes removes both" {
  add_route >/dev/null
  run "$CA" node rm app-01 --yes
  [ "$status" -eq 1 ]; [[ "$output" == *"used by 1 route"* ]]
  run --separate-stderr "$CA" node rm app-01 --with-routes --yes --json
  [ "$status" -eq 0 ]; [ "$(jq -c .routes_removed <<< "$output")" = '["web"]' ]
  [ "$(registry '[.nodes[].name]')" = '["outreach-01"]' ]; [ "$(registry '.routes')" = '[]' ]
}

@test "destructive commands need --yes without a terminal" {
  add_route >/dev/null
  run "$CA" route rm web </dev/null
  [ "$status" -eq 64 ]; [ "$(registry '.routes | length')" -eq 1 ]
}

@test "renew: selector rules and exit codes" {
  run "$CA" renew;                          [ "$status" -eq 64 ]
  run "$CA" renew --all --route web;        [ "$status" -eq 64 ]
  run "$CA" renew --route nope;             [ "$status" -eq 3 ]
  run "$CA" renew --node outreach-01;       [ "$status" -eq 3 ]   # no certs yet
  run "$CA" renew --service nginx;          [ "$status" -eq 64 ]  # needs --node/--all
}

@test "renew --dry-run lists the work without config or CA key" {
  add_route >/dev/null
  run --separate-stderr "$CA" renew --all --dry-run --json
  [ "$status" -eq 0 ]; [ "$(jq -c '.routes[0].certs' <<< "$output")" = '["outreach_web.test","app_web"]' ]
  [ "$(jq -c '.batches | map([.node, .service, .certs])' <<< "$output")" = '[["outreach-01","nginx",["outreach_web.test"]],["app-01","nginx",["app_web"]]]' ]
}

@test "renew selects by cert, domain and node+service; disabled certs are skipped" {
  add_route >/dev/null
  "$CA" cert add c1 --node app-01 --service nginx --type server --san c1.test -q
  run --separate-stderr "$CA" renew --cert c1 --dry-run --json
  [ "$(jq -c '[.certs[].id]' <<< "$output")" = '["c1"]' ]
  run --separate-stderr "$CA" renew --domain web.test --dry-run --json
  [ "$(jq -c '[.certs[].id]' <<< "$output")" = '["outreach_web.test"]' ]
  run --separate-stderr "$CA" renew --node app-01 --service nginx --dry-run --json
  [ "$(jq -c '[.certs[].id]' <<< "$output")" = '["app_web","c1"]' ]
  "$CA" cert disable c1 -q
  run --separate-stderr "$CA" renew --all --dry-run --json
  [ "$(jq -c '[.skipped, (.certs | length)]' <<< "$output")" = '[1,2]' ]
  run "$CA" renew --cert c1;  [ "$status" -eq 3 ]; [[ "$output" == *"disabled"* ]]
}

@test "renew refuses to overlap a running renew (exit 3)" {
  exec 9>"$CA_HOME/config/.renew.lock"; flock 9
  run "$CA" renew --all
  [ "$status" -eq 3 ]; [[ "$output" == *"already running"* ]]
}

@test "renew without config is a precondition failure (exit 3)" {
  add_route >/dev/null
  run "$CA" renew --all
  [ "$status" -eq 3 ]; [[ "$output" == *"CA config not found"* ]]
}

@test "a name that is not there says what exists, and the closest name" {
  add_route -q
  run "$CA" node show outreach-1
  [ "$status" -eq 3 ]
  [[ "$output" == *"Node 'outreach-1' not found — did you mean 'outreach-01'? (see: ca node ls)"* ]]
  run "$CA" node show zzz
  [ "$status" -eq 3 ]; [[ "$output" == *"Node 'zzz' not found (see: ca node ls)"* && "$output" != *"did you mean"* ]]
  run "$CA" route show wbe
  [[ "$output" == *"did you mean 'web'? (see: ca route ls)"* ]]
  run "$CA" cert show app_wbe
  [[ "$output" == *"did you mean 'app_web'? (see: ca cert ls)"* ]]
  run "$CA" renew --node app-1
  [ "$status" -eq 3 ]; [[ "$output" == *"did you mean 'app-01'"* ]]
  run "$CA" service add nginx --node app-1
  [[ "$output" == *"did you mean 'app-01'"* && "$output" == *"ca node add"* ]]
}

@test "a value given without its option says which option" {
  run "$CA" restore my.cabackup
  [ "$status" -eq 64 ]
  [[ "$output" == *"Unexpected argument: my.cabackup — did you mean: ca restore --input my.cabackup?"* ]]
  # a command with nothing to guess keeps the plain message
  run "$CA" doctor extra
  [ "$status" -eq 64 ]; [[ "$output" == *"Unexpected argument: extra"* && "$output" != *"did you mean"* ]]
}

@test "a missing required option says what the value is" {
  run "$CA" node add web-9 --ip 10.9.9.9 --user bootstrap-1
  [ "$status" -eq 64 ]
  [[ "$output" == *"--port is required — Bootstrap SSH port printed by the node installer"* ]]
  run "$CA" cert add
  [ "$status" -eq 64 ]; [[ "$output" == *"--id is required — Cert id"* && "$output" == *"or first: ca cert add <id>"* ]]
}

@test "audit: --since must be a date or a time, not any text" {
  run "$CA" audit --since banana
  [ "$status" -eq 64 ]
  [[ "$output" == *"Not a date or time: 'banana'"* && "$output" == *"2026-11-16T08:00:00Z"* ]]
  run "$CA" audit --since 2026-11-16;           [ "$status" -eq 0 ]
  run "$CA" audit --since 2026-11-16T08:00:00Z; [ "$status" -eq 0 ]
  run "$CA" audit --since 2026-11;              [ "$status" -eq 64 ]
}

@test "status --json reports an unreachable node without failing" {
  jq '.nodes[0].ip = "127.0.0.1" | .nodes[0].ssh_port = 1' "$CA_HOME/config/nodes.json" > "$BATS_TEST_TMPDIR/r" && mv "$BATS_TEST_TMPDIR/r" "$CA_HOME/config/nodes.json"
  run --separate-stderr "$CA" status --live --node outreach-01 --json
  [ "$status" -eq 0 ]; [ "$(jq -r '.nodes[0].reachable' <<< "$output")" = false ]
  [ "$(jq -c '.certs' <<< "$output")" = '[]' ]
}

@test "list and node show emit valid JSON" {
  add_route >/dev/null
  [ "$("$CA" list --json | jq -c '[(.nodes | length), (.routes | length), (.certs | length)]')" = '[2,1,2]' ]
  [ "$("$CA" node show app-01 --json 2>/dev/null | jq -r '.routes[0].name')" = web ]
}

@test "cert add / ls / show / rm" {
  run "$CA" cert add a.test --node app-01 --service nginx --type server --san a.test; [ "$status" -eq 0 ]
  [ "$(registry -c '.certs[0] | [.id, .type, .sans, .enabled]')" = '["a.test","server",["a.test"],true]' ]
  run "$CA" cert add a.test --node outreach-01 --service nginx --type server;         [ "$status" -eq 1 ]
  run "$CA" cert rm a.test --yes;                                                     [ "$status" -eq 0 ]
  run "$CA" cert add c1 --node app-01 --service nginx --type both --san c1.test --san 10.0.0.2; [ "$status" -eq 0 ]
  run "$CA" cert add c2 --node app-01 --service nginx --type bogus --san x;  [ "$status" -eq 64 ]
  run "$CA" cert add c3 --node app-01 --service nginx --type server --profile nope; [ "$status" -eq 3 ]
  run "$CA" cert add c3 --node app-01 --service ghost --type server;         [ "$status" -eq 3 ]
  run "$CA" cert add root_ca --node app-01 --service nginx --type server;    [ "$status" -eq 64 ]
  run "$CA" cert add c3 --node app-01 --service nginx --type server --profile mtls-short; [ "$status" -eq 0 ]
  [ "$("$CA" cert ls --json | jq -c 'map([.id, .cn, .sans, .profile])')" = '[["c1","c1.test",["c1.test","10.0.0.2"],"default"],["c3","c3",["c3"],"mtls-short"]]' ]
  run --separate-stderr "$CA" cert show c3 --json
  [ "$status" -eq 0 ]; [ "$(jq -c '[.profile_detail.lifetime_s, .state]' <<< "$output")" = '[86400,null]' ]
  run "$CA" cert rm c3 --yes; [ "$status" -eq 0 ]
}

@test "route certs are managed through the route" {
  add_route >/dev/null
  run "$CA" cert rm app_web --yes
  [ "$status" -eq 1 ]; [[ "$output" == *"route rm web"* ]]
  run "$CA" cert add app_web --node app-01 --service nginx --type server
  [ "$status" -eq 1 ]; [[ "$output" == *"already exists"* ]]
  run "$CA" cert disable app_web; [ "$status" -eq 0 ]; [[ "$output" == *"Route 'web'"* ]]
  [ "$(registry -c '.routes[0].enabled')" = false ]
  [ "$("$CA" cert ls --json | jq -c 'map(.enabled)')" = '[false,false]' ]
  run "$CA" cert enable outreach_web.test; [ "$status" -eq 0 ]
  [ "$(registry -c '.routes[0].enabled')" = null ]
}

@test "route snippet renders both ends from the nginx templates" {
  add_route --app-port 9443 >/dev/null
  run --separate-stderr "$CA" route snippet web
  [ "$status" -eq 0 ]
  [[ "$output" == *"proxy_pass                    https://10.0.0.2:9443;"* ]]
  [[ "$output" == *"proxy_ssl_certificate         /etc/certs/outreach_web.test.crt;"* ]]
  [[ "$output" == *"listen 9443 ssl;"* ]]
  [[ "$output" == *'proxy_ssl_name                "app_web";'* ]]
  [[ "$output" != *"{{"* ]]
  run --separate-stderr "$CA" route snippet web --role app --json
  [ "$(jq -c '[.snippets[] | [.role, .node]]' <<< "$output")" = '[["app","app-01"]]' ]
}

@test "route add registers the service from its template when missing" {
  jq '.nodes[1].services = []' "$CA_HOME/config/nodes.json" > "$BATS_TEST_TMPDIR/r" && mv "$BATS_TEST_TMPDIR/r" "$CA_HOME/config/nodes.json"
  run add_route
  [ "$status" -eq 0 ]; [ "$(registry -c '.nodes[1].services')" = '[{"name":"nginx","template":"nginx"}]' ]
}
