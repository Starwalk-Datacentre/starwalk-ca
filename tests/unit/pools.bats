#!/usr/bin/env bats
# N x M routes: pools of outreach and app nodes, members, snippets, rolling renewal.

load helpers

setup() {
  setup_ca_home
  seed_nodes outreach-01 app-01 edge-2 app-02     # 10.0.0.1 .. 10.0.0.4
}

pool_route() {
  "$CA" route add web --domain web.test --outreach outreach-01 --outreach edge-2 \
    --app app-01 --app app-02:10.0.0.9 -q "$@"
}
certs() { "$CA" cert ls --json | jq -c "$1"; }

@test "a pool route expands into one cert per member, sharing the app name" {
  pool_route
  [ "$(certs 'map(.id)')" = '["outreach_web.test","outreach_web.test-edge-2","app_web","app_web-app-02"]' ]
  [ "$(certs '[.[] | select(.role == "app") | [.cn, .sans]]')" = '[["app_web",["app_web","10.0.0.2"]],["app_web",["app_web","10.0.0.9"]]]' ]
  [ "$(certs '[.[] | select(.role == "outreach") | .sans]')" = '[["web.test","10.0.0.1"],["web.test","10.0.0.3"]]' ]
  [ "$(certs 'map(.group)')" = '["web/outreach","web/outreach","web/app","web/app"]' ]
  # the first member keeps the plain id, and the old single-node fields stay as aliases
  [ "$(registry -c '.routes[0] | [.outreach_node, .outreach_cert, .app_node, .app_ip]')" = '["outreach-01","outreach_web.test","app-01","10.0.0.2"]' ]
}

@test "routes written before pools expand exactly as before, with no group" {
  "$CA" route add old --domain old.test --outreach outreach-01 --app app-01 --app-ip 10.0.0.2 -q
  jq '.routes[0] |= del(.outreach_members, .app_members)' "$CA_HOME/config/nodes.json" > "$BATS_TEST_TMPDIR/r" && mv "$BATS_TEST_TMPDIR/r" "$CA_HOME/config/nodes.json"
  [ "$(certs 'map([.id, .node, .group])')" = '[["outreach_old.test","outreach-01",null],["app_old","app-01",null]]' ]
}

@test "route add validates pools" {
  run "$CA" route add w --domain w.test --outreach outreach-01 --outreach outreach-01 --app app-01;  [ "$status" -eq 64 ]; [[ "$output" == *"listed twice"* ]]
  run "$CA" route add w --domain w.test --outreach outreach-01 --app app-01 --app ghost;             [ "$status" -eq 3 ]
  run "$CA" route add w --domain w.test --outreach outreach-01 --app app-01 --app app-02:not_an_ip!; [ "$status" -ne 0 ]
}

@test "route member add / rm grow and shrink a pool; certs and ids stay stable" {
  "$CA" route add web --domain web.test --outreach outreach-01 --app app-01 --app-ip 10.0.0.2 -q
  [ "$(certs 'map(.group)')" = '[null,null]' ]
  run "$CA" route member add web --app app-02;     [ "$status" -eq 0 ]
  [ "$(certs 'map(.id)')" = '["outreach_web.test","app_web","app_web-app-02"]' ]
  [ "$(certs '[.[] | select(.id == "app_web-app-02") | .sans]')" = '[["app_web","10.0.0.4"]]' ]
  [ "$(certs 'map(.group)')" = '[null,"web/app","web/app"]' ]
  run "$CA" route member add web --app app-02;     [ "$status" -eq 1 ]; [[ "$output" == *"already in"* ]]
  run "$CA" route member add web --outreach edge-2 -q; [ "$status" -eq 0 ]
  [ "$(certs 'map(.id)')" = '["outreach_web.test","outreach_web.test-edge-2","app_web","app_web-app-02"]' ]

  # the first member leaves: the next one keeps its own cert id and becomes the alias
  run "$CA" route member rm web --app app-01 --yes;  [ "$status" -eq 0 ]
  [ "$(certs '[.[] | select(.role == "app") | .id]')" = '["app_web-app-02"]' ]
  [ "$(registry -c '.routes[0] | [.app_node, .app_ip]')" = '["app-02","10.0.0.4"]' ]
  run "$CA" route member rm web --app app-02 --yes;  [ "$status" -eq 1 ]; [[ "$output" == *"only app node"* ]]
  run "$CA" route member rm web --app app-02 --outreach edge-2 --yes; [ "$status" -eq 64 ]
  run "$CA" route member rm web --outreach edge-2 --dry-run;          [ "$status" -eq 0 ]
  [ "$(certs 'map(.id) | length')" = 3 ]
}

@test "removing a member forgets its state" {
  "$CA" route add web --domain web.test --outreach outreach-01 --app app-01 --app app-02 -q
  echo '{"schema":1,"certs":{"app_web-app-02":{"serial":"A"},"app_web":{"serial":"B"}},"last_run":null}' > "$CA_HOME/config/state.json"
  "$CA" route member rm web --app app-02 --yes -q
  [ "$(state -c '.certs | keys')" = '["app_web"]' ]
}

@test "route ls and show list the pools" {
  pool_route
  run --separate-stderr "$CA" route ls --json
  [ "$(jq -c '.[0] | [.outreach_nodes, .app_nodes]' <<< "$output")" = '[["outreach-01","edge-2"],["app-01","app-02"]]' ]
  run "$CA" route ls;   [[ "$output" == *"outreach-01,edge-2"* && "$output" == *"app-01,app-02"* ]]
  run "$CA" route show web; grep -qE "^outreach +outreach-01, edge-2$" <<< "$output"; grep -qE "^app +app-01, app-02:" <<< "$output"; [[ "$output" == *"app_web-app-02"* ]]
}

@test "snippets: a pool gets an upstream block, each member its own certificate" {
  pool_route
  run --separate-stderr "$CA" route snippet web --role outreach --node edge-2
  [ "$status" -eq 0 ]
  [[ "$output" == *"upstream web_app {"* ]]
  [[ "$output" == *"server 10.0.0.2:8443;    # app-01"* && "$output" == *"server 10.0.0.9:8443;    # app-02"* ]]
  [[ "$output" == *"proxy_pass                    https://web_app;"* ]]
  [[ "$output" == *"/etc/certs/outreach_web.test-edge-2.crt;"* && "$output" != *"outreach_web.test.crt"* ]]
  [[ "$output" == *'proxy_ssl_name                "app_web";'* && "$output" != *"{{"* ]]
  run --separate-stderr "$CA" route snippet web --role app --node app-02
  [[ "$output" == *"/etc/certs/app_web-app-02.crt;"* && "$output" == *"server_name app_web;"* && "$output" == *"only outreach-01,edge-2 may connect"* ]]
  run --separate-stderr "$CA" route snippet web --json
  [ "$(jq -c '[.snippets[] | [.role, .node, .cert]]' <<< "$output")" = '[["outreach","outreach-01","outreach_web.test"],["outreach","edge-2","outreach_web.test-edge-2"],["app","app-01","app_web"],["app","app-02","app_web-app-02"]]' ]
  run "$CA" route snippet web --node nowhere; [ "$status" -eq 3 ]
}

@test "snippets: a single app node needs no upstream" {
  "$CA" route add web --domain web.test --outreach outreach-01 --app app-01 --app-ip 10.0.0.2 -q
  run --separate-stderr "$CA" route snippet web --role outreach
  [[ "$output" != *"upstream web_app {"* && "$output" == *"https://10.0.0.2:8443;"* ]]
}

@test "haproxy outreach lists every app node as a backend server" {
  for n in outreach-01 app-01 app-02; do "$CA" service add haproxy --node "$n" -q; done
  "$CA" route add h --domain h.test --outreach outreach-01 --app app-01 --app app-02 --service haproxy -q
  run --separate-stderr "$CA" route snippet h --role outreach
  [ "$(grep -c '^    server ' <<< "$output")" -eq 2 ]
  [[ "$output" == *"server app-02 10.0.0.4:8443 check ssl crt /etc/certs/outreach_h.test.pem"* ]]
  run --separate-stderr "$CA" route snippet h --role app --node app-02
  [[ "$output" == *"crt /etc/certs/app_h-app-02.pem"* ]]
}

@test "node rm leaves a pool, and removes a route only when it empties one" {
  pool_route
  run "$CA" node rm edge-2 --yes;                  [ "$status" -eq 1 ]; [[ "$output" == *"used by 1 route"* ]]
  run "$CA" node rm edge-2 --with-routes --yes;    [ "$status" -eq 0 ]
  [ "$(registry -c '.routes | length')" = 1 ]
  [ "$(certs 'map(.id)')" = '["outreach_web.test","app_web","app_web-app-02"]' ]
  [ "$(registry -c '.routes[0].outreach_members | map(.node)')" = '["outreach-01"]' ]
  run "$CA" node rm outreach-01 --with-routes --yes; [ "$status" -eq 0 ]
  [ "$(registry -c '.routes | length')" = 0 ]
}

# ── renewal of pools, against the real agent behind the fake ssh ──

@test "pool members are one rolling job: the first failure halts the rest of the pool" {
  make_pki
  setup_fake_nodes 10.0.0.1 10.0.0.2 10.0.0.3 10.0.0.4
  agent_nodes
  pool_route
  run --separate-stderr "$CA" renew --all --dry-run --json
  [ "$(jq -c '.jobs | map(.nodes)' <<< "$output")" = '[["outreach-01","edge-2"],["app-01","app-02"]]' ]
  rm "$FAKE/nodes/10.0.0.2/valid"                      # app-01, the first app member, fails validation
  run env LC_ALL=C "$CA" renew --all     # C locale: the plain ASCII marks
  [ "$status" -eq 1 ]
  [[ "$output" == *"! app_web-app-02"* && "$output" == *"group web/app halted: app-01 failed first"* ]]
  [ -f "$FAKE/nodes/10.0.0.1/etc/certs/outreach_web.test.crt" ]
  [ -f "$FAKE/nodes/10.0.0.3/etc/certs/outreach_web.test-edge-2.crt" ]   # the outreach pool renewed fully
  [ ! -e "$FAKE/nodes/10.0.0.4/etc/certs/app_web-app-02.crt" ]           # app-02 untouched
  run grep '^10.0.0.4 ' "$FAKE/calls";  [ "$status" -ne 0 ]
  touch "$FAKE/nodes/10.0.0.2/valid"
  run "$CA" renew --due;  [ "$status" -eq 0 ]                            # the halted member is still due and goes next
  [ -f "$FAKE/nodes/10.0.0.4/etc/certs/app_web-app-02.crt" ]
}

# ── the names a route's config relies on ──

@test "snippets: the app compares the client name exactly, and the proxy snippet says what proxy_ssl_name is" {
  pool_route
  run --separate-stderr "$CA" route snippet web --role app --node app-01
  [[ "$output" == *'if ($ssl_client_s_dn != "CN=web.test") { return 403; }'* && "$output" != *'!~'* ]]
  run --separate-stderr "$CA" route snippet web --role outreach --node edge-2
  [[ "$output" == *"# proxy_ssl_name must be a name inside the app certificate."* ]]
  [[ "$output" == *'`ca cert show app_web` lists the names.'* ]]
}

@test "route show names the app certificate and what the proxy must verify" {
  pool_route
  run --separate-stderr "$CA" route show web
  grep -qE "^app cert name +app_web$" <<< "$output"
  [[ "$output" == *"The proxy must verify the app as app_web (nginx: proxy_ssl_name, HAProxy: verifyhost)."* ]]
}

@test "route check: issued certs carry the names the config relies on, and it says what is wrong" {
  make_pki
  setup_fake_nodes 10.0.0.1 10.0.0.2 10.0.0.3 10.0.0.4
  agent_nodes
  pool_route
  run "$CA" route check web;  [ "$status" -eq 1 ]; [[ "$output" == *"not issued yet"* ]]
  run "$CA" renew --all -q;   [ "$status" -eq 0 ]
  run "$CA" route check;      [ "$status" -eq 0 ]; [[ "$output" == *"carry the names the config relies on"* ]]
  run --separate-stderr "$CA" route check web --json
  [ "$(jq -c '[.ok, .routes[0].ok, (.routes[0].problems | length)]' <<< "$output")" = '[true,true,0]' ]
  # the route now expects another name than the certs were issued with
  jq '.routes[0].app_cert_name = "other_name"' "$CA_HOME/config/nodes.json" > "$BATS_TEST_TMPDIR/r" && mv "$BATS_TEST_TMPDIR/r" "$CA_HOME/config/nodes.json"
  run "$CA" route check web;  [ "$status" -eq 1 ]
  [[ "$output" == *"does not contain the name 'other_name'"* && "$output" == *"It has: DNS:app_web"* && "$output" == *"ca renew --route web"* ]]
  run "$CA" route check nope; [ "$status" -eq 3 ]
}
