#!/usr/bin/env bats
# The list commands (cert, node, route, service, profile, template): one table style, a STATUS
# column with the same words everywhere, the worst first, and -o wide, -o name and --no-headers.
# --json is the stable contract and is not touched (docs/output.md).

load helpers

setup() {
  setup_ca_home
  seed_nodes outreach-01 app-01 app-02
  make_pki
  setup_fake_nodes 10.0.0.1 10.0.0.2 10.0.0.3
  agent_nodes
  "$CA" route add web --domain web.test --outreach outreach-01 --app app-01 --app-ip 10.0.0.2 -q
  "$CA" cert add api --node app-02 --service nginx --type server --san api.test -q
  "$CA" cert add old --node app-02 --service nginx --type client --san old.test -q
}

# the first word of every row (the status), header and all
statuses() { awk '{print $1}' <<< "$1" | paste -sd' ' -; }

@test "cert ls: STATUS first, the worst first, no glued marks" {
  "$CA" renew --all -q
  touch "$FAKE/down.10.0.0.3"; "$CA" renew --cert api -q || true      # api fails to renew
  "$CA" cert disable old --yes -q
  run "$CA" cert ls
  [ "$status" -eq 0 ]
  [ "$(head -1 <<< "$output" | awk '{print $1, $2, $3}')" = "STATUS CERT NODE/SERVICE" ]
  [ "$(statuses "$output")" = "STATUS failing ok ok disabled" ] || { echo "$output"; false; }
  [[ "$output" != *"(disabled)"* && "$output" != *"failed"* ]]
  grep -qE '^failing +api +app-02/nginx +in [0-9]+[dh]' <<< "$output"
  grep -qE '^disabled +old +app-02/nginx +- +' <<< "$output"
  # no divider bars, no indent, no trailing spaces
  ! grep -qE '^ |─| $' <<< "$output"
}

@test "cert ls shows the word for a cert that was never issued, and quiet does not hide the table" {
  run "$CA" cert ls -q
  [ "$status" -eq 0 ]
  # two standalone certs and the two of the route
  [ "$(grep -c '^never issued' <<< "$output")" -eq 4 ]
  grep -qE '^never issued +api +app-02/nginx +- +never$' <<< "$output"
}

@test "-o name prints one id per line, in the same order, with no header" {
  "$CA" renew --all -q
  "$CA" cert disable old --yes -q
  run "$CA" cert ls -o name
  [ "$status" -eq 0 ]
  [ "$(wc -l <<< "$output")" -eq 4 ]
  ! grep -q 'STATUS' <<< "$output"
  [ "$(tail -1 <<< "$output")" = old ]      # disabled sorts last
  # the same ids as --json, whatever the order
  [ "$(sort <<< "$output")" = "$("$CA" cert ls --json | jq -r '.[].id' | sort)" ]
}

@test "-o wide has every column and the exact times; --no-headers drops the header" {
  "$CA" renew --all -q
  run "$CA" cert ls -o wide
  [ "$status" -eq 0 ]
  head -1 <<< "$output" | grep -qE 'TYPE +PROFILE +ROUTE +GROUP +FAILS +NOT AFTER +LAST RENEWED +LAST ERROR'
  grep -qE '[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]+Z' <<< "$output"
  ! grep -q ' null' <<< "$output"
  run "$CA" cert ls --no-headers
  [ "$status" -eq 0 ]
  ! grep -q 'STATUS' <<< "$output"
  [ "$(wc -l <<< "$output")" -eq 4 ]
  # -o name wins over --no-headers, and -o can be written both ways
  [ "$("$CA" cert ls --output name | wc -l)" -eq 4 ]
  [ "$("$CA" cert ls -o name --no-headers | wc -l)" -eq 4 ]
}

@test "a format that does not exist is a usage error" {
  run "$CA" cert ls -o json
  [ "$status" -eq 64 ]; [[ "$output" == *"not an output format"* ]]
  run "$CA" node ls -o nope
  [ "$status" -eq 64 ]
  run "$CA" cert ls -o
  [ "$status" -eq 64 ]
}

@test "--json is untouched: the same document as before, with no status word added" {
  "$CA" renew --all -q
  run --separate-stderr "$CA" cert ls --json
  [ "$status" -eq 0 ]
  [ "$(jq -r '.[0] | has("status")' <<< "$output")" = false ]
  run --separate-stderr "$CA" node ls --json
  [ "$(jq -r '.[0] | has("status")' <<< "$output")" = false ]
  run --separate-stderr "$CA" route ls --json
  [ "$(jq -r '.[0] | has("status")' <<< "$output")" = false ]
}

@test "node ls: reachable, unreachable and unchecked, the worst first" {
  run "$CA" node ls
  [ "$(statuses "$output")" = "STATUS unchecked unchecked unchecked" ]
  head -1 <<< "$output" | grep -qE '^STATUS +NODE +ADDRESS +AGENT +CERTS$'
  touch "$FAKE/down.10.0.0.3"
  "$CA" renew --all -q || true
  run "$CA" node ls
  [ "$(statuses "$output")" = "STATUS unreachable ok ok" ] || { echo "$output"; false; }
  grep -qE '^unreachable +app-02 +10.0.0.3:22 +' <<< "$output"
  run "$CA" node ls -o wide
  head -1 <<< "$output" | grep -qE 'DISTRO +SERVICES +ROUTES +ENROLLED'
  [ "$("$CA" node ls -o name | paste -sd' ' -)" = "app-02 app-01 outreach-01" ]
}

@test "route ls: a route is as well as its worst cert" {
  "$CA" renew --all -q
  run "$CA" route ls
  head -1 <<< "$output" | grep -qE '^STATUS +ROUTE +DOMAIN +OUTREACH +APP +RENEWED$'
  grep -qE '^ok +web +web.test +outreach-01 +app-01:8443 +' <<< "$output"
  run "$CA" route ls -o name
  [ "$output" = web ]
  run "$CA" route ls -o wide
  head -1 <<< "$output" | grep -qE 'SERVICE +PROFILE +LAST RENEWED'
}

@test "service ls, profile ls and template ls use the same table and modes" {
  run "$CA" service ls
  head -1 <<< "$output" | grep -qE '^NODE +SERVICE +TEMPLATE +CERTS +RELOAD$'
  run "$CA" service ls -o name
  [ "$(sort -u <<< "$output")" = nginx ]
  run "$CA" service ls -o wide
  head -1 <<< "$output" | grep -qE 'VALIDATE$'
  run "$CA" profile ls
  head -1 <<< "$output" | grep -qE '^NAME +LIFETIME +RENEW BEFORE +KEY +EKU +SOURCE +DESCRIPTION$'
  [[ "$output" == *shipped* && "$output" != *"*"* ]]
  [ "$("$CA" profile ls -o name | paste -sd' ' -)" = "default long mtls-short" ]
  run "$CA" template ls
  head -1 <<< "$output" | grep -qE '^KIND +NAME +SOURCE +DESCRIPTION$'
  [ "$("$CA" template ls -o name | grep -c .)" -ge 6 ]
}

@test "Apache has a template under each of its names: apache2 (Debian, Ubuntu) and httpd (RHEL family)" {
  run "$CA" template ls -o name
  [[ "$output" == *apache2* && "$output" == *httpd* ]]
  run "$CA" template show services apache2
  [ "$status" -eq 0 ]
  [[ "$output" == *"apache2ctl configtest"* && "$output" == *"systemctl reload apache2"* && "$output" == *"is-active --quiet apache2"* ]]
  run "$CA" template show services httpd
  [ "$status" -eq 0 ]
  [[ "$output" == *"httpd -t"* && "$output" == *"systemctl reload httpd"* && "$output" == *"is-active --quiet httpd"* ]]
  # a service takes the template of its own name
  "$CA" service add apache2 --node outreach-01 -q
  run "$CA" service ls
  [[ "$output" == *apache2* ]]
}

@test "a local profile override is marked in the SOURCE column, with where it lives" {
  "$CA" profile set default --lifetime 21d --yes -q
  run "$CA" profile ls
  grep -qE '^default +21d +.* +local +' <<< "$output"
  [[ "$output" == *"local overrides are in"* ]]
  run "$CA" profile ls -o name
  [[ "$output" != *"local overrides"* ]]
}

@test "an empty list says so, and says nothing for -o name or with -q" {
  rm -f "$CA_HOME/config/nodes.json"; echo '{"schema":2,"nodes":[],"routes":[],"certs":[]}' > "$CA_HOME/config/nodes.json"
  run "$CA" cert ls;          [[ "$output" == "No certs yet"* ]]
  run "$CA" cert ls -o name;  [ -z "$output" ]
  run "$CA" cert ls -q;       [ -z "$output" ]
  run "$CA" node ls;          [[ "$output" == "No nodes enrolled yet"* ]]
  run "$CA" route ls;         [[ "$output" == "No routes yet"* ]]
}

@test "list: a summary, the same three tables, and what needs attention" {
  run "$CA" list
  [ "$status" -eq 0 ]
  [[ "$output" == *" · standalone · 4 certs, 3 nodes, 1 route"* ]]
  # no divider bars: the tables are the same ones ca cert ls, node ls and route ls print
  [[ "$output" != *"─"* ]]
  grep -qE '^STATUS +CERT +NODE/SERVICE +EXPIRES +RENEWED$' <<< "$output"
  grep -qE '^STATUS +NODE +ADDRESS +AGENT +CERTS$' <<< "$output"
  grep -qE '^STATUS +ROUTE +DOMAIN +OUTREACH +APP +RENEWED$' <<< "$output"
  # nothing was issued yet: one line for the four, not one each
  [[ "$output" == *"4 need"*"attention"* || "$output" == *"1 needs attention: 4 certs were never issued (ca renew --all)"* ]]
  "$CA" renew --all -q
  run "$CA" list
  [[ "$output" == *"nothing needs attention"* ]]
}

@test "list: a failing cert and an unreachable node are named, with why; -q keeps the tables" {
  "$CA" renew --all -q
  touch "$FAKE/down.10.0.0.3"; "$CA" renew --cert api -q || true
  run "$CA" list
  grep -qE '^failing +api +' <<< "$output"
  grep -qE '^unreachable +app-02 +' <<< "$output"
  [[ "$output" == *"2 need attention: api fails to renew ("*"), node app-02 is unreachable"* ]]
  run "$CA" list -q
  [ "$status" -eq 0 ]
  grep -qE '^failing +api ' <<< "$output"
  [[ "$output" != *"attention"* && "$output" != *"standalone"* ]]
  # the three tables are still apart
  [ "$(grep -c '^$' <<< "$output")" -eq 2 ]
}

@test "list --json is the same document as before" {
  run --separate-stderr "$CA" list --json
  [ "$status" -eq 0 ]
  [ "$(jq -r 'keys | join(",")' <<< "$output")" = "certs,nodes,routes" ]
}

@test "status: a headline, the health in words, the same tables, and what needs attention" {
  "$CA" renew --all -q
  touch "$FAKE/down.10.0.0.3"; "$CA" renew --cert api -q || true
  run "$CA" status
  [ "$status" -eq 0 ]
  [[ "$output" == *"CA status · "*"stored state; --live asks the nodes"* ]]
  # the health in one line, with the same status words
  [[ "$output" == *"4 certs: 1 failing, 2 ok, 1 disabled"* || "$output" == *"4 certs: 1 failing, 3 ok"* ]]
  [[ "$output" == *"3 nodes: 1 unreachable, 2 ok"* ]]
  # the tables are the ones cert ls and node ls print, plus a NOTE with what was found
  grep -qE '^STATUS +CERT +NODE/SERVICE +EXPIRES +RENEWED$' <<< "$output"
  grep -qE '^STATUS +NODE +ADDRESS +AGENT +NOTE$' <<< "$output"
  grep -qE '^failing +api +' <<< "$output"
  grep -qE '^unreachable +app-02 +10.0.0.3:22 +' <<< "$output"
  # no divider-less indent, no LEFT column in hours, no capitals shouting
  ! grep -qE '^    |EXPIRING|UNREACHABLE|[0-9]h +20[0-9][0-9]-' <<< "$output"
  [[ "$output" == *"2 need attention"* && "$output" == *"api fails to renew"* && "$output" == *"node app-02 is unreachable"* ]]
  # --check still means exit 1 when something is wrong, and --json is untouched
  run "$CA" status --check
  [ "$status" -eq 1 ]
  run --separate-stderr "$CA" status --json
  [ "$(jq -r 'keys | join(",")' <<< "$output")" = "ca_name,certs,drift,generated,live,nodes,problems,routes,summary" ]
}

@test "status: all well says so, and --live adds the drift, which counts when it is more than information" {
  "$CA" renew --all -q
  run "$CA" status
  [[ "$output" == *"nothing needs attention"* ]]
  [ "$status" -eq 0 ]
  run "$CA" status --live
  [[ "$output" == *"live: the nodes were asked just now"* && "$output" == *"drift: "*" critical, "*" warning"* ]]
  # the fake agents are older than the release: that is information, and it is listed
  [[ "$output" == *"Drift"* && "$output" == *"agent_outdated  app-01: agent 9.9.9"* ]]
  # whatever else this host reports (a host with an nginx unit that is not running says so),
  # the line at the end agrees with the exit code of --check
  problems="$("$CA" status --live --json | jq .problems)"
  if [ "$problems" -eq 0 ]; then
    [[ "$output" == *"nothing needs attention"* ]]
    run "$CA" status --live --check; [ "$status" -eq 0 ]
  else
    [[ "$output" == *"need"*"attention"* && "$output" != *"nothing needs attention"* ]]
    run "$CA" status --live --check; [ "$status" -eq 1 ]
  fi
}

@test "cert show: an aligned block with the status word and relative times" {
  "$CA" renew --all -q
  touch "$FAKE/down.10.0.0.3"; "$CA" renew --cert api -q || true
  run "$CA" cert show api
  [ "$status" -eq 0 ]
  [ "$(head -1 <<< "$output")" = api ]
  grep -qE '^status +failing +expires in [0-9]+[dh]$' <<< "$output"
  grep -qE '^node +app-02$' <<< "$output"
  grep -qE '^sans +api.test$' <<< "$output"
  grep -qE '^route +-$' <<< "$output"
  grep -qE '^last renewed +[0-9a-z ]+ago? +20[0-9-]+T' <<< "$output" || grep -qE '^last renewed +now +20' <<< "$output"
  grep -qE '^last error +.+ +\([0-9]+ in a row\)$' <<< "$output"
  # the keys line up, and nothing ends in spaces or starts with an indent
  ! grep -qE '^ | $|: ' <<< "$(grep -E '^(status|node|sans) ' <<< "$output")"
  [ "$(awk '/^(status|node|service|type|cn|sans|route|group|profile)  /{match($0,/^[a-z]+ +/); print RLENGTH}' <<< "$output" | sort -u | wc -l)" -eq 1 ]
}

@test "node show: the node, its services, its certs and its routes" {
  "$CA" renew --all -q
  run "$CA" node show app-02
  [ "$status" -eq 0 ]
  [ "$(head -1 <<< "$output")" = app-02 ]
  grep -qE '^status +ok +last seen ' <<< "$output"
  grep -qE '^address +10.0.0.3:22$' <<< "$output"
  grep -qE '^host key +NOT PINNED' <<< "$output"
  grep -qE '^Services$' <<< "$output"
  grep -qE '^SERVICE +TEMPLATE +RELOAD$' <<< "$output"
  grep -qE '^STATUS +CERT +SERVICE +TYPE +EXPIRES +RENEWED' <<< "$output"
  grep -qE '^ok +api +nginx +server +in [0-9]+d +' <<< "$output"
  grep -qE '^Routes$' <<< "$output"
  run "$CA" node show app-01
  grep -qE '^ROUTE +DOMAIN +ROLE$' <<< "$output"
  grep -qE '^web +web.test +app' <<< "$output"
}

@test "route show: the route, then its certs as the same table" {
  "$CA" renew --all -q
  run "$CA" route show web
  [ "$status" -eq 0 ]
  [ "$(head -1 <<< "$output")" = web ]
  grep -qE '^status +ok$' <<< "$output"
  grep -qE '^domain +web.test$' <<< "$output"
  grep -qE '^outreach +outreach-01$' <<< "$output"
  grep -qE '^app +app-01:8443$' <<< "$output"
  grep -qE '^STATUS +CERT +ROLE +NODE +TYPE +EXPIRES +RENEWED$' <<< "$output"
  grep -qE '^ok +app_web +app +app-01 +server +in [0-9]+d +' <<< "$output"
  [[ "$output" == *"Config for both ends: ca route snippet web"* ]]
  # --json is the same document as before
  run --separate-stderr "$CA" route show web --json
  [ "$(jq -r '.certs | length' <<< "$output")" -eq 2 ]
}
