#!/usr/bin/env bats
# 1.1: agent releases, san_patterns, cert revoke, route snippet --install, audit rotation, init --answers.
# Real agent behind a fake ssh (see helpers.bash).

load helpers

setup() {
  setup_ca_home
  seed_nodes outreach-01 app-01
  make_pki
  setup_fake_nodes 10.0.0.1 10.0.0.2
  setup_fake_curl
  agent_nodes
  "$CA" route add web --domain web.test --outreach outreach-01 --app app-01 --app-ip 10.0.0.2 -q
}

profile() {   # profile <name> <san_patterns> — a local profile override
  mkdir -p "$CA_HOME/config/templates/profiles"
  printf 'lifetime = 7d\nrenew_before = 56h\nkey_type = ec-p256\neku = auto\nsan_patterns = %s\n' "$2" \
    > "$CA_HOME/config/templates/profiles/$1.conf"
}
allow_config() { local ip; for ip in 10.0.0.1 10.0.0.2; do echo 'allow_config = yes' >> "$FAKE/nodes/$ip/etc/ca-agent/agent.conf"; done; }
node_file() { cat "$FAKE/nodes/$1$2"; }

# ── agent release ──

@test "the agent has its own version plus a hash of what it carries; an override changes it" {
  load_libs
  r1="$(agent_release)"
  [[ "$r1" =~ ^[0-9]+\.[0-9]+\.[0-9]+\+[0-9a-f]{8}$ ]]
  [[ "$r1" == "$(cat "$REPO_ROOT/node/AGENT_VERSION")+"* ]]
  [ "$(agent_release)" = "$r1" ]                                   # stable
  mkdir -p "$CA_HOME/config/templates/services"
  sed 's/^reload .*/reload = systemctl reload nginx/' "$REPO_ROOT/templates/services/nginx.conf" \
    | sed 's/^description .*/description = nginx, ours/' > "$CA_HOME/config/templates/services/nginx.conf"
  unset _AGENT_RELEASE
  r2="$(agent_release)"
  [ "$r2" != "$r1" ]
  # the override travels in the bundle instead of the shipped file
  b="$(agent_bundle)"
  awk '/^_ca_payload\(\)/{f=1; next} /^__CA_AGENT_PAYLOAD__$/{exit} f' "$b" | base64 -d | tar -xzOf - ./templates/services/nginx.conf | grep -q 'nginx, ours'
  awk '/^_ca_payload\(\)/{f=1; next} /^__CA_AGENT_PAYLOAD__$/{exit} f' "$b" | base64 -d | tar -xzOf - ./VERSION | grep -qx "$r2"
}

@test "status and doctor compare nodes with the agent release, not the control plane version" {
  run --separate-stderr "$CA" status --live --json
  [[ "$(jq -r '.drift[] | select(.type == "agent_outdated") | .detail' <<< "$output" | head -1)" == *"agent 9.9.9"*"release "*"+"* ]]
}

@test "node upgrade records an agent that was updated by hand" {
  load_libs
  rel="$(agent_release)"
  for ip in 10.0.0.1 10.0.0.2; do echo "$rel" > "$FAKE/nodes/$ip/usr/local/lib/ca-agent/VERSION"; done
  run "$CA" node upgrade --all --yes
  [ "$status" -eq 0 ]; [[ "$output" == *"already at $rel"* ]]
  [ "$(registry -c '[.nodes[].agent] | unique')" = "[\"$rel\"]" ]
  run --separate-stderr "$CA" status --live --json
  [ "$(jq '[.drift[] | select(.type == "agent_outdated")] | length' <<< "$output")" = 0 ]
}

@test "node bundle prints a self-installing agent script" {
  run --separate-stderr "$CA" node bundle
  [ "$status" -eq 0 ]
  [[ "${lines[0]}" == "#!/bin/bash" ]]; [[ "$output" == *"_ca_payload"* && "$output" == *"install-agent"* || "$output" == *"[agent]"* ]]
  [[ "$stderr" == *"sudo bash"* ]]
}

# ── san_patterns ──

@test "san_patterns: wildcards below a domain, exact names, IPv4 blocks" {
  load_libs
  profile strict '*.test, app_web, 10.0.0.0/24, 2001:db8::1'
  p="$(tpl_profile strict)"
  [ "$(jq -c .san_patterns <<< "$p")" = '["*.test","app_web","10.0.0.0/24","2001:db8::1"]' ]
  tpl_name_allowed "$p" web.test; tpl_name_allowed "$p" a.b.TEST; tpl_name_allowed "$p" app_web
  tpl_name_allowed "$p" 10.0.0.200; tpl_name_allowed "$p" 2001:db8::1
  ! tpl_name_allowed "$p" test                     # not the domain itself
  ! tpl_name_allowed "$p" eviltest
  ! tpl_name_allowed "$p" web.test.evil.com
  ! tpl_name_allowed "$p" 10.0.1.1
  profile any ''
  tpl_name_allowed "$(tpl_profile any)" anything.at.all
  profile bad '*.test, not a name'
  run tpl_profile bad; [ "$status" -ne 0 ]; [[ "$output" == *"san_patterns"* ]]
  profile bad2 '10.0.0.0/33'
  run tpl_profile bad2; [ "$status" -ne 0 ]
}

@test "san_patterns are checked when a cert or route is added, and again at signing" {
  profile strict '*.test, 10.0.0.0/24'
  run "$CA" cert add c1 --node app-01 --service nginx --type server --san c1.example.com --profile strict
  [ "$status" -eq 64 ]; [[ "$output" == *"'c1.example.com' is not allowed by profile 'strict'"* ]]
  run "$CA" cert add c1 --node app-01 --service nginx --type server --san c1.test --san 10.0.0.2 --profile strict
  [ "$status" -eq 0 ]
  # a route whose app cert name (app_r2) is outside the patterns is refused before anything is written
  run "$CA" route add r2 --domain r2.test --outreach outreach-01 --app app-01 --app-ip 10.0.0.2 --profile strict
  [ "$status" -eq 64 ]; [[ "$output" == *"'app_r2' is not allowed"* ]]
  [ "$(registry '[.routes[].name] | index("r2")')" = null ]
  # whatever the registry says, signing refuses (here: a SAN edited in by hand)
  jq '(.certs[] | select(.id == "c1")).sans += ["evil.example.com"]' "$CA_HOME/config/nodes.json" > "$BATS_TEST_TMPDIR/r" && mv "$BATS_TEST_TMPDIR/r" "$CA_HOME/config/nodes.json"
  run "$CA" renew --cert c1
  [ "$status" -ne 0 ]
  [[ "$(state -r '.certs.c1.last_error')" == *"'evil.example.com' is not allowed by profile 'strict'"* ]]
  [ "$(state -r '.certs.c1.serial // "none"')" = none ]
}

# ── cert revoke ──

@test "revoke replaces the cert with a new key at once and records the old serial" {
  "$CA" renew --all -q
  old="$(state -r '.certs.app_web.serial')"
  oldkey="$(node_file 10.0.0.2 /etc/certs/app_web.key | sha256sum)"
  run "$CA" cert revoke app_web --reason "key leaked" --yes
  [ "$status" -eq 0 ]; [[ "$output" == *"stays valid until it expires"* && "$output" == *"replaced"* ]]
  new="$(state -r '.certs.app_web.serial')"
  [ "$new" != "$old" ]
  [ "$(node_file 10.0.0.2 /etc/certs/app_web.key | sha256sum)" != "$oldkey" ]
  [ "$(state -c '.revoked[0] | [.id, .serial, .reason, .replaced_by, .removed]')" = "[\"app_web\",\"$old\",\"key leaked\",\"$new\",false]" ]
  run "$CA" cert show app_web; [[ "$output" == *"revoked:      $old"*"key leaked"* ]]
  run --separate-stderr "$CA" audit --verb "cert revoke" --json; [ "$(jq length <<< "$output")" = 1 ]
}

@test "revoke: --remove takes a standalone cert off the node and out of the registry; route certs and dry runs are safe" {
  "$CA" cert add c1 --node app-01 --service nginx --type server --san c1.test -q
  "$CA" renew --all -q
  [ -f "$FAKE/nodes/10.0.0.2/etc/certs/c1.crt" ]
  run "$CA" cert revoke app_web --remove --yes
  [ "$status" -eq 64 ]; [[ "$output" == *"belongs to route 'web'"* ]]
  run "$CA" cert revoke c1 --remove --dry-run
  [ "$status" -eq 0 ]; [ -f "$FAKE/nodes/10.0.0.2/etc/certs/c1.crt" ]; [ "$(registry '[.certs[].id] | index("c1") != null')" = true ]
  run "$CA" cert revoke c1 --remove --yes
  [ "$status" -eq 0 ]
  [ ! -e "$FAKE/nodes/10.0.0.2/etc/certs/c1.crt" ]; [ ! -e "$FAKE/nodes/10.0.0.2/etc/certs/c1.key" ]
  [ "$(registry '[.certs[].id] | index("c1")')" = null ]
  [ "$(state -c '.revoked[0] | [.id, .removed]')" = '["c1",true]' ]
  "$CA" cert disable app_web -q
  run "$CA" cert revoke app_web --yes; [ "$status" -eq 3 ]; [[ "$output" == *"disabled"* ]]
}

# ── route snippet --install ──

@test "snippet --install writes ca's include files on each node, idempotently, and is audited" {
  allow_config
  run "$CA" route snippet web --install --dry-run
  [ "$status" -eq 0 ]; [[ "$output" == *"/etc/nginx/ca/web.proxy.conf"* ]]; [ ! -e "$FAKE/nodes/10.0.0.1/etc/nginx/ca/web.proxy.conf" ]
  run "$CA" route snippet web --install
  [ "$status" -eq 0 ]
  grep -q 'proxy_ssl_certificate .*/etc/certs/outreach_web.test.crt;' "$FAKE/nodes/10.0.0.1/etc/nginx/ca/web.proxy.conf"
  grep -q 'proxy_pass .*https://10.0.0.2:8443;' "$FAKE/nodes/10.0.0.1/etc/nginx/ca/web.proxy.conf"
  [ -f "$FAKE/nodes/10.0.0.1/etc/nginx/ca/web.http.conf" ]
  grep -q 'ssl_verify_client *on;' "$FAKE/nodes/10.0.0.2/etc/nginx/ca/web.server.conf"
  [[ "$output" == *"include /etc/nginx/ca/web.proxy.conf;"* ]]
  run --separate-stderr "$CA" route snippet web --install --json
  [ "$(jq -c '[.files[].state] | unique' <<< "$output")" = '["unchanged"]' ]
  run --separate-stderr "$CA" audit --verb "route snippet" --json; [ "$(jq length <<< "$output")" = 2 ]
  run --separate-stderr "$CA" audit --verb "route snippet" --json; [[ "$(jq -r '.[0].args | join(" ")' <<< "$output")" == *"--install"* ]]
}

@test "snippet --install: a pool change is rolled out, a failing validate restores the old file, and nodes must opt in" {
  run "$CA" route snippet web --install
  [ "$status" -ne 0 ]; [[ "$output" == *"allow_config = yes"* ]]
  allow_config
  "$CA" route snippet web --install -q
  before="$(cat "$FAKE/nodes/10.0.0.1/etc/nginx/ca/web.proxy.conf")"
  "$CA" route member add web --app outreach-01 -q          # a second app member: the outreach now uses the pool
  rm "$FAKE/nodes/10.0.0.1/valid"                          # …but nginx -t fails on the outreach node
  run "$CA" route snippet web --install --role outreach
  [ "$status" -eq 1 ]; [[ "$output" == *"validate failed, previous config restored"* ]]
  [ "$(cat "$FAKE/nodes/10.0.0.1/etc/nginx/ca/web.proxy.conf")" = "$before" ]
  touch "$FAKE/nodes/10.0.0.1/valid"
  run "$CA" route snippet web --install --role outreach
  [ "$status" -eq 0 ]
  grep -q 'proxy_pass .*https://web_app;' "$FAKE/nodes/10.0.0.1/etc/nginx/ca/web.proxy.conf"
  grep -q 'upstream web_app' "$FAKE/nodes/10.0.0.1/etc/nginx/ca/web.http.conf"
}

@test "snippet --install is refused for a service without install templates" {
  allow_config
  "$CA" service add haproxy --node outreach-01 -q; "$CA" service add haproxy --node app-01 -q
  "$CA" route add hp --domain hp.test --outreach outreach-01 --app app-01 --app-ip 10.0.0.2 --service haproxy -q
  run "$CA" route snippet hp --install
  [ "$status" -eq 3 ]; [[ "$output" == *"paste it instead"* ]]
}

# ── audit rotation ──

@test "the audit log rotates by size and keeps a bounded number of files" {
  export CA_AUDIT_MAX_BYTES=400 CA_AUDIT_KEEP=2
  for i in 1 2 3 4 5 6 7 8; do "$CA" cert add "c$i" --node app-01 --service nginx --type server --san "c$i.test" -q; done
  [ -f "$CA_HOME/audit.jsonl.1" ]; [ -f "$CA_HOME/audit.jsonl.2" ]; [ ! -e "$CA_HOME/audit.jsonl.3" ]
  [ "$(stat -c %s "$CA_HOME/audit.jsonl")" -lt 800 ]
  n_now="$("$CA" audit --json --tail 100 2>/dev/null | jq length)"
  n_all="$("$CA" audit --all --json --tail 100 2>/dev/null | jq length)"
  [ "$n_all" -gt "$n_now" ]
  [ "$("$CA" audit --all --json --tail 100 2>/dev/null | jq -r '.[-1].args[0]')" = c8 ]
}

# ── init --answers ──

@test "init --answers: strict parsing, flags win, name is required" {
  rm -f "$CA_HOME/config/ca.conf"
  printf 'name = "Lab CA"\nbogus = 1\n' > "$BATS_TEST_TMPDIR/a"
  run "$CA" init --answers "$BATS_TEST_TMPDIR/a" --yes
  [ "$status" -eq 64 ]; [[ "$output" == *"unknown key 'bogus'"* ]]
  printf 'dns = ca.test\n' > "$BATS_TEST_TMPDIR/a"
  run "$CA" init --answers "$BATS_TEST_TMPDIR/a" --yes
  [ "$status" -eq 64 ]; [[ "$output" == *"--name is required"* ]]
  printf 'name = Lab\nno-timer = maybe\n' > "$BATS_TEST_TMPDIR/a"
  run "$CA" init --answers "$BATS_TEST_TMPDIR/a" --yes
  [ "$status" -eq 64 ]; [[ "$output" == *"expected yes or no"* ]]
  printf 'name = Lab\ndns = not a host\n' > "$BATS_TEST_TMPDIR/a"
  run "$CA" init --answers "$BATS_TEST_TMPDIR/a" --yes
  [ "$status" -eq 64 ]; [[ "$output" == *"not a valid hostname"* ]]
}
