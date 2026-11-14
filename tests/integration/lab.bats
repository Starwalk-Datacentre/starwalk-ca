#!/usr/bin/env bats
# Integration tests against the docker lab (tests/lab):
#   cp     172.30.0.10  real install.sh
#   node1  172.30.0.11  outreach for route "web", outreach + app for route "loop"
#   node2  172.30.0.12  app for route "web"
#
# Run:  bats tests/integration        (KEEP_LAB=1 leaves the containers up)

bats_require_minimum_version 1.5.0

REPO_ROOT="$(cd "$(dirname "${BATS_TEST_FILENAME}")/../.." && pwd)"
LAB="$REPO_ROOT/tests/lab"

dc() { docker compose -f "$LAB/docker-compose.yml" "$@"; }
on() { local svc="$1"; shift; dc exec -T "$svc" bash -c "$*"; }
cpca() { dc exec -T cp ca "$@"; }
reachable() { on cp "timeout 3 bash -c 'exec 3<>/dev/tcp/$1/$2'" 2>/dev/null; }

# enroll <service> <ip> [extra ca flags...]
enroll() {
  local svc="$1" ip="$2"; shift 2
  local out user pass
  out="$(on "$svc" 'bash /src/node/install.sh' 2>&1)" || { echo "$out"; return 1; }
  user="$(grep -o 'bootstrap-[0-9a-f]\{8\}' <<< "$out" | head -1)"
  pass="$(sed -n "s/.*printf '%s\\\\n' '\([^']*\)' > \/root\/bootstrap.pass.*/\1/p" <<< "$out")"
  [[ -n "$user" && -n "$pass" ]] || { echo "could not parse installer output"; echo "$out"; return 1; }
  echo "$user" > "$BATS_FILE_TMPDIR/$svc.user"
  dc exec -T cp bash -c "umask 077; cat > /root/$svc.pass" <<< "$pass"
  cpca node add "$svc" --ip "$ip" --port 2222 --user "$user" --pass-file "/root/$svc.pass" "$@"
}

serial_via_outreach() { on cp 'curl -s --max-time 5 http://172.30.0.11:8080/' | sed -n 's/.*serial=\([0-9A-F]*\).*/\1/p'; }

setup_file() {
  dc down -v --remove-orphans >/dev/null 2>&1 || true
  dc up -d --build >&3 2>&1
  sleep 2

  # Real installer, answers piped in; passphrase generated inside the container
  on cp 'cd /src && umask 077 && head -c 24 /dev/urandom | od -An -tx1 | tr -d " \n" > /root/.capass \
         && P=$(cat /root/.capass) \
         && printf "%s\n" "Lab CA" "ca.lab.test" "" "admin@lab.test" "$P" "$P" "" "Y" "Y" | bash install.sh' \
    > "$BATS_FILE_TMPDIR/install.log" 2>&1 || { cat "$BATS_FILE_TMPDIR/install.log" >&3; return 1; }

  # node1 pinned by fingerprint read out-of-band; node2 by trust-on-first-use
  local fp
  fp="$(on node1 'ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub' | awk '{print $2}')"
  enroll node1 172.30.0.11 --host-key-fp "$fp" > "$BATS_FILE_TMPDIR/enroll1.log" 2>&1 || { cat "$BATS_FILE_TMPDIR/enroll1.log" >&3; return 1; }
  enroll node2 172.30.0.12 --yes                > "$BATS_FILE_TMPDIR/enroll2.log" 2>&1 || { cat "$BATS_FILE_TMPDIR/enroll2.log" >&3; return 1; }

  for n in node1 node2; do
    cpca service add nginx --node "$n" --reload 'sudo /usr/bin/systemctl reload nginx' -q
  done
  cpca route add web  --domain web.lab.test  --outreach node1 --app node2 --app-ip 172.30.0.12 -q
  cpca route add loop --domain loop.lab.test --outreach node1 --app node1 --app-ip 172.30.0.11 --app-port 9443 -q
}

teardown_file() {
  [[ "${KEEP_LAB:-}" == 1 ]] || dc down -v --remove-orphans >/dev/null 2>&1 || true
}

install_mtls_nginx() {
  on node2 'cat > /etc/nginx/conf.d/mtls.conf <<EOF
server {
  listen 8443 ssl;
  ssl_certificate        /etc/certs/app_web.crt;
  ssl_certificate_key    /etc/certs/app_web.key;
  ssl_client_certificate /etc/certs/root_ca.crt;
  ssl_verify_client      on;
  location / { return 200 "app ok client=\$ssl_client_s_dn serial=\$ssl_client_serial\n"; }
}
EOF
nginx -t -q && nginx -s reload'
  on node1 'cat > /etc/nginx/conf.d/mtls.conf <<EOF
server {
  listen 8080;
  location / {
    proxy_pass https://172.30.0.12:8443;
    proxy_ssl_certificate         /etc/certs/outreach_web.lab.test.crt;
    proxy_ssl_certificate_key     /etc/certs/outreach_web.lab.test.key;
    proxy_ssl_trusted_certificate /etc/certs/root_ca.crt;
    proxy_ssl_verify              on;
    proxy_ssl_name                "app_web";
    proxy_ssl_server_name         on;
  }
}
server {
  listen 9443 ssl;
  ssl_certificate        /etc/certs/app_loop.crt;
  ssl_certificate_key    /etc/certs/app_loop.key;
  ssl_client_certificate /etc/certs/root_ca.crt;
  ssl_verify_client      on;
  location / { return 200 "loop ok\n"; }
}
EOF
nginx -t -q && nginx -s reload'
}

@test "install.sh produced a working CLI and CA" {
  run cpca version
  [ "$status" -eq 0 ] && [[ "$output" == "ca v0.2."* ]]
  on cp 'test -f /opt/ca/config/ca.conf && grep -q "^CA_CHAIN=" /opt/ca/config/ca.conf'
}

@test "re-running install.sh only updates the CLI" {
  before="$(on cp 'sha256sum /opt/ca/keys/root_ca_key.enc /root/.step/certs/root_ca.crt')"
  run on cp 'cd /src && bash install.sh </dev/null'
  [ "$status" -eq 0 ] && [[ "$output" == *"Updating CLI files only"* ]]
  [ "$(on cp 'sha256sum /opt/ca/keys/root_ca_key.enc /root/.step/certs/root_ca.crt')" = "$before" ]
}

@test "enrollment pinned both host keys and closed the bootstrap window" {
  [ "$(cpca node ls --json | jq -c 'map(.name)')" = '["node1","node2"]' ]
  on cp 'grep -q "^172.30.0.11 " /opt/ca/config/known_hosts && grep -q "^172.30.0.12 " /opt/ca/config/known_hosts'
  ! reachable 172.30.0.11 2222
  ! reachable 172.30.0.12 2222
  for n in node1 node2; do
    on "$n" "passwd -S $(cat "$BATS_FILE_TMPDIR/$n.user") | awk '{exit \$2 != \"L\"}'"   # locked
    on "$n" '! test -e /etc/sudoers.d/bootstrap-window'
  done
}

@test "renew --all issues both routes and real mTLS traffic flows" {
  run --separate-stderr cpca renew --all --json
  [ "$status" -eq 0 ] && [ "$(jq -c '[.renewed, .failed]' <<< "$output")" = '[2,0]' ]
  install_mtls_nginx
  run on cp 'curl -s --max-time 5 http://172.30.0.11:8080/'
  [[ "$output" == "app ok client=CN=web.lab.test"* ]]
  # A client without a certificate is turned away by the app
  [ "$(on cp 'curl -sk -o /dev/null -w "%{http_code}" https://172.30.0.12:8443/')" = 400 ]
}

@test "renewing again rotates the cert under live traffic" {
  before="$(serial_via_outreach)"
  run cpca renew --route web -q
  [ "$status" -eq 0 ]
  after="$(serial_via_outreach)"
  [ -n "$before" ] && [ -n "$after" ] && [ "$before" != "$after" ]
}

@test "a dead node fails only its own route (exit 1) and the rest renew" {
  dc stop node2 >/dev/null 2>&1
  run --separate-stderr cpca renew --all --json
  dc start node2 >/dev/null 2>&1
  [ "$status" -eq 1 ]
  [ "$(jq -r '.routes[] | select(.name == "web")  | .ok' <<< "$output")" = false ]
  [ "$(jq -r '.routes[] | select(.name == "loop") | .ok' <<< "$output")" = true ]
}

@test "status --json sees fresh certs and active services" {
  sleep 2   # node2 restarting
  run --separate-stderr cpca status --json
  [ "$status" -eq 0 ]
  [ "$(jq '[.nodes[] | select(.reachable and .ssh_ok)] | length' <<< "$output")" -eq 2 ]
  [ "$(jq '[.routes[].certs[] | select(.missing or .hours_left < 23)] | length' <<< "$output")" -eq 0 ]
  [ "$(jq -r '[.nodes[].services[].state] | unique | join(",")' <<< "$output")" = active ]
}

@test "a changed host key is refused until the operator re-pins" {
  on node1 'rm -f /etc/ssh/ssh_host_* && ssh-keygen -A >/dev/null && kill -HUP $(cat /run/sshd.pid)'
  sleep 1
  run cpca renew --route loop
  [ "$status" -eq 2 ] && [[ "$output" == *"REMOTE HOST IDENTIFICATION HAS CHANGED"* || "$output" == *"Host key verification failed"* ]]

  fp="$(on node1 'ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub' | awk '{print $2}')"
  run cpca node pin node1 --reset --yes --host-key-fp "$fp"
  [ "$status" -eq 0 ]
  run cpca renew --route loop -q
  [ "$status" -eq 0 ]
}

@test "dry-run touches neither the registry nor the nodes" {
  before="$(on cp 'sha256sum /opt/ca/config/nodes.json')"
  serial="$(serial_via_outreach)"
  run cpca renew --all --dry-run
  [ "$status" -eq 0 ] && [[ "$output" == *"[dry-run]"* ]]
  [ "$(on cp 'sha256sum /opt/ca/config/nodes.json')" = "$before" ]
  [ "$(serial_via_outreach)" = "$serial" ]
}
