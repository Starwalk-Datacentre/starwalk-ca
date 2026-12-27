#!/usr/bin/env bats
# Integration tests against the docker lab (tests/lab). They run the real 2.0 release:
# the tarball from packaging/release-tarball.sh is unpacked in each control plane and
# installed with its own install.sh, and the nodes run the agent the control plane pushes.
#   cp     172.30.0.10  real install.sh + ca init (FHS layout, 'ca' user)
#   node1  172.30.0.11  outreach for route "web", outreach + app for route "loop"
#   node2  172.30.0.12  app for route "web"
#   cp2    172.30.0.13  a second control plane: the HA scenario at the end enrolls it as the standby
#   node3  172.30.0.14  Rocky Linux 9      node4  172.30.0.15  Arch Linux
#
# Run:  CA_LAB_STANDIN=<standin-platform> CA_LAB_TARBALL=dist/starwalk-ca-<version>-x86_64.tar.gz bats tests/integration
#       (KEEP_LAB=1 leaves the containers up; the tarball is made with packaging/release-tarball.sh, and
#       CONTRIBUTING.md has the command for the stand-in platform)

bats_require_minimum_version 1.5.0

REPO_ROOT="$(cd "$(dirname "${BATS_TEST_FILENAME}")/../.." && pwd)"
LAB="$REPO_ROOT/tests/lab"
VERSION="$(sed -n 's/^version = "\(.*\)"$/\1/p' "$REPO_ROOT/Cargo.toml" | head -1)"
CA_LAB_TARBALL="$(readlink -f "${CA_LAB_TARBALL:?set CA_LAB_TARBALL to a 2.0 release tarball (packaging/release-tarball.sh)}")"
export CA_LAB_DIST="$(dirname "$CA_LAB_TARBALL")"        # mounted at /dist in every container
TARBALL_NAME="$(basename "$CA_LAB_TARBALL")"
AGENT_VERSION="$VERSION"   # the 2.0 agent is versioned with the release; nodes run "<this>+<content hash>"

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

# as_ca <cmd> — run a command on the cp as the 'ca' user
as_ca() { on cp "setpriv --reuid=ca --regid=ca --init-groups -- $*"; }
node_ssh_raw() { as_ca "ssh -i /var/lib/ca/keys/$1_ed25519 -o UserKnownHostsFile=/var/lib/ca/known_hosts -o BatchMode=yes cert@$2 $3"; }

# make_legacy <node> — turn an agent node back into what the pre-agent installer left
make_legacy() {
  on "$1" 'sed -i "s/^command=\"[^\"]*\",restrict //" /home/cert/.ssh/authorized_keys \
    && rm -rf /usr/local/lib/ca-agent /etc/sudoers.d/ca-agent \
    && echo "cert ALL=(ALL) NOPASSWD: /usr/bin/systemctl reload nginx" > /etc/sudoers.d/cert-nginx \
    && echo "cert ALL=(ALL) NOPASSWD: /usr/bin/tee, /usr/bin/chmod, /usr/bin/systemctl, /usr/bin/rm, /usr/bin/bash" > /etc/sudoers.d/cert-ssh-mgmt \
    && chmod 440 /etc/sudoers.d/cert-nginx /etc/sudoers.d/cert-ssh-mgmt'
  on cp 'cat /var/lib/ca/registry.json' | jq "(.nodes[] | select(.name == \"$1\")) |= del(.agent)" > "$BATS_TEST_TMPDIR/registry.json"
  on cp 'cat > /tmp/r && install -o ca -g ca -m 600 /tmp/r /var/lib/ca/registry.json' < "$BATS_TEST_TMPDIR/registry.json"
}

# install_release <svc> — unpack the release tarball and run its own install.sh, as a user does
install_release() {
  on "$1" "rm -rf /root/rel && mkdir -p /root/rel && tar -xzf /dist/$TARBALL_NAME -C /root/rel && bash /root/rel/starwalk-ca-*/install.sh --yes"
}

serial_via_outreach() { on cp 'curl -s --max-time 5 http://172.30.0.11:8080/' | sed -n 's/.*serial=\([0-9A-F]*\).*/\1/p'; }

setup_file() {
  dc down -v --remove-orphans >/dev/null 2>&1 || true
  dc up -d --build >&3 2>&1
  sleep 2

  # Real installer from the release tarball, then ca init; secrets generated in the container
  install_release cp > "$BATS_FILE_TMPDIR/install.log" 2>&1 || { cat "$BATS_FILE_TMPDIR/install.log" >&3; return 1; }
  on cp 'umask 077 && head -c 24 /dev/urandom | od -An -tx1 | tr -d " \n" > /root/.capass \
         && head -c 24 /dev/urandom | od -An -tx1 | tr -d " \n" > /root/.bpass \
         && printf "# answers for ca init\nname = \"Lab CA\"\ndns = ca.lab.test\npassphrase-file = /root/.capass\n" > /root/init.answers \
         && ca init --answers /root/init.answers --yes' \
    >> "$BATS_FILE_TMPDIR/install.log" 2>&1 || { cat "$BATS_FILE_TMPDIR/install.log" >&3; return 1; }

  # node1 pinned by fingerprint read out-of-band; node2 by trust-on-first-use
  local fp
  fp="$(on node1 'ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub' | awk '{print $2}')"
  enroll node1 172.30.0.11 --host-key-fp "$fp" > "$BATS_FILE_TMPDIR/enroll1.log" 2>&1 || { cat "$BATS_FILE_TMPDIR/enroll1.log" >&3; return 1; }
  enroll node2 172.30.0.12 --yes                > "$BATS_FILE_TMPDIR/enroll2.log" 2>&1 || { cat "$BATS_FILE_TMPDIR/enroll2.log" >&3; return 1; }

  for n in node1 node2; do
    cpca service add nginx --node "$n" -q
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

@test "install.sh + ca init produced a working CLI and CA" {
  run cpca version
  [ "$status" -eq 0 ]; [ "$output" = "ca v$VERSION" ]
  on cp 'test -f /etc/ca/ca.conf && grep -q "^CA_CHAIN=" /etc/ca/ca.conf && test -L /opt/starwalk-ca/current'
}

@test "state belongs to the ca user; config is root-owned and group-readable" {
  [ "$(on cp 'stat -c "%U:%G %a" /var/lib/ca')" = "ca:ca 700" ]
  [ "$(on cp 'stat -c "%U:%G %a" /etc/ca/ca.conf')" = "root:ca 640" ]
  [ "$(on cp 'stat -c "%U" /var/lib/ca/registry.json /var/lib/ca/keys/root_ca_key.enc /var/lib/ca/keys/node1_ed25519 | sort -u')" = ca ]
  [ "$(on cp 'stat -c "%a" /var/lib/ca/secrets/ca-pass')" = 600 ]
  ! on cp 'test -e /var/lib/ca/pki/secrets/root_ca_key'     # plaintext root key shredded
}

@test "ordinary users are refused; root runs commands as the ca user" {
  run on cp 'setpriv --reuid=nobody --regid=nogroup --clear-groups ca node ls'
  [ "$status" -eq 3 ]; [[ "$output" == *"Run ca as root"* ]]
  run on cp 'ca node ls'
  [ "$status" -eq 0 ]; [[ "$output" == *node1* ]]
}

@test "ca init refuses to run twice" {
  run on cp 'ca init --name again --passphrase-file /root/.capass --yes'
  [ "$status" -eq 3 ]; [[ "$output" == *"already initialised"* ]]
}

@test "re-running install.sh leaves the CA untouched" {
  before="$(on cp 'sha256sum /var/lib/ca/keys/root_ca_key.enc /var/lib/ca/pki/certs/root_ca.crt /etc/ca/ca.conf')"
  run on cp 'bash /root/rel/starwalk-ca-*/install.sh --no-deps'
  [ "$status" -eq 0 ]; [[ "$output" == *"updated in place"* ]]
  [ "$(on cp 'sha256sum /var/lib/ca/keys/root_ca_key.enc /var/lib/ca/pki/certs/root_ca.crt /etc/ca/ca.conf')" = "$before" ]
}

@test "enrollment pinned both host keys and closed the bootstrap window" {
  [ "$(cpca node ls --json | jq -c 'map(.name)')" = '["node1","node2"]' ]
  on cp 'grep -q "^172.30.0.11 " /var/lib/ca/known_hosts && grep -q "^172.30.0.12 " /var/lib/ca/known_hosts'
  run ! reachable 172.30.0.11 2222
  run ! reachable 172.30.0.12 2222
  for n in node1 node2; do
    # locked, or already deleted once the window's sshd went away
    on "$n" "u=$(cat "$BATS_FILE_TMPDIR/$n.user"); ! id \$u >/dev/null 2>&1 || passwd -S \$u | awk '{exit \$2 != \"L\"}'"
    on "$n" '! test -e /run/ca-bootstrap && ! grep -q "Bootstrap window" /etc/ssh/sshd_config'      # the real sshd_config was never touched
    on "$n" '! test -e /etc/sudoers.d/bootstrap-window'
  done
}

@test "renew --all issues both routes and real mTLS traffic flows" {
  run --separate-stderr cpca renew --all --json
  [ "$status" -eq 0 ]; [ "$(jq -c '[.renewed, .failed, (.routes | map(.ok))]' <<< "$output")" = '[4,0,[true,true]]' ]
  install_mtls_nginx
  run on cp 'curl -s --max-time 5 http://172.30.0.11:8080/'
  [[ "$output" == "app ok client=CN=web.lab.test"* ]]
  # A client without a certificate is turned away by the app
  [ "$(on cp 'curl -sk -o /dev/null -w "%{http_code}" https://172.30.0.12:8443/')" = 400 ]
  # ca init signs with the intermediate: nodes got leaf + intermediate, and traffic still flows
  [ "$(cpca pki status --json | jq -r .signing)" = intermediate ]
  [ "$(on node2 'grep -c "BEGIN CERTIFICATE" /etc/certs/app_web.crt')" -eq 2 ]
}

@test "renew --due leaves fresh certs alone" {
  run cpca renew --due
  [ "$status" -eq 0 ]; [[ "$output" == *"Nothing is due"* ]]
}

@test "observability: doctor has no failures, metrics and the audit log reflect the renewals" {
  run cpca doctor
  [ "$status" -eq 0 ]; [[ "$output" == *"CA doctor"* ]]
  [ "$(cpca doctor --json 2>/dev/null | jq -r '.summary.fail')" = 0 ]
  run cpca metrics
  [[ "$output" == *'ca_cert_expiry_timestamp_seconds{cert="app_web",node="node2",service="nginx"}'* ]]
  [[ "$output" == *'ca_node_reachable{node="node1"} 1'* ]]
  [ "$(cpca audit --verb renew --json | jq 'length')" -ge 1 ]
  [ "$(cpca status --json | jq -r '.summary.certs.ok')" -ge 2 ]
}

@test "renewing again rotates the cert under live traffic" {
  before="$(serial_via_outreach)"
  run cpca renew --route web -q
  [ "$status" -eq 0 ]
  after="$(serial_via_outreach)"
  [ -n "$before" ]; [ -n "$after" ]; [ "$before" != "$after" ]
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
  run --separate-stderr cpca status --live --json
  [ "$status" -eq 0 ]
  [ "$(jq '[.nodes[] | select(.reachable and .ssh_ok)] | length' <<< "$output")" -eq 2 ]
  [ "$(jq '[.routes[].certs[] | select(.missing or .hours_left < 23)] | length' <<< "$output")" -eq 0 ]
  [ "$(jq -r '[.nodes[].services[].state] | unique | join(",")' <<< "$output")" = active ]
}

@test "certs carry only their role's EKU, last the profile's lifetime, and were validated" {
  run on node1 'openssl x509 -in /etc/certs/outreach_web.lab.test.crt -noout -ext extendedKeyUsage'
  [[ "$output" == *"TLS Web Client Authentication"* && "$output" != *"Server"* ]]
  run on node2 'openssl x509 -in /etc/certs/app_web.crt -noout -ext extendedKeyUsage'
  [[ "$output" == *"TLS Web Server Authentication"* && "$output" != *"Client"* ]]
  run --separate-stderr cpca renew --route loop --json
  [ "$status" -eq 0 ]; [ "$(jq -c '[.certs[].validated] | unique' <<< "$output")" = '[true]' ]
  end="$(on node1 'openssl x509 -in /etc/certs/app_loop.crt -noout -enddate' | cut -d= -f2)"
  hours=$(( ( $(date -d "$end" +%s) - $(date +%s) ) / 3600 ))
  (( hours > 160 && hours <= 168 ))
  # the last good set is kept on the node for rollback
  on node1 'test -f /etc/certs/app_loop.crt.prev && test -f /etc/certs/app_loop.key.prev'
}

@test "a config that fails validation is rolled back: the old cert stays live" {
  before="$(on node2 'sha256sum /etc/certs/app_web.crt' | awk '{print $1}')"
  fails="$(cpca cert show app_web --json 2>/dev/null | jq '.state.failures // 0')"
  on node2 'echo "this is not nginx;" > /etc/nginx/conf.d/zz-broken.conf'
  run --separate-stderr cpca renew --route web --json
  on node2 'rm -f /etc/nginx/conf.d/zz-broken.conf'
  [ "$status" -eq 1 ]
  [[ "$(jq -r '.certs[] | select(.id == "app_web") | .error' <<< "$output")" == "validate failed"*"restored"* ]]
  [ "$(jq -r '.certs[] | select(.id == "outreach_web.lab.test") | .ok' <<< "$output")" = true ]
  [ "$(on node2 'sha256sum /etc/certs/app_web.crt' | awk '{print $1}')" = "$before" ]
  on node2 'test ! -e /etc/certs/app_web.crt.tmp'
  [[ "$(on cp 'curl -s --max-time 5 http://172.30.0.11:8080/')" == "app ok"* ]]
  [ "$(cpca cert show app_web --json 2>/dev/null | jq -c --argjson f "$fails" '[.state.failures - $f, (.state.last_error | test("validate"))]')" = '[1,true]' ]
  run cpca renew --route web -q
  [ "$status" -eq 0 ]
  [ "$(cpca cert show app_web --json 2>/dev/null | jq -c '[.state.failures, .state.last_error]')" = '[0,null]' ]
}

@test "a standalone cert is issued with its profile and recorded in state" {
  run cpca cert add extra --node node2 --service nginx --type server --san extra.lab.test --san 172.30.0.12 --profile mtls-short -q
  [ "$status" -eq 0 ]
  run --separate-stderr cpca renew --cert extra --json
  [ "$status" -eq 0 ]; [ "$(jq -c '[.renewed, .failed]' <<< "$output")" = '[1,0]' ]
  run on node2 'openssl x509 -in /etc/certs/extra.crt -noout -ext subjectAltName -enddate'
  [[ "$output" == *"DNS:extra.lab.test"* && "$output" == *"IP Address:172.30.0.12"* ]]
  run --separate-stderr cpca cert show extra --json
  [ "$(jq -c '[.state.failures, (.state.serial != null), .profile]' <<< "$output")" = '[0,true,"mtls-short"]' ]
  run --separate-stderr cpca status --live --json
  [ "$(jq -c '.certs[] | select(.id == "extra") | [.missing, (.hours_left <= 24)]' <<< "$output")" = '[false,true]' ]
}

@test "a profile can be changed and applied: new lifetime, renewed cert, kept in sync" {
  # a fresh profile, then point the standalone cert at it and re-issue
  run cpca profile new lab-standard --from default --lifetime 4d --renew-before 24h --yes -q
  [ "$status" -eq 0 ]
  run --separate-stderr cpca profile apply lab-standard --cert extra --renew --json
  [ "$status" -eq 0 ]
  [ "$(jq -c '[.re_pointed, .renewed]' <<< "$output")" = '[1,1]' ]
  run --separate-stderr cpca cert show extra --json
  [ "$(jq -r '.profile' <<< "$output")" = lab-standard ]
  end="$(on node2 'openssl x509 -in /etc/certs/extra.crt -noout -enddate' | cut -d= -f2)"
  hours=$(( ( $(date -d "$end" +%s) - $(date +%s) ) / 3600 ))
  (( hours > 80 && hours <= 96 ))
  # the profile override survives on the control plane, as a managed file
  run cpca profile ls --json
  [ "$(jq -c 'map(select(.name == "lab-standard")) | [.[0].override, .[0].lifetime]' <<< "$output")" = '[true,"4d"]' ]
}

@test "the CA key only reaches the agent: no shell, no scp, no broad sudo" {
  run node_ssh_raw node1 172.30.0.11 id
  [[ "$output" == "ERR "* ]]; [[ "$output" != *"uid="* ]]
  run node_ssh_raw node1 172.30.0.11 "'1 hello; id'"
  [[ "$output" == "ERR invalid characters"* ]]
  run as_ca "scp -i /var/lib/ca/keys/node1_ed25519 -o UserKnownHostsFile=/var/lib/ca/known_hosts -o BatchMode=yes /etc/hostname cert@172.30.0.11:/tmp/x"
  [ "$status" -ne 0 ]
  for n in node1 node2; do
    on "$n" 'grep -q "^command=\"/usr/local/lib/ca-agent/ca-agent\",restrict " /home/cert/.ssh/authorized_keys'
    on "$n" 'test ! -e /etc/sudoers.d/cert-ssh-mgmt && test ! -e /etc/sudoers.d/cert-nginx'
    [ "$(on "$n" 'sudo -u cert sudo -n -l 2>/dev/null' | grep -c NOPASSWD)" -eq 1 ]
    on "$n" 'sudo -u cert sudo -n -l 2>/dev/null | grep -q "NOPASSWD: /usr/local/lib/ca-agent/ca-agent-priv"'
  done
  [ "$(cpca node ls --json | jq -c --arg v "$AGENT_VERSION+" 'map(.agent | startswith($v)) | unique')" = "[true]" ]
}

@test "private keys are made on the nodes and never stored on the control plane" {
  run cpca renew --all -q
  [ "$status" -eq 0 ]
  run on cp 'ls /var/lib/ca/issued/'
  [[ "$output" == *"app_web.crt"* ]]; [[ "$output" != *".key"* ]]
  on node2 'test -f /etc/certs/app_web.key && test ! -e /var/lib/ca-agent/staging/app_web.key'
}

@test "a node that follows a newer epoch refuses this control plane" {
  on node1 'echo 7 > /var/lib/ca-agent/epoch'
  run --separate-stderr cpca renew --route loop --json
  on node1 'echo 1 > /var/lib/ca-agent/epoch'
  [ "$status" -eq 2 ]
  [[ "$(jq -r '.certs[0].error' <<< "$output")" == *"fenced"* ]]
  run cpca renew --route loop -q
  [ "$status" -eq 0 ]
}

@test "node upgrade converts a legacy node in place and retires its sudo rules" {
  make_legacy node2
  [ "$(cpca node show node2 --json 2>/dev/null | jq -r '.agent // "legacy"')" = legacy ]
  # still served the pre-agent way
  run cpca renew --route web -q
  [ "$status" -eq 0 ]
  on cp 'test -f /var/lib/ca/issued/app_web.key'

  run cpca node upgrade node2 --dry-run
  [ "$status" -eq 0 ]; [[ "$output" == *"install agent"* ]]
  on node2 'test -e /etc/sudoers.d/cert-ssh-mgmt'

  run --separate-stderr cpca node upgrade node2 --yes --json
  [ "$status" -eq 0 ]; [ "$(jq -c --arg v "$AGENT_VERSION+" '.nodes[0] | [.ok, (.agent | startswith($v))]' <<< "$output")" = "[true,true]" ]
  on node2 'test ! -e /etc/sudoers.d/cert-ssh-mgmt && test ! -e /etc/sudoers.d/cert-nginx && test -x /usr/local/lib/ca-agent/ca-agent'
  run node_ssh_raw node2 172.30.0.12 id
  [[ "$output" == "ERR "* ]]

  run cpca renew --route web -q
  [ "$status" -eq 0 ]
  on cp 'test ! -e /var/lib/ca/issued/app_web.key'
  [[ "$(on cp 'curl -s --max-time 5 http://172.30.0.11:8080/')" == "app ok"* ]]
  run cpca node upgrade node2 --yes
  [ "$status" -eq 0 ]; [[ "$output" == *"already at"* ]]
}

@test "a changed host key is refused until the operator re-pins" {
  on node1 'rm -f /etc/ssh/ssh_host_* && ssh-keygen -A >/dev/null && kill -HUP $(cat /run/sshd.pid)'
  sleep 1
  run cpca renew --route loop
  [ "$status" -eq 2 ]; [[ "$output" == *"REMOTE HOST IDENTIFICATION HAS CHANGED"* || "$output" == *"Host key verification failed"* ]]

  fp="$(on node1 'ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub' | awk '{print $2}')"
  run cpca node pin node1 --reset --yes --host-key-fp "$fp"
  [ "$status" -eq 0 ]
  run cpca renew --route loop -q
  [ "$status" -eq 0 ]
}

@test "dry-run touches neither the registry nor the nodes" {
  before="$(on cp 'sha256sum /var/lib/ca/registry.json')"
  serial="$(serial_via_outreach)"
  run cpca renew --all --dry-run
  [ "$status" -eq 0 ]; [[ "$output" == *"[dry-run]"* ]]
  [ "$(on cp 'sha256sum /var/lib/ca/registry.json')" = "$before" ]
  [ "$(serial_via_outreach)" = "$serial" ]
}

@test "backup → verify → restore over the live CA, and renewals still work" {
  run on cp 'ca backup --output /root/lab.cabackup --passphrase-file /root/.bpass'
  [ "$status" -eq 0 ]
  run on cp 'ca restore --input /root/lab.cabackup --passphrase-file /root/.bpass --verify-only'
  [ "$status" -eq 0 ]; [[ "$output" == *"2 nodes"* ]]
  run on cp 'ca restore --input /root/lab.cabackup --passphrase-file /root/.bpass --force --yes'
  [ "$status" -eq 0 ]
  on cp 'ls -d /var/lib/ca.pre-restore-* >/dev/null'
  run cpca renew --all -q
  [ "$status" -eq 0 ]
}

@test "upgrade: tampered checksum refused, verified tarball installed, rollback works" {
  on cp 'rm -rf /tmp/rel && mkdir -p /tmp/rel && cp -a /root/rel/starwalk-ca-* /tmp/rel/starwalk-ca-9.9.9 \
         && sed -i "s/^CA_VERSION=.*/CA_VERSION=\"9.9.9\"/" /tmp/rel/starwalk-ca-9.9.9/lib/core.sh \
         && tar -C /tmp/rel -czf /tmp/rel/starwalk-ca-9.9.9.tar.gz starwalk-ca-9.9.9'
  sha="$(on cp 'sha256sum /tmp/rel/starwalk-ca-9.9.9.tar.gz' | awk '{print $1}')"

  run on cp "ca upgrade --file /tmp/rel/starwalk-ca-9.9.9.tar.gz --sha256 $(printf '0%.0s' {1..64}) --yes"
  [ "$status" -ne 0 ]; [[ "$output" == *"Checksum mismatch"* ]]
  [ "$(cpca version)" = "ca v$VERSION" ]

  # the relabelled release carries this same binary, so `ca version` stays put: the release
  # directory and the symlinks show which release is installed
  run on cp "ca upgrade --file /tmp/rel/starwalk-ca-9.9.9.tar.gz --sha256 $sha --yes"
  [ "$status" -eq 0 ]; [[ "$output" == *"Upgraded $VERSION → 9.9.9"* ]]
  [ "$(on cp 'readlink /opt/starwalk-ca/current')" = releases/9.9.9 ]
  [ "$(on cp 'readlink /opt/starwalk-ca/previous')" = "releases/$VERSION" ]
  on cp 'ls /var/backups/starwalk-ca/pre-upgrade-*-to-9.9.9-*.tar >/dev/null'
  run cpca renew --route loop -q
  [ "$status" -eq 0 ]

  run on cp 'ca upgrade --rollback --yes'
  [ "$status" -eq 0 ]; [[ "$output" == *"Rolled back to $VERSION"* ]]
  [ "$(on cp 'readlink /opt/starwalk-ca/current')" = "releases/$VERSION" ]
  [ "$(cpca version)" = "ca v$VERSION" ]
}

@test "rendered route snippets work as real nginx config on both ends" {
  run cpca route add snip --domain snip.lab.test --outreach node1 --app node2 --app-ip 172.30.0.12 --app-port 9555 -q
  [ "$status" -eq 0 ]
  run cpca renew --route snip -q
  [ "$status" -eq 0 ]
  cpca route snippet snip --role app | on node2 'cat > /etc/nginx/conf.d/snip-app.conf'
  { printf 'server {\n  listen 8099;\n  location / {\n'; cpca route snippet snip --role outreach; printf '  }\n}\n'; } \
    | on node1 'cat > /etc/nginx/conf.d/snip-outreach.conf'
  on node2 'nginx -t -q && nginx -s reload'
  on node1 'nginx -t -q && nginx -s reload'
  sleep 1
  # through the outreach: mTLS + CN check pass (anything but 403/502 from the app)
  code="$(on cp 'curl -s -o /dev/null -w "%{http_code}" --max-time 5 http://172.30.0.11:8099/')"
  [[ "$code" == 200 || "$code" == 404 ]]
  # straight to the app without a client cert: refused
  [ "$(on cp 'curl -sk -o /dev/null -w "%{http_code}" https://172.30.0.12:9555/')" = 400 ]
}

@test "a power cut in the enrollment window leaves an account that can neither log in nor become root" {
  local out user pass
  out="$(on node2 'bash /src/node/install.sh' 2>&1)" || { echo "$out"; false; }
  user="$(grep -o 'bootstrap-[0-9a-f]\{8\}' <<< "$out" | head -1)"; [ -n "$user" ]
  # in the window: the account has its shell and is root when it asks
  [ "$(on node2 "readlink /etc/sudoers.d/bootstrap-window")" = /run/ca-bootstrap/sudoers ]
  [ "$(on node2 "su - $user -c 'sudo -n id -u'")" = 0 ]
  # the power goes: no cleanup runs, and /run is empty afterwards
  on node2 'pkill -9 -f "/run/ca-bootstrap/[r]un.sh"; pkill -9 -f "/run/ca-bootstrap/[s]shd_config"; rm -rf /run/ca-bootstrap /run/ca-bootstrap-shell'
  on node2 "id $user"                                                  # the account is still there
  run on node2 "su - $user -c true"; [ "$status" -ne 0 ]               # and has no shell
  run on node2 "su -s /bin/bash $user -c 'sudo -n id -u'"; [ "$status" -ne 0 ]; [[ "$output" != 0 ]]   # and no right
  [ "$(on node2 'sudo -n id -u')" = 0 ]                                # sudo works for everyone else
  # the next run of the installer clears it away and opens a window as usual
  on node2 'bash /src/node/install.sh' >/dev/null 2>&1
  run on node2 "id $user"; [ "$status" -ne 0 ]
  on node2 'bash /run/ca-bootstrap/cleanup.sh; ! test -e /run/ca-bootstrap && ! test -L /run/ca-bootstrap-shell && ! test -L /etc/sudoers.d/bootstrap-window && ! grep -q "^bootstrap-" /etc/passwd'
}

# ── 1.1 ─────────────────────────────────────────────────────────────────────

@test "nodes on Rocky 9 and Arch enroll with the real installer and get working certs" {
  local spec n ip
  for spec in node3:172.30.0.14 node4:172.30.0.15; do
    n="${spec%%:*}" ip="${spec#*:}"
    enroll "$n" "$ip" --yes > "$BATS_FILE_TMPDIR/enroll-$n.log" 2>&1 || { cat "$BATS_FILE_TMPDIR/enroll-$n.log"; false; }
    cpca service add nginx --node "$n" -q
    cpca cert add "tls-$n" --node "$n" --service nginx --type server --san "$n.lab.test" -q
    run cpca renew --node "$n"
    [ "$status" -eq 0 ]
    on "$n" "openssl x509 -in /etc/certs/tls-$n.crt -noout -checkend 3600"
    on "$n" 'grep -q "^command=\"/usr/local/lib/ca-agent/ca-agent\",restrict " /home/cert/.ssh/authorized_keys && test -f /etc/sudoers.d/ca-agent'
  done
  [ "$(on node3 '. /etc/os-release; echo $ID')" = rocky ]; [ "$(on node4 '. /etc/os-release; echo $ID')" = arch ]
  run cpca status --live --json
  [ "$(jq -c '[.nodes[] | select(.name == "node3" or .name == "node4") | .reachable] | unique' <<< "$output")" = '[true]' ]
}

@test "cert revoke replaces a cert under live traffic and records the old serial" {
  local before after rec
  before="$(serial_via_outreach)"; [ -n "$before" ]
  run cpca cert revoke outreach_web.lab.test --reason "lab test" --yes
  [ "$status" -eq 0 ]; [[ "$output" == *"replaced"* ]]
  after="$(serial_via_outreach)"; [ -n "$after" ]; [ "$before" != "$after" ]
  [[ "$(on cp 'curl -s --max-time 5 http://172.30.0.11:8080/')" == "app ok"* ]]
  rec="$(cpca cert show outreach_web.lab.test --json | jq -r '.revocations[0].serial')"
  [ "$(tr a-f A-F <<< "$rec" | sed 's/^0*//')" = "$(sed 's/^0*//' <<< "$before")" ]
}

@test "the revocation list reaches the nodes: with a renewal at once where the cert was replaced, and with a trust push" {
  local old number
  old="$(cpca cert show app_web --json | jq -r '.state.serial // .serial')"; [ -n "$old" ]
  run cpca cert revoke app_web --reason "lab test" --yes; [ "$status" -eq 0 ]
  number="$(cpca crl show --json | jq -r .number)"
  # on the node of the replaced cert: the same list, live, and nothing but the list in the file
  [ "$(on node2 'openssl crl -in /etc/certs/ca.crl -outform DER | sha256sum')" = "$(on cp 'openssl crl -in /var/lib/ca/crl/ca.crl -outform DER | sha256sum')" ]
  [[ "$(on node2 'openssl crl -in /etc/certs/ca.crl -noout -text')" == *"Serial Number: $(tr a-f A-F <<< "$old")"* ]]
  [ "$(on node2 'grep -c BEGIN /etc/certs/ca.crl')" = 1 ]
  [ "$(on node2 'stat -c %a /etc/certs/ca.crl')" = 644 ]
  run cpca trust push --node node1; echo "$output"
  [ "$status" -eq 0 ]; [[ "$output" == *"[staged] the revocation list, number $number"* ]]
  [ "$(cpca doctor --json | jq -r '[.checks[] | select(.id == "node1.crl" or .id == "node2.crl") | .status] | unique | join(" ")')" = ok ]
  [[ "$(on cp 'curl -s --max-time 5 http://172.30.0.11:8080/')" == "app ok"* ]]
}

@test "link: a platform on another host gets snapshots that are true, from an account that can read nothing of the CA" {
  [[ -x "${CA_LAB_STANDIN:-}" ]] || { echo "set CA_LAB_STANDIN to the stand-in platform (CONTRIBUTING.md)"; return 1; }
  local fp live
  on node1 'mkdir -p /root/platform && cat > /root/standin-platform && chmod +x /root/standin-platform' < "$CA_LAB_STANDIN"
  dc exec -d node1 bash -c '/root/standin-platform /root/platform --host 172.30.0.11 --port 4433 > /root/platform/log 2>&1'
  sleep 2
  run on cp 'ca link add lab --all' < <(on node1 'head -1 /root/platform/log'); echo "$output"
  [ "$status" -eq 0 ]
  fp="$(cpca export key --json | jq -r .fingerprint)"; [[ "$output" == *"$fp"* ]]
  on node1 "grep -qF 'export key $fp' /root/platform/log"
  run on cp 'ca link run'; echo "$output"
  [ "$status" -eq 0 ]; [[ "$output" == *"lab: has snapshot"* ]]
  # a certificate is replaced, and the next one has the serial that is in use
  run cpca cert revoke outreach_web.lab.test --reason "lab test" --yes; [ "$status" -eq 0 ]
  on cp 'ca link run'; live="$(serial_via_outreach)"; [ -n "$live" ]
  on node1 'tar -C /root/platform -cf - .' | on cp 'mkdir -p /root/platform && tar -C /root/platform -xf -'
  run on cp "ca export verify /root/platform --key $fp"; echo "$output"
  [ "$status" -eq 0 ]
  run on cp 'cat $(ls -v /root/platform/[0-9]*.json | tail -1)'
  [ "$(jq -r '.body.certs[] | select(.id == "outreach_web.lab.test") | .serial' <<< "$output" | tr a-f A-F | sed 's/^0*//')" = "$(sed 's/^0*//' <<< "$live")" ]
  [ "$(jq -r '.body.nodes[].name' <<< "$output" | sort | head -2 | xargs)" = "node1 node2" ]
  # the account that has the network
  [ "$(on cp 'stat -c "%U:%G %a" /var/lib/ca-link/out /var/lib/ca-link/state' | xargs)" = "ca:ca-link 2750 ca-link:ca 2750" ]
  on cp 'for f in /var/lib/ca/registry.json /var/lib/ca/export/key.pem /var/lib/ca/keys/root_ca_key.enc /etc/ca/ca.conf; do
           test -f $f || exit 1; ! setpriv --reuid=ca-link --regid=ca-link --clear-groups cat $f 2>/dev/null || exit 1; done'
  # the platform is away: that stops nothing else, and one snapshot waits
  on node1 'pkill -x standin-platfor'; on cp 'ca crl build -q; ca link run'
  [ "$(cpca link status --json | jq -c '.links[0] | [.waiting, .failures]')" = '[1,1]' ]
  cpca link rm lab --yes
  [ "$(on cp 'find /var/lib/ca-link/out /var/lib/ca-link/state -name "*.key" -o -name "*.json" | wc -l')" -eq 0 ]
}

@test "snippet --install: ca's include files carry real mTLS traffic and stay current" {
  on node1 'sed -i "s/^allow_config .*/allow_config      = yes/" /etc/ca-agent/agent.conf'
  on node2 'sed -i "s/^allow_config .*/allow_config      = yes/" /etc/ca-agent/agent.conf'
  cpca route add inst --domain inst.lab.test --outreach node1 --app node2 --app-ip 172.30.0.12 --app-port 9556 -q
  run cpca renew --route inst -q
  [ "$status" -eq 0 ]
  run cpca route snippet inst --install
  [ "$status" -eq 0 ] || { echo "$output"; false; }
  [[ "$output" == *"/etc/nginx/ca/inst.proxy.conf (new)"* ]]
  # the operator's part, written once: where ca's files are included
  printf '%s\n' 'server {' '  listen 9556 ssl;' '  include /etc/nginx/ca/inst.server.conf;' \
                '  location / { return 200 "inst ok"; }' '}' | on node2 'cat > /etc/nginx/conf.d/inst-app.conf && nginx -t -q && nginx -s reload'
  printf '%s\n' 'include /etc/nginx/ca/*.http.conf;' 'server {' '  listen 8097;' \
                '  location / { include /etc/nginx/ca/inst.proxy.conf; }' '}' | on node1 'cat > /etc/nginx/conf.d/inst-outreach.conf && nginx -t -q && nginx -s reload'
  sleep 1
  [ "$(on cp 'curl -s --max-time 5 http://172.30.0.11:8097/')" = "inst ok" ]
  [ "$(on cp 'curl -sk -o /dev/null -w "%{http_code}" https://172.30.0.12:9556/')" = 400 ]   # no client cert
  run --separate-stderr cpca route snippet inst --install --json
  [ "$(jq -c '[.files[].state] | unique' <<< "$output")" = '["unchanged"]' ]
  # a renewal keeps the file names: traffic flows on with the new certs
  cpca renew --route inst -q
  [ "$(on cp 'curl -s --max-time 5 http://172.30.0.11:8097/')" = "inst ok" ]
}

@test "a route that checks revocation: a revoked client is refused at once, and its new certificate works" {
  run cpca route set inst --check-revocation; echo "$output"; [ "$status" -eq 0 ]
  run cpca renew --route inst; echo "$output"; [ "$status" -eq 0 ]
  run cpca route snippet inst --install; echo "$output"; [ "$status" -eq 0 ]
  [[ "$output" == *"inst.server.conf (replaced)"* && "$output" == *"inst.proxy.conf (replaced)"* ]]
  on node2 'grep -q "ssl_crl .*/etc/certs/ca.crl;" /etc/nginx/ca/inst.server.conf'
  [ "$(on cp 'curl -s --max-time 5 http://172.30.0.11:8097/')" = "inst ok" ]
  # someone copied the proxy's certificate and key
  on node1 'mkdir -p /root/stolen && cp /etc/certs/outreach_inst.lab.test.* /root/stolen/'
  stolen() { on node1 'curl -sk --max-time 5 --cert /root/stolen/outreach_inst.lab.test.crt --key /root/stolen/outreach_inst.lab.test.key https://172.30.0.12:9556/'; }
  [ "$(stolen)" = "inst ok" ]
  run cpca cert revoke outreach_inst.lab.test --yes; echo "$output"; [ "$status" -eq 0 ]
  [[ "$output" == *"node2 has the revocation list, number "* ]]
  sleep 1
  [[ "$(stolen)" == *"The SSL certificate error"* ]]
  [ "$(on cp 'curl -s --max-time 5 http://172.30.0.11:8097/')" = "inst ok" ]
  # and the other way: the proxy refuses the app's old certificate, so an app put back on it is a 502
  on node2 'cp -p /etc/certs/app_inst.crt /root/old.crt; cp -p /etc/certs/app_inst.key /root/old.key'
  run cpca cert revoke app_inst --yes; [ "$status" -eq 0 ]; [[ "$output" == *"node1 has the revocation list, number "* ]]
  sleep 1
  [ "$(on cp 'curl -s --max-time 5 http://172.30.0.11:8097/')" = "inst ok" ]
  on node2 'cp -p /etc/certs/app_inst.crt /root/new.crt; cp -p /etc/certs/app_inst.key /root/new.key; cat /root/old.crt > /etc/certs/app_inst.crt; cat /root/old.key > /etc/certs/app_inst.key; nginx -s reload'
  sleep 1
  [ "$(on cp 'curl -s -o /dev/null -w "%{http_code}" --max-time 5 http://172.30.0.11:8097/')" = 502 ]
  on node2 'cat /root/new.crt > /etc/certs/app_inst.crt; cat /root/new.key > /etc/certs/app_inst.key; nginx -s reload'
  sleep 1
  [ "$(on cp 'curl -s --max-time 5 http://172.30.0.11:8097/')" = "inst ok" ]
  # another CA signs, and then the first one again: no client is refused before, between or after
  local to
  for to in --revert --yes; do
    run cpca pki use-intermediate $to; echo "$output"; [ "$status" -eq 0 ]
    [ "$(on cp 'curl -s --max-time 5 http://172.30.0.11:8097/')" = "inst ok" ]
    cpca renew --cert app_inst -q; sleep 1
    [ "$(on cp 'curl -s --max-time 5 http://172.30.0.11:8097/')" = "inst ok" ]
    cpca renew --route inst -q; sleep 1
    [ "$(on cp 'curl -s --max-time 5 http://172.30.0.11:8097/')" = "inst ok" ]
  done
  [ "$(on node2 'grep -c "BEGIN X509 CRL" /etc/certs/ca.crl')" = 2 ]
  [ "$(cpca doctor --json | jq -r '[.checks[] | select(.id == "node1.crl" or .id == "node2.crl" or .id == "root_crl") | .status] | join(" ")')" = "ok ok ok" ]
}

# ── What a 1.2.2 user has ───────────────────────────────────────────────────
# tests/fixtures/ca-1.2.2: a CA and a backup written by the real 1.2.2 (Bash ca and step), restored on a
# bare control plane running this release; and what 2.x writes, opened with plain openssl as 1.2.x does.

@test "a backup written by the real 1.2.2 verifies, a wrong passphrase is refused" {
  install_release cp3 > "$BATS_FILE_TMPDIR/install-cp3.log" 2>&1 || { cat "$BATS_FILE_TMPDIR/install-cp3.log"; false; }
  on cp3 "printf 'fixture-backup-passphrase\\n' > /root/bpass && printf 'not the passphrase\\n' > /root/wrong"
  run on cp3 'ca restore --input /src/tests/fixtures/ca-1.2.2/backup.cabackup --passphrase-file /root/bpass --verify-only'
  [ "$status" -eq 0 ]; [[ "$output" == *"Archive verified"* && "$output" == *"2 nodes"* ]]
  run on cp3 'ca restore --input /src/tests/fixtures/ca-1.2.2/backup.cabackup --passphrase-file /root/wrong --verify-only'
  [ "$status" -ne 0 ]; [[ "$output" == *"Cannot decrypt"* ]]
}

@test "a 1.2.2 backup restores into a working CA: nodes, route, cert and the PKI" {
  run on cp3 'ca restore --input /src/tests/fixtures/ca-1.2.2/backup.cabackup --passphrase-file /root/bpass --yes'
  [ "$status" -eq 0 ] || { echo "$output"; false; }
  [ "$(on cp3 'ca node ls --json' | jq -c 'map(.name)')" = '["node1","node2"]' ]
  [ "$(on cp3 'ca route ls --json' | jq -c 'map(.name)')" = '["api"]' ]
  [[ "$(on cp3 'ca cert ls --json' | jq -r 'map(.id) | join(" ")')" == *web* ]]
  run on cp3 'ca pki status'
  [ "$status" -eq 0 ]; [[ "$output" == *"Fixture CA"* ]]
  on cp3 'ca doctor --offline >/dev/null 2>&1 || true; test "$(stat -c %U /var/lib/ca/registry.json)" = ca'
}

@test "2.x writes a backup 1.2.x can read: plain openssl opens it, and it restores here again" {
  run on cp3 'ca backup --format legacy --output /root/legacy.cabackup --passphrase-file /root/bpass'
  [ "$status" -eq 0 ]
  [ "$(on cp3 'head -c 8 /root/legacy.cabackup')" = "Salted__" ]
  # exactly the command 1.2.x's restore runs on it
  run on cp3 'openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 -in /root/legacy.cabackup -pass file:/root/bpass | tar -tzf -'
  [ "$status" -eq 0 ]; [[ "$output" == *registry.json* ]]
  run on cp3 'ca restore --input /root/legacy.cabackup --passphrase-file /root/bpass --verify-only'
  [ "$status" -eq 0 ]; [[ "$output" == *"Archive verified"* ]]
}

# ── High availability ───────────────────────────────────────────────────────
# These run last: taking over fences the first control plane, which must not be needed afterwards.

@test "ha: a second control plane is enrolled as the standby and holds a copy of the CA" {
  install_release cp2 > "$BATS_FILE_TMPDIR/install-cp2.log" 2>&1 || { cat "$BATS_FILE_TMPDIR/install-cp2.log" >&3; return 1; }
  # the bootstrap login: one root key, which only exists for the enrollment
  on cp 'rm -f /root/ha-bootstrap* && ssh-keygen -q -t ed25519 -N "" -C lab-bootstrap -f /root/ha-bootstrap'
  on cp 'cat /root/ha-bootstrap.pub' \
    | dc exec -T cp2 bash -c 'mkdir -p /root/.ssh && chmod 700 /root/.ssh && cat >> /root/.ssh/authorized_keys && chmod 600 /root/.ssh/authorized_keys'
  fp="$(on cp2 'ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub' | awk '{print $2}')"
  run cpca ha standby add --host 172.30.0.13 --identity /root/ha-bootstrap --primary-addr 172.30.0.10 --host-key-fp "$fp" --yes
  [ "$status" -eq 0 ]; [[ "$output" == *"Standby ready"* ]]

  run --separate-stderr cpca ha status --json
  [ "$(jq -r '[.role, .sync.ok] | join(",")' <<< "$output")" = "primary,true" ]
  run --separate-stderr dc exec -T cp2 ca ha status --json
  [ "$(jq -r .role <<< "$output")" = standby ]
  # everything needed to take over arrived, and the passphrase is the standby's own copy
  [ "$(on cp 'sha256sum < /var/lib/ca/registry.json')" = "$(on cp2 'sha256sum < /var/lib/ca/registry.json')" ]
  [ "$(on cp 'sha256sum < /var/lib/ca/keys/node1_ed25519')" = "$(on cp2 'sha256sum < /var/lib/ca/keys/node1_ed25519')" ]
  [ "$(on cp2 'cat /var/lib/ca/secrets/ca-pass')" = "$(on cp 'cat /root/.capass')" ]
  # the HA link's own key stays on the primary; the standby's door is a forced command
  on cp2 'test ! -e /var/lib/ca/keys/ha_ed25519'
  [ "$(on cp2 'stat -c %a /var/lib/ca/keys')" = 700 ]
  # what root received belongs to the ca user, or a promoted standby could not read the CA key
  [ "$(on cp2 'find /var/lib/ca -not -user ca | wc -l')" -eq 0 ]
  [ "$(on cp2 "grep -c '^command=\"/usr/bin/ca ha recv\",restrict ssh-ed25519 .* ca-ha-primary\$' /root/.ssh/authorized_keys")" = 1 ]
}

@test "ha: the standby changes nothing; a change on the primary reaches it at once" {
  run dc exec -T cp2 ca cert add nope --node node2 --service nginx --type server --san nope.lab
  [ "$status" -eq 3 ]; [[ "$output" == *"standby of 172.30.0.10"* ]]
  run dc exec -T cp2 ca renew --due
  [ "$status" -eq 0 ]; [[ "$output" == *"renewals are the primary's job"* ]]
  cpca cert add hatest --node node2 --service nginx --type server --san hatest.lab -q
  [ "$(on cp2 'cat /var/lib/ca/registry.json' | jq -r '[.certs[].id] | index("hatest") != null')" = true ]
  cpca cert rm hatest --yes -q
  [ "$(on cp2 'cat /var/lib/ca/registry.json' | jq -r '[.certs[].id] | index("hatest") != null')" = false ]
  run cpca ha status --live
  [ "$status" -eq 0 ]; [[ "$output" == *"answers"* && "$output" == *"role standby"* ]]
  run cpca doctor
  [ "$status" -eq 0 ]
  [ "$(cpca doctor --json 2>/dev/null | jq -r '.summary.fail')" = 0 ]
}

@test "ha: a standby will not take over while the primary is alive" {
  run dc exec -T cp2 ca ha promote --yes
  [ "$status" -eq 3 ]; [[ "$output" == *"seems to be alive"* ]]
  [ "$(dc exec -T cp2 ca ha status --json | jq -r .role)" = standby ]
}

@test "ha: a silent primary is noticed; the standby takes over, fences the old primary and renews" {
  # the lab has no minutes to wait: a stale threshold of 0 counts any silence
  on cp 'printf "HA_STALE_MINUTES=\"0\"\n" >> /etc/ca/ca.conf'
  cpca ha sync --force -q
  run dc exec -T cp2 ca ha check
  [ "$status" -eq 0 ]; [[ "$output" == *"silent"* ]]
  before="$(serial_via_outreach)"
  [ -n "$before" ]

  run dc exec -T cp2 ca ha promote --yes
  [ "$status" -eq 0 ]
  [[ "$output" == *"Promoted to primary at epoch 2"* && "$output" == *"now follow epoch 2"* ]]
  [ "$(on node1 'cat /var/lib/ca-agent/epoch')" = 2 ]; [ "$(on node2 'cat /var/lib/ca-agent/epoch')" = 2 ]
  [ "$(dc exec -T cp2 ca ha status --json | jq -r .role)" = primary ]

  # the old primary is refused by every node, finds out, and from then on changes nothing
  run cpca renew --all
  [ "$status" -ne 0 ]; [[ "$output" == *"fenced"* ]]
  [ "$(cpca ha status --json | jq -r .role)" = fenced ]
  run cpca cert add nope --node node2 --service nginx --type server --san nope.lab
  [ "$status" -eq 3 ]; [[ "$output" == *"was fenced"* ]]

  # the new primary renews with what it received: node keys, CA files, its own sealed passphrase
  run dc exec -T cp2 ca renew --all
  [ "$status" -eq 0 ]; [[ "$output" == *"0 failed"* ]]
  after="$(serial_via_outreach)"
  [ -n "$after" ]; [ "$before" != "$after" ]
  [[ "$(on cp 'curl -s --max-time 5 http://172.30.0.11:8080/')" == "app ok client=CN=web.lab.test"* ]]

  # a route that checks revocation goes on working, and what the old primary revoked stays refused
  [ "$(on cp 'curl -s --max-time 5 http://172.30.0.11:8097/')" = "inst ok" ]
  [[ "$(on node1 'curl -sk --max-time 5 --cert /root/stolen/outreach_inst.lab.test.crt --key /root/stolen/outreach_inst.lab.test.key https://172.30.0.12:9556/')" == *"The SSL certificate error"* ]]
  [ "$(dc exec -T cp2 ca doctor --json 2>/dev/null | jq -r '[.checks[] | select(.id == "node1.crl" or .id == "node2.crl" or .id == "root_crl") | .status] | join(" ")')" = "ok ok ok" ]
}

@test "tui: the dashboard prints as plain text from the control plane" {
  run cpca tui --once
  [ "$status" -eq 0 ]; [[ "$output" == *"Certs"* && "$output" == *"Nodes"* ]]
  run cpca tui
  [ "$status" -eq 3 ]; [[ "$output" == *"needs gum"* || "$output" == *"needs a terminal"* ]]
}
