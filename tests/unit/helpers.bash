# tests/unit/helpers.bash — shared setup for unit tests (no network needed)

bats_require_minimum_version 1.5.0

REPO_ROOT="$(cd "$(dirname "${BATS_TEST_FILENAME}")/../.." && pwd)"
# CA_BIN: run the suites against another ca (the Rust build with the test-backend
# feature; commands it does not have yet go to the Bash ca through CA_FALLBACK)
CA="${CA_BIN:-$REPO_ROOT/ca}"
if [[ -n "${CA_BIN:-}" ]]; then export CA_FALLBACK="${CA_FALLBACK:-$REPO_ROOT/ca}"; fi

setup_ca_home() {
  export CA_HOME="$BATS_TEST_TMPDIR/ca"
  mkdir -p "$CA_HOME/config" "$CA_HOME/keys"
  echo '{"schema":2,"nodes":[],"routes":[],"certs":[]}' > "$CA_HOME/config/nodes.json"
  unset REGISTRY REGISTRY_LOCK CA_CONF CA_KNOWN_HOSTS CA_RUN_DIR CA_KEYS_DIR CA_CONFIG_DIR CA_DATA_DIR \
        CA_REGISTRY_LOCK CA_RENEW_LOCK CA_STATE_FILE CA_STATE_LOCK CA_TEMPLATE_DIR CA_CREDSTORE CA_PASS_FD CREDENTIALS_DIRECTORY CA_PRIV_DROPPED \
        _CA_CORE_LOADED _CA_CLI_LOADED _CA_REGISTRY_LOADED _CA_SSH_LOADED _CA_STATE_LOADED _CA_TEMPLATES_LOADED _CA_AGENT_LOADED _CA_NOTIFY_LOADED _CA_REPORT_LOADED _CA_AUDIT_LOADED _CA_RENEW_LOADED _CA_HA_LOADED CA_HA_DIR CA_LOCAL_CONF
}

# seed_nodes <name>... — enrolled-looking nodes on 10.0.0.x, each with nginx
seed_nodes() {
  local i=1 n
  for n in "$@"; do
    jq --arg n "$n" --arg ip "10.0.0.$i" \
      '.nodes += [{name: $n, ip: $ip, ssh_port: 22, cert_user: "cert", key: "/nonexistent",
                   services: [{name: "nginx", template: "nginx"}]}]' \
      "$CA_HOME/config/nodes.json" > "$CA_HOME/config/nodes.json.t"
    mv "$CA_HOME/config/nodes.json.t" "$CA_HOME/config/nodes.json"
    i=$((i + 1))
  done
}

registry() { jq -c "$@" "$CA_HOME/config/nodes.json"; }

# load_libs — source the libraries into the test shell
# Same shell options as the real CLI, so pipefail/nounset bugs show up here
load_libs() {
  set -o pipefail -o nounset
  # shellcheck source=../../lib/core.sh
  source "$REPO_ROOT/lib/core.sh"
  source "$REPO_ROOT/lib/cli.sh"
  source "$REPO_ROOT/lib/registry.sh"
  source "$REPO_ROOT/lib/ssh.sh"
  source "$REPO_ROOT/lib/templates.sh"
  source "$REPO_ROOT/lib/state.sh"
  source "$REPO_ROOT/lib/agent.sh"
  source "$REPO_ROOT/lib/notify.sh"
  source "$REPO_ROOT/lib/report.sh"
  source "$REPO_ROOT/lib/audit.sh"
  source "$REPO_ROOT/lib/ha.sh"
}

state() { jq -c "$@" "$CA_HOME/config/state.json"; }

# ── a throwaway PKI: root + passphrase-encrypted intermediate, and a matching ca.conf ──
# make_pki [root|intermediate] — signing CA to configure (default: intermediate)
make_pki() {
  PKI="$BATS_TEST_TMPDIR/pki"; mkdir -p "$PKI"
  echo 'correct horse battery staple' > "$PKI/pass"
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$PKI/root.key" -out "$PKI/root.crt" \
    -subj "/CN=Test Root" -days 3650 -addext basicConstraints=critical,CA:TRUE -addext keyUsage=keyCertSign >/dev/null 2>&1
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -aes256 -pass "file:$PKI/pass" -out "$PKI/int.key" 2>/dev/null
  openssl req -new -key "$PKI/int.key" -passin "file:$PKI/pass" -subj "/CN=Test Intermediate" -out "$PKI/int.csr" 2>/dev/null
  printf 'basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n' > "$PKI/int.ext"
  openssl x509 -req -in "$PKI/int.csr" -CA "$PKI/root.crt" -CAkey "$PKI/root.key" -set_serial 2 -days 1825 \
    -extfile "$PKI/int.ext" -out "$PKI/int.crt" >/dev/null 2>&1
  {
    printf 'CA_NAME="Test CA"\nCA_CERT="%s"\nCA_CHAIN="%s"\nCA_PASS_FILE="%s"\n' "$PKI/root.crt" "$PKI/root.crt" "$PKI/pass"
    printf 'LOCAL_CERT_DIR="%s"\nREMOTE_CERT_DIR="/etc/certs"\n' "$CA_HOME/issued"
    if [[ "${1:-intermediate}" == intermediate ]]; then
      printf 'CA_INTERMEDIATE_CERT="%s"\nCA_INTERMEDIATE_KEY="%s"\n' "$PKI/int.crt" "$PKI/int.key"
    else
      # the root key the way ca init stores it: passphrase-encrypted PEM inside an openssl-enc wrapper
      openssl pkcs8 -topk8 -in "$PKI/root.key" -v2 aes-256-cbc -passout "file:$PKI/pass" -out "$PKI/root.pem" 2>/dev/null
      openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -in "$PKI/root.pem" -out "$PKI/root_ca_key.enc" -pass "file:$PKI/pass"
      printf 'CA_KEY_ENC="%s"\n' "$PKI/root_ca_key.enc"
    fi
  } > "$CA_HOME/config/ca.conf"
}

# install_test_agent <lib dir> — the agent under test into a relocated node: node/agent
# (Bash), or with CA_AGENT_RUST=<dir> the Rust ca-agent and ca-agent-priv from that directory
# (e.g. target/release): the same tests then check the 2.0 agent against this control plane.
install_test_agent() {
  cp "$REPO_ROOT/node/agent/ca-agent" "$REPO_ROOT/node/agent/ca-agent-priv" "$REPO_ROOT/lib/remote/activate.sh" "$1/"
  if [[ -n "${CA_AGENT_RUST:-}" ]]; then
    cp "$CA_AGENT_RUST/ca-agent" "$CA_AGENT_RUST/ca-agent-priv" "$1/"
  fi
}

# ── fake nodes for engine tests: the real agent behind a fake ssh, and a fake step ──
# setup_fake_nodes <ip>... — one relocated agent root per node ip, ssh/step stubs first in PATH
setup_fake_nodes() {
  FAKE="$BATS_TEST_TMPDIR/fake"; mkdir -p "$FAKE/bin"
  local ip lib
  for ip in "$@"; do
    lib="$FAKE/nodes/$ip/usr/local/lib/ca-agent"
    mkdir -p "$lib/templates/services" "$FAKE/nodes/$ip/etc/ca-agent/services" "$FAKE/nodes/$ip/var/lib/ca-agent" "$FAKE/nodes/$ip/etc/certs"
    install_test_agent "$lib"
    cp "$REPO_ROOT"/templates/services/*.conf "$lib/templates/services/"
    echo 9.9.9 > "$lib/VERSION"
    printf 'cert_dir = /etc/certs\n' > "$FAKE/nodes/$ip/etc/ca-agent/agent.conf"
    # nginx without a real nginx: validate follows a flag file, reload and health always pass
    printf 'validate = test -e %s/nodes/%s/valid\nreload = true\nhealth = true\n' "$FAKE" "$ip" \
      > "$FAKE/nodes/$ip/etc/ca-agent/services/nginx.conf"
    touch "$FAKE/nodes/$ip/valid"
  done
  cat > "$FAKE/bin/ssh" <<'SSH'
#!/bin/bash
# fake ssh: the "node" is the agent run locally under a relocated root
for a in "$@"; do [[ "$a" == "-O" ]] && exit 0; done
target=""; at=0; i=0
for a in "$@"; do i=$((i + 1)); if [[ "$a" == *@* && $at -eq 0 ]]; then target="${a#*@}"; at=$i; fi; done
# like ssh: everything after user@host is the command, joined with spaces
cmd="${*:$((at + 1))}"
if [[ -f "$FAKE/down.$target" ]]; then echo "ssh: connect to host $target port 22: Connection refused" >&2; exit 255; fi
# a compromised node: $FAKE/hostile.<ip> is a script that answers instead of the agent
if [[ -f "$FAKE/hostile.$target" ]]; then exec bash "$FAKE/hostile.$target"; fi
if [[ -f "$FAKE/flaky.$target" ]]; then
  n="$(cat "$FAKE/flaky.$target")"
  if (( n > 0 )); then echo $((n - 1)) > "$FAKE/flaky.$target"; echo "ssh: connection reset by peer" >&2; exit 255; fi
fi
# a legacy (pre-agent) node: a plain shell login, run here
if [[ -f "$FAKE/legacy.$target" ]]; then exec bash -c "$cmd"; fi
if [[ "$target" == standby.test ]]; then
  # the standby: with the HA key the command is replaced by `ca ha recv` (sshd's forced command),
  # with any other key it is a plain root login (the bootstrap). It runs the same ca as the
  # primary (CA_BIN, when set) — not always the Bash one — so phase 5 is exercised end to end.
  key=""; prev=""; for a in "$@"; do [[ "$prev" == -i ]] && key="$a"; prev="$a"; done
  echo "standby ${key##*/} $cmd" | cut -c1-200 >> "$FAKE/ha.calls"
  export CA_HOME="$STB" CA_HA_AUTHKEYS="$STB_AUTHKEYS"
  unset REGISTRY CA_CONF CA_KNOWN_HOSTS CA_RUN_DIR CA_KEYS_DIR CA_CONFIG_DIR CA_DATA_DIR CA_REGISTRY_LOCK CA_RENEW_LOCK \
        CA_STATE_FILE CA_STATE_LOCK CA_TEMPLATE_DIR CA_CREDSTORE CA_HA_DIR CA_LOCAL_CONF REGISTRY_LOCK
  if [[ "${key##*/}" == ha_ed25519 ]]; then
    SSH_ORIGINAL_COMMAND="$cmd" exec "${CA_BIN:-$REPO_ROOT/ca}" ha recv
  fi
  PATH="$FAKE/stbbin:$PATH" exec bash -c "$cmd"
fi
echo "$target $cmd" >> "$FAKE/calls"
unset SSH_CONNECTION SSH_ORIGINAL_COMMAND
export CA_AGENT_TEST_ROOT="$FAKE/nodes/$target"
if [[ -f "$FAKE/skew.$target" ]]; then
  # a node whose clock is off by N seconds
  skew="$(cat "$FAKE/skew.$target")"
  "$FAKE/nodes/$target/usr/local/lib/ca-agent/ca-agent" "$cmd" \
    | awk -F'|' -v s="$skew" 'BEGIN{OFS="|"} ($1 == "AGENT" && $2 == "time") || $1 == "TIME" { $NF = $NF + s } { print }'
  exit "${PIPESTATUS[0]}"
fi
exec "$FAKE/nodes/$target/usr/local/lib/ca-agent/ca-agent" "$cmd"
SSH
  cat > "$FAKE/bin/scp" <<'SCP'
#!/bin/bash
# fake scp: the last two arguments are <file> and <user@host:path>; the path is local
src="${*: -2:1}" dst="${*: -1}"
target="${dst%%:*}"; target="${target#*@}"
if [[ -f "$FAKE/down.$target" ]]; then echo "ssh: connect to host $target port 22: Connection refused" >&2; exit 255; fi
cp -- "$src" "${dst#*:}"
SCP
  cat > "$FAKE/bin/step" <<'STEP'
#!/bin/bash
# fake step: `certificate sign <csr> <cert> <key> [--bundle] ...` and, for legacy nodes,
# `certificate create <cn> <cert> <key> --ca <c> --ca-key <k> [--san ...] [--bundle] ...` (EC P-256)
if [[ "$1 $2" == "certificate create" ]]; then
  cn="$3" cert="$4" key="$5"; shift 5; ca="" cakey="" bundle=false
  while (( $# )); do
    case "$1" in --ca) ca="$2"; shift ;; --ca-key) cakey="$2"; shift ;; --bundle) bundle=true ;;
                 --san|--template|--not-after|--kty|--curve|--size) shift ;; esac; shift
  done
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$key" 2>/dev/null || exit 1
  openssl req -new -key "$key" -subj "/CN=$cn" 2>/dev/null \
    | openssl x509 -req -CA "$ca" -CAkey "$cakey" -set_serial "$RANDOM$RANDOM" -days 7 -out "$cert" 2>/dev/null || exit 1
  if [[ "$bundle" == true ]]; then cat "$ca" >> "$cert"; fi
  exit 0
fi
[[ "$1 $2" == "certificate sign" ]] || { echo "fake step: unsupported: $*" >&2; exit 2; }
csr="$3" cert="$4" key="$5"; shift 5; bundle=false
while (( $# )); do case "$1" in --bundle) bundle=true ;; --template|--not-after) shift ;; esac; shift; done
openssl x509 -req -in "$csr" -CA "$cert" -CAkey "$key" -set_serial "$RANDOM$RANDOM" -days 7 2>/dev/null || exit 1
[[ "$bundle" == true ]] && cat "$cert"
exit 0
STEP
  chmod +x "$FAKE/bin/ssh" "$FAKE/bin/scp" "$FAKE/bin/step"
  mkdir -p "$FAKE/stbbin"
  printf '#!/bin/bash\nexec "%s" "$@"\n' "${CA_BIN:-$REPO_ROOT/ca}" > "$FAKE/stbbin/ca"; chmod +x "$FAKE/stbbin/ca"
  export FAKE PATH="$FAKE/bin:$PATH" CA_RETRY_DELAY=0 CA_SKIP_TCP_PROBE=1
  # the Rust ca (test build) calls the fake ssh the way lib/ssh.sh calls ssh
  export CA_SSH_TEST_BACKEND="$FAKE/bin/ssh"
}

# legacy_nodes <ip>... — these fake nodes are pre-agent: ssh runs the command here, scp copies here
legacy_nodes() {
  local ip
  for ip in "$@"; do touch "$FAKE/legacy.$ip"; done
}

# agent_nodes — mark every registry node as an agent node
agent_nodes() {
  jq '.nodes |= map(. + {agent: "9.9.9"})' "$CA_HOME/config/nodes.json" > "$CA_HOME/config/nodes.json.t"
  mv "$CA_HOME/config/nodes.json.t" "$CA_HOME/config/nodes.json"
}

# setup_fake_curl — a curl that records what it was asked to send, and always succeeds
# (touch $FAKE/curl.fail to make it fail). $FAKE/curl.log: one line per call:
#   <argv>|<url from -K file>|<body>
setup_fake_curl() {
  mkdir -p "$FAKE/bin"
  cat > "$FAKE/bin/curl" <<'CURL'
#!/bin/bash
args="$*"; url=""
while (( $# )); do
  if [[ "$1" == -K ]]; then url="$(sed -n 's/^url = "\(.*\)"$/\1/p' "$2")"; shift; fi
  shift
done
body="$(cat)"
printf '%s|%s|%s\n' "$args" "$url" "$(tr '\n' ' ' <<< "$body")" >> "$FAKE/curl.log"
[[ ! -e "$FAKE/curl.fail" ]]
CURL
  chmod +x "$FAKE/bin/curl"
  export CA_HTTP_TEST_BACKEND="$FAKE/bin/curl"
}

# notified — number of calls the fake curl recorded (optionally only those containing a word)
notified() {
  [[ -f "$FAKE/curl.log" ]] || { echo 0; return 0; }
  { grep -c -- "${1:-.}" "$FAKE/curl.log" || true; } | head -1
}

# setup_ha — a second control plane (the standby, in its own CA_HOME) reachable as standby.test through
# the fake ssh; ssh-keyscan answers with a fixed host key. Call after setup_fake_nodes.
setup_ha() {
  export STB="$BATS_TEST_TMPDIR/stb" STB_AUTHKEYS="$BATS_TEST_TMPDIR/stb_authorized_keys" REPO_ROOT
  export CA_HA_AUTHKEYS="$STB_AUTHKEYS"
  mkdir -p "$STB"
  ssh-keygen -q -t ed25519 -N "" -f "$FAKE/hostkey"
  printf '#!/bin/bash\necho "standby.test $(cut -d" " -f1,2 "%s/hostkey.pub")"\n' "$FAKE" > "$FAKE/bin/ssh-keyscan"
  chmod +x "$FAKE/bin/ssh-keyscan"
  : > "$BATS_TEST_TMPDIR/bootstrap_key"
}

# stb <ca args...> — the standby's ca
stb() { CA_HOME="$STB" CA_HA_AUTHKEYS="$STB_AUTHKEYS" "$CA" "$@"; }
# enroll_standby [extra args] — the usual enrollment
enroll_standby() {
  "$CA" ha standby add --host standby.test --identity "$BATS_TEST_TMPDIR/bootstrap_key" --primary-addr 10.9.9.9 --yes "$@"
}

# ── the TUI: a scripted gum, and a ca that records what the forms would run ──
# setup_fake_gum — gum answers from $GUM_DIR/script, one line per question, in order:
#   choose:<text>   the first item containing <text>     choose:esc / choose:timeout
#   many:<a,b>      items for `choose --no-limit`        input:<text>   confirm:yes|no
# Every question is logged to $GUM_DIR/log; `gum pager` appends its stdin to $GUM_DIR/pager.
# An exhausted script answers escape, so a screen that asks more than expected ends the TUI.
setup_fake_gum() {
  export GUM_DIR="$BATS_TEST_TMPDIR/gum" CA_TUI_NOTTY=1
  mkdir -p "$GUM_DIR/bin"; : > "$GUM_DIR/script"; : > "$GUM_DIR/log"; : > "$GUM_DIR/pager"
  cat > "$GUM_DIR/bin/gum" <<'GUM'
#!/bin/bash
d="$GUM_DIR"; sub="$1"; shift
next() {
  [[ -s "$d/script" ]] || { echo "EXHAUSTED $sub" >> "$d/log"; return 1; }
  line="$(head -n1 "$d/script")"; tail -n +2 "$d/script" > "$d/script.t"; mv "$d/script.t" "$d/script"
}
case "$sub" in
  choose)
    header="" many=false items=()
    while (( $# )); do case "$1" in --header) header="$2"; shift 2 ;; --height|--timeout) shift 2 ;; --no-limit) many=true; shift ;; *) items+=("$1"); shift ;; esac; done
    printf 'choose|%s|%s\n' "$header" "$(IFS=';'; echo "${items[*]}")" >> "$d/log"
    next || exit 130
    case "$line" in choose:esc) exit 130 ;; choose:timeout) exit 124 ;; esac
    want="${line#*:}"
    if [[ "$many" == true ]]; then
      [[ "$line" == many:* ]] || { echo "EXPECTED many, got: $line" >> "$d/log"; exit 97; }
      IFS=, read -ra wants <<< "$want"
    else
      [[ "$line" == choose:* ]] || { echo "EXPECTED choose, got: $line ($header)" >> "$d/log"; exit 97; }
      wants=("$want")
    fi
    for w in "${wants[@]}"; do
      found=""
      for i in "${items[@]}"; do [[ "$i" == *"$w"* ]] && { found="$i"; break; }; done
      [[ -n "$found" ]] || { echo "NO ITEM '$w' in: ${items[*]} ($header)" >> "$d/log"; exit 97; }
      printf '%s\n' "$found"
    done ;;
  input)
    prompt=""; while (( $# )); do case "$1" in --prompt) prompt="$2"; shift 2 ;; --value|--placeholder|--width) shift 2 ;; *) shift ;; esac; done
    printf 'input|%s\n' "$prompt" >> "$d/log"
    next || exit 130
    [[ "$line" == input:* ]] || { echo "EXPECTED input, got: $line ($prompt)" >> "$d/log"; exit 97; }
    [[ "$line" != input:esc ]] || exit 130
    printf '%s\n' "${line#*:}" ;;
  confirm)
    printf 'confirm|%s\n' "$1" >> "$d/log"
    next || exit 130
    [[ "$line" == confirm:* ]] || { echo "EXPECTED confirm, got: $line ($1)" >> "$d/log"; exit 97; }
    [[ "$line" == confirm:yes ]] ;;
  pager) cat >> "$d/pager" ;;
  *) echo "fake gum: unsupported: $sub" >> "$d/log"; exit 98 ;;
esac
GUM
  chmod +x "$GUM_DIR/bin/gum"
  export PATH="$GUM_DIR/bin:$PATH"
}
gum_script() { printf '%s\n' "$@" >> "$GUM_DIR/script"; }
gum_left() { cat "$GUM_DIR/script"; }

# use_ca_recorder — the TUI's ca: reads (--json) go to the real ca, everything else is only
# recorded in $CA_CALLS (with the content of any --pass-file, which is gone by the time the TUI ends)
use_ca_recorder() {
  CA_CALLS="$BATS_TEST_TMPDIR/ca.calls"; : > "$CA_CALLS"
  cat > "$BATS_TEST_TMPDIR/ca-rec" <<REC
#!/bin/bash
for a in "\$@"; do [[ "\$a" == --json ]] && exec "$CA" "\$@"; done
printf '%s\n' "\$*" >> "$CA_CALLS"
prev=""; for a in "\$@"; do [[ "\$prev" == --pass-file ]] && printf 'passfile: %s\n' "\$(cat "\$a")" >> "$CA_CALLS"; prev="\$a"; done
exit 0
REC
  chmod +x "$BATS_TEST_TMPDIR/ca-rec"
  export CA_TUI_CA="$BATS_TEST_TMPDIR/ca-rec"
}
