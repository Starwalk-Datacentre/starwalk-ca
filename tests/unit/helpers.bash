# tests/unit/helpers.bash — shared setup for unit tests (no network needed)

bats_require_minimum_version 1.5.0

REPO_ROOT="$(cd "$(dirname "${BATS_TEST_FILENAME}")/../.." && pwd)"
CA="$REPO_ROOT/ca"

setup_ca_home() {
  export CA_HOME="$BATS_TEST_TMPDIR/ca"
  mkdir -p "$CA_HOME/config" "$CA_HOME/keys"
  echo '{"schema":2,"nodes":[],"routes":[],"certs":[]}' > "$CA_HOME/config/nodes.json"
  unset REGISTRY REGISTRY_LOCK CA_CONF CA_KNOWN_HOSTS CA_RUN_DIR CA_KEYS_DIR CA_CONFIG_DIR CA_DATA_DIR \
        CA_REGISTRY_LOCK CA_RENEW_LOCK CA_STATE_FILE CA_STATE_LOCK CA_TEMPLATE_DIR CA_CREDSTORE CA_PASS_FD CREDENTIALS_DIRECTORY CA_PRIV_DROPPED \
        _CA_CORE_LOADED _CA_CLI_LOADED _CA_REGISTRY_LOADED _CA_SSH_LOADED _CA_STATE_LOADED _CA_TEMPLATES_LOADED _CA_AGENT_LOADED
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
}

state() { jq -c "$@" "$CA_HOME/config/state.json"; }
