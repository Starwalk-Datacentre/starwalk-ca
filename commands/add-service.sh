#!/bin/bash
# commands/add-service.sh
# ca add-service --node <name> --service <svc> --reload <cmd>

set -euo pipefail

SCRIPT_DIR="${CA_HOME:-/opt/ca}"
# shellcheck source=../lib/registry.sh
source "$SCRIPT_DIR/lib/registry.sh"

usage() {
  cat <<EOF
Usage:
  ca add-service --node <name> --service <service> --reload <cmd>

Flags:
  --node      Node name (must already be enrolled)
  --service   Service name (e.g. nginx, authentik, grafana)
  --reload    Systemd reload/restart command for this service

Example:
  ca add-service --node grafana-01 --service nginx \\
                 --reload 'sudo /bin/systemctl reload nginx'
  ca add-service --node app-01 --service authentik \\
                 --reload 'sudo /bin/systemctl restart authentik-worker'
EOF
  exit 0
}

NODE="" SERVICE="" RELOAD_CMD=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --node)    NODE="$2";       shift 2 ;;
    --service) SERVICE="$2";    shift 2 ;;
    --reload)  RELOAD_CMD="$2"; shift 2 ;;
    --help|-h) usage ;;
    *) echo "[✗] Unknown flag: $1"; usage ;;
  esac
done

[[ -z "$NODE"       ]] && echo "[✗] --node required"    && exit 1
[[ -z "$SERVICE"    ]] && echo "[✗] --service required" && exit 1
[[ -z "$RELOAD_CMD" ]] && echo "[✗] --reload required"  && exit 1

registry_require
registry_lock   # held until exit: nothing can change between check and write

if ! registry_has 'any(.nodes[]?; .name == $n)' --arg n "$NODE"; then
  echo "[✗] Node '$NODE' not found — enroll it first with: ca add-node"
  exit 1
fi

if registry_has 'any(.nodes[]? | select(.name == $n) | .services[]?; .name == $s)' \
     --arg n "$NODE" --arg s "$SERVICE"; then
  echo "[✗] Service '$SERVICE' already exists on '$NODE'"
  echo "    Add certs to it: ca add-cert --node $NODE --service $SERVICE ..."
  exit 1
fi

registry_write '
  (.nodes[] | select(.name == $n) | .services) |=
    ((. // []) + [{name: $s, reload_cmd: $r, certs: []}])' \
  --arg n "$NODE" --arg s "$SERVICE" --arg r "$RELOAD_CMD"

echo "[✓] Service '$SERVICE' added to '$NODE'"
echo ""
echo "    Add a cert to it:"
echo "    ca add-cert --node $NODE --service $SERVICE \\"
echo "                --domain <domain> --type server \\"
echo "                --san <ip-or-hostname> [--san <more>] \\"
echo "                [--peer <nodename>]"
