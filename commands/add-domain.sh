#!/bin/bash
# commands/add-domain.sh

set -euo pipefail

SCRIPT_DIR="${CA_HOME:-/opt/ca}"
# shellcheck source=../lib/registry.sh
source "$SCRIPT_DIR/lib/registry.sh"

usage() {
  cat <<EOF
Usage:
  ca add-domain --node <name> --service <service> --domain <domain>

Flags:
  --node      Node name
  --service   Service name the domain belongs to
  --domain    Domain to add (e.g. grafana.skillhivelabs.com)

Example:
  ca add-domain --node grafana-01 --service nginx --domain grafana.skillhivelabs.com
  ca add-domain --node grafana-01 --service nginx --domain monitoring.skillhivelabs.com
EOF
  exit 0
}

NODE="" SERVICE="" DOMAIN=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --node)    NODE="$2";    shift 2 ;;
    --service) SERVICE="$2"; shift 2 ;;
    --domain)  DOMAIN="$2";  shift 2 ;;
    --help|-h) usage ;;
    *) echo "[✗] Unknown flag: $1"; usage ;;
  esac
done

[[ -z "$NODE"    ]] && echo "[✗] --node required"    && exit 1
[[ -z "$SERVICE" ]] && echo "[✗] --service required" && exit 1
[[ -z "$DOMAIN"  ]] && echo "[✗] --domain required"  && exit 1

registry_require
registry_lock

if ! registry_has 'any(.nodes[]?; .name == $n)' --arg n "$NODE"; then
  echo "[✗] Node '$NODE' not found"
  exit 1
fi

if ! registry_has 'any(.nodes[]? | select(.name == $n) | .services[]?; .name == $s)' \
       --arg n "$NODE" --arg s "$SERVICE"; then
  echo "[✗] Service '$SERVICE' not found on '$NODE'"
  echo "    Add it first with: ca add-service --node $NODE --service $SERVICE --reload '<cmd>'"
  exit 1
fi

# A domain should only live on one service on one node
owner="$(registry_query '
  first(.nodes[]? as $node | $node.services[]? as $svc
        | select(($svc.domains // []) | index($d))
        | "\($node.name)\t\($svc.name)") // ""' --arg d "$DOMAIN")"
if [[ -n "$owner" ]]; then
  IFS=$'\t' read -r owner_node owner_svc <<< "$owner"
  echo "[✗] Domain '$DOMAIN' already registered on node '$owner_node' service '$owner_svc'"
  exit 1
fi

registry_write '
  (.nodes[] | select(.name == $n) | .services[] | select(.name == $s) | .domains) |=
    ((. // []) + [$d])' \
  --arg n "$NODE" --arg s "$SERVICE" --arg d "$DOMAIN"

echo "[✓] Domain '$DOMAIN' added to $NODE → $SERVICE"
echo ""
echo "[!] Note: 'ca renew' currently issues certificates for routes only."
echo "    This domain is recorded but will not be issued until per-service"
echo "    certificates land (planned for v0.3). For mTLS today use: ca add-route"
