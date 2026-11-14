#!/bin/bash
# commands/add-cert.sh
# ca add-cert --node <name> --service <svc> --domain <domain>
#             --type <server|client|both>
#             --san <value> [--san <value> ...]
#             [--peer <nodename> ...]
#
# Registers a cert definition under a service on a node.
# The cert is issued and pushed on the next renewal (or: ca renew --domain <domain>)
#
# TYPE meanings:
#   server  — this node is being connected TO. Cert proves its identity to clients.
#   client  — this node initiates connections. Cert is presented to upstreams.
#   both    — node is server and client (common for middle-tier app nodes in a mesh)

set -euo pipefail

SCRIPT_DIR="${CA_HOME:-/opt/ca}"
# shellcheck source=../lib/registry.sh
source "$SCRIPT_DIR/lib/registry.sh"

usage() {
  cat <<EOF
Usage:
  ca add-cert --node <name> --service <svc> --domain <domain> \\
              --type <server|client|both> \\
              --san <value> [--san <value> ...] \\
              [--peer <nodename> ...]

Flags:
  --node      Node name
  --service   Service name on that node
  --domain    Primary name for this cert (used as filename: <domain>.crt)
  --type      server | client | both
  --san       Subject alternative name — IP or hostname (repeatable)
  --peer      Node name that will verify this cert (informational, repeatable)

Examples:
  # Outreach node — server cert (app nodes connect to it)
  ca add-cert --node outreach-01 --service nginx \\
              --domain outreach.internal --type server \\
              --san outreach.internal --san 192.168.1.200 \\
              --peer app-01 --peer app-02

  # Outreach node — client cert (it connects to app nodes)
  ca add-cert --node outreach-01 --service nginx \\
              --domain outreach-client.internal --type client \\
              --san outreach.internal --san 192.168.1.200 \\
              --peer app-01 --peer app-02

  # App node — both (accepts from outreach, connects to backend)
  ca add-cert --node app-01 --service nginx \\
              --domain app-01.internal --type both \\
              --san app-01.internal --san 192.168.1.50 \\
              --peer outreach-01 --peer backend-01
EOF
  exit 0
}

NODE="" SERVICE="" DOMAIN="" TYPE=""
SANS=()
PEERS=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    --node)    NODE="$2";    shift 2 ;;
    --service) SERVICE="$2"; shift 2 ;;
    --domain)  DOMAIN="$2";  shift 2 ;;
    --type)    TYPE="$2";    shift 2 ;;
    --san)     SANS+=("$2"); shift 2 ;;
    --peer)    PEERS+=("$2"); shift 2 ;;
    --help|-h) usage ;;
    *) echo "[✗] Unknown flag: $1"; usage ;;
  esac
done

[[ -z "$NODE"    ]] && echo "[✗] --node required"    && exit 1
[[ -z "$SERVICE" ]] && echo "[✗] --service required" && exit 1
[[ -z "$DOMAIN"  ]] && echo "[✗] --domain required"  && exit 1
[[ -z "$TYPE"    ]] && echo "[✗] --type required (server|client|both)" && exit 1

if [[ ! "$TYPE" =~ ^(server|client|both)$ ]]; then
  echo "[✗] --type must be one of: server, client, both"
  exit 1
fi

if [[ ${#SANS[@]} -eq 0 ]]; then
  echo "[✗] At least one --san required (e.g. --san 192.168.1.50 --san app-01.internal)"
  exit 1
fi

registry_require
registry_lock

if ! registry_has 'any(.nodes[]?; .name == $n)' --arg n "$NODE"; then
  echo "[✗] Node '$NODE' not found"
  exit 1
fi

if ! registry_has 'any(.nodes[]? | select(.name == $n) | .services[]?; .name == $s)' \
       --arg n "$NODE" --arg s "$SERVICE"; then
  echo "[✗] Service '$SERVICE' not found on '$NODE'"
  echo "    Add it: ca add-service --node $NODE --service $SERVICE --reload '<cmd>'"
  exit 1
fi

# A cert domain must be unique across the whole registry
owner="$(registry_query '
  first(.nodes[]? as $node | $node.services[]? as $svc | $svc.certs[]?
        | select(.domain == $d)
        | "\($node.name)\t\($svc.name)") // ""' --arg d "$DOMAIN")"
if [[ -n "$owner" ]]; then
  IFS=$'\t' read -r owner_node owner_svc <<< "$owner"
  echo "[✗] Domain '$DOMAIN' already registered on node '$owner_node' service '$owner_svc'"
  exit 1
fi

SANS_JSON="$(jq -nc '$ARGS.positional' --args "${SANS[@]}")"
PEERS_JSON="$(jq -nc '$ARGS.positional | map(select(. != ""))' --args ${PEERS[@]+"${PEERS[@]}"})"

registry_write '
  (.nodes[] | select(.name == $n) | .services[] | select(.name == $s) | .certs) |=
    ((. // []) + [{domain: $d, type: $t, sans: $sans, peers: $peers}])' \
  --arg n "$NODE" --arg s "$SERVICE" --arg d "$DOMAIN" --arg t "$TYPE" \
  --argjson sans "$SANS_JSON" --argjson peers "$PEERS_JSON"

echo "[✓] Cert registered: $DOMAIN"
echo "    Node:    $NODE"
echo "    Service: $SERVICE"
echo "    Type:    $TYPE"
echo "    SANs:    $(jq -r 'join(", ")' <<< "$SANS_JSON")"
[[ ${#PEERS[@]} -gt 0 ]] && echo "    Peers:   $(jq -r 'join(", ")' <<< "$PEERS_JSON")"
echo ""
echo "[!] Note: 'ca renew' currently issues certificates for routes only."
echo "    This cert is recorded but will not be issued until per-service"
echo "    certificates land (planned for v0.3). For mTLS today use: ca add-route"
