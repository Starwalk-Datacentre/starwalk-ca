#!/bin/bash
# commands/remove.sh
# ca remove --name <name> [--purge] [--with-routes] [--yes]

set -euo pipefail

SCRIPT_DIR="${CA_HOME:-/opt/ca}"
# shellcheck source=../lib/registry.sh
source "$SCRIPT_DIR/lib/registry.sh"

usage() {
  cat <<USAGE_EOF
Usage:
  ca remove --name <name> [--purge] [--with-routes] [--yes]

Flags:
  --name          Node to remove from the registry
  --purge         Also shred the node's SSH keypair on this machine
  --with-routes   Also remove routes that use this node (otherwise refused)
  --yes, -y       Do not ask for confirmation
USAGE_EOF
  exit 0
}

NAME="" PURGE=false WITH_ROUTES=false YES=false

while [[ $# -gt 0 ]]; do
  case "$1" in
    --name)        NAME="$2"; shift 2 ;;
    --purge)       PURGE=true; shift ;;
    --with-routes) WITH_ROUTES=true; shift ;;
    --yes|-y)      YES=true; shift ;;
    --help|-h)     usage ;;
    *) echo "[✗] Unknown flag: $1"; usage ;;
  esac
done

[[ -z "$NAME" ]] && echo "[✗] --name required" && exit 1

registry_require
registry_lock

if ! registry_has 'any(.nodes[]?; .name == $n)' --arg n "$NAME"; then
  echo "[✗] Node '$NAME' not found"
  exit 1
fi

KEY_PATH="$(registry_query '.nodes[] | select(.name == $n) | .key // ""' --arg n "$NAME")"
mapfile -t ROUTES < <(registry_query \
  '.routes[]? | select(.outreach_node == $n or .app_node == $n) | .name' --arg n "$NAME")

if (( ${#ROUTES[@]} > 0 )) && [[ "$WITH_ROUTES" != true ]]; then
  echo "[✗] Node '$NAME' is used by ${#ROUTES[@]} route(s): ${ROUTES[*]}"
  echo "    Removing it would leave those routes failing on every renewal."
  echo "    Re-run with --with-routes to remove them too."
  exit 1
fi

echo ""
echo "  Node to remove: $NAME"
(( ${#ROUTES[@]} > 0 )) && echo "  Routes to remove: ${ROUTES[*]}"
[[ "$PURGE" == true ]] && echo "  Keypair will be shredded (--purge)"
echo ""
if [[ "$YES" != true ]]; then
  read -rp "  Are you sure? [y/N] " confirm
  [[ "$confirm" != "y" && "$confirm" != "Y" ]] && echo "Aborted." && exit 0
fi

registry_write '
  .nodes  |= map(select(.name != $n))
  | .routes = ((.routes // []) | map(select(.outreach_node != $n and .app_node != $n)))' \
  --arg n "$NAME"

echo "[✓] '$NAME' removed from registry"
(( ${#ROUTES[@]} > 0 )) && echo "[✓] Removed route(s): ${ROUTES[*]}"

if [[ "$PURGE" == true && -n "$KEY_PATH" && -f "$KEY_PATH" ]]; then
  shred -u "$KEY_PATH" "${KEY_PATH}.pub" 2>/dev/null || rm -f "$KEY_PATH" "${KEY_PATH}.pub"
  echo "[✓] Keypair shredded: $KEY_PATH"
fi

echo ""
echo "════════════════════════════════════════════════════════"
echo "  $NAME removed."
echo "  The node itself is untouched — certs and the cert user"
echo "  remain on it until you clean them up there."
echo "════════════════════════════════════════════════════════"
