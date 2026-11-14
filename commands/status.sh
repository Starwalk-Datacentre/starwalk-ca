#!/bin/bash
# commands/status.sh
# ca status [--node <name>] [--route <name>]

set -euo pipefail

SCRIPT_DIR="${CA_HOME:-/opt/ca}"
REGISTRY="$SCRIPT_DIR/config/nodes.json"

usage() {
  cat <<EOF
Usage:
  ca status                   Full status — all nodes and routes
  ca status --node <name>     Status for one node
  ca status --route <name>    Status for one route (both nodes)
EOF
  exit 0
}

NODE="" ROUTE=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --node)    NODE="$2";  shift 2 ;;
    --route)   ROUTE="$2"; shift 2 ;;
    --help|-h) usage ;;
    *) echo "[✗] Unknown flag: $1"; usage ;;
  esac
done

[[ ! -f "$REGISTRY" ]] && echo "No registry found." && exit 0

check_node() {
  local node_json="$1"

  local name ip port cert_user node_key distro renewed
  name=$(echo "$node_json"      | python3 -c "import sys,json; print(json.load(sys.stdin)['name'])")
  ip=$(echo "$node_json"        | python3 -c "import sys,json; print(json.load(sys.stdin)['ip'])")
  port=$(echo "$node_json"      | python3 -c "import sys,json; print(json.load(sys.stdin).get('ssh_port',22))")
  cert_user=$(echo "$node_json" | python3 -c "import sys,json; print(json.load(sys.stdin)['cert_user'])")
  node_key=$(echo "$node_json"  | python3 -c "import sys,json; print(json.load(sys.stdin)['key'])")
  distro=$(echo "$node_json"    | python3 -c "import sys,json; print(json.load(sys.stdin).get('distro_family','—'))")
  renewed=$(echo "$node_json"   | python3 -c "import sys,json; print(json.load(sys.stdin).get('last_renewed') or 'never')")

  echo ""
  echo "  ┌─ $name  [$ip]  distro:$distro"
  echo "  │  last renewed: $renewed"

  if ! nc -z -w3 "$ip" "$port" 2>/dev/null; then
    echo "  │  [✗] UNREACHABLE on port $port"
    echo "  └──"
    return
  fi

  remote_out=$(ssh \
    -i "$node_key" \
    -o StrictHostKeyChecking=no \
    -o UserKnownHostsFile=/dev/null \
    -o ConnectTimeout=8 \
    -o BatchMode=yes \
    -p "$port" \
    "${cert_user}@${ip}" \
    'bash -s' << 'REMOTE' 2>/dev/null
# Check nginx
nginx_st=$(systemctl is-active nginx 2>/dev/null || echo "inactive")
echo "SVC:nginx:$nginx_st"

# Check all certs
for crt in /etc/certs/*.crt; do
  [[ "$crt" == *"root_ca"* ]] && continue
  [[ ! -f "$crt" ]] && continue
  expiry=$(openssl x509 -enddate -noout -in "$crt" 2>/dev/null | cut -d= -f2)
  exp_epoch=$(date -d "$expiry" +%s 2>/dev/null || echo 0)
  now_epoch=$(date +%s)
  diff_hours=$(( (exp_epoch - now_epoch) / 3600 ))
  echo "CERT:$(basename $crt .crt):$diff_hours:$expiry"
done
REMOTE
  ) || {
    echo "  │  [✗] SSH failed"
    echo "  └──"
    return
  }

  # Service status
  while IFS= read -r line; do
    [[ "$line" != SVC:* ]] && continue
    IFS=: read -r _ unit st <<< "$line"
    [[ "$st" == "active" ]] && echo "  │  ✓ $unit" || echo "  │  ✗ $unit ($st)"
  done <<< "$remote_out"

  echo "  │"

  cert_found=false
  while IFS= read -r line; do
    [[ "$line" != CERT:* ]] && continue
    cert_found=true
    IFS=: read -r _ cname hours _ <<< "$line"
    if (( hours < 0 )); then
      tag="✗ EXPIRED"
    elif (( hours < 4 )); then
      tag="⚠ CRITICAL ${hours}h"
    elif (( hours < 12 )); then
      tag="⚠ ${hours}h left"
    else
      tag="✓ ${hours}h left"
    fi
    printf "  │  %-45s %s\n" "$cname" "$tag"
  done <<< "$remote_out"

  $cert_found || echo "  │  no certs found in /etc/certs"
  echo "  └──"
}

check_route() {
  local route_json="$1"

  local rname domain outreach_node app_node app_ip app_port renewed
  rname=$(echo "$route_json"         | python3 -c "import sys,json; print(json.load(sys.stdin)['name'])")
  domain=$(echo "$route_json"        | python3 -c "import sys,json; print(json.load(sys.stdin)['domain'])")
  outreach_node=$(echo "$route_json" | python3 -c "import sys,json; print(json.load(sys.stdin)['outreach_node'])")
  app_node=$(echo "$route_json"      | python3 -c "import sys,json; print(json.load(sys.stdin)['app_node'])")
  app_ip=$(echo "$route_json"        | python3 -c "import sys,json; print(json.load(sys.stdin)['app_ip'])")
  app_port=$(echo "$route_json"      | python3 -c "import sys,json; print(json.load(sys.stdin)['app_port'])")
  app_cert=$(echo "$route_json"      | python3 -c "import sys,json; print(json.load(sys.stdin)['app_cert_name'])")
  outreach_cert=$(echo "$route_json" | python3 -c "import sys,json; print(json.load(sys.stdin)['outreach_cert'])")
  renewed=$(echo "$route_json"       | python3 -c "import sys,json; print(json.load(sys.stdin).get('last_renewed') or 'never')")

  echo ""
  echo "  Route: $rname  →  $domain"
  echo "  Renewed: $renewed"

  local outreach_json app_json

  outreach_json=$(python3 - "$REGISTRY" "$outreach_node" << 'PYEOF'
import json, sys
with open(sys.argv[1]) as f:
    data = json.load(f)
match = next((n for n in data["nodes"] if n["name"] == sys.argv[2]), None)
if match: print(json.dumps(match))
PYEOF
  )

  app_json=$(python3 - "$REGISTRY" "$app_node" << 'PYEOF'
import json, sys
with open(sys.argv[1]) as f:
    data = json.load(f)
match = next((n for n in data["nodes"] if n["name"] == sys.argv[2]), None)
if match: print(json.dumps(match))
PYEOF
  )

  echo ""
  echo "  [outreach: $outreach_node — expects cert: $outreach_cert]"
  check_node "$outreach_json"

  echo ""
  echo "  [app: $app_node ($app_ip:$app_port) — expects cert: $app_cert]"
  check_node "$app_json"
}

echo ""
echo "══════════════════════════════════════════════════════════════════"
echo "  CA Status — $(date -u '+%Y-%m-%d %H:%M UTC')"
echo "══════════════════════════════════════════════════════════════════"

if [[ -n "$ROUTE" ]]; then
  route_json=$(python3 - "$REGISTRY" "$ROUTE" << 'PYEOF'
import json, sys
with open(sys.argv[1]) as f:
    data = json.load(f)
match = next((r for r in data.get("routes",[]) if r["name"] == sys.argv[2]), None)
if not match:
    print(f"[✗] Route '{sys.argv[2]}' not found", file=sys.stderr); sys.exit(1)
print(json.dumps(match))
PYEOF
  )
  check_route "$route_json"

elif [[ -n "$NODE" ]]; then
  node_json=$(python3 - "$REGISTRY" "$NODE" << 'PYEOF'
import json, sys
with open(sys.argv[1]) as f:
    data = json.load(f)
match = next((n for n in data["nodes"] if n["name"] == sys.argv[2]), None)
if not match:
    print(f"[✗] Node '{sys.argv[2]}' not found", file=sys.stderr); sys.exit(1)
print(json.dumps(match))
PYEOF
  )
  check_node "$node_json"

else
  echo ""
  echo "  ROUTES"
  python3 - "$REGISTRY" << 'PYEOF' | while IFS= read -r route_json; do
import json, sys
with open(sys.argv[1]) as f:
    data = json.load(f)
for r in data.get("routes", []):
    print(json.dumps(r))
PYEOF
    check_route "$route_json"
  done

  echo ""
  echo "  NODES (not in any route)"
  python3 - "$REGISTRY" << 'PYEOF' | while IFS= read -r node_json; do
import json, sys
with open(sys.argv[1]) as f:
    data = json.load(f)
route_nodes = set()
for r in data.get("routes", []):
    route_nodes.add(r["outreach_node"])
    route_nodes.add(r["app_node"])
for n in data.get("nodes", []):
    if n["name"] not in route_nodes:
        print(json.dumps(n))
PYEOF
    check_node "$node_json"
  done
fi

echo ""
echo "══════════════════════════════════════════════════════════════════"
echo ""