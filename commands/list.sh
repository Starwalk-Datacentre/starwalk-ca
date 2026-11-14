#!/bin/bash
# commands/list.sh
# ca list

set -euo pipefail

SCRIPT_DIR="${CA_HOME:-/opt/ca}"
REGISTRY="$SCRIPT_DIR/config/nodes.json"

[[ ! -f "$REGISTRY" ]] && echo "No registry found." && exit 0

python3 - "$REGISTRY" << 'PYEOF'
import json, sys

with open(sys.argv[1]) as f:
    data = json.load(f)

nodes  = data.get("nodes", [])
routes = data.get("routes", [])

divider = "─" * 80

print()
print(divider)
print(f"  NODES ({len(nodes)})")
print(divider)

if not nodes:
    print("  none enrolled yet")
else:
    for node in nodes:
        name    = node.get("name","—")
        ip      = node.get("ip","—")
        distro  = node.get("distro_family","—")
        status  = node.get("status","—")
        renewed = node.get("last_renewed") or "never"
        svcs    = node.get("services", [])
        svc_names = ", ".join(s["name"] for s in svcs) if svcs else "none"
        print(f"  {name:<18} {ip:<18} {distro:<10} {status:<12} renewed:{renewed}")
        print(f"    services: {svc_names}")

print()
print(divider)
print(f"  ROUTES ({len(routes)})")
print(divider)

if not routes:
    print("  none configured yet")
else:
    for r in routes:
        renewed = r.get("last_renewed") or "never"
        print(f"  {r['name']:<20} {r['domain']}")
        print(f"    outreach : {r['outreach_node']}  →  app: {r['app_node']} ({r['app_ip']}:{r['app_port']})")
        print(f"    certs    : {r['outreach_cert']}.crt  /  {r['app_cert_name']}.crt")
        print(f"    renewed  : {renewed}")
        print()

print(divider)
PYEOF