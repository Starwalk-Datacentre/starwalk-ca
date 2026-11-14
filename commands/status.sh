#!/bin/bash
# commands/status.sh — ca status [--node <name>] [--route <name>]
#
# Probes each node once (even if several routes use it): reachability,
# registered service state, and expiry of every cert in REMOTE_CERT_DIR.
# Routes are then checked against what their nodes actually hold.

cmd_status() {
  local NODE ROUTE
  cli_begin "status" "Live cert expiry and service health, per node and per route." "json"
  cli_opt --node  name NODE  "Only this node"
  cli_opt --route name ROUTE "Only this route (and its two nodes)"
  cli_example "ca status"
  cli_example "ca status --json | jq '.nodes[] | select(.reachable | not) | .name'"
  cli_parse "$@"

  registry_require
  REMOTE_CERT_DIR="/etc/certs"
  [[ -f "$CA_CONF" ]] && core_load_config

  local nodes=() routes=()
  if [[ -n "$ROUTE" ]]; then
    route_exists "$ROUTE" || die "Route '$ROUTE' not found"
    mapfile -t routes < <(registry_query '.routes[] | select(.name == $r)' -c --arg r "$ROUTE")
    mapfile -t nodes  < <(jq -r '.outreach_node, .app_node' <<< "${routes[0]}" | sort -u)
  elif [[ -n "$NODE" ]]; then
    node_exists "$NODE" || die "Node '$NODE' not found"
    nodes=("$NODE")
    mapfile -t routes < <(registry_query '.routes[]? | select(.outreach_node == $n or .app_node == $n)' -c --arg n "$NODE")
  else
    mapfile -t nodes  < <(registry_query '.nodes[]?.name')
    mapfile -t routes < <(registry_query '.routes[]?' -c)
  fi

  # Probe every node once → one JSON object per node
  local n results=()
  for n in "${nodes[@]}"; do results+=("$(_status_probe "$n")"); done
  local nodes_json routes_json
  nodes_json="$(printf '%s\n' "${results[@]}" | jq -sc '.')"
  routes_json="$(printf '%s\n' "${routes[@]}" | jq -sc --argjson nodes "$nodes_json" '
    map(. as $r
      | ($nodes | map({key: .name, value: .}) | from_entries) as $by
      | def cert($node; $c): ($by[$node].certs // [] | map(select(.name == $c)) | first)
            // {name: $c, missing: true};
      {name, domain, outreach_node, app_node, last_renewed,
       certs: [cert($r.outreach_node; $r.outreach_cert) + {node: $r.outreach_node, role: "outreach"},
               cert($r.app_node; $r.app_cert_name)      + {node: $r.app_node,      role: "app"}]})
    | map(select(.name != null))')"

  if [[ "$CA_JSON" == true ]]; then
    json_out '{generated: $t, nodes: $n, routes: $r}' --arg t "$(now_utc)" --argjson n "$nodes_json" --argjson r "$routes_json"
    return 0
  fi

  say ""
  say "══════════════════════════════════════════════════════════════════"
  say "  CA Status — $(date -u '+%Y-%m-%d %H:%M UTC')"
  say "══════════════════════════════════════════════════════════════════"

  if [[ "$routes_json" != "[]" ]]; then
    say ""
    say "  ROUTES"
    jq -r '.[] | "", "  \(.name)  →  \(.domain)    renewed: \(.last_renewed // "never")",
      (.certs[] | "    \(.role | (. + "        ")[0:9]) \(.node | (. + "                  ")[0:18]) \(.name | (. + "                                  ")[0:34]) " +
        (if .missing then "✗ MISSING"
         elif .hours_left < 0 then "✗ EXPIRED"
         elif .hours_left < 4 then "⚠ CRITICAL \(.hours_left)h"
         elif .hours_left < 12 then "⚠ \(.hours_left)h left"
         else "✓ \(.hours_left)h left" end))' <<< "$routes_json"
  fi

  say ""
  say "  NODES"
  jq -r '.[] | "",
    "  ┌─ \(.name)  [\(.ip)]  distro:\(.distro)",
    (if .reachable | not then "  │  ✗ UNREACHABLE on port \(.port)"
     elif .ssh_ok | not then "  │  ✗ SSH failed: \(.error)"
     else
       (.services[] | "  │  " + (if .state == "active" then "✓ " else "✗ " end) + .name + (if .state == "active" then "" else " (\(.state))" end)),
       (if (.certs | length) == 0 then "  │  no certs found" else
         (.certs[] | "  │  \(.name | (. + "                                             ")[0:45]) " +
           (if .hours_left < 0 then "✗ EXPIRED"
            elif .hours_left < 4 then "⚠ CRITICAL \(.hours_left)h"
            elif .hours_left < 12 then "⚠ \(.hours_left)h left"
            else "✓ \(.hours_left)h left" end)) end)
     end),
    "  └──"' <<< "$nodes_json"
  say ""
}

# _status_probe <node> — prints one JSON object describing the node
_status_probe() {
  local name="$1" j ip port distro services=() out rc
  j="$(node_json "$name")"
  IFS=$'\t' read -r ip port distro < <(jq -r '[.ip, (.ssh_port // 22 | tostring), (.distro_family // "-")] | @tsv' <<< "$j")
  mapfile -t services < <(jq -r '.services[]?.name' <<< "$j")

  local base
  base="$(jq -nc --arg n "$name" --arg ip "$ip" --argjson p "$port" --arg d "$distro" '{name: $n, ip: $ip, port: $p, distro: $d}')"

  if ! tcp_probe "$ip" "$port" 3; then
    jq -c '. + {reachable: false, ssh_ok: false, services: [], certs: []}' <<< "$base"
    return 0
  fi

  set +e
  out="$(node_ssh "$name" "bash -s -- $(ssh_q "$REMOTE_CERT_DIR" ${services[@]+"${services[@]}"})" \
          < "$CA_CODE_DIR/lib/remote/status.sh" 2>&1)"
  rc=$?
  set -e
  if (( rc != 0 )) || ! grep -q '^END$' <<< "$out"; then
    jq -c --arg e "$(grep -v '^[[:space:]]*$' <<< "$out" | tail -1)" '. + {reachable: true, ssh_ok: false, error: $e, services: [], certs: []}' <<< "$base"
    return 0
  fi

  jq -Rn --argjson base "$base" '
    [inputs | split("|")] as $lines
    | $base + {reachable: true, ssh_ok: true,
        services: [$lines[] | select(.[0] == "SVC")  | {name: .[1], state: .[2]}],
        certs:    [$lines[] | select(.[0] == "CERT") | {name: .[1], hours_left: (.[2] | tonumber), not_after: .[3]}]}' <<< "$out"
}
