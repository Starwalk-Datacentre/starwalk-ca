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

  local nodes=() certs
  if [[ -n "$ROUTE" ]]; then
    route_exists "$ROUTE" || die "Route '$ROUTE' not found"
    certs="$(registry_certs 'map(select(.route == $r))' -c --arg r "$ROUTE")"
    mapfile -t nodes < <(jq -r '.[].node' <<< "$certs" | sort -u)
  elif [[ -n "$NODE" ]]; then
    node_exists "$NODE" || die "Node '$NODE' not found"
    nodes=("$NODE")
    certs="$(registry_certs 'map(select(.node == $n))' -c --arg n "$NODE")"
  else
    mapfile -t nodes < <(registry_query '.nodes[]?.name')
    certs="$(registry_certs '.' -c)"
  fi

  # Probe every node once → one JSON object per node
  local n results=()
  for n in ${nodes[@]+"${nodes[@]}"}; do results+=("$(_status_probe "$n")"); done
  local nodes_json certs_json routes_json
  nodes_json="$(printf '%s\n' ${results[@]+"${results[@]}"} | jq -sc '.')"
  # each registry cert joined with what its node actually holds and with state.json
  certs_json="$(jq -c --argjson nodes "$nodes_json" --argjson st "$(state_query '.certs' -c)" '
    ($nodes | map({key: .name, value: .}) | from_entries) as $by
    | map(. as $c | ($by[$c.node] // null) as $nd
      | {id, node, service, type, route, role, enabled, profile,
         last_success: ($st[$c.id].last_success // null), last_error: ($st[$c.id].last_error // null)}
        + (if $nd == null then {live: false, probed: false}
           elif ($nd.ssh_ok | not) then {live: false}
           else (($nd.certs | map(select(.name == $c.id)) | first) // null) as $live
             | if $live == null then {live: true, missing: true}
               else {live: true, missing: false, hours_left: $live.hours_left, not_after: $live.not_after} end
           end))' <<< "$certs")"
  routes_json="$(registry_query '[.routes[]? | select($r == "" or .name == $r)]' -c --arg r "$ROUTE" \
    | jq -c --argjson certs "$certs_json" --arg n "$NODE" '
      map(. as $r | {name, domain, outreach_node, app_node,
                     certs: [$certs[] | select(.route == $r.name)]}
          | .last_renewed = ([.certs[].last_success] | if any(. == null) or length == 0 then null else min end)
          | select($n == "" or .outreach_node == $n or .app_node == $n))')"

  if [[ "$CA_JSON" == true ]]; then
    json_out '{generated: $t, nodes: $n, certs: $c, routes: $r}' --arg t "$(now_utc)" \
      --argjson n "$nodes_json" --argjson c "$certs_json" --argjson r "$routes_json"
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
      (.certs[] | "    \(.role | (. + "        ")[0:9]) \(.node | (. + "                  ")[0:18]) \(.id | (. + "                                  ")[0:34]) " +
        (if .probed == false then "- not probed"
         elif .live | not then "? node not reachable"
         elif .missing then "✗ MISSING"
         elif .hours_left < 0 then "✗ EXPIRED"
         elif .hours_left < 4 then "⚠ CRITICAL \(.hours_left)h"
         elif .hours_left < 12 then "⚠ \(.hours_left)h left"
         else "✓ \(.hours_left)h left" end))' <<< "$routes_json"
  fi

  local standalone
  standalone="$(jq -c 'map(select(.route == null))' <<< "$certs_json")"
  if [[ "$standalone" != "[]" ]]; then
    say ""
    say "  CERTS"
    jq -r '.[] | "    \(.id | (. + "                              ")[0:30]) \("\(.node)/\(.service)" | (. + "                        ")[0:24]) " +
      (if .enabled == false then "- disabled"
       elif .live | not then "? node not reachable"
       elif .missing then "✗ MISSING" + (if .last_error then "  (\(.last_error))" else "" end)
       elif .hours_left < 0 then "✗ EXPIRED"
       elif .hours_left < 12 then "⚠ \(.hours_left)h left"
       else "✓ \(.hours_left)h left" end)' <<< "$standalone"
  fi

  say ""
  say "  NODES"
  jq -r '.[] | "",
    "  ┌─ \(.name)  [\(.ip)]  distro:\(.distro)  agent:\(.agent // "legacy — run: ca node upgrade \(.name)")",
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
  base="$(jq -nc --arg n "$name" --arg ip "$ip" --argjson p "$port" --arg d "$distro" --arg a "$(jq -r '.agent // ""' <<< "$j")" \
    '{name: $n, ip: $ip, port: $p, distro: $d, agent: (if $a == "" then null else $a end)}')"

  if ! tcp_probe "$ip" "$port" 3; then
    jq -c '. + {reachable: false, ssh_ok: false, services: [], certs: []}' <<< "$base"
    return 0
  fi

  set +e
  if jq -e '.agent' <<< "$j" >/dev/null; then
    out="$(agent_call "$name" inventory ${services[@]+"${services[@]}"} 2>&1)"
  else
    out="$(node_ssh "$name" "bash -s -- $(ssh_q "$REMOTE_CERT_DIR" ${services[@]+"${services[@]}"})" \
            < "$CA_CODE_DIR/lib/remote/status.sh" 2>&1)"
  fi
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
