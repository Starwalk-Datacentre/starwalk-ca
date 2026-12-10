#!/bin/bash
# commands/status.sh — ca status [--live] [--check] [--node <n>] [--route <r>]
#
# Without --live: what the control plane knows (registry + state.json). No
# network, instant, safe to run every few seconds (the TUI does).
# With --live: also asks every node (agent hello + inventory, or the legacy
# status script) and compares what is on the node with what was issued:
#
#   drift types (severity)
#     node_unreachable (critical)  the node did not answer
#     missing          (critical)  issued before, but not on the node
#     expired_on_node  (critical)  the node holds an expired cert
#     serial_mismatch  (warning)   the node holds another cert than the one last issued
#     service_down     (critical)  a registered service is not active
#     clock_skew       (warning > 60s, critical > 300s)
#     fenced           (critical)  the node follows a newer control plane epoch and refuses this one
#     unmanaged_cert   (info)      a cert on the node that is not in the registry
#     agent_outdated   (info)      the agent is not this release's version
#
# --check turns problems into exit code 1 (expired/expiring certs, failing
# renewals, unreachable nodes, warning/critical drift) for scripts and monitoring.

# shellcheck source=lib/renew.sh
source "$CA_CODE_DIR/lib/renew.sh"

cmd_status() {
  local NODE ROUTE LIVE CHECK
  cli_begin "status" "Certs, nodes and (with --live) drift between what was issued and what the nodes hold." "json"
  cli_opt --live  bool LIVE  "Ask the nodes now and report drift (otherwise: stored state only, no network)"
  cli_opt --check bool CHECK "Exit 1 if anything needs attention"
  cli_opt --node  name NODE  "Only this node"
  cli_opt --route name ROUTE "Only this route (and its two nodes)"
  cli_example "ca status"
  cli_example "ca status --live --check || echo 'needs attention'"
  cli_example "ca status --live --json | jq '.drift[] | select(.severity == \"critical\")'"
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

  local classified
  classified="$(renew_classify "$certs")"

  # ── nodes: stored observations, or a live probe ──
  local nodes_json probes=false
  if [[ "$LIVE" == true ]]; then
    nodes_json="$(_status_probe_all "${nodes[@]}")"
    probes=true
  else
    nodes_json="$(_status_nodes_stored "${nodes[@]}")"
  fi

  local drift='[]'
  if [[ "$LIVE" == true ]]; then
    drift="$(_status_drift "$classified" "$nodes_json" "$(registry_certs 'map(.id)' -c)")"
    classified="$(_status_join_live "$classified" "$nodes_json")"
  fi

  local routes_json
  routes_json="$(registry_query '[.routes[]? | select($r == "" or .name == $r)]' -c --arg r "$ROUTE" \
    | jq -c --argjson certs "$classified" --arg n "$NODE" '
      map(. as $r | {name, domain, outreach_node, app_node,
                     certs: [$certs[] | select(.route == $r.name)]}
          | .last_renewed = ([.certs[].last_success] | if any(. == null) or length == 0 then null else min end)
          | select($n == "" or .outreach_node == $n or .app_node == $n))')"

  local summary problems
  summary="$(jq -nc --argjson c "$classified" --argjson n "$nodes_json" --argjson d "$drift" --argjson live "$probes" '
    {live: $live,
     certs: (($c | group_by(.status) | map({(.[0].status): length}) | add // {}) + {total: ($c | length)}),
     nodes: {total: ($n | length),
             reachable: ($n | map(select(.reachable == true and .ssh_ok != false)) | length),
             unreachable: ($n | map(select(.reachable == false or .ssh_ok == false)) | length),
             unknown: ($n | map(select(.reachable == null)) | length)},
     drift: {total: ($d | length), critical: ($d | map(select(.severity == "critical")) | length),
             warning: ($d | map(select(.severity == "warning")) | length)}}')"
  problems="$(jq -nc --argjson c "$classified" --argjson n "$nodes_json" --argjson d "$drift" '
    ([$c[] | select(.status == "expired" or .status == "expiring" or .last_error != null)] | length)
    + ([$n[] | select(.reachable == false or .ssh_ok == false)] | length)
    + ([$d[] | select(.severity != "info" and .type != "node_unreachable")] | length)')"

  if [[ "$CA_JSON" == true ]]; then
    json_out '{generated: $t, live: $live, summary: $s, problems: $p, nodes: $n, certs: $c, routes: $r, drift: $d}' \
      --arg t "$(now_utc)" --argjson live "$probes" --argjson s "$summary" --argjson p "$problems" \
      --argjson n "$nodes_json" --argjson c "$classified" --argjson r "$routes_json" --argjson d "$drift"
  else
    _status_print "$classified" "$nodes_json" "$drift" "$summary" "$probes"
  fi
  if [[ "$CHECK" == true ]] && (( problems > 0 )); then return "$EX_FAIL"; fi
  return 0
}

# ── Stored view ─────────────────────────────────────────────────────────────

# _status_nodes_stored <node>... — nodes from the registry + what state.json last saw
_status_nodes_stored() {
  local n out=()
  for n in "$@"; do
    out+=("$(node_json "$n" | jq -c --argjson st "$(state_query '.nodes // {}' -c)" '
      . as $j | ($st[$j.name] // {}) as $s
      | {name: $j.name, ip: $j.ip, port: ($j.ssh_port // 22), distro: ($j.distro_family // "-"),
         agent: ($j.agent // null),
         reachable: $s.reachable, last_seen: ($s.last_seen // null),
         last_check: ($s.last_check // null), error: ($s.last_error // null),
         clock_skew_s: ($s.clock_skew_s // null), services: [], certs: []}')")
  done
  printf '%s\n' ${out[@]+"${out[@]}"} | jq -sc .
}

# ── Live probe ──────────────────────────────────────────────────────────────

# _status_probe_all <node>... — probe up to 8 nodes at a time; JSON array, registry order
_status_probe_all() {
  local dir n i=0
  dir="$(mktemp -d "$CA_RUN_DIR/status.XXXXXX" 2>/dev/null || mktemp -d)"
  for n in "$@"; do
    ( _status_probe "$n" > "$dir/$i.json" 2>/dev/null ) &
    i=$((i + 1))
    (( i % 8 )) || wait
  done
  wait
  local f results=()
  for (( f = 0; f < i; f++ )); do results+=("$(cat "$dir/$f.json")"); done
  rm -rf "$dir"
  local stored
  stored="$(printf '%s\n' ${results[@]+"${results[@]}"} | jq -sc .)"
  # remember what each node answered (the observations the metrics and the TUI read)
  local row name ok e skew
  while IFS= read -r row; do
    # one value per line: tabs would collapse around empty fields
    { read -r name; read -r ok; read -r e; read -r skew; } \
      < <(jq -r '.name, (.reachable and .ssh_ok), (.error // ""), (.clock_skew_s // "" | tostring)' <<< "$row")
    state_node_seen "$name" "$ok" "$e" "$skew"
  done < <(jq -c '.[]' <<< "$stored")
  printf '%s\n' "$stored"
}

# _status_probe <node> — one JSON object describing the node as it answers now
_status_probe() {
  local name="$1" j ip port distro services=() out rc t0 t1 hello="" base
  j="$(node_json "$name")"
  IFS=$'\t' read -r ip port distro < <(jq -r '[.ip, (.ssh_port // 22 | tostring), (.distro_family // "-")] | @tsv' <<< "$j")
  mapfile -t services < <(jq -r '.services[]?.name' <<< "$j")

  base="$(jq -nc --arg n "$name" --arg ip "$ip" --argjson p "$port" --arg d "$distro" --arg a "$(jq -r '.agent // ""' <<< "$j")" \
    '{name: $n, ip: $ip, port: $p, distro: $d, agent: (if $a == "" then null else $a end)}')"

  if ! tcp_probe "$ip" "$port" 3; then
    jq -c '. + {reachable: false, ssh_ok: false, error: "port not reachable", services: [], certs: []}' <<< "$base"
    return 0
  fi

  t0="$(date +%s)"
  set +e
  if jq -e '.agent' <<< "$j" >/dev/null; then
    hello="$(agent_hello "$name" 2>/dev/null)"
    out="$(agent_call "$name" inventory ${services[@]+"${services[@]}"} 2>&1)"
  else
    out="$(node_ssh "$name" "bash -s -- $(ssh_q "$REMOTE_CERT_DIR" ${services[@]+"${services[@]}"})" \
            < "$CA_CODE_DIR/lib/remote/status.sh" 2>&1)"
  fi
  rc=$?
  set -e
  t1="$(date +%s)"
  if (( rc != 0 )) || ! grep -q '^END$' <<< "$out"; then
    jq -c --arg e "$(grep -v '^[[:space:]]*$' <<< "$out" | tail -1)" '. + {reachable: true, ssh_ok: false, error: $e, services: [], certs: []}' <<< "$base"
    return 0
  fi

  [[ -n "$hello" ]] || hello='{}'
  jq -Rn --argjson base "$base" --argjson hello "$hello" --argjson t0 "$t0" --argjson t1 "$t1" '
    [inputs | split("|")] as $lines
    | ([$lines[] | select(.[0] == "TIME")][0][1] // null | if . == null then null else tonumber end) as $nt
    | $base + {reachable: true, ssh_ok: true, error: null,
        agent_version: ($hello.version // null), epoch: ($hello.epoch | if . == null then null else tonumber end),
        clock_skew_s: (if $nt == null then null else ($nt - (($t0 + $t1) / 2) | round) end),
        services: [$lines[] | select(.[0] == "SVC")  | {name: .[1], state: .[2]}],
        certs:    [$lines[] | select(.[0] == "CERT") | {name: .[1], hours_left: (.[2] | tonumber), not_after: .[3], serial: (.[4] // null)}]}' <<< "$out" 2>/dev/null \
    || jq -c '. + {reachable: true, ssh_ok: false, error: "the node sent an unreadable reply", services: [], certs: []}' <<< "$base"
}

# _status_join_live <classified> <nodes> — each cert gets what its node actually holds
_status_join_live() {
  jq -c --argjson nodes "$2" '
    ($nodes | map({key: .name, value: .}) | from_entries) as $by
    | map(. as $c | ($by[$c.node] // null) as $nd
      | if $nd == null or ($nd.ssh_ok | not) then . + {live: false}
        else (($nd.certs | map(select(.name == $c.id)) | first) // null) as $on
          | if $on == null then . + {live: true, missing: ($c.last_success != null)}
            else . + {live: true, missing: false, node_hours_left: $on.hours_left, node_serial: $on.serial} end
        end)' <<< "$1"
}

# _status_drift <classified> <nodes> <registry-cert-ids> — the drift list
_status_drift() {
  jq -nc --argjson certs "$1" --argjson nodes "$2" --argjson ids "$3" --arg ver "$(agent_release)" '
    def d($type; $sev; $node; $cert; $detail):
      {type: $type, severity: $sev, node: $node, cert: $cert, detail: $detail};
    [ $nodes[] | . as $n |
      if .reachable != true then d("node_unreachable"; "critical"; $n.name; null; $n.error // "no answer")
      elif .ssh_ok != true and (($n.error // "") | test("fenced")) then d("fenced"; "critical"; $n.name; null; "the node follows a newer control plane and refuses this one: \($n.error)")
      elif .ssh_ok != true  then d("node_unreachable"; "critical"; $n.name; null; "ssh/agent failed: \($n.error // "?")")
      else
        ( # certs issued to this node
          $certs[] | select(.node == $n.name and .enabled != false and .last_success != null) | . as $c
          | (($n.certs | map(select(.name == $c.id)) | first) // null) as $on
          | if $on == null then d("missing"; "critical"; $n.name; $c.id; "issued \($c.last_success), not on the node")
            elif $on.hours_left < 0 then d("expired_on_node"; "critical"; $n.name; $c.id; "the node holds a cert that expired \($on.not_after)")
            elif ($c.serial != null and $on.serial != null and $c.serial != $on.serial)
              then d("serial_mismatch"; "warning"; $n.name; $c.id; "node has serial \($on.serial), last issued was \($c.serial)")
            else empty end ),
        ( $n.services[] | select(.state != "active") | d("service_down"; "critical"; $n.name; null; "\(.name) is \(.state)") ),
        ( $n.certs[] | select(.name | IN($ids[]) | not) | d("unmanaged_cert"; "info"; $n.name; .name; "on the node, not in the registry") ),
        ( if $n.clock_skew_s != null and ($n.clock_skew_s | fabs) > 300 then d("clock_skew"; "critical"; $n.name; null; "node clock is \($n.clock_skew_s)s off")
          elif $n.clock_skew_s != null and ($n.clock_skew_s | fabs) > 60 then d("clock_skew"; "warning"; $n.name; null; "node clock is \($n.clock_skew_s)s off")
          else empty end ),
        ( if $n.agent_version != null and $n.agent_version != $ver then d("agent_outdated"; "info"; $n.name; null; "agent \($n.agent_version), release \($ver): ca node upgrade \($n.name)") else empty end )
      end ]'
}

# ── Text output ─────────────────────────────────────────────────────────────

_status_print() {
  local classified="$1" node_rows="$2" drift="$3" summary="$4" live="$5"
  say ""
  say "  CA status — $(date -u '+%Y-%m-%d %H:%M UTC')   ($([[ "$live" == true ]] && echo "live: nodes were asked just now" || echo "stored state; --live asks the nodes"))"
  case "$(ha_role)" in
    primary)  say "  HA: primary at epoch $(ha_registry_epoch) — standby $(ha_peer_fields | head -1)" ;;
    standby)  say "  HA: STANDBY — this control plane changes nothing; the primary is $(ha_role_json | jq -r '.primary_host // "?"') (ca ha status)" ;;
    fenced)   say "  HA: FENCED — a newer control plane took over (ca ha status)" ;;
  esac
  say ""

  if [[ "$classified" == "[]" ]]; then
    say "  No certs yet — see: ca route add --help, ca cert add --help"
  else
    say "  CERTS"
    { printf 'ID\tNODE/SERVICE\tSTATUS\tLEFT\tEXPIRES\tRENEWED\n'
      jq -r '.[] | [.id, "\(.node)/\(.service)",
          (if .enabled == false then "- disabled"
           elif .missing == true then "✗ MISSING on the node"
           elif .status == "ok" then "✓ ok"
           elif .status == "due" then "○ due"
           elif .status == "never" then "· not issued"
           elif .status == "expiring" then "⚠ EXPIRING"
           else "✗ EXPIRED" end)
            + (if .last_error != null and .enabled != false then " (failing x\(.failures))" else "" end)
            ,
          (if .hours_left == null then "-" else "\(.hours_left)h" end),
          (.not_after // "-"), (.last_success // "never")] | @tsv' <<< "$classified"
    } | column -t -s $'\t' | sed 's/^/    /'
    jq -r '.[] | select(.last_error != null and .enabled != false) | "    ✗ \(.id): \(.last_error)"' <<< "$classified"
  fi

  say ""
  say "  NODES"
  { printf 'NAME\tADDRESS\tAGENT\tSTATE\tNOTE\n'
    jq -r '.[] | [.name, "\(.ip):\(.port)", (.agent_version // .agent // "legacy"),
        # (not ".ssh_ok // true": jq treats false like a missing value)
        (if .reachable == true and .ssh_ok != false then "✓ reachable"
         elif .reachable == true then "✗ ssh/agent failed"
         elif .reachable == false then "✗ UNREACHABLE"
         else "· not checked yet" end),
        (if .reachable == false or .ssh_ok == false then (.error // "")
         elif .last_seen != null and (.ssh_ok == null) then "seen \(.last_seen)"
         elif .clock_skew_s != null then "clock \(if .clock_skew_s >= 0 then "+" else "" end)\(.clock_skew_s)s"
         else "" end)] | @tsv' <<< "$node_rows"
  } | column -t -s $'\t' | sed 's/^/    /'

  if [[ "$live" == true ]]; then
    say ""
    if [[ "$drift" == "[]" ]]; then
      say "  DRIFT   none — every node holds what was issued"
    else
      say "  DRIFT"
      jq -r '.[] | "    \(if .severity == "critical" then "✗" elif .severity == "warning" then "⚠" else "·" end) \(.type)  \(.node)\(if .cert then "/\(.cert)" else "" end): \(.detail)"' <<< "$drift"
    fi
  fi
  say ""
  jq -r '"  \(.certs.total) cert(s)" + ([.certs | to_entries[] | select(.key != "total") | "\(.value) \(.key)"] | if length == 0 then "" else ": " + join(", ") end)
         + "   ·   \(.nodes.total) node(s): \(.nodes.reachable) reachable, \(.nodes.unreachable) unreachable, \(.nodes.unknown) unchecked"
         + (if .live then "   ·   drift: \(.drift.critical) critical, \(.drift.warning) warning" else "" end)' <<< "$summary"
  say ""
}
