#!/bin/bash
# commands/cert.sh — ca cert add | rm | ls
#
# Cert definitions under a service. 'ca renew' issues route certs only today;
# these definitions become issuable with registry v2 (v0.3).
#
# TYPE meanings:
#   server  — this node is connected TO; the cert proves its identity to clients
#   client  — this node initiates connections; presented to upstreams
#   both    — server and client (common for middle-tier nodes in a mesh)

cert_usage() {
  cat <<USAGE_EOF

Usage:
  ca cert add <domain> --node <node> --service <svc> --type <server|client|both> --san <v> [--san <v>...] [--peer <node>...]
  ca cert rm  <domain>
  ca cert ls  [--node <node>]

Note: cert definitions are recorded but not issued yet (per-service certs land in v0.3).
For mTLS today use: ca route add

USAGE_EOF
}

_cert_owner() {
  registry_query '
    first(.nodes[]? as $node | $node.services[]? as $svc | $svc.certs[]?
          | select(.domain == $d) | "\($node.name)\t\($svc.name)") // empty' --arg d "$1"
}

cert_add() {
  local DOMAIN NODE SERVICE TYPE
  cli_begin "cert add" "Register a cert definition under a service (recorded, not yet issued)." "json dry-run"
  cli_arg DOMAIN
  cli_opt --domain  name!  DOMAIN  "Primary name; also the filename <domain>.crt"
  cli_opt --node    name!  NODE    "Node name"
  cli_opt --service name!  SERVICE "Service on that node"
  cli_opt --type    str!   TYPE    "server | client | both"
  cli_opt --san     list!  SANS    "Subject alternative name — IP or hostname (repeatable)"
  cli_opt --peer    list   PEERS   "Node that will verify this cert (informational, repeatable)"
  cli_example "ca cert add app-01.internal --node app-01 --service nginx --type both --san app-01.internal --san 192.168.1.50"
  cli_parse "$@"

  [[ "$TYPE" =~ ^(server|client|both)$ ]] || die "$EX_USAGE" "--type must be one of: server, client, both"
  local s
  for s in "${SANS[@]}"; do valid_host "$s" || die "$EX_USAGE" "--san: '$s' is not a valid IP or hostname"; done
  for s in ${PEERS[@]+"${PEERS[@]}"}; do valid_name "$s" || die "$EX_USAGE" "--peer: '$s' is not a valid node name"; done

  registry_require
  registry_lock
  node_exists "$NODE" || die "Node '$NODE' not found"
  service_exists "$NODE" "$SERVICE" || die "Service '$SERVICE' not found on '$NODE' — add it: ca service add $SERVICE --node $NODE --reload '<cmd>'"

  local owner owner_node owner_svc
  owner="$(_cert_owner "$DOMAIN")"
  if [[ -n "$owner" ]]; then
    IFS=$'\t' read -r owner_node owner_svc <<< "$owner"
    die "Cert '$DOMAIN' already registered on node '$owner_node' service '$owner_svc'"
  fi

  local sans_json peers_json
  sans_json="$(jq -nc '$ARGS.positional' --args "${SANS[@]}")"
  peers_json="$(jq -nc '$ARGS.positional' --args ${PEERS[@]+"${PEERS[@]}"})"
  registry_write '
    (.nodes[] | select(.name == $n) | .services[] | select(.name == $s) | .certs) |=
      ((. // []) + [{domain: $d, type: $t, sans: $sans, peers: $peers}])' \
    --arg n "$NODE" --arg s "$SERVICE" --arg d "$DOMAIN" --arg t "$TYPE" \
    --argjson sans "$sans_json" --argjson peers "$peers_json"
  [[ "$CA_DRY_RUN" == true ]] && return 0

  if [[ "$CA_JSON" == true ]]; then
    json_out '{ok: true, node: $n, service: $s, cert: {domain: $d, type: $t, sans: $sans, peers: $peers}, issued: false}' \
      --arg n "$NODE" --arg s "$SERVICE" --arg d "$DOMAIN" --arg t "$TYPE" --argjson sans "$sans_json" --argjson peers "$peers_json"
    return 0
  fi
  ok "Cert registered: $DOMAIN  ($NODE → $SERVICE, type=$TYPE, sans=$(jq -r 'join(",")' <<< "$sans_json"))"
  warn "Recorded only: 'ca renew' issues route certs today (per-service certs land in v0.3). For mTLS use: ca route add"
}

cert_rm() {
  local DOMAIN
  cli_begin "cert rm" "Remove a cert definition." "json dry-run yes"
  cli_arg DOMAIN
  cli_opt --domain name! DOMAIN "Cert domain"
  cli_parse "$@"
  registry_require
  registry_lock
  local owner owner_node owner_svc
  owner="$(_cert_owner "$DOMAIN")"
  [[ -n "$owner" ]] || die "Cert '$DOMAIN' not found"
  IFS=$'\t' read -r owner_node owner_svc <<< "$owner"
  [[ "$CA_DRY_RUN" == true ]] || confirm "Remove cert '$DOMAIN' from $owner_node → $owner_svc?" || { say "Aborted."; return 0; }
  registry_write '(.nodes[].services[]?.certs) |= (if . == null then null else map(select(.domain != $d)) end)' --arg d "$DOMAIN"
  [[ "$CA_DRY_RUN" == true ]] && return 0
  [[ "$CA_JSON" == true ]] && { json_out '{ok: true, removed: $d}' --arg d "$DOMAIN"; return 0; }
  ok "Cert '$DOMAIN' removed from $owner_node → $owner_svc"
}

cert_ls() {
  local NODE
  cli_begin "cert ls" "List cert definitions." "json"
  cli_opt --node name NODE "Only this node"
  cli_parse "$@"
  registry_require
  local filter='[.nodes[]? | select($n == "" or .name == $n) | .name as $node
                 | (.services // [])[] | .name as $svc | (.certs // [])[] | {node: $node, service: $svc} + .]'
  if [[ "$CA_JSON" == true ]]; then registry_query "$filter" -c --arg n "$NODE" | json_print; return 0; fi
  local rows
  rows="$(registry_query "$filter"' | .[] | [.domain, .node, .service, .type, (.sans | join(","))] | @tsv' --arg n "$NODE")"
  [[ -z "$rows" ]] && { say "  No cert definitions"; return 0; }
  { printf 'DOMAIN\tNODE\tSERVICE\tTYPE\tSANS\n'; printf '%s\n' "$rows"; } | column -t -s $'\t'
}
