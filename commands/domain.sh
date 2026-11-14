#!/bin/bash
# commands/domain.sh — ca domain add | rm
#
# Domains are recorded against a service. 'ca renew' issues route certs only
# today; per-service certificates arrive with registry v2 (v0.3).

domain_usage() {
  cat <<USAGE_EOF

Usage:
  ca domain add <domain> --node <node> --service <service>
  ca domain rm  <domain>

Note: domains are recorded but not issued yet (per-service certs land in v0.3).
For mTLS today use: ca route add

USAGE_EOF
}

# domain_owner <domain> — "node<TAB>service" that holds it, or nothing
_domain_owner() {
  registry_query '
    first(.nodes[]? as $node | $node.services[]? as $svc
          | select(($svc.domains // []) | index($d))
          | "\($node.name)\t\($svc.name)") // empty' --arg d "$1"
}

domain_add() {
  local DOMAIN NODE SERVICE
  cli_begin "domain add" "Attach a domain to a service on a node (recorded, not yet issued)." "json dry-run"
  cli_arg DOMAIN
  cli_opt --domain  host! DOMAIN  "Domain (e.g. grafana.example.com)"
  cli_opt --node    name! NODE    "Node name"
  cli_opt --service name! SERVICE "Service the domain belongs to"
  cli_parse "$@"

  registry_require
  registry_lock
  node_exists "$NODE" || die "Node '$NODE' not found"
  service_exists "$NODE" "$SERVICE" || die "Service '$SERVICE' not found on '$NODE' — add it: ca service add $SERVICE --node $NODE --reload '<cmd>'"

  local owner owner_node owner_svc
  owner="$(_domain_owner "$DOMAIN")"
  if [[ -n "$owner" ]]; then
    IFS=$'\t' read -r owner_node owner_svc <<< "$owner"
    die "Domain '$DOMAIN' already registered on node '$owner_node' service '$owner_svc'"
  fi

  registry_write '
    (.nodes[] | select(.name == $n) | .services[] | select(.name == $s) | .domains) |= ((. // []) + [$d])' \
    --arg n "$NODE" --arg s "$SERVICE" --arg d "$DOMAIN"
  [[ "$CA_DRY_RUN" == true ]] && return 0

  if [[ "$CA_JSON" == true ]]; then
    json_out '{ok: true, domain: $d, node: $n, service: $s, issued: false}' --arg d "$DOMAIN" --arg n "$NODE" --arg s "$SERVICE"
    return 0
  fi
  ok "Domain '$DOMAIN' added to $NODE → $SERVICE"
  warn "Recorded only: 'ca renew' issues route certs today (per-service certs land in v0.3). For mTLS use: ca route add"
}

domain_rm() {
  local DOMAIN
  cli_begin "domain rm" "Remove a domain from whichever service holds it." "json dry-run yes"
  cli_arg DOMAIN
  cli_opt --domain host! DOMAIN "Domain to remove"
  cli_parse "$@"

  registry_require
  registry_lock
  local owner owner_node owner_svc
  owner="$(_domain_owner "$DOMAIN")"
  [[ -n "$owner" ]] || die "Domain '$DOMAIN' not found"
  IFS=$'\t' read -r owner_node owner_svc <<< "$owner"
  [[ "$CA_DRY_RUN" == true ]] || confirm "Remove '$DOMAIN' from $owner_node → $owner_svc?" || { say "Aborted."; return 0; }

  registry_write '(.nodes[].services[]?.domains) |= (if . == null then null else map(select(. != $d)) end)' --arg d "$DOMAIN"
  [[ "$CA_DRY_RUN" == true ]] && return 0
  [[ "$CA_JSON" == true ]] && { json_out '{ok: true, removed: $d, node: $n, service: $s}' --arg d "$DOMAIN" --arg n "$owner_node" --arg s "$owner_svc"; return 0; }
  ok "Domain '$DOMAIN' removed from $owner_node → $owner_svc"
}
