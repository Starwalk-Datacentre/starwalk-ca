#!/bin/bash
# commands/list.sh — ca list: overview of nodes, routes and certs (registry + state, no network)

cmd_list() {
  cli_begin "list" "Overview of enrolled nodes, mTLS routes and certs (no network)." "json"
  cli_parse "$@"
  registry_require

  if [[ "$CA_JSON" == true ]]; then
    registry_query "$REG_DEFS"'{nodes: [.nodes[]?], routes: [.routes[]?], certs: all_certs}' -c | json_print
    return 0
  fi

  # shellcheck source=node.sh
  source "$CA_CODE_DIR/commands/node.sh"
  # shellcheck source=route.sh
  source "$CA_CODE_DIR/commands/route.sh"
  # shellcheck source=cert.sh
  source "$CA_CODE_DIR/commands/cert.sh"
  local divider="────────────────────────────────────────────────────────────────────────────────"
  say ""; say "$divider"; say "  NODES ($(registry_query '.nodes | length'))"; say "$divider"
  node_ls
  say ""; say "$divider"; say "  ROUTES ($(registry_query '.routes // [] | length'))"; say "$divider"
  route_ls
  say ""; say "$divider"; say "  CERTS ($(registry_certs 'length'))"; say "$divider"
  cert_ls
  say "$divider"
}
