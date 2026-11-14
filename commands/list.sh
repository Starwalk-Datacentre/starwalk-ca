#!/bin/bash
# commands/list.sh — ca list: overview of nodes and routes (registry only, no network)

cmd_list() {
  cli_begin "list" "Overview of enrolled nodes and mTLS routes (reads the registry only)." "json"
  cli_parse "$@"
  registry_require

  if [[ "$CA_JSON" == true ]]; then
    registry_query '{nodes: [.nodes[]?], routes: [.routes[]?]}' -c | json_print
    return 0
  fi

  # shellcheck source=node.sh
  source "$CA_CODE_DIR/commands/node.sh"
  # shellcheck source=route.sh
  source "$CA_CODE_DIR/commands/route.sh"
  local divider="────────────────────────────────────────────────────────────────────────────────"
  say ""; say "$divider"; say "  NODES ($(registry_query '.nodes | length'))"; say "$divider"
  node_ls
  say ""; say "$divider"; say "  ROUTES ($(registry_query '.routes // [] | length'))"; say "$divider"
  route_ls
  say "$divider"
}
