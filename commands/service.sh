#!/bin/bash
# commands/service.sh — ca service add | rm | ls

service_usage() {
  cat <<USAGE_EOF

Usage:
  ca service add <service> --node <node> --reload <command>
  ca service rm  <service> --node <node>
  ca service ls  [--node <node>]

Run 'ca service <verb> --help' for flags.

USAGE_EOF
}

service_add() {
  local SERVICE NODE RELOAD_CMD
  cli_begin "service add" "Register a service on a node; its reload command runs after certs are pushed." "json dry-run"
  cli_arg SERVICE
  cli_opt --service name! SERVICE    "Service name (e.g. nginx, haproxy, authentik)"
  cli_opt --node    name! NODE       "Node the service runs on"
  cli_opt --reload  str!  RELOAD_CMD "Command run on the node to reload it"
  cli_example "ca service add nginx --node web-01 --reload 'sudo /usr/bin/systemctl reload nginx'"
  cli_parse "$@"

  [[ "$RELOAD_CMD" == *$'\n'* ]] && die "$EX_USAGE" "--reload must be a single line"

  registry_require
  registry_lock
  node_exists "$NODE" || die "Node '$NODE' not found — enroll it first: ca node add"
  service_exists "$NODE" "$SERVICE" && die "Service '$SERVICE' already exists on '$NODE'"

  registry_write '
    (.nodes[] | select(.name == $n) | .services) |=
      ((. // []) + [{name: $s, reload_cmd: $r, certs: []}])' \
    --arg n "$NODE" --arg s "$SERVICE" --arg r "$RELOAD_CMD"
  [[ "$CA_DRY_RUN" == true ]] && return 0

  if [[ "$CA_JSON" == true ]]; then
    json_out '{ok: true, node: $n, service: {name: $s, reload_cmd: $r}}' --arg n "$NODE" --arg s "$SERVICE" --arg r "$RELOAD_CMD"
    return 0
  fi
  ok "Service '$SERVICE' added to '$NODE'"
  say "    Next: ca route add <route> --outreach <node> --app $NODE ..."
}

service_rm() {
  local SERVICE NODE
  cli_begin "service rm" "Remove a service (and its domain/cert definitions) from a node." "json dry-run yes"
  cli_arg SERVICE
  cli_opt --service name! SERVICE "Service name"
  cli_opt --node    name! NODE    "Node the service runs on"
  cli_parse "$@"

  registry_require
  registry_lock
  service_exists "$NODE" "$SERVICE" || die "Service '$SERVICE' not found on '$NODE'"
  [[ "$CA_DRY_RUN" == true ]] || confirm "Remove service '$SERVICE' from '$NODE'?" || { say "Aborted."; return 0; }

  registry_write '(.nodes[] | select(.name == $n) | .services) |= map(select(.name != $s))' \
    --arg n "$NODE" --arg s "$SERVICE"
  [[ "$CA_DRY_RUN" == true ]] && return 0
  [[ "$CA_JSON" == true ]] && { json_out '{ok: true, node: $n, removed: $s}' --arg n "$NODE" --arg s "$SERVICE"; return 0; }
  ok "Service '$SERVICE' removed from '$NODE'"
}

service_ls() {
  local NODE
  cli_begin "service ls" "List services, optionally for one node." "json"
  cli_opt --node name NODE "Only this node"
  cli_parse "$@"
  registry_require
  [[ -n "$NODE" ]] && { node_exists "$NODE" || die "Node '$NODE' not found"; }

  local filter='[.nodes[]? | select($n == "" or .name == $n) | .name as $node
                 | (.services // [])[] | {node: $node} + .]'
  if [[ "$CA_JSON" == true ]]; then
    registry_query "$filter" -c --arg n "$NODE" | json_print
    return 0
  fi
  local rows
  rows="$(registry_query "$filter"' | .[] | [.node, .name, ((.domains // []) | length | tostring), ((.certs // []) | length | tostring), .reload_cmd] | @tsv' --arg n "$NODE")"
  [[ -z "$rows" ]] && { say "  No services registered"; return 0; }
  { printf 'NODE\tSERVICE\tDOMAINS\tCERTS\tRELOAD\n'; printf '%s\n' "$rows"; } | column -t -s $'\t'
}
