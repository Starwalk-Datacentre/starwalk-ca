#!/bin/bash
# commands/service.sh — ca service add | set | rm | ls
#
# A service is something on a node that uses certs (nginx, haproxy, ...).
# Its template (templates/services/<t>.conf) says how to validate the config,
# reload it and check it is healthy; renew uses that to activate new certs
# and to put the old ones back if anything fails.

service_usage() {
  cat <<USAGE_EOF

Usage:
  ca service add <service> --node <node> [--template <t>] [--reload <command>]
  ca service set <service> --node <node> [--template <t>] [--reload <command> | --clear-reload]
  ca service rm  <service> --node <node>
  ca service ls  [--node <node>]

Templates: $(tpl_names services | paste -sd' ' -)   (details: ca template show services <t>)
Run 'ca service <verb> --help' for flags.

USAGE_EOF
}

# _service_reload_check <cmd> — normalise and validate a reload override
_service_reload_norm() {
  local cmd="$1"
  [[ "$cmd" == *$'\n'* ]] && die "$EX_USAGE" "--reload must be a single line"
  cmd="$(sed -E 's/^sudo +(-n +)?//' <<< "$cmd")"
  [[ "$cmd" =~ $TPL_SAFE_VALUE && -n "$cmd" ]] \
    || die "$EX_USAGE" "--reload must be a plain command (no ; | & \$ quotes or redirects); it runs via 'sudo -n' when the node allows it"
  printf '%s\n' "$cmd"
}

service_add() {
  local SERVICE NODE TEMPLATE RELOAD_CMD
  cli_begin "service add" "Register a service on a node; renew validates, reloads and health-checks it via its template." "json dry-run"
  cli_arg SERVICE
  cli_opt --service  name! SERVICE    "Service name (e.g. nginx, haproxy, authentik)"
  cli_opt --node     name! NODE       "Node the service runs on"
  cli_opt --template name  TEMPLATE   "Service template (default: same as the service name)"
  cli_opt --reload   str   RELOAD_CMD "Reload command overriding the template's (required for 'generic')"
  cli_example "ca service add nginx --node web-01"
  cli_example "ca service add myapp --node web-01 --template generic --reload 'systemctl restart myapp'"
  cli_parse "$@"

  [[ -n "$TEMPLATE" ]] || TEMPLATE="$SERVICE"
  if ! tpl_path services "$TEMPLATE" >/dev/null; then
    die "$EX_USAGE" "No service template '$TEMPLATE' — pick one with --template ($(tpl_names services | paste -sd' ' -)), e.g. --template generic --reload '<cmd>'"
  fi
  local tpl
  tpl="$(tpl_service "$TEMPLATE")" || exit "$EX_PRECOND"
  if [[ -n "$RELOAD_CMD" ]]; then RELOAD_CMD="$(_service_reload_norm "$RELOAD_CMD")" || exit $?; fi
  if [[ -z "$RELOAD_CMD" && -z "$(jq -r .reload <<< "$tpl")" ]]; then
    die "$EX_USAGE" "Template '$TEMPLATE' has no reload command — give one with --reload '<cmd>'"
  fi

  registry_require
  registry_lock
  node_exists "$NODE" || die "Node '$NODE' not found — enroll it first: ca node add"
  service_exists "$NODE" "$SERVICE" && die "Service '$SERVICE' already exists on '$NODE' (change it with: ca service set)"

  registry_write '
    (.nodes[] | select(.name == $n) | .services) |=
      ((. // []) + [{name: $s, template: $t} + (if $r == "" then {} else {reload: $r} end)])' \
    --arg n "$NODE" --arg s "$SERVICE" --arg t "$TEMPLATE" --arg r "$RELOAD_CMD"
  [[ "$CA_DRY_RUN" == true ]] && return 0

  if [[ "$CA_JSON" == true ]]; then
    json_out '{ok: true, node: $n, service: $svc}' --arg n "$NODE" --argjson svc "$(service_json "$NODE" "$SERVICE")"
    return 0
  fi
  ok "Service '$SERVICE' added to '$NODE' (template: $TEMPLATE)"
  say "    Next: ca route add <route> --outreach <node> --app $NODE ...   or   ca cert add <id> --node $NODE --service $SERVICE ..."
}

service_set() {
  local SERVICE NODE TEMPLATE RELOAD_CMD CLEAR
  cli_begin "service set" "Change a service's template or reload override." "json dry-run"
  cli_arg SERVICE
  cli_opt --service      name! SERVICE    "Service name"
  cli_opt --node         name! NODE       "Node the service runs on"
  cli_opt --template     name  TEMPLATE   "New service template"
  cli_opt --reload       str   RELOAD_CMD "New reload override"
  cli_opt --clear-reload bool  CLEAR      "Drop the reload override (use the template's)"
  cli_parse "$@"
  [[ -n "$TEMPLATE$RELOAD_CMD" || "$CLEAR" == true ]] || _cli_usage_error "Nothing to change: give --template, --reload or --clear-reload"
  [[ -n "$RELOAD_CMD" && "$CLEAR" == true ]] && _cli_usage_error "--reload and --clear-reload conflict"
  [[ -n "$TEMPLATE" ]] && { tpl_service "$TEMPLATE" >/dev/null || exit "$EX_USAGE"; }
  if [[ -n "$RELOAD_CMD" ]]; then RELOAD_CMD="$(_service_reload_norm "$RELOAD_CMD")" || exit $?; fi

  registry_require
  registry_lock
  service_exists "$NODE" "$SERVICE" || die "Service '$SERVICE' not found on '$NODE'"
  registry_write '
    (.nodes[] | select(.name == $n) | .services[] | select(.name == $s)) |=
      (if $t != "" then .template = $t else . end
       | if $clear then del(.reload) elif $r != "" then .reload = $r else . end)' \
    --arg n "$NODE" --arg s "$SERVICE" --arg t "$TEMPLATE" --arg r "$RELOAD_CMD" --argjson clear "$CLEAR"
  [[ "$CA_DRY_RUN" == true ]] && return 0
  local merged
  merged="$(service_json "$NODE" "$SERVICE")" || die "$EX_PRECOND" "Service '$SERVICE' on '$NODE' is now unusable — fix it with: ca service set"
  [[ -n "$(jq -r .reload <<< "$merged")" ]] || warn "Service '$SERVICE' on '$NODE' has no reload command — renew will fail until you set --reload"
  [[ "$CA_JSON" == true ]] && { json_out '{ok: true, node: $n, service: $svc}' --arg n "$NODE" --argjson svc "$merged"; return 0; }
  ok "Service '$SERVICE' on '$NODE' updated (template: $(jq -r .template <<< "$merged"), reload: $(jq -r .reload <<< "$merged"))"
}

service_rm() {
  local SERVICE NODE
  cli_begin "service rm" "Remove a service from a node (refused while certs or routes use it)." "json dry-run yes"
  cli_arg SERVICE
  cli_opt --service name! SERVICE "Service name"
  cli_opt --node    name! NODE    "Node the service runs on"
  cli_parse "$@"

  registry_require
  registry_lock
  service_exists "$NODE" "$SERVICE" || die "Service '$SERVICE' not found on '$NODE'"
  local users
  users="$(registry_certs 'map(select(.node == $n and .service == $s) | if .route then "route \(.route)" else "cert \(.id)" end) | unique | join(", ")' \
           --arg n "$NODE" --arg s "$SERVICE")"
  [[ -z "$users" ]] || die "Service '$SERVICE' on '$NODE' is used by: $users — remove those first"
  [[ "$CA_DRY_RUN" == true ]] || confirm "Remove service '$SERVICE' from '$NODE'?" || { say "Aborted."; return 0; }

  registry_write '(.nodes[] | select(.name == $n) | .services) |= map(select(.name != $s))' \
    --arg n "$NODE" --arg s "$SERVICE"
  [[ "$CA_DRY_RUN" == true ]] && return 0
  [[ "$CA_JSON" == true ]] && { json_out '{ok: true, node: $n, removed: $s}' --arg n "$NODE" --arg s "$SERVICE"; return 0; }
  ok "Service '$SERVICE' removed from '$NODE'"
}

service_ls() {
  local NODE
  cli_begin "service ls" "List services with their template and the commands renew will run." "json"
  cli_opt --node name NODE "Only this node"
  cli_parse "$@"
  registry_require
  [[ -n "$NODE" ]] && { node_exists "$NODE" || die "Node '$NODE' not found"; }

  local pairs p n s merged=() j
  mapfile -t pairs < <(registry_query '.nodes[]? | select($n == "" or .name == $n) | .name as $node | (.services // [])[] | "\($node)\t\(.name)"' --arg n "$NODE")
  for p in ${pairs[@]+"${pairs[@]}"}; do
    IFS=$'\t' read -r n s <<< "$p"
    if j="$(service_json "$n" "$s" 2>/dev/null)"; then
      merged+=("$(jq -c --arg n "$n" '{node: $n} + .' <<< "$j")")
    else
      merged+=("$(jq -nc --arg n "$n" --arg s "$s" '{node: $n, name: $s, template: "?", error: "template missing or invalid"}')")
    fi
  done
  local all
  all="$(printf '%s\n' ${merged[@]+"${merged[@]}"} | jq -sc --argjson certs "$(registry_certs '.' -c)" \
         'map(. as $s | . + {certs: [$certs[] | select(.node == $s.node and .service == $s.name) | .id]})')"
  [[ "$CA_JSON" == true ]] && { json_print <<< "$all"; return 0; }
  [[ "$all" == "[]" ]] && { say "  No services registered — see: ca service add --help"; return 0; }
  { printf 'NODE\tSERVICE\tTEMPLATE\tCERTS\tVALIDATE\tRELOAD\n'
    jq -r '.[] | [.node, .name, .template, (.certs | length | tostring),
                  (if (.validate // "") == "" then "-" else .validate end),
                  (if (.reload // "") == "" then "(none!)" else .reload end)] | @tsv' <<< "$all"
  } | column -t -s $'\t'
}
