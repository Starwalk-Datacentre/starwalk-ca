#!/bin/bash
# commands/route.sh — ca route add | rm | ls | show | snippet
#
# A route is an mTLS link: the outreach node's service proxies to the app
# node's service, each presenting a cert from this CA. A route expands into
# two certs (see all_certs in lib/registry.sh):
#   outreach_<domain>   client cert on the outreach node
#   <app-cert-name>     server cert on the app node (default app_<route>)
# 'ca route snippet' renders the config for both ends from the service's
# snippet templates (templates/snippets/<service>/{outreach,app}.tmpl).

route_usage() {
  cat <<USAGE_EOF

Usage:
  ca route add <name> --domain <domain> --outreach <node> --app <node> --app-ip <ip> [--app-port <port>]
                      [--app-cert-name <name>] [--service <svc>] [--profile <p>] [--group <g>]
  ca route rm <name>
  ca route ls
  ca route show <name>
  ca route snippet <name> [--role outreach|app]

Run 'ca route <verb> --help' for flags.

USAGE_EOF
}

route_add() {
  local NAME DOMAIN OUTREACH APP APP_IP APP_PORT APP_CERT_NAME SERVICE PROFILE GROUP
  cli_begin "route add" "Register an mTLS route; 'ca renew --route <name>' issues its cert pair." "json dry-run"
  cli_arg NAME
  cli_opt --name          name!  NAME          "Short name for the route (e.g. entertainment)"
  cli_opt --domain        name!  DOMAIN        "Public domain or internal hostname"
  cli_opt --outreach      name!  OUTREACH      "Outreach node (must be enrolled)"
  cli_opt --app           name!  APP           "App node (must be enrolled)"
  cli_opt --app-ip        host!  APP_IP        "IP of the app node (SAN on the app cert)"
  cli_opt --app-port      port   APP_PORT      "Port the app listens on for mTLS" 8443
  cli_opt --app-cert-name name   APP_CERT_NAME "CN/SAN of the app cert; must match proxy_ssl_name (default: app_<name>)"
  cli_opt --service       name   SERVICE       "Service on both nodes that terminates mTLS" nginx
  cli_opt --profile       name   PROFILE       "Cert profile for both certs" default
  cli_opt --group         name   GROUP         "Rolling group shared with other routes/certs: renewed one node at a time, halted at the first failure"
  cli_example "ca route add entertainment --domain entertainment.example.com --outreach outreach-01 --app app-01 --app-ip 192.168.1.50"
  cli_parse "$@"

  [[ -n "$APP_CERT_NAME" ]] || APP_CERT_NAME="app_${NAME}"
  local OUTREACH_CERT_NAME="outreach_${DOMAIN}"
  valid_cert_id "$APP_CERT_NAME" || die "$EX_USAGE" "--app-cert-name '$APP_CERT_NAME' is not usable as a file name"
  valid_cert_id "$OUTREACH_CERT_NAME" || die "$EX_USAGE" "--domain '$DOMAIN' does not give a usable cert file name"
  tpl_profile "$PROFILE" >/dev/null || exit "$EX_USAGE"

  registry_require
  registry_lock
  node_exists "$OUTREACH" || die "Outreach node '$OUTREACH' not enrolled — run: ca node add $OUTREACH ..."
  node_exists "$APP"      || die "App node '$APP' not enrolled — run: ca node add $APP ..."
  route_exists "$NAME"    && die "Route '$NAME' already exists"
  registry_has 'any(.routes[]?; .domain == $d)' --arg d "$DOMAIN" && die "Domain '$DOMAIN' already has a route"
  local id
  for id in "$OUTREACH_CERT_NAME" "$APP_CERT_NAME"; do
    cert_exists "$id" && die "A cert named '$id' already exists — pick another --app-cert-name / --domain"
  done

  # The service must exist on both ends; register it from its template if not
  local n added=()
  for n in "$OUTREACH" "$APP"; do
    service_exists "$n" "$SERVICE" && continue
    tpl_path services "$SERVICE" >/dev/null \
      || die "Service '$SERVICE' is not registered on '$n' and has no template — add it: ca service add $SERVICE --node $n --template generic --reload '<cmd>'"
    registry_write '(.nodes[] | select(.name == $n) | .services) |= ((. // []) + [{name: $s, template: $s}])' \
      --arg n "$n" --arg s "$SERVICE"
    added+=("$n")
  done

  registry_write '
    .routes = ((.routes // []) + [{
      name:          $name,
      domain:        $domain,
      outreach_node: $outreach,
      app_node:      $app,
      app_ip:        $app_ip,
      app_port:      $app_port,
      app_cert_name: $app_cert,
      outreach_cert: $outreach_cert,
      service:       $service,
      profile:       $profile,
      created_at:    $ts
    } + (if $group == "" then {} else {group: $group} end)])' \
    --arg name "$NAME" --arg domain "$DOMAIN" --arg outreach "$OUTREACH" \
    --arg app "$APP" --arg app_ip "$APP_IP" --argjson app_port "$((10#$APP_PORT))" \
    --arg app_cert "$APP_CERT_NAME" --arg outreach_cert "$OUTREACH_CERT_NAME" \
    --arg service "$SERVICE" --arg profile "$PROFILE" --arg ts "$(now_utc)" --arg group "$GROUP"
  [[ "$CA_DRY_RUN" == true ]] && return 0

  if [[ "$CA_JSON" == true ]]; then
    registry_query "$REG_DEFS"' . as $reg | .routes[] | select(.name == $r)
      | {ok: true, route: ., certs: [$reg | all_certs[] | select(.route == $r)]}' -c --arg r "$NAME" | json_print
    return 0
  fi

  [[ "$CA_QUIET" == true ]] && return 0
  (( ${#added[@]} )) && ok "Registered service '$SERVICE' on: ${added[*]} (template: $SERVICE)"
  cat <<SUMMARY
[✓] Route '$NAME' registered

  Domain:    $DOMAIN
  Outreach:  $OUTREACH  → client cert $OUTREACH_CERT_NAME
  App:       $APP ($APP_IP:$APP_PORT)  → server cert $APP_CERT_NAME
  Service:   $SERVICE   Profile: $PROFILE

  Issue now:       ca renew --route $NAME
  Config to paste: ca route snippet $NAME
SUMMARY
}

route_rm() {
  local NAME
  cli_begin "route rm" "Remove a route from the registry. Certs already on the nodes stay until they expire." "json dry-run yes"
  cli_arg NAME
  cli_opt --name name! NAME "Route name"
  cli_parse "$@"
  registry_require
  registry_lock
  route_exists "$NAME" || die "Route '$NAME' not found"
  [[ "$CA_DRY_RUN" == true ]] || confirm "Remove route '$NAME'?" || { say "Aborted."; return 0; }
  local ids
  ids="$(registry_certs '[.[] | select(.route == $r) | .id]' -c --arg r "$NAME")"
  registry_write '.routes |= map(select(.name != $r))' --arg r "$NAME"
  [[ "$CA_DRY_RUN" == true ]] && return 0
  state_write '.certs |= with_entries(select(.key as $k | $ids | index($k) | not))' --argjson ids "$ids"
  [[ "$CA_JSON" == true ]] && { json_out '{ok: true, removed: $r}' --arg r "$NAME"; return 0; }
  ok "Route '$NAME' removed"
}

# _route_last <route-json> — the older of its two certs' last success, or never
_routes_with_state() {
  jq -c --argjson st "$(state_query '.certs' -c)" '
    map(. as $r | ($st[$r.outreach_cert].last_success // null) as $a | ($st[$r.app_cert_name].last_success // null) as $b
        | . + {last_renewed: (if $a == null or $b == null then null elif $a < $b then $a else $b end)})' <<< "$1"
}

route_ls() {
  cli_begin "route ls" "List mTLS routes." "json"
  cli_parse "$@"
  registry_require
  local routes
  routes="$(_routes_with_state "$(registry_query '[.routes[]?]' -c)")"
  [[ "$CA_JSON" == true ]] && { json_print <<< "$routes"; return 0; }
  [[ "$routes" == "[]" ]] && { say "  No routes yet — see: ca route add --help"; return 0; }
  { printf 'NAME\tDOMAIN\tOUTREACH\tAPP\tSERVICE\tPROFILE\tLAST RENEWED\n'
    jq -r '.[] | [.name + (if .enabled == false then " (disabled)" else "" end), .domain, .outreach_node,
                  "\(.app_node) (\(.app_ip):\(.app_port))", (.service // "nginx"), (.profile // "default"),
                  (.last_renewed // "never")] | @tsv' <<< "$routes"
  } | column -t -s $'\t'
}

route_show() {
  local NAME
  cli_begin "route show" "Show one route and the certs it issues." "json"
  cli_arg NAME
  cli_opt --name name! NAME "Route name"
  cli_parse "$@"
  registry_require
  route_exists "$NAME" || die "Route '$NAME' not found"
  local route certs
  route="$(_routes_with_state "$(registry_query '[.routes[] | select(.name == $r)]' -c --arg r "$NAME")" | jq -c '.[0]')"
  certs="$(jq -c --argjson st "$(state_query '.certs' -c)" 'map(. + {state: ($st[.id] // null)})' \
           <<< "$(registry_certs 'map(select(.route == $r))' -c --arg r "$NAME")")"
  if [[ "$CA_JSON" == true ]]; then
    json_out '$r + {certs: $c}' --argjson r "$route" --argjson c "$certs"
    return 0
  fi
  jq -r --argjson c "$certs" '
    "  \(.name)  →  \(.domain)\(if .enabled == false then "   (disabled)" else "" end)",
    "  service: \(.service // "nginx")   profile: \(.profile // "default")   created: \(.created_at // "-")",
    "",
    ($c[] | "  \(.role | (. + "        ")[0:9]) \(.node | (. + "                ")[0:16]) \(.id)  (\(.type); sans \(.sans | join(",")))",
            "            last success: \(.state.last_success // "never")   expires: \(.state.not_after // "-")"
            + (if (.state.last_error // null) != null then "\n            ✗ last error: \(.state.last_error)" else "" end)),
    "",
    "  Config for both ends: ca route snippet \(.name)"' <<< "$route"
}

route_snippet() {
  local NAME ROLE
  cli_begin "route snippet" "Render the config both ends of a route need, from the service's snippet templates." "json"
  cli_arg NAME
  cli_opt --name name! NAME "Route name"
  cli_opt --role str   ROLE "outreach | app (default: both)"
  cli_example "ca route snippet web --role app > /tmp/app.conf"
  cli_parse "$@"
  [[ -z "$ROLE" || "$ROLE" =~ ^(outreach|app)$ ]] || _cli_usage_error "--role must be outreach or app"
  registry_require
  route_exists "$NAME" || die "Route '$NAME' not found"
  REMOTE_CERT_DIR="/etc/certs"
  [[ -f "$CA_CONF" ]] && core_load_config

  local route service vars roles=(outreach app) r f out=() rendered
  route="$(registry_query '.routes[] | select(.name == $r)' -c --arg r "$NAME")"
  service="$(jq -r '.service // "nginx"' <<< "$route")"
  [[ -n "$ROLE" ]] && roles=("$ROLE")
  vars="$(jq -c --arg dir "$REMOTE_CERT_DIR" '{route: .name, domain, outreach_node, app_node, app_ip,
           app_port: (.app_port | tostring), app_cert: .app_cert_name, outreach_cert,
           cert_dir: $dir, ca_file: "root_ca.crt"}' <<< "$route")"
  for r in "${roles[@]}"; do
    f="$(tpl_path snippets "$service/$r")" \
      || die "$EX_PRECOND" "No snippet template for service '$service' role '$r' — add $CA_TEMPLATE_DIR/snippets/$service/$r.tmpl"
    rendered="$(tpl_render "$f" "$vars")" || exit "$EX_PRECOND"
    out+=("$(jq -nc --arg role "$r" --arg node "$(jq -r "if \"$r\" == \"app\" then .app_node else .outreach_node end" <<< "$route")" \
             --arg t "$f" --arg s "$rendered" '{role: $role, node: $node, template: $t, snippet: $s}')")
  done
  if [[ "$CA_JSON" == true ]]; then
    printf '%s\n' "${out[@]}" | jq -sc --arg r "$NAME" --arg s "$service" '{route: $r, service: $s, snippets: .}' | json_print
    return 0
  fi
  local o first=true
  for o in "${out[@]}"; do
    [[ "$first" == true ]] || printf '\n'
    first=false
    jq -r .snippet <<< "$o"
  done
}
