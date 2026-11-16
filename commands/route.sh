#!/bin/bash
# commands/route.sh — ca route add | rm | ls | show | snippet
#
# A route is an mTLS link: the outreach nodes' service proxies to the app
# nodes' service, each presenting a cert from this CA. Both ends are pools of
# one or more nodes (N outreach x M app). Every member gets its own cert (see
# all_certs in lib/registry.sh):
#   outreach_<domain>[-<node>]   client cert on each outreach node
#   <app-cert-name>[-<node>]     server cert on each app node (default app_<route>);
#                                all members share the name, so one proxy_ssl_name
#                                verifies any of them
# The first member of each pool keeps the plain id; a pool of several members is
# renewed one node at a time. 'ca route snippet' renders the config for every
# member from the service's snippet templates
# (templates/snippets/<service>/{outreach,app}.tmpl).

route_usage() {
  cat <<USAGE_EOF

Usage:
  ca route add <name> --domain <domain> --outreach <node>... --app <node[:ip]>... [--app-port <port>]
                      [--app-cert-name <name>] [--service <svc>] [--profile <p>] [--group <g>]
  ca route member add <name> --outreach <node> | --app <node[:ip]>
  ca route member rm <name> --outreach <node> | --app <node>
  ca route rm <name>
  ca route ls
  ca route show <name>
  ca route snippet <name> [--role outreach|app] [--node <node>]

Run 'ca route <verb> --help' for flags.

USAGE_EOF
}

route_add() {
  local NAME DOMAIN APP_IP APP_PORT APP_CERT_NAME SERVICE PROFILE GROUP
  local -a OUTREACH APP
  cli_begin "route add" "Register an mTLS route; 'ca renew --route <name>' issues its certs." "json dry-run"
  cli_arg NAME
  cli_opt --name          name!  NAME          "Short name for the route (e.g. entertainment)"
  cli_opt --domain        name!  DOMAIN        "Public domain or internal hostname"
  cli_opt --outreach      list!  OUTREACH      "Outreach node (repeatable: a pool)"
  cli_opt --app           list!  APP           "App node, optionally name:ip (repeatable: a pool)"
  cli_opt --app-ip        host   APP_IP        "IP of the first app node when it differs from the node's own address"
  cli_opt --app-port      port   APP_PORT      "Port the app listens on for mTLS" 8443
  cli_opt --app-cert-name name   APP_CERT_NAME "CN/SAN shared by the app certs; must match proxy_ssl_name (default: app_<name>)"
  cli_opt --service       name   SERVICE       "Service on all nodes that terminates mTLS" nginx
  cli_opt --profile       name   PROFILE       "Cert profile for all certs" default
  cli_opt --group         name   GROUP         "Rolling group shared with other routes/certs: renewed one node at a time, halted at the first failure"
  cli_example "ca route add entertainment --domain entertainment.example.com --outreach outreach-01 --app app-01 --app-ip 192.168.1.50"
  cli_example "ca route add web --domain web.example.com --outreach edge-1 --outreach edge-2 --app app-1 --app app-2:10.0.0.7"
  cli_parse "$@"

  [[ -n "$APP_CERT_NAME" ]] || APP_CERT_NAME="app_${NAME}"
  local OUTREACH_CERT_NAME="outreach_${DOMAIN}"
  valid_cert_id "$APP_CERT_NAME" || die "$EX_USAGE" "--app-cert-name '$APP_CERT_NAME' is not usable as a file name"
  valid_cert_id "$OUTREACH_CERT_NAME" || die "$EX_USAGE" "--domain '$DOMAIN' does not give a usable cert file name"
  tpl_profile "$PROFILE" >/dev/null || exit "$EX_USAGE"

  registry_require
  registry_lock
  route_exists "$NAME"    && die "Route '$NAME' already exists"
  registry_has 'any(.routes[]?; .domain == $d)' --arg d "$DOMAIN" && die "Domain '$DOMAIN' already has a route"

  # members: outreach = [{node, cert}], app = [{node, cert, ip}]; the first of each keeps the plain cert id
  local o a n ip i id outreach_json app_json
  local -a o_members=() a_members=() all_nodes=()
  i=0
  for o in "${OUTREACH[@]}"; do
    valid_name "$o" || die "$EX_USAGE" "--outreach: '$o' is not a valid node name"
    node_exists "$o" || die "Outreach node '$o' not enrolled — run: ca node add $o ..."
    [[ " ${all_nodes[*]:-} " == *" out:$o "* ]] && die "$EX_USAGE" "Outreach node '$o' is listed twice"
    all_nodes+=("out:$o")
    id="$OUTREACH_CERT_NAME"; (( i )) && id="${OUTREACH_CERT_NAME}-$o"
    valid_cert_id "$id" || die "$EX_USAGE" "'$id' is not usable as a file name"
    o_members+=("$(jq -nc --arg n "$o" --arg c "$id" '{node: $n, cert: $c}')")
    i=$((i + 1))
  done
  i=0
  for a in "${APP[@]}"; do
    n="${a%%:*}" ip=""; [[ "$a" == *:* ]] && ip="${a#*:}"
    (( i )) || [[ -z "$APP_IP" ]] || ip="$APP_IP"
    valid_name "$n" || die "$EX_USAGE" "--app: '$n' is not a valid node name"
    node_exists "$n" || die "App node '$n' not enrolled — run: ca node add $n ..."
    [[ " ${all_nodes[*]:-} " == *" app:$n "* ]] && die "$EX_USAGE" "App node '$n' is listed twice"
    all_nodes+=("app:$n")
    [[ -n "$ip" ]] || ip="$(registry_query '.nodes[] | select(.name == $n) | .ip' --arg n "$n")"
    valid_host "$ip" || die "$EX_USAGE" "'$ip' is not a valid address for app node '$n' (give name:ip)"
    id="$APP_CERT_NAME"; (( i )) && id="${APP_CERT_NAME}-$n"
    valid_cert_id "$id" || die "$EX_USAGE" "'$id' is not usable as a file name"
    a_members+=("$(jq -nc --arg n "$n" --arg c "$id" --arg ip "$ip" '{node: $n, cert: $c, ip: $ip}')")
    i=$((i + 1))
  done
  outreach_json="$(printf '%s\n' "${o_members[@]}" | jq -sc .)"
  app_json="$(printf '%s\n' "${a_members[@]}" | jq -sc .)"
  local c
  while IFS= read -r c; do
    cert_exists "$c" && die "A cert named '$c' already exists — pick another --app-cert-name / --domain"
  done < <(jq -r '.[].cert' <<< "$outreach_json"; jq -r '.[].cert' <<< "$app_json")

  # The profile's san_patterns must allow every name these certs will carry
  local rprof rnames=()
  rprof="$(tpl_profile "$PROFILE")" || exit "$EX_USAGE"
  mapfile -t rnames < <(registry_query "$REG_DEFS"'route_certs({name: $name, domain: $domain, app_cert_name: $app_cert,
      outreach_members: $om, app_members: $am}; .nodes // []) | .[] | [.cn] + .sans | .[] | select(. != null)' \
      --arg name "$NAME" --arg domain "$DOMAIN" --arg app_cert "$APP_CERT_NAME" --argjson om "$outreach_json" --argjson am "$app_json" | sort -u)
  tpl_names_check "$rprof" ${rnames[@]+"${rnames[@]}"} || die "$EX_USAGE" "$TPL_NAMES_ERR"

  # The service must exist on every member; register it from its template if not
  local nn added=()
  for nn in $(jq -r '[.[].node] | .[]' <<< "$outreach_json") $(jq -r '[.[].node] | .[]' <<< "$app_json"); do
    service_exists "$nn" "$SERVICE" && continue
    tpl_path services "$SERVICE" >/dev/null \
      || die "Service '$SERVICE' is not registered on '$nn' and has no template — add it: ca service add $SERVICE --node $nn --template generic --reload '<cmd>'"
    registry_write '(.nodes[] | select(.name == $n) | .services) |= ((. // []) + [{name: $s, template: $s}])' \
      --arg n "$nn" --arg s "$SERVICE"
    added+=("$nn")
  done

  registry_write '
    .routes = ((.routes // []) + [{
      name:             $name,
      domain:           $domain,
      outreach_node:    $om[0].node,
      app_node:         $am[0].node,
      app_ip:           $am[0].ip,
      app_port:         $app_port,
      app_cert_name:    $app_cert,
      outreach_cert:    $om[0].cert,
      outreach_members: $om,
      app_members:      $am,
      service:          $service,
      profile:          $profile,
      created_at:       $ts
    } + (if $group == "" then {} else {group: $group} end)])' \
    --arg name "$NAME" --arg domain "$DOMAIN" --argjson om "$outreach_json" --argjson am "$app_json" \
    --argjson app_port "$((10#$APP_PORT))" --arg app_cert "$APP_CERT_NAME" \
    --arg service "$SERVICE" --arg profile "$PROFILE" --arg ts "$(now_utc)" --arg group "$GROUP"
  [[ "$CA_DRY_RUN" == true ]] && return 0

  if [[ "$CA_JSON" == true ]]; then
    registry_query "$REG_DEFS"' . as $reg | .routes[] | select(.name == $r)
      | {ok: true, route: ., certs: [$reg | all_certs[] | select(.route == $r)]}' -c --arg r "$NAME" | json_print
    return 0
  fi

  [[ "$CA_QUIET" == true ]] && return 0
  (( ${#added[@]} )) && ok "Registered service '$SERVICE' on: ${added[*]} (template: $SERVICE)"
  say "[✓] Route '$NAME' registered"
  say ""
  say "  Domain:    $DOMAIN"
  jq -r '.[] | "  Outreach:  \(.node)  → client cert \(.cert)"' <<< "$outreach_json"
  jq -r --argjson p "$APP_PORT" '.[] | "  App:       \(.node) (\(.ip):\($p))  → server cert \(.cert)"' <<< "$app_json"
  say "  Service:   $SERVICE   Profile: $PROFILE"
  if [[ "$(jq length <<< "$outreach_json")" -gt 1 || "$(jq length <<< "$app_json")" -gt 1 ]]; then
    say "  Pools renew one node at a time; a failing member halts the rest of its pool."
  fi
  say ""
  say "  Issue now:       ca renew --route $NAME"
  say "  Config to paste: ca route snippet $NAME"
}

# ca route member add|rm <route> --outreach <node> | --app <node[:ip]>
route_member() {
  local ACTION="${1:-}"
  case "$ACTION" in
    add|rm) shift ;;
    -h|--help|"") echo "Usage: ca route member add|rm <route> --outreach <node> | --app <node[:ip]>"; exit "$EX_OK" ;;
    *) err "Usage: ca route member add|rm <route> --outreach <node> | --app <node[:ip]>"; exit "$EX_USAGE" ;;
  esac
  local NAME OUTREACH APP
  cli_begin "route member $ACTION" "$([[ "$ACTION" == add ]] && echo "Add a node to a route's outreach or app pool." || echo "Take a node out of a route's pool (its certs stay on the node until removed by hand).")" "json dry-run yes"
  cli_arg NAME
  cli_opt --name     name! NAME     "Route name"
  cli_opt --outreach str   OUTREACH "Outreach node"
  cli_opt --app      str   APP      "App node$([[ "$ACTION" == add ]] && echo ", optionally name:ip")"
  cli_parse "$@"
  [[ -n "$OUTREACH" || -n "$APP" ]] || _cli_usage_error "Give --outreach <node> or --app <node>"
  [[ -z "$OUTREACH" || -z "$APP" ]] || _cli_usage_error "Give one of --outreach and --app, not both"

  registry_require
  registry_lock
  route_exists "$NAME" || die "Route '$NAME' not found"
  local role="outreach" node="$OUTREACH" ip=""
  [[ -z "$APP" ]] || { role="app"; node="$APP"; }
  if [[ "$node" == *:* ]]; then ip="${node#*:}" node="${node%%:*}"; fi
  valid_name "$node" || die "$EX_USAGE" "'$node' is not a valid node name"

  local route members_key base_cert
  route="$(registry_query "$REG_DEFS"'.routes[] | select(.name == $r) | route_materialize' -c --arg r "$NAME")"
  members_key="${role}_members"
  if [[ "$ACTION" == add ]]; then
    node_exists "$node" || die "Node '$node' not enrolled — run: ca node add $node ..."
    jq -e --arg k "$members_key" --arg n "$node" '.[$k] | map(.node) | index($n) | not' <<< "$route" >/dev/null \
      || die "'$node' is already in the $role pool of route '$NAME'"
    base_cert="$(jq -r 'if $role == "outreach" then "outreach_\(.domain)" else .app_cert_name end' --arg role "$role" <<< "$route")"
    local id="${base_cert}-$node" service
    valid_cert_id "$id" || die "$EX_USAGE" "'$id' is not usable as a file name"
    cert_exists "$id" && die "A cert named '$id' already exists"
    [[ "$role" == outreach || -n "$ip" ]] || ip="$(registry_query '.nodes[] | select(.name == $n) | .ip' --arg n "$node")"
    local mprof mnames=()
    mprof="$(tpl_profile "$(jq -r '.profile // "default"' <<< "$route")")" || exit "$EX_USAGE"
    if [[ "$role" == outreach ]]; then
      mnames=("$(jq -r .domain <<< "$route")" "$(registry_query '.nodes[] | select(.name == $n) | .ip // empty' --arg n "$node")")
    else
      mnames=("$(jq -r .app_cert_name <<< "$route")" "$ip")
    fi
    tpl_names_check "$mprof" "${mnames[@]}" || die "$EX_USAGE" "$TPL_NAMES_ERR"
    [[ "$role" == outreach ]] || valid_host "$ip" || die "$EX_USAGE" "'$ip' is not a valid address for '$node' (give name:ip)"
    service="$(jq -r '.service // "nginx"' <<< "$route")"
    if ! service_exists "$node" "$service"; then
      tpl_path services "$service" >/dev/null || die "Service '$service' is not registered on '$node' and has no template — ca service add $service --node $node ..."
      registry_write '(.nodes[] | select(.name == $n) | .services) |= ((. // []) + [{name: $s, template: $s}])' --arg n "$node" --arg s "$service"
    fi
    registry_write "$REG_DEFS"'
      (.routes[] | select(.name == $r)) |= (
        route_materialize
        | .[$k] += [({node: $n, cert: $c} + (if $role == "app" then {ip: $ip} else {} end))])' \
      --arg r "$NAME" --arg k "$members_key" --arg n "$node" --arg c "$id" --arg role "$role" --arg ip "$ip"
    [[ "$CA_DRY_RUN" == true ]] && return 0
    [[ "$CA_JSON" == true ]] && { json_out '{ok: true, route: $r, role: $role, node: $n, cert: $c}' --arg r "$NAME" --arg role "$role" --arg n "$node" --arg c "$id"; return 0; }
    ok "'$node' joined the $role pool of '$NAME' (cert $id)"
    say "    Issue now:       ca renew --cert $id"
    say "    Config to paste: ca route snippet $NAME --node $node   (and refresh the other end's snippet)"
  else
    jq -e --arg k "$members_key" --arg n "$node" '.[$k] | map(.node) | index($n) != null' <<< "$route" >/dev/null \
      || die "'$node' is not in the $role pool of route '$NAME'"
    jq -e --arg k "$members_key" '.[$k] | length > 1' <<< "$route" >/dev/null \
      || die "'$node' is the only $role node of route '$NAME' — remove the route instead: ca route rm $NAME"
    local cert
    cert="$(jq -r --arg k "$members_key" --arg n "$node" '.[$k][] | select(.node == $n) | .cert' <<< "$route")"
    [[ "$CA_DRY_RUN" == true ]] || confirm "Take '$node' out of the $role pool of '$NAME'?" || { say "Aborted."; return 0; }
    registry_write "$REG_DEFS"'
      (.routes[] | select(.name == $r)) |= (
        route_materialize
        | .[$k] |= map(select(.node != $n))
        | .outreach_node = .outreach_members[0].node | .outreach_cert = .outreach_members[0].cert
        | .app_node = .app_members[0].node | .app_ip = .app_members[0].ip)' \
      --arg r "$NAME" --arg k "$members_key" --arg n "$node"
    [[ "$CA_DRY_RUN" == true ]] && return 0
    state_write 'del(.certs[$id])' --arg id "$cert"
    [[ "$CA_JSON" == true ]] && { json_out '{ok: true, route: $r, role: $role, node: $n, removed_cert: $c}' --arg r "$NAME" --arg role "$role" --arg n "$node" --arg c "$cert"; return 0; }
    ok "'$node' left the $role pool of '$NAME'"
    say "    Its cert '$cert' stays on the node until removed by hand; take it out of the proxy config first."
  fi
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
  jq -c --argjson st "$(state_query '.certs' -c)" "$REG_DEFS"'
    map(. as $r | ([route_outreach($r)[].cert, route_apps($r)[].cert] | map($st[.].last_success // null)) as $times
        | . + {outreach_nodes: (route_outreach($r) | map(.node)), app_nodes: (route_apps($r) | map(.node)),
               last_renewed: (if any($times[]; . == null) then null else ($times | min) end)})' <<< "$1"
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
    jq -r '.[] | [.name + (if .enabled == false then " (disabled)" else "" end), .domain, (.outreach_nodes | join(",")),
                  "\(.app_nodes | join(",")) (:\(.app_port))", (.service // "nginx"), (.profile // "default"),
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
    "  outreach pool: \(.outreach_nodes | join(", "))    app pool: \(.app_nodes | join(", "))  (port \(.app_port))",
    "  service: \(.service // "nginx")   profile: \(.profile // "default")   created: \(.created_at // "-")",
    "",
    ($c[] | "  \(.role | (. + "        ")[0:9]) \(.node | (. + "                ")[0:16]) \(.id)  (\(.type); sans \(.sans | join(",")))",
            "            last success: \(.state.last_success // "never")   expires: \(.state.not_after // "-")"
            + (if (.state.last_error // null) != null then "\n            ✗ last error: \(.state.last_error)" else "" end)),
    "",
    "  Config for both ends: ca route snippet \(.name)"' <<< "$route"
}

route_snippet() {
  local NAME ROLE NODE INSTALL
  cli_begin "route snippet" "Render the config each node of a route needs, or --install ca's part of it on the nodes." "json dry-run"
  cli_arg NAME
  cli_opt --name    name! NAME    "Route name"
  cli_opt --role    str   ROLE    "outreach | app (default: both)"
  cli_opt --node    name  NODE    "Only this member node"
  cli_opt --install bool  INSTALL "Write ca's part (TLS settings, the app pool) as include files on the nodes and reload; the node must allow it (allow_config = yes)"
  cli_example "ca route snippet web --role app > /tmp/app.conf"
  cli_example "ca route snippet web --node edge-2"
  cli_example "ca route snippet web --install --dry-run"
  cli_parse "$@"
  [[ -z "$ROLE" || "$ROLE" =~ ^(outreach|app)$ ]] || _cli_usage_error "--role must be outreach or app"
  registry_require
  route_exists "$NAME" || die "Route '$NAME' not found"
  REMOTE_CERT_DIR="/etc/certs"
  [[ -f "$CA_CONF" ]] && core_load_config

  local route service roles=(outreach app) r f out=() rendered m member vars
  route="$(registry_query "$REG_DEFS"'.routes[] | select(.name == $r) | route_materialize' -c --arg r "$NAME")"
  service="$(jq -r '.service // "nginx"' <<< "$route")"
  [[ -z "$ROLE" ]] || roles=("$ROLE")
  [[ -z "$NODE" ]] || jq -e --arg n "$NODE" '(.outreach_members + .app_members) | map(.node) | index($n) != null' <<< "$route" >/dev/null \
    || die "$EX_PRECOND" "'$NODE' is not part of route '$NAME'"

  # variables every snippet shares; each member's snippet overrides its own node and cert
  local base
  base="$(jq -c --arg dir "$REMOTE_CERT_DIR" '
    {route: .name, domain, app_port: (.app_port | tostring), app_cert: .app_cert_name,
     cert_dir: $dir, ca_file: "root_ca.crt",
     outreach_node: (.outreach_members | map(.node) | join(",")), app_node: (.app_members | map(.node) | join(",")),
     outreach_cert: .outreach_members[0].cert, app_cert_file: .app_members[0].cert, app_ip: .app_members[0].ip,
     app_count: (.app_members | length), outreach_members, app_members,
     app_target: (if (.app_members | length) > 1 then "\(.name)_app" else "\(.app_members[0].ip):\(.app_port)" end)}' <<< "$route")"

  if [[ "$INSTALL" == true ]]; then
    _route_snippet_install "$route" "$base" "$service" "$NODE" "${roles[@]}"
    return
  fi

  for r in "${roles[@]}"; do
    f="$(tpl_path snippets "$service/$r")" \
      || die "$EX_PRECOND" "No snippet template for service '$service' role '$r' — add $CA_TEMPLATE_DIR/snippets/$service/$r.tmpl"
    while IFS= read -r member; do
      m="$(jq -r .node <<< "$member")"
      [[ -z "$NODE" || "$NODE" == "$m" ]] || continue
      if [[ "$r" == outreach ]]; then
        vars="$(jq -c --argjson m "$member" '. + {outreach_node: $m.node, outreach_cert: $m.cert}' <<< "$base")"
      else
        vars="$(jq -c --argjson m "$member" '. + {app_node: $m.node, app_cert_file: $m.cert, app_ip: $m.ip}' <<< "$base")"
      fi
      rendered="$(tpl_render "$f" "$vars")" || exit "$EX_PRECOND"
      out+=("$(jq -nc --arg role "$r" --arg node "$m" --arg cert "$(jq -r .cert <<< "$member")" --arg t "$f" --arg s "$rendered" \
               '{role: $role, node: $node, cert: $cert, template: $t, snippet: $s}')")
    done < <(jq -c --arg k "${r}_members" '.[$k][]' <<< "$route")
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

# _snippet_parts <service> <role> — the include-file parts this service has for a role
# (templates/snippets/<service>/<role>.<part>.inc.tmpl, overrides merged in)
_snippet_parts() {
  local d f
  for d in "$CA_CODE_DIR/templates/snippets/$1" "$CA_TEMPLATE_DIR/snippets/$1"; do
    for f in "$d/$2".*.inc.tmpl; do
      [[ -f "$f" ]] || continue
      f="${f##*/}"; f="${f#"$2".}"; printf '%s\n' "${f%.inc.tmpl}"
    done
  done | sort -u
}

# _route_snippet_install <route-json> <vars-json> <service> <only-node> <role>...
_route_snippet_install() {
  local route="$1" base="$2" service="$3" only="$4"; shift 4
  local name inc r part f member m vars rendered tpl file reply state target results=() fails=0 n_files=0
  local -A hints=()
  name="$(jq -r .name <<< "$route")"
  inc="$(tpl_service "$service" 2>/dev/null | jq -r '.include_dir // empty')"
  [[ -n "$inc" ]] || die "$EX_PRECOND" "The '$service' template has no include_dir, so its config cannot be installed — paste it instead: ca route snippet $name"
  base="$(jq -c --arg d "$inc" '. + {include_dir: $d}' <<< "$base")"

  for r in "$@"; do
    local parts=()
    mapfile -t parts < <(_snippet_parts "$service" "$r")
    (( ${#parts[@]} )) || die "$EX_PRECOND" "No install templates for '$service' ($r): add $CA_TEMPLATE_DIR/snippets/$service/$r.<part>.inc.tmpl, or paste: ca route snippet $name"
    while IFS= read -r member; do
      m="$(jq -r .node <<< "$member")"
      [[ -z "$only" || "$only" == "$m" ]] || continue
      if [[ "$r" == outreach ]]; then vars="$(jq -c --argjson m "$member" '. + {outreach_node: $m.node, outreach_cert: $m.cert}' <<< "$base")"
      else vars="$(jq -c --argjson m "$member" '. + {app_node: $m.node, app_cert_file: $m.cert, app_ip: $m.ip}' <<< "$base")"; fi
      tpl="$(registry_query 'first(.nodes[] | select(.name == $n) | .services[]? | select(.name == $s)) | .template // .name' --arg n "$m" --arg s "$service")"
      for part in "${parts[@]}"; do
        f="$(tpl_path snippets "$service/$r.$part.inc")" || continue
        rendered="$(tpl_render "$f" "$vars")" || exit "$EX_PRECOND"
        file="$name.$part.conf"
        n_files=$((n_files + 1))
        if [[ "$CA_DRY_RUN" == true ]]; then
          say "── $m: $inc/$file"
          say "$rendered"
          say ""
          results+=("$(jq -nc --arg n "$m" --arg f "$inc/$file" --arg c "$rendered" '{node: $n, file: $f, dry_run: true, content: $c}')")
          continue
        fi
        if ! node_is_agent "$m"; then
          err "$m: no agent — install it first (ca node upgrade $m)"; fails=$((fails + 1))
          results+=("$(jq -nc --arg n "$m" --arg f "$inc/$file" '{node: $n, file: $f, ok: false, error: "no agent"}')"); continue
        fi
        if reply="$(agent_call "$m" config "$service" "$tpl" "$file" <<< "$rendered" 2>&1)"; then
          IFS='|' read -r _ _ state target <<< "$(grep '^CONFIG|' <<< "$reply" | tail -1)"
          ok "$m: ${target:-$inc/$file} ($state)"
          # each file's first line says where it is included: show that once per kind of file
          hints["$r.$part"]="$r: $(head -1 <<< "$rendered" | sed -E 's/^#[^:]*: //')"
          results+=("$(jq -nc --arg n "$m" --arg f "${target:-$inc/$file}" --arg s "$state" '{node: $n, file: $f, ok: true, state: $s}')")
        else
          err "$m: $file: $(grep -v '^[[:space:]]*$' <<< "$reply" | tail -1 | sed 's/^\[✗\] //')"; fails=$((fails + 1))
          results+=("$(jq -nc --arg n "$m" --arg f "$inc/$file" --arg e "$(tail -1 <<< "$reply")" '{node: $n, file: $f, ok: false, error: $e}')")
        fi
      done
    done < <(jq -c --arg k "${r}_members" '.[$k][]' <<< "$route")
  done
  (( n_files )) || die "$EX_PRECOND" "Nothing to install (no member matches)"

  if [[ "$CA_JSON" == true ]]; then
    printf '%s\n' "${results[@]}" | jq -sc --arg r "$name" --arg s "$service" --arg d "$inc" \
      '{route: $r, service: $s, include_dir: $d, files: .}' | json_print
  elif [[ "$CA_DRY_RUN" == true ]]; then
    say "[dry-run] nothing installed"
  elif (( ${#hints[@]} )); then
    say ""
    say "  The files only take effect where your config includes them (once; ca keeps them current):"
    local h
    for h in "${!hints[@]}"; do say "    ${hints[$h]}"; done | sort
  fi
  (( fails == 0 )) || return "$EX_FAIL"
}
