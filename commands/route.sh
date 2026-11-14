#!/bin/bash
# commands/route.sh — ca route add | rm | ls | show
#
# A route is an mTLS link: the outreach node's nginx proxies to the app
# node's nginx, each presenting a cert from this CA. 'ca renew' issues the
# pair (outreach client cert + app server cert) and pushes the CA chain.

route_usage() {
  cat <<USAGE_EOF

Usage:
  ca route add <name> --domain <domain> --outreach <node> --app <node> --app-ip <ip> [--app-port <port>] [--app-cert-name <name>]
  ca route rm <name>
  ca route ls
  ca route show <name>

Run 'ca route <verb> --help' for flags.

USAGE_EOF
}

route_add() {
  local NAME DOMAIN OUTREACH APP APP_IP APP_PORT APP_CERT_NAME
  cli_begin "route add" "Register an mTLS route; 'ca renew --route <name>' issues its cert pair." "json dry-run"
  cli_arg NAME
  cli_opt --name          name!  NAME          "Short name for the route (e.g. entertainment)"
  cli_opt --domain        name!  DOMAIN        "Public domain or internal hostname"
  cli_opt --outreach      name!  OUTREACH      "Outreach node (must be enrolled)"
  cli_opt --app           name!  APP           "App node (must be enrolled)"
  cli_opt --app-ip        host!  APP_IP        "IP of the app node (SAN on the app cert)"
  cli_opt --app-port      port   APP_PORT      "Port the app listens on for mTLS" 8443
  cli_opt --app-cert-name name   APP_CERT_NAME "CN/SAN of the app cert; must match proxy_ssl_name (default: app_<name>)"
  cli_example "ca route add entertainment --domain entertainment.example.com --outreach outreach-01 --app app-01 --app-ip 192.168.1.50"
  cli_parse "$@"

  [[ -n "$APP_CERT_NAME" ]] || APP_CERT_NAME="app_${NAME}"
  local OUTREACH_CERT_NAME="outreach_${DOMAIN}"

  registry_require
  registry_lock
  node_exists "$OUTREACH" || die "Outreach node '$OUTREACH' not enrolled — run: ca node add $OUTREACH ..."
  node_exists "$APP"      || die "App node '$APP' not enrolled — run: ca node add $APP ..."
  route_exists "$NAME"    && die "Route '$NAME' already exists"
  registry_has 'any(.routes[]?; .domain == $d)' --arg d "$DOMAIN" && die "Domain '$DOMAIN' already has a route"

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
      created_at:    $ts,
      last_renewed:  null
    }])' \
    --arg name "$NAME" --arg domain "$DOMAIN" --arg outreach "$OUTREACH" \
    --arg app "$APP" --arg app_ip "$APP_IP" --argjson app_port "$((10#$APP_PORT))" \
    --arg app_cert "$APP_CERT_NAME" --arg outreach_cert "$OUTREACH_CERT_NAME" --arg ts "$(now_utc)"
  [[ "$CA_DRY_RUN" == true ]] && return 0

  if [[ "$CA_JSON" == true ]]; then
    registry_query '.routes[] | select(.name == $r) | {ok: true, route: .}' -c --arg r "$NAME" | json_print
    return 0
  fi

  [[ "$CA_QUIET" == true ]] && return 0
  local outreach_ip
  outreach_ip="$(node_field "$OUTREACH" .ip)"
  cat <<SUMMARY
[✓] Route '$NAME' registered

  Domain:        $DOMAIN
  Outreach:      $OUTREACH ($outreach_ip)
  App:           $APP ($APP_IP:$APP_PORT)

  Cert pair that will be generated:
  outreach cert: $OUTREACH_CERT_NAME.crt  → pushed to $OUTREACH
  app cert:      $APP_CERT_NAME.crt        → pushed to $APP
  root CA:       root_ca.crt               → pushed to both

  Issue now:  ca renew --route $NAME

  Nginx snippets for reference:

  [outreach nginx — proxy block]
    proxy_ssl_certificate         /etc/certs/$OUTREACH_CERT_NAME.crt;
    proxy_ssl_certificate_key     /etc/certs/$OUTREACH_CERT_NAME.key;
    proxy_ssl_trusted_certificate /etc/certs/root_ca.crt;
    proxy_ssl_verify              on;
    proxy_ssl_name                "$APP_CERT_NAME";
    proxy_ssl_server_name         on;

  [app nginx — server block listening on $APP_PORT]
    ssl_certificate           /etc/certs/$APP_CERT_NAME.crt;
    ssl_certificate_key       /etc/certs/$APP_CERT_NAME.key;
    ssl_client_certificate    /etc/certs/root_ca.crt;
    ssl_verify_client         on;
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
  registry_write '.routes |= map(select(.name != $r))' --arg r "$NAME"
  [[ "$CA_DRY_RUN" == true ]] && return 0
  [[ "$CA_JSON" == true ]] && { json_out '{ok: true, removed: $r}' --arg r "$NAME"; return 0; }
  ok "Route '$NAME' removed"
}

route_ls() {
  cli_begin "route ls" "List mTLS routes." "json"
  cli_parse "$@"
  registry_require
  if [[ "$CA_JSON" == true ]]; then registry_query '[.routes[]?]' -c | json_print; return 0; fi
  local rows
  rows="$(registry_query '.routes[]? | [.name, .domain, .outreach_node, "\(.app_node) (\(.app_ip):\(.app_port))", (.last_renewed // "never")] | @tsv')"
  [[ -z "$rows" ]] && { say "  No routes yet — see: ca route add --help"; return 0; }
  { printf 'NAME\tDOMAIN\tOUTREACH\tAPP\tLAST RENEWED\n'; printf '%s\n' "$rows"; } | column -t -s $'\t'
}

route_show() {
  local NAME
  cli_begin "route show" "Show one route and the certs it issues." "json"
  cli_arg NAME
  cli_opt --name name! NAME "Route name"
  cli_parse "$@"
  registry_require
  route_exists "$NAME" || die "Route '$NAME' not found"
  if [[ "$CA_JSON" == true ]]; then
    registry_query '.routes[] | select(.name == $r)' -c --arg r "$NAME" | json_print
    return 0
  fi
  registry_query '.routes[] | select(.name == $r) |
    "  \(.name)  →  \(.domain)",
    "  outreach:     \(.outreach_node)   cert: \(.outreach_cert).crt (client)",
    "  app:          \(.app_node) \(.app_ip):\(.app_port)   cert: \(.app_cert_name).crt (server)",
    "  created:      \(.created_at // "-")",
    "  last renewed: \(.last_renewed // "never")"' --arg r "$NAME"
}
