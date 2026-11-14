#!/bin/bash
# commands/add-route.sh

set -euo pipefail

SCRIPT_DIR="${CA_HOME:-/opt/ca}"
# shellcheck source=../lib/registry.sh
source "$SCRIPT_DIR/lib/registry.sh"

usage() {
  cat <<EOF
Usage:
  ca add-route --name <name> --domain <domain> \\
               --outreach <node> --app <node> \\
               --app-ip <ip> [--app-port <port>] \\
               [--app-cert-name <name>]

Flags:
  --name            Short name for this route (e.g. entertainment)
  --domain          Public domain or internal hostname (e.g. entertainment.linuxguy.tech)
  --outreach        Outreach node name (must be enrolled)
  --app             App node name (must be enrolled)
  --app-ip          IP of the app node (used as SAN on app cert)
  --app-port        Port app node listens on for mTLS (default: 8443)
  --app-cert-name   CN/SAN for app cert (default: app_<name>)
                    Must match proxy_ssl_name in outreach nginx config

Examples:
  ca add-route --name entertainment \\
               --domain entertainment.linuxguy.tech \\
               --outreach outreach-01 --app app-01 \\
               --app-ip 192.168.1.50

  ca add-route --name database \\
               --domain database.linuxguy.tech \\
               --outreach outreach-01 --app db-01 \\
               --app-ip 192.168.1.199 --app-port 8443 \\
               --app-cert-name app_database
EOF
  exit 0
}

NAME="" DOMAIN="" OUTREACH="" APP="" APP_IP="" APP_PORT="8443" APP_CERT_NAME=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --name)          NAME="$2";          shift 2 ;;
    --domain)        DOMAIN="$2";        shift 2 ;;
    --outreach)      OUTREACH="$2";      shift 2 ;;
    --app)           APP="$2";           shift 2 ;;
    --app-ip)        APP_IP="$2";        shift 2 ;;
    --app-port)      APP_PORT="$2";      shift 2 ;;
    --app-cert-name) APP_CERT_NAME="$2"; shift 2 ;;
    --help|-h) usage ;;
    *) echo "[✗] Unknown flag: $1"; usage ;;
  esac
done

[[ -z "$NAME"     ]] && echo "[✗] --name required"     && exit 1
[[ -z "$DOMAIN"   ]] && echo "[✗] --domain required"   && exit 1
[[ -z "$OUTREACH" ]] && echo "[✗] --outreach required" && exit 1
[[ -z "$APP"      ]] && echo "[✗] --app required"      && exit 1
[[ -z "$APP_IP"   ]] && echo "[✗] --app-ip required"   && exit 1

[[ -z "$APP_CERT_NAME" ]] && APP_CERT_NAME="app_${NAME}"
OUTREACH_CERT_NAME="outreach_${DOMAIN}"
TIMESTAMP="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

if ! [[ "$APP_PORT" =~ ^[0-9]+$ ]] || (( APP_PORT < 1 || APP_PORT > 65535 )); then
  echo "[✗] --app-port must be a number between 1 and 65535"
  exit 1
fi

# Route and cert names become filenames under /etc/certs on the nodes
for v in "$NAME" "$DOMAIN" "$APP_CERT_NAME"; do
  if ! [[ "$v" =~ ^[A-Za-z0-9._-]+$ ]]; then
    echo "[✗] Invalid name '$v' — use letters, digits, '.', '_' or '-'"
    exit 1
  fi
done

registry_require
registry_lock

if ! registry_has 'any(.nodes[]?; .name == $n)' --arg n "$OUTREACH"; then
  echo "[✗] Outreach node '$OUTREACH' not enrolled — run: ca add-node --name $OUTREACH ..."
  exit 1
fi

if ! registry_has 'any(.nodes[]?; .name == $n)' --arg n "$APP"; then
  echo "[✗] App node '$APP' not enrolled — run: ca add-node --name $APP ..."
  exit 1
fi

if registry_has 'any(.routes[]?; .name == $r)' --arg r "$NAME"; then
  echo "[✗] Route '$NAME' already exists"
  exit 1
fi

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
  --arg app "$APP" --arg app_ip "$APP_IP" --argjson app_port "$APP_PORT" \
  --arg app_cert "$APP_CERT_NAME" --arg outreach_cert "$OUTREACH_CERT_NAME" \
  --arg ts "$TIMESTAMP"

OUTREACH_IP="$(registry_query '.nodes[] | select(.name == $n) | .ip' --arg n "$OUTREACH")"

cat <<SUMMARY
[✓] Route '$NAME' registered

  Domain:        $DOMAIN
  Outreach:      $OUTREACH ($OUTREACH_IP)
  App:           $APP ($APP_IP:$APP_PORT)

  Cert pair that will be generated:
  outreach cert: $OUTREACH_CERT_NAME.crt  → pushed to $OUTREACH
  app cert:      $APP_CERT_NAME.crt        → pushed to $APP
  root CA:       root_ca.crt               → pushed to both

  Issue now:  ca renew --route $NAME
  Or wait for the next scheduled renewal.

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
