#!/bin/bash
# commands/renew.sh
# ca renew --node <name>
# ca renew --route <name>
# ca renew --domain <domain>
# ca renew --all
#
# Each route renews in its own subshell: a failure (unreachable node, scp
# error, failed reload) is recorded and the run moves on to the next route.
# Exit codes: 0 all routes renewed · 1 some failed · 2 all failed
#             3 precondition failed (config, CA key, lock, unknown target)

set -euo pipefail

SCRIPT_DIR="${CA_HOME:-/opt/ca}"
CA_CONF="$SCRIPT_DIR/config/ca.conf"
RENEW_LOCK="$SCRIPT_DIR/config/.renew.lock"
# shellcheck source=../lib/registry.sh
source "$SCRIPT_DIR/lib/registry.sh"

[[ ! -f "$CA_CONF"  ]] && echo "[✗] CA config not found — has install.sh been run?" && exit 3
[[ ! -f "$REGISTRY" ]] && echo "[✗] Registry not found" && exit 3

# shellcheck source=/dev/null
source "$CA_CONF"

usage() {
  cat <<USAGE_EOF
Usage:
  ca renew --route <name>      Renew the mTLS cert pair for a route
  ca renew --node <name>       Renew all routes touching a node
  ca renew --domain <domain>   Renew the route for a domain
  ca renew --all               Renew every route

Exit codes: 0 all renewed, 1 some failed, 2 all failed, 3 precondition failed
USAGE_EOF
  exit 0
}

NODE="" ROUTE="" DOMAIN="" ALL=false

while [[ $# -gt 0 ]]; do
  case "$1" in
    --node)    NODE="$2";   shift 2 ;;
    --route)   ROUTE="$2";  shift 2 ;;
    --domain)  DOMAIN="$2"; shift 2 ;;
    --all)     ALL=true;    shift ;;
    --help|-h) usage ;;
    *) echo "[✗] Unknown flag: $1"; usage ;;
  esac
done

[[ -z "$NODE" && -z "$ROUTE" && -z "$DOMAIN" && "$ALL" == false ]] && usage

# Only one renew at a time — a cron run overlapping a manual run would
# otherwise issue and push the same certs twice, racing each other.
command -v flock >/dev/null 2>&1 || { echo "[✗] flock (util-linux) is required"; exit 3; }
exec {RENEW_LOCK_FD}>"$RENEW_LOCK"
if ! flock -n "$RENEW_LOCK_FD"; then
  echo "[✗] Another 'ca renew' is already running — exiting"
  exit 3
fi

# Required config values from ca.conf.
# CA_CHAIN is what nodes receive as root_ca.crt. Installs before v0.1.1 never
# wrote it, so fall back to the CA certificate that signs the leaves.
: "${CA_KEY_ENC:?CA_KEY_ENC is not set in $CA_CONF}"
: "${CA_PASS_FILE:?CA_PASS_FILE is not set in $CA_CONF}"
: "${CA_CERT:?CA_CERT is not set in $CA_CONF}"
: "${LOCAL_CERT_DIR:?LOCAL_CERT_DIR is not set in $CA_CONF}"
: "${REMOTE_CERT_DIR:?REMOTE_CERT_DIR is not set in $CA_CONF}"
CA_CHAIN="${CA_CHAIN:-$CA_CERT}"
[[ ! -f "$CA_KEY_ENC"   ]] && echo "[✗] Encrypted CA key not found: $CA_KEY_ENC" && exit 3
[[ ! -f "$CA_PASS_FILE" ]] && echo "[✗] CA password file not found: $CA_PASS_FILE" && exit 3
[[ ! -f "$CA_CERT"      ]] && echo "[✗] CA certificate not found: $CA_CERT" && exit 3
[[ ! -f "$CA_CHAIN"     ]] && echo "[✗] CA chain certificate not found: $CA_CHAIN" && exit 3

# Decrypt the custom openssl-enc encrypted CA key blob into a temporary key,
# then normalize it into an unencrypted PEM private key that step can read.
# This avoids all interactive password prompts.
PLAINTEXT_KEY_RAW=$(mktemp)
PLAINTEXT_KEY=$(mktemp)
chmod 600 "$PLAINTEXT_KEY_RAW" "$PLAINTEXT_KEY"

cleanup_keys() {
  shred -u "$PLAINTEXT_KEY_RAW" "$PLAINTEXT_KEY" 2>/dev/null || rm -f "$PLAINTEXT_KEY_RAW" "$PLAINTEXT_KEY"
}
trap cleanup_keys EXIT

if ! openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -d \
  -in "$CA_KEY_ENC" \
  -out "$PLAINTEXT_KEY_RAW" \
  -pass "file:$CA_PASS_FILE" 2>/dev/null; then
  echo "[✗] Failed to decrypt root CA key. Check CA_PASS_FILE and CA_KEY_ENC."
  exit 3
fi

if ! openssl pkey \
  -in "$PLAINTEXT_KEY_RAW" \
  -passin "file:$CA_PASS_FILE" \
  -out "$PLAINTEXT_KEY"; then
  echo "[✗] Decrypted CA key is not a valid private key PEM after openssl enc decrypt."
  echo "    CA_KEY_ENC may not contain a PEM private key encrypted with openssl enc."
  exit 3
fi

if ! openssl pkey -in "$PLAINTEXT_KEY" -noout >/dev/null 2>&1; then
  echo "[✗] Temporary CA key validation failed."
  exit 3
fi

echo "[✓] Root CA key decrypted and normalized for this run only"

get_node() {
  local node_json
  node_json="$(registry_query '.nodes[] | select(.name == $n)' -c --arg n "$1")"
  if [[ -z "$node_json" ]]; then
    echo "[✗] Node '$1' not found in registry" >&2
    return 1
  fi
  printf '%s\n' "$node_json"
}

# jf <json> <jq-filter> — pull one raw field out of a JSON string
jf() { jq -r "$2" <<< "$1"; }

issue_and_push() {
  local cert_name="$1"
  local cn="$2"
  local sans_json="$3"
  local type="$4"
  local node_ip="$5"
  local node_port="$6"
  local cert_user="$7"
  local node_key="$8"

  local cert_file="${LOCAL_CERT_DIR}/${cert_name}.crt"
  local key_file="${LOCAL_CERT_DIR}/${cert_name}.key"

  mkdir -p "$LOCAL_CERT_DIR"

  local san_flags=()
  while IFS= read -r san; do
    san_flags+=(--san "$san")
  done < <(jq -r '.[]' <<< "$sans_json")

  local eku
  case "$type" in
    server) eku="serverAuth" ;;
    client) eku="clientAuth" ;;
    both)   eku="serverAuth,clientAuth" ;;
    *) echo "[✗] Unknown cert type: $type"; return 1 ;;
  esac

  step certificate create "$cn" \
    "$cert_file" "$key_file" \
    "${san_flags[@]}" \
    --profile leaf \
    --ca "$CA_CERT" \
    --ca-key "$PLAINTEXT_KEY" \
    --no-password \
    --insecure \
    --not-after 25h \
    --set "extendedKeyUsage=${eku}" \
    --force

  echo "    [issued] ${cert_name}.crt  cn=${cn}  type=${type}"

  scp -i "$node_key" \
    -o StrictHostKeyChecking=no \
    -o UserKnownHostsFile=/dev/null \
    -o ConnectTimeout=10 \
    -P "$node_port" \
    "$cert_file" "${cert_user}@${node_ip}:${REMOTE_CERT_DIR}/${cert_name}.crt.tmp"

  scp -i "$node_key" \
    -o StrictHostKeyChecking=no \
    -o UserKnownHostsFile=/dev/null \
    -o ConnectTimeout=10 \
    -P "$node_port" \
    "$key_file" "${cert_user}@${node_ip}:${REMOTE_CERT_DIR}/${cert_name}.key.tmp"

  scp -i "$node_key" \
    -o StrictHostKeyChecking=no \
    -o UserKnownHostsFile=/dev/null \
    -o ConnectTimeout=10 \
    -P "$node_port" \
    "$CA_CHAIN" "${cert_user}@${node_ip}:${REMOTE_CERT_DIR}/root_ca.crt"

  ssh -i "$node_key" \
    -o StrictHostKeyChecking=no \
    -o UserKnownHostsFile=/dev/null \
    -o ConnectTimeout=10 \
    -o BatchMode=yes \
    -p "$node_port" \
    "${cert_user}@${node_ip}" \
    "mv ${REMOTE_CERT_DIR}/${cert_name}.crt.tmp ${REMOTE_CERT_DIR}/${cert_name}.crt && \
     mv ${REMOTE_CERT_DIR}/${cert_name}.key.tmp ${REMOTE_CERT_DIR}/${cert_name}.key"

  echo "    [pushed]  ${cert_name}.crt/.key -> ${node_ip}"
}

reload_nginx() {
  local node_json="$1"
  local ip port cert_user node_key name reload_cmd
  ip=$(jf "$node_json" '.ip')
  port=$(jf "$node_json" '.ssh_port // 22')
  cert_user=$(jf "$node_json" '.cert_user')
  node_key=$(jf "$node_json" '.key')
  name=$(jf "$node_json" '.name')
  reload_cmd=$(jf "$node_json" \
    '(.services // [] | map(select(.name == "nginx")) | first | .reload_cmd) // "sudo /bin/systemctl reload nginx"')

  echo "    [reload]  nginx on $name ($ip)"
  ssh -i "$node_key" \
    -o StrictHostKeyChecking=no \
    -o UserKnownHostsFile=/dev/null \
    -o ConnectTimeout=10 \
    -o BatchMode=yes \
    -p "$port" \
    "${cert_user}@${ip}" \
    "$reload_cmd"
}

renew_route() {
  local route_json="$1"

  local rname domain outreach_node app_node app_ip app_port app_cert outreach_cert
  rname=$(jf "$route_json" '.name')
  domain=$(jf "$route_json" '.domain')
  outreach_node=$(jf "$route_json" '.outreach_node')
  app_node=$(jf "$route_json" '.app_node')
  app_ip=$(jf "$route_json" '.app_ip')
  app_port=$(jf "$route_json" '.app_port')
  app_cert=$(jf "$route_json" '.app_cert_name')
  outreach_cert=$(jf "$route_json" '.outreach_cert')

  echo ""
  echo "[*] Route: $rname  ($domain)"
  echo "    $outreach_node -> $app_node ($app_ip:$app_port)"

  local outreach_json app_json
  outreach_json=$(get_node "$outreach_node")
  app_json=$(get_node "$app_node")

  local outreach_ip outreach_port outreach_user outreach_key
  outreach_ip=$(jf "$outreach_json" '.ip')
  outreach_port=$(jf "$outreach_json" '.ssh_port // 22')
  outreach_user=$(jf "$outreach_json" '.cert_user')
  outreach_key=$(jf "$outreach_json" '.key')

  local app_ssh_port app_user app_key
  app_ssh_port=$(jf "$app_json" '.ssh_port // 22')
  app_user=$(jf "$app_json" '.cert_user')
  app_key=$(jf "$app_json" '.key')

  local outreach_sans app_sans
  outreach_sans=$(jq -nc --arg a "$domain" --arg b "$outreach_ip" '[$a, $b]')
  app_sans=$(jq -nc --arg a "$app_cert" --arg b "$app_ip" '[$a, $b]')

  echo ""
  echo "  -- Outreach client cert --"
  issue_and_push \
    "$outreach_cert" "$domain" "$outreach_sans" "client" \
    "$outreach_ip" "$outreach_port" "$outreach_user" "$outreach_key"

  echo ""
  echo "  -- App server cert --"
  issue_and_push \
    "$app_cert" "$app_cert" "$app_sans" "server" \
    "$app_ip" "$app_ssh_port" "$app_user" "$app_key"

  echo ""
  reload_nginx "$outreach_json"
  reload_nginx "$app_json"

  registry_write '
    (.routes[]? | select(.name == $r) | .last_renewed) = $ts
    | (.nodes[]? | select(.name == $o or .name == $a) | .last_renewed) = $ts' \
    --arg r "$rname" --arg o "$outreach_node" --arg a "$app_node" \
    --arg ts "$(date -u +%Y-%m-%dT%H:%M:%SZ)"

  echo ""
  echo "[✓] Route '$rname' cert pair renewed"
}

# ── Select routes ───────────────────────────────────────────────────────────
echo ""
echo "=== ca renew - $(date -u '+%Y-%m-%d %H:%M:%S UTC') ==="

if [[ "$ALL" == true ]]; then
  echo "[*] Renewing all routes..."
  mapfile -t routes < <(registry_query '.routes[]?' -c)
elif [[ -n "$ROUTE" ]]; then
  mapfile -t routes < <(registry_query '.routes[]? | select(.name == $r)' -c --arg r "$ROUTE")
  [[ ${#routes[@]} -eq 0 ]] && echo "[✗] Route '$ROUTE' not found" && exit 3
elif [[ -n "$NODE" ]]; then
  echo "[*] Renewing all routes touching node: $NODE"
  mapfile -t routes < <(registry_query \
    '.routes[]? | select(.outreach_node == $n or .app_node == $n)' -c --arg n "$NODE")
  [[ ${#routes[@]} -eq 0 ]] && echo "[✗] No routes touch node '$NODE'" && exit 3
else
  mapfile -t routes < <(registry_query '.routes[]? | select(.domain == $d)' -c --arg d "$DOMAIN")
  [[ ${#routes[@]} -eq 0 ]] && echo "[✗] No route found for domain '$DOMAIN'" && exit 3
fi

echo "[*] Found ${#routes[@]} route(s)"

# ── Renew each route in isolation ───────────────────────────────────────────
# The subshell re-enables errexit so any failing step aborts *that* route
# only; the parent records the result and carries on with the next one.
OK=() FAILED=()
for route_json in "${routes[@]}"; do
  route_name=$(jf "$route_json" '.name')
  set +e
  ( set -e; renew_route "$route_json" )
  rc=$?
  set -e
  if (( rc == 0 )); then
    OK+=("$route_name")
  else
    FAILED+=("$route_name")
    echo ""
    echo "[✗] Route '$route_name' failed (exit $rc) — continuing with remaining routes"
  fi
done

echo ""
echo "=== summary: ${#OK[@]} renewed, ${#FAILED[@]} failed ==="
for r in "${FAILED[@]}"; do echo "    [✗] $r"; done

if (( ${#FAILED[@]} == 0 )); then
  exit 0
elif (( ${#OK[@]} > 0 )); then
  exit 1
else
  exit 2
fi
