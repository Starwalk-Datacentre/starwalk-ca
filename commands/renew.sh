#!/bin/bash
# commands/renew.sh — ca renew --route <name> | --node <name> | --domain <d> | --all
#
# Each route renews in its own subshell: a failure (unreachable node, changed
# host key, scp error, failed reload) is recorded and the run moves on.
# Exit codes: 0 all renewed · 1 some failed · 2 all failed · 3 precondition

cmd_renew() {
  local ROUTE NODE DOMAIN ALL
  cli_begin "renew" "Issue and push the mTLS cert pair for routes, isolating failures per route." "json dry-run"
  cli_opt --route  name ROUTE  "Renew one route"
  cli_opt --node   name NODE   "Renew every route touching a node"
  cli_opt --domain name DOMAIN "Renew the route for a domain"
  cli_opt --all    bool ALL    "Renew every route"
  cli_example "ca renew --all"
  cli_example "ca renew --route web --dry-run"
  cli_example "ca renew --all --json | jq '.routes[] | select(.ok | not)'"
  cli_parse "$@"

  local selectors=0
  [[ -n "$ROUTE"  ]] && selectors=$((selectors + 1))
  [[ -n "$NODE"   ]] && selectors=$((selectors + 1))
  [[ -n "$DOMAIN" ]] && selectors=$((selectors + 1))
  [[ "$ALL" == true ]] && selectors=$((selectors + 1))
  (( selectors == 1 )) || _cli_usage_error "Give exactly one of --route, --node, --domain or --all"

  registry_require
  require_cmd jq ssh scp flock

  # ── Select routes ──
  local routes=()
  if [[ "$ALL" == true ]]; then
    mapfile -t routes < <(registry_query '.routes[]?' -c)
  elif [[ -n "$ROUTE" ]]; then
    mapfile -t routes < <(registry_query '.routes[]? | select(.name == $r)' -c --arg r "$ROUTE")
    (( ${#routes[@]} )) || die "$EX_PRECOND" "Route '$ROUTE' not found"
  elif [[ -n "$NODE" ]]; then
    node_exists "$NODE" || die "$EX_PRECOND" "Node '$NODE' not found"
    mapfile -t routes < <(registry_query '.routes[]? | select(.outreach_node == $n or .app_node == $n)' -c --arg n "$NODE")
    (( ${#routes[@]} )) || die "$EX_PRECOND" "No routes touch node '$NODE'"
  else
    mapfile -t routes < <(registry_query '.routes[]? | select(.domain == $d)' -c --arg d "$DOMAIN")
    (( ${#routes[@]} )) || die "$EX_PRECOND" "No route found for domain '$DOMAIN'"
  fi

  if [[ "$CA_DRY_RUN" == true ]]; then
    _renew_dry_run "${routes[@]}"
    return 0
  fi

  # ── One renew at a time ──
  mkdir -p "$CA_RUN_DIR"
  exec {_RENEW_LOCK_FD}>"$CA_RENEW_LOCK"
  flock -n "$_RENEW_LOCK_FD" || die "$EX_PRECOND" "Another 'ca renew' is already running — exiting"

  core_load_config
  require_cmd step openssl
  local v
  for v in CA_KEY_ENC CA_CERT; do
    [[ -n "${!v:-}" ]] || die "$EX_PRECOND" "$v is not set in $CA_CONF"
  done
  [[ -f "$CA_KEY_ENC"   ]] || die "$EX_PRECOND" "Encrypted CA key not found: $CA_KEY_ENC"
  _RENEW_PASS="$(core_ca_passphrase)" || die "$EX_PRECOND" "CA passphrase unavailable (CA_PASS_STORE=${CA_PASS_STORE:-file}, CA_PASS_FILE=${CA_PASS_FILE:-unset})"
  [[ -f "$CA_CERT"      ]] || die "$EX_PRECOND" "CA certificate not found: $CA_CERT"
  [[ -f "$CA_CHAIN"     ]] || die "$EX_PRECOND" "CA chain certificate not found: $CA_CHAIN"
  [[ "$REMOTE_CERT_DIR" =~ ^/[A-Za-z0-9._/-]+$ ]] || die "$EX_PRECOND" "REMOTE_CERT_DIR must be an absolute path: $REMOTE_CERT_DIR"

  _renew_decrypt_key

  local started
  started="$(now_utc)"
  say ""
  say "=== ca renew - $(date -u '+%Y-%m-%d %H:%M:%S UTC') ==="
  info "Found ${#routes[@]} route(s)"

  # ── Renew each route in isolation ──
  # The subshell re-enables errexit so any failing step aborts *that* route
  # only; the parent records the result and carries on with the next one.
  local route_json name rc results=() ok_n=0 fail_n=0 errlog err_line nodes_touched=()
  errlog="$(mktemp)"
  for route_json in "${routes[@]}"; do
    name="$(jq -r .name <<< "$route_json")"
    : > "$errlog"
    set +e
    ( set -e; _renew_route "$route_json" ) 2> >(tee -a "$errlog" >&2)
    rc=$?
    wait $! 2>/dev/null
    set -e
    nodes_touched+=("$(jq -r .outreach_node <<< "$route_json")" "$(jq -r .app_node <<< "$route_json")")
    if (( rc == 0 )); then
      ok_n=$((ok_n + 1))
      results+=("$(jq -nc --arg n "$name" '{name: $n, ok: true, exit_code: 0}')")
    else
      fail_n=$((fail_n + 1))
      err_line="$(sed 's/\x1b\[[0-9;]*m//g; s/^\[✗\] //' "$errlog" | grep -v '^[[:space:]]*$' | tail -1 || true)"
      results+=("$(jq -nc --arg n "$name" --argjson rc "$rc" --arg e "${err_line:-exit $rc}" \
        '{name: $n, ok: false, exit_code: $rc, error: $e}')")
      say ""
      err "Route '$name' failed (exit $rc) — continuing with remaining routes"
    fi
  done
  rm -f "$errlog"

  local n
  while IFS= read -r n; do [[ -n "$n" ]] && node_close "$n"; done < <(printf '%s\n' "${nodes_touched[@]}" | sort -u)

  say ""
  say "=== summary: $ok_n renewed, $fail_n failed ==="
  (( fail_n )) && printf '%s\n' "${results[@]}" | jq -r 'select(.ok | not) | "    [✗] \(.name): \(.error)"'

  if [[ "$CA_JSON" == true ]]; then
    printf '%s\n' "${results[@]}" | jq -sc --arg s "$started" --arg f "$(now_utc)" \
      '{started: $s, finished: $f, renewed: (map(select(.ok)) | length),
        failed: (map(select(.ok | not)) | length), routes: .}' | json_print
  fi

  if (( fail_n == 0 )); then return "$EX_OK"
  elif (( ok_n > 0 )); then return "$EX_FAIL"
  else return "$EX_ALLFAIL"; fi
}

_renew_dry_run() {
  local r
  say "[dry-run] would renew $# route(s) — nothing is issued, pushed or reloaded:"
  for r in "$@"; do
    jq -r '"  \(.name): \(.outreach_cert).crt → \(.outreach_node) (client),  \(.app_cert_name).crt → \(.app_node) (server)"' <<< "$r"
  done
  if [[ "$CA_JSON" == true ]]; then
    printf '%s\n' "$@" | jq -sc '{dry_run: true, routes: map({name, outreach_node, app_node, certs: [.outreach_cert, .app_cert_name]})}' | json_print
  fi
}

# Decrypt the openssl-enc encrypted CA key into a temp PEM for this run only.
_renew_decrypt_key() {
  PLAINTEXT_KEY_RAW="$(mktemp "$CA_RUN_DIR/key.XXXXXX")" PLAINTEXT_KEY="$(mktemp "$CA_RUN_DIR/key.XXXXXX")"
  chmod 600 "$PLAINTEXT_KEY_RAW" "$PLAINTEXT_KEY"
  trap '_renew_cleanup_keys' EXIT
  # The passphrase reaches openssl on stdin: never in argv, never on disk
  openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -d \
      -in "$CA_KEY_ENC" -out "$PLAINTEXT_KEY_RAW" -pass stdin <<< "$_RENEW_PASS" 2>/dev/null \
    || die "$EX_PRECOND" "Failed to decrypt the CA key — wrong passphrase or damaged $CA_KEY_ENC"
  openssl pkey -in "$PLAINTEXT_KEY_RAW" -passin stdin -out "$PLAINTEXT_KEY" <<< "$_RENEW_PASS" 2>/dev/null \
    || die "$EX_PRECOND" "Decrypted CA key is not a valid private key PEM"
  openssl pkey -in "$PLAINTEXT_KEY" -noout >/dev/null 2>&1 || die "$EX_PRECOND" "Temporary CA key validation failed"
  unset _RENEW_PASS
  ok "CA key decrypted for this run only"
}

_renew_cleanup_keys() {
  shred -u "$PLAINTEXT_KEY_RAW" "$PLAINTEXT_KEY" 2>/dev/null || rm -f "$PLAINTEXT_KEY_RAW" "$PLAINTEXT_KEY"
}

# _renew_issue_and_push <cert-name> <cn> <sans-json> <type> <node>
_renew_issue_and_push() {
  local cert_name="$1" cn="$2" sans_json="$3" type="$4" node="$5"
  local cert_file="$LOCAL_CERT_DIR/$cert_name.crt" key_file="$LOCAL_CERT_DIR/$cert_name.key"
  local remote_crt="$REMOTE_CERT_DIR/$cert_name.crt" remote_key="$REMOTE_CERT_DIR/$cert_name.key"
  mkdir -p "$LOCAL_CERT_DIR"

  local san_flags=() san eku
  while IFS= read -r san; do san_flags+=(--san "$san"); done < <(jq -r '.[]' <<< "$sans_json")
  case "$type" in
    server) eku="serverAuth" ;;
    client) eku="clientAuth" ;;
    both)   eku="serverAuth,clientAuth" ;;
    *) err "Unknown cert type: $type"; return 1 ;;
  esac

  local step_out
  step_out="$(step certificate create "$cn" "$cert_file" "$key_file" \
    "${san_flags[@]}" \
    --profile leaf --ca "$CA_CERT" --ca-key "$PLAINTEXT_KEY" \
    --no-password --insecure --not-after 25h \
    --set "extendedKeyUsage=${eku}" --force 2>&1)" \
    || { err "step failed to issue $cert_name: $(grep -v '^[[:space:]]*$' <<< "$step_out" | tail -1)"; return 1; }
  say "    [issued]  $cert_name.crt  cn=$cn  type=$type"

  node_scp "$node" "$cert_file" "$remote_crt.tmp"
  node_scp "$node" "$key_file"  "$remote_key.tmp"
  node_scp "$node" "$CA_CHAIN"  "$REMOTE_CERT_DIR/root_ca.crt"
  node_ssh "$node" "mv $(ssh_q "$remote_crt.tmp" "$remote_crt") && mv $(ssh_q "$remote_key.tmp" "$remote_key")"
  say "    [pushed]  $cert_name.crt/.key -> $node"
}

_renew_reload() {
  local node="$1" reload_cmd
  reload_cmd="$(node_field "$node" '(.services // [] | map(select(.name == "nginx")) | first | .reload_cmd) // "sudo /usr/bin/systemctl reload nginx"')"
  say "    [reload]  nginx on $node"
  node_ssh "$node" "$reload_cmd"
}

_renew_route() {
  local route_json="$1" rname domain outreach app app_ip app_port app_cert outreach_cert outreach_ip
  IFS=$'\t' read -r rname domain outreach app app_ip app_port app_cert outreach_cert < <(
    jq -r '[.name, .domain, .outreach_node, .app_node, .app_ip, (.app_port | tostring), .app_cert_name, .outreach_cert] | @tsv' <<< "$route_json")

  say ""
  info "Route: $rname  ($domain)"
  say "    $outreach -> $app ($app_ip:$app_port)"

  outreach_ip="$(node_field "$outreach" .ip)"
  node_field "$app" .ip >/dev/null

  _renew_issue_and_push "$outreach_cert" "$domain" \
    "$(jq -nc --arg a "$domain" --arg b "$outreach_ip" '[$a, $b]')" client "$outreach"
  _renew_issue_and_push "$app_cert" "$app_cert" \
    "$(jq -nc --arg a "$app_cert" --arg b "$app_ip" '[$a, $b]')" server "$app"

  _renew_reload "$outreach"
  _renew_reload "$app"

  registry_write '
    (.routes[]? | select(.name == $r) | .last_renewed) = $ts
    | (.nodes[]? | select(.name == $o or .name == $a) | .last_renewed) = $ts' \
    --arg r "$rname" --arg o "$outreach" --arg a "$app" --arg ts "$(now_utc)"
  ok "Route '$rname' cert pair renewed"
}
