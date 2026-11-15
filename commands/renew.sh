#!/bin/bash
# commands/renew.sh — ca renew --cert <id> | --route <name> | --node <name> [--service <s>] | --domain <d> | --all
#
# Certs renew in batches, one per (node, service):
#   1. stage   each cert is issued with its profile (lifetime, key type, EKU)
#              and copied to the node as <id>.crt.tmp/.key.tmp — each in its
#              own subshell, so a bad cert only drops itself from the batch
#   2. activate  the staged certs go live together (lib/remote/activate.sh):
#              install → validate → reload → health check, restoring the
#              previous certs if any step fails; one reload per service per run
# A failing batch never stops the others. Every result lands in state.json.
# Exit codes: 0 all renewed · 1 some failed · 2 all failed · 3 precondition

cmd_renew() {
  local CERT ROUTE NODE SERVICE DOMAIN ALL
  cli_begin "renew" "Issue, push and activate certs, isolating failures per cert and per service." "json dry-run"
  cli_opt --cert    name CERT    "Renew one cert"
  cli_opt --route   name ROUTE   "Renew both certs of a route"
  cli_opt --node    name NODE    "Renew every cert on a node"
  cli_opt --service name SERVICE "Only certs of this service (with --node or --all)"
  cli_opt --domain  host DOMAIN  "Renew certs whose CN or SANs contain this name"
  cli_opt --all     bool ALL     "Renew every enabled cert"
  cli_example "ca renew --all"
  cli_example "ca renew --route web --dry-run"
  cli_example "ca renew --all --json | jq '.certs[] | select(.ok | not)'"
  cli_parse "$@"

  local selectors=0
  [[ -n "$CERT"   ]] && selectors=$((selectors + 1))
  [[ -n "$ROUTE"  ]] && selectors=$((selectors + 1))
  [[ -n "$NODE"   ]] && selectors=$((selectors + 1))
  [[ -n "$DOMAIN" ]] && selectors=$((selectors + 1))
  [[ "$ALL" == true ]] && selectors=$((selectors + 1))
  (( selectors == 1 )) || _cli_usage_error "Give exactly one of --cert, --route, --node, --domain or --all"
  [[ -z "$SERVICE" || -n "$NODE" || "$ALL" == true ]] || _cli_usage_error "--service goes with --node or --all"

  registry_require
  require_cmd jq ssh scp flock

  # ── Select certs ──
  [[ -n "$CERT"  ]] && { cert_exists "$CERT"   || die "$EX_PRECOND" "Cert '$CERT' not found"; }
  [[ -n "$ROUTE" ]] && { route_exists "$ROUTE" || die "$EX_PRECOND" "Route '$ROUTE' not found"; }
  [[ -n "$NODE"  ]] && { node_exists "$NODE"   || die "$EX_PRECOND" "Node '$NODE' not found"; }
  local selected
  selected="$(registry_certs 'map(select(($all or .id == $c or .route == $r or .node == $n
                                  or ($d != "" and (.cn == $d or (.sans | index($d)) != null)))
                                 and ($s == "" or .service == $s)))' -c \
    --argjson all "$ALL" --arg c "$CERT" --arg r "$ROUTE" --arg n "$NODE" --arg d "$DOMAIN" --arg s "$SERVICE")"
  if [[ "$selected" == "[]" && "$ALL" != true ]]; then
    die "$EX_PRECOND" "No certs match (see: ca cert ls)"
  fi
  if [[ -n "$CERT" ]] && jq -e '.[0].enabled == false' <<< "$selected" >/dev/null; then
    die "$EX_PRECOND" "Cert '$CERT' is disabled — enable it: ca cert enable $CERT"
  fi
  local skipped batches
  skipped="$(jq '[.[] | select(.enabled == false)] | length' <<< "$selected")"
  batches="$(jq -c 'map(select(.enabled != false))
    | reduce .[] as $c ([]; (map("\(.node)/\(.service)") | index("\($c.node)/\($c.service)")) as $i
        | if $i == null then . + [{node: $c.node, service: $c.service, certs: [$c]}]
          else .[$i].certs += [$c] end)' <<< "$selected")"

  if [[ "$CA_DRY_RUN" == true ]]; then
    _renew_dry_run "$batches" "$skipped"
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
  mkdir -p "$LOCAL_CERT_DIR"

  RENEW_TMP="$(mktemp -d "$CA_RUN_DIR/renew.XXXXXX")"
  trap '_renew_cleanup' EXIT
  _renew_decrypt_key
  _renew_step_templates
  RENEW_RESULTS="$RENEW_TMP/results.jsonl"
  : > "$RENEW_RESULTS"

  local started n_certs
  started="$(now_utc)"
  n_certs="$(jq '[.[].certs[]] | length' <<< "$batches")"
  say ""
  say "=== ca renew - $(date -u '+%Y-%m-%d %H:%M:%S UTC') ==="
  info "$n_certs cert(s) in $(jq length <<< "$batches") service batch(es)$( (( skipped )) && echo ", $skipped disabled skipped")"

  # ── Each batch in isolation ──
  # The subshell re-enables errexit so a failing step aborts *that* batch
  # only; any of its certs without a recorded result fail with its last error.
  local batch rc errlog err_line nodes_touched=() missing id c
  errlog="$RENEW_TMP/batch.err"
  while IFS= read -r batch; do
    : > "$errlog"
    set +e
    ( set -e; _renew_batch "$batch" ) 2> >(tee -a "$errlog" >&2)
    rc=$?
    [[ -n "${!:-}" ]] && { wait "$!" 2>/dev/null || true; }
    set -e
    nodes_touched+=("$(jq -r .node <<< "$batch")")
    mapfile -t missing < <(jq -r --slurpfile finished "$RENEW_RESULTS" '.certs[] | .id as $i
                             | select(($finished | map(.id) | index($i)) == null) | .id' <<< "$batch")
    if (( ${#missing[@]} )); then
      err_line="$(_renew_last_err "$errlog")"
      for id in "${missing[@]}"; do
        c="$(jq -c --arg i "$id" '.certs[] | select(.id == $i)' <<< "$batch")"
        _renew_result "$c" false "$(( rc ? rc : 1 ))" "${err_line:-batch failed (exit $rc)}"
        state_cert_fail "$id" "${err_line:-batch failed (exit $rc)}"
      done
      say ""
      err "$(jq -r '"\(.node)/\(.service)"' <<< "$batch") failed (exit $rc) — continuing with remaining batches"
    fi
  done < <(jq -c '.[]' <<< "$batches")

  local n
  while IFS= read -r n; do [[ -n "$n" ]] && node_close "$n"; done < <(printf '%s\n' ${nodes_touched[@]+"${nodes_touched[@]}"} | sort -u)

  local results ok_n fail_n report
  results="$(jq -sc . "$RENEW_RESULTS")"
  ok_n="$(jq 'map(select(.ok)) | length' <<< "$results")"
  fail_n="$(jq 'map(select(.ok | not)) | length' <<< "$results")"
  report="$(jq -c --arg s "$started" --arg f "$(now_utc)" --argjson skipped "$skipped" '
    {started: $s, finished: $f, renewed: (map(select(.ok)) | length),
     failed: (map(select(.ok | not)) | length), skipped: $skipped, certs: .,
     routes: [group_by(.route)[] | select(.[0].route != null)
              | {name: .[0].route, ok: all(.ok), certs: map(.id)}
                + (if all(.ok) then {} else {error: (map(select(.ok | not)) | first | .error)} end)]}' <<< "$results")"

  state_write '.last_run = ($r | {started, finished, renewed, failed, skipped})' --argjson r "$report"
  state_prune "$(registry_certs 'map(.id)' -c)"

  say ""
  say "=== summary: $ok_n renewed, $fail_n failed$( (( skipped )) && echo ", $skipped skipped (disabled)") ==="
  (( fail_n )) && jq -r '.[] | select(.ok | not) | "    [✗] \(.id) (\(.node)/\(.service)): \(.error)"' <<< "$results"

  [[ "$CA_JSON" == true ]] && json_print <<< "$report"

  if (( fail_n == 0 )); then return "$EX_OK"
  elif (( ok_n > 0 )); then return "$EX_FAIL"
  else return "$EX_ALLFAIL"; fi
}

_renew_dry_run() {
  local batches="$1" skipped="$2"
  say "[dry-run] would renew $(jq '[.[].certs[]] | length' <<< "$batches") cert(s) — nothing is issued, pushed or reloaded:"
  jq -r '.[] | "  \(.node) / \(.service):", (.certs[] | "      \(.id)  (\(.type), profile \(.profile)\(if .route then ", route \(.route)" else "" end))")' <<< "$batches"
  (( skipped )) && say "  ($skipped disabled cert(s) skipped)"
  if [[ "$CA_JSON" == true ]]; then
    jq -c --argjson skipped "$skipped" '[.[].certs[]] as $c
      | {dry_run: true, skipped: $skipped,
         batches: map({node, service, certs: [.certs[].id]}),
         certs: [$c[] | {id, node, service, type, profile, route}],
         routes: [$c | group_by(.route)[] | select(.[0].route != null) | {name: .[0].route, certs: map(.id)}]}' <<< "$batches" | json_print
  fi
}

# Decrypt the openssl-enc encrypted CA key into a temp PEM for this run only.
_renew_decrypt_key() {
  PLAINTEXT_KEY_RAW="$(mktemp "$CA_RUN_DIR/key.XXXXXX")" PLAINTEXT_KEY="$(mktemp "$CA_RUN_DIR/key.XXXXXX")"
  chmod 600 "$PLAINTEXT_KEY_RAW" "$PLAINTEXT_KEY"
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
  local f
  for f in "${PLAINTEXT_KEY_RAW:-}" "${PLAINTEXT_KEY:-}"; do
    [[ -n "$f" && -e "$f" ]] && { shred -u "$f" 2>/dev/null || rm -f "$f"; }
  done
  return 0
}

_renew_cleanup() {
  _renew_cleanup_keys
  [[ -n "${RENEW_TMP:-}" ]] && rm -rf "$RENEW_TMP"
  return 0
}

_renew_last_err() {
  sed 's/\x1b\[[0-9;]*m//g; s/^\[✗\] //' "$1" | grep -v '^[[:space:]]*$' | tail -1 || true
}

# _renew_result <cert-json> <ok> <exit-code> <error> [facts-json] — one line of the report
_renew_result() {
  local facts="${5:-}"
  [[ -n "$facts" ]] || facts='{}'
  jq -c --argjson ok "$2" --argjson rc "$3" --arg e "$4" --argjson f "$facts" \
    '{id, node, service, route, role} + {ok: $ok, exit_code: $rc}
     + (if $ok then $f else {error: $e} end)' <<< "$1" >> "$RENEW_RESULTS"
}

# step templates, one per EKU — the only way to pin extKeyUsage with
# 'step certificate create' (key usage follows the key type like step's own leaf)
_renew_step_templates() {
  local eku list
  for eku in server client both; do
    case "$eku" in
      server) list='"serverAuth"' ;;
      client) list='"clientAuth"' ;;
      both)   list='"serverAuth", "clientAuth"' ;;
    esac
    cat > "$RENEW_TMP/leaf-$eku.tpl" <<TPL
{
  "subject": {{ toJson .Subject }},
  "sans": {{ toJson .SANs }},
{{- if typeIs "*rsa.PublicKey" .Insecure.CR.PublicKey }}
  "keyUsage": ["keyEncipherment", "digitalSignature"],
{{- else }}
  "keyUsage": ["digitalSignature"],
{{- end }}
  "extKeyUsage": [$list],
  "basicConstraints": {"isCA": false}
}
TPL
  done
}

# _x509_iso <cert-file> <startdate|enddate> — date as YYYY-MM-DDTHH:MM:SSZ
_x509_iso() {
  local d
  d="$(openssl x509 -noout "-$2" -in "$1" | cut -d= -f2)"
  date -u -d "$d" +%Y-%m-%dT%H:%M:%SZ
}

# _renew_stage <cert-json> <facts-file> — issue one cert and copy it to the node as .tmp
_renew_stage() {
  local cert_json="$1" factsf="$2" id node type cn profile prof eku key_type life
  IFS=$'\t' read -r id node type cn profile < <(jq -r '[.id, .node, .type, .cn, .profile] | @tsv' <<< "$cert_json")
  prof="$(tpl_profile "$profile")" || { err "$id: profile '$profile' is unusable"; return 1; }
  IFS=$'\t' read -r eku key_type life < <(jq -r '[.eku, .key_type, (.lifetime_s | tostring)] | @tsv' <<< "$prof")
  [[ "$eku" == auto ]] && eku="$type"

  local kty=()
  case "$key_type" in
    ec-p256) kty=(--kty EC --curve P-256) ;;
    ec-p384) kty=(--kty EC --curve P-384) ;;
    rsa-*)   kty=(--kty RSA --size "${key_type#rsa-}") ;;
    ed25519) kty=(--kty OKP --curve Ed25519) ;;
  esac

  local san_flags=() san
  while IFS= read -r san; do san_flags+=(--san "$san"); done < <(jq -r '.sans[]' <<< "$cert_json")

  local cert_file="$LOCAL_CERT_DIR/$id.crt" key_file="$LOCAL_CERT_DIR/$id.key" step_out
  if node_is_agent "$node"; then
    # key generated on the node; only the CSR comes here and only the cert goes back
    local csr_out csr_file="$RENEW_TMP/$id.csr" tplf="$RENEW_TMP/$id.sign.tpl"
    csr_out="$(agent_call "$node" csr "$id" "$key_type" "$cn")" || return 1
    sed -n '/-----BEGIN CERTIFICATE REQUEST-----/,/-----END CERTIFICATE REQUEST-----/p' <<< "$csr_out" > "$csr_file"
    [[ -s "$csr_file" ]] || { err "$id: no CSR in the agent's reply"; return 1; }
    _renew_sign_template "$cert_json" "$eku" > "$tplf"
    step_out="$(step certificate sign "$csr_file" "$CA_CERT" "$PLAINTEXT_KEY" \
      --template "$tplf" --not-after "${life}s" 2>&1 > "$cert_file.new")" \
      || { err "step failed to sign $id: $(grep -v '^[[:space:]]*$' <<< "$step_out" | tail -1)"; return 1; }
    mv -f "$cert_file.new" "$cert_file"
    # private keys from the pre-agent era do not belong on the control plane
    if [[ -e "$key_file" ]]; then shred -u "$key_file" 2>/dev/null || rm -f -- "$key_file"; fi
  else
    step_out="$(step certificate create "$cn" "$cert_file" "$key_file" \
      "${san_flags[@]}" --template "$RENEW_TMP/leaf-$eku.tpl" \
      --ca "$CA_CERT" --ca-key "$PLAINTEXT_KEY" \
      --no-password --insecure --not-after "${life}s" "${kty[@]}" --force 2>&1)" \
      || { err "step failed to issue $id: $(grep -v '^[[:space:]]*$' <<< "$step_out" | tail -1)"; return 1; }
    chmod 600 "$key_file"
  fi

  jq -nc --arg serial "$(openssl x509 -noout -serial -in "$cert_file" | cut -d= -f2)" \
    --arg nb "$(_x509_iso "$cert_file" startdate)" --arg na "$(_x509_iso "$cert_file" enddate)" \
    --arg fp "$(openssl x509 -noout -fingerprint -sha256 -in "$cert_file" | cut -d= -f2)" \
    --arg node "$node" --arg svc "$(jq -r .service <<< "$cert_json")" --arg p "$profile" \
    '{serial: $serial, not_before: $nb, not_after: $na, sha256: $fp, node: $node, service: $svc, profile: $p}' > "$factsf"
  say "    [issued]  $id  cn=$cn  eku=$eku  $key_type  until $(jq -r .not_after "$factsf")"

  if node_is_agent "$node"; then
    agent_call "$node" stage "$id" < "$cert_file" >/dev/null || return 1
    say "    [staged]  $id -> $node (key generated on the node)"
  else
    node_scp "$node" "$cert_file" "$REMOTE_CERT_DIR/$id.crt.tmp"
    node_scp "$node" "$key_file"  "$REMOTE_CERT_DIR/$id.key.tmp"
    say "    [staged]  $id -> $node:$REMOTE_CERT_DIR (legacy node: key made here — run 'ca node upgrade $node')"
  fi
}

# _renew_sign_template <cert-json> <eku> — step template for signing a node's CSR.
# Subject and SANs come from the registry, never from the CSR.
_renew_sign_template() {
  local eku="$2" list
  case "$eku" in
    server) list='["serverAuth"]' ;;
    client) list='["clientAuth"]' ;;
    both)   list='["serverAuth", "clientAuth"]' ;;
  esac
  jq -r --argjson eku "$list" '
    (.sans | map(select(test("^[0-9.]+$") or test(":")))) as $ips
    | (.sans - $ips) as $dns
    | "{",
      "  \"subject\": \({commonName: .cn} | tojson),",
      "  \"dnsNames\": \($dns | tojson),",
      "  \"ipAddresses\": \($ips | tojson),",
      "{{- if typeIs \"*rsa.PublicKey\" .Insecure.CR.PublicKey }}",
      "  \"keyUsage\": [\"keyEncipherment\", \"digitalSignature\"],",
      "{{- else }}",
      "  \"keyUsage\": [\"digitalSignature\"],",
      "{{- end }}",
      "  \"extKeyUsage\": \($eku | tojson),",
      "  \"basicConstraints\": {\"isCA\": false}",
      "}"' <<< "$1"
}

# _renew_batch <batch-json> — stage every cert of one (node, service), then activate
_renew_batch() {
  local batch="$1" node service svc
  node="$(jq -r .node <<< "$batch")" service="$(jq -r .service <<< "$batch")"
  say ""
  info "$node / $service  ($(jq -r '[.certs[].id] | join(", ")' <<< "$batch"))"

  node_field "$node" .ip >/dev/null
  svc="$(service_json "$node" "$service")"
  local agent=false
  if node_is_agent "$node"; then
    agent=true
    # also the fencing check: a node that follows a newer epoch refuses this CP
    agent_call "$node" hello >/dev/null || return 1
    # the agent checks every staged cert against this bundle; it goes live with the certs
    agent_call "$node" trust < "$CA_CHAIN" >/dev/null || return 1
    if [[ -n "$(node_json "$node" | jq -r --arg s "$service" '.services[]? | select(.name == $s) | .reload // empty')" ]]; then
      warn "$node/$service: the reload override is not used on agent nodes — the node's own template decides (/etc/ca-agent/services/$service.conf)"
    fi
  elif [[ -z "$(jq -r .reload <<< "$svc")" ]]; then
    err "Service '$service' on '$node' has no reload command — set one: ca service set $service --node $node --reload '<cmd>'"; return 1
  fi

  local cert_json id rc certerr="$RENEW_TMP/cert.err" staged=() facts=() factsf
  while IFS= read -r cert_json; do
    id="$(jq -r .id <<< "$cert_json")"
    factsf="$RENEW_TMP/facts.$id"
    : > "$certerr"
    set +e
    ( set -e; _renew_stage "$cert_json" "$factsf" ) 2> >(tee "$certerr" >&2)
    rc=$?
    [[ -n "${!:-}" ]] && { wait "$!" 2>/dev/null || true; }
    set -e
    if (( rc == 0 )); then
      staged+=("$id"); facts+=("$(cat "$factsf")")
    else
      local e
      e="$(_renew_last_err "$certerr")"
      _renew_result "$cert_json" false "$rc" "${e:-staging failed (exit $rc)}"
      state_cert_fail "$id" "${e:-staging failed (exit $rc)}"
      say "    [skip]    $id not staged — the rest of the batch continues"
    fi
  done < <(jq -c '.certs[]' <<< "$batch")
  (( ${#staged[@]} )) || return 0

  # ── activate: install → validate → reload → health, rollback on failure ──
  local out arc
  if [[ "$agent" == true ]]; then
    set +e
    out="$(agent_call "$node" activate "$service" "$(jq -r .template <<< "$svc")" "${staged[@]}" 2>&1)"
    arc=$?
    set -e
  else
    node_scp "$node" "$CA_CHAIN" "$REMOTE_CERT_DIR/root_ca.crt.tmp"
    local key_mode cert_mode format validate reload health
    { read -r key_mode; read -r cert_mode; read -r format; read -r validate; read -r reload; read -r health; } \
      < <(jq -r '.key_mode, .cert_mode, .format, .validate, .reload, .health' <<< "$svc")
    set +e
    out="$(node_ssh "$node" "bash -s -- $(ssh_q "$REMOTE_CERT_DIR" "$key_mode" "$cert_mode" "$format" \
            "$validate" "$reload" "$health" "${staged[@]}")" < "$CA_CODE_DIR/lib/remote/activate.sh" 2>&1)"
    arc=$?
    set -e
  fi
  grep '^STEP|' <<< "$out" | while IFS='|' read -r _ st res detail; do
    case "$res" in
      ok)   say "    [$st] ok${detail:+  $detail}" ;;
      skip) say "    [$st] skipped: $detail" ;;
      fail) say "    [$st] FAILED: $detail" ;;
    esac
  done

  local result fail_step fail_detail i
  result="$(grep '^RESULT|' <<< "$out" | tail -1)"
  if [[ "$result" == "RESULT|ok|-" && $arc -eq 0 ]]; then
    for i in "${!staged[@]}"; do
      cert_json="$(jq -c --arg i "${staged[$i]}" '.certs[] | select(.id == $i)' <<< "$batch")"
      _renew_result "$cert_json" true 0 "" "$(jq -c --arg v "$(grep -q '^STEP|validate|ok' <<< "$out" && echo true || echo false)" \
                                               '. + {validated: ($v == "true")}' <<< "${facts[$i]}")"
      state_cert_ok "${staged[$i]}" "${facts[$i]}"
    done
    ok "$node/$service: ${#staged[@]} cert(s) active"
    return 0
  fi

  if [[ -n "$result" && "$result" != "RESULT|ok|-" ]]; then
    fail_step="${result#RESULT|fail|}"
    fail_detail="$(grep "^STEP|$fail_step|fail|" <<< "$out" | tail -1 | cut -d'|' -f4-)"
    fail_detail="$fail_step failed${fail_detail:+: $fail_detail} (previous certs restored)"
  else
    fail_detail="activation failed: $(grep -v '^[[:space:]]*$' <<< "$out" | tail -1)"
  fi
  err "$node/$service: $fail_detail"
  for i in "${!staged[@]}"; do
    cert_json="$(jq -c --arg i "${staged[$i]}" '.certs[] | select(.id == $i)' <<< "$batch")"
    _renew_result "$cert_json" false "$((arc ? arc : 1))" "$fail_detail"
    state_cert_fail "${staged[$i]}" "$fail_detail"
  done
  return 0
}
