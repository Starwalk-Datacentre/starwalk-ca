#!/bin/bash
# lib/renew.sh — the renewal engine behind `ca renew`.
#
#   select    registry certs, filtered by the command's selectors; with --due
#             only those inside their profile's renew_before window (or never
#             issued). The timer runs `ca renew --due` every 15 minutes, so
#             most runs find nothing to do and never touch the CA key.
#   plan      certs → jobs. A job is the unit that runs in parallel:
#               - a node with no group certs is a job of its own
#               - nodes that share a rolling group (cert/route "group" label)
#                 are one job, run one node at a time in registry order
#             --parallel N runs up to N jobs at once.
#   run       per node: one agent hello (fencing) + trust push, then per
#             service: stage every cert (CSR on the node → sign here → stage),
#             then ONE activate for the service (install → validate → reload →
#             health, restoring the old certs on any failure).
#   isolate   every cert is staged in its own subshell, every batch in its
#             own, every job in its own process: a failure ends only itself.
#             A failed member halts the rest of its rolling group — those certs
#             keep their (still valid) old certs and stay due for the next run.
#   retry     ssh failures (exit 255) are retried with backoff — only for
#             idempotent steps (hello, trust, csr+sign+stage), never activate.
#
# Signing uses the intermediate CA when ca.conf has CA_INTERMEDIATE_CERT/_KEY
# (leaf + intermediate go to the node as one chain, the root is the trust
# bundle), otherwise the root key as before.
#
# Results land in state.json; the command prints a summary and exits
# 0 all ok · 1 some failed · 2 nothing succeeded · 3 precondition.

[[ -n "${_CA_RENEW_LOADED:-}" ]] && return 0
_CA_RENEW_LOADED=1

declare -gA _RENEW_JOB_PID=() _RENEW_JOB_DONE=()
RENEW_TMP="" PLAINTEXT_KEY="" SIGN_MODE="" SIGN_CERT=""

# ── Selection ───────────────────────────────────────────────────────────────

# _renew_profiles <certs-json> — {profile name: profile json | null}
_renew_profiles() {
  local p out='{}' j
  while IFS= read -r p; do
    j="$(tpl_profile "$p" 2>/dev/null)" || j=null
    out="$(jq -c --arg p "$p" --argjson j "$j" '.[$p] = $j' <<< "$out")"
  done < <(jq -r '[.[].profile] | unique[]' <<< "$1")
  printf '%s\n' "$out"
}

# renew_due <certs-json> — the certs that need renewing now, each with due_reason:
# never issued, or no more than renew_before left (profile) of its validity.
renew_due() {
  local profiles
  profiles="$(_renew_profiles "$1")"
  jq -c --argjson st "$(state_query '.certs' -c)" --argjson prof "$profiles" --argjson now "$(date +%s)" '
    map(. as $c
      | ($st[$c.id].not_after // null) as $na
      | ($prof[$c.profile].renew_before_s // null) as $rb
      | (if $na == null then {due: true, why: "never issued"}
         elif $rb == null then {due: true, why: "profile unusable"}
         else (($na | fromdateiso8601) - $now) as $left
           | {due: ($left <= $rb),
              why: (if $left <= 0 then "expired" else "\($left / 3600 | floor)h left" end)} end) as $d
      | select($d.due) | . + {due_reason: $d.why})' <<< "$1"
}

# renew_classify <certs-json> — every cert with what state.json knows, and a status:
#   disabled · never (not issued yet) · ok · due (inside renew_before) ·
#   expiring (less than half of renew_before left: renewal is not working) · expired
# Used by status, doctor, metrics and the expiry notifications.
renew_classify() {
  local profiles
  profiles="$(_renew_profiles "$1")"
  jq -c --argjson st "$(state_query '.certs' -c)" --argjson prof "$profiles" --argjson now "$(date +%s)" '
    map(. as $c
      | ($st[$c.id] // {}) as $s
      | ($prof[$c.profile].renew_before_s // null) as $rb
      | ($s.not_after // null) as $na
      | (if $na == null then null else (($na | fromdateiso8601) - $now) end) as $left
      | {id, node, service, type, route, role, group, enabled, profile,
         serial: ($s.serial // null), signed_by: ($s.signed_by // null), not_after: $na,
         hours_left: (if $left == null then null else ($left / 3600 | floor) end),
         last_success: ($s.last_success // null), last_attempt: ($s.last_attempt // null),
         last_error: ($s.last_error // null), failures: ($s.failures // 0),
         status: (if $c.enabled == false then "disabled"
                  elif $na == null then "never"
                  elif $left <= 0 then "expired"
                  elif $rb != null and $left <= ($rb / 2) then "expiring"
                  elif $rb != null and $left <= $rb then "due"
                  else "ok" end)})' <<< "$1"
}

# ── Planning ────────────────────────────────────────────────────────────────

# renew_plan <certs-json> <node-order-json> <targets-json> — jobs as JSON:
#   [{id, nodes: [{node, batches: [{service, certs: [...]}]}]}]
# Nodes joined by a shared group label form one job (run sequentially, in
# registry order). So do nodes that are the same machine and login (equal
# value in <targets-json>, {node: "ip:port:user"}): they share one agent, one
# staging area and one service, so two of them must never activate at once.
# Every other node is its own job.
renew_plan() {
  local targets="${3:-}"
  [[ -n "$targets" ]] || targets='{}'
  jq -c --argjson order "$2" --argjson targets "$targets" '
    def comps($nodes; $groups):
      ($nodes | map({key: ., value: .}) | from_entries) as $init
      | reduce range(0; ($nodes | length) + 1) as $i ($init;
          reduce $groups[] as $g (.;
            . as $m | ($g | map($m[.]) | min) as $mn
            | reduce $g[] as $n (.; .[$n] = $mn)));
    def rank: . as $n | ($order | index($n)) // 9999;
    . as $certs
    | ($certs | map(.node) | unique) as $nodes
    | ($certs | map(select(.group != null)) | group_by(.group)
       | map(map(.node) | unique | select(length > 1))) as $by_group
    | ([$nodes[] | select($targets[.] != null) | {node: ., target: $targets[.]}]
       | group_by(.target) | map(map(.node) | select(length > 1))) as $by_host
    | ($by_group + $by_host) as $groups
    | comps($nodes; $groups) as $comp
    | [$nodes | group_by($comp[.])[] | sort_by(rank)]
    | sort_by(.[0] | rank)
    | to_entries
    | map({id: .key, nodes: (.value | map(. as $n | {node: $n, batches:
        ([$certs[] | select(.node == $n)]
         | reduce .[] as $c ([];
             (map(.service) | index($c.service)) as $i
             | if $i == null then . + [{service: $c.service, certs: [$c]}]
               else .[$i].certs += [$c] end))}))})' <<< "$1"
}

# ── Results ─────────────────────────────────────────────────────────────────

# _renew_result <cert-json> <ok> <exit-code> <error> [facts-json] — one line of the report
_renew_result() {
  local facts="${5:-}"
  [[ -n "$facts" ]] || facts='{}'
  jq -c --argjson ok "$2" --argjson rc "$3" --arg e "$4" --argjson f "$facts" \
    '{id, node, service, route, role, group} + {ok: $ok, exit_code: $rc}
     + (if $ok then $f else {error: $e} end)' <<< "$1" >> "$RENEW_RESULTS"
}

# _renew_fail <cert-json> <rc> <error> — record a failed cert, result and state
_renew_fail() {
  _renew_result "$1" false "$2" "$3"
  state_cert_fail "$(jq -r .id <<< "$1")" "$3"
}

# the reason is often text from a node: keep it short enough to read in 'ca status'
_renew_last_err() {
  { grep -v '^[[:space:]]*$' "$1" 2>/dev/null || true; } | tail -1 | cut -c1-500
}

# _renew_halted_groups — {group: node that failed first} from this job's results so far
_renew_halted_groups() {
  jq -sc '[.[] | select(.ok == false and (.halted // false | not) and .group != null)]
          | reduce .[] as $r ({}; .[$r.group] //= $r.node)' "$RENEW_RESULTS"
}

# _renew_drop_halted <batch-json> — print the batch without certs of halted
# groups (those get a "halted" result); prints nothing if no cert is left
_renew_drop_halted() {
  local batch="$1" halted cert
  halted="$(_renew_halted_groups)"
  if [[ "$halted" != "{}" ]]; then
    while IFS= read -r cert; do
      jq -c --argjson h "$halted" \
        '{id, node, service, route, role, group}
         + {ok: false, halted: true, exit_code: 0,
            error: "group \(.group) halted: \($h[.group]) failed first — kept its current cert, retried next run"}' \
        <<< "$cert" >> "$RENEW_RESULTS"
    done < <(jq -c --argjson h "$halted" '.certs[] | select(.group != null and $h[.group] != null)' <<< "$batch")
    batch="$(jq -c --argjson h "$halted" '.certs |= map(select(.group == null or $h[.group] == null))' <<< "$batch")"
  fi
  [[ "$(jq '.certs | length' <<< "$batch")" == 0 ]] || printf '%s\n' "$batch"
}

# ── Signing ─────────────────────────────────────────────────────────────────

# renew_signer_setup — choose the signer (intermediate if configured, else the
# root) and decrypt its key for this run only. Dies with EX_PRECOND on any problem.
renew_signer_setup() {
  local pass
  pass="$(core_ca_passphrase)" || die "$EX_PRECOND" "CA passphrase unavailable (CA_PASS_STORE=${CA_PASS_STORE:-file}, CA_PASS_FILE=${CA_PASS_FILE:-unset})"
  [[ -f "$CA_CERT"  ]] || die "$EX_PRECOND" "CA certificate not found: $CA_CERT"
  [[ -f "$CA_CHAIN" ]] || die "$EX_PRECOND" "CA trust bundle not found: $CA_CHAIN"
  PLAINTEXT_KEY="$(mktemp "$CA_RUN_DIR/key.XXXXXX")"
  chmod 600 "$PLAINTEXT_KEY"

  if [[ -n "${CA_INTERMEDIATE_CERT:-}" ]]; then
    SIGN_MODE=intermediate SIGN_CERT="$CA_INTERMEDIATE_CERT"
    [[ -n "${CA_INTERMEDIATE_KEY:-}" ]] || die "$EX_PRECOND" "CA_INTERMEDIATE_KEY is not set in $CA_CONF"
    [[ -f "$SIGN_CERT" ]]             || die "$EX_PRECOND" "Intermediate certificate not found: $SIGN_CERT"
    [[ -f "$CA_INTERMEDIATE_KEY" ]]   || die "$EX_PRECOND" "Intermediate key not found: $CA_INTERMEDIATE_KEY"
    openssl pkey -in "$CA_INTERMEDIATE_KEY" -passin stdin -out "$PLAINTEXT_KEY" <<< "$pass" 2>/dev/null \
      || die "$EX_PRECOND" "Failed to decrypt the intermediate key — wrong passphrase or damaged $CA_INTERMEDIATE_KEY"
  else
    SIGN_MODE=root SIGN_CERT="$CA_CERT"
    [[ -n "${CA_KEY_ENC:-}" ]] || die "$EX_PRECOND" "CA_KEY_ENC is not set in $CA_CONF"
    [[ -f "$CA_KEY_ENC" ]] || die "$EX_PRECOND" "Encrypted CA key not found: $CA_KEY_ENC (signing with the root key; to sign with the intermediate: sudo ca pki use-intermediate)"
    local raw
    raw="$(mktemp "$CA_RUN_DIR/key.XXXXXX")"; chmod 600 "$raw"
    # The passphrase reaches openssl on stdin: never in argv, never on disk
    if ! openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -d -in "$CA_KEY_ENC" -out "$raw" -pass stdin <<< "$pass" 2>/dev/null; then
      shred -u "$raw" 2>/dev/null || rm -f "$raw"
      die "$EX_PRECOND" "Failed to decrypt the CA key — wrong passphrase or damaged $CA_KEY_ENC"
    fi
    openssl pkey -in "$raw" -passin stdin -out "$PLAINTEXT_KEY" <<< "$pass" 2>/dev/null \
      || { shred -u "$raw" 2>/dev/null || rm -f "$raw"; die "$EX_PRECOND" "Decrypted CA key is not a valid private key PEM"; }
    shred -u "$raw" 2>/dev/null || rm -f "$raw"
  fi
  pass=""

  # the key must belong to the signing cert, and the cert must chain to what nodes trust
  [[ "$(openssl pkey -in "$PLAINTEXT_KEY" -pubout 2>/dev/null)" == "$(openssl x509 -in "$SIGN_CERT" -noout -pubkey 2>/dev/null)" ]] \
    || die "$EX_PRECOND" "The signing key does not match $SIGN_CERT"
  openssl x509 -in "$SIGN_CERT" -noout -checkend 0 >/dev/null 2>&1 \
    || die "$EX_PRECOND" "The signing certificate has expired: $SIGN_CERT"
  if [[ "$SIGN_MODE" == intermediate ]]; then
    openssl verify -CAfile "$CA_CHAIN" "$SIGN_CERT" >/dev/null 2>&1 \
      || die "$EX_PRECOND" "The intermediate $SIGN_CERT does not chain to the trust bundle $CA_CHAIN"
  fi
  ok "CA key decrypted for this run only (signing with the $SIGN_MODE CA)"
}

renew_cleanup_keys() {
  local f="${PLAINTEXT_KEY:-}"
  [[ -n "$f" && -e "$f" ]] && { shred -u "$f" 2>/dev/null || rm -f "$f"; }
  return 0
}

renew_cleanup() {
  renew_cleanup_keys
  [[ -n "${RENEW_TMP:-}" ]] && rm -rf "$RENEW_TMP"
  return 0
}

# _renew_abort — SIGINT/SIGTERM (timeout, Ctrl-C): stop the workers, never leave the key behind
_renew_abort() {
  local pid
  for pid in "${_RENEW_JOB_PID[@]}"; do kill "$pid" 2>/dev/null || true; done
  renew_cleanup
  trap - EXIT
  [[ "${RENEW_AUDIT:-false}" == true ]] && audit_log 130 "${CA_ARGV[@]}"
  exit 130
}

# _renew_exit — the EXIT trap of `ca renew`: clean up, then record the run in the audit log
# (unless it was a timer tick with nothing to do: RENEW_AUDIT=false)
_renew_exit() {
  local rc=$?
  renew_cleanup
  [[ "${RENEW_AUDIT:-false}" == true ]] && audit_log "$rc" "${CA_ARGV[@]}"
  return 0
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

# _x509_iso <cert-file> <startdate|enddate> — date as YYYY-MM-DDTHH:MM:SSZ (first cert of the file)
_x509_iso() {
  local d
  d="$(openssl x509 -noout "-$2" -in "$1" | cut -d= -f2)"
  date -u -d "$d" +%Y-%m-%dT%H:%M:%SZ
}

# ── One cert ────────────────────────────────────────────────────────────────

# _renew_stage <cert-json> <facts-file> — issue one cert and stage it on the node.
# Exit 255 means "ssh trouble" and is retried by _renew_stage_retry.
_renew_stage() {
  local cert_json="$1" factsf="$2" id node type cn profile prof eku key_type life
  IFS=$'\t' read -r id node type cn profile < <(jq -r '[.id, .node, .type, .cn, .profile] | @tsv' <<< "$cert_json")
  prof="$(tpl_profile "$profile")" || { err "$id: profile '$profile' is unusable"; return 1; }
  # the profile's san_patterns hold at signing time, whatever the registry says
  local names=()
  mapfile -t names < <(jq -r '[.cn] + (.sans // []) | .[] | select(. != null and . != "")' <<< "$cert_json")
  tpl_names_check "$prof" ${names[@]+"${names[@]}"} || { err "$id: $TPL_NAMES_ERR"; return 1; }
  IFS=$'\t' read -r eku key_type life < <(jq -r '[.eku, .key_type, (.lifetime_s | tostring)] | @tsv' <<< "$prof")
  [[ "$eku" == auto ]] && eku="$type"

  local kty=()
  case "$key_type" in
    ec-p256) kty=(--kty EC --curve P-256) ;;
    ec-p384) kty=(--kty EC --curve P-384) ;;
    rsa-*)   kty=(--kty RSA --size "${key_type#rsa-}") ;;
    ed25519) kty=(--kty OKP --curve Ed25519) ;;
  esac
  # the intermediate-signed leaf travels with its intermediate: <id>.crt is the full chain
  local bundle=()
  [[ "$SIGN_MODE" == intermediate ]] && bundle=(--bundle)

  local san_flags=() san
  while IFS= read -r san; do san_flags+=(--san "$san"); done < <(jq -r '.sans[]' <<< "$cert_json")

  local cert_file="$LOCAL_CERT_DIR/$id.crt" key_file="$LOCAL_CERT_DIR/$id.key" step_out
  if node_is_agent "$node"; then
    # key generated on the node; only the CSR comes here and only the cert goes back
    local csr_out csr_file="$RENEW_TMP/$id.csr" tplf="$RENEW_TMP/$id.sign.tpl"
    csr_out="$(agent_call "$node" csr "$id" "$key_type" "$cn")" || return "$?"
    sed -n '/-----BEGIN CERTIFICATE REQUEST-----/,/-----END CERTIFICATE REQUEST-----/p' <<< "$csr_out" > "$csr_file"
    [[ -s "$csr_file" ]] || { err "$id: no CSR in the agent's reply"; return 1; }
    _renew_sign_template "$cert_json" "$eku" > "$tplf"
    step_out="$(step certificate sign "$csr_file" "$SIGN_CERT" "$PLAINTEXT_KEY" \
      --template "$tplf" --not-after "${life}s" "${bundle[@]}" 2>&1 > "$cert_file.new")" \
      || { err "step failed to sign $id: $(grep -v '^[[:space:]]*$' <<< "$step_out" | tail -1)"; return 1; }
    mv -f "$cert_file.new" "$cert_file"
    # private keys from the pre-agent era do not belong on the control plane
    if [[ -e "$key_file" ]]; then shred -u "$key_file" 2>/dev/null || rm -f -- "$key_file"; fi
  else
    step_out="$(step certificate create "$cn" "$cert_file" "$key_file" \
      "${san_flags[@]}" --template "$RENEW_TMP/leaf-$eku.tpl" \
      --ca "$SIGN_CERT" --ca-key "$PLAINTEXT_KEY" \
      --no-password --insecure --not-after "${life}s" "${kty[@]}" "${bundle[@]}" --force 2>&1)" \
      || { err "step failed to issue $id: $(grep -v '^[[:space:]]*$' <<< "$step_out" | tail -1)"; return 1; }
    chmod 600 "$key_file"
  fi

  jq -nc --arg serial "$(openssl x509 -noout -serial -in "$cert_file" | cut -d= -f2)" \
    --arg nb "$(_x509_iso "$cert_file" startdate)" --arg na "$(_x509_iso "$cert_file" enddate)" \
    --arg fp "$(openssl x509 -noout -fingerprint -sha256 -in "$cert_file" | cut -d= -f2)" \
    --arg node "$node" --arg svc "$(jq -r .service <<< "$cert_json")" --arg p "$profile" --arg by "$SIGN_MODE" \
    '{serial: $serial, not_before: $nb, not_after: $na, sha256: $fp, node: $node, service: $svc,
      profile: $p, signed_by: $by}' > "$factsf"
  say "    [issued]  $id  cn=$cn  eku=$eku  $key_type  until $(jq -r .not_after "$factsf")  (signed by the $SIGN_MODE CA)"

  if node_is_agent "$node"; then
    agent_call "$node" stage "$id" < "$cert_file" >/dev/null || return "$?"
    say "    [staged]  $id -> $node (key generated on the node)"
  else
    node_scp "$node" "$cert_file" "$REMOTE_CERT_DIR/$id.crt.tmp"
    node_scp "$node" "$key_file"  "$REMOTE_CERT_DIR/$id.key.tmp"
    say "    [staged]  $id -> $node:$REMOTE_CERT_DIR (legacy node: key made here — run 'ca node upgrade $node')"
  fi
}

# _renew_stage_retry <cert-json> <facts-file> — _renew_stage in its own subshell
# (so one cert's failure ends only itself), run again after ssh trouble.
# Returns the exit code; the reason is the last line in $CA_ERRLOG.
_renew_stage_retry() {
  local tries="${CA_RETRIES:-2}" delay="${CA_RETRY_DELAY:-2}" n=0 rc
  while :; do
    : > "$CA_ERRLOG"
    set +e
    ( set -e; _renew_stage "$1" "$2" )
    rc=$?
    set -e
    (( rc == 255 && n < tries )) || return "$rc"
    n=$((n + 1))
    warn "$(jq -r .id <<< "$1"): ssh trouble (exit 255) — retry $n/$tries in ${delay}s"
    sleep "$delay"
    delay=$((delay * 3))
  done
}

# ── One node, one service ───────────────────────────────────────────────────

# _renew_node_prepare <node> — reachable? (agent nodes: hello = the fencing
# check, then the trust bundle). Once per node and run, not per service.
_renew_node_prepare() {
  local node="$1" out
  node_field "$node" .ip >/dev/null || return 1
  if node_is_agent "$node"; then
    retry_transient agent_call "$node" hello >/dev/null || return "$?"
    retry_transient agent_push_trust "$node" || return "$?"
  else
    out="$(retry_transient node_ssh "$node" true 2>&1)" \
      || { err "$node: unreachable: $(grep -v '^[[:space:]]*$' <<< "$out" | tail -1)"; return 255; }
  fi
}

# _renew_node_report <node> <prepare-exit> <error> — remember the contact, and tell
# someone when a node drops off (255 = ssh could not reach it, 124 = it never
# finished answering) or comes back
_renew_node_report() {
  local node="$1" rc="$2" e="$3"
  if (( rc == 255 || rc == 124 )); then
    state_node_seen "$node" false "$e"
    notify_problem "node:$node" node_unreachable critical "$node is unreachable: $e" "$(jq -nc --arg n "$node" '{node: $n}')"
  else
    state_node_seen "$node" true
    if notify_clear "node:$node"; then
      notify_send node_recovered info "$node is reachable again" "$(jq -nc --arg n "$node" '{node: $n}')" || true
    fi
  fi
}

# _renew_batch <node> <batch-json> — stage every cert of one service, then activate once
_renew_batch() {
  local node="$1" batch="$2" service svc
  service="$(jq -r .service <<< "$batch")"
  say ""
  info "$node / $service  ($(jq -r '[.certs[].id] | join(", ")' <<< "$batch"))"

  svc="$(service_json "$node" "$service")"
  local agent=false
  if node_is_agent "$node"; then
    agent=true
    if [[ -n "$(node_json "$node" | jq -r --arg s "$service" '.services[]? | select(.name == $s) | .reload // empty')" ]]; then
      warn "$node/$service: the reload override is not used on agent nodes — the node's own template decides (/etc/ca-agent/services/$service.conf)"
    fi
  elif [[ -z "$(jq -r .reload <<< "$svc")" ]]; then
    err "Service '$service' on '$node' has no reload command — set one: ca service set $service --node $node --reload '<cmd>'"; return 1
  fi

  local cert_json id rc staged=() facts=() factsf e
  while IFS= read -r cert_json; do
    id="$(jq -r .id <<< "$cert_json")"
    factsf="$RENEW_TMP/facts.$id"
    set +e; _renew_stage_retry "$cert_json" "$factsf"; rc=$?; set -e
    if (( rc == 0 )); then
      staged+=("$id"); facts+=("$(cat "$factsf")")
    else
      e="$(_renew_last_err "$CA_ERRLOG")"
      _renew_fail "$cert_json" "$rc" "${e:-staging failed (exit $rc)}"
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
    _renew_fail "$cert_json" "$((arc ? arc : 1))" "$fail_detail"
  done
  return 0
}

# ── One job (a node, or the nodes of a rolling group in turn) ───────────────

# _renew_job <job-json> — runs in its own process. Results go to $RENEW_RESULTS.
_renew_job() {
  local job="$1" nj node batch rest prep_rc=0 prep_err="" prepared=false rc e cert
  while IFS= read -r nj; do
    node="$(jq -r .node <<< "$nj")"
    prepared=false prep_rc=0 prep_err=""
    while IFS= read -r batch; do
      batch="$(_renew_drop_halted "$batch")"
      [[ -n "$batch" ]] || continue

      if [[ "$prepared" != true ]]; then
        prepared=true
        : > "$CA_ERRLOG"
        say ""
        say "── $node ──"
        set +e; ( set -e; _renew_node_prepare "$node" ); prep_rc=$?; set -e
        if (( prep_rc )); then
          prep_err="$(_renew_last_err "$CA_ERRLOG")"
          prep_err="${prep_err:-node preparation failed (exit $prep_rc)}"
          err "$node: $prep_err — its certs are skipped this run"
        fi
        _renew_node_report "$node" "$prep_rc" "$prep_err"
      fi
      if (( prep_rc )); then
        while IFS= read -r cert; do _renew_fail "$cert" "$prep_rc" "$prep_err"; done < <(jq -c '.certs[]' <<< "$batch")
        continue
      fi

      : > "$CA_ERRLOG"
      set +e; ( set -e; _renew_batch "$node" "$batch" ); rc=$?; set -e
      # certs of the batch without a recorded result fail with the batch's last error
      while IFS= read -r cert; do
        [[ -n "$cert" ]] || continue
        e="$(_renew_last_err "$CA_ERRLOG")"
        _renew_fail "$cert" "$(( rc ? rc : 1 ))" "${e:-batch failed (exit $rc)}"
      done < <(jq -c --slurpfile recorded "$RENEW_RESULTS" \
                 '.certs[] | select(.id as $i | ($recorded | map(.id) | index($i)) == null)' <<< "$batch")
      if (( rc )); then
        say ""; err "$node/$(jq -r .service <<< "$batch") failed (exit $rc) — continuing"
      fi
    done < <(jq -c '.batches[]' <<< "$nj")
    node_close "$node"
  done < <(jq -c '.nodes[]' <<< "$job")
}

# ── Running the jobs ────────────────────────────────────────────────────────

# _renew_reap — print the log of every parallel job that has finished
_renew_reap() {
  local id
  for id in "${!_RENEW_JOB_PID[@]}"; do
    [[ -n "${_RENEW_JOB_DONE[$id]:-}" ]] && continue
    kill -0 "${_RENEW_JOB_PID[$id]}" 2>/dev/null && continue
    _RENEW_JOB_DONE[$id]=1
    [[ -f "$RENEW_TMP/job.$id/log" ]] && cat "$RENEW_TMP/job.$id/log"
  done
  return 0
}

_renew_running() {
  local id n=0
  for id in "${!_RENEW_JOB_PID[@]}"; do
    [[ -n "${_RENEW_JOB_DONE[$id]:-}" ]] && continue
    kill -0 "${_RENEW_JOB_PID[$id]}" 2>/dev/null && n=$((n + 1))
  done
  printf '%s' "$n"
}

# renew_run <plan-json> <parallel> — run every job; results end up in $RENEW_TMP/job.*/results.jsonl
renew_run() {
  local plan="$1" parallel="$2" job id
  while IFS= read -r job; do
    id="$(jq -r .id <<< "$job")"
    mkdir -p "$RENEW_TMP/job.$id"
    if (( parallel == 1 )); then
      # one job at a time: stream its progress live
      # (no "|| true": that would switch errexit off for everything inside)
      set +e
      ( RENEW_RESULTS="$RENEW_TMP/job.$id/results.jsonl" CA_ERRLOG="$RENEW_TMP/job.$id/err"
        : > "$RENEW_RESULTS"; : > "$CA_ERRLOG"
        _renew_job "$job" )
      set -e
      continue
    fi
    while (( $(_renew_running) >= parallel )); do
      wait -n 2>/dev/null || true
      _renew_reap
    done
    ( RENEW_RESULTS="$RENEW_TMP/job.$id/results.jsonl" CA_ERRLOG="$RENEW_TMP/job.$id/err"
      : > "$RENEW_RESULTS"; : > "$CA_ERRLOG"
      _renew_job "$job" ) > "$RENEW_TMP/job.$id/log" 2>&1 &
    _RENEW_JOB_PID[$id]=$!
  done < <(jq -c '.[]' <<< "$plan")
  while (( $(_renew_running) > 0 )); do
    wait -n 2>/dev/null || true
    _renew_reap
  done
  wait 2>/dev/null || true
  _renew_reap
}

# renew_collect <plan-json> — every result of the run as a JSON array. A cert
# whose job died before recording anything is reported (and recorded) as failed.
renew_collect() {
  local plan="$1" results f cert
  results="$(for f in "$RENEW_TMP"/job.*/results.jsonl; do if [[ -f "$f" ]]; then cat "$f"; fi; done | jq -sc .)"
  while IFS= read -r cert; do
    [[ -n "$cert" ]] || continue
    RENEW_RESULTS="$RENEW_TMP/results.orphans.jsonl"
    _renew_fail "$cert" 1 "worker stopped before this cert finished"
  done < <(jq -c --argjson r "$results" '.[].nodes[].batches[].certs[] | select(.id as $i | ($r | map(.id) | index($i)) == null)' <<< "$plan")
  if [[ -s "$RENEW_TMP/results.orphans.jsonl" ]]; then
    results="$(jq -sc --argjson r "$results" '$r + .' "$RENEW_TMP/results.orphans.jsonl")"
  fi
  printf '%s\n' "$results"
}

# renew_report <results-json> <started> <skipped> — the run's report document
renew_report() {
  jq -c --arg s "$2" --arg f "$(now_utc)" --argjson skipped "$3" '
    {started: $s, finished: $f,
     renewed: (map(select(.ok)) | length),
     failed:  (map(select(.ok | not) | select(.halted // false | not)) | length),
     halted:  (map(select(.halted // false)) | length),
     skipped: $skipped, certs: .,
     routes: [group_by(.route)[] | select(.[0].route != null)
              | {name: .[0].route, ok: all(.ok), certs: map(.id)}
                + (if all(.ok) then {} else {error: (map(select(.ok | not)) | first | .error)} end)],
     groups: [group_by(.group)[] | select(.[0].group != null)
              | {name: .[0].group, ok: all(.ok), certs: map(.id)}
                + (if all(.ok) then {} else {halted: (map(select(.halted // false)) | length > 0),
                                            failed_node: (map(select(.ok | not) | select(.halted // false | not)) | first | .node)} end)]}' <<< "$1"
}

# renew_print_summary <report-json>
renew_print_summary() {
  local report="$1"
  say ""
  say "=== summary: $(jq -r '"\(.renewed) renewed, \(.failed) failed"
        + (if .halted > 0 then ", \(.halted) halted" else "" end)
        + (if .skipped > 0 then ", \(.skipped) skipped (disabled)" else "" end)' <<< "$report") ==="
  [[ "$CA_QUIET" == true ]] && return 0
  jq -r '.certs[] | if .ok then "    [✓] \(.id) (\(.node)/\(.service)): valid until \(.not_after // "?")"
                    elif (.halted // false) then "    [~] \(.id) (\(.node)/\(.service)): \(.error)"
                    else "    [✗] \(.id) (\(.node)/\(.service)): \(.error)" end' <<< "$report"
  return 0
}

# renew_dry_run <plan-json> <skipped> <parallel> — show what a run would do
renew_dry_run() {
  local plan="$1" skipped="$2" parallel="$3"
  local n_certs
  n_certs="$(jq '[.[].nodes[].batches[].certs[]] | length' <<< "$plan")"
  say "[dry-run] would renew $n_certs cert(s) in $(jq length <<< "$plan") job(s), up to $parallel at a time — nothing is issued, pushed or reloaded:"
  jq -r '.[] | (if (.nodes | length) > 1 then "  job \(.id + 1): one node at a time (rolling group or shared host)" else "  job \(.id + 1):" end),
         (.nodes[] | "    \(.node):", (.batches[] | "      \(.service):", (.certs[] |
           "          \(.id)  (\(.type), profile \(.profile)\(if .route then ", route \(.route)" else "" end)\(if .group then ", group \(.group)" else "" end)\(if .due_reason then " — \(.due_reason)" else "" end))")))' <<< "$plan"
  (( skipped )) && say "  ($skipped disabled cert(s) skipped)"
  if [[ "$CA_JSON" == true ]]; then
    jq -c --argjson skipped "$skipped" --argjson parallel "$parallel" '[.[].nodes[].batches[].certs[]] as $c
      | {dry_run: true, skipped: $skipped, parallel: $parallel,
         jobs: map({id, nodes: [.nodes[].node]}),
         batches: [.[].nodes[] | .node as $n | .batches[] | {node: $n, service, certs: [.certs[].id]}],
         certs: [$c[] | {id, node, service, type, profile, route, group, due_reason}],
         routes: [$c | group_by(.route)[] | select(.[0].route != null) | {name: .[0].route, certs: map(.id)}]}' <<< "$plan" | json_print
  fi
}

# ── After a run: notifications, metrics ─────────────────────────────────────

# _renew_notify_failures <report-json> — one message for the certs that newly failed
# (or are still failing and due for a repeat), one for the ones that recovered
_renew_notify_failures() {
  notify_configured || return 0
  local report="$1" id where e lines=() ids=() keys=() k summary
  if notify_event_enabled renew_failed; then
    while IFS=$'\t' read -r id where e; do
      notify_due "cert:$id" || continue
      lines+=("$id ($where): $e"); ids+=("$id")
    done < <(jq -r '.certs[] | select(.ok | not) | select(.halted // false | not) | [.id, "\(.node)/\(.service)", .error] | @tsv' <<< "$report")
  fi
  if (( ${#ids[@]} )); then
    summary="$(printf '%s; ' "${lines[@]}")"
    if notify_send renew_failed critical "${#ids[@]} cert(s) failed to renew: ${summary%; }" \
         "$(jq -nc '{certs: $ARGS.positional}' --args "${ids[@]}")"; then
      for id in "${ids[@]}"; do notify_mark "cert:$id" renew_failed; done
    fi
  fi
  ids=()
  mapfile -t keys < <(state_query '(.notified // {}) | keys[] | select(startswith("cert:"))')
  for k in ${keys[@]+"${keys[@]}"}; do
    id="${k#cert:}"
    jq -e --arg i "$id" '.certs[] | select(.id == $i and .ok)' <<< "$report" >/dev/null || continue
    notify_clear "$k" && ids+=("$id")
  done
  if (( ${#ids[@]} )); then
    notify_send renew_recovered info "${#ids[@]} cert(s) renewed again: ${ids[*]}" \
      "$(jq -nc '{certs: $ARGS.positional}' --args "${ids[@]}")" || true
  fi
}

# _renew_notify_expiring — certs less than half their renewal window from expiry:
# renewal has been failing for long. Looks at state only, so every tick can do it.
_renew_notify_expiring() {
  notify_configured || return 0
  local classified id where hours lines=() ids=() keys=() k summary worst=warning
  classified="$(renew_classify "$(registry_certs 'map(select(.enabled != false))' -c)")"
  if notify_event_enabled expiring_soon; then
    while IFS=$'\t' read -r id where hours; do
      [[ "$hours" == -* || "$hours" == 0 ]] && worst=critical
      notify_due "expiring:$id" || continue
      lines+=("$id ($where): ${hours}h left"); ids+=("$id")
    done < <(jq -r '.[] | select(.status == "expiring" or .status == "expired") | [.id, "\(.node)/\(.service)", .hours_left] | @tsv' <<< "$classified")
  fi
  if (( ${#ids[@]} )); then
    summary="$(printf '%s; ' "${lines[@]}")"
    if notify_send expiring_soon "$worst" "${#ids[@]} cert(s) close to expiry and not renewed: ${summary%; }" \
         "$(jq -nc '{certs: $ARGS.positional}' --args "${ids[@]}")"; then
      for id in "${ids[@]}"; do notify_mark "expiring:$id" expiring_soon; done
    fi
  fi
  mapfile -t keys < <(state_query '(.notified // {}) | keys[] | select(startswith("expiring:"))')
  for k in ${keys[@]+"${keys[@]}"}; do
    jq -e --arg i "${k#expiring:}" '.[] | select(.id == $i and (.status == "expiring" or .status == "expired"))' <<< "$classified" >/dev/null \
      || notify_clear "$k" || true
  done
}

# renew_housekeeping — every run, with work or not: the timer is alive, nodes that
# left the registry are forgotten, expiry warnings, metrics. Never fails the run.
renew_housekeeping() {
  state_tick
  state_prune_nodes "$(registry_query '[.nodes[]?.name]' -c)"
  _renew_notify_expiring || true
  report_metrics_write || true
  ha_push_after_change || true          # a primary's new state reaches the standby at once
  return 0
}
