#!/bin/bash
# commands/trust.sh — ca trust show | push
#
# The trust bundle ($CA_CHAIN, normally the root certificate) is what every
# node verifies certs against. A renewal sends it along with the certs;
# `ca trust push` sends it on its own — to roll in a second root before
# rotating the first, or to fix a node whose bundle is out of date — and
# reloads the node's services so they read it. Several roots may sit in one
# bundle file during a rotation.

trust_usage() {
  cat <<USAGE_EOF

Usage:
  ca trust show                          Certificates in the trust bundle
  ca trust push [--node <n> | --all]     Push the bundle to agent nodes and reload their services

Run 'ca trust <verb> --help' for flags.

USAGE_EOF
}

trust_show() {
  cli_begin "trust show" "List the certificates in the trust bundle that nodes verify against." "json"
  cli_parse "$@"
  registry_require
  core_load_config
  require_cmd openssl
  [[ -f "$CA_CHAIN" ]] || die "$EX_PRECOND" "Trust bundle not found: $CA_CHAIN"
  local certs tmp i=0 rows=()
  tmp="$(mktemp -d "${TMPDIR:-/tmp}/trust.XXXXXX")"
  # one file per certificate of the bundle
  awk -v d="$tmp" '/-----BEGIN CERTIFICATE-----/ {n++} n {print > (d "/c" n ".pem")}' "$CA_CHAIN"
  local f
  for f in "$tmp"/c*.pem; do
    [[ -f "$f" ]] || continue
    i=$((i + 1))
    rows+=("$(jq -nc --arg s "$(openssl x509 -in "$f" -noout -subject | sed 's/^subject= *//')" \
        --arg fp "$(openssl x509 -in "$f" -noout -fingerprint -sha256 | cut -d= -f2)" \
        --arg e "$(openssl x509 -in "$f" -noout -enddate | cut -d= -f2)" \
        --argjson ca "$(openssl x509 -in "$f" -noout -ext basicConstraints 2>/dev/null | grep -q 'CA:TRUE' && echo true || echo false)" \
        '{subject: $s, sha256: $fp, not_after: $e, ca: $ca}')")
  done
  rm -rf "$tmp"
  certs="$(printf '%s\n' ${rows[@]+"${rows[@]}"} | jq -sc .)"
  [[ "$CA_JSON" == true ]] && { json_out '{bundle: $b, certs: $c}' --arg b "$CA_CHAIN" --argjson c "$certs"; return 0; }
  say "  $CA_CHAIN — $i certificate(s)"
  jq -r '.[] | "    \(.subject)\(if .ca then "" else "   (NOT a CA)" end)\n      sha256 \(.sha256)\n      expires \(.not_after)"' <<< "$certs"
}

trust_push() {
  local NODE ALL
  cli_begin "trust push" "Push the trust bundle to agent nodes and reload their services so they read it." "json dry-run"
  cli_opt --node name NODE "One node"
  cli_opt --all  bool ALL  "Every agent node"
  cli_example "ca trust push --all"
  cli_parse "$@"
  [[ -n "$NODE" || "$ALL" == true ]] || _cli_usage_error "Give --node <name> or --all"
  [[ -z "$NODE" || "$ALL" != true ]] || _cli_usage_error "--node and --all do not go together"
  registry_require
  require_cmd jq ssh flock
  [[ -z "$NODE" ]] || node_exists "$NODE" || die "$EX_PRECOND" "Node '$NODE' not found"

  local nodes n legacy=()
  mapfile -t nodes < <(registry_query '.nodes[]? | select($n == "" or .name == $n) | .name' --arg n "$NODE")
  (( ${#nodes[@]} )) || die "$EX_PRECOND" "No nodes enrolled"
  local agents=()
  for n in "${nodes[@]}"; do
    if node_is_agent "$n"; then agents+=("$n"); else legacy+=("$n"); fi
  done
  (( ${#legacy[@]} )) && warn "No agent on: ${legacy[*]} — skipped (their next renewal sends the bundle; or: ca node upgrade <name>)"
  (( ${#agents[@]} )) || die "$EX_PRECOND" "No agent nodes to push to"

  if [[ "$CA_DRY_RUN" == true ]]; then
    say "[dry-run] would push the trust bundle to: ${agents[*]} and reload their services"
    [[ "$CA_JSON" == true ]] && json_out '{dry_run: true, nodes: $n, skipped: $s}' \
      --argjson n "$(jq -nc '$ARGS.positional' --args "${agents[@]}")" --argjson s "$(jq -nc '$ARGS.positional' --args ${legacy[@]+"${legacy[@]}"})"
    return 0
  fi

  mkdir -p "$CA_RUN_DIR"
  exec {_TRUST_LOCK_FD}>"$CA_RENEW_LOCK"
  flock -n "$_TRUST_LOCK_FD" || die "$EX_PRECOND" "A 'ca renew' is running — push the trust bundle when it is done"
  core_load_config
  [[ -f "$CA_CHAIN" ]] || die "$EX_PRECOND" "Trust bundle not found: $CA_CHAIN"

  local results=() rc ok_n=0 fail_n=0
  for n in "${agents[@]}"; do
    say ""; info "$n"
    CA_ERRLOG="$(mktemp "$CA_RUN_DIR/trust.XXXXXX")"
    set +e; ( set -e; _trust_push_node "$n" ); rc=$?; set -e
    if (( rc == 0 )); then
      ok_n=$((ok_n + 1)); results+=("$(jq -nc --arg n "$n" '{node: $n, ok: true}')")
    else
      fail_n=$((fail_n + 1))
      results+=("$(jq -nc --arg n "$n" --arg e "$(tail -1 "$CA_ERRLOG")" '{node: $n, ok: false, error: $e}')")
    fi
    rm -f "$CA_ERRLOG"; CA_ERRLOG=""
    node_close "$n"
  done
  say ""
  say "=== trust bundle: $ok_n node(s) updated, $fail_n failed ==="
  [[ "$CA_JSON" == true ]] && printf '%s\n' "${results[@]}" | jq -sc '{updated: (map(select(.ok)) | length), failed: (map(select(.ok | not)) | length), nodes: .}' | json_print
  if (( fail_n == 0 )); then return "$EX_OK"
  elif (( ok_n > 0 )); then return "$EX_FAIL"
  else return "$EX_ALLFAIL"; fi
}

# _trust_push_node <node> — stage the bundle, then one trust-only activate per service
# that has certs on the node (that is what makes the service reload and read it)
_trust_push_node() {
  local node="$1" svc tpl out arc line st res detail
  retry_transient agent_call "$node" hello >/dev/null || return "$?"
  retry_transient agent_push_trust "$node" || return "$?"
  while read -r svc; do
    [[ -n "$svc" ]] || continue
    tpl="$(service_json "$node" "$svc" | jq -r .template)"
    set +e; out="$(agent_call "$node" activate "$svc" "$tpl" 2>&1)"; arc=$?; set -e
    while IFS= read -r line; do
      [[ "$line" == STEP\|* ]] || continue
      IFS='|' read -r _ st res detail <<< "$line"
      case "$res" in
        ok)   say "    [$st] ok${detail:+  $detail}" ;;
        skip) say "    [$st] skipped: $detail" ;;
        fail) say "    [$st] FAILED: $detail" ;;
      esac
    done <<< "$out"
    if (( arc != 0 )) || ! grep -q '^RESULT|ok|-' <<< "$out"; then
      if grep -q 'no cert ids' <<< "$out"; then
        err "$node/$svc: this agent predates trust push — update it: ca node upgrade $node"
      else
        err "$node/$svc: $(grep -v '^[[:space:]]*$' <<< "$out" | tail -1)"
      fi
      return 1
    fi
    ok "$node/$svc reloaded with the new trust bundle"
  done < <(registry_certs '[.[] | select(.node == $n and .enabled != false) | .service] | unique[]' --arg n "$node")
}
