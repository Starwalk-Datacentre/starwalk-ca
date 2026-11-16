#!/bin/bash
# commands/renew.sh — ca renew --due | --cert <id> | --route <name> | --node <name> [--service <s>] | --domain <d> | --all
#
# Thin front end: parse flags, select certs, hand them to the engine in
# lib/renew.sh (due selection, jobs, parallel nodes, rolling groups, retries,
# stage → activate per service). Every result lands in state.json.
# Exit codes: 0 all renewed · 1 some failed · 2 all failed · 3 precondition

# shellcheck source=lib/renew.sh
source "$CA_CODE_DIR/lib/renew.sh"

cmd_renew() {
  local CERT ROUTE NODE SERVICE DOMAIN ALL DUE PARALLEL
  cli_begin "renew" "Issue, push and activate certs, isolating failures per cert, service and node." "json dry-run"
  cli_opt --due      bool  DUE      "Only certs inside their renewal window or never issued (what the timer runs); combines with the selectors below"
  cli_opt --cert     name  CERT     "Renew one cert"
  cli_opt --route    name  ROUTE    "Renew both certs of a route"
  cli_opt --node     name  NODE     "Renew every cert on a node"
  cli_opt --service  name  SERVICE  "Only certs of this service (with --node or --all)"
  cli_opt --domain   host  DOMAIN   "Renew certs whose CN or SANs contain this name"
  cli_opt --all      bool  ALL      "Renew every enabled cert, due or not"
  cli_opt --parallel int   PARALLEL "Nodes renewed at the same time (1-32)" 4
  cli_example "ca renew --due                      # what the 15-minute timer runs"
  cli_example "ca renew --all --parallel 8"
  cli_example "ca renew --route web --dry-run"
  cli_example "ca renew --all --json | jq '.certs[] | select(.ok | not)'"
  cli_parse "$@"

  local selectors=0
  [[ -n "$CERT"   ]] && selectors=$((selectors + 1))
  [[ -n "$ROUTE"  ]] && selectors=$((selectors + 1))
  [[ -n "$NODE"   ]] && selectors=$((selectors + 1))
  [[ -n "$DOMAIN" ]] && selectors=$((selectors + 1))
  [[ "$ALL" == true ]] && selectors=$((selectors + 1))
  if [[ "$DUE" == true && $selectors -eq 0 ]]; then
    ALL=true selectors=1                 # --due on its own: every enabled cert that is due
  fi
  (( selectors == 1 )) || _cli_usage_error "Give exactly one of --due, --cert, --route, --node, --domain or --all"
  [[ -z "$SERVICE" || -n "$NODE" || "$ALL" == true ]] || _cli_usage_error "--service goes with --node or --all"
  valid_int "$PARALLEL" && (( PARALLEL >= 1 && PARALLEL <= 32 )) || _cli_usage_error "--parallel must be between 1 and 32"
  PARALLEL=$((10#$PARALLEL))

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
  local skipped certs order targets
  skipped="$(jq '[.[] | select(.enabled == false)] | length' <<< "$selected")"
  certs="$(jq -c 'map(select(.enabled != false))' <<< "$selected")"
  order="$(registry_query '[.nodes[]?.name]' -c)"
  targets="$(registry_query '[.nodes[]? | {key: .name, value: "\(.ip):\(.ssh_port // 22):\(.cert_user // "cert")"}] | from_entries' -c)"

  if [[ "$CA_DRY_RUN" == true ]]; then
    [[ "$DUE" == true ]] && certs="$(renew_due "$certs")"
    renew_dry_run "$(renew_plan "$certs" "$order" "$targets")" "$skipped" "$PARALLEL"
    return 0
  fi

  # ── One renew at a time ──
  RENEW_AUDIT=true
  trap '_renew_exit' EXIT
  mkdir -p "$CA_RUN_DIR"
  exec {_RENEW_LOCK_FD}>"$CA_RENEW_LOCK"
  if ! flock -n "$_RENEW_LOCK_FD"; then
    # the timer fires every 15 minutes: a run that is still busy is not an error
    [[ "$DUE" == true ]] && { RENEW_AUDIT=false; say "A previous 'ca renew' is still running — nothing to do"; return "$EX_OK"; }
    die "$EX_PRECOND" "Another 'ca renew' is already running — exiting"
  fi

  core_load_config
  require_cmd openssl
  [[ "$REMOTE_CERT_DIR" =~ ^/[A-Za-z0-9._/-]+$ ]] || die "$EX_PRECOND" "REMOTE_CERT_DIR must be an absolute path: $REMOTE_CERT_DIR"

  local started n_certs
  started="$(now_utc)"
  if [[ "$DUE" == true ]]; then
    certs="$(renew_due "$certs")"
    if [[ "$certs" == "[]" ]]; then
      RENEW_AUDIT=false
      renew_housekeeping
      info "Nothing is due for renewal"
      [[ "$CA_JSON" == true ]] && json_out '{renewed: 0, failed: 0, halted: 0, skipped: $s, certs: [], routes: [], groups: []}' --argjson s "$skipped"
      return "$EX_OK"
    fi
  elif [[ "$certs" == "[]" ]]; then
    renew_housekeeping
    info "No enabled certs to renew"
    [[ "$CA_JSON" == true ]] && json_out '{renewed: 0, failed: 0, halted: 0, skipped: $s, certs: [], routes: [], groups: []}' --argjson s "$skipped"
    return "$EX_OK"
  fi

  # only now: there is work, so decrypt the signing key (and only for this run)
  require_cmd step
  mkdir -p "$LOCAL_CERT_DIR"
  RENEW_TMP="$(mktemp -d "$CA_RUN_DIR/renew.XXXXXX")"
  trap '_renew_abort' INT TERM
  renew_signer_setup
  _renew_step_templates

  local plan
  plan="$(renew_plan "$certs" "$order" "$targets")"
  n_certs="$(jq -c '[.[].nodes[].batches[].certs[]] | length' <<< "$plan")"
  say ""
  say "=== ca renew - $(date -u '+%Y-%m-%d %H:%M:%S UTC') ==="
  info "$n_certs cert(s) in $(jq length <<< "$plan") job(s), up to $PARALLEL node(s) at a time$( (( skipped )) && echo ", $skipped disabled skipped")"

  renew_run "$plan" "$PARALLEL"

  local results report ok_n fail_n halted_n
  results="$(renew_collect "$plan")"
  report="$(renew_report "$results" "$started" "$skipped")"
  ok_n="$(jq .renewed <<< "$report")" fail_n="$(jq .failed <<< "$report")" halted_n="$(jq .halted <<< "$report")"

  state_write '.last_run = ($r | {started, finished, renewed, failed, halted, skipped})
               | if ($r.failed == 0 and $r.halted == 0) then .last_ok = $r.finished else . end' --argjson r "$report"
  state_prune "$(registry_certs 'map(.id)' -c)"
  _renew_notify_failures "$report" || true
  renew_housekeeping

  renew_print_summary "$report"
  [[ "$CA_JSON" == true ]] && json_print <<< "$report"

  if (( fail_n == 0 && halted_n == 0 )); then return "$EX_OK"
  elif (( ok_n > 0 )); then return "$EX_FAIL"
  else return "$EX_ALLFAIL"; fi
}
