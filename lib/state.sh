#!/bin/bash
# lib/state.sh — observed state: what actually happened to each cert.
#
# The registry says what should exist (nodes, services, certs, routes);
# state.json records what renewals did: serial, validity, last success, last
# error and consecutive failures per cert. Only renew (and pruning) writes it,
# under its own lock, atomically. Losing it loses history, never config.
#
#   { "schema": 1,
#     "certs": { "<cert id>": { serial, not_before, not_after, sha256, node, service,
#                               profile, last_attempt, last_success, last_error,
#                               failures, validated, signed_by } },
#     "nodes": { "<node>": { reachable, last_check, last_seen, last_error, clock_skew_s } },
#     "notified": { "<key>": { at, event } },     (dedup for notifications, see lib/notify.sh)
#     "last_run": { started, finished, renewed, failed, halted, skipped },
#     "last_ok": <finish time of the last run with no failure>,
#     "last_tick": <last time a renew run looked at the certs, work or not> }

[[ -n "${_CA_STATE_LOADED:-}" ]] && return 0
_CA_STATE_LOADED=1

STATE_EMPTY='{"schema":1,"certs":{},"nodes":{},"last_run":null}'

# state_json — current state (empty state if the file is missing or unreadable)
state_json() {
  if [[ -r "$CA_STATE_FILE" ]] && jq -e '.schema == 1' "$CA_STATE_FILE" >/dev/null 2>&1; then
    cat "$CA_STATE_FILE"
  else
    printf '%s\n' "$STATE_EMPTY"
  fi
}

state_query() {
  local filter="$1"; shift
  state_json | jq -r "$@" "$filter"
}

# state_write <jq-filter> [jq args...] — apply filter under the state lock.
# Never fails the caller's run: a state write problem is reported and ignored.
state_write() {
  local filter="$1"; shift
  [[ "${CA_DRY_RUN:-false}" == true ]] && return 0
  # a standby's state is whatever the primary sent; local observations would be overwritten anyway
  if [[ -z "${CA_HA_BYPASS:-}" ]] && declare -F ha_role >/dev/null; then
    case "$(ha_role)" in standby|fenced) return 0 ;; esac
  fi
  local fd tmp
  {
    exec {fd}>"$CA_STATE_LOCK" && flock -w 30 "$fd"
  } 2>/dev/null || { warn "state: could not lock $CA_STATE_LOCK — result not recorded"; return 0; }
  tmp="$(mktemp "$(dirname "$CA_STATE_FILE")/.state.json.XXXXXX")" || { exec {fd}>&-; return 0; }
  if state_json | jq -c "$@" "$filter" > "$tmp" && jq -e '.schema == 1' "$tmp" >/dev/null; then
    chmod 600 "$tmp"
    if [[ $EUID -eq 0 ]]; then
      chown --reference="$CA_STATE_FILE" "$tmp" 2>/dev/null || chown --reference="$REGISTRY" "$tmp" 2>/dev/null || true
    fi
    mv -f "$tmp" "$CA_STATE_FILE"
  else
    rm -f "$tmp"
    warn "state: update failed — $CA_STATE_FILE left unchanged"
  fi
  exec {fd}>&-
  return 0
}

# state_cert_ok <id> <facts-json> — record a successful issue+activation
state_cert_ok() {
  state_write '.certs[$id] = ((.certs[$id] // {}) + $f
                 + {last_attempt: $ts, last_success: $ts, last_error: null, failures: 0})' \
    --arg id "$1" --argjson f "$2" --arg ts "$(now_utc)"
}

# state_cert_fail <id> <error> [facts-json] — record a failure (keeps the last good facts)
state_cert_fail() {
  local facts="${3:-}"
  [[ -n "$facts" ]] || facts='{}'
  state_write '.certs[$id] = ((.certs[$id] // {}) + $f
                 + {last_attempt: $ts, last_error: $e, failures: ((.certs[$id].failures // 0) + 1)})' \
    --arg id "$1" --arg e "$2" --argjson f "$facts" --arg ts "$(now_utc)"
}

# state_prune <ids-json> — forget certs that are no longer in the registry
state_prune() {
  state_write '.certs |= with_entries(select(.key as $k | $ids | index($k)))' --argjson ids "$1"
}

# state_node_seen <node> <true|false> [error] [clock-skew-seconds] — what the last contact with a node showed
state_node_seen() {
  state_write '.nodes[$n] = ((.nodes[$n] // {}) + {reachable: $ok, last_check: $ts}
                 + (if $ok then {last_seen: $ts, last_error: null} else {last_error: $e} end)
                 + (if $skew == "" then {} else {clock_skew_s: ($skew | tonumber)} end))' \
    --arg n "$1" --argjson ok "$2" --arg e "${3:-}" --arg skew "${4:-}" --arg ts "$(now_utc)"
}

# state_tick — a renew run looked at the certs (even if nothing was due): the timer is alive
state_tick() { state_write '.last_tick = $ts' --arg ts "$(now_utc)"; }

# state_prune_nodes <names-json> — forget nodes that are no longer in the registry
state_prune_nodes() {
  state_write '.nodes |= with_entries(select(.key as $k | $names | index($k)))' --argjson names "$1"
}
