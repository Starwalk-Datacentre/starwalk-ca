#!/bin/bash
# commands/notify.sh — ca notify show | test
#
# Destinations come from ca.conf (NOTIFY_WEBHOOKS, NOTIFY_MAIL, NOTIFY_EVENTS,
# NOTIFY_REPEAT_HOURS); see lib/notify.sh.

notify_usage() {
  cat <<USAGE_EOF

Usage:
  ca notify show                        Configured destinations (URLs masked) and events
  ca notify test [--event <e>]          Send a test message to every destination

Events: renew_failed renew_recovered expiring_soon node_unreachable node_recovered ha_stale ha_promoted ha_fenced

USAGE_EOF
}

notify_show() {
  cli_begin "notify show" "Show where notifications go." "json"
  cli_parse "$@"
  [[ -f "$CA_CONF" ]] && core_load_config
  local dests
  dests="$(notify_destinations | while IFS= read -r d; do
             if [[ "$d" == mail:* ]]; then printf '%s\n' "$d"; else notify_mask "$d"; fi; done | jq -Rsc 'split("\n") | map(select(. != ""))')"
  if [[ "$CA_JSON" == true ]]; then
    json_out '{destinations: $d, events: ($e | if . == "" then "all" else . end), repeat_hours: ($r | tonumber)}' \
      --argjson d "$dests" --arg e "${NOTIFY_EVENTS:-}" --arg r "${NOTIFY_REPEAT_HOURS:-6}"
    return 0
  fi
  if [[ "$dests" == "[]" ]]; then
    say "  No destination configured. In $CA_CONF:"
    say '    NOTIFY_WEBHOOKS="https://hooks.slack.com/services/... text+https://ntfy.sh/my-topic"'
    say '    NOTIFY_MAIL="ops@example.com"'
    return 0
  fi
  say "  Destinations:"; jq -r '.[] | "    " + .' <<< "$dests"
  say "  Events:        ${NOTIFY_EVENTS:-all}"
  say "  Repeat every:  ${NOTIFY_REPEAT_HOURS:-6}h while a problem lasts"
}

notify_test() {
  local EVENT
  cli_begin "notify test" "Send a test message to every destination." "json"
  cli_opt --event str EVENT "Event name to send (default: test)" test
  cli_parse "$@"
  [[ "$NOTIFY_ALL_EVENTS" == *" $EVENT "* ]] || die "$EX_USAGE" "Unknown event '$EVENT'"
  [[ -f "$CA_CONF" ]] && core_load_config
  notify_configured || die "$EX_PRECOND" "No notification destination configured (ca notify show)"
  if [[ -n "${NOTIFY_EVENTS:-}" && " $NOTIFY_EVENTS " != *" $EVENT "* ]]; then
    die "$EX_PRECOND" "'$EVENT' is not in NOTIFY_EVENTS ($NOTIFY_EVENTS)"
  fi
  if notify_send "$EVENT" info "Test message from ca $CA_VERSION" '{"test": true}'; then
    [[ "$CA_JSON" == true ]] && json_out '{ok: true}'
    ok "Sent '$EVENT' to $(notify_destinations | wc -l | tr -d ' ') destination(s)"
  else
    die "$EX_FAIL" "Could not deliver the message (details above)"
  fi
}
