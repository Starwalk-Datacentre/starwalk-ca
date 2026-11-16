#!/bin/bash
# lib/notify.sh — tell a human when something needs them.
#
# ca.conf:
#   NOTIFY_WEBHOOKS="https://hooks.example/abc text+https://ntfy.sh/mytopic"
#       space-separated. A plain URL gets a JSON body that Slack, Discord and
#       Mattermost all read ({"text", "content", ...}); a "text+" prefix posts the
#       message as plain text with Title/Priority headers (ntfy and similar).
#   NOTIFY_MAIL="ops@example.com"     also mail it (needs mail/mailx/sendmail; a local
#                                     MTA usually cannot run inside the hardened systemd unit)
#   NOTIFY_EVENTS="renew_failed ..."  which events to send (default: all)
#   NOTIFY_REPEAT_HOURS=6             how often a persisting problem is repeated
#
# Events: renew_failed renew_recovered expiring_soon node_unreachable
#         node_recovered ha_stale ha_promoted ha_fenced test
#
# A problem is reported when it starts, repeated every NOTIFY_REPEAT_HOURS while
# it lasts, and a recovery notice follows when it ends. The bookkeeping is
# state.json's "notified" map, keyed by e.g. "cert:app_web" or "node:web-01".
# Sending never fails the caller: a dead webhook is a warning, not a failed renewal.

[[ -n "${_CA_NOTIFY_LOADED:-}" ]] && return 0
_CA_NOTIFY_LOADED=1

NOTIFY_ALL_EVENTS=" renew_failed renew_recovered expiring_soon node_unreachable node_recovered ha_stale ha_promoted ha_fenced test "
NOTIFY_URL_RE='^(text\+)?https?://[A-Za-z0-9._~:/?&=%#@+,;-]+$'

# notify_destinations — one destination per line (webhooks, then "mail:<address>")
notify_destinations() {
  local u
  for u in ${NOTIFY_WEBHOOKS:-}; do printf '%s\n' "$u"; done
  [[ -z "${NOTIFY_MAIL:-}" ]] || printf 'mail:%s\n' "$NOTIFY_MAIL"
  return 0
}

notify_configured() { [[ -n "$(notify_destinations)" ]]; }

# notify_event_enabled <event>
notify_event_enabled() {
  [[ "$NOTIFY_ALL_EVENTS" == *" $1 "* ]] || return 1
  [[ -z "${NOTIFY_EVENTS:-}" ]] && return 0
  [[ " ${NOTIFY_EVENTS} " == *" $1 "* ]]
}

# notify_mask <destination> — the URL without its path or query (those often hold the secret)
notify_mask() {
  sed -E 's#^((text\+)?https?://[^/?]+).*#\1/…#' <<< "$1"
}

# notify_send <event> <severity: info|warning|critical> <summary> [details-json]
# Sends to every destination now. Returns 0 if at least one accepted it (or nothing is configured).
notify_send() {
  local event="$1" severity="$2" summary="$3" details="${4:-}" dest sent=0 failed=0
  [[ -n "$details" ]] || details='{}'
  [[ "${CA_DRY_RUN:-false}" == true ]] && return 0
  notify_event_enabled "$event" || return 0
  notify_configured || return 0
  local host body
  host="$(hostname 2>/dev/null || uname -n 2>/dev/null || echo ca)"
  body="$(jq -nc --arg e "$event" --arg s "$severity" --arg m "$summary" --arg h "$host" --arg t "$(now_utc)" \
           --argjson d "$details" --arg v "${CA_VERSION:-}" \
    '{event: $e, severity: $s, summary: $m, text: "[\($h)] \($m)", content: "[\($h)] \($m)",
      host: $h, time: $t, version: $v, details: $d}')"
  while IFS= read -r dest; do
    [[ -n "$dest" ]] || continue
    if _notify_one "$dest" "$event" "$severity" "$summary" "$body" "$host"; then sent=$((sent + 1))
    else failed=$((failed + 1)); warn "notify: could not deliver '$event' to $(notify_mask "$dest")"; fi
  done < <(notify_destinations)
  (( sent > 0 || failed == 0 ))
}

_notify_one() {
  local dest="$1" event="$2" severity="$3" summary="$4" body="$5" host="$6" url prio
  if [[ "$dest" == mail:* ]]; then
    local to="${dest#mail:}" mailer
    [[ "$to" =~ ^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+$ ]] || return 1
    for mailer in mail mailx; do
      command -v "$mailer" >/dev/null 2>&1 || continue
      printf '%s\n\n%s\n' "$summary" "$(jq -r '.details | tojson' <<< "$body")" | "$mailer" -s "[ca@$host] $event: $summary" "$to"
      return $?
    done
    if command -v sendmail >/dev/null 2>&1; then
      printf 'To: %s\nSubject: [ca@%s] %s: %s\n\n%s\n' "$to" "$host" "$event" "$summary" "$summary" | sendmail -t
      return $?
    fi
    return 1
  fi

  [[ "$dest" =~ $NOTIFY_URL_RE ]] || { warn "notify: ignoring malformed webhook URL"; return 1; }
  command -v curl >/dev/null 2>&1 || { warn "notify: curl is not installed"; return 1; }
  # the URL goes to curl through a config file descriptor, never argv: tokens in URLs show up in `ps`
  if [[ "$dest" == text+* ]]; then
    url="${dest#text+}"
    case "$severity" in critical) prio=urgent ;; warning) prio=high ;; *) prio=default ;; esac
    printf '%s\n' "[$host] $summary" | curl -fsS --max-time 10 -X POST -K <(printf 'url = "%s"\n' "$url") \
      -H "Title: ca $event" -H "Priority: $prio" -H "Tags: $severity" --data-binary @- >/dev/null 2>&1
  else
    printf '%s' "$body" | curl -fsS --max-time 10 -X POST -K <(printf 'url = "%s"\n' "$dest") \
      -H "Content-Type: application/json" --data-binary @- >/dev/null 2>&1
  fi
}

# ── Dedup: report once, repeat while it lasts, report the recovery ──

# Where a problem's bookkeeping lives: state.json, except for "ha:*" keys. A standby's
# state.json is replaced by every sync and it may not write it, so HA alerts keep
# their record in the (never replicated) ha directory.
_notify_at() {  # <key> — when it was reported (empty if not)
  if [[ "$1" == ha:* ]]; then jq -r --arg k "$1" '.[$k].at // empty' "$CA_HA_DIR/notified.json" 2>/dev/null || true
  else state_query '.notified[$k].at // empty' --arg k "$1"; fi
}

# notify_due <key> — true if this problem has not been reported lately
notify_due() {
  notify_configured || return 1
  local hours="${NOTIFY_REPEAT_HOURS:-6}" last
  [[ "$hours" =~ ^[0-9]+$ ]] || hours=6
  last="$(_notify_at "$1")"
  [[ -n "$last" ]] || return 0
  (( $(date +%s) - $(date -u -d "$last" +%s 2>/dev/null || echo 0) >= hours * 3600 ))
}

# notify_mark <key> <event> — remember that the problem was reported now
notify_mark() {
  if [[ "$1" == ha:* ]]; then
    local current
    current="$(cat "$CA_HA_DIR/notified.json" 2>/dev/null)" || current='{}'
    [[ -n "$current" ]] || current='{}'
    ha_write notified.json "$(jq -c --arg k "$1" --arg e "$2" --arg ts "$(now_utc)" '. + {($k): {at: $ts, event: $e}}' <<< "$current")"
  else
    state_write '.notified[$k] = {at: $ts, event: $e}' --arg k "$1" --arg e "$2" --arg ts "$(now_utc)"
  fi
}

# notify_clear <key> — the problem is over; true if it had been reported (send a recovery notice)
notify_clear() {
  [[ -n "$(_notify_at "$1")" ]] || return 1
  if [[ "$1" == ha:* ]]; then
    ha_write notified.json "$(jq -c --arg k "$1" 'del(.[$k])' "$CA_HA_DIR/notified.json")"
  else
    state_write 'del(.notified[$k])' --arg k "$1"
  fi
}

# notify_problem <key> <event> <severity> <summary> [details-json] — one problem, deduplicated
notify_problem() {
  notify_event_enabled "$2" || return 0
  notify_due "$1" || return 0
  # only a delivered message counts as reported: a dead webhook is retried on the next run
  if notify_send "$2" "$3" "$4" "${5:-}"; then notify_mark "$1" "$2"; fi
  return 0
}
