#!/bin/bash
# lib/tui.sh — the terminal UI behind `ca tui` (gum).
#
# The TUI is a client of the CLI and nothing else: it never reads registry.json,
# state.json or keys. Everything it shows and lets you pick comes from
# `ca <command> --json` parsed with jq; every change is a `ca ...` command run in
# the foreground (so its own prompts, such as the host key fingerprint check of
# `ca node add`, still reach you) and recorded in the audit log like any other.
# Detail views (`node show`, `cert show`, ...) show the CLI's own text.
#
# Layout of this file:
#   1. renderers      pure: JSON in, text out (tui_fmt_*), no gum, easy to test
#   2. gum wrappers   the only place that knows gum's flags (tui_choose, tui_ask, ...)
#   3. screens        dashboard, nodes, services, certs, routes, renew, HA, doctor, audit
#
# Test hooks: CA_TUI_GUM (the gum binary), CA_TUI_CA (the ca binary).

[[ -n "${_CA_TUI_LOADED:-}" ]] && return 0
_CA_TUI_LOADED=1

TUI_GUM="${CA_TUI_GUM:-gum}"
TUI_CA="${CA_TUI_CA:-$CA_CODE_DIR/ca}"
TUI_ERR=""            # the last lines ca wrote to stderr (tui_fetch)
TUI_TIMEOUT=""        # seconds: the main menu returns 124 after this long (dashboard refresh)
REPLY=""

# ═══ 1. Renderers ═══════════════════════════════════════════════════════════

# Shared jq helpers; colors arrive as $G $Y $R $D $B $Z (empty without a terminal).
_TUI_JQ_LIB='
def pad($n): . as $s | ($n - ($s | length)) as $k | if $k > 0 then $s + ([range($k)] | map(" ") | join("")) else $s end;
def cut($n): if length > $n then .[0:($n - 1)] + "…" else . end;
def cell($n): cut($n - 1) | pad($n);   # always a space before the next column
def span($h): if $h == null then "-" else ($h | fabs) as $a
  | (if $a >= 48 then "\(($a / 24) | floor)d" else "\($a | floor)h" end) as $t
  | if $h < 0 then "\($t) ago" else "in \($t)" end end;
def stcol($s): ({ok: $G, due: $Y, expiring: $Y, expired: $R, never: $R, disabled: $D}[$s]) // "";
def when: if . == null or . == "" then "never" else (.[0:16] | sub("T"; " ")) end;
'

# tui_fmt_header <ha-json|""> <status-json|""> — one line: version, role, refresh time
tui_fmt_header() {
  local ha="${1:-}" st="${2:-}" role=""
  if [[ -n "$ha" ]] && jq -e . >/dev/null 2>&1 <<< "$ha"; then
    role="$(jq -r --arg Y "$C_YELLOW" --arg R "$C_RED" --arg Z "$C_RESET" '
      if .role == "primary" then "primary, epoch \(.epoch)"
      elif .role == "standby" then "\($Y)standby\($Z) of \(.primary // "the primary"), epoch \(.epoch)"
      elif .role == "fenced" then "\($R)FENCED\($Z), epoch \(.epoch)"
      else "standalone" end' <<< "$ha")"
  fi
  printf '  %sca v%s%s%s' "$C_BOLD" "${CA_VERSION:-?}" "$C_RESET" "${role:+  ·  $role}"
  [[ -z "$st" ]] || printf '  ·  %s UTC' "$(date -u +%H:%M:%S)"
  printf '\n'
}

# tui_fmt_dashboard <status-json> [rows] — summary, the certs that need attention first, problems
tui_fmt_dashboard() {
  jq -r --arg G "$C_GREEN" --arg Y "$C_YELLOW" --arg R "$C_RED" --arg D "$C_DIM" --arg B "$C_BOLD" --arg Z "$C_RESET" \
    --argjson rows "${2:-12}" "$_TUI_JQ_LIB"'
    (.summary.certs // {}) as $c | (.summary.nodes // {}) as $n
    | ([.certs[] | select(.last_error != null)] | length) as $failing
    | "",
      "  \($B)Certs\($Z)  \($c.total // 0) total   \($G)\($c.ok // 0) ok\($Z)   \($Y)\($c.due // 0) due\($Z)   \($Y)\($c.expiring // 0) expiring\($Z)   \($R)\($c.expired // 0) expired\($Z)   \($R)\($c.never // 0) never issued\($Z)"
        + (if $failing > 0 then "   \($R)\($failing) failing\($Z)" else "" end),
      "  \($B)Nodes\($Z)  \($n.total // 0) total   \($G)\($n.reachable // 0) reachable\($Z)"
        + (if ($n.unreachable // 0) > 0 then "   \($R)\($n.unreachable) unreachable\($Z)" else "" end)
        + (if ($n.unknown // 0) > 0 then "   \($D)\($n.unknown) not seen yet\($Z)" else "" end),
      "",
      (if (.certs | length) == 0 then "  No certs yet — add one under Certs or Routes." else
        "  \($D)\("CERT" | pad(28))\("NODE" | pad(14))\("SERVICE" | pad(10))\("STATUS" | pad(10))\("EXPIRES" | pad(12))LAST RENEWED\($Z)",
        ((.certs | sort_by(if .status == "disabled" then 1e12 else (.hours_left // -1e9) end)) as $all
         | ($all[:$rows][] | "  \(.id | cell(28))\(.node | cell(14))\(.service | cell(10))\(stcol(.status))\(.status | pad(10))\($Z)\(span(.hours_left) | pad(12))\(.last_success | when)"),
         (if ($all | length) > $rows then "  \($D)… \(($all | length) - $rows) more — see Certs\($Z)" else empty end))
      end),
      ([.certs[] | select(.last_error != null) | "  \($R)✗\($Z) \(.id) (\(.node)/\(.service)): \(.last_error | cut(100))"]
       + [.nodes[] | select(.reachable == false or .ssh_ok == false) | "  \($R)✗\($Z) node \(.name): \((.error // "unreachable") | cut(100))"]
       + [.drift[]? | select(.severity != "info") | "  \(if .severity == "critical" then $R else $Y end)!\($Z) \(.node // "")\(if .cert then "/\(.cert)" else "" end): \(.type) — \(.detail // "" | tostring | cut(90))"]
       | if length > 0 then "", "  \($B)Needs attention\($Z)", .[] else empty end)' <<< "$1"
}

# tui_fmt_doctor <doctor-json>
tui_fmt_doctor() {
  jq -r --arg G "$C_GREEN" --arg Y "$C_YELLOW" --arg R "$C_RED" --arg D "$C_DIM" --arg B "$C_BOLD" --arg Z "$C_RESET" '
    "",
    (.checks as $all | (reduce $all[].section as $s ([]; if index([$s]) then . else . + [$s] end))[] as $sec
      | [$all[] | select(.section == $sec)] |
      "  \($B)\($sec)\($Z)",
      (.[] | (if .status == "ok" then "    \($G)[✓]\($Z) \(.message)"
              elif .status == "warn" then "    \($Y)[!]\($Z) \(.message)"
              elif .status == "fail" then "    \($R)[✗]\($Z) \(.message)"
              else "    \($D)[·] \(.message)\($Z)" end),
             (if .hint then "        → \(.hint)" else empty end))),
    "",
    "  \(.summary.ok) ok, \(.summary.warn) warning(s), \(.summary.fail) failed"' <<< "$1"
}

# tui_fmt_audit <audit-json>
tui_fmt_audit() {
  jq -r --arg R "$C_RED" --arg Z "$C_RESET" --arg G "" --arg Y "" --arg D "" --arg B "" "$_TUI_JQ_LIB"'
    if length == 0 then "  No audit entries." else
      "  \("TIME" | pad(21))\("USER" | pad(12))\("COMMAND" | pad(40))RESULT",
      (reverse[] | "  \(.ts | cell(21))\(.user | cell(12))\("\(.verb) \(.args | join(" "))" | cell(40))"
        + (if .result == "ok" then "ok" else "\($R)FAILED (\(.exit))\($Z)" end)) end' <<< "$1"
}

# tui_fmt_ha <ha-json>
tui_fmt_ha() {
  jq -r --arg G "$C_GREEN" --arg Y "$C_YELLOW" --arg R "$C_RED" --arg B "$C_BOLD" --arg Z "$C_RESET" '
    "",
    "  \($B)Role\($Z)        \(.role)   epoch \(.epoch)" + (if .since then "   (since \(.since))" else "" end),
    (if .role == "primary" then
       (if .peer and .peer.host then "  \($B)Standby\($Z)     \(.peer.user // "")@\(.peer.host):\(.peer.port // 22)" else "  \($B)Standby\($Z)     none — add one: sudo ca ha standby add --host <standby>" end),
       (if .sync == null then "  \($B)Last sync\($Z)   never"
        elif .sync.ok then "  \($B)Last sync\($Z)   \($G)\(.sync.at)\($Z)  (seq \(.sync.seq))"
        else "  \($B)Last sync\($Z)   \($R)failed\($Z) at \(.sync.at // "?")" end)
     elif .role == "standby" then
       "  \($B)Primary\($Z)     \(.primary // "?")",
       "  \($B)Heartbeat\($Z)   " + (if .heartbeat_age_s == null then "none yet"
          elif .heartbeat_age_s > (.stale_minutes * 60) then "\($Y)\(.heartbeat_age_s / 60 | floor) min ago — the primary has gone quiet\($Z)"
          else "\($G)\(.heartbeat_age_s)s ago\($Z)" end),
       "  \($B)Auto-promote\($Z) \(if .auto_promote then "on (after \(.promote_after_minutes) min)" else "off — promote by hand" end)"
     elif .role == "fenced" then "  \($R)A newer control plane took over; this one changes nothing.\($Z)"
     else empty end)' <<< "$1"
}

# ═══ 2. gum wrappers ════════════════════════════════════════════════════════
# Every wrapper returns 0 with the answer in REPLY, or non-zero when the user
# cancelled (esc / ctrl-c) — and 124 when a --timeout ran out.

# tui_choose <header> <items...>
tui_choose() {
  local header="$1"; shift
  header="$header   (ctrl-c: ${TUI_BACK:-back})"        # gum's choose has no escape key
  local args=(choose --header "$header" --height 16)
  if [[ -n "$TUI_TIMEOUT" ]] && command -v timeout >/dev/null 2>&1; then
    # gum's own --timeout never fires in 0.14 (checked against the real binary); coreutils' does, with 124,
    # and gum restores the terminal when it is stopped this way. --foreground: gum must keep the tty.
    REPLY="$(timeout --foreground "$TUI_TIMEOUT" "$TUI_GUM" "${args[@]}" "$@")"
  else
    REPLY="$("$TUI_GUM" "${args[@]}" "$@")"
  fi
}

# tui_choose_many <header> <items...> — REPLY is one selection per line
tui_choose_many() {
  local header="$1"; shift
  REPLY="$("$TUI_GUM" choose --no-limit --header "$header" --height 16 "$@")"
}

# tui_ask <prompt> [default] — a required line of text
tui_ask() {
  tui_ask_opt "$@" || return 1
  [[ -n "$REPLY" ]]
}

# tui_ask_opt <prompt> [default] — a line of text, empty allowed
tui_ask_opt() {
  REPLY="$("$TUI_GUM" input --prompt "$1: " --value "${2:-}" --placeholder "${3:-}" --width 60)"
}

# tui_ask_secret <prompt>
tui_ask_secret() {
  REPLY="$("$TUI_GUM" input --password --prompt "$1: " --width 60)"
}

# tui_confirm <question>
tui_confirm() { "$TUI_GUM" confirm "$1"; }

# tui_page — show stdin in a scrollable pager
tui_page() { "$TUI_GUM" pager; }

tui_pause() {
  printf '\n  %spress enter to go on%s ' "$C_DIM" "$C_RESET"
  local _l=""
  read -r _l || true
}

tui_clear() { [[ -t 1 ]] && printf '\033[H\033[2J' || true; }

# ═══ 3. Talking to ca ═══════════════════════════════════════════════════════

# tui_fetch <var> <ca args...> — run `ca <args> --json`; stdout (must be JSON) into <var>
# Sets TUI_ERR to what ca said on stderr. Returns ca's exit code (1 for output that is not JSON).
tui_fetch() {
  local __var="$1" __out __rc __errf
  shift
  __errf="$(mktemp)"
  set +e
  __out="$("$TUI_CA" "$@" --json 2>"$__errf")"
  __rc=$?
  set -e
  TUI_ERR="$(sed -E $'s/\x1b\\[[0-9;]*[A-Za-z]//g' "$__errf" | tail -n 3)"
  rm -f "$__errf"
  if (( __rc == 0 )) && ! jq -e . >/dev/null 2>&1 <<< "$__out"; then
    __rc=1; TUI_ERR="ca ${1:-} printed no JSON"
  fi
  printf -v "$__var" '%s' "$__out"
  return "$__rc"
}

# tui_fail <what> — tell the user a fetch failed and why
tui_fail() {
  printf '\n  %s✗ %s%s\n' "$C_RED" "$1" "$C_RESET"
  [[ -z "$TUI_ERR" ]] || printf '%s\n' "$TUI_ERR" | sed 's/^/    /'
  tui_pause
}

# tui_run <ca args...> — run ca in the foreground (its own prompts work), then wait for a key
tui_run() {
  local rc
  printf '\n  %s$ ca %s%s\n\n' "$C_DIM" "$*" "$C_RESET"
  set +e
  "$TUI_CA" "$@"
  rc=$?
  set -e
  if (( rc == 0 )); then printf '\n  %s✓ done%s\n' "$C_GREEN" "$C_RESET"
  else printf '\n  %s✗ failed (exit %s)%s\n' "$C_RED" "$rc" "$C_RESET"; fi
  tui_pause
  return "$rc"
}

# tui_act <question> <ca args...> — confirm, then run with --yes (the TUI has asked already)
tui_act() {
  local q="$1"; shift
  tui_confirm "$q" || return 0
  tui_run "$@" --yes || true
}

# tui_show <title> <ca args...> — a command's own text output in the pager
tui_show() {
  local title="$1" text rc
  shift
  set +e
  text="$("$TUI_CA" "$@" 2>&1)"
  rc=$?
  set -e
  { printf '  %s%s%s  ($ ca %s)\n' "$C_BOLD" "$title" "$C_RESET" "$*"
    printf '%s\n' "$text"
    (( rc == 0 )) || printf '\n  %s✗ exit %s%s\n' "$C_RED" "$rc" "$C_RESET"
  } | tui_page || true
}

# tui_pick_node <header> — REPLY is a node name
tui_pick_node() {
  local nodes items
  tui_fetch nodes node ls || { tui_fail "Could not list nodes"; return 1; }
  mapfile -t items < <(jq -r '.[] | "\(.name)  \(.ip)"' <<< "$nodes")
  (( ${#items[@]} )) || { printf '\n  No nodes enrolled yet.\n'; tui_pause; return 1; }
  tui_choose "$1" "${items[@]}" || return 1
  REPLY="${REPLY%% *}"
}

# tui_pick_nodes <header> — REPLY is node names, one per line (at least one)
tui_pick_nodes() {
  local nodes items
  tui_fetch nodes node ls || { tui_fail "Could not list nodes"; return 1; }
  mapfile -t items < <(jq -r '.[].name' <<< "$nodes")
  (( ${#items[@]} )) || { printf '\n  No nodes enrolled yet.\n'; tui_pause; return 1; }
  tui_choose_many "$1 (space selects, enter confirms)" "${items[@]}" || return 1
  [[ -n "$REPLY" ]]
}

# ═══ 4. Screens ═════════════════════════════════════════════════════════════

TUI_ROWS=12

# tui_dashboard_text — fetch and render the dashboard; prints it. Returns 1 if status failed.
tui_dashboard_text() {
  local st ha="" ok=0
  tui_fetch ha ha status 2>/dev/null || ha=""
  if tui_fetch st status; then
    tui_fmt_header "$ha" "$st"
    tui_fmt_dashboard "$st" "$TUI_ROWS"
  else
    ok=1
    tui_fmt_header "$ha" ""
    printf '\n  %s✗ cannot read the status%s\n' "$C_RED" "$C_RESET"
    printf '%s\n' "$TUI_ERR" | sed 's/^/    /'
  fi
  return "$ok"
}

tui_main() {
  local pick TUI_BACK=quit
  [[ "${TUI_REFRESH:-30}" == 0 ]] || TUI_TIMEOUT="${TUI_REFRESH:-30}"
  while :; do
    tui_clear
    tui_dashboard_text || true
    echo
    if tui_choose "Go to" "Nodes" "Services" "Certs" "Routes" "Renew" "High availability" "Doctor" "Audit log" "Live status (asks the nodes)" "Quit"; then
      pick="$REPLY"
    else
      case $? in 124) continue ;; *) break ;; esac     # timeout → refresh; esc → leave
    fi
    case "$pick" in
      Nodes)     tui_nodes ;;
      Services)  tui_services ;;
      Certs)     tui_certs ;;
      Routes)    tui_routes ;;
      Renew)     tui_renew ;;
      High*)     tui_ha ;;
      Doctor)    tui_doctor ;;
      Audit*)    tui_audit ;;
      Live*)     tui_live ;;
      Quit)      break ;;
    esac
  done
  tui_clear
}

# a screen's menus must not time out under the user's hands
tui_sub() { local t="$TUI_TIMEOUT" TUI_BACK=back; TUI_TIMEOUT=""; "$@" || true; TUI_TIMEOUT="$t"; }

tui_live() {
  local st
  printf '\n  Asking the nodes …\n'
  if tui_fetch st status --live; then
    { tui_fmt_header "" "$st"; tui_fmt_dashboard "$st" 200
      jq -r '.drift[]? | "  \(.severity)  \(.node // "")\(if .cert then "/\(.cert)" else "" end)  \(.type)  \(.detail // "" | tostring)"' <<< "$st"
    } | tui_page || true
  else tui_fail "Live status failed"; fi
}

# ── Nodes ──

tui_nodes() { tui_sub _tui_nodes; }
_tui_nodes() {
  local json items
  while :; do
    tui_clear
    tui_fetch json node ls || { tui_fail "Could not list nodes"; return 0; }
    mapfile -t items < <(jq -r '.[] | "\(.name)  \(.ip)  \((.services // []) | length) service(s), \((.routes // []) | length) route(s)"' <<< "$json")
    items+=("+ Add a node" "← Back")
    tui_choose "Nodes" "${items[@]}" || return 0
    case "$REPLY" in
      "+ Add"*) tui_node_add ;;
      "← Back") return 0 ;;
      *)        tui_node_menu "${REPLY%% *}" ;;
    esac
  done
}

tui_node_add() {
  local name ip port user pass="" pf="" args
  printf '\n  Run the node installer on the machine first; it prints the bootstrap port, user and password.\n\n'
  tui_ask "Node name (e.g. web-01)" || return 0; name="$REPLY"
  tui_ask "IP address or hostname" || return 0; ip="$REPLY"
  tui_ask "Bootstrap SSH port" || return 0; port="$REPLY"
  tui_ask "Bootstrap user" || return 0; user="$REPLY"
  tui_ask_secret "Bootstrap password (empty: ca asks itself)" || return 0; pass="$REPLY"
  args=(node add "$name" --ip "$ip" --port "$port" --user "$user")
  if [[ -n "$pass" ]]; then
    pf="$(mktemp)"; printf '%s\n' "$pass" > "$pf"          # mktemp is 0600; printf is a builtin: no argv, no ps
    args+=(--pass-file "$pf")
  fi
  # no --yes: ca shows the host key fingerprint and asks you to confirm it
  tui_run "${args[@]}" || true
  [[ -z "$pf" ]] || rm -f "$pf"
}

tui_node_menu() {
  local n="$1"
  while :; do
    tui_clear
    printf '\n  Node %s%s%s\n\n' "$C_BOLD" "$n" "$C_RESET"
    tui_choose "$n" "Show details" "Renew its certs" "Live status" "Upgrade the agent" "Remove from the registry" "← Back" || return 0
    case "$REPLY" in
      Show*)    tui_show "Node $n" node show "$n" ;;
      Renew*)   tui_renew_go --node "$n" ;;
      Live*)    tui_show "Node $n, live" status --live --node "$n" ;;
      Upgrade*) tui_act "Install or update the agent on $n?" node upgrade "$n" ;;
      Remove*)  if tui_confirm "Remove node $n from the registry? (The node itself is not touched.)"; then
                  tui_run node rm "$n" --yes || true
                  return 0
                fi ;;
      *)        return 0 ;;
    esac
  done
}

# ── Services ──

tui_services() { tui_sub _tui_services; }
_tui_services() {
  local json items w node svc
  while :; do
    tui_clear
    tui_fetch json service ls || { tui_fail "Could not list services"; return 0; }
    mapfile -t items < <(jq -r '.[] | "\(.node)/\(.name)  \(.template)  \((.certs // []) | length) cert(s)\(if .error then "  ⚠ " + .error else "" end)"' <<< "$json")
    items+=("+ Add a service" "← Back")
    tui_choose "Services" "${items[@]}" || return 0
    case "$REPLY" in
      "+ Add"*) tui_service_add ;;
      "← Back") return 0 ;;
      *) w="${REPLY%% *}"; node="${w%%/*}"; svc="${w#*/}"
         tui_choose "$w" "Show" "Change template or reload command" "Remove" "← Back" || continue
         case "$REPLY" in
           Show*)   jq -r --arg n "$node" --arg s "$svc" '.[] | select(.node == $n and .name == $s)' <<< "$json" | tui_page || true ;;
           Change*) tui_service_set "$node" "$svc" ;;
           Remove*) tui_act "Remove service $svc from $node?" service rm "$svc" --node "$node" ;;
         esac ;;
    esac
  done
}

tui_service_add() {
  local node svc tpl rel args
  tui_pick_node "Which node runs it?" || return 0; node="$REPLY"
  tui_ask "Service name (e.g. nginx, haproxy)" || return 0; svc="$REPLY"
  tui_ask "Template" "$svc" || return 0; tpl="$REPLY"
  tui_ask_opt "Reload command (empty: the template's)" "" || return 0; rel="$REPLY"
  args=(service add "$svc" --node "$node" --template "$tpl")
  [[ -z "$rel" ]] || args+=(--reload "$rel")
  tui_act "Register $svc ($tpl) on $node?" "${args[@]}"
}

tui_service_set() {
  local node="$1" svc="$2" tpl rel args=(service set "$2" --node "$1")
  tui_ask_opt "New template (empty: keep)" "" || return 0; tpl="$REPLY"
  tui_ask_opt "New reload command (empty: keep)" "" || return 0; rel="$REPLY"
  [[ -z "$tpl" ]] || args+=(--template "$tpl")
  [[ -z "$rel" ]] || args+=(--reload "$rel")
  (( ${#args[@]} > 4 )) || return 0
  tui_run "${args[@]}" || true
}

# ── Certs ──

tui_certs() { tui_sub _tui_certs; }
_tui_certs() {
  local json items id row enabled route
  while :; do
    tui_clear
    tui_fetch json status || { tui_fail "Could not read the status"; return 0; }
    mapfile -t items < <(jq -r --arg G "" --arg Y "" --arg R "" --arg D "" "$_TUI_JQ_LIB"'
      .certs | sort_by(.hours_left // -1e9)[] | "\(.id)  \(.node)/\(.service)  \(.status)  \(span(.hours_left))\(if .last_error then "  ✗" else "" end)"' <<< "$json")
    items+=("+ Add a standalone cert" "← Back")
    tui_choose "Certs" "${items[@]}" || return 0
    case "$REPLY" in
      "+ Add"*) tui_cert_add ;;
      "← Back") return 0 ;;
      *) id="${REPLY%% *}"
         row="$(jq -c --arg id "$id" '.certs[] | select(.id == $id)' <<< "$json")"
         enabled="$(jq -r '.enabled' <<< "$row")" route="$(jq -r '.route // ""' <<< "$row")"
         local acts=("Show details" "Renew now")
         [[ "$enabled" == false ]] && acts+=("Enable") || acts+=("Disable")
         [[ -n "$route" ]] || acts+=("Remove")
         acts+=("← Back")
         tui_choose "$id${route:+  (route $route)}" "${acts[@]}" || continue
         case "$REPLY" in
           Show*)    tui_show "Cert $id" cert show "$id" ;;
           Renew*)   tui_renew_go --cert "$id" ;;
           Enable)   tui_run cert enable "$id" || true ;;
           Disable)  tui_act "Skip $id in renewals (a route cert disables the whole route)?" cert disable "$id" ;;
           Remove)   tui_act "Remove cert $id? (Files already on the node stay.)" cert rm "$id" ;;
         esac ;;
    esac
  done
}

tui_cert_add() {
  local id node svc type sans profile group args s nodes svcs
  tui_ask "Cert id (also the file name on the node)" || return 0; id="$REPLY"
  tui_pick_node "Installed on which node?" || return 0; node="$REPLY"
  tui_fetch nodes node ls || { tui_fail "Could not list nodes"; return 0; }
  mapfile -t svcs < <(jq -r --arg n "$node" '.[] | select(.name == $n) | (.services // [])[].name' <<< "$nodes")
  (( ${#svcs[@]} )) || { printf '\n  %s has no services yet — add one under Services first.\n' "$node"; tui_pause; return 0; }
  tui_choose "Used by which service?" "${svcs[@]}" || return 0; svc="$REPLY"
  tui_choose "Type" server client both || return 0; type="$REPLY"
  tui_ask_opt "Subject alternative names, comma separated (empty: the id)" "" || return 0; sans="$REPLY"
  tui_ask "Profile" "default" || return 0; profile="$REPLY"
  tui_ask_opt "Rolling group (empty: none)" "" || return 0; group="$REPLY"
  args=(cert add "$id" --node "$node" --service "$svc" --type "$type" --profile "$profile")
  IFS=, read -ra s <<< "$sans"
  for sans in ${s[@]+"${s[@]}"}; do sans="${sans//[[:space:]]/}"; [[ -z "$sans" ]] || args+=(--san "$sans"); done
  [[ -z "$group" ]] || args+=(--group "$group")
  tui_confirm "Add cert $id on $node/$svc?" || return 0
  tui_run "${args[@]}" || true
}

# ── Routes ──

tui_routes() { tui_sub _tui_routes; }
_tui_routes() {
  local json items name
  while :; do
    tui_clear
    tui_fetch json route ls || { tui_fail "Could not list routes"; return 0; }
    mapfile -t items < <(jq -r '.[] | "\(.name)  \(.domain)  outreach: \(.outreach_nodes | join(","))  app: \(.app_nodes | join(","))\(if .enabled == false then "  (disabled)" else "" end)"' <<< "$json")
    items+=("+ Add a route" "← Back")
    tui_choose "mTLS routes" "${items[@]}" || return 0
    case "$REPLY" in
      "+ Add"*) tui_route_add ;;
      "← Back") return 0 ;;
      *) name="${REPLY%% *}"; tui_route_menu "$name" ;;
    esac
  done
}

tui_route_add() {
  local name domain outreach app port args n
  tui_ask "Route name (e.g. entertainment)" || return 0; name="$REPLY"
  tui_ask "Domain" || return 0; domain="$REPLY"
  tui_pick_nodes "Outreach nodes (the proxies clients reach)" || return 0; outreach="$REPLY"
  tui_pick_nodes "App nodes (the backends)" || return 0; app="$REPLY"
  tui_ask "Port the app listens on for mTLS" "8443" || return 0; port="$REPLY"
  args=(route add "$name" --domain "$domain" --app-port "$port")
  while IFS= read -r n; do [[ -z "$n" ]] || args+=(--outreach "$n"); done <<< "$outreach"
  while IFS= read -r n; do [[ -z "$n" ]] || args+=(--app "$n"); done <<< "$app"
  tui_confirm "Add route $name ($domain)?" || return 0
  tui_run "${args[@]}" || true
}

tui_route_menu() {
  local r="$1"
  while :; do
    tui_clear
    printf '\n  Route %s%s%s\n\n' "$C_BOLD" "$r" "$C_RESET"
    tui_choose "$r" "Show" "Renew its certs" "Config to paste on the nodes" "Add a node to a pool" "Take a node out of a pool" "Remove the route" "← Back" || return 0
    case "$REPLY" in
      Show*)   tui_show "Route $r" route show "$r" ;;
      Renew*)  tui_renew_go --route "$r" ;;
      Config*) tui_show "Config for route $r" route snippet "$r" ;;
      Add*)    tui_route_member_add "$r" ;;
      Take*)   tui_route_member_rm "$r" ;;
      Remove*) tui_act "Remove route $r? (Certs already on the nodes stay until they expire.)" route rm "$r"; return 0 ;;
      *)       return 0 ;;
    esac
  done
}

tui_route_member_add() {
  local r="$1" role node
  tui_choose "Which pool?" outreach app || return 0; role="$REPLY"
  tui_pick_node "Node to add to the $role pool" || return 0; node="$REPLY"
  tui_act "Add $node to the $role pool of $r? (Its certs are issued on the next renew.)" route member add "$r" "--$role" "$node"
}

tui_route_member_rm() {
  local r="$1" json items role node
  tui_fetch json route show "$r" || { tui_fail "Could not read route $r"; return 0; }
  mapfile -t items < <(jq -r '(.outreach_nodes[] | "outreach  \(.)"), (.app_nodes[] | "app  \(.)")' <<< "$json")
  (( ${#items[@]} )) || return 0
  tui_choose "Take which node out?" "${items[@]}" || return 0
  role="${REPLY%% *}" node="${REPLY##* }"
  tui_act "Take $node out of the $role pool of $r? (Its certs stay on the node until removed by hand.)" route member rm "$r" "--$role" "$node"
}

# ── Renew ──

tui_renew() { tui_sub _tui_renew; }
_tui_renew() {
  local json items id
  while :; do
    tui_clear
    printf '\n  Renewing shows what it would do first, then asks.\n\n'
    tui_choose "Renew" "What is due now (what the timer does)" "Everything" "One route" "One node" "One cert" "← Back" || return 0
    case "$REPLY" in
      What*)      tui_renew_go --due ;;
      Everything) tui_renew_go --all ;;
      "One route")
        tui_fetch json route ls || { tui_fail "Could not list routes"; continue; }
        mapfile -t items < <(jq -r '.[] | select(.enabled != false) | .name' <<< "$json")
        (( ${#items[@]} )) || { printf '\n  No routes.\n'; tui_pause; continue; }
        tui_choose "Which route?" "${items[@]}" && tui_renew_go --route "$REPLY" ;;
      "One node") tui_pick_node "Which node?" && tui_renew_go --node "$REPLY" ;;
      "One cert")
        tui_fetch json cert ls || { tui_fail "Could not list certs"; continue; }
        mapfile -t items < <(jq -r '.[] | select(.enabled) | .id' <<< "$json")
        (( ${#items[@]} )) || { printf '\n  No certs.\n'; tui_pause; continue; }
        tui_choose "Which cert?" "${items[@]}" && tui_renew_go --cert "$REPLY" ;;
      *) return 0 ;;
    esac
  done
}

# tui_renew_go <renew selector args> — preview with --dry-run, confirm, run with live output
tui_renew_go() {
  local plan n
  tui_fetch plan renew "$@" --dry-run || { tui_fail "Cannot plan the renewal"; return 0; }
  n="$(jq '.certs | length' <<< "$plan")"
  if (( n == 0 )); then printf '\n  Nothing to renew: no cert is inside its renewal window.\n'; tui_pause; return 0; fi
  printf '\n  Would renew %s cert(s):\n' "$n"
  jq -r '.certs[] | "    \(.id)  (\(.node)/\(.service))\(if .due_reason then "  — " + .due_reason else "" end)"' <<< "$plan"
  echo
  tui_confirm "Renew $n cert(s) now?" || return 0
  tui_run renew "$@" || true
}

# ── High availability ──

tui_ha() { tui_sub _tui_ha; }
_tui_ha() {
  local json role acts
  while :; do
    tui_clear
    tui_fetch json ha status || { tui_fail "Could not read the HA status"; return 0; }
    tui_fmt_ha "$json"
    role="$(jq -r .role <<< "$json")"
    acts=("Refresh")
    [[ "$role" != primary ]] || acts+=("Ask the standby now" "Sync to the standby now")
    [[ "$role" != standby ]] || acts+=("Promote this control plane")
    acts+=("← Back")
    echo
    tui_choose "High availability" "${acts[@]}" || return 0
    case "$REPLY" in
      Ask*)     tui_show "HA status, live" ha status --live ;;
      Sync*)    tui_run ha sync || true ;;
      Promote*) tui_ha_promote ;;
      Refresh)  ;;
      *)        return 0 ;;
    esac
  done
}

tui_ha_promote() {
  printf '\n  Promoting raises the epoch: the nodes then refuse the old primary.\n'
  printf '  Only do this when the primary is really gone (ca refuses while it is alive).\n\n'
  tui_ask "Type promote to continue" || return 0
  [[ "$REPLY" == promote ]] || { printf '\n  Not promoted.\n'; tui_pause; return 0; }
  tui_run ha promote --yes || true
}

# ── Doctor and audit ──

tui_doctor() {
  local json
  printf '\n  Checking tools, config, PKI, registry, nodes, scheduling ...\n'
  if tui_fetch json doctor || jq -e '.checks' >/dev/null 2>&1 <<< "$json"; then
    tui_fmt_doctor "$json" | tui_page || true
  else
    tui_fail "Doctor failed"
  fi
}

tui_audit() {
  local json
  tui_fetch json audit --tail 200 || { tui_fail "Could not read the audit log"; return 0; }
  tui_fmt_audit "$json" | tui_page || true
}
