#!/bin/bash
# commands/cert.sh — ca cert add | rm | ls | show | enable | disable | revoke
#
# A cert belongs to a service on a node and is issued by 'ca renew' with the
# lifetime, key type and EKU of its profile (templates/profiles). Its id is
# also its file name on the node: <id>.crt and <id>.key (or <id>.pem).
# Route certs (from 'ca route add') are listed here too; they are managed
# through their route.
#
# TYPE: server (others connect to it) · client (it connects out) · both

cert_usage() {
  cat <<USAGE_EOF

Usage:
  ca cert add <id> --node <node> --service <svc> --type <server|client|both> [--san <v>...] [--cn <name>] [--profile <p>] [--group <g>]
  ca cert rm <id>
  ca cert ls [--node <node>] [--service <svc>]
  ca cert show <id>
  ca cert enable <id> | ca cert disable <id>
  ca cert revoke <id> [--reason <text>] [--remove]

Profiles: $(tpl_names profiles | paste -sd' ' -)   (details: ca template show profiles <p>)

USAGE_EOF
}

# _cert_get <id> — the cert (standalone or route) as JSON, or die
_cert_get() {
  local j
  j="$(registry_certs 'map(select(.id == $id)) | first // empty' -c --arg id "$1")"
  [[ -n "$j" ]] || die "$EX_PRECOND" "Cert '$1' not found (see: ca cert ls)"
  printf '%s\n' "$j"
}

cert_add() {
  local ID NODE SERVICE TYPE CN PROFILE GROUP
  cli_begin "cert add" "Add a cert for a service; 'ca renew --cert <id>' issues and activates it." "json dry-run"
  cli_arg ID
  cli_opt --id      name!  ID      "Cert id; also the file name on the node (<id>.crt / <id>.key)"
  cli_opt --node    name!  NODE    "Node the cert is installed on"
  cli_opt --service name!  SERVICE "Service on that node that uses it"
  cli_opt --type    str!   TYPE    "server | client | both"
  cli_opt --san     list   SANS    "Subject alternative name — IP or hostname (repeatable; default: the CN)"
  cli_opt --cn      host   CN      "Common name (default: first hostname SAN, else the id)"
  cli_opt --profile name   PROFILE "Cert profile" default
  cli_opt --peer    list   PEERS   "Node that verifies this cert (informational, repeatable)"
  cli_opt --group   name   GROUP   "Rolling group: members on different nodes renew one node at a time; the first failure halts the rest"
  cli_example "ca cert add grafana --node app-01 --service nginx --type server --san grafana.internal --san 192.168.1.50"
  cli_parse "$@"

  [[ "$TYPE" =~ ^(server|client|both)$ ]] || die "$EX_USAGE" "--type must be one of: server, client, both"
  valid_cert_id "$ID" || die "$EX_USAGE" "Cert id '$ID' is not usable as a file name"
  local s
  for s in ${SANS[@]+"${SANS[@]}"}; do valid_host "$s" || die "$EX_USAGE" "--san: '$s' is not a valid IP or hostname"; done
  for s in ${PEERS[@]+"${PEERS[@]}"}; do valid_name "$s" || die "$EX_USAGE" "--peer: '$s' is not a valid node name"; done
  if [[ -z "$CN" ]]; then
    for s in ${SANS[@]+"${SANS[@]}"}; do
      [[ "$s" =~ [A-Za-z] && "$s" != *:* ]] && { CN="$s"; break; }
    done
    [[ -n "$CN" ]] || CN="$ID"
  fi
  (( ${#SANS[@]} )) || SANS=("$CN")
  local prof
  prof="$(tpl_profile "$PROFILE")" || exit "$EX_USAGE"
  tpl_names_check "$prof" "$CN" "${SANS[@]}" || die "$EX_USAGE" "$TPL_NAMES_ERR"

  registry_require
  registry_lock
  node_exists "$NODE" || die "Node '$NODE' not found"
  service_exists "$NODE" "$SERVICE" || die "Service '$SERVICE' not found on '$NODE' — add it: ca service add $SERVICE --node $NODE"
  cert_exists "$ID" && die "Cert '$ID' already exists (see: ca cert show $ID)"

  local cert
  cert="$(jq -nc --arg id "$ID" --arg n "$NODE" --arg s "$SERVICE" --arg t "$TYPE" --arg cn "$CN" \
    --arg p "$PROFILE" --arg ts "$(now_utc)" --arg g "$GROUP" \
    --argjson sans "$(jq -nc '$ARGS.positional' --args "${SANS[@]}")" \
    --argjson peers "$(jq -nc '$ARGS.positional' --args ${PEERS[@]+"${PEERS[@]}"})" \
    '{id: $id, node: $n, service: $s, type: $t, cn: $cn, sans: $sans, peers: $peers,
      profile: $p, enabled: true, created_at: $ts} + (if $g == "" then {} else {group: $g} end)')"
  registry_write '.certs = ((.certs // []) + [$c])' --argjson c "$cert"
  [[ "$CA_DRY_RUN" == true ]] && return 0

  [[ "$CA_JSON" == true ]] && { json_out '{ok: true, cert: $c}' --argjson c "$cert"; return 0; }
  ok "Cert '$ID' added: $NODE → $SERVICE  type=$TYPE  cn=$CN  sans=$(IFS=,; echo "${SANS[*]}")  profile=$PROFILE"
  say "    Issue now: ca renew --cert $ID"
}

cert_rm() {
  local ID
  cli_begin "cert rm" "Remove a standalone cert. Files already on the node stay until removed by hand." "json dry-run yes"
  cli_arg ID
  cli_opt --id name! ID "Cert id"
  cli_parse "$@"
  registry_require
  registry_lock
  local c route
  c="$(_cert_get "$ID")" || exit $?
  route="$(jq -r '.route // empty' <<< "$c")"
  [[ -z "$route" ]] || die "Cert '$ID' belongs to route '$route' — remove the route instead: ca route rm $route"
  [[ "$CA_DRY_RUN" == true ]] || confirm "Remove cert '$ID' ($(jq -r '"\(.node) → \(.service)"' <<< "$c"))?" || { say "Aborted."; return 0; }
  registry_write '.certs |= map(select(.id != $id))' --arg id "$ID"
  [[ "$CA_DRY_RUN" == true ]] && return 0
  state_write 'del(.certs[$id])' --arg id "$ID"
  [[ "$CA_JSON" == true ]] && { json_out '{ok: true, removed: $id}' --arg id "$ID"; return 0; }
  ok "Cert '$ID' removed"
}

# ── revoke ──────────────────────────────────────────────────────────────────
# There is no CRL or OCSP (short lifetimes are the revocation). Revoking replaces the
# cert at once with a new key made on the node, records the old serial, and with
# --remove takes a standalone cert off the node and out of the registry altogether.
cert_revoke() {
  local ID REASON REMOVE
  cli_begin "cert revoke" "Replace a cert now with a new key (and record the old serial), or --remove it entirely." "json dry-run yes"
  cli_arg ID
  cli_opt --id     name! ID     "Cert id"
  cli_opt --reason str   REASON "Why (kept in the record and the audit log)"
  cli_opt --remove bool  REMOVE "Also delete it from the node and the registry (standalone certs only)"
  cli_example "ca cert revoke grafana --reason 'key copied to a laptop'"
  cli_example "ca cert revoke old-api --remove --yes"
  cli_parse "$@"
  [[ -z "$REASON" || "$REASON" != *[[:cntrl:]]* ]] || die "$EX_USAGE" "--reason may not contain control characters"
  registry_require
  local c route enabled node old_serial old_until
  c="$(_cert_get "$ID")" || exit $?
  route="$(jq -r '.route // empty' <<< "$c")" enabled="$(jq -r '.enabled != false' <<< "$c")" node="$(jq -r .node <<< "$c")"
  [[ -z "$route" || "$REMOVE" != true ]] || die "$EX_USAGE" "Cert '$ID' belongs to route '$route': revoke it without --remove, or take its node out of the route (ca route member rm) or remove the route"
  [[ "$enabled" == true || "$REMOVE" == true ]] || die "$EX_PRECOND" "Cert '$ID' is disabled: enable it first (ca cert enable $ID) to replace it, or use --remove"
  old_serial="$(state_query '.certs[$id].serial // ""' --arg id "$ID")"
  old_until="$(state_query '.certs[$id].not_after // ""' --arg id "$ID")"

  say ""
  say "  Revoke $ID ($node$([[ -n "$route" ]] && echo ", route $route"))"
  say "    old serial:  ${old_serial:-none issued yet}${old_until:+  (valid until $old_until)}"
  if [[ "$REMOVE" == true ]]; then
    say "    then:        delete its files on $node and remove it from the registry"
  else
    say "    then:        issue a new cert with a new key on $node, right now"
  fi
  [[ -z "$old_serial" ]] || say "    note:        there is no revocation list, so the old certificate stays valid until it expires; anyone holding its key can use it until then"
  say ""
  if [[ "$CA_DRY_RUN" == true ]]; then say "[dry-run] nothing changed"; return 0; fi
  confirm "Revoke $ID?" || { say "Aborted."; return 0; }

  local rc=0 replaced=false removed=false new_serial=""
  if [[ "$REMOVE" == true ]]; then
    if node_is_agent "$node"; then
      agent_call "$node" remove "$ID" >/dev/null && removed=true || { err "Could not delete $ID on $node — remove /etc/certs/$ID.* there by hand"; rc=$EX_FAIL; }
    else
      warn "$node runs no agent: delete its files for $ID by hand (ca node upgrade $node installs the agent)"
    fi
    registry_lock
    registry_write '.certs |= map(select(.id != $id))' --arg id "$ID"
    state_write 'del(.certs[$id])' --arg id "$ID"
  else
    local rflags=()
    [[ "$CA_QUIET" == true ]] && rflags+=(-q)
    set +e
    "$CA_CODE_DIR/ca" renew --cert "$ID" ${rflags[@]+"${rflags[@]}"} >&2
    rc=$?
    set -e
    new_serial="$(state_query '.certs[$id].serial // ""' --arg id "$ID")"
    [[ $rc -eq 0 && -n "$new_serial" && "$new_serial" != "$old_serial" ]] && replaced=true
  fi

  [[ -z "$old_serial" ]] || state_write '.revoked = ((.revoked // []) + [{id: $id, serial: $s, not_after: (if $u == "" then null else $u end),
      at: $ts, reason: (if $r == "" then null else $r end), replaced_by: (if $n == "" then null else $n end), removed: $rm}])' \
      --arg id "$ID" --arg s "$old_serial" --arg u "$old_until" --arg ts "$(now_utc)" --arg r "$REASON" \
      --arg n "$([[ "$replaced" == true ]] && echo "$new_serial")" --argjson rm "$removed"

  if [[ "$CA_JSON" == true ]]; then
    json_out '{ok: ($rc == 0), id: $id, old_serial: (if $s == "" then null else $s end), new_serial: (if $n == "" then null else $n end),
               replaced: $rep, removed: $rm, old_valid_until: (if $u == "" then null else $u end)}' \
      --argjson rc "$rc" --arg id "$ID" --arg s "$old_serial" --arg n "$new_serial" --argjson rep "$replaced" --argjson rm "$removed" --arg u "$old_until"
  elif [[ "$REMOVE" == true ]]; then
    (( rc == 0 )) && ok "Cert '$ID' revoked and removed"
  elif [[ "$replaced" == true ]]; then
    ok "Cert '$ID' replaced: serial $new_serial (new key on $node)${old_serial:+; the old one ($old_serial) expires $old_until}"
  else
    err "Cert '$ID' was NOT replaced — the renewal above failed; the old cert is still in use"
  fi
  return "$rc"
}

_cert_set_enabled() {
  local ID="$1" on="$2" c route
  registry_require
  registry_lock
  c="$(_cert_get "$ID")" || exit $?
  route="$(jq -r '.route // empty' <<< "$c")"
  if [[ -n "$route" ]]; then
    registry_write '(.routes[] | select(.name == $r)) |= (if $on then del(.enabled) else .enabled = false end)' \
      --arg r "$route" --argjson on "$on"
  else
    registry_write '(.certs[] | select(.id == $id)).enabled = $on' --arg id "$ID" --argjson on "$on"
  fi
  [[ "$CA_DRY_RUN" == true ]] && return 0
  [[ "$CA_JSON" == true ]] && { json_out '{ok: true, id: $id, enabled: $on, route: $r}' --arg id "$ID" --argjson on "$on" --arg r "$route"; return 0; }
  local what="Cert '$ID'"
  [[ -n "$route" ]] && what="Route '$route' (both of its certs)"
  if [[ "$on" == true ]]; then ok "$what enabled for renewals"; else ok "$what disabled — renew skips it"; fi
}

cert_enable() {
  local ID
  cli_begin "cert enable" "Include a cert in renewals again (for a route cert: the whole route)." "json dry-run"
  cli_arg ID
  cli_opt --id name! ID "Cert id"
  cli_parse "$@"
  _cert_set_enabled "$ID" true
}

cert_disable() {
  local ID
  cli_begin "cert disable" "Skip a cert in renewals without deleting it (for a route cert: the whole route)." "json dry-run"
  cli_arg ID
  cli_opt --id name! ID "Cert id"
  cli_parse "$@"
  _cert_set_enabled "$ID" false
}

# _cert_rows <certs-json> — certs merged with their state (last success, expiry)
_cert_with_state() {
  jq -c --argjson st "$(state_query '.certs' -c)" \
    'map(. + {state: ($st[.id] // null)})' <<< "$1"
}

cert_ls() {
  local NODE SERVICE
  cli_begin "cert ls" "List all certs (standalone and route), with their last renewal." "json"
  cli_opt --node    name NODE    "Only this node"
  cli_opt --service name SERVICE "Only this service"
  cli_parse "$@"
  registry_require
  local certs
  certs="$(_cert_with_state "$(registry_certs 'map(select(($n == "" or .node == $n) and ($s == "" or .service == $s)))' \
           -c --arg n "$NODE" --arg s "$SERVICE")")"
  [[ "$CA_JSON" == true ]] && { json_print <<< "$certs"; return 0; }
  [[ "$certs" == "[]" ]] && { say "  No certs — see: ca cert add --help, ca route add --help"; return 0; }
  { printf 'ID\tNODE\tSERVICE\tTYPE\tPROFILE\tROUTE\tGROUP\tRENEWED\tEXPIRES\n'
    jq -r '.[] | [.id + (if .enabled then "" else " (disabled)" end), .node, .service, .type, .profile,
                  (.route // "-"), (.group // "-"), (.state.last_success // "never"),
                  (.state.not_after // "-")
                  + (if (.state.last_error // null) != null then "  ✗ \(.state.failures)x failed" else "" end)] | @tsv' <<< "$certs"
  } | column -t -s $'\t'
}

cert_show() {
  local ID
  cli_begin "cert show" "Show a cert: definition, profile, last renewal and the issued certificate." "json"
  cli_arg ID
  cli_opt --id name! ID "Cert id"
  cli_parse "$@"
  registry_require
  local c profile state issued="" file
  c="$(_cert_get "$ID")" || exit $?
  profile="$(tpl_profile "$(jq -r .profile <<< "$c")" 2>/dev/null || echo null)"
  state="$(state_query '.certs[$id] // null' -c --arg id "$ID")"
  local revs
  revs="$(state_query '[(.revoked // [])[] | select(.id == $id)]' -c --arg id "$ID")"
  [[ -f "$CA_CONF" ]] && core_load_config 2>/dev/null || true
  file="${LOCAL_CERT_DIR:-}/$ID.crt"
  if [[ -n "${LOCAL_CERT_DIR:-}" && -r "$file" ]]; then
    issued="$(openssl x509 -in "$file" -noout -subject -issuer -serial -startdate -enddate -ext subjectAltName,extendedKeyUsage 2>/dev/null \
              | sed 's/^[[:space:]]*/      /')"
  fi

  if [[ "$CA_JSON" == true ]]; then
    json_out '$c + {profile_detail: $p, state: $st, revocations: $rv, issued_file: (if $f == "" then null else $f end)}' \
      --argjson c "$c" --argjson p "$profile" --argjson st "$state" --argjson rv "$revs" --arg f "${issued:+$file}"
    return 0
  fi
  jq -r --argjson p "$profile" --argjson st "$state" --argjson rv "$revs" '
    "  \(.id)\(if .enabled then "" else "  (disabled)" end)",
    "  node/service: \(.node) → \(.service)",
    "  type:         \(.type)    cn: \(.cn)",
    "  sans:         \(.sans | join(", "))",
    "  route:        \(if .route then "\(.route) (\(.role))" else "-" end)",
    "  group:        \(.group // "-")",
    "  profile:      \(.profile)" + (if $p then "  (\($p.lifetime) lifetime, renew at \($p.renew_before) left, \($p.key_type))" else "  (missing!)" end),
    "",
    "  last success: \($st.last_success // "never")",
    "  last attempt: \($st.last_attempt // "never")",
    (if ($st.last_error // null) != null then "  last error:   \($st.last_error)  (\($st.failures) consecutive)" else empty end),
    (if ($st.serial // null) != null then "  serial:       \($st.serial)", "  valid:        \($st.not_before) → \($st.not_after)" else empty end),
    ($rv[] | "  revoked:      \(.serial) at \(.at)\(if .reason then " — \(.reason)" else "" end)\(if .not_after then " (valid until \(.not_after))" else "" end)")
  ' <<< "$c"
  [[ -n "$issued" ]] && { say ""; say "  issued file ($file):"; say "$issued"; }
  return 0
}
