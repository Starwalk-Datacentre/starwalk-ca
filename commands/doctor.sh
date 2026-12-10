#!/bin/bash
# commands/doctor.sh — ca doctor [--offline] [--strict]
#
# Read-only health check of the whole setup, grouped:
#   Tools · Config · PKI · Registry and state · Nodes · Scheduling · Host · Notifications
# Each check is ok, warn, fail or info; every warn/fail says what to do.
# Exit 0 unless something failed (--strict: also on warnings), so it works as
# a monitoring probe: `ca doctor --offline --json`.

# shellcheck source=lib/renew.sh
source "$CA_CODE_DIR/lib/renew.sh"

DOCTOR_CHECKS=()

# _dr <section> <ok|warn|fail|info> <id> <message> [hint]
_dr() {
  DOCTOR_CHECKS+=("$(jq -nc --arg s "$1" --arg st "$2" --arg id "$3" --arg m "$4" --arg h "${5:-}" \
    '{section: $s, status: $st, id: $id, message: $m, hint: (if $h == "" then null else $h end)}')")
}

# _dr_days <cert-file> — days until it expires (negative if past); empty if unreadable
_dr_days() {
  local d e
  d="$(openssl x509 -in "$1" -noout -enddate 2>/dev/null | cut -d= -f2)" || return 0
  [[ -n "$d" ]] || return 0
  e="$(date -d "$d" +%s 2>/dev/null)" || return 0
  echo $(( (e - $(date +%s)) / 86400 ))
}

cmd_doctor() {
  local OFFLINE STRICT
  cli_begin "doctor" "Check tools, config, PKI, registry, nodes, scheduling and notifications." "json"
  cli_opt --offline bool OFFLINE "Do not contact the nodes"
  cli_opt --strict  bool STRICT  "Exit 1 on warnings too"
  cli_example "ca doctor"
  cli_example "ca doctor --offline --json | jq '.checks[] | select(.status != \"ok\")'"
  cli_parse "$@"

  REMOTE_CERT_DIR="/etc/certs"
  local config_ok=false registry_ok=false
  _doctor_tools
  _doctor_config && config_ok=true
  [[ -f "$REGISTRY" ]] && registry_ok=true
  if [[ "$config_ok" == true ]]; then _doctor_pki; fi
  if [[ "$registry_ok" == true ]]; then _doctor_registry_state; fi
  if [[ "$registry_ok" == true && "$config_ok" == true ]]; then
    if [[ "$OFFLINE" == true ]]; then _dr Nodes info nodes "skipped (--offline)"; else _doctor_nodes; fi
  fi
  _doctor_scheduling
  _doctor_ha
  _doctor_host
  if [[ "$config_ok" == true ]]; then _doctor_notifications; fi

  local checks summary fails warns
  checks="$(printf '%s\n' "${DOCTOR_CHECKS[@]}" | jq -sc .)"
  summary="$(jq -c '{ok: map(select(.status == "ok")) | length, warn: map(select(.status == "warn")) | length,
                     fail: map(select(.status == "fail")) | length, info: map(select(.status == "info")) | length}' <<< "$checks")"
  fails="$(jq .fail <<< "$summary")" warns="$(jq .warn <<< "$summary")"

  if [[ "$CA_JSON" == true ]]; then
    json_out '{ok: ($s.fail == 0), summary: $s, checks: $c}' --argjson s "$summary" --argjson c "$checks"
  else
    local section prev=""
    say ""
    while IFS=$'\t' read -r section st id msg hint; do
      [[ "$section" == "$prev" ]] || { say "  ${C_BOLD}$section${C_RESET}"; prev="$section"; }
      case "$st" in
        ok)   say "    ${C_GREEN}[✓]${C_RESET} $msg" ;;
        warn) say "    ${C_YELLOW}[!]${C_RESET} $msg" ;;
        fail) say "    ${C_RED}[✗]${C_RESET} $msg" ;;
        *)    say "    ${C_DIM}[·] $msg${C_RESET}" ;;
      esac
      [[ -z "$hint" || "$hint" == null ]] || say "        → $hint"
    done < <(jq -r '.[] | [.section, .status, .id, .message, (.hint // "")] | @tsv' <<< "$checks")
    say ""
    jq -r '"  \(.ok) ok, \(.warn) warning(s), \(.fail) failed" + (if .info > 0 then ", \(.info) note(s)" else "" end)' <<< "$summary" | { read -r line; say "$line"; }
    say ""
  fi
  (( fails == 0 )) || return "$EX_FAIL"
  if [[ "$STRICT" == true ]] && (( warns > 0 )); then return "$EX_FAIL"; fi
  return 0
}

# ── Tools ───────────────────────────────────────────────────────────────────

_doctor_tools() {
  local c missing=() v
  if (( BASH_VERSINFO[0] > 4 || (BASH_VERSINFO[0] == 4 && BASH_VERSINFO[1] >= 4) )); then
    _dr Tools ok bash "bash $BASH_VERSION"
  else
    _dr Tools fail bash "bash $BASH_VERSION is too old (4.4 needed)" "install a newer bash"
  fi
  for c in jq ssh ssh-keygen ssh-keyscan openssl flock column step; do
    command -v "$c" >/dev/null 2>&1 || missing+=("$c")
  done
  [[ "$CA_LAYOUT" != fhs ]] || command -v setpriv >/dev/null 2>&1 || missing+=(setpriv)
  if (( ${#missing[@]} )); then
    _dr Tools fail commands "missing: ${missing[*]}" "install them (jq openssh-client openssl util-linux bsdextrautils, and the step CLI)"
  else
    _dr Tools ok commands "jq, ssh, openssl, flock, step and friends are installed"
  fi
  v="$(jq --version 2>/dev/null | sed 's/^jq-//')"
  [[ -z "$v" ]] || { if [[ "$(printf '1.6\n%s\n' "$v" | sort -V | head -1)" == 1.6 ]]; then _dr Tools ok jq "jq $v"; else _dr Tools fail jq "jq $v is older than 1.6"; fi; }
  command -v step >/dev/null 2>&1 && _dr Tools info step "$(step version 2>/dev/null | head -1)"
  command -v gum >/dev/null 2>&1 && _dr Tools info gum "gum $(gum --version 2>/dev/null | awk '{print $3}') (for ca tui)" \
    || _dr Tools info gum "gum is not installed — optional, only 'ca tui' needs it ('ca tui --once' works without): sudo bash $CA_CODE_DIR/packaging/install-tools.sh gum"
  return 0
}

# ── Config ──────────────────────────────────────────────────────────────────

_doctor_config() {
  if [[ ! -f "$CA_CONF" ]]; then
    _dr Config fail conf "no CA config at $CA_CONF" "create the CA: sudo ca init --name <name>"
    return 1
  fi
  local errf
  errf="$(mktemp)"
  if ! ( core_load_config ) >/dev/null 2>"$errf"; then
    _dr Config fail conf "$CA_CONF does not parse: $(sed 's/\x1b\[[0-9;]*m//g' "$errf" | tail -1)"
    rm -f "$errf"; return 1
  fi
  rm -f "$errf"
  core_load_config
  _dr Config ok conf "$CA_CONF ($CA_LAYOUT layout)"
  local m
  m="$(stat -c %a "$CA_CONF" 2>/dev/null || true)"
  if [[ -n "$m" && "${m: -1}" != 0 ]]; then _dr Config warn conf_mode "$CA_CONF is readable by everyone (mode $m)" "chmod 640 $CA_CONF"; fi
  if [[ "$CA_LAYOUT" == fhs ]]; then
    m="$(stat -c %a "$CA_DATA_DIR" 2>/dev/null || true)"
    if [[ "$m" == 700 ]]; then _dr Config ok data_dir "$CA_DATA_DIR is private (mode 700)"
    elif [[ -n "$m" ]]; then _dr Config warn data_dir "$CA_DATA_DIR has mode $m — it holds the CA keys" "chmod 700 $CA_DATA_DIR"; fi
  fi
  [[ "$CA_LAYOUT" != legacy ]] || _dr Config warn layout "legacy /opt/ca layout" "sudo ca migrate --layout"
  return 0
}

# ── PKI ─────────────────────────────────────────────────────────────────────

_doctor_pki() {
  local d f
  for f in "root:$CA_CERT" "intermediate:${CA_INTERMEDIATE_CERT:-}"; do
    [[ -n "${f#*:}" ]] || continue
    if [[ ! -f "${f#*:}" ]]; then _dr PKI fail "${f%%:*}_cert" "${f%%:*} certificate missing: ${f#*:}"; continue; fi
    d="$(_dr_days "${f#*:}")"
    if [[ -z "$d" ]]; then _dr PKI fail "${f%%:*}_cert" "${f%%:*} certificate unreadable: ${f#*:}"
    elif (( d < 30 )); then _dr PKI fail "${f%%:*}_cert" "${f%%:*} CA expires in $d day(s)" "issue a new ${f%%:*} CA before it expires — every cert chains to it"
    elif (( d < 180 )); then _dr PKI warn "${f%%:*}_cert" "${f%%:*} CA expires in $d days" "plan the CA rotation"
    else _dr PKI ok "${f%%:*}_cert" "${f%%:*} CA valid for $d days"; fi
  done
  [[ -f "$CA_CHAIN" ]] && _dr PKI ok trust "trust bundle $CA_CHAIN ($(grep -c 'BEGIN CERTIFICATE' "$CA_CHAIN") certificate(s))" \
    || _dr PKI fail trust "trust bundle missing: $CA_CHAIN"

  if [[ -n "${CA_INTERMEDIATE_CERT:-}" ]]; then
    _dr PKI ok signing "certs are signed by the intermediate CA"
    if [[ -n "${CA_KEY_ENC:-}" && -f "${CA_KEY_ENC:-}" ]]; then
      _dr PKI warn root_key "the root key is still on this host ($CA_KEY_ENC)" "sudo ca pki root export --output <offline media> --remove"
    else
      _dr PKI ok root_key "the root key is not on this host"
    fi
  else
    _dr PKI warn signing "certs are signed with the root key" "sudo ca pki use-intermediate"
  fi

  case "${CA_PASS_STORE:-file}" in
    systemd-creds)
      if systemd-creds has-tpm2 >/dev/null 2>&1; then _dr PKI ok passphrase "passphrase sealed with systemd-creds (TPM available)"
      else _dr PKI ok passphrase "passphrase sealed with systemd-creds (host key)"; fi ;;
    *)
      _dr PKI warn passphrase "passphrase kept in a plain file (${CA_PASS_FILE:-unset}), not sealed" \
        "re-seal it with systemd-creds, or accept the risk for this host" ;;
  esac

  # does the signing key decrypt, and does it belong to the signing cert?
  local pass key cert
  if pass="$(core_ca_passphrase 2>/dev/null)" && [[ -n "$pass" ]]; then
    if [[ -n "${CA_INTERMEDIATE_CERT:-}" ]]; then key="${CA_INTERMEDIATE_KEY:-}" cert="$CA_INTERMEDIATE_CERT"
    else key="" cert="$CA_CERT"; fi
    if [[ -n "$key" && -f "$key" ]]; then
      if [[ "$(openssl pkey -in "$key" -passin stdin -pubout 2>/dev/null <<< "$pass")" == "$(openssl x509 -in "$cert" -noout -pubkey 2>/dev/null)" ]]; then
        _dr PKI ok signing_key "the signing key decrypts and matches its certificate"
      else
        _dr PKI fail signing_key "the signing key does not decrypt with the passphrase, or does not match $cert" "renewals will fail until this is fixed"
      fi
    elif [[ -z "$key" && -n "${CA_KEY_ENC:-}" && -f "${CA_KEY_ENC:-}" ]]; then
      if openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -d -in "$CA_KEY_ENC" -pass stdin <<< "$pass" 2>/dev/null | head -c 20 | grep -q 'BEGIN'; then
        _dr PKI ok signing_key "the root key decrypts with the passphrase"
      else
        _dr PKI fail signing_key "the root key does not decrypt with the passphrase" "renewals will fail until this is fixed"
      fi
    else
      _dr PKI fail signing_key "no signing key found" "check CA_INTERMEDIATE_KEY / CA_KEY_ENC in $CA_CONF"
    fi
  else
    _dr PKI info signing_key "signing key not tested (passphrase not available to this user — run: sudo ca doctor)"
  fi
  pass=""
  return 0
}

# ── Registry and state ──────────────────────────────────────────────────────

_doctor_registry_state() {
  if ! jq -e 'type == "object"' "$REGISTRY" >/dev/null 2>&1; then
    _dr Registry fail registry "$REGISTRY is not valid JSON" "restore: $REGISTRY.bak"
    return 0
  fi
  local schema
  schema="$(jq -r '.schema // 1' "$REGISTRY")"
  if [[ "$schema" != 2 ]]; then
    _dr Registry warn schema "registry schema is $schema" "any ca command upgrades it, or: sudo ca migrate --registry"
    return 0
  fi
  _dr Registry ok schema "registry schema 2: $(registry_query '.nodes | length') node(s), $(registry_query '(.routes // []) | length') route(s), $(registry_certs 'length') cert(s)"

  local problems
  problems="$(registry_query '
    . as $r
    | [ (($r.routes // [])[] as $x | ["outreach_node", "app_node"][] as $k
         | select(any($r.nodes[]; .name == $x[$k]) | not)
         | "route \($x.name): \($k | sub("_node"; "")) node \($x[$k]) is not enrolled"),
        (($r.certs // [])[] as $x
         | select(any($r.nodes[]; .name == $x.node) | not)
         | "cert \($x.id): node \($x.node) is not enrolled") ]
    | .[]')" || problems=""
  local p profile_errs=""
  while IFS= read -r p; do
    [[ -n "$p" ]] || continue
    tpl_profile "$p" >/dev/null 2>&1 || profile_errs+="$p "
  done < <(registry_certs '[.[].profile] | unique[]')
  [[ -z "$profile_errs" ]] || problems+=$'\n'"unusable cert profile(s): $profile_errs"
  local svc_missing
  svc_missing="$(registry_certs '.[] | "\(.node)\t\(.service)"' | sort -u | while IFS=$'\t' read -r n s; do
    registry_has 'any(.nodes[]? | select(.name == $n) | .services[]?; .name == $s)' --arg n "$n" --arg s "$s" || echo "service $s is not registered on node $n"
  done)"
  [[ -z "$svc_missing" ]] || problems+=$'\n'"$svc_missing"
  problems="$(grep -v '^$' <<< "$problems" || true)"
  if [[ -z "$problems" ]]; then _dr Registry ok refs "all routes and certs point at enrolled nodes, registered services and usable profiles"
  else while IFS= read -r p; do _dr Registry fail refs "$p"; done <<< "$problems"; fi

  # ── state ──
  if [[ ! -f "$CA_STATE_FILE" ]]; then
    _dr State info state "no state yet — nothing has been renewed"
  elif ! jq -e '.schema == 1' "$CA_STATE_FILE" >/dev/null 2>&1; then
    _dr State fail state "$CA_STATE_FILE is unreadable" "it only holds history: move it aside and renew again"
  else
    _dr State ok state "$CA_STATE_FILE readable"
  fi

  local tick age classified
  tick="$(state_query '.last_tick // empty')"
  if [[ -n "$tick" ]]; then
    age=$(( ( $(date +%s) - $(date -u -d "$tick" +%s 2>/dev/null || echo 0) ) / 60 ))
    if (( age > 360 )); then _dr State fail tick "no renew run for $age minutes (last: $tick)" "the timer is not running: systemctl status ca-renew.timer"
    elif (( age > 60 )); then _dr State warn tick "last renew run $age minutes ago ($tick)" "the timer should fire every 15 minutes"
    else _dr State ok tick "last renew run $age minute(s) ago"; fi
  else
    _dr State info tick "no renew run recorded yet"
  fi
  [[ "$(state_query '.last_run.failed // 0')" == 0 && "$(state_query '.last_run.halted // 0')" == 0 ]] \
    || _dr State warn last_run "the last renewal run had $(state_query '.last_run.failed') failure(s) and $(state_query '.last_run.halted') halted" "ca status"

  classified="$(renew_classify "$(registry_certs 'map(select(.enabled != false))' -c)")"
  local n_total n_never n_expired n_expiring n_failing
  n_total="$(jq length <<< "$classified")"
  n_never="$(jq '[.[] | select(.status == "never")] | length' <<< "$classified")"
  n_expired="$(jq '[.[] | select(.status == "expired")] | length' <<< "$classified")"
  n_expiring="$(jq '[.[] | select(.status == "expiring")] | length' <<< "$classified")"
  n_failing="$(jq '[.[] | select(.last_error != null)] | length' <<< "$classified")"
  if (( n_total == 0 )); then _dr Certs info certs "no enabled certs"
  else
    (( n_expired )) && _dr Certs fail expired "$n_expired cert(s) expired: $(jq -r '[.[] | select(.status == "expired") | .id] | join(", ")' <<< "$classified")" "ca renew --due"
    (( n_expiring )) && _dr Certs warn expiring "$n_expiring cert(s) close to expiry and not renewed: $(jq -r '[.[] | select(.status == "expiring") | .id] | join(", ")' <<< "$classified")" "ca renew --due; ca status"
    (( n_failing )) && _dr Certs warn failing "$n_failing cert(s) failing to renew: $(jq -r '[.[] | select(.last_error != null) | .id] | join(", ")' <<< "$classified")" "ca status"
    (( n_never )) && _dr Certs warn never "$n_never cert(s) never issued: $(jq -r '[.[] | select(.status == "never") | .id] | join(", ")' <<< "$classified")" "ca renew --due"
    (( n_expired + n_expiring + n_failing + n_never == 0 )) && _dr Certs ok certs "$n_total cert(s), all current"
  fi
  return 0
}

# ── Nodes ───────────────────────────────────────────────────────────────────

_doctor_nodes() {
  local n ip port agent hello t0 t1 skew ver epoch services pinned
  while IFS= read -r n; do
    [[ -n "$n" ]] || continue
    IFS=$'\t' read -r ip port agent < <(node_json "$n" | jq -r '[.ip, (.ssh_port // 22 | tostring), (.agent // "legacy")] | @tsv')
    pinned="$(ssh_pinned_keys "$ip" "$port")"
    [[ -n "$pinned" ]] || _dr Nodes warn "$n.hostkey" "$n: no pinned host key for $ip:$port (pinned on first contact)" "ca node pin $n"
    if ! tcp_probe "$ip" "$port" 3; then
      state_node_seen "$n" false "port not reachable"
      _dr Nodes fail "$n.reach" "$n: $ip:$port is not reachable" "check the node, the network and the firewall"
      continue
    fi
    if [[ "$agent" == legacy ]]; then
      _dr Nodes warn "$n.agent" "$n: legacy node (no agent) — broad sudo rules, keys made on the control plane" "ca node upgrade $n"
      state_node_seen "$n" true
      continue
    fi
    t0="$(date +%s)"
    local herr
    herr="$(mktemp)"
    if ! hello="$(agent_hello "$n" 2>"$herr")"; then
      local why
      why="$(sed 's/\x1b\[[0-9;]*m//g' "$herr" | grep -v '^[[:space:]]*$' | tail -1)"
      rm -f "$herr"
      state_node_seen "$n" false "${why:-agent did not answer}"
      if [[ "$why" == *fenced* ]]; then
        _dr Nodes fail "$n.epoch" "$n refuses this control plane: ${why#*: }" "a newer control plane (epoch) has taken over; this one must not renew"
      else
        _dr Nodes fail "$n.reach" "$n: the agent did not answer${why:+ ($why)}" "ca node pin $n --reset if the host key changed; check the control plane key in authorized_keys"
      fi
      continue
    fi
    rm -f "$herr"
    t1="$(date +%s)"
    ver="$(jq -r .version <<< "$hello")" epoch="$(jq -r '.epoch // 0' <<< "$hello")"
    skew="$(jq -r --argjson t0 "$t0" --argjson t1 "$t1" '(.time | tonumber) - (($t0 + $t1) / 2) | round' <<< "$hello" 2>/dev/null)" || skew=""
    [[ "$skew" =~ ^-?[0-9]{1,12}$ ]] || skew=999999999    # not a time: report it as a broken clock
    state_node_seen "$n" true "" "$skew"
    _dr Nodes ok "$n.reach" "$n: agent $ver answers (epoch $epoch)"
    [[ "$ver" == "$(agent_release)" ]] || _dr Nodes info "$n.version" "$n: agent $ver, this control plane ships $(agent_release)" "ca node upgrade $n"
    if (( ${skew#-} > 300 )); then _dr Nodes fail "$n.clock" "$n: clock is ${skew}s off" "fix time sync on the node — short-lived certs fail on skewed clocks"
    elif (( ${skew#-} > 60 )); then _dr Nodes warn "$n.clock" "$n: clock is ${skew}s off" "check chrony/timesyncd on the node"
    else _dr Nodes ok "$n.clock" "$n: clock within ${skew}s"; fi
    services="$(jq -r '.services // ""' <<< "$hello")"
    local t missing=()
    while IFS= read -r t; do
      [[ -n "$t" ]] || continue
      [[ ",$services," == *",$t,"* ]] || missing+=("$t")
    done < <(node_json "$n" | jq -r '.services[]? | (.template // .name)')
    (( ${#missing[@]} == 0 )) || _dr Nodes warn "$n.templates" "$n: no service template on the node for: ${missing[*]}" "add /etc/ca-agent/services/<service>.conf there, or ca node upgrade $n"
    node_close "$n"
  done < <(registry_query '.nodes[]?.name')
  return 0
}

# ── Scheduling ──────────────────────────────────────────────────────────────

_doctor_scheduling() {
  if [[ -d /run/systemd/system ]] && command -v systemctl >/dev/null 2>&1; then
    local en act res
    en="$(systemctl is-enabled ca-renew.timer 2>/dev/null || true)"
    act="$(systemctl is-active ca-renew.timer 2>/dev/null || true)"
    if [[ "$en" == enabled && "$act" == active ]]; then
      _dr Scheduling ok timer "ca-renew.timer is enabled and active ($(systemctl show ca-renew.timer -p NextElapseUSecRealtime --value 2>/dev/null | sed 's/^$/next run unknown/'))"
    else
      # a missing timer is a failure on a real install; a dev/test layout (CA_HOME) may not have one
      _dr Scheduling "$([[ "$CA_LAYOUT" == fhs ]] && echo fail || echo warn)" timer \
        "ca-renew.timer is ${en:-not installed}/${act:-inactive}" "sudo systemctl enable --now ca-renew.timer"
    fi
    # the timer runs as 'ca': with a sealed passphrase the service needs the credential drop-in
    if [[ "${CA_PASS_STORE:-file}" == systemd-creds && "$CA_LAYOUT" == fhs ]]; then
      # (systemctl show prints "[unprintable]" for credential properties whether set or not: read the unit text)
      if systemctl cat ca-renew.service 2>/dev/null | grep -q '^LoadCredentialEncrypted=ca-pass:'; then
        _dr Scheduling ok credential "ca-renew.service receives the sealed CA passphrase"
      else
        _dr Scheduling fail credential "ca-renew.service has no passphrase credential: the timer cannot sign anything" \
          "sudo sh $CA_CODE_DIR/packaging/repair-credential.sh"
      fi
    fi
    res="$(systemctl show ca-renew.service -p Result --value 2>/dev/null || true)"
    case "$res" in
      success|"") ;;
      *) _dr Scheduling warn service "the last ca-renew.service run ended with '$res'" "journalctl -u ca-renew -n 40" ;;
    esac
  else
    _dr Scheduling info timer "systemd is not running here — schedule 'ca renew --due' every 15 minutes yourself"
  fi
  [[ ! -f /etc/cron.d/ca-renewal ]] || _dr Scheduling warn cron "the old cron job /etc/cron.d/ca-renewal still exists" "sudo ca migrate --layout (moves to the timer), or remove it"
  return 0
}

# ── HA ──────────────────────────────────────────────────────────────────────

_doctor_ha() {
  local role rj sync age mins stale
  role="$(ha_role)"; rj="$(ha_role_json)"
  case "$role" in
    standalone)
      _dr HA info role "no standby: if this host is down, nothing renews until it is back (certs last through their renewal window)" "sudo ca ha standby add --host <standby>" ;;
    primary)
      if [[ -z "$(jq -r '.peer.host // empty' <<< "$rj")" ]]; then
        _dr HA info role "primary at epoch $(ha_registry_epoch), with no standby (took over from $(jq -r '.previous_primary // "?"' <<< "$rj"))" "sudo ca ha standby add --host <standby> --force"
        return 0
      fi
      sync="$(cat "$CA_HA_DIR/sync.json" 2>/dev/null || echo null)"
      if [[ "$sync" == null ]]; then
        _dr HA warn sync "primary, but nothing has been synced to the standby yet" "ca ha sync"
      elif [[ "$(jq -r .ok <<< "$sync")" == true ]]; then
        age=$(( ( $(date +%s) - $(date -u -d "$(jq -r .at <<< "$sync")" +%s 2>/dev/null || echo 0) ) / 60 ))
        if (( age > 10 )); then _dr HA warn sync "primary at epoch $(ha_registry_epoch); the last successful sync was $age minutes ago" "is ca-ha.timer running? systemctl status ca-ha.timer"
        else _dr HA ok sync "primary at epoch $(ha_registry_epoch); standby synced $age minute(s) ago"; fi
      else
        _dr HA fail sync "the standby is not receiving syncs: $(jq -r .error <<< "$sync") ($(jq -r .failures <<< "$sync") in a row)" "ca ha status --live; check the standby and the HA key"
      fi
      if [[ "$OFFLINE" != true ]]; then
        local out
        if out="$(peer_ssh "$(ca_epoch) hello" </dev/null 2>&1)" && grep -q '^OK$' <<< "$out"; then
          [[ "$(ha_reply "$out" version)" == "$CA_VERSION" ]] \
            && _dr HA ok standby "the standby answers (same release, role $(ha_reply "$out" role))" \
            || _dr HA warn standby "the standby runs $(ha_reply "$out" version), this host $CA_VERSION" "upgrade both to the same release"
        else
          _dr HA fail standby "the standby does not answer: $(grep -v '^[[:space:]]*$' <<< "$out" | tail -1)" "check the standby and the link"
        fi
        peer_close
      fi ;;
    standby)
      age="$(ha_heartbeat_age)"; mins=$((age / 60)); stale="$(ha_stale_minutes)"
      if (( mins >= stale )); then _dr HA fail heartbeat "standby: the primary has been silent for $mins minutes (alert after $stale)" "check the primary; to take over: ca ha promote"
      else _dr HA ok heartbeat "standby of $(jq -r '.primary_host // "?"' <<< "$rj"); heard from the primary $mins minute(s) ago"; fi
      [[ -f "$CA_CONF" ]] || _dr HA warn data "no state received from the primary yet" "wait for the next sync (2 minutes)"
      [[ "${HA_AUTO_PROMOTE:-false}" == true ]] \
        && _dr HA info failover "automatic takeover is ON (after $(ha_promote_minutes) minutes, only if the primary is also unreachable)" \
        || _dr HA info failover "takeover is manual: ca ha promote" ;;
    fenced)
      _dr HA fail role "this control plane was fenced by a newer one: $(jq -r '.fenced_by // "?"' <<< "$rj")" "it changes nothing; re-adopt it from the new primary: ca ha standby add --host <this host> --force" ;;
  esac
  return 0
}

# ── Host ────────────────────────────────────────────────────────────────────

_doctor_host() {
  local sync free
  if command -v timedatectl >/dev/null 2>&1; then
    sync="$(timedatectl show -p NTPSynchronized --value 2>/dev/null || true)"
    case "$sync" in
      yes) _dr Host ok time "clock is synchronised" ;;
      no)  _dr Host warn time "the clock is not synchronised" "enable chrony or systemd-timesyncd — certs are short-lived" ;;
    esac
  fi
  free="$(df -Pm "$CA_DATA_DIR" 2>/dev/null | awk 'NR==2 {print $4}')"
  if [[ -n "$free" ]]; then
    if (( free < 100 )); then _dr Host fail disk "only ${free} MB free on $CA_DATA_DIR" "free some space"
    else _dr Host ok disk "${free} MB free on $CA_DATA_DIR"; fi
  fi
  [[ -w "$CA_DATA_DIR" ]] && _dr Host ok writable "$CA_DATA_DIR is writable by $(id -un)" \
    || _dr Host warn writable "$CA_DATA_DIR is not writable by $(id -un)" "run as the ca user or root"
  return 0
}

# ── Notifications ───────────────────────────────────────────────────────────

_doctor_notifications() {
  local d bad=()
  if notify_configured; then
    for d in ${NOTIFY_WEBHOOKS:-}; do [[ "$d" =~ $NOTIFY_URL_RE ]] || bad+=("$(notify_mask "$d")"); done
    if (( ${#bad[@]} )); then _dr Notifications fail webhooks "malformed webhook URL(s): ${bad[*]}" "https://… or text+https://…"
    else _dr Notifications ok webhooks "$(notify_destinations | wc -l) destination(s) configured (test: ca notify test)"; fi
    command -v curl >/dev/null 2>&1 || [[ -z "${NOTIFY_WEBHOOKS:-}" ]] || _dr Notifications fail curl "webhooks are configured but curl is not installed"
  else
    _dr Notifications warn none "no notification destination — failures are only in the journal" "set NOTIFY_WEBHOOKS in $CA_CONF (Slack, Discord, ntfy…)"
  fi
  if [[ -n "${CA_METRICS_FILE:-}" ]]; then
    if [[ -w "$(dirname "$CA_METRICS_FILE")" ]]; then _dr Notifications ok metrics "metrics written to $CA_METRICS_FILE"
    else _dr Notifications warn metrics "cannot write $CA_METRICS_FILE" "make $(dirname "$CA_METRICS_FILE") writable for the ca user (and ReadWritePaths= in the unit)"; fi
  fi
  return 0
}
