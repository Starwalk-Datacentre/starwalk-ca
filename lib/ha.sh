#!/bin/bash
# lib/ha.sh — control plane high availability: one primary, one standby.
#
# The primary pushes everything the standby needs to take over, over ssh, with
# bash and tar only (no rsync, no daemon). The standby's side of that link is a
# forced command (`ca ha recv`, root), the same idea as the node agent:
#
#   primary ──ssh (HA key, pinned host key)──▶ standby: command="ca ha recv",restrict
#
# What travels (logical name → path on each side, so the layouts may differ):
#   registry.json  state.json  known_hosts  ca.conf  keys/  pki/  templates/
# Not copied, never: ca.local.conf (how THIS host seals the passphrase), the
# sealed credential itself, the audit log, keys/ha_* (the HA link's own key),
# and the ha/ directory (roles and heartbeats).
#
# Roles (ha/role.json; no file = standalone):
#   primary    pushes to its standby every ha tick and after every change
#   standby    receives; does not renew, does not change the registry
#   fenced     was a primary until a newer control plane took over; does nothing
#
# Failover is manual by default (`ca ha promote`), automatic only with
# HA_AUTO_PROMOTE=true. Promotion raises the registry epoch; every node agent
# refuses a control plane with a lower epoch than the highest it has seen, so
# the first contact of the new primary with a node fences the old one there.
# Running two control planes at once is therefore safe for the nodes; divergent
# registries are not, which is why promotion is manual unless you opt in.
#
# Protocol (ssh "<epoch> <verb> [args]", payloads on stdin, replies "HA|key|value" + OK / "ERR text"):
#   hello                   version, role, epoch
#   sync <seq> <sha256>     stdin: the payload (tar.gz)
#   heartbeat <seq>         the primary is alive; nothing changed
#   status                  role, epoch, last heartbeat
#   release                 stop being a standby (ca ha standby rm)

[[ -n "${_CA_HA_LOADED:-}" ]] && return 0
_CA_HA_LOADED=1

: "${CA_HA_DIR:=$CA_DATA_DIR/ha}"
HA_NAME_RE='^(registry\.json|state\.json|known_hosts|ca\.conf|(keys|pki|templates)(/[A-Za-z0-9._@=+-]+)*)/?$'

# ── Roles ───────────────────────────────────────────────────────────────────

ha_role() {
  [[ -r "$CA_HA_DIR/role.json" ]] || { echo standalone; return 0; }
  jq -r '.role // "standalone"' "$CA_HA_DIR/role.json" 2>/dev/null || echo standalone
}

ha_role_json() {
  if [[ -r "$CA_HA_DIR/role.json" ]] && jq -e 'type == "object"' "$CA_HA_DIR/role.json" >/dev/null 2>&1; then cat "$CA_HA_DIR/role.json"
  else echo '{}'; fi
}

# ha_write <file> <json> — atomic write in the ha dir (readable by the ca user)
ha_write() {
  mkdir -p "$CA_HA_DIR"
  local tmp
  tmp="$(mktemp "$CA_HA_DIR/.w.XXXXXX")"
  printf '%s\n' "$2" > "$tmp"
  chmod 600 "$tmp"
  mv -f "$tmp" "$CA_HA_DIR/$1"
  _ha_own "$CA_HA_DIR" "$CA_HA_DIR/$1"
}

# _ha_own <path>... — root writing for the 'ca' user must not lock it out
_ha_own() {
  [[ $EUID -eq 0 && "${CA_LAYOUT:-}" == fhs ]] || return 0
  chown "$CA_USER:$CA_USER" "$@" 2>/dev/null || true
}

# ha_set_role <role> [extra-json] — keeps the peer unless the new object replaces it
ha_set_role() {
  local extra="${2:-}"
  [[ -n "$extra" ]] || extra='{}'
  ha_write role.json "$(ha_role_json | jq -c --arg r "$1" --arg ts "$(now_utc)" --argjson x "$extra" \
    '. + {role: $r, since: $ts} + $x')"
}

ha_clear_role() { rm -f "$CA_HA_DIR/role.json" "$CA_HA_DIR/heartbeat.json" "$CA_HA_DIR/sync.json"; }

# ha_peer_fields — host, port, user, key (one per line) of the HA peer
ha_peer_fields() {
  ha_role_json | jq -r '.peer // {} | (.host // ""), ((.port // 22) | tostring), (.user // "root"), (.key // "")'
}

# ha_registry_epoch — the epoch this control plane's registry carries
ha_registry_epoch() { [[ -r "$REGISTRY" ]] && jq -r '.epoch // 1' "$REGISTRY" 2>/dev/null || echo 0; }

ha_stale_minutes()   { local v="${HA_STALE_MINUTES:-10}"; [[ "$v" =~ ^[0-9]+$ ]] || v=10; echo "$v"; }
ha_promote_minutes() { local v="${HA_PROMOTE_AFTER_MINUTES:-30}"; [[ "$v" =~ ^[0-9]+$ ]] || v=30; echo "$v"; }

# ── Guards ──────────────────────────────────────────────────────────────────

# ha_guard <command> [args...] — a standby or fenced control plane changes nothing.
# Called by `ca` before any command runs.
ha_guard() {
  [[ -z "${CA_HA_BYPASS:-}" ]] || return 0
  local role cmd="${1:-}" verb="${2:-}" a
  role="$(ha_role)"
  [[ "$role" == standby || "$role" == fenced ]] || return 0
  case "$cmd" in
    node|service|cert|route|trust|pki|profile)
      [[ -z "$verb" ]] && return 0
      [[ "$AUDIT_READ_VERBS" == *" $verb "* && " $* " != *" --install "* ]] && return 0 ;;
    renew)
      for a in "$@"; do case "$a" in --dry-run|--help|-h) return 0 ;; esac; done
      if [[ "$role" == standby ]]; then
        for a in "$@"; do
          if [[ "$a" == --due ]]; then say "Standby control plane: renewals are the primary's job (promote with: ca ha promote)"; exit "$EX_OK"; fi
        done
      fi ;;
    *) return 0 ;;
  esac
  ha_refuse "$role"
}

ha_refuse() {
  if [[ "$1" == fenced ]]; then
    die "$EX_PRECOND" "This control plane was fenced: a newer one took over (epoch $(ha_registry_epoch) is out of date). It changes nothing. Re-adopt it as a standby from the new primary: ca ha standby add --host <this host> --force"
  fi
  die "$EX_PRECOND" "This control plane is a standby of $(ha_role_json | jq -r '.primary_host // "the primary"') — it changes nothing. Make the change on the primary, or take over: ca ha promote"
}

# ── Payload (primary side) ──────────────────────────────────────────────────

# ha_manifest — "logical<TAB>path<TAB>file|dir" for everything that is replicated
ha_manifest() {
  printf '%s\t%s\t%s\n' \
    registry.json "$REGISTRY" file \
    state.json "$CA_STATE_FILE" file \
    known_hosts "$CA_KNOWN_HOSTS" file \
    ca.conf "$CA_CONF" file \
    keys "$CA_KEYS_DIR" dir \
    pki "$CA_DATA_DIR/pki" dir \
    templates "$CA_TEMPLATE_DIR" dir
}

# ha_payload <out-file> — the replicated state as a deterministic tar.gz
ha_payload() {
  local out="$1" stage logical path kind
  mkdir -p "$CA_RUN_DIR"
  stage="$(mktemp -d "$CA_RUN_DIR/ha.XXXXXX")"
  while IFS=$'\t' read -r logical path kind; do
    if [[ "$kind" == file ]]; then
      [[ -f "$path" ]] && install -m 600 "$path" "$stage/$logical"
    elif [[ -d "$path" ]]; then
      mkdir -p "$stage/$logical"
      cp -rL "$path/." "$stage/$logical/"
    fi
  done < <(ha_manifest)
  rm -f "$stage"/keys/ha_*
  (cd "$stage" && tar --sort=name --mtime='@0' --owner=0 --group=0 --numeric-owner -cf - .) | gzip -n > "$out"
  local rc=$?
  rm -rf -- "${stage:?}"
  return "$rc"
}

# ── Syncing (primary side) ──────────────────────────────────────────────────

# ha_reply <text> <key> — a "HA|key|value" line of a reply
ha_reply() { sed -n "s/^HA|$2|//p" <<< "$1" | head -1; }

# ha_push [force] — push the state (or just a heartbeat if nothing changed).
# Returns 0 on success. A "fenced" answer turns this control plane into a fenced one.
# shellcheck disable=SC2120   # callers outside this file pass the argument
ha_push() {
  local force="${1:-false}"
  [[ "$(ha_role)" == primary ]] || { err "Not a primary — nothing to sync"; return 1; }
  [[ -z "${CA_HA_BYPASS_SYNC:-}" ]] || return 0
  local epoch seq sha last_sha payload out rc=0 sync_json
  epoch="$(ca_epoch)"
  sync_json="$(cat "$CA_HA_DIR/sync.json" 2>/dev/null || echo '{}')"
  seq=$(( $(jq -r '.seq // 0' <<< "$sync_json") + 1 ))
  last_sha="$(jq -r '.sha // ""' <<< "$sync_json")"
  mkdir -p "$CA_RUN_DIR"
  payload="$(mktemp "$CA_RUN_DIR/ha-payload.XXXXXX")"
  ha_payload "$payload" || { rm -f "$payload"; err "Could not build the sync payload"; return 1; }
  sha="$(sha256sum < "$payload" | cut -d' ' -f1)"

  if [[ "$force" != true && "$sha" == "$last_sha" ]]; then
    out="$(peer_ssh "$epoch heartbeat $seq" </dev/null 2>&1)" || rc=$?
  else
    out="$(peer_ssh "$epoch sync $seq $sha" < "$payload" 2>&1)" || rc=$?
  fi
  rm -f "$payload"

  if (( rc == 0 )) && grep -q '^OK$' <<< "$out"; then
    ha_write sync.json "$(jq -nc --argjson seq "$seq" --arg sha "$sha" --arg ts "$(now_utc)" '{ok: true, seq: $seq, sha: $sha, at: $ts, failures: 0}')"
    notify_clear "ha:sync" >/dev/null 2>&1 || true
    return 0
  fi

  local why
  why="$(grep '^ERR ' <<< "$out" | head -1 | cut -c5-)"
  [[ -n "$why" ]] || why="$(grep -v '^[[:space:]]*$' <<< "$out" | tail -1)"
  [[ -n "$why" ]] || why="no answer (ssh exit $rc)"
  ha_write sync.json "$(jq -c --arg why "$why" --arg ts "$(now_utc)" '. + {ok: false, error: $why, failed_at: $ts, failures: ((.failures // 0) + 1)}' <<< "$sync_json")"
  if [[ "$why" == fenced:* ]]; then
    ha_set_role fenced "$(jq -nc --arg why "$why" '{fenced_by: $why}')"
    notify_send ha_fenced critical "This control plane was fenced: $why" || true
    err "Fenced by the standby: $why"
    return 2
  fi
  err "HA sync failed: $why"
  if (( $(jq -r '.failures // 0' "$CA_HA_DIR/sync.json") >= 3 )); then
    notify_problem "ha:sync" ha_stale warning "The standby is not receiving syncs ($why)" || true
  fi
  return 1
}

# ha_push_after_change — best effort, after a command changed something (never fails the caller)
ha_push_after_change() {
  [[ "$(ha_role)" == primary && -n "$(ha_peer_fields | head -1)" ]] || return 0
  ha_push >/dev/null 2>&1 || true
  return 0
}

# ── Receiving (standby side; `ca ha recv` as root, forced command) ──────────

ha_reply_err() { echo "ERR $1"; exit "${2:-1}"; }

# ha_serve — one request from the primary
ha_serve() {
  local req="${SSH_ORIGINAL_COMMAND:-}"
  [[ -n "$req" ]] || req="$*"
  [[ "$req" =~ ^[A-Za-z0-9\ ._:-]*$ ]] || ha_reply_err "invalid characters in request" 64
  local -a argv
  read -ra argv <<< "$req"
  local epoch="${argv[0]:-}" verb="${argv[1]:-}"
  [[ "$epoch" =~ ^[0-9]{1,9}$ ]] || ha_reply_err "request must start with the control plane epoch" 64
  epoch=$((10#$epoch))

  local role local_epoch
  role="$(ha_role)"
  local_epoch="$(ha_registry_epoch)"

  case "$verb" in
    hello|status) ;;
    sync|heartbeat|release)
      case "$role" in
        standby) (( epoch >= local_epoch )) || ha_reply_err "fenced: this standby already follows epoch $local_epoch, your request had $epoch" 3 ;;
        primary|fenced)
          if (( epoch < local_epoch )); then ha_reply_err "fenced: this host is the primary at epoch $local_epoch, your request had $epoch" 3; fi
          ha_reply_err "split-brain: this host is a $role at epoch $local_epoch and refuses to be a standby of epoch $epoch" 3 ;;
        *) ha_reply_err "this host has not been adopted as a standby (ca ha standby add on the primary)" 3 ;;
      esac ;;
    *) ha_reply_err "unknown verb '$verb'" 64 ;;
  esac

  case "$verb" in
    hello)
      echo "HA|version|$CA_VERSION"; echo "HA|role|$role"; echo "HA|epoch|$local_epoch"
      echo "HA|host|$(hostname 2>/dev/null || echo unknown)"; echo "HA|time|$(date +%s)"
      echo OK ;;
    status)
      echo "HA|version|$CA_VERSION"; echo "HA|role|$role"; echo "HA|epoch|$local_epoch"
      if [[ -r "$CA_HA_DIR/heartbeat.json" ]]; then
        echo "HA|heartbeat|$(jq -r '.received_at' "$CA_HA_DIR/heartbeat.json")"
        echo "HA|sha|$(jq -r '.sha // ""' "$CA_HA_DIR/heartbeat.json")"
        echo "HA|seq|$(jq -r '.seq // 0' "$CA_HA_DIR/heartbeat.json")"
      fi
      echo OK ;;
    heartbeat)
      _ha_heartbeat "$epoch" "${argv[2]:-0}" "$(jq -r '.sha // ""' "$CA_HA_DIR/heartbeat.json" 2>/dev/null)" 0
      echo OK ;;
    release)
      ha_clear_role
      [[ -n "${CA_HA_AUTHKEYS_OFF:-}" ]] || _ha_remove_authkey
      echo OK ;;
    sync) _ha_recv_sync "$epoch" "${argv[2]:-0}" "${argv[3]:-}" ;;
  esac
}

_ha_heartbeat() {  # <epoch> <seq> <sha> <files>
  ha_write heartbeat.json "$(jq -nc --argjson e "$1" --argjson s "${2:-0}" --arg sha "$3" --argjson n "$4" --arg ts "$(now_utc)" \
    '{received_at: $ts, from_epoch: $e, seq: $s, sha: $sha, files: $n}')"
}

_ha_recv_sync() {
  local epoch="$1" seq="$2" want="$3"
  [[ "$want" =~ ^[0-9a-f]{64}$ ]] || ha_reply_err "sync needs the payload's sha256" 64
  [[ "$seq" =~ ^[0-9]{1,12}$ ]] || ha_reply_err "bad sequence" 64
  mkdir -p "$CA_HA_DIR"
  local work
  work="$(mktemp -d "$CA_HA_DIR/incoming.XXXXXX")"
  # one request per process: clean up when this `ca ha recv` ends, however it ends
  # shellcheck disable=SC2064
  trap "rm -rf -- '$work'" EXIT
  head -c 67108864 > "$work/payload.tgz"            # 64 MiB is far more than any CA state
  [[ "$(sha256sum < "$work/payload.tgz" | cut -d' ' -f1)" == "$want" ]] || ha_reply_err "payload does not match its sha256 (truncated?)"

  # only regular files and directories under the known names — nothing a tar can use to escape
  local names types line bad=""
  names="$(tar -tzf "$work/payload.tgz" 2>/dev/null)" || ha_reply_err "payload is not a tar.gz"
  types="$(tar -tzvf "$work/payload.tgz" 2>/dev/null | cut -c1)"
  [[ -z "$(tr -d 'd-' <<< "$types")" ]] || ha_reply_err "payload holds something other than files and directories"
  while IFS= read -r line; do
    line="${line#./}"
    [[ -z "$line" || "$line" == . ]] && continue
    [[ "$line" == *..* ]] && bad="$line"
    [[ "$line" =~ $HA_NAME_RE ]] || bad="$line"
    [[ -z "$bad" ]] || ha_reply_err "payload holds an unexpected entry: $bad"
  done <<< "$names"

  mkdir -p "$work/new"
  tar -xzf "$work/payload.tgz" -C "$work/new" --no-same-owner --no-same-permissions || ha_reply_err "could not unpack the payload"

  # it must be a usable CA before anything is replaced
  [[ -f "$work/new/registry.json" ]] || ha_reply_err "payload has no registry"
  jq -e '.schema == 2' "$work/new/registry.json" >/dev/null 2>&1 || ha_reply_err "payload registry is not schema 2 (versions differ? this host: $CA_VERSION)"
  jq -e 'type == "object"' "$work/new/state.json" >/dev/null 2>&1 || [[ ! -f "$work/new/state.json" ]] || ha_reply_err "payload state is not valid JSON"
  if [[ -f "$work/new/ca.conf" ]]; then
    ( core_load_config "$work/new/ca.conf" ) >/dev/null 2>&1 || ha_reply_err "payload ca.conf does not parse"
  fi
  (( $(jq -r '.epoch // 1' "$work/new/registry.json") >= $(ha_registry_epoch) )) \
    || ha_reply_err "fenced: the payload carries an older epoch than this standby's" 3

  local logical path kind n=0
  while IFS=$'\t' read -r logical path kind; do
    [[ -e "$work/new/$logical" ]] || continue
    mkdir -p "$(dirname "$path")"
    if [[ "$kind" == file ]]; then
      install -m 600 "$work/new/$logical" "$path.ha-new" && mv -f "$path.ha-new" "$path" || ha_reply_err "cannot write $path"
      if [[ "$logical" == ca.conf ]]; then
        chmod 640 "$path"
        [[ $EUID -eq 0 && "${CA_LAYOUT:-}" == fhs ]] && chown "root:$CA_USER" "$path"
      else
        _ha_own "$path"
      fi
    else
      rm -rf -- "${path:?}.ha-new"
      cp -a "$work/new/$logical" "$path.ha-new" || ha_reply_err "cannot write $path"
      # the HA link's own key is local to this host
      compgen -G "$path/ha_*" >/dev/null && cp -a "$path"/ha_* "$path.ha-new/" 2>/dev/null
      chmod 700 "$path.ha-new"
      [[ -d "$path" ]] && mv "$path" "$path.ha-old"
      mv "$path.ha-new" "$path"
      rm -rf -- "${path:?}.ha-old"
      _ha_own_tree "$path"
    fi
    n=$((n + 1))
  done < <(ha_manifest)

  _ha_heartbeat "$epoch" "$seq" "$want" "$n"
  echo "HA|files|$n"
  echo OK
}

_ha_own_tree() {
  [[ $EUID -eq 0 && "${CA_LAYOUT:-}" == fhs ]] || return 0
  chown -R "$CA_USER:$CA_USER" "$1" 2>/dev/null || true
}

# the HA entry in root's authorized_keys (installed by `ca ha adopt`)
: "${CA_HA_AUTHKEYS:=/root/.ssh/authorized_keys}"
_ha_remove_authkey() {
  [[ -f "$CA_HA_AUTHKEYS" ]] || return 0
  local tmp
  tmp="$(mktemp "$CA_HA_AUTHKEYS.XXXXXX")"
  grep -v ' ca-ha-primary$' "$CA_HA_AUTHKEYS" > "$tmp" || true
  chmod --reference="$CA_HA_AUTHKEYS" "$tmp" 2>/dev/null || chmod 600 "$tmp"
  mv -f "$tmp" "$CA_HA_AUTHKEYS"
}

# ── Checking and promoting (standby side) ───────────────────────────────────

# ha_heartbeat_age — seconds since the primary last spoke (since adoption if never)
ha_heartbeat_age() {
  local at
  at="$(jq -r '.received_at // empty' "$CA_HA_DIR/heartbeat.json" 2>/dev/null)"
  [[ -n "$at" ]] || at="$(ha_role_json | jq -r '.since // empty')"
  [[ -n "$at" ]] || { echo 0; return 0; }
  echo $(( $(date +%s) - $(date -u -d "$at" +%s 2>/dev/null || date +%s) ))
}

# ha_watch — standby: is the primary still talking? Alerts, and promotes only if told to.
ha_watch() {
  [[ "$(ha_role)" == standby ]] || return 0
  local age stale mins phost pport
  age="$(ha_heartbeat_age)"; mins=$(( age / 60 ))
  stale="$(ha_stale_minutes)"
  if (( mins < stale )); then
    notify_clear "ha:stale" >/dev/null 2>&1 || true
    return 0
  fi
  { read -r phost; read -r pport; } < <(ha_role_json | jq -r '.primary_host // "", ((.primary_port // 22) | tostring)')
  warn "The primary has been silent for $mins minute(s)"
  notify_problem "ha:stale" ha_stale critical "The primary ($phost) has not synced for $mins minute(s). Check it, or take over: ca ha promote" \
    "$(jq -nc --argjson m "$mins" --arg h "$phost" '{silent_minutes: $m, primary: $h}')" || true

  # Failing over by itself is opt-in, and only when the primary also cannot be reached from here:
  # a broken sync link with a live primary would otherwise split the brain.
  if [[ "${HA_AUTO_PROMOTE:-false}" == true ]] && (( mins >= $(ha_promote_minutes) )); then
    if [[ -n "$phost" ]] && tcp_probe "$phost" "${pport:-22}" 5; then
      warn "HA_AUTO_PROMOTE is on, but the primary still answers on $phost:${pport:-22} — not promoting (sync is broken, not the primary)"
      return 0
    fi
    ha_takeover true false
  fi
  return 0
}

# ha_takeover <auto> <force> — become the primary: raise the epoch, take the role, fence the nodes
ha_takeover() {
  local auto="${1:-false}" force="${2:-false}" role epoch hb_epoch new prev
  role="$(ha_role)"
  if [[ "$role" != standby && "$force" != true ]]; then
    die "$EX_PRECOND" "This control plane is a $role, not a standby — nothing to promote (--force overrides)"
  fi
  epoch="$(ha_registry_epoch)"
  hb_epoch="$(jq -r '.from_epoch // 0' "$CA_HA_DIR/heartbeat.json" 2>/dev/null || echo 0)"
  (( hb_epoch > epoch )) && epoch="$hb_epoch"
  new=$((epoch + 1))
  prev="$(ha_role_json | jq -r '.primary_host // .peer.host // "unknown"')"

  CA_HA_BYPASS=1 registry_write '.epoch = $e' --argjson e "$new" || die "$EX_FAIL" "Could not raise the epoch"
  ha_set_role primary "$(jq -nc --arg p "$prev" --argjson e "$new" --arg a "$auto" \
    '{promoted_at: (now | todate), previous_primary: $p, epoch: $e, auto: ($a == "true"), peer: null, primary: null, primary_host: null}')"
  CA_HA_BYPASS=1 state_write '.ha = {promoted_at: $ts, epoch: $e, previous_primary: $p}' --arg ts "$(now_utc)" --argjson e "$new" --arg p "$prev"
  ok "Promoted to primary at epoch $new (previous primary: $prev)"

  # Fence now rather than at the next renewal: the first hello at the new epoch makes
  # every node agent refuse the old primary from then on.
  local n fenced=0 total=0 down=()
  while IFS= read -r n; do
    [[ -n "$n" ]] || continue
    node_is_agent "$n" || continue
    total=$((total + 1))
    if retry_transient agent_call "$n" hello >/dev/null 2>&1; then fenced=$((fenced + 1)); else down+=("$n"); fi
    node_close "$n"
  done < <(registry_query '.nodes[]?.name')
  ok "$fenced of $total agent node(s) now follow epoch $new"
  (( ${#down[@]} == 0 )) || warn "Not reached yet: ${down[*]} — until they are, the old primary could still change them. They are fenced on first contact."

  notify_send ha_promoted critical "Control plane promoted to primary at epoch $new (previous primary: $prev)" \
    "$(jq -nc --argjson e "$new" --arg p "$prev" '{epoch: $e, previous_primary: $p}')" || true
  return 0
}
