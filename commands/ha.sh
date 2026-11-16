#!/bin/bash
# commands/ha.sh — ca ha status | standby add|rm | sync | check | run | promote | recv | adopt
#
# One primary, one standby (see lib/ha.sh for the design and the protocol).
#
#   ca ha standby add --host <standby>    on the primary (root): enroll the standby
#   ca ha status [--live]                 role, epoch, last sync / heartbeat
#   ca ha promote                         on the standby: take over (raises the epoch)
#   ca ha standby rm                      on the primary (root): release the standby
#   ca ha sync | check | run              what the 2-minute timer does (run = sync or check by role)
#   ca ha recv | adopt                    internal: the standby's forced command and its enrollment

ha_usage() {
  cat <<USAGE_EOF

Usage:
  ca ha standby add --host <host> [--port 22] [--user root] [--pass-file <f> | --identity <key>]
                    [--host-key-fp <fp>] [--primary-addr <addr>] [--force]
  ca ha standby rm
  ca ha status [--live]
  ca ha sync [--force]
  ca ha promote [--force]
  ca ha check | run

Install the same ca release on the standby first (do not run 'ca init' there).
Run 'ca ha <verb> --help' for flags.

USAGE_EOF
}

# ── status ──────────────────────────────────────────────────────────────────

ha_status() {
  local LIVE
  cli_begin "ha status" "Role, epoch, and how the primary and standby are doing." "json"
  cli_opt --live bool LIVE "Ask the standby now (primary only)"
  cli_parse "$@"
  [[ -f "$CA_CONF" ]] && core_load_config
  local role epoch rj sync hb remote="" age
  role="$(ha_role)" epoch="$(ha_registry_epoch)"
  rj="$(ha_role_json)"
  sync="$(cat "$CA_HA_DIR/sync.json" 2>/dev/null || echo null)"
  hb="$(cat "$CA_HA_DIR/heartbeat.json" 2>/dev/null || echo null)"
  age=null
  [[ "$role" != standby ]] || age="$(ha_heartbeat_age)"
  if [[ "$LIVE" == true && "$role" == primary ]]; then
    remote="$(peer_ssh "$(ca_epoch) status" </dev/null 2>&1)" || remote=""
  fi
  local remote_json='null'
  [[ -z "$remote" ]] || remote_json="$(jq -nc --arg r "$remote" '$r | split("\n") | map(select(startswith("HA|")) | split("|") | {(.[1]): .[2]}) | add // {}
                                                                   | . + {ok: true}')"

  if [[ "$CA_JSON" == true ]]; then
    json_out '{role: $role, epoch: $e, since: ($r.since // null), peer: ($r.peer // null),
               primary: ($r.primary_host // null), sync: $s, heartbeat: $h, heartbeat_age_s: $a, standby: $x,
               stale_minutes: ($st | tonumber), auto_promote: ($ap == "true"), promote_after_minutes: ($pm | tonumber)}' \
      --arg role "$role" --argjson e "$epoch" --argjson r "$rj" --argjson s "$sync" --argjson h "$hb" --argjson a "$age" \
      --argjson x "$remote_json" --arg st "$(ha_stale_minutes)" --arg ap "${HA_AUTO_PROMOTE:-false}" --arg pm "$(ha_promote_minutes)"
    return 0
  fi

  say ""
  case "$role" in
    standalone) say "  HA:        standalone (no standby) — add one: sudo ca ha standby add --host <standby>" ;;
    primary)
      say "  HA:        primary at epoch $epoch"
      if [[ -z "$(jq -r '.peer.host // empty' <<< "$rj")" ]]; then
        say "  Standby:   none yet — add one: sudo ca ha standby add --host <standby>"
        if [[ -n "$(jq -r '.previous_primary // empty' <<< "$rj")" ]]; then
          say "  Took over: $(jq -r .promoted_at <<< "$rj") from $(jq -r .previous_primary <<< "$rj"); re-adopt it: sudo ca ha standby add --host $(jq -r .previous_primary <<< "$rj") --force"
        fi
      else
        say "  Standby:   $(jq -r '.peer | "\(.user)@\(.host):\(.port)"' <<< "$rj")"
        if [[ "$sync" == null ]]; then say "  Last sync: never"
        elif [[ "$(jq -r .ok <<< "$sync")" == true ]]; then say "  Last sync: $(jq -r .at <<< "$sync")  (seq $(jq -r .seq <<< "$sync"))"
        else say "  Last sync: FAILED $(jq -r '.failed_at // "-"' <<< "$sync") — $(jq -r .error <<< "$sync") ($(jq -r .failures <<< "$sync") in a row)"; fi
        if [[ "$remote_json" != null ]]; then
          say "  Standby:   answers — version $(jq -r .version <<< "$remote_json"), role $(jq -r .role <<< "$remote_json"), epoch $(jq -r .epoch <<< "$remote_json"), last heartbeat $(jq -r '.heartbeat // "none"' <<< "$remote_json")"
        elif [[ "$LIVE" == true ]]; then say "  Standby:   did not answer"; fi
      fi ;;
    standby)
      say "  HA:        standby of $(jq -r '.primary_host // "?"' <<< "$rj") (epoch $epoch)"
      say "  Heartbeat: $([[ "$hb" == null ]] && echo "none yet" || jq -r .received_at <<< "$hb")  ($((age / 60)) min ago; alert after $(ha_stale_minutes) min)"
      say "  Failover:  $([[ "${HA_AUTO_PROMOTE:-false}" == true ]] && echo "automatic after $(ha_promote_minutes) min of silence, if the primary is also unreachable" || echo "manual: ca ha promote") " ;;
    fenced)
      say "  HA:        FENCED — a newer control plane took over: $(jq -r '.fenced_by // "?"' <<< "$rj")"
      say "             This one changes nothing. Re-adopt it from the new primary: ca ha standby add --host <this host> --force" ;;
  esac
  say ""
}

# ── standby add | rm (primary, root) ────────────────────────────────────────

ha_standby() {
  local ACTION="${1:-}"
  case "$ACTION" in
    add|rm) shift ;;
    -h|--help|"") ha_usage; exit "$EX_OK" ;;
    *) err "Usage: ca ha standby add|rm"; exit "$EX_USAGE" ;;
  esac
  "_ha_standby_$ACTION" "$@"
}

_ha_standby_add() {
  local HOST PORT BUSER PASS_FILE IDENTITY HOST_FP FORCE PRIMARY_ADDR PRIMARY_PORT
  cli_begin "ha standby add" "Enroll a standby control plane that receives everything and can take over." "json dry-run yes"
  cli_opt --host         host!  HOST         "The standby (the same ca release must be installed there; no 'ca init')"
  cli_opt --port         port   PORT         "SSH port of the standby" 22
  cli_opt --user         user   BUSER        "Account for the one-time bootstrap login (needs root rights)" root
  cli_opt --pass-file    str    PASS_FILE    "File with that account's password (or SSHPASS, or a prompt)"
  cli_opt --identity     str    IDENTITY     "Private key for the bootstrap login instead of a password"
  cli_opt --host-key-fp  str    HOST_FP      "Expected host key fingerprint (SHA256:...) — skips the prompt"
  cli_opt --primary-addr host   PRIMARY_ADDR "Address of THIS host as the standby should reach it (default: first local address)"
  cli_opt --primary-port port   PRIMARY_PORT "SSH port of this host" 22
  cli_opt --force        bool   FORCE        "The standby already holds a CA: back it up and overwrite it"
  cli_example "sudo ca ha standby add --host ca2.example.com --identity /root/.ssh/id_ed25519"
  cli_parse "$@"

  require_cmd jq ssh ssh-keygen ssh-keyscan tar gzip
  registry_require
  core_load_config
  [[ "$BUSER" == root ]] || die "$EX_USAGE" "The standby's forced command needs root: use --user root (the bootstrap login must be root)"
  local role
  role="$(ha_role)"
  case "$role" in
    standalone) ;;
    primary) [[ -z "$(ha_peer_fields | head -1)" ]] || die "$EX_PRECOND" "This control plane already has a standby ($(ha_peer_fields | head -1)) — remove it first: ca ha standby rm" ;;
    standby)  die "$EX_PRECOND" "This control plane is itself a standby" ;;
    fenced)   die "$EX_PRECOND" "This control plane was fenced by a newer one — it cannot have a standby" ;;
  esac
  [[ -n "$PRIMARY_ADDR" ]] || PRIMARY_ADDR="$(hostname -I 2>/dev/null | awk '{print $1}')"
  [[ -n "$PRIMARY_ADDR" ]] || die "$EX_USAGE" "Cannot tell this host's address — give --primary-addr"
  [[ -z "$IDENTITY" || -r "$IDENTITY" ]] || die "$EX_USAGE" "Cannot read --identity $IDENTITY"

  info "Checking $HOST:$PORT ..."
  tcp_probe "$HOST" "$PORT" || die "Cannot reach $HOST:$PORT"
  if [[ "$CA_DRY_RUN" == true ]]; then
    say "[dry-run] would pin the host key of $HOST, check it runs ca $CA_VERSION, generate the HA key,"
    say "          hand over the CA passphrase to be sealed there, install the key as a forced command (ca ha recv),"
    say "          sync, and enable ca-ha.timer here. Nothing was changed."
    return 0
  fi

  # bootstrap credentials: a key, or a password that never touches argv
  if [[ -n "$IDENTITY" ]]; then
    export BOOTSTRAP_IDENTITY="$IDENTITY"
  else
    local pw=""
    if [[ -n "$PASS_FILE" ]]; then pw="$(read_secret "$PASS_FILE")" || die "$EX_USAGE" "Cannot read --pass-file $PASS_FILE"
    elif [[ -n "${SSHPASS:-}" ]]; then pw="$SSHPASS"
    elif [[ -t 0 ]]; then read -rsp "  Password for ${BUSER}@${HOST}: " pw; echo ""; fi
    [[ -n "$pw" ]] || die "$EX_USAGE" "No bootstrap credential: --identity, --pass-file, SSHPASS or a prompt"
    require_cmd sshpass
    export SSHPASS="$pw"
  fi

  info "Verifying the standby's host key..."
  ssh_pin "$HOST" "$PORT" "$HOST_FP" || exit "$EX_FAIL"

  info "Checking the standby runs the same release..."
  local remote_ver
  remote_ver="$(bootstrap_ssh "$HOST" "$PORT" "$BUSER" ca version 2>&1)" \
    || die "Could not run 'ca version' on $HOST — is ca installed there (and the bootstrap login a root one)? $remote_ver"
  [[ "$remote_ver" == "ca v$CA_VERSION" ]] \
    || die "$EX_PRECOND" "The standby runs '$remote_ver', this host runs 'ca v$CA_VERSION' — install the same release there first"

  local key="$CA_KEYS_DIR/ha_ed25519"
  if [[ ! -e "$key" ]]; then
    mkdir -p "$CA_KEYS_DIR"; chmod 700 "$CA_KEYS_DIR"
    ssh-keygen -q -t ed25519 -C "ca-ha" -f "$key" -N ""
    chmod 600 "$key"; chmod 644 "$key.pub"
  fi
  _ha_own "$key" "$key.pub"
  local pass pub
  pass="$(core_ca_passphrase)" || die "$EX_PRECOND" "The CA passphrase is not available here — the standby needs it to sign after a takeover"
  pub="$(cat "$key.pub")"

  info "Adopting $HOST as the standby (the passphrase is sealed on its side)..."
  local out
  out="$(printf '%s\n' "$pass" | bootstrap_ssh "$HOST" "$PORT" "$BUSER" \
          "ca ha adopt --pubkey $(ssh_q "$pub") --primary-addr $(ssh_q "$PRIMARY_ADDR") --primary-port $PRIMARY_PORT$([[ "$FORCE" == true ]] && echo " --force")" 2>&1)" \
    || die "Adoption failed on the standby: $(grep -v '^[[:space:]]*$' <<< "$out" | tail -3 | paste -sd' ' -)"
  pass=""
  grep -q '^ADOPTED|' <<< "$out" || die "The standby did not confirm the adoption: $(tail -1 <<< "$out")"
  ok "Standby adopted ($(grep '^ADOPTED|' <<< "$out" | cut -d'|' -f3))"

  ha_set_role primary "$(jq -nc --arg h "$HOST" --argjson p "$PORT" --arg k "$key" '{peer: {host: $h, port: $p, user: "root", key: $k}}')"
  _ha_own "$CA_KNOWN_HOSTS"

  info "First sync..."
  local rc=0
  ha_push true || rc=$?
  if (( rc != 0 )); then
    ha_clear_role
    die "$EX_FAIL" "The standby was adopted but the first sync failed (above). Fix the link and run again with --force."
  fi
  ok "Standby has a copy of the CA"
  if [[ "$CA_LAYOUT" == fhs && -d /run/systemd/system ]]; then
    systemctl enable --now ca-ha.timer >/dev/null 2>&1 && ok "ca-ha.timer enabled (sync every 2 minutes, and after every change)" \
      || warn "Could not enable ca-ha.timer — run: systemctl enable --now ca-ha.timer"
  fi
  if [[ "$CA_JSON" == true ]]; then
    json_out '{ok: true, standby: $h, epoch: $e}' --arg h "$HOST" --argjson e "$(ca_epoch)"
    return 0
  fi
  cat <<SUMMARY

  Standby ready: $HOST
    sync:      every 2 minutes and after every change (ca ha status)
    alerts:    the standby tells you when the primary goes quiet for $(ha_stale_minutes) minutes (NOTIFY_WEBHOOKS)
    takeover:  on the standby: sudo -u ca ca ha promote     (automatic only with HA_AUTO_PROMOTE=true)
SUMMARY
}

_ha_standby_rm() {
  cli_begin "ha standby rm" "Release the standby: it stops being one and keeps its copy of the data." "json yes"
  cli_parse "$@"
  [[ "$(ha_role)" == primary ]] || die "$EX_PRECOND" "This control plane has no standby"
  confirm "Release the standby $(ha_peer_fields | head -1)?" || { say "Aborted."; return 0; }
  local out
  out="$(peer_ssh "$(ca_epoch) release" </dev/null 2>&1)" && grep -q '^OK$' <<< "$out" \
    || warn "The standby did not confirm (it may be down); on it, remove the role by hand: rm $CA_HA_DIR/role.json"
  peer_close
  local key="$CA_KEYS_DIR/ha_ed25519"
  [[ -e "$key" ]] && { shred -u "$key" 2>/dev/null || rm -f "$key"; rm -f "$key.pub"; }
  ha_clear_role
  [[ "$CA_LAYOUT" == fhs && -d /run/systemd/system ]] && systemctl disable --now ca-ha.timer >/dev/null 2>&1 || true
  ok "Standby released"
}

# ── sync | check | run ──────────────────────────────────────────────────────

ha_sync() {
  local FORCE
  cli_begin "ha sync" "Push the state to the standby now (primary only)." ""
  cli_opt --force bool FORCE "Send the whole payload even if nothing changed"
  cli_parse "$@"
  [[ -f "$CA_CONF" ]] && core_load_config
  ha_push "$FORCE" || return $?
  ok "Standby is up to date (seq $(jq -r .seq "$CA_HA_DIR/sync.json"))"
}

ha_check() {
  cli_begin "ha check" "Standby: alert if the primary has gone quiet; promote only with HA_AUTO_PROMOTE=true." ""
  cli_parse "$@"
  [[ -f "$CA_CONF" ]] && core_load_config
  [[ "$(ha_role)" == standby ]] || die "$EX_PRECOND" "Not a standby"
  ha_watch
  (( $(ha_heartbeat_age) / 60 >= $(ha_stale_minutes) )) || ok "Primary last heard from $(( $(ha_heartbeat_age) / 60 )) minute(s) ago"
}

# ca ha run — what ca-ha.timer runs, every 2 minutes
ha_run() {
  cli_begin "ha run" "The timer's job: a primary syncs, a standby checks, anything else does nothing." ""
  cli_parse "$@"
  [[ -f "$CA_CONF" ]] && core_load_config
  case "$(ha_role)" in
    primary) ha_push ;;
    standby) ha_watch ;;
    *) return 0 ;;
  esac
}

# ── promote (standby) ───────────────────────────────────────────────────────

ha_promote() {
  local FORCE
  cli_begin "ha promote" "Take over as primary: raise the epoch, take the role, fence the old primary at the nodes." "json yes"
  cli_opt --force bool FORCE "Promote even though the primary seems alive (two control planes at once!)"
  cli_example "sudo ca ha promote"
  cli_parse "$@"
  registry_require
  core_load_config
  [[ "$(ha_role)" == standby || "$FORCE" == true ]] || die "$EX_PRECOND" "This control plane is a $(ha_role), not a standby"

  local age mins
  age="$(ha_heartbeat_age)"; mins=$((age / 60))
  if (( mins < $(ha_stale_minutes) )) && [[ "$FORCE" != true ]]; then
    die "$EX_PRECOND" "The primary was heard from $mins minute(s) ago — it seems to be alive. Two control planes at once is only safe for the nodes (they will refuse the old one), not for the registries. If you are sure: ca ha promote --force"
  fi
  say ""
  say "  Promoting this standby to primary."
  say "  Epoch:        $(ha_registry_epoch) → $(( $(ha_registry_epoch) + 1 )) (the nodes will refuse the old primary from then on)"
  say "  Last heard:   $mins minute(s) ago"
  say "  Afterwards:   re-adopt the old primary as the new standby: ca ha standby add --host <it> --force"
  say ""
  confirm "Promote?" || { say "Aborted."; return 0; }
  CA_HA_BYPASS=1 ha_takeover false "$FORCE"
  [[ "$CA_JSON" == true ]] && json_out '{ok: true, role: "primary", epoch: $e}' --argjson e "$(ha_registry_epoch)"
  return 0
}

# ── recv (the standby's forced command) ─────────────────────────────────────

ha_recv() {
  # nothing but protocol lines may reach stdout: this is what the primary parses
  [[ -f "$CA_CONF" ]] && core_load_config 2>/dev/null
  ha_serve "$@"
}

# ── adopt (standby, root; called by the primary over the bootstrap login) ───

ha_adopt() {
  local PUBKEY PADDR PPORT FORCE
  cli_begin "ha adopt" "(internal) Become a standby: seal the passphrase, install the primary's forced-command key." ""
  cli_opt --pubkey       str  PUBKEY "The primary's HA public key"
  cli_opt --primary-addr host PADDR  "The primary's address"
  cli_opt --primary-port port PPORT  "The primary's ssh port" 22
  cli_opt --force        bool FORCE  "Overwrite an existing CA (backed up first)"
  cli_parse "$@"
  [[ "$PUBKEY" =~ ^ssh-ed25519\ [A-Za-z0-9+/=]+(\ [A-Za-z0-9._@:-]+)?$ ]] || die "$EX_USAGE" "--pubkey must be an ssh-ed25519 public key"
  valid_host "$PADDR" || die "$EX_USAGE" "--primary-addr is not an address"
  local pass
  IFS= read -r pass || true
  [[ -n "$pass" ]] || die "$EX_USAGE" "The CA passphrase must arrive on stdin"

  local initialised=false
  { [[ -f "$CA_CONF" ]] && grep -q '^CA_CERT=' "$CA_CONF"; } && initialised=true
  [[ "$(ha_role)" == standby ]] && initialised=false           # re-adopting a standby is fine
  if [[ "$initialised" == true && "$FORCE" != true ]]; then
    die "$EX_PRECOND" "This host already holds a CA ($CA_CONF). Adopting it would overwrite that — run the enrollment again with --force to back it up first"
  fi
  local ts
  ts="$(date -u +%Y%m%dT%H%M%SZ)"
  if [[ "$initialised" == true ]]; then
    cp -a "$CA_DATA_DIR" "$CA_DATA_DIR.pre-adopt-$ts"
    cp -a "$CA_CONFIG_DIR" "$CA_CONFIG_DIR.pre-adopt-$ts"
    warn "The existing CA was copied to $CA_DATA_DIR.pre-adopt-$ts and $CA_CONFIG_DIR.pre-adopt-$ts"
  fi

  mkdir -p "$CA_CONFIG_DIR" "$CA_DATA_DIR" "$CA_RUN_DIR" "$CA_HA_DIR"
  chmod 700 "$CA_DATA_DIR"
  ha_clear_role
  ha_set_role standby "$(jq -nc --arg h "$PADDR" --argjson p "$PPORT" '{primary_host: $h, primary_port: $p}')"

  # how THIS host keeps the passphrase (never replicated)
  local store=file
  if [[ "$CA_LAYOUT" == fhs && -d /run/systemd/system ]]; then
    if command -v systemd-creds >/dev/null 2>&1; then store="systemd-creds"; fi
  fi
  {
    printf '# ca.local.conf — written by ca ha adopt %s; host-specific, never replicated\n' "$ts"
    if [[ "$store" == systemd-creds ]]; then
      mkdir -p "$(dirname "$CA_CREDSTORE")"; chmod 700 "$(dirname "$CA_CREDSTORE")"
      printf '%s\n' "$pass" | systemd-creds encrypt --name=ca-pass - "$CA_CREDSTORE" 2>/dev/null || die "systemd-creds encrypt failed"
      chmod 600 "$CA_CREDSTORE"
      # shellcheck source=commands/init.sh
      source "$CA_CODE_DIR/commands/init.sh"
      _init_credential_dropin
      printf 'CA_PASS_STORE="systemd-creds"\n'
    else
      mkdir -p "$CA_DATA_DIR/secrets"; chmod 700 "$CA_DATA_DIR/secrets"
      ( umask 077; printf '%s\n' "$pass" > "$CA_DATA_DIR/secrets/ca-pass" )
      _ha_own "$CA_DATA_DIR/secrets" "$CA_DATA_DIR/secrets/ca-pass"
      printf 'CA_PASS_STORE="file"\nCA_PASS_FILE="%s"\n' "$CA_DATA_DIR/secrets/ca-pass"
    fi
  } > "$CA_LOCAL_CONF.tmp"
  pass=""
  mv -f "$CA_LOCAL_CONF.tmp" "$CA_LOCAL_CONF"
  chmod 640 "$CA_LOCAL_CONF"
  [[ $EUID -eq 0 && "$CA_LAYOUT" == fhs ]] && chown "root:$CA_USER" "$CA_CONFIG_DIR" "$CA_LOCAL_CONF" 2>/dev/null
  _ha_own_tree "$CA_DATA_DIR"

  # the primary's key: it may run `ca ha recv` here and nothing else
  local bin=/usr/bin/ca
  [[ -x "$bin" ]] || bin="$CA_CODE_DIR/ca"
  mkdir -p "$(dirname "$CA_HA_AUTHKEYS")"; chmod 700 "$(dirname "$CA_HA_AUTHKEYS")" 2>/dev/null || true
  touch "$CA_HA_AUTHKEYS"; chmod 600 "$CA_HA_AUTHKEYS"
  _ha_remove_authkey
  printf 'command="%s ha recv",restrict %s ca-ha-primary\n' "$bin" "${PUBKEY%% ca-ha*}" >> "$CA_HA_AUTHKEYS"

  if [[ "$CA_LAYOUT" == fhs && -d /run/systemd/system ]] && command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload >/dev/null 2>&1 || true
    systemctl enable --now ca-ha.timer ca-renew.timer >/dev/null 2>&1 || warn "Could not enable ca-ha.timer / ca-renew.timer"
  fi
  echo "ADOPTED|$CA_VERSION|passphrase in $store"
}
