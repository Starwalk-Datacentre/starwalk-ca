#!/bin/bash
# commands/migrate.sh
#   ca migrate --layout    move a v0.1/0.2 install (/opt/ca, /root/.step,
#                          /etc/cron.d/ca-renewal) into the FHS layout run by the 'ca' user
#   ca migrate --registry  upgrade the registry to schema 2 now (any command does it
#                          on first use; this one shows the diff with --dry-run)
#
# Nothing is deleted: the old tree is renamed to /opt/ca.migrated-<time> (with
# the cron file inside it) and /root/.step is copied, not moved. Every step is
# reversible until you delete that directory; the rollback commands are printed.

cmd_migrate() {
  local LAYOUT REG
  cli_begin "migrate" "Move a v0.1/0.2 install into the FHS layout (--layout), or upgrade the registry schema (--registry)." "json dry-run yes"
  cli_opt --layout   bool LAYOUT "Move $CA_LEGACY_DIR into /etc/ca + /var/lib/ca and switch cron to ca-renew.timer"
  cli_opt --registry bool REG    "Upgrade the registry to schema 2 (backup kept)"
  cli_example "sudo ca migrate --layout --dry-run"
  cli_example "sudo ca migrate --layout --yes"
  cli_example "sudo ca migrate --registry --dry-run"
  cli_parse "$@"
  [[ "$LAYOUT" == true && "$REG" == true ]] && _cli_usage_error "Give --layout or --registry, not both"
  [[ "$REG" == true ]] && { _migrate_registry; return; }
  [[ "$LAYOUT" == true ]] || _cli_usage_error "Nothing to do: pass --layout or --registry"

  local LEG="$CA_LEGACY_DIR" ETC="$CA_ETC_DIR" STATE="$CA_STATE_DIR"
  local CRON=/etc/cron.d/ca-renewal
  # Resolved for the *target* layout: in legacy mode CA_CREDSTORE points into
  # /opt/ca, the tree that gets renamed away below.
  CA_CREDSTORE="$ETC/credstore/ca-pass.cred"
  [[ -f "$LEG/config/ca.conf" ]] || die "$EX_PRECOND" "No v0.1/0.2 install found in $LEG"
  [[ -f "$ETC/ca.conf" ]] && die "$EX_PRECOND" "$ETC/ca.conf already exists — this host already uses the new layout"
  id "$CA_USER" >/dev/null 2>&1 || die "$EX_PRECOND" "System user '$CA_USER' missing — run install.sh from the new release first"
  require_cmd jq openssl flock

  # Read the legacy config with the safe parser
  core_load_config "$LEG/config/ca.conf"
  local old_cert="$CA_CERT" old_chain="$CA_CHAIN" old_key="$CA_KEY_ENC" old_pass="${CA_PASS_FILE:-}"
  for f in "$old_cert" "$old_key" "$old_pass" "$LEG/config/nodes.json"; do
    [[ -f "$f" ]] || die "$EX_PRECOND" "Expected file missing: ${f:-CA_PASS_FILE (unset)}"
  done
  local step_src=""
  [[ "$old_cert" == */certs/root_ca.crt ]] && step_src="${old_cert%/certs/root_ca.crt}"

  local systemd=false store=file
  [[ -d /run/systemd/system ]] && command -v systemctl >/dev/null 2>&1 && systemd=true
  [[ "$systemd" == true ]] && command -v systemd-creds >/dev/null 2>&1 && store="systemd-creds"

  local ts; ts="$(date -u +%Y%m%dT%H%M%SZ)"
  local moved="$LEG.migrated-$ts"
  local n_nodes n_routes
  n_nodes="$(jq '.nodes | length' "$LEG/config/nodes.json")"
  n_routes="$(jq '.routes // [] | length' "$LEG/config/nodes.json")"

  say ""
  say "  Migration plan ($LEG → FHS):"
  say "    registry      $LEG/config/nodes.json ($n_nodes nodes, $n_routes routes) → $STATE/registry.json"
  say "    node keys     $LEG/keys/*_ed25519 → $STATE/keys/  (registry paths rewritten)"
  say "    host keys     $LEG/config/known_hosts → $STATE/known_hosts"
  [[ -n "$step_src" ]] && say "    step PKI      $step_src → $STATE/pki  (copied; original left in place)"
  say "    CA key        $old_key → $STATE/keys/root_ca_key.enc"
  say "    passphrase    $old_pass → $([[ $store == systemd-creds ]] && echo "sealed with systemd-creds ($CA_CREDSTORE)" || echo "$STATE/secrets/ca-pass")"
  say "    config        $ETC/ca.conf (paths rewritten)"
  say "    scheduling    $CRON → ca-renew.timer$([[ $systemd != true ]] && echo " (no systemd: timer not enabled)")"
  say "    old tree      $LEG → $moved  (kept for rollback)"
  say ""

  if [[ "$CA_DRY_RUN" == true ]]; then
    say "[dry-run] nothing changed"
    [[ "$CA_JSON" == true ]] && json_out '{dry_run: true, nodes: $n, routes: $r, passphrase_store: $s, step_pki: $p}' \
      --argjson n "$n_nodes" --argjson r "$n_routes" --arg s "$store" --arg p "$step_src"
    return 0
  fi
  confirm "Migrate now?" || { say "Aborted."; return 0; }

  # No renewal may run while we copy: take the legacy locks (cron uses them)
  exec {_MIG_RENEW_FD}>"$LEG/config/.renew.lock"
  flock -w 120 "$_MIG_RENEW_FD" || die "$EX_PRECOND" "A renewal is still running — try again in a minute"
  exec {_MIG_REG_FD}>"$LEG/config/.registry.lock"
  flock -w 30 "$_MIG_REG_FD" || die "$EX_PRECOND" "The registry is locked by another ca process"

  _MIG_STAGED=()
  trap '_migrate_on_exit' EXIT

  # ── Copy state ──
  install -d -m 750 -o root -g "$CA_USER" "$ETC"
  install -d -m 700 "$STATE" "$STATE/keys" "$STATE/issued" "$STATE/secrets"
  _MIG_STAGED+=("$STATE" "$ETC/ca.conf")

  local key_name f
  for f in "$LEG"/keys/*; do
    [[ -f "$f" ]] || continue
    cp -p "$f" "$STATE/keys/"
  done
  [[ -f "$LEG/config/known_hosts" ]] && cp -p "$LEG/config/known_hosts" "$STATE/known_hosts"
  touch "$STATE/known_hosts"

  jq --arg old "$LEG/keys/" --arg new "$STATE/keys/" \
    '.nodes |= map(if (.key // "" | startswith($old)) then .key = ($new + (.key | ltrimstr($old))) else . end)
     | .routes = (.routes // [])' \
    "$LEG/config/nodes.json" > "$STATE/registry.json"
  chmod 600 "$STATE/registry.json"
  [[ -f "$LEG/config/state.json" ]] && cp -p "$LEG/config/state.json" "$STATE/state.json"
  ok "Registry and node keys copied"

  local new_cert new_chain
  if [[ -n "$step_src" ]]; then
    rm -rf "$STATE/pki"
    cp -a "$step_src" "$STATE/pki"
    # step's own config files carry absolute paths; point them at the copy
    { grep -rlF "$step_src" "$STATE/pki/config" 2>/dev/null || true; } | while IFS= read -r f; do
      sed -i "s|$step_src|$STATE/pki|g" "$f"
    done
    new_cert="$STATE/pki/certs/root_ca.crt"
    ok "step PKI copied to $STATE/pki"
  else
    install -d -m 700 "$STATE/pki/certs"
    cp -p "$old_cert" "$STATE/pki/certs/root_ca.crt"
    new_cert="$STATE/pki/certs/root_ca.crt"
  fi
  if [[ -z "$old_chain" || "$old_chain" == "$old_cert" ]]; then
    new_chain="$new_cert"
  else
    cp -p "$old_chain" "$STATE/pki/certs/ca_chain.crt"
    new_chain="$STATE/pki/certs/ca_chain.crt"
  fi
  key_name="$(basename "$old_key")"
  [[ -f "$STATE/keys/$key_name" ]] || cp -p "$old_key" "$STATE/keys/$key_name"

  # ── Passphrase ──
  local pass_line=""
  if [[ "$store" == systemd-creds ]]; then
    install -d -m 700 "$(dirname "$CA_CREDSTORE")"
    systemd-creds encrypt --name=ca-pass "$old_pass" "$CA_CREDSTORE" 2>/dev/null || die "systemd-creds encrypt failed"
    chmod 600 "$CA_CREDSTORE"
    _MIG_STAGED+=("$CA_CREDSTORE")
  else
    install -m 600 "$old_pass" "$STATE/secrets/ca-pass"
    pass_line="CA_PASS_FILE=\"$STATE/secrets/ca-pass\""
  fi

  # The copied key must still open with the stored passphrase
  openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -d -in "$STATE/keys/$key_name" -pass "file:$old_pass" >/dev/null 2>&1 \
    || die "The CA key in $STATE does not decrypt with the existing passphrase — nothing switched"

  # ── Config ──
  {
    printf '# ca.conf — migrated from %s by ca %s on %s\n' "$LEG" "$CA_VERSION" "$(now_utc)"
    [[ -n "${CA_NAME:-}" ]]        && printf 'CA_NAME="%s"\n' "$CA_NAME"
    [[ -n "${CA_DNS:-}" ]]         && printf 'CA_DNS="%s"\n' "$CA_DNS"
    [[ -n "${CA_PROVISIONER:-}" ]] && printf 'CA_PROVISIONER="%s"\n' "$CA_PROVISIONER"
    printf 'CA_CERT="%s"\nCA_CHAIN="%s"\nCA_KEY_ENC="%s"\n' "$new_cert" "$new_chain" "$STATE/keys/$key_name"
    printf 'CA_PASS_STORE="%s"\n' "$store"
    [[ -n "$pass_line" ]] && printf '%s\n' "$pass_line"
    printf 'LOCAL_CERT_DIR="%s"\nREMOTE_CERT_DIR="%s"\n' "$STATE/issued" "${REMOTE_CERT_DIR:-/etc/certs}"
  } > "$ETC/ca.conf"

  # Ownership and systemd wiring (helpers shared with ca init)
  # shellcheck source=init.sh
  source "$CA_CODE_DIR/commands/init.sh"
  # Point the shared helpers at the new tree (read by _init_* below)
  # shellcheck disable=SC2034
  CA_LAYOUT=fhs CA_CONFIG_DIR="$ETC" CA_CONF="$ETC/ca.conf" CA_DATA_DIR="$STATE" CA_RUN_DIR=/run/ca
  mkdir -p "$CA_RUN_DIR"
  _init_fix_ownership
  [[ "$store" == systemd-creds ]] && _init_credential_dropin
  jq -e '.nodes | type == "array"' "$STATE/registry.json" >/dev/null || die "Migrated registry is not valid"
  ok "Config written: $ETC/ca.conf"

  # ── Switch over ──
  _MIG_STAGED=()       # past this point, keep the new tree even if something below fails
  if [[ -f "$CRON" ]]; then
    cp -p "$CRON" "$LEG/config/cron.d-ca-renewal.bak"
    rm -f "$CRON"
    ok "Removed $CRON (copy kept in the migrated tree)"
  fi
  mv "$LEG" "$moved"
  ok "Old tree kept at $moved"
  if [[ "$systemd" == true ]]; then
    systemctl daemon-reload
    systemctl enable --now ca-renew.timer >/dev/null 2>&1 && ok "ca-renew.timer enabled" \
      || warn "Could not enable ca-renew.timer — run install.sh from this release, then: systemctl enable --now ca-renew.timer"
  fi

  if [[ "$CA_JSON" == true ]]; then
    json_out '{ok: true, migrated_from: $f, kept_at: $k, passphrase_store: $s}' --arg f "$LEG" --arg k "$moved" --arg s "$store"
    return 0
  fi
  cat <<SUMMARY

════════════════════════════════════════════════════════
  Migrated to the FHS layout.

  Check it:      sudo ca list && sudo ca renew --all --dry-run
  First renew:   sudo systemctl start ca-renew.service && journalctl -u ca-renew -n 30
  Old files:     $moved  (delete once you are happy)

  To roll back:
    sudo systemctl disable --now ca-renew.timer
    sudo mv $ETC $ETC.rolled-back-$ts && sudo mv $STATE $STATE.rolled-back-$ts
    sudo mv $moved $LEG
    sudo cp $LEG/config/cron.d-ca-renewal.bak $CRON
════════════════════════════════════════════════════════
SUMMARY
}

# Failure before the switch: remove what we created so the legacy install is
# exactly as it was (it was never modified).
_migrate_on_exit() {
  local rc=$? p
  (( rc == 0 )) && return
  (( ${#_MIG_STAGED[@]} )) || return
  for p in "${_MIG_STAGED[@]}"; do rm -rf "$p"; done
  err "Migration failed — partial copies removed; $CA_LEGACY_DIR is untouched"
}

_migrate_registry() {
  [[ -f "$REGISTRY" ]] || die "$EX_PRECOND" "Registry not found: $REGISTRY"
  local schema
  schema="$(jq -r '.schema // 1' "$REGISTRY")"
  if [[ "$schema" == "$REGISTRY_SCHEMA" ]]; then
    [[ "$CA_JSON" == true ]] && { json_out '{ok: true, schema: $s, changed: false}' --argjson s "$schema"; return 0; }
    ok "Registry is already schema $schema — nothing to do"
    return 0
  fi
  [[ "$schema" == 1 ]] || die "$EX_PRECOND" "Registry schema $schema is not one this ca can migrate"
  if [[ "$CA_DRY_RUN" == true ]]; then
    local tpls
    tpls="$(tpl_names services | jq -Rsc 'split("\n") | map(select(. != ""))')"
    say "[dry-run] registry schema 1 → 2:"
    diff -u --label "registry (schema 1)" --label "registry (schema 2)" \
      <(jq -S . "$REGISTRY") <(jq -S --argjson tpls "$tpls" "$REGISTRY_V1_TO_V2" "$REGISTRY") | sed 's/^/    /' >&2 || true
    [[ "$CA_JSON" == true ]] && json_out '{dry_run: true, from: 1, to: 2}'
    return 0
  fi
  registry_upgrade_v1
  [[ "$CA_JSON" == true ]] && json_out '{ok: true, from: 1, schema: 2, changed: true}'
  return 0
}
