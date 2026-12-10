#!/bin/bash
# commands/restore.sh — ca restore: rebuild a CA from a `ca backup` archive
#
# Refuses to replace an existing CA unless --force (which moves it aside to
# *.pre-restore-<time>, never deletes it). The CA passphrase is re-sealed for
# this host: systemd-creds when available, else a 0600 file.

cmd_restore() {
  local INPUT PASS_FILE FORCE VERIFY_ONLY NO_TIMER
  cli_begin "restore" "Restore a CA from an encrypted 'ca backup' archive (run as root)." "json yes"
  cli_opt --input           str! INPUT       "Archive to read ('-' for stdin)"
  cli_opt --passphrase-file str  PASS_FILE   "File with the backup passphrase (otherwise prompted)"
  cli_opt --verify-only     bool VERIFY_ONLY "Decrypt and check the archive; change nothing"
  cli_opt --force           bool FORCE       "Replace an existing CA (moved aside, not deleted)"
  cli_opt --no-timer        bool NO_TIMER    "Do not enable ca-renew.timer"
  cli_example "sudo ca restore --input /root/ca-20261115.cabackup --verify-only"
  cli_example "sudo ca restore --input /root/ca-20261115.cabackup"
  cli_parse "$@"

  [[ "$CA_LAYOUT" == legacy ]] && die "$EX_PRECOND" "A v0.1/0.2 install is present in $CA_LEGACY_DIR — migrate or remove it first"
  require_cmd tar openssl jq
  [[ "$INPUT" == - || -r "$INPUT" ]] || die "$EX_USAGE" "Cannot read $INPUT"
  # shellcheck source=backup.sh
  source "$CA_CODE_DIR/commands/backup.sh"

  local bpass stage in="$INPUT"
  [[ "$in" == - ]] && in=/dev/stdin
  bpass="$(_backup_passphrase "$PASS_FILE")" || exit $?
  stage="$(mktemp -d)"; chmod 700 "$stage"
  _RESTORE_STAGE="$stage"
  trap 'rm -rf "$_RESTORE_STAGE"' EXIT

  openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 -pass fd:3 -in "$in" 3<<< "$bpass" 2>/dev/null \
    | tar -C "$stage" -xzf - 2>/dev/null \
    || die "Cannot decrypt the archive — wrong passphrase or not a ca backup"
  unset bpass
  [[ -f "$stage/meta.json" && -f "$stage/SHA256SUMS" ]] || die "Not a ca backup (meta.json missing)"
  (cd "$stage" && sha256sum -c --quiet SHA256SUMS) || die "Backup contents fail their checksums — refusing to restore"
  local fmt layout created ca_name from_version
  IFS=$'\t' read -r fmt layout created ca_name from_version < <(jq -r '[.format, .layout, .created, .ca_name, .ca_version] | @tsv' "$stage/meta.json")
  [[ "$fmt" == "$CA_BACKUP_FORMAT" ]] || die "Unsupported backup format $fmt (this ca understands $CA_BACKUP_FORMAT)"
  [[ "$layout" == "$CA_LAYOUT" ]] || die "Backup is from a '$layout' layout; this host uses '$CA_LAYOUT'"

  # The key in the archive must open with the passphrase in the archive
  local key_rel; key_rel="$(sed -n 's/^CA_KEY_ENC="\(.*\)"$/\1/p' "$stage/etc/ca.conf")"
  key_rel="${key_rel#"$CA_DATA_DIR"/}"
  [[ -f "$stage/state/$key_rel" ]] || die "Backup has no CA key at $key_rel"
  openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -d -in "$stage/state/$key_rel" -pass "file:$stage/secrets/ca-pass" >/dev/null 2>&1 \
    || die "The CA key in the backup does not open with its passphrase — archive is damaged"
  local n_nodes; n_nodes="$(jq '.nodes | length' "$stage/state/${REGISTRY#"$CA_DATA_DIR"/}" 2>/dev/null || echo "?")"

  say ""
  say "  Backup:   ${ca_name:-unnamed CA} · ca $from_version · created $created"
  say "  Contents: CA key ok, $n_nodes nodes"
  if [[ "$VERIFY_ONLY" == true ]]; then
    ok "Archive verified — nothing changed"
    [[ "$CA_JSON" == true ]] && json_out '{ok: true, verified: true, ca_name: $n, created: $c, nodes: $k}' \
      --arg n "$ca_name" --arg c "$created" --arg k "$n_nodes"
    return 0
  fi

  local ts; ts="$(date -u +%Y%m%dT%H%M%SZ)"
  if [[ -f "$CA_CONF" ]] && grep -q '^CA_CERT=' "$CA_CONF"; then
    [[ "$FORCE" == true ]] || die "$EX_PRECOND" "A CA already exists here. Use --force to move it aside and restore over it."
    confirm "Move the existing CA aside (*.pre-restore-$ts) and restore?" || { say "Aborted."; return 0; }
    command -v systemctl >/dev/null 2>&1 && systemctl stop ca-renew.timer 2>/dev/null || true
    mv "$CA_DATA_DIR" "$CA_DATA_DIR.pre-restore-$ts"
    [[ "$CA_CONFIG_DIR" != "$CA_DATA_DIR"* ]] && cp -a "$CA_CONFIG_DIR" "$CA_CONFIG_DIR.pre-restore-$ts"
    warn "Existing CA moved to $CA_DATA_DIR.pre-restore-$ts"
  else
    confirm "Restore '${ca_name:-CA}' onto this host?" || { say "Aborted."; return 0; }
  fi

  mkdir -p "$CA_DATA_DIR" "$CA_CONFIG_DIR"
  (cd "$stage/state" && tar -cf - .) | (cd "$CA_DATA_DIR" && tar -xpf -)
  mkdir -p "$CA_DATA_DIR/issued" "$CA_DATA_DIR/secrets" "$CA_RUN_DIR"

  # Re-seal the passphrase for this host and point ca.conf at it
  local store=file systemd=false
  [[ -d /run/systemd/system ]] && command -v systemctl >/dev/null 2>&1 && systemd=true
  [[ "$CA_LAYOUT" == fhs && "$systemd" == true ]] && command -v systemd-creds >/dev/null 2>&1 && store="systemd-creds"
  sed -e '/^CA_PASS_FILE=/d' -e '/^CA_PASS_STORE=/d' "$stage/etc/ca.conf" > "$CA_CONF.tmp"
  if [[ "$store" == systemd-creds ]]; then
    install -d -m 700 "$(dirname "$CA_CREDSTORE")"
    systemd-creds encrypt --name=ca-pass "$stage/secrets/ca-pass" "$CA_CREDSTORE" 2>/dev/null || die "systemd-creds encrypt failed"
    chmod 600 "$CA_CREDSTORE"
    printf 'CA_PASS_STORE="systemd-creds"\n' >> "$CA_CONF.tmp"
  else
    install -m 600 "$stage/secrets/ca-pass" "$CA_DATA_DIR/secrets/ca-pass"
    printf 'CA_PASS_STORE="file"\nCA_PASS_FILE="%s"\n' "$CA_DATA_DIR/secrets/ca-pass" >> "$CA_CONF.tmp"
  fi
  mv -f "$CA_CONF.tmp" "$CA_CONF"

  # shellcheck source=init.sh
  source "$CA_CODE_DIR/commands/init.sh"
  _init_fix_ownership
  if [[ "$store" == systemd-creds ]]; then _init_credential_dropin; fi
  if [[ "$NO_TIMER" != true && "$systemd" == true && "$CA_LAYOUT" == fhs ]]; then
    systemctl daemon-reload
    systemctl enable --now ca-renew.timer >/dev/null 2>&1 || warn "Could not enable ca-renew.timer"
  fi

  ok "Restored '${ca_name:-CA}' (passphrase: $store)"
  say "    Check it:  sudo ca list && sudo ca renew --all --dry-run"
  [[ "$CA_JSON" == true ]] && json_out '{ok: true, restored: true, ca_name: $n, passphrase_store: $s}' --arg n "$ca_name" --arg s "$store"
  return 0
}
