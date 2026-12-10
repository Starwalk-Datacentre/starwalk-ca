#!/bin/bash
# commands/backup.sh — ca backup: one encrypted, portable archive of the CA
#
# Contents: ca.conf, registry, node SSH keys, pinned host keys, the step PKI,
# the encrypted root key — and the CA passphrase itself. A systemd-creds
# credential is bound to this host (and its TPM), so it is unsealed into the
# archive and re-sealed by `ca restore` on the target. The archive is
# encrypted (AES-256, PBKDF2 600k) with a separate backup passphrase.
#
# Issued leaf certs are not included: the next renewal re-issues them.

CA_BACKUP_FORMAT=1

cmd_backup() {
  local OUTPUT PASS_FILE
  cli_begin "backup" "Write an encrypted, portable backup of the whole CA (run as root)." "json"
  cli_opt --output          str! OUTPUT    "Archive to write ('-' for stdout)"
  cli_opt --passphrase-file str  PASS_FILE "File with the backup passphrase (otherwise prompted twice)"
  cli_example "sudo ca backup --output /root/ca-$(date -u +%Y%m%d).cabackup"
  cli_example "sudo ca backup --output - --passphrase-file /root/backup.pass | ssh vault 'cat > ca.cabackup'"
  cli_parse "$@"

  [[ "$CA_LAYOUT" == legacy ]] && die "$EX_PRECOND" "Move the v0.1/0.2 install first: sudo ca migrate --layout"
  [[ -f "$CA_CONF" ]] || die "$EX_PRECOND" "No CA here ($CA_CONF missing)"
  [[ "$OUTPUT" == - && -t 1 ]] && die "$EX_USAGE" "Refusing to write a binary archive to a terminal"
  [[ "$OUTPUT" != - && -e "$OUTPUT" ]] && die "$EX_USAGE" "$OUTPUT exists — refusing to overwrite"
  require_cmd tar openssl jq
  core_load_config

  local bpass
  # errexit is off while an audited command runs, and a die inside $( ) only leaves the
  # subshell: without "|| exit" the backup would be written with an empty passphrase
  bpass="$(_backup_passphrase "$PASS_FILE" confirm)" || exit $?

  # CA passphrase in usable form
  local capass
  if [[ "${CA_PASS_STORE:-}" == systemd-creds ]]; then
    capass="$(systemd-creds decrypt --name=ca-pass "$CA_CREDSTORE" - 2>/dev/null)" || die "Cannot unseal $CA_CREDSTORE"
  else
    capass="$(read_secret "${CA_PASS_FILE:-}")" || die "Cannot read the CA passphrase (CA_PASS_FILE)"
  fi

  local stage
  stage="$(mktemp -d)"; chmod 700 "$stage"
  _BACKUP_STAGE="$stage"
  trap 'rm -rf "$_BACKUP_STAGE"' EXIT
  mkdir -p "$stage/etc" "$stage/state" "$stage/secrets"
  cp -p "$CA_CONF" "$stage/etc/ca.conf"
  (cd "$CA_DATA_DIR" && tar --exclude=./issued --exclude=./secrets --exclude=./backups --exclude=./run --exclude=./config/ca.conf -cf - .) \
    | (cd "$stage/state" && tar -xpf -)
  printf '%s\n' "$capass" > "$stage/secrets/ca-pass"; chmod 600 "$stage/secrets/ca-pass"
  unset capass
  jq -n --argjson f "$CA_BACKUP_FORMAT" --arg v "$CA_VERSION" --arg t "$(now_utc)" --arg h "$(uname -n)" \
        --arg l "$CA_LAYOUT" --arg n "${CA_NAME:-}" \
        '{format: $f, ca_version: $v, created: $t, host: $h, layout: $l, ca_name: $n}' > "$stage/meta.json"
  (cd "$stage" && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum) > "$stage/SHA256SUMS"

  local out="$OUTPUT"
  [[ "$out" == - ]] && out=/dev/stdout
  [[ "$CA_JSON" == true && "$OUTPUT" == - ]] && die "$EX_USAGE" "--json cannot be combined with --output -"
  # stdin carries the archive; the passphrase travels on fd 3
  (umask 077; tar -C "$stage" -czf - . | openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -salt -pass fd:3 -out "$out" 3<<< "$bpass") \
    || die "Writing the backup failed"
  unset bpass

  local size=""
  [[ "$OUTPUT" != - ]] && size="$(du -h "$OUTPUT" | cut -f1)"
  if [[ "$CA_JSON" == true ]]; then
    json_out '{ok: true, output: $o, format: $f, ca_version: $v}' --arg o "$OUTPUT" --argjson f "$CA_BACKUP_FORMAT" --arg v "$CA_VERSION"
    return 0
  fi
  [[ "$OUTPUT" == - ]] && return 0
  ok "Backup written: $OUTPUT ($size, encrypted)"
  say "    It contains the CA passphrase: store it like the passphrase itself."
  say "    Test it now:  sudo ca restore --input $OUTPUT --verify-only"
}

# _backup_passphrase <file> [confirm]
_backup_passphrase() {
  local file="$1" mode="${2:-}" p p2
  if [[ -n "$file" ]]; then
    p="$(read_secret "$file")" || die "$EX_USAGE" "Cannot read --passphrase-file $file"
  elif [[ -t 0 ]]; then
    read -rsp "  Backup passphrase: " p; echo "" >&2
    if [[ "$mode" == confirm ]]; then
      read -rsp "  Confirm backup passphrase: " p2; echo "" >&2
      [[ "$p" == "$p2" ]] || die "$EX_USAGE" "Passphrases do not match"
    fi
  else
    die "$EX_USAGE" "No terminal: give --passphrase-file"
  fi
  [[ "$mode" == confirm ]] && (( ${#p} < 12 )) && die "$EX_USAGE" "Backup passphrase must be at least 12 characters"
  printf '%s' "$p"
}
