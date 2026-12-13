#!/bin/bash
# commands/init.sh — ca init: create the certificate authority (run once, as root)
#
# install.sh only puts software on the machine; this creates the PKI:
#   1. step ca init into $CA_DATA_DIR/pki (root + intermediate, passphrase-encrypted)
#   2. the root key re-encrypted into keys/root_ca_key.enc, plaintext shredded
#      (certs are signed by the intermediate; 'ca pki root export' takes the root key offline)
#   3. the passphrase sealed with systemd-creds (or a 0600 file as fallback)
#   4. /etc/ca/ca.conf, an empty registry, ownership for the 'ca' user
#   5. ca-renew.timer enabled (every 15 minutes; renews only what is due)

cmd_init() {
  local NAME DNS PROVISIONER PASS_FILE PASS_STORE KEEP_ROOT NO_TIMER RENEW_AT ANSWERS
  cli_begin "init" "Create the certificate authority (once, as root). Unattended with flags or --answers, interactive otherwise." "json yes"
  cli_opt --name             str   NAME        "CA / datacenter name shown in every certificate (required, here or in --answers)"
  cli_opt --answers          str   ANSWERS     "File with the answers: 'key = value' lines named like the flags (flags win)"
  cli_opt --dns              host  DNS         "CA hostname (default: ca.<host domain> or ca.internal)"
  cli_opt --provisioner      str   PROVISIONER "Admin contact e-mail (default: admin@<dns>)"
  cli_opt --passphrase-file  str   PASS_FILE   "File with the CA key passphrase (otherwise prompted twice)"
  cli_opt --passphrase-store str   PASS_STORE  "auto | systemd-creds | file" auto
  cli_opt --renew-at         str   RENEW_AT    "(deprecated, ignored) the timer runs every 15 minutes and renews what is due"
  cli_opt --keep-plaintext-root bool KEEP_ROOT "Keep step's plaintext root key (not recommended)"
  cli_opt --no-timer         bool  NO_TIMER    "Do not enable ca-renew.timer"
  cli_example "sudo ca init --name 'Starwalk Datacentre'"
  cli_example "sudo ca init --name 'Lab CA' --dns ca.lab.internal --passphrase-file /root/ca.pass --yes"
  cli_example "sudo ca init --answers /root/ca-init.conf --yes"
  cli_parse "$@"
  [[ -z "$ANSWERS" ]] || _init_answers "$ANSWERS"
  [[ -n "$NAME" ]] || _cli_usage_error "--name is required (or 'name = ...' in --answers)"

  [[ "$PASS_STORE" =~ ^(auto|systemd-creds|file)$ ]] || die "$EX_USAGE" "--passphrase-store must be auto, systemd-creds or file"
  [[ -z "$RENEW_AT" ]] || warn "--renew-at is ignored: ca-renew.timer now runs every 15 minutes and renews only certs inside their renewal window"
  [[ "$NAME" == *[\"\$\`\\]* ]] && die "$EX_USAGE" "--name may not contain quotes, \$, backticks or backslashes"

  [[ "$CA_LAYOUT" == legacy ]] && die "$EX_PRECOND" "A v0.1/0.2 CA exists in $CA_LEGACY_DIR — move it with: sudo ca migrate --layout"
  if [[ -f "$CA_CONF" ]] && grep -q '^CA_CERT=' "$CA_CONF"; then
    die "$EX_PRECOND" "A CA is already initialised ($CA_CONF). Refusing to overwrite it."
  fi
  [[ -d "$CA_DATA_DIR/pki" && -n "$(ls -A "$CA_DATA_DIR/pki" 2>/dev/null)" ]] \
    && die "$EX_PRECOND" "$CA_DATA_DIR/pki is not empty — refusing to overwrite an existing PKI"
  require_cmd step openssl jq

  local systemd=false
  [[ -d /run/systemd/system ]] && command -v systemctl >/dev/null 2>&1 && systemd=true
  if [[ "$PASS_STORE" == auto ]]; then
    if [[ "$CA_LAYOUT" == fhs && "$systemd" == true ]] && command -v systemd-creds >/dev/null 2>&1; then
      PASS_STORE="systemd-creds"
    else
      PASS_STORE="file"
    fi
  fi
  [[ "$PASS_STORE" == systemd-creds ]] && require_cmd systemd-creds

  if [[ -z "$DNS" ]]; then
    local d; d="$(hostname -d 2>/dev/null || true)"
    DNS="ca.${d:-internal}"
  fi
  [[ -n "$PROVISIONER" ]] || PROVISIONER="admin@$DNS"
  [[ "$PROVISIONER" =~ ^[^@[:space:]\"\$\`\\]+@[^@[:space:]\"\$\`\\]+$ ]] || die "$EX_USAGE" "--provisioner must be an e-mail address"

  # ── Passphrase ──
  local pass pass2
  if [[ -n "$PASS_FILE" ]]; then
    pass="$(read_secret "$PASS_FILE")" || die "$EX_USAGE" "Cannot read --passphrase-file $PASS_FILE"
  elif [[ -t 0 ]]; then
    say ""
    say "  The passphrase encrypts the CA keys. It is the most sensitive secret in"
    say "  this system — store a copy offline (password manager, safe)."
    read -rsp "  CA key passphrase: " pass; echo ""
    read -rsp "  Confirm passphrase: " pass2; echo ""
    [[ "$pass" == "$pass2" ]] || die "$EX_USAGE" "Passphrases do not match"
  else
    die "$EX_USAGE" "No terminal: give --passphrase-file"
  fi
  (( ${#pass} >= 12 )) || die "$EX_USAGE" "Passphrase must be at least 12 characters"

  say ""
  say "  CA name:      $NAME"
  say "  DNS:          $DNS"
  say "  Provisioner:  $PROVISIONER"
  say "  State:        $CA_DATA_DIR"
  say "  Passphrase:   $PASS_STORE"
  say "  Renewal:      every 15 minutes, certs inside their renewal window$([[ "$NO_TIMER" == true || "$systemd" != true ]] && printf ' (timer not enabled)')"
  say ""
  confirm "Create this CA?" || { say "Aborted."; return 0; }

  # ── Directories ──
  local d
  for d in "$CA_CONFIG_DIR" "$CA_DATA_DIR" "$CA_DATA_DIR/pki" "$CA_KEYS_DIR" "$CA_DATA_DIR/issued" "$CA_DATA_DIR/secrets" "$CA_RUN_DIR"; do
    mkdir -p "$d"
  done
  chmod 700 "$CA_DATA_DIR" "$CA_DATA_DIR/pki" "$CA_KEYS_DIR" "$CA_DATA_DIR/secrets"

  local tmp_pass
  tmp_pass="$(mktemp "$CA_DATA_DIR/secrets/.init.XXXXXX")"
  chmod 600 "$tmp_pass"
  printf '%s\n' "$pass" > "$tmp_pass"
  _INIT_TMP_PASS="$tmp_pass"
  trap 'shred -u "$_INIT_TMP_PASS" 2>/dev/null || rm -f "$_INIT_TMP_PASS"' EXIT

  # ── 1. step PKI ──
  info "Creating PKI with step..."
  local steplog="$CA_DATA_DIR/pki/.init.log"
  if ! STEPPATH="$CA_DATA_DIR/pki" step ca init \
        --name "$NAME" --dns "$DNS" --address ":9000" \
        --provisioner "$PROVISIONER" --password-file "$tmp_pass" > "$steplog" 2>&1; then
    cat "$steplog" >&2
    die "step ca init failed"
  fi
  rm -f "$steplog"
  local root_cert="$CA_DATA_DIR/pki/certs/root_ca.crt" root_key="$CA_DATA_DIR/pki/secrets/root_ca_key"
  [[ -f "$root_cert" && -f "$root_key" ]] || die "step did not produce $root_cert / $root_key"
  ok "PKI created"

  # ── 2. root key ──
  local key_enc="$CA_KEYS_DIR/root_ca_key.enc"
  openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -in "$root_key" -out "$key_enc" -pass "file:$tmp_pass"
  chmod 600 "$key_enc"
  openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -d -in "$key_enc" -pass "file:$tmp_pass" >/dev/null 2>&1 \
    || die "Encrypted root key does not decrypt — aborting"
  if [[ "$KEEP_ROOT" == true ]]; then
    warn "Plaintext-path root key kept at $root_key (step's own passphrase encryption only)"
  else
    shred -u "$root_key" 2>/dev/null || rm -f "$root_key"
  fi
  ok "Root key encrypted: $key_enc"
  # certs are signed by the intermediate step made; the root only anchors trust
  local int_cert="$CA_DATA_DIR/pki/certs/intermediate_ca.crt" int_key="$CA_DATA_DIR/pki/secrets/intermediate_ca_key" use_int=false
  if [[ -f "$int_cert" && -f "$int_key" ]]; then
    use_int=true
  else
    warn "step did not produce an intermediate CA — certs will be signed with the root key"
  fi

  # ── 3. passphrase store ──
  local pass_file_line=""
  if [[ "$PASS_STORE" == systemd-creds ]]; then
    mkdir -p "$(dirname "$CA_CREDSTORE")"; chmod 700 "$(dirname "$CA_CREDSTORE")"
    systemd-creds encrypt --name=ca-pass "$tmp_pass" "$CA_CREDSTORE" 2>/dev/null \
      || die "systemd-creds encrypt failed"
    chmod 600 "$CA_CREDSTORE"
    _init_credential_dropin
    ok "Passphrase sealed with systemd-creds: $CA_CREDSTORE"
  else
    local pf="$CA_DATA_DIR/secrets/ca-pass"
    install -m 600 "$tmp_pass" "$pf"
    pass_file_line="CA_PASS_FILE=\"$pf\""
    warn "Passphrase stored in a plain 0600 file ($pf) — systemd-creds was not available"
  fi

  # ── 4. config, registry, ownership ──
  {
    printf '# ca.conf — written by ca init %s on %s\n' "$CA_VERSION" "$(now_utc)"
    printf 'CA_NAME="%s"\nCA_DNS="%s"\nCA_PROVISIONER="%s"\n' "$NAME" "$DNS" "$PROVISIONER"
    printf 'CA_CERT="%s"\nCA_CHAIN="%s"\nCA_KEY_ENC="%s"\n' "$root_cert" "$root_cert" "$key_enc"
    printf 'CA_PASS_STORE="%s"\n' "$PASS_STORE"
    [[ "$use_int" == true ]] && printf 'CA_INTERMEDIATE_CERT="%s"\nCA_INTERMEDIATE_KEY="%s"\n' "$int_cert" "$int_key"
    [[ -n "$pass_file_line" ]] && printf '%s\n' "$pass_file_line"
    printf 'LOCAL_CERT_DIR="%s"\nREMOTE_CERT_DIR="/etc/certs"\n' "$CA_DATA_DIR/issued"
  } > "$CA_CONF.tmp"
  mv -f "$CA_CONF.tmp" "$CA_CONF"
  [[ -f "$REGISTRY" ]] || printf '%s\n' "$REGISTRY_EMPTY" > "$REGISTRY"
  [[ -f "$CA_STATE_FILE" ]] || printf '%s\n' "$STATE_EMPTY" > "$CA_STATE_FILE"
  chmod 600 "$REGISTRY" "$CA_STATE_FILE"
  touch "$CA_KNOWN_HOSTS"
  _init_fix_ownership

  # ── 5. timer ──
  if [[ "$NO_TIMER" != true && "$systemd" == true ]]; then
    systemctl daemon-reload
    systemctl enable --now ca-renew.timer >/dev/null 2>&1 && ok "ca-renew.timer enabled (every 15 minutes)" \
      || warn "Could not enable ca-renew.timer — is install.sh's unit installed?"
  fi

  if [[ "$CA_JSON" == true ]]; then
    json_out '{ok: true, name: $n, dns: $d, root_cert: $c, passphrase_store: $s, fingerprint: $fp}' \
      --arg n "$NAME" --arg d "$DNS" --arg c "$root_cert" --arg s "$PASS_STORE" \
      --arg fp "$(step certificate fingerprint "$root_cert" 2>/dev/null || true)"
    return 0
  fi
  cat <<SUMMARY

════════════════════════════════════════════════════════
  CA ready: $NAME

  Root certificate:  $root_cert
  Fingerprint:       $(step certificate fingerprint "$root_cert" 2>/dev/null || echo "-")
  Passphrase store:  $PASS_STORE
  Config:            $CA_CONF

  Signing CA:        $([[ "$use_int" == true ]] && echo "intermediate (the root only anchors trust)" || echo "root")

  Keep the passphrase stored safely offline — and take a backup now:
    sudo ca backup --output /root/ca-$(date -u +%Y%m%d).cabackup
  Then take the root key offline (it is not needed for renewals):
    sudo ca pki root export --output <file on offline media> --remove

  Next: on each node, run: curl -fsSL https://getca.starwalk.tech/node | sudo bash
  Then, here:
    sudo ca node add <name> --ip <ip> --port 2222 --user <bootstrap-user> --pass-file <file>
════════════════════════════════════════════════════════
SUMMARY
}

# Ownership: state belongs to the 'ca' user; ca.conf is root-owned, group-readable
_init_fix_ownership() {
  [[ "$CA_LAYOUT" == fhs ]] || return 0
  id "$CA_USER" >/dev/null 2>&1 || die "$EX_PRECOND" "System user '$CA_USER' missing — run install.sh first"
  chown -R "$CA_USER:$CA_USER" "$CA_DATA_DIR" "$CA_RUN_DIR"
  chmod 700 "$CA_DATA_DIR"
  chown root:"$CA_USER" "$CA_CONFIG_DIR" "$CA_CONF"
  chmod 750 "$CA_CONFIG_DIR"; chmod 640 "$CA_CONF"
  [[ -d "$(dirname "$CA_CREDSTORE")" ]] && { chown -R root:root "$(dirname "$CA_CREDSTORE")"; chmod 700 "$(dirname "$CA_CREDSTORE")"; }
  return 0
}

_init_credential_dropin() {
  [[ -d /run/systemd/system ]] || return 0
  mkdir -p /etc/systemd/system/ca-renew.service.d
  cat > /etc/systemd/system/ca-renew.service.d/10-credential.conf <<DROPIN
# Written by ca init: hands the sealed CA passphrase to the service only.
[Service]
LoadCredentialEncrypted=ca-pass:$CA_CREDSTORE
DROPIN
}

# _init_answers <file> — fill what no flag set from a 'key = value' file. Parsed, never sourced.
#   name = Example Datacentre          dns = ca.example.internal      provisioner = pki@example.com
#   passphrase-file = /root/ca.pass    passphrase-store = systemd-creds
#   no-timer = no                      keep-plaintext-root = no
_init_answers() {
  local file="$1" line n=0 key val
  [[ -r "$file" ]] || die "$EX_USAGE" "Cannot read --answers $file"
  while IFS= read -r line || [[ -n "$line" ]]; do
    n=$((n + 1))
    line="${line%$'\r'}"
    [[ "$line" =~ ^[[:space:]]*(#|$) ]] && continue
    [[ "$line" =~ ^[[:space:]]*([a-z-]+)[[:space:]]*=[[:space:]]*(.*)$ ]] || die "$EX_USAGE" "$file:$n: expected 'key = value'"
    key="${BASH_REMATCH[1]}" val="${BASH_REMATCH[2]}"
    val="${val%"${val##*[![:space:]]}"}"
    if [[ "$val" =~ ^\"(.*)\"$ || "$val" =~ ^\'(.*)\'$ ]]; then val="${BASH_REMATCH[1]}"; fi
    [[ "$val" != *[[:cntrl:]]* ]] || die "$EX_USAGE" "$file:$n: control characters in '$key'"
    case "$key" in
      name)                [[ -n "$NAME" ]]        || NAME="$val" ;;
      dns)                 [[ -n "$DNS" ]]         || DNS="$val" ;;
      provisioner)         [[ -n "$PROVISIONER" ]] || PROVISIONER="$val" ;;
      passphrase-file)     [[ -n "$PASS_FILE" ]]   || PASS_FILE="$val" ;;
      passphrase-store)    [[ "$PASS_STORE" != auto ]] || PASS_STORE="$val" ;;
      no-timer)            _init_yes "$val" "$file:$n" && NO_TIMER=true ;;
      keep-plaintext-root) _init_yes "$val" "$file:$n" && KEEP_ROOT=true ;;
      *) die "$EX_USAGE" "$file:$n: unknown key '$key' (name, dns, provisioner, passphrase-file, passphrase-store, no-timer, keep-plaintext-root)" ;;
    esac
  done < "$file"
  [[ -z "$DNS" ]] || valid_host "$DNS" || die "$EX_USAGE" "$file: dns '$DNS' is not a valid hostname"
  return 0
}

_init_yes() {
  case "${1,,}" in
    yes|true|1|on) return 0 ;;
    no|false|0|off|"") return 1 ;;
    *) die "$EX_USAGE" "$2: expected yes or no, got '$1'" ;;
  esac
}
