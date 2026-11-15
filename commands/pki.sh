#!/bin/bash
# commands/pki.sh — ca pki status | use-intermediate | root export
#
# Leaves are signed by the intermediate CA; the root key stays offline.
#   status                 which CA signs, expiries, what is still signed by the root
#   use-intermediate       switch signing to the intermediate (or --revert to the root)
#   root export --output   copy the encrypted root key out; --remove deletes it from this host
#
# `ca init` already creates new CAs this way. Existing CAs (v0.1–0.5) switch
# in place: certs issued before the switch stay valid (same root) until their
# next renewal, then arrive as leaf + intermediate chains.

pki_usage() {
  cat <<USAGE_EOF

Usage:
  ca pki status                          Signing CA, expiries, trust bundle, certs by issuer
  ca pki use-intermediate [--revert]     Sign with the intermediate CA from now on (root)
  ca pki root export --output <file> [--remove]
                                         Take the root key offline (root)

Run 'ca pki <verb> --help' for flags.

USAGE_EOF
}

_pki_default_intermediate() {
  PKI_INT_CERT="$CA_DATA_DIR/pki/certs/intermediate_ca.crt"
  PKI_INT_KEY="$CA_DATA_DIR/pki/secrets/intermediate_ca_key"
}

# _pki_cert_info <file> — {subject, not_after, fingerprint} of the first certificate
_pki_cert_info() {
  jq -nc --arg f "$1" \
    --arg s "$(openssl x509 -in "$1" -noout -subject 2>/dev/null | sed 's/^subject= *//')" \
    --arg e "$(openssl x509 -in "$1" -noout -enddate 2>/dev/null | cut -d= -f2)" \
    --arg fp "$(openssl x509 -in "$1" -noout -fingerprint -sha256 2>/dev/null | cut -d= -f2)" \
    --argjson days "$(( ( $(date -d "$(openssl x509 -in "$1" -noout -enddate 2>/dev/null | cut -d= -f2)" +%s 2>/dev/null || echo 0) - $(date +%s) ) / 86400 ))" \
    '{file: $f, subject: $s, not_after: $e, fingerprint: $fp, days_left: $days}'
}

pki_status() {
  cli_begin "pki status" "Show which CA signs certs and what is still signed by the root." "json"
  cli_parse "$@"
  registry_require
  core_load_config
  require_cmd openssl

  local mode=root signer="$CA_CERT" int=null root bundle_n key_online=false counts
  if [[ -n "${CA_INTERMEDIATE_CERT:-}" ]]; then
    mode=intermediate signer="$CA_INTERMEDIATE_CERT"
    [[ -f "$signer" ]] && int="$(_pki_cert_info "$signer")"
  fi
  [[ -f "$CA_CERT" ]] && root="$(_pki_cert_info "$CA_CERT")" || root=null
  [[ -n "${CA_KEY_ENC:-}" && -f "${CA_KEY_ENC:-}" ]] && key_online=true
  bundle_n="$(grep -c 'BEGIN CERTIFICATE' "$CA_CHAIN" 2>/dev/null || true)"
  counts="$(state_query '[.certs[] | .signed_by // "root"] | group_by(.) | map({(.[0]): length}) | add // {}' -c)"

  if [[ "$CA_JSON" == true ]]; then
    json_out '{signing: $m, root: $r, intermediate: $i, root_key_online: $k, trust_bundle_certs: $n, certs_by_signer: $c}' \
      --arg m "$mode" --argjson r "$root" --argjson i "$int" --argjson k "$key_online" --argjson n "${bundle_n:-0}" --argjson c "$counts"
    return 0
  fi
  say ""
  say "  Signing CA:      $mode$([[ "$mode" == root ]] && echo "   (not recommended — see: sudo ca pki use-intermediate)")"
  [[ "$root" != null ]] && jq -r '"  Root:            \(.subject)\n                   sha256 \(.fingerprint)\n                   expires \(.not_after) (\(.days_left) days)"' <<< "$root"
  [[ "$int"  != null ]] && jq -r '"  Intermediate:    \(.subject)\n                   expires \(.not_after) (\(.days_left) days)"' <<< "$int"
  if [[ "$mode" == root ]]; then
    _pki_default_intermediate
    [[ -f "$PKI_INT_CERT" ]] && say "  Intermediate:    available at $PKI_INT_CERT (not in use)"
  fi
  say "  Root key:        $([[ "$key_online" == true ]] && echo "ONLINE on this host ($CA_KEY_ENC)" || echo "not on this host")"
  say "  Trust bundle:    $CA_CHAIN ($bundle_n certificate(s))"
  jq -r '"  Certs issued by: " + (to_entries | map("\(.key) \(.value)") | join(", ") | if . == "" then "none yet" else . end)' <<< "$counts"
  say ""
}

pki_use_intermediate() {
  local REVERT CERT KEY
  cli_begin "pki use-intermediate" "Sign certs with the intermediate CA from now on (or go back with --revert)." "dry-run yes"
  cli_opt --revert bool REVERT "Go back to signing with the root key"
  cli_opt --cert   str  CERT   "Intermediate certificate (default: step's, under the CA data dir)"
  cli_opt --key    str  KEY    "Intermediate key (default: step's, under the CA data dir)"
  cli_example "sudo ca pki use-intermediate"
  cli_parse "$@"
  registry_require
  core_load_config
  require_cmd openssl

  if [[ "$REVERT" == true ]]; then
    [[ -n "${CA_INTERMEDIATE_CERT:-}" ]] || die "$EX_PRECOND" "Already signing with the root"
    [[ -n "${CA_KEY_ENC:-}" && -f "${CA_KEY_ENC:-}" ]] || die "$EX_PRECOND" "The root key is not on this host ($CA_KEY_ENC missing) — put it back first (see docs: ca pki root export)"
    [[ "$CA_DRY_RUN" == true ]] && { say "[dry-run] would remove CA_INTERMEDIATE_CERT/_KEY from $CA_CONF"; return 0; }
    core_conf_unset CA_INTERMEDIATE_CERT; core_conf_unset CA_INTERMEDIATE_KEY
    ok "Signing with the root key again (certs issued meanwhile stay valid)"
    return 0
  fi

  _pki_default_intermediate
  CERT="${CERT:-$PKI_INT_CERT}" KEY="${KEY:-$PKI_INT_KEY}"
  [[ -f "$CERT" ]] || die "$EX_PRECOND" "Intermediate certificate not found: $CERT"
  [[ -f "$KEY"  ]] || die "$EX_PRECOND" "Intermediate key not found: $KEY"
  [[ "$CERT" =~ ^/[A-Za-z0-9._/-]+$ && "$KEY" =~ ^/[A-Za-z0-9._/-]+$ ]] || die "$EX_USAGE" "Give absolute paths without special characters"
  openssl x509 -in "$CERT" -noout -ext basicConstraints 2>/dev/null | grep -q 'CA:TRUE' \
    || die "$EX_PRECOND" "$CERT is not a CA certificate"
  openssl x509 -in "$CERT" -noout -checkend 0 >/dev/null 2>&1 || die "$EX_PRECOND" "$CERT has expired"
  openssl verify -CAfile "$CA_CHAIN" "$CERT" >/dev/null 2>&1 \
    || die "$EX_PRECOND" "$CERT does not chain to the trust bundle $CA_CHAIN — nodes would reject its certs"
  local pass
  pass="$(core_ca_passphrase)" || die "$EX_PRECOND" "CA passphrase unavailable — cannot check the intermediate key"
  [[ "$(openssl pkey -in "$KEY" -passin stdin -pubout 2>/dev/null <<< "$pass")" == "$(openssl x509 -in "$CERT" -noout -pubkey)" ]] \
    || die "$EX_PRECOND" "The key $KEY does not decrypt with the CA passphrase or does not belong to $CERT"
  pass=""

  say ""
  say "  Intermediate:  $(openssl x509 -in "$CERT" -noout -subject | sed 's/^subject= *//')"
  say "                 $(openssl x509 -in "$CERT" -noout -enddate)"
  say ""
  say "  From the next renewal, certs are signed by the intermediate and sent to the nodes as"
  say "  leaf + intermediate, so the peers must accept a chain with one intermediate:"
  say "    nginx:  its default (ssl_verify_depth 1, proxy_ssl_verify_depth 1) already does; the route"
  say "            snippets set 2 for headroom. Services with a stricter limit need it raised first."
  say "  Certs already issued keep working until they are renewed."
  say ""
  [[ "$CA_DRY_RUN" == true ]] && { say "[dry-run] would set CA_INTERMEDIATE_CERT/_KEY in $CA_CONF"; return 0; }
  confirm "Sign with the intermediate from now on?" || { say "Aborted."; return 0; }
  core_conf_set CA_INTERMEDIATE_CERT "$CERT"
  core_conf_set CA_INTERMEDIATE_KEY "$KEY"
  ok "Signing with the intermediate CA"
  say "    Reissue now:  ca renew --all        Then take the root key offline:  sudo ca pki root export --output <file> --remove"
}

# ca pki root export — `root` is the verb, `export` its only action
pki_root() {
  local ACTION="${1:-}"
  case "$ACTION" in
    export) ;;
    -h|--help) echo "Usage: ca pki root export --output <file> [--remove]   (run 'ca pki root export --help' for flags)"; exit "$EX_OK" ;;
    *) err "Usage: ca pki root export --output <file> [--remove]"; exit "$EX_USAGE" ;;
  esac
  shift
  local OUTPUT REMOVE
  cli_begin "pki root export" "Copy the encrypted root key out of this host; --remove then deletes the local copy." "dry-run yes"
  cli_opt --output str  OUTPUT "Where to write the key (must not exist; put it on offline media)"
  cli_opt --remove bool REMOVE "Delete the root key from this host after a verified copy (needs the intermediate in use)"
  cli_example "sudo ca pki root export --output /mnt/usb/root_ca_key.enc --remove"
  cli_parse "$@"
  [[ -n "$OUTPUT" ]] || _cli_usage_error "--output is required"
  [[ "$OUTPUT" =~ ^/[A-Za-z0-9._/-]+$ ]] || _cli_usage_error "--output must be an absolute path without special characters"
  registry_require
  core_load_config
  [[ -n "${CA_KEY_ENC:-}" && -f "${CA_KEY_ENC:-}" ]] || die "$EX_PRECOND" "The root key is not on this host (CA_KEY_ENC unset or missing)"
  [[ ! -e "$OUTPUT" ]] || die "$EX_PRECOND" "$OUTPUT already exists — refusing to overwrite it"
  [[ -d "$(dirname "$OUTPUT")" ]] || die "$EX_PRECOND" "$(dirname "$OUTPUT") does not exist"
  case "$(readlink -f "$(dirname "$OUTPUT")")/" in
    "$CA_DATA_DIR"/*|"$CA_CONFIG_DIR"/*) die "$EX_PRECOND" "--output is inside the CA's own directories — that is not offline" ;;
  esac
  if [[ "$REMOVE" == true && -z "${CA_INTERMEDIATE_CERT:-}" ]]; then
    die "$EX_PRECOND" "The root key still signs. Switch first: sudo ca pki use-intermediate"
  fi
  if [[ "$CA_DRY_RUN" == true ]]; then
    say "[dry-run] would copy $CA_KEY_ENC to $OUTPUT$([[ "$REMOVE" == true ]] && echo " and delete it from this host")"
    return 0
  fi
  (umask 077; cp "$CA_KEY_ENC" "$OUTPUT")
  [[ "$(sha256sum < "$CA_KEY_ENC")" == "$(sha256sum < "$OUTPUT")" ]] || { rm -f "$OUTPUT"; die "The copy does not match the original — nothing was removed"; }
  ok "Root key copied to $OUTPUT (sha256 $(sha256sum < "$OUTPUT" | cut -d' ' -f1))"
  if [[ "$REMOVE" != true ]]; then
    say "    Still on this host. Remove it:  sudo ca pki root export --output <new file> --remove"
    return 0
  fi
  say ""
  say "  The root key is needed only to issue a new intermediate or to rotate the root."
  say "  Older backups (ca backup) still contain it. Keep $OUTPUT with the passphrase, offline."
  confirm "Delete the root key from this host?" || { say "Kept. The copy at $OUTPUT stays."; return 0; }
  shred -u "$CA_KEY_ENC" 2>/dev/null || rm -f "$CA_KEY_ENC"
  core_conf_unset CA_KEY_ENC
  ok "Root key removed from this host; renewals sign with the intermediate"
}
