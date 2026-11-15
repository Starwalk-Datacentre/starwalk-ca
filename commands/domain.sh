#!/bin/bash
# commands/domain.sh — deprecated: a domain is now just a server cert.
#   ca domain add <d> --node N --service S   ==  ca cert add <d> --node N --service S --type server --san <d>
#   ca domain rm <d>                          ==  ca cert rm <d>

# shellcheck source=cert.sh
source "$CA_CODE_DIR/commands/cert.sh"

domain_usage() {
  cat <<USAGE_EOF

'ca domain' is deprecated — a domain is a server cert:
  ca cert add <domain> --node <node> --service <svc> --type server --san <domain>
  ca cert rm  <domain>

USAGE_EOF
}

domain_add() {
  warn "'ca domain add' is deprecated — use 'ca cert add <domain> --type server --san <domain>'"
  local d="${1:-}"
  [[ -n "$d" && "$d" != -* ]] || die "$EX_USAGE" "Usage: ca domain add <domain> --node <node> --service <svc>"
  shift
  cert_add "$d" --type server --san "$d" "$@"
}

domain_rm() {
  warn "'ca domain rm' is deprecated — use 'ca cert rm <domain>'"
  cert_rm "$@"
}
