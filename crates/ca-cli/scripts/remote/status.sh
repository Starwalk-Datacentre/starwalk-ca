# shellcheck shell=bash
# lib/remote/status.sh — runs on a node as the cert user (piped to bash).
# Usage: bash -s -- <cert-dir> [service...]
# Output: SVC|<name>|<state>   CERT|<name>|<hours-left>|<not-after>|<serial>   TIME|<epoch>
cert_dir="$1"; shift
for svc in "$@"; do
  state="$(systemctl is-active "$svc" 2>/dev/null || true)"
  echo "SVC|$svc|${state:-unknown}"
done
now="$(date +%s)"
for crt in "$cert_dir"/*.crt; do
  [[ -f "$crt" ]] || continue
  name="$(basename "$crt" .crt)"
  [[ "$name" == root_ca ]] && continue
  end="$(openssl x509 -enddate -noout -in "$crt" 2>/dev/null | cut -d= -f2)"
  end_epoch="$(date -d "$end" +%s 2>/dev/null || echo 0)"
  serial="$(openssl x509 -serial -noout -in "$crt" 2>/dev/null | cut -d= -f2)"
  echo "CERT|$name|$(( (end_epoch - now) / 3600 ))|$end|$serial"
done
echo "TIME|$(date +%s)"
echo "END"
