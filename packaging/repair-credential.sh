#!/bin/sh
# packaging/repair-credential.sh — give ca-renew.service the sealed CA passphrase again.
#
# The renewal timer runs as the unprivileged 'ca' user; the passphrase reaches it through a systemd
# drop-in (ca-renew.service.d/10-credential.conf: LoadCredentialEncrypted=ca-pass:<credstore>) that
# `ca init` writes. `ca uninstall` deletes that drop-in, and reinstalling the software does not
# know about it: the CA survives, the timer starts failing with "CA passphrase unavailable" the
# first time something is due. install.sh, `ca upgrade` and the package postinstall run this, so
# an install over an existing CA puts the drop-in back. Safe to run any number of times.
#
#   CA_CONF          the CA's config (default /etc/ca/ca.conf)
#   CA_SYSTEMD_DIR   where drop-ins live (default /etc/systemd/system; tests only)
set -u
conf="${CA_CONF:-/etc/ca/ca.conf}"
dir="${CA_SYSTEMD_DIR:-/etc/systemd/system}"
[ -f "$conf" ] || exit 0

# marks (docs/output.md): ✔ ▲ ✖ ●, or + ! x * where the locale is not UTF-8
case "${LC_ALL:-${LC_CTYPE:-${LANG:-}}}" in
  *[Uu][Tt][Ff]-8*|*[Uu][Tt][Ff]8*) M_OK="✔" M_WARN="▲" ;;
  *) M_OK="+" M_WARN="!" ;;
esac
# ca.conf is plain KEY="value" lines; read, never source
val() { sed -n "s/^$1=[\"']\{0,1\}\([^\"']*\)[\"']\{0,1\}[[:space:]]*\$/\1/p" "$conf" | tail -1; }
[ "$(val CA_PASS_STORE)" = systemd-creds ] || exit 0
cred="$(val CA_CREDSTORE)"
[ -n "$cred" ] || cred="$(dirname "$conf")/credstore/ca-pass.cred"
if [ ! -f "$cred" ]; then
  echo "$M_WARN $conf says the passphrase is sealed with systemd-creds, but $cred is missing: renewals by the timer cannot work until it is restored" >&2
  exit 0
fi

want="LoadCredentialEncrypted=ca-pass:$cred"
file="$dir/ca-renew.service.d/10-credential.conf"
if [ -f "$file" ] && grep -qxF "$want" "$file"; then exit 0; fi

mkdir -p "$dir/ca-renew.service.d" || exit 1
cat > "$file" <<DROPIN
# Written by ca (packaging/repair-credential.sh): hands the sealed CA passphrase to the service only.
[Service]
$want
DROPIN
chmod 644 "$file"
[ -d /run/systemd/system ] && systemctl daemon-reload >/dev/null 2>&1
echo "$M_OK ca-renew.service has the sealed CA passphrase again ($file)"
exit 0
