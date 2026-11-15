#!/bin/sh
# Package postremove. The CA itself (/etc/ca, /var/lib/ca) is never deleted
# by the package manager — not even on purge: it holds the root key.
[ -d /run/systemd/system ] && systemctl daemon-reload >/dev/null 2>&1 || true
case "$1" in
  remove|purge|0)
    if [ -d /var/lib/ca ]; then
      echo "ca-control-plane removed. The CA is kept in /etc/ca and /var/lib/ca;"
      echo "delete those yourself (after a 'ca backup') if you really want it gone."
    fi ;;
esac
exit 0
