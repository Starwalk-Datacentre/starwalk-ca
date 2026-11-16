#!/bin/sh
# Package preremove: stop the timer on real removal (not on upgrade).
#   deb: $1 = remove|upgrade|...     rpm: $1 = 0 on erase, 1 on upgrade
case "$1" in
  remove|purge|0)
    if [ -d /run/systemd/system ]; then
      systemctl disable --now ca-renew.timer ca-ha.timer >/dev/null 2>&1 || true
      systemctl stop ca-renew.service ca-ha.service >/dev/null 2>&1 || true
    fi ;;
esac
exit 0
