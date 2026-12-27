#!/bin/sh
# Package preinstall, for deb only. A package that was removed but not purged is installed again as
# "install <old version>". Removing it turned the timers off, but postinstall is given the old version
# as on an upgrade, so it could not tell. This leaves it a note. (rpm passes a number, and needs none.)
case "${1:-}" in
  install)
    if [ -n "${2:-}" ]; then
      mkdir -p /var/lib/misc || true
      touch /var/lib/misc/starwalk-ca.installed-again || true   # not ":>", which ends sh when it fails
    fi ;;
esac
exit 0
