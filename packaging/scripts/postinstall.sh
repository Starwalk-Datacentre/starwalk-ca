#!/bin/sh
# Package postinstall (deb + rpm): account, directories, unit reload.
set -e
# first install of starwalk-ca?  deb: "configure" with no previous version   rpm: 1
first=""
case "${1:-}" in
  configure) [ -n "${2:-}" ] || first=deb ;;
  1) first=rpm ;;
esac
if command -v systemd-sysusers >/dev/null 2>&1; then
  systemd-sysusers /usr/lib/sysusers.d/starwalk-ca.conf
elif ! id ca >/dev/null 2>&1; then
  useradd --system --home-dir /var/lib/ca --no-create-home --shell /usr/sbin/nologin ca
fi
if [ -d /run/systemd/system ]; then
  systemd-tmpfiles --create /usr/lib/tmpfiles.d/starwalk-ca.conf || true
  systemctl daemon-reload || true
else
  install -d -m 750 -o root -g ca /etc/ca
  install -d -m 700 -o ca -g ca /var/lib/ca /run/ca
fi
# 0.6: the timer runs every 15 minutes; drop the daily override `ca init --renew-at` used to write
f=/etc/systemd/system/ca-renew.timer.d/10-schedule.conf
if [ -f "$f" ] && grep -q '^# Written by ca init' "$f"; then
  rm -f "$f"; rmdir /etc/systemd/system/ca-renew.timer.d 2>/dev/null || true
  [ -d /run/systemd/system ] && systemctl daemon-reload || true
fi
# an existing CA keeps its sealed passphrase; make sure the timer's service still gets it
sh /usr/lib/starwalk-ca/packaging/repair-credential.sh || true
# 1.2.x packages only (2.0's ca is one static binary and ships no install-tools.sh):
# the step CLI (signing) and gum (`ca tui`), fetched, checksum-pinned, when not already on PATH.
# A missing network must not fail the package: the tools can be installed afterwards with
#   sudo bash /usr/lib/starwalk-ca/packaging/install-tools.sh
if [ -f /usr/lib/starwalk-ca/packaging/install-tools.sh ]; then
  bash /usr/lib/starwalk-ca/packaging/install-tools.sh || \
    echo "starwalk-ca: step and/or gum could not be installed — run: sudo bash /usr/lib/starwalk-ca/packaging/install-tools.sh" >&2
else
  # an upgrade from a 1.2.x package leaves the tools it fetched; 2.0 never runs them
  left=""
  for t in step gum; do
    if [ -x "/usr/local/bin/$t" ]; then left="$left /usr/local/bin/$t"; fi
  done
  [ -z "$left" ] || echo "starwalk-ca: 1.2.x installed$left, which 2.0 never runs. If nothing else needs it: sudo rm$left"
fi
# an existing CA keeps renewing (see restore-timers.sh); on rpm a replaced package is only removed
# later, so there it happens in posttrans
case "$first" in
  deb) sh /usr/lib/starwalk-ca/packaging/restore-timers.sh || true ;;
  rpm) mkdir -p /var/lib/rpm-state && : > /var/lib/rpm-state/starwalk-ca.first-install || true ;;
esac
if [ ! -f /etc/ca/ca.conf ]; then
  echo "starwalk-ca installed. Create the CA with:  sudo ca init --name \"<your datacenter>\""
fi
exit 0
