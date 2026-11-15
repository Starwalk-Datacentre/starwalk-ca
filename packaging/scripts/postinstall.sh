#!/bin/sh
# Package postinstall (deb + rpm): account, directories, unit reload.
set -e
if command -v systemd-sysusers >/dev/null 2>&1; then
  systemd-sysusers /usr/lib/sysusers.d/ca-control-plane.conf
elif ! id ca >/dev/null 2>&1; then
  useradd --system --home-dir /var/lib/ca --no-create-home --shell /usr/sbin/nologin ca
fi
if [ -d /run/systemd/system ]; then
  systemd-tmpfiles --create /usr/lib/tmpfiles.d/ca-control-plane.conf || true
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
if [ ! -f /etc/ca/ca.conf ]; then
  echo "ca-control-plane installed. Create the CA with:  sudo ca init --name \"<your datacenter>\""
  command -v step >/dev/null 2>&1 || echo "  (ca init needs the step CLI: https://smallstep.com/docs/step-cli/installation)"
fi
exit 0
