#!/bin/sh
# packaging/restore-timers.sh — run by the package on its first install, and on the first one after
# it was removed; with `upgrade` on every other.
#
# A host that already has a CA must keep renewing. Removing starwalk-ca, or the ca-control-plane
# package that it replaces, disables the timers on the way out; without this nothing would renew
# and nothing would say so until certificates expired.
conf="${CA_CONF:-/etc/ca/ca.conf}"
data="${CA_DATA_DIR:-/var/lib/ca}"
run="${CA_SYSTEMD_RUN_DIR:-/run/systemd/system}"

[ -f "$conf" ] || exit 0          # no CA here yet: `ca init` enables the timer
[ -d "$run" ] || exit 0           # no systemd running

systemctl daemon-reload || true
# An upgrade leaves the timers as they are, but for one case. Releases before 2.5 have no ca-link.timer, so on a
# host that went back to one and is upgraded again it is still turned on, and does not run.
if [ "${1:-}" = upgrade ]; then
  u=ca-link.timer
  if systemctl is-enabled "$u" >/dev/null 2>&1 && ! systemctl is-active "$u" >/dev/null 2>&1; then
    if systemctl start "$u" >/dev/null 2>&1; then
      echo "starwalk-ca: $u started, because it was turned on and did not run"
    else
      echo "starwalk-ca: could not start $u — run: sudo systemctl enable --now $u" >&2
    fi
  fi
  exit 0
fi
units="ca-renew.timer"
# a primary or a standby also needs the HA timer (a fenced host does nothing)
if grep -Eq '"role"[[:space:]]*:[[:space:]]*"(primary|standby)"' "$data/ha/role.json" 2>/dev/null; then
  units="$units ca-ha.timer"
fi
# and one that is linked to a platform goes on sending
for l in "${CA_LINK_DIR:-/var/lib/ca-link}"/out/*/link.json; do
  if [ -f "$l" ]; then units="$units ca-link.timer"; break; fi
done
for u in $units; do
  if systemctl enable --now "$u" >/dev/null 2>&1; then
    echo "starwalk-ca: $u enabled, because this host already has a CA"
  else
    echo "starwalk-ca: could not enable $u — run: sudo systemctl enable --now $u" >&2
  fi
done
exit 0
