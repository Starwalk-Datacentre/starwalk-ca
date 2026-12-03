#!/bin/sh
# rpm only: runs after a replaced ca-control-plane package has been removed, so after its scripts
# have disabled the timers. postinstall leaves the marker on a first install of starwalk-ca.
marker=/var/lib/rpm-state/starwalk-ca.first-install
[ -f "$marker" ] || exit 0
rm -f "$marker"
sh /usr/lib/starwalk-ca/packaging/restore-timers.sh || true
# the replaced ca-control-plane rpm did not own its directories, so they stay behind, empty
for d in /usr/lib/ca-control-plane /usr/share/doc/ca-control-plane /usr/share/licenses/ca-control-plane; do
  [ ! -d "$d" ] || find "$d" -depth -type d -empty -delete 2>/dev/null || true
done
exit 0
