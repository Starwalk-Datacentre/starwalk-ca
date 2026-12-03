#!/bin/sh
# rpm only: runs after a replaced ca-control-plane package has been removed, so after its scripts
# have disabled the timers. postinstall leaves the marker on a first install of starwalk-ca.
marker=/var/lib/rpm-state/starwalk-ca.first-install
[ -f "$marker" ] || exit 0
rm -f "$marker"
sh /usr/lib/starwalk-ca/packaging/restore-timers.sh || true
exit 0
