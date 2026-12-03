#!/bin/bash
# tests/package/rename.sh <new-version> — the rename from CA-Control-Plane (1.1.2) to Starwalk CA,
# with the real installers and packages, in a clean container:
#   /old   the 1.1.2 tarball and packages     /new   this tree's tarball and packages (+ SHA256SUMS)
#
# Tarball install: upgrade (run by the 1.1.2 code), roll back, upgrade again, downgrade by version,
# upgrade, uninstall. Package install: replace ca-control-plane with starwalk-ca and check that the
# renewal timer is still enabled afterwards (systemctl is a recorder: containers have no systemd).
#
#   docker run --rm -v "$PWD/dist-old:/old:ro" -v "$PWD/dist:/new:ro" -v "$PWD:/src:ro" debian:trixie-slim bash /src/tests/package/rename.sh 1.2.0
set -euo pipefail
new="$1" old=1.1.2
say() { printf '[rename] %s\n' "$*"; }
fail() { printf '[rename] FAIL: %s\n' "$*" >&2; exit 1; }
real_dir() { [[ -d "$1" && ! -L "$1" ]] || fail "$1 should be a real directory"; }
links_to() { [[ -L "$1" && "$(readlink "$1")" == "$2" ]] || fail "$1 should link to $2 (is: $(ls -ld "$1" 2>&1))"; }
gone() { [[ ! -e "$1" && ! -L "$1" ]] || fail "$1 should be gone"; }
version_is() { [[ "$(ca version)" == "ca v$1" ]] || fail "ca version says '$(ca version)', want $1"; }
works() { ca status --json | grep -q '"summary"' || fail "ca status"; ca upgrade --list >/dev/null || fail "ca upgrade --list refuses this layout"; }
at_new() {
  version_is "$new"
  real_dir /opt/starwalk-ca; links_to /opt/ca-control-plane /opt/starwalk-ca
  [[ "$(readlink -f /usr/bin/ca)" == "/opt/starwalk-ca/releases/$new/ca" ]] || fail "/usr/bin/ca → $(readlink -f /usr/bin/ca)"
  [[ -f /etc/sysusers.d/starwalk-ca.conf && ! -e /etc/sysusers.d/ca-control-plane.conf ]] || fail "sysusers entries"
  [[ -f /usr/share/bash-completion/completions/ca ]] || fail "bash completion link is broken"
  works
}
at_old() {
  version_is "$old"
  real_dir /opt/ca-control-plane
  [[ -f /usr/share/bash-completion/completions/ca ]] || fail "bash completion link is broken"
  works                                    # 1.1.2's own upgrade command insists on the old path
}
upgrade_to() { ca upgrade --file "$1" --checksums "$(dirname "$1")/SHA256SUMS" --yes >/dev/null || fail "ca upgrade --file $1"; }

make_ca() {
  umask 077
  head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n' > /root/ca.pass
  printf 'name = "Rename Test CA"\ndns = ca.rename.test\npassphrase-file = /root/ca.pass\nno-timer = yes\n' > /root/answers
  ca init --answers /root/answers --yes >/dev/null || fail "ca init"
  umask 022
}
fingerprint() { cat /var/lib/ca/pki/certs/root_ca.crt /var/lib/ca/registry.json | sha256sum; }

id="$(. /etc/os-release && echo "$ID")"
case "$id" in
  debian|ubuntu) apt-get update -qq; DEBIAN_FRONTEND=noninteractive apt-get install -y -qq curl ca-certificates >/dev/null ;;
  rocky|rhel|almalinux|fedora|centos) dnf install -y -q tar findutils >/dev/null ;;
  *) fail "unknown distribution $id" ;;
esac

# ── tarball install ──
mkdir -p /tmp/o && tar -xzf "/old/ca-control-plane-$old.tar.gz" -C /tmp/o
bash "/tmp/o/ca-control-plane-$old/install.sh" >/tmp/install.log 2>&1 || { cat /tmp/install.log; fail "installing $old"; }
make_ca; before="$(fingerprint)"
at_old; say "$id: $old installed from its tarball"
upgrade_to "/new/starwalk-ca-$new.tar.gz"; at_new
ls /var/backups/starwalk-ca/pre-upgrade-"$old"-to-"$new"-*.tar >/dev/null || fail "snapshot"
links_to /var/backups/ca-control-plane /var/backups/starwalk-ca
say "upgraded by the $old code: moved to /opt/starwalk-ca"
ca upgrade --rollback --yes >/dev/null || fail "rollback"; at_old; real_dir /var/backups/ca-control-plane
say "rolled back: old layout restored"
upgrade_to "/new/starwalk-ca-$new.tar.gz"; at_new
upgrade_to "/old/ca-control-plane-$old.tar.gz"; at_old
upgrade_to "/new/starwalk-ca-$new.tar.gz"; at_new
say "upgrade, downgrade by version and upgrade again all work"
[[ "$(fingerprint)" == "$before" ]] || fail "the CA changed across the upgrades"
ca uninstall --yes >/dev/null || fail "uninstall"
gone /opt/starwalk-ca; gone /opt/ca-control-plane; gone /usr/bin/ca
[[ "$(fingerprint)" == "$before" ]] || fail "uninstall touched the CA"
mkdir -p /tmp/n && tar -xzf "/new/starwalk-ca-$new.tar.gz" -C /tmp/n
bash "/tmp/n/starwalk-ca-$new/install.sh" >/tmp/install.log 2>&1 || { cat /tmp/install.log; fail "fresh install"; }
version_is "$new"; real_dir /opt/starwalk-ca; gone /opt/ca-control-plane
ca uninstall --yes >/dev/null || fail "uninstall of a fresh install"
say "uninstall keeps the CA; a fresh install uses only the new paths"

# ── package install ──
case "$id" in
  debian|ubuntu)
    pkg_install() { DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$@" >/tmp/pkg.log 2>&1 || { cat /tmp/pkg.log; fail "installing $*"; }; }
    pkg_reinstall() { dpkg -i "$1" >/tmp/pkg.log 2>&1 || { cat /tmp/pkg.log; fail "reinstall"; }; }
    have() { [[ "$(dpkg-query -W -f='${db:Status-Status}' "$1" 2>/dev/null || true)" == installed ]]; }
    old_pkg="/old/ca-control-plane_${old}_all.deb" new_pkg="/new/starwalk-ca_${new}_all.deb"
    pkg_remove() { apt-get remove -y -qq starwalk-ca >/dev/null; } ;;
  *)
    pkg_install() { dnf install -y -q "$@" >/tmp/pkg.log 2>&1 || { cat /tmp/pkg.log; fail "installing $*"; }; }
    pkg_reinstall() { dnf reinstall -y -q "$1" >/tmp/pkg.log 2>&1 || { cat /tmp/pkg.log; fail "reinstall"; }; }
    have() { rpm -q "$1" >/dev/null 2>&1; }
    old_pkg="/old/ca-control-plane-${old}-1.noarch.rpm" new_pkg="/new/starwalk-ca-${new}-1.noarch.rpm"
    pkg_remove() { dnf remove -y -q starwalk-ca >/dev/null; } ;;
esac
pkg_install "$old_pkg"; version_is "$old"; have ca-control-plane || fail "old package not installed"
[[ -f /etc/ca/ca.conf ]] || fail "the CA from the tarball part should still be there"

# a systemctl that records which timers are enabled, and a "running systemd"
mkdir -p /run/systemd/system /tmp/units
cat > "$(command -v systemctl)" <<'STUB'
#!/bin/sh
verb="$1"; shift
for a in "$@"; do
  case "$a" in
    -*) ;;
    *) case "$verb" in enable) : > "/tmp/units/$a" ;; disable) rm -f "/tmp/units/$a" ;; esac ;;
  esac
done
exit 0
STUB
systemctl enable --now ca-renew.timer

pkg_install "$new_pkg"
have starwalk-ca || fail "starwalk-ca not installed"
! have ca-control-plane || fail "ca-control-plane is still installed"
version_is "$new"
[[ ! -e /usr/lib/ca-control-plane ]] || fail "left behind from the old package: $(find /usr/lib/ca-control-plane | head -20 | tr '\n' ' ')"
[[ "$(readlink -f /usr/bin/ca)" == /usr/lib/starwalk-ca/ca ]] || fail "/usr/bin/ca → $(readlink -f /usr/bin/ca)"
[[ -f /usr/lib/systemd/system/ca-renew.timer ]] || fail "the renewal unit went with the old package"
[[ -e /tmp/units/ca-renew.timer ]] || { cat /tmp/pkg.log; fail "the renewal timer is disabled after replacing the package"; }
[[ ! -e /tmp/units/ca-ha.timer ]] || fail "ca-ha.timer enabled on a host without HA"
[[ "$(fingerprint)" == "$before" ]] || fail "the CA changed"
say "starwalk-ca replaced ca-control-plane; the renewal timer is still enabled"
systemctl disable --now ca-renew.timer
pkg_reinstall "$new_pkg"
[[ ! -e /tmp/units/ca-renew.timer ]] || fail "a reinstall re-enabled a timer the admin had disabled"
pkg_remove; gone /usr/bin/ca; [[ "$(fingerprint)" == "$before" ]] || fail "removal touched the CA"
say "a later reinstall leaves timers alone; removal keeps the CA"
echo RENAME-OK
