#!/bin/bash
# tests/package/upgrade-from-1.2.sh <new version> — run inside a clean container with the 1.2.x
# packages in /old, the 2.0 packages in /new and the repository at /src (read-only). Installs the
# 1.2.x package, creates a CA with it, upgrades to the 2.0 package with apt or dnf, and checks that
# the same CA works under 2.0 and that none of the 1.2.x code is left in /usr/lib/starwalk-ca.
#
#   docker run --rm -v "$PWD/old:/old:ro" -v "$PWD/dist:/new:ro" -v "$PWD:/src:ro" debian:trixie-slim \
#     bash /src/tests/package/upgrade-from-1.2.sh 2.0.1
set -euo pipefail
want="$1"
say() { printf '[upgrade] %s\n' "$*"; }
fail() { printf '[upgrade] FAIL: %s\n' "$*" >&2; exit 1; }

id="$(. /etc/os-release && echo "$ID")"
case "$id" in
  debian|ubuntu)
    apt-get update -qq
    install_old() { DEBIAN_FRONTEND=noninteractive apt-get install -y -qq /old/*.deb curl ca-certificates >/dev/null; }
    install_new() { DEBIAN_FRONTEND=noninteractive apt-get install -y -qq /new/*.deb >/dev/null; } ;;
  rocky|rhel|almalinux|fedora|centos)
    install_old() { dnf install -y -q /old/*.rpm tar >/dev/null; }
    install_new() { dnf install -y -q /new/*.rpm >/dev/null; } ;;
  *) fail "no package type for $id" ;;
esac

install_old
old="$(ca version)"
[[ "$old" == "ca v1."* ]] || fail "the old package says '$old', want a 1.x"
umask 077
head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n' > /root/ca.pass
printf 'name = "Upgrade Test CA"\ndns = ca.upgrade.test\npassphrase-file = /root/ca.pass\nno-timer = yes\n' > /root/answers
ca init --answers /root/answers --yes >/dev/null || fail "ca init --answers under $old"
root_before="$(sha256sum /var/lib/ca/pki/certs/root_ca.crt)"
say "$old installed, CA created"

install_new
[[ "$(ca version)" == "ca v$want" ]] || fail "after the upgrade ca version says '$(ca version)', want $want"
for gone in commands lib node/agent packaging/install-tools.sh; do
  [[ -e /usr/lib/starwalk-ca/$gone ]] && fail "$gone is still in /usr/lib/starwalk-ca after the upgrade"
done
[[ "$(sha256sum /var/lib/ca/pki/certs/root_ca.crt)" == "$root_before" ]] \
  || fail "the CA changed during the upgrade"
ca pki status --json | grep -q '"signing"' || fail "pki status under $want"
ca status --json | grep -q '"summary"' || fail "status under $want"
say "upgraded to $want: the same CA works and no 1.2.x code is left"
echo UPGRADE-OK
