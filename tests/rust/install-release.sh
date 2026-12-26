#!/bin/bash
# tests/rust/install-release.sh — a 2.0 release tarball installed the way a user installs it,
# on a bare host: install.sh must add curl (if missing) and nothing else, copy only the files
# 2.0 uses, and leave a working `ca` behind. Then the installed release's own install.sh is run
# again, as `ca upgrade --rollback` runs it, and must work from the installed copy alone. Last,
# a real upgrade and rollback: the same release relabelled 9.9.9 goes in with `ca upgrade --file`
# (the real installer, current and previous, the state snapshot) and comes out with --rollback.
#
#   bash tests/rust/install-release.sh <starwalk-ca-<version>-<arch>.tar.gz>
#
# DESTRUCTIVE: run as root in a throwaway container (CI runs it in Debian and Rocky Linux
# images). It refuses to start if /opt/starwalk-ca or /var/lib/ca exist.

set -euo pipefail
TARBALL="$(readlink -f "${1:?usage: install-release.sh <release tarball>}")"
[[ "$(id -u)" == 0 ]] || { echo "install-release: run as root (in a throwaway container)"; exit 2; }
for p in /opt/starwalk-ca /var/lib/ca; do
  [[ -e "$p" ]] && { echo "install-release: $p exists, refusing to touch this host"; exit 2; }
done

fail() { echo "FAIL: $*"; exit 1; }
pass() { echo "ok: $*"; }

# what 1.2.x needed and 2.0 must not install
not_wanted=(step gum jq sshpass)
for t in "${not_wanted[@]}"; do
  command -v "$t" >/dev/null 2>&1 && fail "$t is already on this host, so the test proves nothing"
done

work="$(mktemp -d)"
tar -xzf "$TARBALL" -C "$work"
src="$(echo "$work"/starwalk-ca-*)"
[[ -d "$src" ]] || fail "tarball has no starwalk-ca-<version>/ top directory"
version="$(sed -n 's/^CA_VERSION="\(.*\)"$/\1/p' "$src/lib/core.sh")"
[[ -n "$version" ]] || fail "lib/core.sh has no CA_VERSION line (ca upgrade reads it)"

bash "$src/install.sh" --yes
pass "install.sh with dependencies"

command -v curl >/dev/null 2>&1 || fail "curl is not installed (ca upgrade and mail notifications need it)"
pass "curl present"
for t in "${not_wanted[@]}"; do
  command -v "$t" >/dev/null 2>&1 && fail "the installer installed $t, which 2.0 never runs"
done
pass "none of ${not_wanted[*]} installed"

rel="/opt/starwalk-ca/releases/$version"
[[ "$(readlink -f /opt/starwalk-ca/current)" == "$rel" ]] || fail "current does not point at $rel"
# the release directory holds exactly what the tarball shipped, nothing from the checkout
diff <(cd "$src" && find . -mindepth 1 | sort) <(cd "$rel" && find . -mindepth 1 | sort) \
  || fail "the installed release differs from the tarball"
for gone in commands lib/cli.sh node/agent packaging/install-tools.sh packaging/nfpm.yaml; do
  [[ -e "$rel/$gone" ]] && fail "$gone was installed, but 2.0 does not use it"
done
pass "release directory matches the tarball, no 1.2.x code"

ca version | grep -qx "ca v$version" || fail "ca version is not v$version: $(ca version)"
ca-link version | grep -qx "ca-link v$version" || fail "ca-link is not v$version"
pass "ca version, and ca-link has the same"
id ca-link >/dev/null || fail "no 'ca-link' user"
# until a platform is paired there is nothing of the link but the program and the account
[[ ! -e /var/lib/ca-link ]] || fail "/var/lib/ca-link is there without a pairing"
for u in ca-export.service ca-link.service ca-link.timer; do [[ -f /etc/systemd/system/$u ]] || fail "$u is not installed"; done
pass "the accounts"

echo "correct horse battery staple" > "$work/pass"
printf 'name = Install test CA\npassphrase-file = %s\npassphrase-store = file\nno-timer = yes\n' \
  "$work/pass" > "$work/answers"
ca init --answers "$work/answers" --yes
ca doctor --offline --all > "$work/doctor" 2>&1 || true
grep -q "one static binary" "$work/doctor" || { cat "$work/doctor"; fail "ca doctor does not report the static binary"; }
ca pki status >/dev/null || fail "ca pki status after init"
ca template show services nginx >/dev/null || fail "templates are not readable from the release"
pass "ca init, doctor, pki status, templates"

# the rollback path: `ca upgrade --rollback` runs the previous release's own install.sh
bash "$rel/install.sh" --no-deps
ca version | grep -qx "ca v$version" || fail "ca version after re-running the installed install.sh"
ca pki status >/dev/null || fail "the CA is gone after re-running the installed install.sh"
pass "the installed release reinstalls itself (rollback path)"

# upgrade to another release and back: the same tarball relabelled 9.9.9 (lib/core.sh names
# the release; its ca is still this machine's binary, which `ca upgrade` checks)
mkdir -p "$work/next"
cp -a "$src" "$work/next/starwalk-ca-9.9.9"
sed -i 's/^CA_VERSION=".*"$/CA_VERSION="9.9.9"/' "$work/next/starwalk-ca-9.9.9/lib/core.sh"
tar -C "$work/next" -czf "$work/starwalk-ca-9.9.9.tar.gz" starwalk-ca-9.9.9
sha="$(sha256sum "$work/starwalk-ca-9.9.9.tar.gz" | cut -d' ' -f1)"
ca upgrade --file "$work/starwalk-ca-9.9.9.tar.gz" --sha256 "$sha" --yes > "$work/upgrade" 2>&1 \
  || { cat "$work/upgrade"; fail "ca upgrade --file"; }
grep -q "Upgraded $version → 9.9.9" "$work/upgrade" || { cat "$work/upgrade"; fail "ca upgrade did not report the upgrade"; }
[[ "$(readlink /opt/starwalk-ca/current)" == releases/9.9.9 ]] || fail "current is not releases/9.9.9 after the upgrade"
[[ "$(readlink /opt/starwalk-ca/previous)" == "releases/$version" ]] || fail "previous is not releases/$version after the upgrade"
[[ "$(readlink -f /usr/bin/ca)" == /opt/starwalk-ca/releases/9.9.9/ca ]] || fail "/usr/bin/ca → $(readlink -f /usr/bin/ca)"
compgen -G "/var/backups/starwalk-ca/pre-upgrade-$version-to-9.9.9-*.tar" >/dev/null || fail "no state snapshot before the upgrade"
ca pki status >/dev/null || fail "the CA after the upgrade"
pass "ca upgrade --file installs another release with its own installer"

ca upgrade --rollback --yes > "$work/rollback" 2>&1 || { cat "$work/rollback"; fail "ca upgrade --rollback"; }
grep -q "Rolled back to $version" "$work/rollback" || { cat "$work/rollback"; fail "ca upgrade did not report the rollback"; }
[[ "$(readlink /opt/starwalk-ca/current)" == "releases/$version" ]] || fail "current is not releases/$version after the rollback"
[[ "$(readlink /opt/starwalk-ca/previous)" == releases/9.9.9 ]] || fail "previous is not releases/9.9.9 after the rollback"
[[ "$(readlink -f /usr/bin/ca)" == "/opt/starwalk-ca/releases/$version/ca" ]] || fail "/usr/bin/ca → $(readlink -f /usr/bin/ca)"
ca pki status >/dev/null || fail "the CA after the rollback"
pass "ca upgrade --rollback goes back"

# uninstall --purge leaves nothing of the CA behind: not even the audit entry for the uninstall
ca uninstall --purge --yes > "$work/uninstall" 2>&1 || { cat "$work/uninstall"; fail "ca uninstall --purge"; }
for gone in /opt/starwalk-ca /etc/ca /var/lib/ca /usr/bin/ca /usr/bin/ca-link /etc/systemd/system/ca-renew.service.d \
  /etc/systemd/system/ca-export.service /etc/systemd/system/ca-link.service /etc/systemd/system/ca-link.timer; do
  [[ -e "$gone" ]] && fail "$gone is still there after uninstall --purge"
done
for u in ca ca-link; do
  id "$u" >/dev/null 2>&1 && fail "the '$u' user is still there after uninstall --purge"
done
pass "ca uninstall --purge removes everything, the audit entry included"

echo "install-release: all checks passed for $version"
