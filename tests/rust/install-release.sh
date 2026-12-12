#!/bin/bash
# tests/rust/install-release.sh — a 2.0 release tarball installed the way a user installs it,
# on a bare host: install.sh must add curl (if missing) and nothing else, copy only the files
# 2.0 uses, and leave a working `ca` behind. Then the installed release's own install.sh is run
# again, as `ca upgrade --rollback` runs it, and must work from the installed copy alone.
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
pass "ca version"

echo "correct horse battery staple" > "$work/pass"
printf 'name = Install test CA\npassphrase-file = %s\npassphrase-store = file\nno-timer = yes\n' \
  "$work/pass" > "$work/answers"
ca init --answers "$work/answers" --yes
ca doctor --offline > "$work/doctor" 2>&1 || true
grep -q "one static binary" "$work/doctor" || { cat "$work/doctor"; fail "ca doctor does not report the static binary"; }
ca pki status >/dev/null || fail "ca pki status after init"
ca template show services nginx >/dev/null || fail "templates are not readable from the release"
pass "ca init, doctor, pki status, templates"

# the rollback path: `ca upgrade --rollback` runs the previous release's own install.sh
bash "$rel/install.sh" --no-deps
ca version | grep -qx "ca v$version" || fail "ca version after re-running the installed install.sh"
ca pki status >/dev/null || fail "the CA is gone after re-running the installed install.sh"
pass "the installed release reinstalls itself (rollback path)"

echo "install-release: all checks passed for $version"
