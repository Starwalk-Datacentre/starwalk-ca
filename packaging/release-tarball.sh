#!/bin/bash
# packaging/release-tarball.sh — lay out and pack one 2.0 release tarball.
#
#   bash packaging/release-tarball.sh <version> <arch> <ca binary> <out dir>
#
# Writes <out dir>/starwalk-ca-<version>-<arch>.tar.gz, which unpacks to
# starwalk-ca-<version>/ and holds only what a 2.0 install uses:
#
#   ca                 the static binary (it carries the templates, node
#                      agent and remote scripts itself)
#   install.sh         the installer (get.sh and `ca upgrade` run it)
#   lib/core.sh        its CA_VERSION line labels the release: install.sh and every 2.0
#                      `ca upgrade` (upgrade.rs, release_version) read it, so it stays
#   node/install.sh    opens a node's enrollment window (README: copied to each node)
#   packaging/         systemd units, sysusers.d, tmpfiles.d, repair-credential.sh,
#                      restore-timers.sh (install.sh and `ca doctor` use them)
#   templates/, docs/, completions/ (written by `ca completion`), README.md, LICENSE, NOTICE, THIRD_PARTY_LICENSES.md,
#                      CHANGELOG.md, SECURITY.md
#
# None of the 1.2.x Bash implementation (commands/, the rest of lib/, node/agent/)
# and none of packaging/install-tools.sh (step and gum) goes in.
# Used by CI (rust.yml, job install) and meant for release.yml.

set -euo pipefail

[[ $# -eq 4 ]] || { sed -n '4p' "$0" >&2; exit 64; }
version="$1" arch="$2" bin="$3" out="$4"
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+([.-][A-Za-z0-9.]+)?$ ]] || { echo "Not a version: $version" >&2; exit 64; }
case "$arch" in x86_64|aarch64) ;; *) echo "Not an architecture: $arch (x86_64 or aarch64)" >&2; exit 64 ;; esac
[[ "$(LC_ALL=C head -c 4 "$bin" 2>/dev/null || true)" == $'\177ELF' ]] || { echo "Not a compiled ca: $bin" >&2; exit 64; }

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
stage="$tmp/starwalk-ca-$version"
mkdir -p "$stage/lib" "$stage/node" "$stage/packaging"

cp "$bin" "$stage/ca"
cp "$root/install.sh" "$stage/"
# the release's label (see above): the Bash code around the line is never run by 2.0
sed "s/^CA_VERSION=\".*\"\$/CA_VERSION=\"$version\"/" "$root/lib/core.sh" > "$stage/lib/core.sh"
grep -qx "CA_VERSION=\"$version\"" "$stage/lib/core.sh" || { echo "lib/core.sh has no CA_VERSION line" >&2; exit 1; }
cp "$root/node/install.sh" "$stage/node/"
cp -R "$root/packaging/systemd" "$root/packaging/sysusers.d" "$root/packaging/tmpfiles.d" "$stage/packaging/"
cp "$root/packaging/repair-credential.sh" "$root/packaging/restore-timers.sh" "$stage/packaging/"
cp -R "$root/templates" "$root/docs" "$stage/"
# the shell completions come from the binary being released, so they match its flags exactly
mkdir -p "$stage/completions"
[[ -x "$bin" ]] || chmod +x "$bin"   # an artifact downloaded in CI has lost its mode
# CA_HOME makes it a single-directory install, so `ca` asks for no `ca` system user (this host
# need not have one); the scripts do not read it
CA_HOME="$tmp/ca-home" "$bin" completion bash > "$stage/completions/ca.bash"
CA_HOME="$tmp/ca-home" "$bin" completion zsh > "$stage/completions/_ca"
for f in README.md LICENSE NOTICE THIRD_PARTY_LICENSES.md CHANGELOG.md SECURITY.md; do cp "$root/$f" "$stage/"; done

find "$stage" -type d -exec chmod 755 {} +
find "$stage" -type f -exec chmod 644 {} +
chmod 755 "$stage/ca" "$stage/install.sh" "$stage/node/install.sh" "$stage"/packaging/*.sh

mkdir -p "$out"
tar -C "$tmp" --owner=0 --group=0 --numeric-owner --sort=name -czf "$out/starwalk-ca-$version-$arch.tar.gz" "starwalk-ca-$version"
echo "$out/starwalk-ca-$version-$arch.tar.gz"
