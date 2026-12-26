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
#   ca-link            the program that sends snapshots to a paired platform (ca link starts it),
#                      taken from beside <ca binary>
#   install.sh         the installer (get.sh and `ca upgrade` run it)
#   lib/core.sh        one line, CA_VERSION="<version>", that labels the release: install.sh and
#                      every `ca upgrade` since 2.0.0 (upgrade.rs, release_version) read it
#   node/install.sh    opens a node's enrollment window (README: copied to each node)
#   packaging/         systemd units, sysusers.d, tmpfiles.d, repair-credential.sh,
#                      restore-timers.sh (install.sh and `ca doctor` use them)
#   templates/, docs/, completions/ (written by `ca completion`), README.md, LICENSE, NOTICE, THIRD_PARTY_LICENSES.md,
#                      CHANGELOG.md, SECURITY.md
#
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

link="$(dirname "$bin")/ca-link"
[[ "$(LC_ALL=C head -c 4 "$link" 2>/dev/null || true)" == $'\177ELF' ]] || { echo "No compiled ca-link beside $bin" >&2; exit 64; }
cp "$bin" "$stage/ca"
cp "$link" "$stage/ca-link"
cp "$root/install.sh" "$stage/"
# the release's label (see above): install.sh and every `ca upgrade` since 2.0.0 read this one line
printf '%s\n' '# The release this tarball is: read by install.sh and by `ca upgrade`. Nothing runs this file.' \
  "CA_VERSION=\"$version\"" > "$stage/lib/core.sh"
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
CA_HOME="$tmp/ca-home" "$bin" completion fish > "$stage/completions/ca.fish"
for f in README.md LICENSE NOTICE THIRD_PARTY_LICENSES.md CHANGELOG.md SECURITY.md; do cp "$root/$f" "$stage/"; done

find "$stage" -type d -exec chmod 755 {} +
find "$stage" -type f -exec chmod 644 {} +
chmod 755 "$stage/ca" "$stage/ca-link" "$stage/install.sh" "$stage/node/install.sh" "$stage"/packaging/*.sh

mkdir -p "$out"
tar -C "$tmp" --owner=0 --group=0 --numeric-owner --sort=name -czf "$out/starwalk-ca-$version-$arch.tar.gz" "starwalk-ca-$version"
echo "$out/starwalk-ca-$version-$arch.tar.gz"
