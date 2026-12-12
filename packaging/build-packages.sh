#!/bin/bash
# packaging/build-packages.sh — the .deb and .rpm for one architecture of a 2.0 release, built from
# its release tarball (packaging/release-tarball.sh) with packaging/nfpm-2.0.yaml:
#   bash packaging/build-packages.sh <starwalk-ca-<version>-<arch>.tar.gz> <out dir>
# Writes <out>/starwalk-ca_<version>_<amd64|arm64>.deb and
# <out>/starwalk-ca-<version>-1.<x86_64|aarch64>.rpm, the names `ca upgrade` looks for.
# Needs nfpm on PATH.
set -euo pipefail
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
tarball="${1:-}" out="${2:-}"
if [[ -z "$tarball" || -z "$out" ]]; then
  sed -n '3p' "${BASH_SOURCE[0]}" | sed 's/^# *//' >&2
  exit 64
fi
command -v nfpm >/dev/null || { echo "build-packages: nfpm is not installed" >&2; exit 69; }

name="$(basename "$tarball")"
[[ "$name" =~ ^starwalk-ca-([0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?)-(x86_64|aarch64)\.tar\.gz$ ]] \
  || { echo "build-packages: $name is not a 2.0 release tarball name" >&2; exit 64; }
version="${BASH_REMATCH[1]}"
case "${BASH_REMATCH[3]}" in
  x86_64) arch=amd64 ;;
  aarch64) arch=arm64 ;;
esac

mkdir -p "$out"
out="$(cd "$out" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
tar -xzf "$tarball" -C "$work"
src="$work/starwalk-ca-$version"
[[ -x "$src/ca" ]] || { echo "build-packages: $name has no ca at starwalk-ca-$version/ca" >&2; exit 65; }
# the maintainer scripts come from this checkout; the tarball does not ship them
mkdir -p "$src/packaging/scripts"
cp "$REPO"/packaging/scripts/*.sh "$src/packaging/scripts/"

for p in deb rpm; do
  (cd "$src" && VERSION="$version" ARCH="$arch" nfpm package -f "$REPO/packaging/nfpm-2.0.yaml" -p "$p" -t "$out/")
done
ls -1 "$out"/starwalk-ca_"$version"_"$arch".deb "$out"/starwalk-ca-"$version"-1.*.rpm
