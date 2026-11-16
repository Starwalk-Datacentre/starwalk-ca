#!/bin/bash
# get.sh — download a verified ca-control-plane release and run its installer.
#
#   curl -fsSLO https://raw.githubusercontent.com/Starwalk-Datacentre/CA-Control-Plane/main/packaging/get.sh
#   less get.sh            # read it first
#   sudo bash get.sh       # latest release   (or: sudo bash get.sh 0.3.0)
#
# The tarball is checked against the release's SHA256SUMS, and SHA256SUMS
# against its sigstore signature when cosign is installed (recommended).
# Nothing is executed until both checks pass.

set -euo pipefail
REPO="${CA_RELEASE_REPO:-Starwalk-Datacentre/CA-Control-Plane}"
VERSION="${1:-}"

die() { echo "[✗] $*" >&2; exit 1; }
[[ "$EUID" -eq 0 ]] || die "Run as root: sudo bash get.sh"
command -v curl >/dev/null || die "curl is required"
command -v sha256sum >/dev/null || die "sha256sum is required"

if [[ -z "$VERSION" ]]; then
  VERSION="$(curl -fsSL "https://api.github.com/repos/$REPO/releases/latest" | sed -n 's/.*"tag_name": *"v\{0,1\}\([^"]*\)".*/\1/p' | head -1)"
  [[ -n "$VERSION" ]] || die "Could not determine the latest release"
fi
VERSION="${VERSION#v}"
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+([.-][A-Za-z0-9.]+)?$ ]] || die "Not a version: $VERSION"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
base="https://github.com/$REPO/releases/download/v$VERSION"
name="ca-control-plane-$VERSION.tar.gz"

echo "[*] Downloading ca-control-plane v$VERSION"
curl -fsSL -o "$work/$name"      "$base/$name"
curl -fsSL -o "$work/SHA256SUMS" "$base/SHA256SUMS"

if command -v cosign >/dev/null 2>&1; then
  curl -fsSL -o "$work/SHA256SUMS.sigstore.json" "$base/SHA256SUMS.sigstore.json"
  cosign verify-blob --bundle "$work/SHA256SUMS.sigstore.json" \
    --certificate-identity-regexp "^https://github.com/$REPO/\.github/workflows/release\.yml@refs/tags/v" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    "$work/SHA256SUMS" >/dev/null 2>&1 || die "SHA256SUMS signature does not verify — aborting"
  echo "[✓] Signature verified (sigstore, built by GitHub Actions in $REPO)"
else
  echo "[!] cosign not installed: verifying checksums only (install cosign to verify the signature)"
fi

(cd "$work" && grep " $name\$" SHA256SUMS | sha256sum -c --quiet -) || die "Checksum mismatch — aborting"
echo "[✓] Checksum verified"

tar -xzf "$work/$name" -C "$work"
exec bash "$work/ca-control-plane-$VERSION/install.sh"
