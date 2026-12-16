#!/bin/bash
# get.sh — download a verified Starwalk CA release and run its installer.
#
#   curl -fsSL https://getca.starwalk.tech -o get.sh
#   less get.sh            # read it first
#   sudo bash get.sh       # latest release   (or: sudo bash get.sh 2.0.1)
#
# It installs 2.0.0 or later: the tarball for this machine's architecture
# (x86_64 or aarch64), checked against the release's SHA256SUMS, and SHA256SUMS
# against its sigstore signature when cosign is installed (recommended).
# Nothing is executed until both checks pass.
#
# To refuse to install without a signature check (for example in a hardened image build),
# set CA_REQUIRE_SIGNATURE=1: get.sh then stops when cosign is not installed.
# docs/verifying-releases.md covers checking provenance and SBOMs as well.
#
# Private repository: set GITHUB_TOKEN (or GH_TOKEN) to a token that can read the repo's contents;
# assets are then fetched through the API (needs jq). Fetch get.sh itself with the same token.

set -euo pipefail

# marks (docs/output.md): ✔ ▲ ✖ ●, or + ! x * where the locale is not UTF-8
case "${LC_ALL:-${LC_CTYPE:-${LANG:-}}}" in
  *[Uu][Tt][Ff]-8*|*[Uu][Tt][Ff]8*) M_OK="✔" M_WARN="▲" M_ERR="✖" M_INFO="●" ;;
  *) M_OK="+" M_WARN="!" M_ERR="x" M_INFO="*" ;;
esac
REPO="${CA_RELEASE_REPO:-Starwalk-Datacentre/starwalk-ca}"
VERSION="${1:-}"

die() { echo "$M_ERR $*" >&2; exit 1; }
[[ "$EUID" -eq 0 || -n "${CA_GET_NOROOT:-}" ]] || die "Run as root: sudo bash get.sh"   # CA_GET_NOROOT: tests
command -v curl >/dev/null || die "curl is required"
command -v sha256sum >/dev/null || die "sha256sum is required"

TOKEN="${GITHUB_TOKEN:-${GH_TOKEN:-}}"
API="https://api.github.com/repos/$REPO"
# api_get <path> — the API with the token (when there is one)
api_get() {
  if [[ -n "$TOKEN" ]]; then curl -fsSL -H "Authorization: Bearer $TOKEN" -H "Accept: application/vnd.github+json" "$API/$1"
  else curl -fsSL "$API/$1"; fi
}

if [[ -n "$TOKEN" ]]; then command -v jq >/dev/null || die "jq is required with a token (apt install jq / dnf install jq)"; fi

if [[ -z "$VERSION" ]]; then
  VERSION="$(api_get releases/latest | sed -n 's/.*"tag_name": *"v\{0,1\}\([^"]*\)".*/\1/p' | head -1)"
  [[ -n "$VERSION" ]] || die "Could not determine the latest release"
fi
VERSION="${VERSION#v}"
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+([.-][A-Za-z0-9.]+)?$ ]] || die "Not a version: $VERSION"
# 2.0.0 and later only, the same rule as `ca upgrade` (crates/ca-cli/src/cmd/upgrade.rs, supported)
[[ "$VERSION" == 2.0.0 || "$(printf '%s\n' "$VERSION" 2.0.0 | sort -V | head -1)" != "$VERSION" ]] \
  || die "$VERSION is older than 2.0.0: get.sh installs 2.0.0 and later"
arch="$(uname -m)"
case "$arch" in
  x86_64|aarch64) ;;
  *) die "No Starwalk CA release for architecture '$arch' (x86_64 and aarch64 only)" ;;
esac

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
base="https://github.com/$REPO/releases/download/v$VERSION"
# `ca` is a compiled static binary, so one tarball per architecture; it unpacks to
# starwalk-ca-$VERSION/ whatever the architecture
name="starwalk-ca-$VERSION-$arch.tar.gz"

# fetch <asset name> — into $work. Public repositories are plain downloads; with a token the
# asset goes through the API, which is the only way to read a private release.
if [[ -n "$TOKEN" ]]; then api_get "releases/tags/v$VERSION" > "$work/release.json" || die "No release v$VERSION in $REPO (or the token cannot read it)"; fi
fetch() {
  local id
  if [[ -n "$TOKEN" ]]; then
    id="$(jq -r --arg n "$1" '.assets[]? | select(.name == $n) | .id' "$work/release.json")"
    [[ -n "$id" ]] || return 1
    curl -fsSL -H "Authorization: Bearer $TOKEN" -H "Accept: application/octet-stream" -o "$work/$1" "$API/releases/assets/$id"
  else
    curl -fsSL -o "$work/$1" "$base/$1"
  fi
}

echo "$M_INFO Downloading Starwalk CA v$VERSION"
fetch "$name"      || die "Could not download $name"
fetch SHA256SUMS   || die "Could not download SHA256SUMS"

if command -v cosign >/dev/null 2>&1; then
  fetch SHA256SUMS.sigstore.json || die "Could not download the signature"
  cosign verify-blob --bundle "$work/SHA256SUMS.sigstore.json" \
    --certificate-identity-regexp "^https://github.com/$REPO/\.github/workflows/release\.yml@refs/tags/v" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    "$work/SHA256SUMS" >/dev/null 2>&1 || die "SHA256SUMS signature does not verify — aborting"
  echo "$M_OK Signature verified (sigstore, built by GitHub Actions in $REPO)"
elif [[ "${CA_REQUIRE_SIGNATURE:-}" == 1 ]]; then
  die "CA_REQUIRE_SIGNATURE=1 but cosign is not installed: install cosign (https://docs.sigstore.dev/cosign/system_config/installation/) and run again"
else
  echo "$M_WARN cosign not installed: verifying checksums only (install cosign to verify the signature)"
fi

(cd "$work" && grep " $name\$" SHA256SUMS | sha256sum -c --quiet -) || die "Checksum mismatch — aborting"
echo "$M_OK Checksum verified"

tar -xzf "$work/$name" -C "$work"
exec bash "$work/starwalk-ca-$VERSION/install.sh"
