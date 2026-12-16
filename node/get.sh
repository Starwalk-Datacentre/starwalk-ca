#!/bin/bash
# get.sh — download a signed node installer and run it on this host.
#
#   curl -fsSL https://getca.starwalk.tech/node | sudo bash
#   sudo bash get.sh 2.0.1            # a specific release
#
# The installer is the release asset node-install.sh: node/install.sh, published under one
# fixed name with every release. Its sigstore signature is checked when cosign is installed;
# nothing runs until the check passes. It creates the 'cert' user and /etc/certs, then opens
# the temporary enrollment window (port 2222) that `ca node add` uses.
#
# To refuse to run without a signature check, set CA_REQUIRE_SIGNATURE=1.
# docs/verifying-releases.md covers checking the file by hand.

set -euo pipefail

# marks (docs/output.md): ✔ ▲ ✖ ●, or + ! x * where the locale is not UTF-8
case "${LC_ALL:-${LC_CTYPE:-${LANG:-}}}" in
  *[Uu][Tt][Ff]-8*|*[Uu][Tt][Ff]8*) M_OK="✔" M_WARN="▲" M_ERR="✖" M_INFO="●" ;;
  *) M_OK="+" M_WARN="!" M_ERR="x" M_INFO="*" ;;
esac
REPO="${CA_RELEASE_REPO:-Starwalk-Datacentre/starwalk-ca}"
VERSION="${1:-}"

die() { echo "$M_ERR $*" >&2; exit 1; }
[[ "$EUID" -eq 0 || -n "${CA_GET_NOROOT:-}" ]] || die "Run as root: sudo bash get.sh   (or: curl -fsSL https://getca.starwalk.tech/node | sudo bash)"
command -v curl >/dev/null || die "curl is required"

if [[ -n "$VERSION" ]]; then
  VERSION="${VERSION#v}"
  [[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+([.-][A-Za-z0-9.]+)?$ ]] || die "Not a version: $VERSION"
  base="https://github.com/$REPO/releases/download/v$VERSION"
else
  base="https://github.com/$REPO/releases/latest/download"
fi

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

echo "$M_INFO Downloading the Starwalk CA node installer${VERSION:+ (v$VERSION)}"
curl -fsSL -o "$work/node-install.sh" "$base/node-install.sh" \
  || die "Could not download node-install.sh from $base — releases before the next one do not carry it"

if command -v cosign >/dev/null 2>&1; then
  curl -fsSL -o "$work/node-install.sh.sigstore.json" "$base/node-install.sh.sigstore.json" \
    || die "Could not download the signature — aborting"
  cosign verify-blob --bundle "$work/node-install.sh.sigstore.json" \
    --certificate-identity-regexp "^https://github.com/$REPO/\\.github/workflows/release\\.yml@refs/tags/v" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    "$work/node-install.sh" >/dev/null 2>&1 || die "The node installer's signature does not verify — aborting"
  echo "$M_OK Signature verified (sigstore, built by GitHub Actions in $REPO)"
elif [[ "${CA_REQUIRE_SIGNATURE:-}" == 1 ]]; then
  die "CA_REQUIRE_SIGNATURE=1 but cosign is not installed: install cosign (https://docs.sigstore.dev/cosign/system_config/installation/) and run again"
else
  echo "$M_WARN cosign not installed: running the installer without checking its signature"
  echo "    Install cosign to check it: https://docs.sigstore.dev/cosign/system_config/installation/"
fi

# Not exec: with `curl ... | sudo bash`, bash has read ahead from the pipe, so the
# installer gets an empty stdin instead of waiting for input that will never come.
bash "$work/node-install.sh" </dev/null
