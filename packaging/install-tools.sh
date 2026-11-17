#!/bin/bash
# packaging/install-tools.sh — the two programs the control plane needs that distributions do not
# ship consistently: the step CLI (signs the certificates) and gum (draws `ca tui`).
#
#   sudo bash install-tools.sh [step] [gum]       (no argument: both)
#
# Each is installed to /usr/local/bin only when it is not on PATH yet, from the project's own
# release archive, and only after its SHA-256 matches the value pinned below. A mismatch installs
# nothing. Used by install.sh and by the .deb/.rpm postinstall, so a tarball install and a package
# install end up the same. Exit status: 0 everything asked for is present, 1 something is not.
#
#   CA_SKIP_TOOLS=1   install nothing (air-gapped hosts: put step and gum on PATH yourself)

set -uo pipefail

STEP_VERSION="0.28.7"
declare -A STEP_SHA256=(
  [amd64]="52e586351a2e05342a53fbaa9f91ce7b11622872a8a7a68ec27e9198d2d03460"
  [arm64]="6f095e707217e1ee56730bfdb1aef0b4003f5ad15f02b728a5d10b7e9c23e4cf"
)
GUM_VERSION="2.0.2"
declare -A GUM_SHA256=(
  [x86_64]="d842e06d93dbed90af48cb8dd10698db6f22e331fc40346bb37bbc753109edc2"
  [arm64]="8ebf8b54ec1e8c81f2bb58b59ff9b70998186a4d11375f0cf357b80e0ccfa1d5"
)
BIN_DIR="${CA_TOOLS_BIN_DIR:-/usr/local/bin}"

say()  { printf '[tools] %s\n' "$*"; }
warn() { printf '[tools] WARNING: %s\n' "$*" >&2; }

# _fetch <url> <sha256> <file> — download, then verify; nothing is kept on a mismatch
_fetch() {
  local url="$1" sha="$2" out="$3"
  curl -fsSL --retry 2 --connect-timeout 10 --max-time 180 -o "$out" "$url" || { warn "download failed: $url"; return 1; }
  echo "$sha  $out" | sha256sum -c --quiet - 2>/dev/null || { warn "$url does not match the pinned SHA-256 — not installing it"; return 1; }
}

_arch() { uname -m; }

install_step() {
  if command -v step >/dev/null 2>&1; then say "step CLI present: $(step version 2>/dev/null | head -1)"; return 0; fi
  local arch tmp
  case "$(_arch)" in
    x86_64)  arch=amd64 ;;
    aarch64) arch=arm64 ;;
    *) warn "no step build pinned for $(_arch) — install the step CLI yourself (https://smallstep.com/docs/step-cli/installation)"; return 1 ;;
  esac
  tmp="$(mktemp -d)"
  say "installing step CLI v$STEP_VERSION ($arch)"
  if _fetch "https://dl.smallstep.com/gh-release/cli/gh-release-header/v${STEP_VERSION}/step_linux_${STEP_VERSION}_${arch}.tar.gz" \
            "${STEP_SHA256[$arch]}" "$tmp/step.tgz" \
     && tar -xzf "$tmp/step.tgz" -C "$tmp" && install -D -m 755 "$tmp/step_${STEP_VERSION}/bin/step" "$BIN_DIR/step"; then
    rm -rf "$tmp"; say "step CLI installed: $BIN_DIR/step"; return 0
  fi
  rm -rf "$tmp"; return 1
}

install_gum() {
  if command -v gum >/dev/null 2>&1; then say "gum present: $(gum --version 2>/dev/null | head -1)"; return 0; fi
  local arch tmp
  case "$(_arch)" in
    x86_64)  arch=x86_64 ;;
    aarch64) arch=arm64 ;;
    *) warn "no gum build pinned for $(_arch) — 'ca tui' needs gum (https://github.com/charmbracelet/gum#installation)"; return 1 ;;
  esac
  tmp="$(mktemp -d)"
  say "installing gum v$GUM_VERSION ($arch) for 'ca tui'"
  if _fetch "https://github.com/charmbracelet/gum/releases/download/v${GUM_VERSION}/gum_${GUM_VERSION}_Linux_${arch}.tar.gz" \
            "${GUM_SHA256[$arch]}" "$tmp/gum.tgz" \
     && tar -xzf "$tmp/gum.tgz" -C "$tmp" && install -D -m 755 "$tmp/gum_${GUM_VERSION}_Linux_${arch}/gum" "$BIN_DIR/gum"; then
    rm -rf "$tmp"; say "gum installed: $BIN_DIR/gum"; return 0
  fi
  rm -rf "$tmp"; return 1
}

main() {
  if [[ -n "${CA_SKIP_TOOLS:-}" ]]; then say "CA_SKIP_TOOLS is set — installing nothing"; return 0; fi
  [[ $# -gt 0 ]] || set -- step gum
  local t rc=0
  for t in "$@"; do
    case "$t" in
      step) install_step || rc=1 ;;
      gum)  install_gum  || rc=1 ;;
      *) warn "unknown tool '$t' (step, gum)"; rc=1 ;;
    esac
  done
  return "$rc"
}

# executed, not sourced
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then main "$@"; fi
