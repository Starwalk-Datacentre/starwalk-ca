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

# >>> installer output: the same block is in install.sh, packaging/get.sh, node/get.sh and
# node/install.sh (tests/unit/installer-ui.bats checks they match). docs/output.md has the rules.
# Steps are numbered ([2/5] ✔ Installing v2.1.0), with a spinner on a terminal and plain lines
# when piped or in CI. The output of system tools is kept (quiet) and shown only when one fails.
if [[ -t 1 && -z "${NO_COLOR:-}" ]]; then
  RED=$'\033[31m' GREEN=$'\033[32m' YELLOW=$'\033[33m' DIM=$'\033[2m' BOLD=$'\033[1m' RESET=$'\033[0m'
else
  RED="" GREEN="" YELLOW="" DIM="" BOLD="" RESET=""
fi
# marks: ✔ ▲ ✖ ●, or + ! x * where the locale is not UTF-8
case "${LC_ALL:-${LC_CTYPE:-${LANG:-}}}" in
  *[Uu][Tt][Ff]-8*|*[Uu][Tt][Ff]8*) M_OK="✔" M_WARN="▲" M_ERR="✖" M_INFO="●" UI_FRAMES="⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏" ;;
  *) M_OK="+" M_WARN="!" M_ERR="x" M_INFO="*" UI_FRAMES="|/-\\" ;;
esac
UI_SPIN=false
[[ -t 1 && "${TERM:-dumb}" != dumb && -z "${CI:-}" ]] && UI_SPIN=true
UI_STEP="${CA_UI_STEP:-0}" UI_TOTAL="${CA_UI_TOTAL:-0}" UI_TITLE="" UI_PID="" UI_LATER=()

ui_label() { if (( UI_TOTAL > 0 )); then printf '[%s/%s] ' "$UI_STEP" "$UI_TOTAL"; fi; }
ui_spin_stop() {
  [[ -n "$UI_PID" ]] || return 0
  kill "$UI_PID" 2>/dev/null || true
  { wait "$UI_PID"; } 2>/dev/null || true
  UI_PID=""
  printf '\r\033[K'
}
ui_spin_start() {
  [[ "$UI_SPIN" == true ]] || return 0
  ui_spin_stop
  (
    i=0
    while :; do
      printf '\r\033[K%s%s%s %s' "$(ui_label)" "${UI_FRAMES:i%${#UI_FRAMES}:1}" "${RESET}" "$UI_TITLE"
      i=$((i + 1)); sleep 0.1
    done
  ) &
  UI_PID=$!
}
# step <title>: a step begins (the spinner runs until stepdone)
step() { UI_STEP=$((UI_STEP + 1)); UI_TITLE="$1"; ui_spin_start; }
# stepdone [detail]: the step is over; the notes and warnings it collected follow its line
stepdone() {
  ui_spin_stop
  printf '%s%s%s%s %s' "$(ui_label)" "$GREEN" "$M_OK" "$RESET" "$UI_TITLE"
  [[ -z "${1:-}" ]] || printf '  %s%s%s' "$DIM" "$1" "$RESET"
  printf '\n'
  local i
  for (( i = 0; i < ${#UI_LATER[@]}; i++ )); do
    case "${UI_LATER[i]}" in
      W*) echo "    ${YELLOW}${M_WARN}${RESET} ${UI_LATER[i]#W}" >&2 ;;
      *)  echo "    ${DIM}${M_INFO}${RESET} ${UI_LATER[i]#N}" ;;
    esac
  done
  UI_LATER=()
}
# a line for what happened in the step, printed under its line
ui_note() { UI_LATER+=("N$*"); }
ui_warn() { UI_LATER+=("W$*"); }
# a heading, and a line that says it worked
ui_title() { echo "${BOLD}$*${RESET}"; }
ui_done()  { echo "${GREEN}${M_OK}${RESET} ${BOLD}$*${RESET}"; }
fail()    { ui_spin_stop; echo "${RED}${M_ERR}${RESET} $*" >&2; exit 1; }
# quiet <command...>: runs it with its output kept; shown, indented, only if it fails
quiet() {
  local out rc=0
  out="$("$@" 2>&1)" || rc=$?
  (( rc == 0 )) && return 0
  ui_spin_stop
  echo "${RED}${M_ERR}${RESET} ${UI_TITLE:+$UI_TITLE: }$1 failed (exit $rc)" >&2
  [[ -z "$out" ]] || printf '%s\n' "$out" | sed 's/^/    /' >&2
  exit 1
}
ui_cleanup() { ui_spin_stop; }
trap ui_cleanup EXIT
# <<< installer output

REPO="${CA_RELEASE_REPO:-Starwalk-Datacentre/starwalk-ca}"
VERSION="${1:-}"

die() { fail "$@"; }
UI_TOTAL=7   # get.sh: 3 steps, then install.sh: 4
[[ "$EUID" -eq 0 || -n "${CA_GET_NOROOT:-}" ]] || die "Run as root: sudo bash get.sh"   # CA_GET_NOROOT: tests
command -v curl >/dev/null || die "curl is required"
command -v sha256sum >/dev/null || die "sha256sum is required"

TOKEN="${GITHUB_TOKEN:-${GH_TOKEN:-}}"
API="https://api.github.com/repos/$REPO"
# Every curl call: a connection that does not open within 10 s is dropped, a transfer that stalls for a
# minute is dropped, and each is tried up to 3 more times. GitHub's download host answers on several
# addresses. Where one of them does not answer, curl waits a minute or more on it before it tries the
# next, and the install looks stuck.
CURL_OPTS=(--connect-timeout 10 --retry 3 --retry-delay 2 --speed-limit 1024 --speed-time 60)
HELP="https://github.com/$REPO/blob/main/docs/install.md#if-a-download-hangs"
# api_get <path> — the API with the token (when there is one)
api_get() {
  if [[ -n "$TOKEN" ]]; then curl -fsSL "${CURL_OPTS[@]}" -H "Authorization: Bearer $TOKEN" -H "Accept: application/vnd.github+json" "$API/$1"
  else curl -fsSL "${CURL_OPTS[@]}" "$API/$1"; fi
}

if [[ -n "$TOKEN" ]]; then command -v jq >/dev/null || die "jq is required with a token (apt install jq / dnf install jq)"; fi

# latest_tag — the tag of the newest release that is not a pre-release. github.com answers
# releases/latest with a redirect to that release's page. That is not the API, which without a token
# allows 60 calls an hour for one address, shared by every machine behind the same NAT. The same
# order as `ca upgrade` (crates/ca-cli/src/cmd/upgrade.rs, latest): the redirect, then the API. With
# a token only the API is asked: a private repository has no release page to read without it.
latest_tag() {
  local url
  if [[ -z "$TOKEN" ]]; then
    url="$(curl -fsSIL "${CURL_OPTS[@]}" -o /dev/null -w '%{url_effective}' \
      "https://github.com/$REPO/releases/latest" 2>/dev/null)" || url=""
    if [[ "$url" == */releases/tag/* ]]; then echo "${url##*/releases/tag/}"; return; fi
  fi
  api_get releases/latest | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | head -1
}

step "Finding the release"
if [[ -z "$VERSION" ]]; then
  VERSION="$(latest_tag)" || VERSION=""
  [[ -n "$VERSION" ]] \
    || die "Could not find the latest release on GitHub. Name it yourself (sudo bash get.sh X.Y.Z). If it keeps timing out: $HELP"
fi
VERSION="${VERSION#v}"
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+([.-][A-Za-z0-9.]+)?$ ]] || die "Not a version: $VERSION"
# 2.0.0 and later only, the same rule as `ca upgrade` (crates/ca-cli/src/cmd/upgrade.rs, supported)
[[ "$VERSION" == 2.0.0 || "$(printf '%s\n' "$VERSION" 2.0.0 | sort -V | head -1)" != "$VERSION" ]] \
  || die "$VERSION is older than 2.0.0: get.sh installs 2.0.0 and later"
arch="$(uname -m)"
case "$arch" in
  x86_64|aarch64) ;;
  *) die "No StarWalk CA release for architecture '$arch' (x86_64 and aarch64 only)" ;;
esac
stepdone "v$VERSION for $arch"

work="$(mktemp -d)"
trap 'ui_cleanup; rm -rf "$work"' EXIT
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
    curl -fsSL "${CURL_OPTS[@]}" -H "Authorization: Bearer $TOKEN" -H "Accept: application/octet-stream" -o "$work/$1" "$API/releases/assets/$id"
  else
    curl -fsSL "${CURL_OPTS[@]}" -o "$work/$1" "$base/$1"
  fi
}

step "Downloading v$VERSION"
fetch "$name"      || die "Could not download $name. If it keeps timing out: $HELP"
fetch SHA256SUMS   || die "Could not download SHA256SUMS. If it keeps timing out: $HELP"
stepdone "$name"

# cosign_ready: may this cosign check the signature? Before 2.6.5, and from 3.0.0 to 3.1.2, cosign can be
# fooled by a swapped signature file, whoever it is told to expect (GHSA-fx35-mq7g-6g98). Versions 2.4 to
# 2.6.4 are safe when told to read only the newer signature format, so COSIGN_FORM is then that option.
# They are known by having it, switched off: the packages of Debian and Ubuntu give their version as
# "devel". From 3.0 on it is switched on and does not help. Anything else is not trusted with the check,
# and COSIGN_WHY says why.
COSIGN_FORM="" COSIGN_WHY=""
cosign_ready() {
  local version help
  version="$(cosign version 2>/dev/null | awk '$1 == "GitVersion:" { print $2 }')" || true
  version="${version#v}"
  if [[ "$version" == [0-9]* ]]; then COSIGN_WHY="The cosign on this host ($version)"
  else COSIGN_WHY="The cosign on this host gives no version number, and some versions"; fi
  COSIGN_WHY+=" can be fooled by a swapped signature file (GHSA-fx35-mq7g-6g98). Install 3.1.3 or later, or 2.6.5 or later (https://docs.sigstore.dev/cosign/system_config/installation/), and run again"
  case "$version" in
    2.6.[5-9]* | 2.6.[1-9][0-9]* | 2.[7-9]* | 2.[1-9][0-9]*) return 0 ;;
    3.1.[3-9]* | 3.1.[1-9][0-9]* | 3.[2-9]* | 3.[1-9][0-9]* | [4-9].* | [1-9][0-9]*.*) return 0 ;;
    3.*) return 1 ;;
  esac
  help="$(cosign verify-blob --help 2>&1)" || true
  [[ "$help" == *"--new-bundle-format=false"* ]] || return 1
  COSIGN_FORM="--new-bundle-format"
}

step "Verifying the download"
if command -v cosign >/dev/null 2>&1; then
  cosign_ready || die "$COSIGN_WHY"
  fetch SHA256SUMS.sigstore.json || die "Could not download the signature. If it keeps timing out: $HELP"
  cosign verify-blob ${COSIGN_FORM:+"$COSIGN_FORM"} --bundle "$work/SHA256SUMS.sigstore.json" \
    --certificate-identity-regexp "^https://github.com/$REPO/\.github/workflows/release\.yml@refs/tags/v" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    "$work/SHA256SUMS" >/dev/null 2>&1 || die "SHA256SUMS signature does not verify — aborting"
  VERIFIED="checksum and sigstore signature (built by GitHub Actions in $REPO)"
elif [[ "${CA_REQUIRE_SIGNATURE:-}" == 1 ]]; then
  die "CA_REQUIRE_SIGNATURE=1 but cosign is not installed: install cosign (https://docs.sigstore.dev/cosign/system_config/installation/) and run again"
else
  VERIFIED="checksum only"
  ui_warn "cosign is not installed: verifying checksums only (install cosign to verify the signature)"
fi

(cd "$work" && grep " $name\$" SHA256SUMS | sha256sum -c --quiet -) || die "Checksum mismatch — aborting"
stepdone "$VERIFIED"

tar -xzf "$work/$name" -C "$work"
export CA_UI_STEP=3 CA_UI_TOTAL=7
exec bash "$work/starwalk-ca-$VERSION/install.sh"
