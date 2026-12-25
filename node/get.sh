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
UI_TOTAL=6   # get.sh: 2 steps, then node/install.sh: 4
[[ "$EUID" -eq 0 || -n "${CA_GET_NOROOT:-}" ]] || die "Run as root: sudo bash get.sh   (or: curl -fsSL https://getca.starwalk.tech/node | sudo bash)"
command -v curl >/dev/null || die "curl is required"

# Every curl call: a connection that does not open within 10 s is dropped, a transfer that stalls for a
# minute is dropped, and each is tried up to 3 more times. GitHub's download host answers on several
# addresses. Where one of them does not answer, curl waits a minute or more on it before it tries the
# next, and the install looks stuck (docs/install.md, "If a download hangs").
CURL_OPTS=(--connect-timeout 10 --retry 3 --retry-delay 2 --speed-limit 1024 --speed-time 60)

if [[ -n "$VERSION" ]]; then
  VERSION="${VERSION#v}"
  [[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+([.-][A-Za-z0-9.]+)?$ ]] || die "Not a version: $VERSION"
  base="https://github.com/$REPO/releases/download/v$VERSION"
else
  base="https://github.com/$REPO/releases/latest/download"
fi

work="$(mktemp -d)"
trap 'ui_cleanup; rm -rf "$work"' EXIT

step "Downloading the node installer${VERSION:+ (v$VERSION)}"
curl -fsSL "${CURL_OPTS[@]}" -o "$work/node-install.sh" "$base/node-install.sh" \
  || die "Could not download node-install.sh from $base — releases before the next one do not carry it"
stepdone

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

step "Verifying the node installer"
if command -v cosign >/dev/null 2>&1; then
  cosign_ready || die "$COSIGN_WHY"
  curl -fsSL "${CURL_OPTS[@]}" -o "$work/node-install.sh.sigstore.json" "$base/node-install.sh.sigstore.json" \
    || die "Could not download the signature — aborting"
  cosign verify-blob ${COSIGN_FORM:+"$COSIGN_FORM"} --bundle "$work/node-install.sh.sigstore.json" \
    --certificate-identity-regexp "^https://github.com/$REPO/\\.github/workflows/release\\.yml@refs/tags/v" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    "$work/node-install.sh" >/dev/null 2>&1 || die "The node installer's signature does not verify — aborting"
  stepdone "sigstore signature (built by GitHub Actions in $REPO)"
elif [[ "${CA_REQUIRE_SIGNATURE:-}" == 1 ]]; then
  die "CA_REQUIRE_SIGNATURE=1 but cosign is not installed: install cosign (https://docs.sigstore.dev/cosign/system_config/installation/) and run again"
else
  ui_warn "cosign is not installed: running the installer without checking its signature (https://docs.sigstore.dev/cosign/system_config/installation/)"
  stepdone "not checked"
fi

# Not exec: with `curl ... | sudo bash`, bash has read ahead from the pipe, so the
# installer gets an empty stdin instead of waiting for input that will never come.
CA_UI_STEP=2 CA_UI_TOTAL=6 bash "$work/node-install.sh" </dev/null
