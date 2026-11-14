#!/bin/bash
# lib/core.sh — shared runtime for every ca command:
# paths, safe config loading, output, exit codes, validation, confirmation.
#
# Code and data live apart: CA_CODE_DIR is wherever this checkout/install is,
# CA_HOME is the data directory (config, keys, registry). Tests point CA_HOME
# at a temp dir and run the code straight from the repo.

# Globals here are read by the other libs and commands.
# shellcheck disable=SC2034

[[ -n "${_CA_CORE_LOADED:-}" ]] && return 0
_CA_CORE_LOADED=1

CA_VERSION="0.2.0"

: "${CA_HOME:=/opt/ca}"
: "${CA_CODE_DIR:=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
CA_CONFIG_DIR="$CA_HOME/config"
CA_CONF="${CA_CONF:-$CA_CONFIG_DIR/ca.conf}"
CA_KEYS_DIR="${CA_KEYS_DIR:-$CA_HOME/keys}"
CA_RUN_DIR="${CA_RUN_DIR:-$CA_HOME/run}"
CA_KNOWN_HOSTS="${CA_KNOWN_HOSTS:-$CA_CONFIG_DIR/known_hosts}"

# ── Exit codes (stable, documented in `ca help`) ────────────────────────────
EX_OK=0          # success
EX_FAIL=1        # failed (renew: some targets failed)
EX_ALLFAIL=2     # renew: every target failed
EX_PRECOND=3     # precondition: config, CA key, lock, unknown target
EX_USAGE=64      # bad flags or arguments
export EX_OK EX_FAIL EX_ALLFAIL EX_PRECOND EX_USAGE

# ── Global flags (set by cli_parse) ─────────────────────────────────────────
CA_JSON=false
CA_DRY_RUN=false
CA_YES=false
CA_QUIET=false
CA_COLOR=auto

# ── Output ──────────────────────────────────────────────────────────────────
# Human-readable progress goes to stdout (stderr in --json mode, see below).
C_RED="" C_GREEN="" C_YELLOW="" C_CYAN="" C_BOLD="" C_DIM="" C_RESET=""

core_init_colors() {
  local use=false
  case "$CA_COLOR" in
    always) use=true ;;
    never)  use=false ;;
    *)      [[ -t 1 && -z "${NO_COLOR:-}" && "$CA_JSON" != true ]] && use=true ;;
  esac
  if [[ "$use" == true ]]; then
    C_RED=$'\033[0;31m' C_GREEN=$'\033[0;32m' C_YELLOW=$'\033[1;33m'
    C_CYAN=$'\033[0;36m' C_BOLD=$'\033[1m' C_DIM=$'\033[2m' C_RESET=$'\033[0m'
  else
    C_RED="" C_GREEN="" C_YELLOW="" C_CYAN="" C_BOLD="" C_DIM="" C_RESET=""
  fi
}

say() {
  [[ "$CA_QUIET" == true ]] && return 0
  printf '%s\n' "$*"
}
info() { say "${C_CYAN}[*]${C_RESET} $*"; }
ok()   { say "${C_GREEN}[✓]${C_RESET} $*"; }
warn() { printf '%s\n' "${C_YELLOW}[!]${C_RESET} $*" >&2; }
err()  { printf '%s\n' "${C_RED}[✗]${C_RESET} $*" >&2; }

# die [code] <message...>
die() {
  local code=$EX_FAIL
  if [[ "${1:-}" =~ ^[0-9]+$ ]]; then code="$1"; shift; fi
  err "$*"
  exit "$code"
}

# In --json mode the real stdout is kept on CA_JSON_FD and fd 1 is pointed
# at stderr, so progress lines, remote command output, step/scp chatter —
# anything — can never corrupt the one JSON document a command prints.
CA_JSON_FD=1
core_enter_json_mode() {
  [[ "$CA_JSON_FD" != 1 ]] && return 0
  exec {CA_JSON_FD}>&1
  exec 1>&2
}

# json_out <jq-filter> [jq args...] — the command's single JSON document
json_out() {
  local filter="$1"; shift
  jq -n "$@" "$filter" >&"$CA_JSON_FD"
}

# json_print — pass a JSON document from stdin to the JSON stream
json_print() { jq . >&"$CA_JSON_FD"; }

# ── Requirements ────────────────────────────────────────────────────────────
require_cmd() {
  local c missing=()
  for c in "$@"; do command -v "$c" >/dev/null 2>&1 || missing+=("$c"); done
  (( ${#missing[@]} == 0 )) || die "$EX_PRECOND" "Missing required command(s): ${missing[*]}"
}

# ── Config ──────────────────────────────────────────────────────────────────
# ca.conf is parsed, never sourced: only KEY="value" / KEY=value lines with
# known keys are accepted, so a tampered config cannot run code as root.
CA_CONFIG_KEYS=(
  CA_NAME CA_DNS CA_PORT CA_PROVISIONER
  CA_CERT CA_CHAIN CA_KEY_ENC CA_PASS_FILE
  LOCAL_CERT_DIR REMOTE_CERT_DIR
)

core_load_config() {
  local file="${1:-$CA_CONF}" line n=0 key val
  [[ -f "$file" ]] || die "$EX_PRECOND" "CA config not found: $file — has install.sh been run?"
  while IFS= read -r line || [[ -n "$line" ]]; do
    n=$((n + 1))
    [[ "$line" =~ ^[[:space:]]*(#.*)?$ ]] && continue
    if [[ "$line" =~ ^[[:space:]]*([A-Z_][A-Z0-9_]*)=\"([^\"\$\`\\]*)\"[[:space:]]*$ ]] \
    || [[ "$line" =~ ^[[:space:]]*([A-Z_][A-Z0-9_]*)=([^\"\'\$\`\\[:space:]]*)[[:space:]]*$ ]]; then
      key="${BASH_REMATCH[1]}" val="${BASH_REMATCH[2]}"
      if [[ " ${CA_CONFIG_KEYS[*]} " == *" $key "* ]]; then
        printf -v "$key" '%s' "$val"
      else
        warn "$file:$n: unknown key '$key' ignored"
      fi
    else
      die "$EX_PRECOND" "$file:$n: not a KEY=\"value\" line (quotes, \$, \` and \\ are not allowed in values)"
    fi
  done < "$file"

  # Installs before v0.1.1 never wrote CA_CHAIN: nodes get the signing cert.
  CA_CHAIN="${CA_CHAIN:-${CA_CERT:-}}"
  LOCAL_CERT_DIR="${LOCAL_CERT_DIR:-$CA_HOME/issued}"
  REMOTE_CERT_DIR="${REMOTE_CERT_DIR:-/etc/certs}"
}

# ── Validation ──────────────────────────────────────────────────────────────
# Names become filenames, registry keys and parts of remote commands.
valid_name() { [[ "$1" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$ ]]; }
valid_host() { [[ "$1" =~ ^[A-Za-z0-9][A-Za-z0-9.:-]{0,252}$ ]]; }
valid_user() { [[ "$1" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]]; }
valid_port() { [[ "$1" =~ ^[0-9]{1,5}$ ]] && (( 10#$1 >= 1 && 10#$1 <= 65535 )); }
valid_int()  { [[ "$1" =~ ^[0-9]+$ ]]; }

# ── Confirmation ────────────────────────────────────────────────────────────
# confirm <question> — true on yes. --yes answers for you; with no terminal
# and no --yes we refuse rather than guess.
confirm() {
  [[ "$CA_YES" == true ]] && return 0
  if [[ ! -t 0 ]]; then
    die "$EX_USAGE" "Refusing to continue without confirmation: re-run with --yes"
  fi
  local answer
  read -rp "  $1 [y/N] " answer
  [[ "$answer" =~ ^[Yy]([Ee][Ss])?$ ]]
}

now_utc() { date -u +%Y-%m-%dT%H:%M:%SZ; }

core_init_colors
