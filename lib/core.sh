#!/bin/bash
# lib/core.sh — shared runtime for every ca command:
# paths, safe config loading, output, exit codes, validation, confirmation.
#
# Code and data live apart. CA_CODE_DIR is wherever this release is installed;
# data follows one of three layouts (see core_resolve_layout):
#   fhs     /etc/ca (config) · /var/lib/ca (state, secrets) · /run/ca (runtime)
#   legacy  /opt/ca — v0.1/0.2 installs; keeps working until `ca migrate --layout`
#   single  everything under $CA_HOME — tests and development

# Globals here are read by the other libs and commands.
# shellcheck disable=SC2034

[[ -n "${_CA_CORE_LOADED:-}" ]] && return 0
_CA_CORE_LOADED=1

CA_VERSION="1.2.2"

: "${CA_CODE_DIR:=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
: "${CA_ETC_DIR:=/etc/ca}"
: "${CA_STATE_DIR:=/var/lib/ca}"
: "${CA_LEGACY_DIR:=/opt/ca}"
: "${CA_USER:=ca}"

core_resolve_layout() {
  if [[ -n "${CA_HOME:-}" ]]; then
    CA_LAYOUT=single
  elif [[ -f "$CA_ETC_DIR/ca.conf" ]]; then
    CA_LAYOUT=fhs
  elif [[ -f "$CA_LEGACY_DIR/config/ca.conf" ]]; then
    CA_LAYOUT=legacy CA_HOME="$CA_LEGACY_DIR"
  else
    CA_LAYOUT=fhs     # nothing set up yet: new installs use the FHS layout
  fi

  if [[ "$CA_LAYOUT" == fhs ]]; then
    : "${CA_CONFIG_DIR:=$CA_ETC_DIR}"
    : "${CA_DATA_DIR:=$CA_STATE_DIR}"
    : "${CA_RUN_DIR:=/run/ca}"
    : "${REGISTRY:=$CA_DATA_DIR/registry.json}"
    : "${CA_KNOWN_HOSTS:=$CA_DATA_DIR/known_hosts}"
    : "${CA_REGISTRY_LOCK:=$CA_RUN_DIR/registry.lock}"
    : "${CA_RENEW_LOCK:=$CA_RUN_DIR/renew.lock}"
    : "${CA_STATE_FILE:=$CA_DATA_DIR/state.json}"
    : "${CA_STATE_LOCK:=$CA_RUN_DIR/state.lock}"
  else
    : "${CA_CONFIG_DIR:=$CA_HOME/config}"
    : "${CA_DATA_DIR:=$CA_HOME}"
    : "${CA_RUN_DIR:=$CA_HOME/run}"
    : "${REGISTRY:=$CA_CONFIG_DIR/nodes.json}"
    : "${CA_KNOWN_HOSTS:=$CA_CONFIG_DIR/known_hosts}"
    : "${CA_REGISTRY_LOCK:=$CA_CONFIG_DIR/.registry.lock}"
    : "${CA_RENEW_LOCK:=$CA_CONFIG_DIR/.renew.lock}"
    : "${CA_STATE_FILE:=$CA_CONFIG_DIR/state.json}"
    : "${CA_STATE_LOCK:=$CA_CONFIG_DIR/.state.lock}"
  fi
  # Template lookup: local overrides first, then the templates shipped with the code
  : "${CA_TEMPLATE_DIR:=$CA_CONFIG_DIR/templates}"
  : "${CA_CONF:=$CA_CONFIG_DIR/ca.conf}"
  # host-specific overrides (how this host stores the passphrase, ...): read after
  # ca.conf and never copied to or from the HA peer
  : "${CA_LOCAL_CONF:=$CA_CONFIG_DIR/ca.local.conf}"
  : "${CA_KEYS_DIR:=$CA_DATA_DIR/keys}"
  : "${CA_CREDSTORE:=$CA_CONFIG_DIR/credstore/ca-pass.cred}"
  REGISTRY_LOCK="${REGISTRY_LOCK:-$CA_REGISTRY_LOCK}"
}
core_resolve_layout

# Tables and status lines use ✓ ✗ and friends. On a host without a UTF-8 locale (a minimal
# install, a service with an empty environment) util-linux's `column` prints them as \xe2\x9c\x93.
case "${LC_ALL:-${LC_CTYPE:-${LANG:-}}}" in
  *[Uu][Tt][Ff]-8*|*[Uu][Tt][Ff]8*) ;;
  *) export LC_CTYPE=C.UTF-8 ;;
esac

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
# err also appends to $CA_ERRLOG when set: the renewal engine reads the last
# line back as a cert's failure reason (see lib/renew.sh)
err()  { printf '%s\n' "${C_RED}[✗]${C_RESET} $*" >&2; [[ -n "${CA_ERRLOG:-}" ]] && printf '%s\n' "$*" >> "$CA_ERRLOG"; return 0; }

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
  CA_CERT CA_CHAIN CA_KEY_ENC CA_PASS_FILE CA_PASS_STORE
  CA_INTERMEDIATE_CERT CA_INTERMEDIATE_KEY
  CA_METRICS_FILE NOTIFY_WEBHOOKS NOTIFY_MAIL NOTIFY_EVENTS NOTIFY_REPEAT_HOURS
  HA_AUTO_PROMOTE HA_STALE_MINUTES HA_PROMOTE_AFTER_MINUTES
  LOCAL_CERT_DIR REMOTE_CERT_DIR
)

core_load_config() {
  local file="${1:-$CA_CONF}"
  [[ -f "$file" ]] || die "$EX_PRECOND" "CA config not found: $file — has install.sh been run?"
  _core_parse_conf "$file"
  # the host-local overrides apply to the real config only (not when validating a copy)
  if [[ -z "${1:-}" && -f "$CA_LOCAL_CONF" ]]; then _core_parse_conf "$CA_LOCAL_CONF"; fi

  # Installs before v0.1.1 never wrote CA_CHAIN: nodes get the signing cert.
  CA_CHAIN="${CA_CHAIN:-${CA_CERT:-}}"
  LOCAL_CERT_DIR="${LOCAL_CERT_DIR:-$CA_DATA_DIR/issued}"
  REMOTE_CERT_DIR="${REMOTE_CERT_DIR:-/etc/certs}"
}

# core_conf_set <KEY> <value> — set one key in ca.conf (replace the line or
# append it), atomically, keeping the file's owner and mode. Needs write
# access to the config directory (root, in the FHS layout).
core_conf_set() {
  local key="$1" val="$2" file="${3:-$CA_CONF}" tmp
  [[ " ${CA_CONFIG_KEYS[*]} " == *" $key "* ]] || die "$EX_PRECOND" "Not a ca.conf key: $key"
  [[ "$val" =~ ^[A-Za-z0-9._/:@+-]*$ ]] || die "$EX_PRECOND" "Unsafe value for $key: '$val'"
  [[ -f "$file" ]] || die "$EX_PRECOND" "CA config not found: $file"
  [[ -w "$(dirname "$file")" ]] || die "$EX_PRECOND" "Cannot write $(dirname "$file") — run as root: sudo ca ..."
  tmp="$(mktemp "$file.XXXXXX")"
  awk -v k="$key" -v v="$val" -v done=0 '
    $0 ~ "^[[:space:]]*" k "=" { if (!done) { print k "=\"" v "\""; done = 1 }; next }
    { print }
    END { if (!done) print k "=\"" v "\"" }' "$file" > "$tmp"
  chmod --reference="$file" "$tmp" 2>/dev/null || chmod 640 "$tmp"
  chown --reference="$file" "$tmp" 2>/dev/null || true
  mv -f "$tmp" "$file"
}

# core_conf_unset <KEY> — remove a key's line from ca.conf (same care as core_conf_set)
core_conf_unset() {
  local key="$1" file="${2:-$CA_CONF}" tmp
  [[ " ${CA_CONFIG_KEYS[*]} " == *" $key "* ]] || die "$EX_PRECOND" "Not a ca.conf key: $key"
  [[ -f "$file" && -w "$(dirname "$file")" ]] || die "$EX_PRECOND" "Cannot write $file — run as root: sudo ca ..."
  tmp="$(mktemp "$file.XXXXXX")"
  awk -v k="$key" '$0 !~ "^[[:space:]]*" k "=" { print }' "$file" > "$tmp"
  chmod --reference="$file" "$tmp" 2>/dev/null || chmod 640 "$tmp"
  chown --reference="$file" "$tmp" 2>/dev/null || true
  mv -f "$tmp" "$file"
}

_core_parse_conf() {
  local file="$1" line n=0 key val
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

# ── Secrets ─────────────────────────────────────────────────────────────────
# read_secret <path> — first line of a secret file. "/dev/fd/N" means an
# descriptor root opened and handed down (see core_privilege_gate): read it
# directly, because re-opening /dev/fd/N re-checks permissions and fails.
read_secret() {
  local path="$1" line=""
  if [[ "$path" =~ ^/dev/fd/([0-9]+)$ ]]; then
    IFS= read -r line <&"${BASH_REMATCH[1]}" || [[ -n "$line" ]] || return 1
  else
    [[ -r "$path" ]] || return 1
    IFS= read -r line < "$path" || [[ -n "$line" ]] || return 1
  fi
  printf '%s' "$line"
}

# core_ca_passphrase — the CA key passphrase, from (in order):
#   $CA_PASS_FD                   handed down by root (systemd-creds decrypt)
#   $CREDENTIALS_DIRECTORY/ca-pass  inside ca-renew.service (LoadCredentialEncrypted)
#   CA_PASS_FILE                  plain 0600 file (fallback store)
core_ca_passphrase() {
  if [[ -n "${CA_PASS_FD:-}" ]]; then
    read_secret "/dev/fd/$CA_PASS_FD" && return 0
  fi
  if [[ -n "${CREDENTIALS_DIRECTORY:-}" && -r "$CREDENTIALS_DIRECTORY/ca-pass" ]]; then
    read_secret "$CREDENTIALS_DIRECTORY/ca-pass" && return 0
  fi
  if [[ -n "${CA_PASS_FILE:-}" ]]; then
    read_secret "$CA_PASS_FILE" && return 0
  fi
  # root can open the sealed credential directly (ca pki ... runs as root)
  if [[ $EUID -eq 0 && -f "${CA_CREDSTORE:-}" ]] && command -v systemd-creds >/dev/null 2>&1; then
    local sealed
    sealed="$(systemd-creds decrypt --name=ca-pass "$CA_CREDSTORE" - 2>/dev/null)" || sealed=""
    sealed="${sealed%%$'\n'*}"
    [[ -z "$sealed" ]] || { printf '%s' "$sealed"; return 0; }
  fi
  if [[ "${CA_PASS_STORE:-}" == systemd-creds ]]; then
    err "The CA passphrase is sealed with systemd-creds: run as root (sudo ca ...) or via ca-renew.service"
  fi
  return 1
}

# ── Privileges ──────────────────────────────────────────────────────────────
# In the FHS layout the CA's state belongs to the unprivileged '$CA_USER'
# account. Root invocations of ordinary commands re-exec as that user, after
# opening anything only root can read (--pass-file, the systemd-creds sealed
# passphrase) and handing it down as an inherited descriptor.
CA_ROOT_COMMANDS=" init upgrade update migrate backup restore uninstall pki:use-intermediate pki:root ha:standby ha:adopt ha:recv profile:new profile:set profile:rm profile:reset "

core_privilege_gate() {
  [[ "$CA_LAYOUT" == fhs ]] || return 0
  [[ -n "${CA_PRIV_DROPPED:-}" ]] && return 0
  local cmd="${1:-}" uid gate_key
  # the TUI only starts other ca commands, and each of those goes through this gate itself
  # (root-only ones as root, the rest dropped to the ca user), so it must not drop first
  if [[ "$cmd" == tui ]]; then
    [[ "$(id -u)" == 0 || "$(id -un)" == "$CA_USER" ]] || die "$EX_PRECOND" "Run the TUI as root (sudo ca tui) or as the '$CA_USER' user"
    return 0
  fi
  uid="$(id -u)"
  gate_key="$cmd"
  # pki status is for everyone; use-intermediate and root edit root-owned files.
  # ha status/sync/check/promote run as the ca user; standby, adopt and recv are root
  # (they seal the passphrase, edit authorized_keys and enable units).
  # profile set/new/rm/reset write the root-owned templates dir; ls/show/apply do not.
  [[ "$cmd" == pki || "$cmd" == ha || "$cmd" == profile ]] && gate_key="$cmd:${2:-}"

  if [[ "$CA_ROOT_COMMANDS" == *" $gate_key "* ]]; then
    (( uid == 0 )) || die "$EX_PRECOND" "'ca $*' must run as root: sudo ca $*"
    return 0
  fi
  case "$cmd" in ""|help|--help|-h|version|--version|-v) return 0 ;; esac
  [[ "$(id -un)" == "$CA_USER" ]] && return 0
  (( uid == 0 )) || die "$EX_PRECOND" "Run ca as root (sudo ca $cmd ...) or as the '$CA_USER' user"
  id "$CA_USER" >/dev/null 2>&1 || die "$EX_PRECOND" "System user '$CA_USER' is missing — re-run install.sh"
  command -v setpriv >/dev/null 2>&1 || die "$EX_PRECOND" "setpriv (util-linux) is required"

  local args=() a fd want_pass=false
  for a in "$@"; do
    if [[ "$want_pass" == true ]]; then
      exec {fd}<"$a" || die "$EX_USAGE" "Cannot read --pass-file $a"
      args+=("/dev/fd/$fd"); want_pass=false; continue
    fi
    case "$a" in
      --pass-file)   want_pass=true; args+=("$a") ;;
      --pass-file=*) exec {fd}<"${a#*=}" || die "$EX_USAGE" "Cannot read ${a}"
                     args+=("--pass-file=/dev/fd/$fd") ;;
      *)             args+=("$a") ;;
    esac
  done

  # the commands that sign: renew, doctor (checks the key), cert revoke and profile apply
  # (which re-issues via 'ca renew') decrypt the sealed passphrase for the ca user
  if [[ "$cmd" == renew || "$cmd" == doctor || "$cmd ${2:-}" == "cert revoke" || "$cmd ${2:-}" == "profile apply" ]] \
     && [[ -f "$CA_CREDSTORE" ]] && command -v systemd-creds >/dev/null 2>&1; then
    exec {fd}< <(systemd-creds decrypt --name=ca-pass "$CA_CREDSTORE" - 2>/dev/null)
    export CA_PASS_FD="$fd"
  fi

  export CA_PRIV_DROPPED=1
  exec setpriv --reuid="$CA_USER" --regid="$CA_USER" --init-groups --inh-caps=-all \
    env HOME="$CA_DATA_DIR" USER="$CA_USER" LOGNAME="$CA_USER" \
    "$CA_CODE_DIR/ca" "${args[@]}"
}

core_init_colors
