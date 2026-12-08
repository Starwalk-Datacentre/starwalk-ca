#!/bin/bash
# lib/audit.sh — append-only record of who changed what.
#
# One JSON object per line in $CA_DATA_DIR/audit.jsonl:
#   {ts, user, via, verb, args, exit, result, version, detail?}
# Every command that can change something is recorded (reads, --dry-run and
# --help are not); `ca audit` reads it back. The file is only ever appended to by
# ca. For tamper resistance against a local admin, make it append-only at the
# file system level:  chattr +a /var/lib/ca/audit.jsonl  (ca then cannot rotate it: rotation
# is skipped with a warning, and the file keeps growing).
#
# Rotation: once the file passes CA_AUDIT_MAX_BYTES (default 5 MiB) it becomes audit.jsonl.1,
# the older ones move up, and CA_AUDIT_KEEP (default 5) of them are kept. `ca audit --all`
# reads them too.

[[ -n "${_CA_AUDIT_LOADED:-}" ]] && return 0
_CA_AUDIT_LOADED=1

AUDIT_READ_VERBS=" ls show list status doctor audit metrics snippet inspect help version "

# audit_wanted <command> [args...] — does this invocation change anything?
audit_wanted() {
  local cmd="${1:-}" a v1
  shift || true
  v1="${1:-}"
  for a in "$@"; do
    case "$a" in --dry-run|--help|-h) return 1 ;; esac
  done
  case "$cmd" in
    ""|help|--help|-h|version|--version|-v|template|tui) return 1 ;;
  esac
  [[ "$AUDIT_READ_VERBS" == *" $cmd "* ]] && return 1
  # looking for a newer release changes nothing
  [[ "$cmd" == update && " $* " == *" --check "* ]] && return 1
  # the timer's sync/check/recv are not events; enrolling, adopting and promoting are
  [[ "$cmd" == ha && " standby adopt promote " != *" $v1 "* ]] && return 1
  case "$cmd" in
    node|service|cert|route|pki|trust|notify|profile)
      # a read verb is a read, except 'route snippet --install', which changes the nodes
      [[ -z "$v1" ]] && return 1
      [[ "$AUDIT_READ_VERBS" == *" $v1 "* && " $* " != *" --install "* ]] && return 1 ;;
  esac
  return 0
}

# audit_who — "user" and how the command was started: sudo, systemd or a login
_audit_who() {
  if [[ -n "${INVOCATION_ID:-}" && -z "${SUDO_USER:-}" ]]; then AUDIT_USER="$(id -un)" AUDIT_VIA=systemd
  elif [[ -n "${SUDO_USER:-}" ]]; then AUDIT_USER="$SUDO_USER" AUDIT_VIA=sudo
  else AUDIT_USER="$(logname 2>/dev/null || id -un)" AUDIT_VIA=login; fi
}

# audit_log <exit-code> <command> [args...] — append one line; never fails the caller
audit_log() {
  local rc="$1" cmd="$2"; shift 2
  local file="${CA_AUDIT_FILE:-$CA_DATA_DIR/audit.jsonl}" args=() a redact=false verb="$cmd" detail='null'
  case "$cmd" in
    node|service|cert|route|pki|trust|notify|ha|profile) verb="$cmd ${1:-}"; shift || true ;;
  esac
  for a in "$@"; do
    # never record a secret that was given on the command line
    if [[ "$redact" == true ]]; then args+=("«redacted»"); redact=false; continue; fi
    case "$a" in
      --*pass*=*|--*token*=*|--*secret*=*) case "${a%%=*}" in *-file) args+=("$a") ;; *) args+=("${a%%=*}=«redacted»") ;; esac ;;
      --*pass*|--*token*|--*secret*)       args+=("$a"); case "$a" in *-file) ;; *) redact=true ;; esac ;;
      *) args+=("$a") ;;
    esac
  done
  if [[ "$cmd" == renew ]] && state_json | jq -e '.last_run' >/dev/null 2>&1; then
    detail="$(state_json | jq -c '.last_run | {renewed, failed, halted: (.halted // 0)}')"
  fi
  # each arg goes in as the *value* of --arg, which jq never reads as an option (a bare
  # "--json" would be); NUL-separated raw input is not reliable on jq 1.6
  local args_json='[]' a2
  for a2 in ${args[@]+"${args[@]}"}; do
    args_json="$(jq -c --arg a "$a2" '. + [$a]' <<< "$args_json")"
  done
  _audit_who
  mkdir -p "$(dirname "$file")" 2>/dev/null || true
  _audit_rotate "$file"
  local existed=false; [[ -e "$file" ]] && existed=true
  jq -nc --arg ts "$(now_utc)" --arg u "$AUDIT_USER" --arg via "$AUDIT_VIA" --arg v "$verb" --argjson rc "$rc" \
        --arg ver "$CA_VERSION" --argjson detail "$detail" \
        --argjson args "$args_json" \
    '{ts: $ts, user: $u, via: $via, verb: $v, args: $args, exit: $rc,
      result: (if $rc == 0 then "ok" else "fail" end), version: $ver}
     + (if $detail == null then {} else {detail: $detail} end)' >> "$file" 2>/dev/null \
    || { warn "audit: could not write $file"; return 0; }
  # root creating the file for the 'ca' user must not lock the service out of it
  if [[ "$existed" == false && $EUID -eq 0 && "${CA_LAYOUT:-}" == fhs ]]; then
    chown "$CA_USER:$CA_USER" "$file" 2>/dev/null || true
  fi
  chmod 600 "$file" 2>/dev/null || true
  return 0
}

# audit_files — the log's files, oldest first (rotated ones, then the current one)
audit_files() {
  local file="${CA_AUDIT_FILE:-$CA_DATA_DIR/audit.jsonl}" keep="${CA_AUDIT_KEEP:-5}" i
  [[ "$keep" =~ ^[0-9]+$ ]] || keep=5
  for (( i = keep; i >= 1; i-- )); do [[ -r "$file.$i" ]] && printf '%s\n' "$file.$i"; done
  [[ -r "$file" ]] && printf '%s\n' "$file"
  return 0
}

# _audit_rotate <file> — shift the log once it is too big; never fails the caller
_audit_rotate() {
  local file="$1" max="${CA_AUDIT_MAX_BYTES:-5242880}" keep="${CA_AUDIT_KEEP:-5}" size i fd
  [[ "$max" =~ ^[0-9]+$ && "$keep" =~ ^[0-9]+$ ]] || return 0
  (( keep >= 1 )) || return 0
  [[ -f "$file" ]] || return 0
  size="$(stat -c %s "$file" 2>/dev/null || wc -c < "$file")"
  (( size >= max )) || return 0
  # one rotation at a time; whoever does not get the lock just appends
  { exec {fd}>"$file.lock" && flock -n "$fd"; } 2>/dev/null || return 0
  size="$(stat -c %s "$file" 2>/dev/null || wc -c < "$file")"
  if (( size >= max )); then
    rm -f -- "$file.$keep" 2>/dev/null
    for (( i = keep - 1; i >= 1; i-- )); do
      [[ -f "$file.$i" ]] && mv -f -- "$file.$i" "$file.$((i + 1))" 2>/dev/null
    done
    mv -f -- "$file" "$file.1" 2>/dev/null || warn "audit: could not rotate $file (append-only?) — it keeps growing"
  fi
  exec {fd}>&-
  return 0
}
