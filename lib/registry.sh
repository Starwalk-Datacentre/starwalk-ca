#!/bin/bash
# lib/registry.sh — the only code that writes the node/route registry.
#
# Every write is serialised with flock and lands atomically (temp file in the
# same directory + mv), so a crash, Ctrl-C or a cron run overlapping a manual
# command can never leave a truncated or interleaved nodes.json behind.
# All values reach jq through --arg/--argjson, never through string splicing.

: "${CA_HOME:=/opt/ca}"
REGISTRY="${REGISTRY:-$CA_HOME/config/nodes.json}"
REGISTRY_LOCK="${REGISTRY_LOCK:-$CA_HOME/config/.registry.lock}"
REGISTRY_LOCK_FD=""

registry_require() {
  command -v jq >/dev/null 2>&1 || { echo "[✗] jq is required" >&2; exit 1; }
  [[ -f "$REGISTRY" ]] || { echo "[✗] Registry not found: $REGISTRY" >&2; exit 1; }
}

# registry_lock — take the registry lock and hold it until registry_unlock or
# process exit. Commands that check-then-write call this first, so nobody can
# change the registry between their validation and their write.
registry_lock() {
  [[ -n "$REGISTRY_LOCK_FD" ]] && return 0
  command -v flock >/dev/null 2>&1 || { echo "[✗] flock (util-linux) is required" >&2; exit 1; }
  exec {REGISTRY_LOCK_FD}>"$REGISTRY_LOCK"
  if ! flock -w 30 "$REGISTRY_LOCK_FD"; then
    echo "[✗] Registry is locked by another ca process (waited 30s)" >&2
    exit 1
  fi
}

registry_unlock() {
  [[ -z "$REGISTRY_LOCK_FD" ]] && return 0
  exec {REGISTRY_LOCK_FD}>&-
  REGISTRY_LOCK_FD=""
}

# registry_query <jq-filter> [jq args...] — read-only, raw output
registry_query() {
  local filter="$1"; shift
  jq -r "$@" "$filter" "$REGISTRY"
}

# registry_write <jq-filter> [jq args...] — apply filter, replace atomically.
# Takes the lock itself if the caller does not already hold it.
registry_write() {
  local filter="$1"; shift
  local own_lock=false tmp rc=0
  if [[ -z "$REGISTRY_LOCK_FD" ]]; then registry_lock; own_lock=true; fi

  tmp="$(mktemp "$(dirname "$REGISTRY")/.nodes.json.XXXXXX")"
  if jq "$@" "$filter" "$REGISTRY" > "$tmp" && jq -e 'type == "object"' "$tmp" >/dev/null; then
    chmod 600 "$tmp"
    cp -p "$REGISTRY" "$REGISTRY.bak" 2>/dev/null || true
    mv -f "$tmp" "$REGISTRY"
  else
    rm -f "$tmp"
    echo "[✗] Registry update failed — registry left unchanged" >&2
    rc=1
  fi

  [[ "$own_lock" == true ]] && registry_unlock
  return "$rc"
}

# registry_has <jq-boolean-filter> [jq args...] — succeeds if filter is true
registry_has() {
  [[ "$(registry_query "$@")" == "true" ]]
}
