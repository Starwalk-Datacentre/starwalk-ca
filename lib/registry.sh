#!/bin/bash
# lib/registry.sh — the only code that writes the node/route registry.
#
# Every write is serialised with flock and lands atomically (temp file in the
# same directory + mv), so a crash, Ctrl-C or a cron run overlapping a manual
# command can never leave a truncated or interleaved nodes.json behind.
# All values reach jq through --arg/--argjson, never through string splicing.
# Under --dry-run a write prints the diff it would make and changes nothing.

[[ -n "${_CA_REGISTRY_LOADED:-}" ]] && return 0
_CA_REGISTRY_LOADED=1

: "${CA_HOME:=/opt/ca}"
REGISTRY="${REGISTRY:-$CA_HOME/config/nodes.json}"
REGISTRY_LOCK="${REGISTRY_LOCK:-$CA_HOME/config/.registry.lock}"
REGISTRY_LOCK_FD=""

registry_require() {
  command -v jq >/dev/null 2>&1 || { err "jq is required"; exit "${EX_PRECOND:-3}"; }
  [[ -f "$REGISTRY" ]] || { err "Registry not found: $REGISTRY — has install.sh been run?"; exit "${EX_PRECOND:-3}"; }
  jq -e 'type == "object"' "$REGISTRY" >/dev/null 2>&1 \
    || { err "Registry is not valid JSON: $REGISTRY (backup: $REGISTRY.bak)"; exit "${EX_PRECOND:-3}"; }
}

# registry_lock — take the registry lock and hold it until registry_unlock or
# process exit. Commands that check-then-write call this first, so nobody can
# change the registry between their validation and their write.
registry_lock() {
  [[ -n "$REGISTRY_LOCK_FD" ]] && return 0
  command -v flock >/dev/null 2>&1 || { err "flock (util-linux) is required"; exit "${EX_PRECOND:-3}"; }
  exec {REGISTRY_LOCK_FD}>"$REGISTRY_LOCK"
  if ! flock -w 30 "$REGISTRY_LOCK_FD"; then
    err "Registry is locked by another ca process (waited 30s)"
    exit "${EX_PRECOND:-3}"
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

# registry_has <jq-boolean-filter> [jq args...] — succeeds if filter is true
registry_has() {
  [[ "$(registry_query "$@")" == "true" ]]
}

# registry_write <jq-filter> [jq args...] — apply filter, replace atomically.
# Takes the lock itself if the caller does not already hold it.
registry_write() {
  local filter="$1"; shift
  local own_lock=false tmp rc=0
  if [[ -z "$REGISTRY_LOCK_FD" ]]; then registry_lock; own_lock=true; fi

  tmp="$(mktemp "$(dirname "$REGISTRY")/.nodes.json.XXXXXX")"
  if jq "$@" "$filter" "$REGISTRY" > "$tmp" && jq -e 'type == "object"' "$tmp" >/dev/null; then
    if [[ "${CA_DRY_RUN:-false}" == true ]]; then
      say "[dry-run] registry change:"
      diff -u --label "nodes.json" --label "nodes.json (proposed)" \
        <(jq -S . "$REGISTRY") <(jq -S . "$tmp") | sed 's/^/    /' >&2 || true
      rm -f "$tmp"
    else
      chmod 600 "$tmp"
      cp -p "$REGISTRY" "$REGISTRY.bak" 2>/dev/null || true
      mv -f "$tmp" "$REGISTRY"
    fi
  else
    rm -f "$tmp"
    err "Registry update failed — registry left unchanged"
    rc=1
  fi

  [[ "$own_lock" == true ]] && registry_unlock
  return "$rc"
}

# ── Common lookups ──────────────────────────────────────────────────────────
node_exists()    { registry_has 'any(.nodes[]?; .name == $n)' --arg n "$1"; }
route_exists()   { registry_has 'any(.routes[]?; .name == $r)' --arg r "$1"; }
service_exists() {
  registry_has 'any(.nodes[]? | select(.name == $n) | .services[]?; .name == $s)' \
    --arg n "$1" --arg s "$2"
}
# routes_using_node <node> — route names, one per line
routes_using_node() {
  registry_query '.routes[]? | select(.outreach_node == $n or .app_node == $n) | .name' --arg n "$1"
}
