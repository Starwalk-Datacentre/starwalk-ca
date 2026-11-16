#!/bin/bash
# lib/registry.sh — the only code that writes the node/route registry.
#
# Every write is serialised with flock and lands atomically (temp file in the
# same directory + mv), so a crash, Ctrl-C or a cron run overlapping a manual
# command can never leave a truncated or interleaved nodes.json behind.
# All values reach jq through --arg/--argjson, never through string splicing.
# Under --dry-run a write prints the diff it would make and changes nothing.
#
# Schema 2 (desired state only — what happened lives in state.json):
#   nodes[]   {name, ip, ssh_port, cert_user, key, host_key_fp, distro_family,
#              services: [{name, template, reload?}]}
#   routes[]  {name, domain, outreach_node, app_node, app_ip, app_port,
#              app_cert_name, outreach_cert, service, profile, group?,
#              outreach_members?: [{node, cert}], app_members?: [{node, cert, ip}]}
#             (the *_node/_ip/_cert fields are the first member; a pool of several
#             members is an implicit rolling group "<route>/<role>")
#   certs[]   standalone certs {id, node, service, type, cn, sans, profile, enabled, group?}
# A "group" label puts certs on different nodes into one rolling set: renewal
# activates them one node at a time and stops the group at its first failure.
# A route expands into two certs (outreach client + app server); all_certs
# below is the one place that expansion happens. Schema 1 registries are
# upgraded in place on first use, with a backup.

[[ -n "${_CA_REGISTRY_LOADED:-}" ]] && return 0
_CA_REGISTRY_LOADED=1

# REGISTRY and REGISTRY_LOCK come from core_resolve_layout (lib/core.sh)
REGISTRY_LOCK_FD=""

# read by init and migrate
# shellcheck disable=SC2034
REGISTRY_SCHEMA=2
# shellcheck disable=SC2034
REGISTRY_EMPTY='{"schema":2,"nodes":[],"routes":[],"certs":[]}'

registry_require() {
  command -v jq >/dev/null 2>&1 || { err "jq is required"; exit "${EX_PRECOND:-3}"; }
  [[ -f "$REGISTRY" ]] || { err "Registry not found: $REGISTRY — create the CA first: sudo ca init"; exit "${EX_PRECOND:-3}"; }
  jq -e 'type == "object"' "$REGISTRY" >/dev/null 2>&1 \
    || { err "Registry is not valid JSON: $REGISTRY (backup: $REGISTRY.bak)"; exit "${EX_PRECOND:-3}"; }
  local schema
  schema="$(jq -r '.schema // 1' "$REGISTRY")"
  case "$schema" in
    2) ;;
    1) registry_upgrade_v1 ;;
    *) err "Registry schema $schema is newer than this ca ($CA_VERSION) understands — upgrade ca"
       exit "${EX_PRECOND:-3}" ;;
  esac
}

# ── Schema 1 → 2 ────────────────────────────────────────────────────────────
# v1 kept services[].certs/.domains that were never issued; they become
# standalone certs with enabled=false, so the upgrade itself issues nothing new.
# Reload commands equivalent to the service template are dropped; others are
# kept as a per-service override. Route timestamps seed state.json.
# shellcheck disable=SC2016
REGISTRY_V1_TO_V2='
  def tmpl($n): if ($tpls | index($n)) then $n else "generic" end;
  def plain_reload: sub("^sudo +(-n +)?"; "");
  def default_reload($n): test("^(sudo +)?(/usr/bin/|/bin/)?systemctl +reload +\($n)$");
  . as $v1
  | {schema: 2,
     nodes: [(.nodes // [])[] | del(.last_renewed)
       | .services = [(.services // [])[] | . as $s
           | {name: $s.name, template: tmpl($s.name)}
             + (if ($s.reload_cmd // "") == "" or (tmpl($s.name) != "generic" and ($s.reload_cmd | default_reload($s.name)))
                then {} else {reload: ($s.reload_cmd | plain_reload)} end)]],
     routes: [(.routes // [])[] | del(.last_renewed)
       | {service: "nginx", profile: "default"} + .],
     certs: ([(.nodes // [])[] as $n | ($n.services // [])[] as $s
       | (($s.certs // [])[] | {id: .domain, node: $n.name, service: $s.name, type: (.type // "server"),
                                cn: .domain, sans: (.sans // [.domain]), peers: (.peers // []),
                                profile: "default", enabled: false, created_at: null}),
         (($s.domains // [])[] | {id: ., node: $n.name, service: $s.name, type: "server",
                                  cn: ., sans: [.], peers: [], profile: "default",
                                  enabled: false, created_at: null})]
       | unique_by(.id))}'

registry_upgrade_v1() {
  local tpls tmp backup
  tpls="$(tpl_names services | jq -Rsc 'split("\n") | map(select(. != ""))')"
  if [[ "${CA_DRY_RUN:-false}" == true ]]; then
    tmp="$(mktemp)"
    jq --argjson tpls "$tpls" "$REGISTRY_V1_TO_V2" "$REGISTRY" > "$tmp"
    warn "[dry-run] registry is schema 1 — showing changes against its schema 2 upgrade (not written)"
    REGISTRY="$tmp"
    return 0
  fi

  registry_lock
  if [[ "$(jq -r '.schema // 1' "$REGISTRY")" == 1 ]]; then
    backup="$REGISTRY.v1-$(date -u +%Y%m%dT%H%M%SZ).bak"
    cp -p "$REGISTRY" "$backup"
    # route timestamps → state.json, before the fields disappear
    local seeds
    seeds="$(jq -c '[(.routes // [])[] | select(.last_renewed != null)
                     | {(.outreach_cert): .last_renewed}, {(.app_cert_name): .last_renewed}] | add // {}' "$REGISTRY")"
    registry_write "$REGISTRY_V1_TO_V2" --argjson tpls "$tpls" || die "$EX_PRECOND" "Registry upgrade to schema 2 failed (registry unchanged)"
    state_write '.certs = ($seeds | with_entries(.value = {last_success: .value, failures: 0})) + .certs' --argjson seeds "$seeds"
    info "Registry upgraded to schema 2 (backup: $backup)"
    local n
    n="$(jq '[.certs[] | select(.enabled == false)] | length' "$REGISTRY")"
    (( n )) && warn "$n cert definition(s) from v1 were never issued; they are disabled — enable with: ca cert enable <id>"
  fi
  registry_unlock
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
  # a standby or fenced control plane never changes the registry (promotion bypasses this)
  if [[ -z "${CA_HA_BYPASS:-}" ]] && declare -F ha_role >/dev/null; then
    case "$(ha_role)" in standby|fenced) ha_refuse "$(ha_role)" ;; esac
  fi
  local own_lock=false tmp rc=0
  if [[ -z "$REGISTRY_LOCK_FD" ]]; then registry_lock; own_lock=true; fi

  tmp="$(mktemp "$(dirname "$REGISTRY")/.registry.json.XXXXXX")"
  if jq "$@" "$filter" "$REGISTRY" > "$tmp" && jq -e 'type == "object"' "$tmp" >/dev/null; then
    if [[ "${CA_DRY_RUN:-false}" == true ]]; then
      say "[dry-run] registry change:"
      diff -u --label "nodes.json" --label "nodes.json (proposed)" \
        <(jq -S . "$REGISTRY") <(jq -S . "$tmp") | sed 's/^/    /' >&2 || true
      rm -f "$tmp"
    else
      chmod 600 "$tmp"
      # root writing on behalf of the 'ca' user must not take the file over
      [[ $EUID -eq 0 ]] && { chown --reference="$REGISTRY" "$tmp" 2>/dev/null || true; }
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

# ── Certs: standalone + route-expanded ─────────────────────────────────────
# shellcheck disable=SC2016
REG_DEFS='
  # A route has pools of outreach and app nodes. Routes written before 0.8 name one
  # of each (outreach_node/outreach_cert, app_node/app_cert_name/app_ip); newer ones
  # list members with a stable cert id each, and keep the old fields as aliases for the first.
  def route_outreach($r): ($r.outreach_members // [{node: $r.outreach_node, cert: $r.outreach_cert}]);
  def route_apps($r): ($r.app_members // [{node: $r.app_node, cert: $r.app_cert_name, ip: $r.app_ip}]);
  def route_uses($r; $n): ((route_outreach($r) + route_apps($r)) | map(.node) | index($n)) != null;
  def route_materialize: . + {outreach_members: route_outreach(.), app_members: route_apps(.)};
  def route_certs($r; $nodes):
    def nip($n): ($nodes | map(select(.name == $n)) | first | .ip // null);
    route_outreach($r) as $outs | route_apps($r) as $apps
    | ([$outs[] | {id: .cert, node: .node, type: "client", cn: $r.domain, role: "outreach",
                 sans: ([$r.domain, nip(.node)] | map(select(. != null)))}]
       + [$apps[] | {id: .cert, node: .node, type: "server", cn: $r.app_cert_name, role: "app",
                   sans: [$r.app_cert_name, (.ip // nip(.node))]}])
    | map(. as $c | $c + {service: ($r.service // "nginx"), profile: ($r.profile // "default"),
               enabled: ($r.enabled != false), route: $r.name,
               # a pool renews one member at a time, unless the route names its own group
               group: ($r.group // (if ($c.role == "outreach" and ($outs | length) > 1)
                                       or ($c.role == "app" and ($apps | length) > 1)
                                    then "\($r.name)/\($c.role)" else null end))});
  def all_certs:
    . as $reg
    | [(.routes // [])[] as $r | route_certs($r; $reg.nodes // [])[]]
      + [(.certs // [])[] | {route: null, role: null, group: null, enabled: true, profile: "default"} + .];
'

# registry_certs <jq-filter on the cert array> [jq args...]
registry_certs() {
  local filter="$1"; shift
  jq -r "$@" "$REG_DEFS all_certs | $filter" "$REGISTRY"
}

cert_exists() { [[ "$(registry_certs 'any(.[]; .id == $id)' --arg id "$1")" == true ]]; }

# valid_cert_id — also the file name on nodes: <id>.crt / <id>.key / <id>.pem
valid_cert_id() { valid_name "$1" && [[ "$1" != root_ca && "$1" != *..* ]]; }

# ── Common lookups ──────────────────────────────────────────────────────────
node_exists()    { registry_has 'any(.nodes[]?; .name == $n)' --arg n "$1"; }
route_exists()   { registry_has 'any(.routes[]?; .name == $r)' --arg r "$1"; }
service_exists() {
  registry_has 'any(.nodes[]? | select(.name == $n) | .services[]?; .name == $s)' \
    --arg n "$1" --arg s "$2"
}
# service_json <node> <service> — the registry entry merged over its template
service_json() {
  local entry t
  entry="$(registry_query 'first(.nodes[]? | select(.name == $n) | .services[]? | select(.name == $s)) // empty' \
           -c --arg n "$1" --arg s "$2")"
  [[ -n "$entry" ]] || { err "Service '$2' is not registered on node '$1' — add it: ca service add $2 --node $1"; return 1; }
  t="$(tpl_service "$(jq -r '.template // .name' <<< "$entry")")" || return 1
  jq -c --argjson e "$entry" '. + {name: $e.name, template: .name}
    + (if ($e.reload // "") != "" then {reload: $e.reload} else {} end)' <<< "$t"
}
# routes_using_node <node> — route names, one per line
routes_using_node() {
  registry_query "$REG_DEFS"'.routes[]? | select(route_uses(.; $n)) | .name' --arg n "$1"
}
