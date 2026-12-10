#!/bin/bash
# lib/ssh.sh — the only code that runs ssh/scp.
#
# Host keys live in a managed known_hosts ($CA_KNOWN_HOSTS), never in
# /dev/null. Enrollment pins the node's key explicitly (fingerprint shown and
# confirmed, or given with --host-key-fp). Nodes enrolled before v0.2 are
# pinned on first contact (StrictHostKeyChecking=accept-new); from then on a
# changed key is refused until an operator runs `ca node pin <name> --reset`.
#
# Connections to the same node are multiplexed (ControlMaster), so a renewal
# that does several scp + ssh steps pays for one handshake.
#
# The machine on the other end may be compromised. So a connection never lends it
# anything (no agent, X11 or port forwarding, whatever ssh_config on this host
# says), and what it sends back goes through _ssh_guard: limited in time and
# size, with control characters removed.

[[ -n "${_CA_SSH_LOADED:-}" ]] && return 0
_CA_SSH_LOADED=1

_ssh_prepare() {
  mkdir -p "$CA_RUN_DIR" "$(dirname "$CA_KNOWN_HOSTS")"
  chmod 700 "$CA_RUN_DIR" 2>/dev/null || true
  [[ -f "$CA_KNOWN_HOSTS" ]] || { : > "$CA_KNOWN_HOSTS"; chmod 600 "$CA_KNOWN_HOSTS"; }
}

# Options every connection gets: the other end must not be able to reach back
# into this machine. Given on the command line, they beat any ssh_config here.
SSH_SAFE_OPTS=(
  -o "ForwardAgent=no"              # never lend an ssh agent to a node
  -o "ForwardX11=no"                # nor a display
  -o "ForwardX11Trusted=no"
  -o "ClearAllForwardings=yes"      # no port forwards in either direction
  -o "Tunnel=no"
  -o "PermitLocalCommand=no"        # nothing runs here because of a connection
  -o "IdentityAgent=none"           # only the key named with -i
  -o "UpdateHostKeys=no"            # a node cannot add keys to our known_hosts
  -o "EscapeChar=none"
)

# _ssh_clean — drop control characters (terminal escape sequences) from remote text,
# tabs and newlines stay; and cut very long lines, because a line of a reply can end
# up as an argument (an error message), where a huge one breaks the command
_ssh_clean() {
  LC_ALL=C tr -d '\000-\010\013-\037\177' | LC_ALL=C sed $'s/\xc2[\x80-\x9f]//g' | LC_ALL=C cut -c1-4096
}

# _ssh_guard <ssh|scp|sshpass command...> — run it with limits on what the other
# end can do to us: it must finish within CA_SSH_COMMAND_TIMEOUT seconds (exit 124),
# only the first CA_SSH_MAX_OUTPUT bytes of its output are read, and both streams
# are cleaned. stdin is passed through; the exit code is the command's.
_ssh_guard() {
  local limit="${CA_SSH_COMMAND_TIMEOUT:-300}" max="${CA_SSH_MAX_OUTPUT:-1048576}" errf codes=()
  errf="$(mktemp "$CA_RUN_DIR/ssh-err.XXXXXX")" || return 1
  # (ulimit -f caps the error file; it is far above anything known_hosts needs)
  ( ulimit -f 8192; exec timeout --foreground -k 5 "$limit" "$@" 2>"$errf" ) \
    | head -c "$max" | _ssh_clean && codes=("${PIPESTATUS[@]}") || codes=("${PIPESTATUS[@]}")
  head -c 65536 "$errf" | _ssh_clean >&2 || true
  rm -f "$errf"
  if [[ "${codes[0]}" == 124 || "${codes[0]}" == 137 ]]; then
    echo "no complete answer within ${limit}s — gave up" >&2
    return 124
  fi
  return "${codes[0]}"
}

# Options shared by every key-based connection.
# _ssh_opts [strict-mode] [mux: yes|no] [mux-name]  (ssh keeps the FIRST value
# it sees for an option, so variants are built here rather than appended later)
# Each node name gets its own multiplexed connection. %C alone is not enough:
# two registry nodes on one host (outreach and app on the same box) would share
# a socket, and closing one node's connection would cut the other's session.
_ssh_opts() {
  local strict="${1:-accept-new}" mux="${2:-yes}" tag=""
  if [[ -n "${3:-}" ]]; then
    if command -v sha256sum >/dev/null 2>&1; then tag="-$(printf '%s' "$3" | sha256sum | cut -c1-8)"
    else tag="-$(printf '%s' "$3" | cksum | cut -d' ' -f1)"; fi
  fi
  SSH_OPTS=(
    "${SSH_SAFE_OPTS[@]}"
    -o "IdentitiesOnly=yes"
    -o "PreferredAuthentications=publickey"   # no Kerberos tickets or host keys of ours on offer
    -o "UserKnownHostsFile=$CA_KNOWN_HOSTS"
    -o "GlobalKnownHostsFile=/dev/null"
    -o "StrictHostKeyChecking=$strict"
    -o "HashKnownHosts=no"
    -o "ConnectTimeout=${CA_SSH_TIMEOUT:-10}"
    -o "ServerAliveInterval=15"
    -o "ServerAliveCountMax=2"
    -o "BatchMode=yes"
    -o "LogLevel=ERROR"
  )
  if [[ "$mux" == yes ]]; then
    SSH_OPTS+=(-o "ControlMaster=auto" -o "ControlPath=$CA_RUN_DIR/ssh-%C$tag" -o "ControlPersist=60")
  else
    SSH_OPTS+=(-o "ControlMaster=no" -o "ControlPath=none")
  fi
}

# ssh_q <args...> — quote arguments for the remote shell. ssh joins its
# command arguments with spaces and the remote shell re-splits them, so
# anything with spaces (a public key line!) must be quoted on the way out.
ssh_q() { printf '%q ' "$@"; }

# known_hosts uses "host" for port 22 and "[host]:port" otherwise
_ssh_host_pattern() {
  if [[ "$2" == 22 ]]; then printf '%s' "$1"; else printf '[%s]:%s' "$1" "$2"; fi
}

# ── Node lookups ────────────────────────────────────────────────────────────
declare -gA _SSH_NODE_CACHE=()

# node_json <name> — registry entry for a node (cached per process)
node_json() {
  local name="$1" j
  if [[ -z "${_SSH_NODE_CACHE[$name]:-}" ]]; then
    j="$(registry_query '.nodes[]? | select(.name == $n)' -c --arg n "$name")"
    [[ -n "$j" ]] || { err "Node '$name' not found in registry"; return 1; }
    _SSH_NODE_CACHE[$name]="$j"
  fi
  printf '%s\n' "${_SSH_NODE_CACHE[$name]}"
}

# node_field <name> <jq-path>
node_field() { node_json "$1" | jq -r "$2"; }

# _node_target <name> → sets NODE_IP NODE_PORT NODE_USER NODE_KEY
_node_target() {
  local j
  j="$(node_json "$1")" || return 1
  IFS=$'\t' read -r NODE_IP NODE_PORT NODE_USER NODE_KEY < <(
    jq -r '[.ip, (.ssh_port // 22 | tostring), (.cert_user // "cert"), .key] | @tsv' <<< "$j")
}

# node_ssh <name> <remote command...> — stdin is passed through
node_ssh() {
  local name="$1"; shift
  _ssh_prepare; _ssh_opts accept-new yes "$name"
  _node_target "$name" || return 1
  _ssh_guard ssh -i "$NODE_KEY" "${SSH_OPTS[@]}" -p "$NODE_PORT" "${NODE_USER}@${NODE_IP}" "$@"
}

# node_scp <name> <local file> <remote path>
node_scp() {
  local name="$1" src="$2" dst="$3"
  _ssh_prepare; _ssh_opts accept-new yes "$name"
  _node_target "$name" || return 1
  _ssh_guard scp -q -i "$NODE_KEY" "${SSH_OPTS[@]}" -P "$NODE_PORT" "$src" "${NODE_USER}@${NODE_IP}:${dst}"
}

# node_close <name> — tear down the multiplexed connection
node_close() {
  _ssh_prepare; _ssh_opts accept-new yes "$1"
  _node_target "$1" 2>/dev/null || return 0
  ssh -i "$NODE_KEY" "${SSH_OPTS[@]}" -p "$NODE_PORT" -O exit "${NODE_USER}@${NODE_IP}" >/dev/null 2>&1 || true
}

# ── Reachability ────────────────────────────────────────────────────────────
# CA_SKIP_TCP_PROBE=1 skips the quick port check (tests, or networks where only ssh gets through)
tcp_probe() {  # tcp_probe <host> <port> [timeout]
  [[ -z "${CA_SKIP_TCP_PROBE:-}" ]] || return 0
  timeout "${3:-5}" bash -c 'exec 3<>"/dev/tcp/$1/$2"' _ "$1" "$2" 2>/dev/null
}

# ── Host key pinning ────────────────────────────────────────────────────────
# ssh_scan <host> <port> — "type key" lines offered by the host
ssh_scan() {
  { ssh-keyscan -T 5 -p "$2" "$1" 2>/dev/null || true; } | awk '!/^#/ && NF >= 3 {print $2, $3}' | sort -u
}

# ssh_fingerprints <"type key" lines on stdin> — SHA256 fingerprints
ssh_fingerprints() {
  local type key
  while read -r type key; do
    [[ -n "$key" ]] && printf '%s %s\n' "$type" "$key" | ssh-keygen -lf - 2>/dev/null | awk '{print $2}'
  done
}

# ssh_pinned_keys <host> <port> — "type key" lines currently pinned
ssh_pinned_keys() {
  _ssh_prepare
  # ssh-keygen -F exits 1 when nothing is pinned — that is an empty answer,
  # not an error (and must not trip pipefail in callers).
  { ssh-keygen -F "$(_ssh_host_pattern "$1" "$2")" -f "$CA_KNOWN_HOSTS" 2>/dev/null || true; } \
    | awk '!/^#/ && NF >= 3 {print $2, $3}' | sort -u
}

ssh_unpin() {  # ssh_unpin <host> <port>
  _ssh_prepare
  ssh-keygen -R "$(_ssh_host_pattern "$1" "$2")" -f "$CA_KNOWN_HOSTS" >/dev/null 2>&1 || true
  rm -f "$CA_KNOWN_HOSTS.old"
}

# ssh_pin <host> <port> [expected-fingerprint] [extra-port...]
# Pins the key the host presents on <port>, for <port> and every extra port
# (the bootstrap port and the regular ssh port share one host key).
#   - already pinned and unchanged → no-op
#   - pinned but different         → refused (possible MITM)
#   - new: must match expected fp, or be confirmed (or --yes for TOFU)
ssh_pin() {
  local host="$1" port="$2" expected="${3:-}"; shift 3 || shift $#
  local extra_ports=("$@") scanned pinned fps p

  _ssh_prepare
  scanned="$(ssh_scan "$host" "$port")"
  [[ -n "$scanned" ]] || { err "Could not read a host key from $host:$port"; return 1; }
  fps="$(ssh_fingerprints <<< "$scanned")"

  pinned="$(ssh_pinned_keys "$host" "$port")"
  if [[ -n "$pinned" ]]; then
    if [[ "$pinned" == "$scanned" ]] || grep -qxF -f <(printf '%s\n' "$scanned") <<< "$pinned"; then
      ok "Host key for $host:$port already pinned"
    else
      err "HOST KEY CHANGED for $host:$port — refusing to connect (possible man-in-the-middle)."
      err "  pinned:    $(ssh_fingerprints <<< "$pinned" | paste -sd' ')"
      err "  presented: $(paste -sd' ' <<< "$fps")"
      err "  If the node was legitimately rebuilt: ca node pin <name> --reset"
      return 1
    fi
  else
    if [[ -n "$expected" ]]; then
      grep -qxF "$expected" <<< "$fps" || {
        err "Host key for $host:$port does not match --host-key-fp $expected"
        err "  presented: $(paste -sd' ' <<< "$fps")"
        return 1
      }
      ok "Host key matches the expected fingerprint"
    else
      say "  Host key fingerprints for $host:$port:"
      while read -r p; do say "    $p"; done <<< "$fps"
      say "  Compare with the node's: ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub"
      confirm "Trust this host key?" || { err "Host key not trusted — aborting"; return 1; }
    fi
  fi

  # Write (or extend) pins for every requested port
  for p in "$port" "${extra_ports[@]}"; do
    [[ -n "$(ssh_pinned_keys "$host" "$p")" ]] && continue
    awk -v pat="$(_ssh_host_pattern "$host" "$p")" '{print pat, $1, $2}' <<< "$scanned" >> "$CA_KNOWN_HOSTS"
  done
  return 0
}

# ── The HA peer ─────────────────────────────────────────────────────────────
# peer_ssh <remote command...> — the standby, over the HA key. That key is the
# standby's forced command (ca ha recv): only HA protocol verbs run there.
# Host, port, user and key come from the HA role file (lib/ha.sh).
peer_ssh() {
  local host port user key
  { read -r host; read -r port; read -r user; read -r key; } < <(ha_peer_fields)
  [[ -n "$host" && -n "$key" ]] || { err "No HA peer configured (ca ha status)"; return 1; }
  _ssh_prepare; _ssh_opts yes yes ha-peer
  _ssh_guard ssh -i "$key" "${SSH_OPTS[@]}" -p "$port" "${user}@${host}" "$@"
}

peer_close() {
  local host port user key
  { read -r host; read -r port; read -r user; read -r key; } < <(ha_peer_fields)
  [[ -n "$host" ]] || return 0
  _ssh_prepare; _ssh_opts yes yes ha-peer
  ssh -i "$key" "${SSH_OPTS[@]}" -p "$port" -O exit "${user}@${host}" >/dev/null 2>&1 || true
}

# ── Bootstrap (password or key) connections ─────────────────────────────────
# bootstrap_ssh <host> <port> <user> <remote command...>
# Password comes from $SSHPASS (sshpass -e), never from argv; with
# $BOOTSTRAP_IDENTITY (a private key file) that key is used instead. The host
# key must already be pinned with ssh_pin.
bootstrap_ssh() {
  local host="$1" port="$2" user="$3"; shift 3
  _ssh_prepare
  if [[ -n "${BOOTSTRAP_IDENTITY:-}" ]]; then
    _ssh_guard ssh -i "$BOOTSTRAP_IDENTITY" -o IdentitiesOnly=yes "${SSH_SAFE_OPTS[@]}" -o PreferredAuthentications=publickey \
      -o "UserKnownHostsFile=$CA_KNOWN_HOSTS" -o "GlobalKnownHostsFile=/dev/null" \
      -o StrictHostKeyChecking=yes -o ConnectTimeout=10 -o BatchMode=yes -o LogLevel=ERROR \
      -p "$port" "${user}@${host}" "$@"
    return
  fi
  _ssh_guard sshpass -e ssh "${SSH_SAFE_OPTS[@]}" \
    -o "UserKnownHostsFile=$CA_KNOWN_HOSTS" \
    -o "GlobalKnownHostsFile=/dev/null" \
    -o StrictHostKeyChecking=yes \
    -o ConnectTimeout=10 \
    -o BatchMode=no \
    -o PubkeyAuthentication=no \
    -o PreferredAuthentications=password,keyboard-interactive \
    -o NumberOfPasswordPrompts=1 \
    -o LogLevel=ERROR \
    -p "$port" "${user}@${host}" "$@"
}

# key_ssh <key> <host> <port> <user> <remote command...> — before registration
key_ssh() {
  local key="$1" host="$2" port="$3" user="$4"; shift 4
  _ssh_prepare; _ssh_opts yes no
  _ssh_guard ssh -i "$key" "${SSH_OPTS[@]}" -p "$port" "${user}@${host}" "$@"
}
