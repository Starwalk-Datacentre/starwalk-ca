#!/bin/bash
# lib/agent.sh — talking to the node agent (node/agent/ca-agent).
#
# A node with "agent" in its registry entry only accepts agent requests: the
# control plane key is the agent's forced command, so there is no shell, no
# scp and no sudo beyond the agent's root helper. Requests are plain words
# (validated here and again on the node), payloads go on stdin.
# Nodes without "agent" are legacy nodes, served the pre-agent way until
# 'ca node upgrade' converts them.

[[ -n "${_CA_AGENT_LOADED:-}" ]] && return 0
_CA_AGENT_LOADED=1

AGENT_WORD_RE='^[A-Za-z0-9._:,*-]+$'

node_is_agent() { [[ -n "$(node_field "$1" '.agent // empty')" ]]; }

# ca_epoch — this control plane's epoch (raised by HA promotion; fences old primaries)
ca_epoch() { registry_query '.epoch // 1'; }

# agent_call <node> <verb> [args...] — stdin is the payload; prints the agent's reply.
# Fails if the agent answered ERR (the reason is printed to stderr) or ssh failed.
agent_call() {
  local node="$1"; shift
  local w out rc=0 errf sshmsg
  for w in "$@"; do
    [[ "$w" =~ $AGENT_WORD_RE ]] || { err "agent request: refusing argument '$w'"; return 64; }
  done
  _ssh_prepare
  errf="$(mktemp "$CA_RUN_DIR/agent-err.XXXXXX")"
  # only payload verbs read stdin; the others must not swallow the caller's input
  case "${1:-}" in
    stage|trust|self-update|config) out="$(node_ssh "$node" "$(ca_epoch) $*" 2>"$errf")" || rc=$? ;;
    *)                       out="$(node_ssh "$node" "$(ca_epoch) $*" </dev/null 2>"$errf")" || rc=$? ;;
  esac
  sshmsg="$(grep -v '^[[:space:]]*$' "$errf" | tail -1 || true)"
  rm -f "$errf"
  printf '%s\n' "$out"
  if grep -q '^ERR ' <<< "$out"; then
    err "agent on $node: $(grep '^ERR ' <<< "$out" | head -1 | cut -c5-)"
    return $(( rc ? rc : 1 ))
  fi
  (( rc == 0 )) || { err "agent on $node: ssh failed (exit $rc): ${sshmsg:-$(grep -v '^[[:space:]]*$' <<< "$out" | tail -1)}"; return "$rc"; }
  [[ -z "$sshmsg" ]] || warn "agent on $node: $sshmsg"
  return 0
}

# retry_transient <command...> — run it, and run it again (with growing pauses)
# when it fails with 255: ssh could not connect or the connection dropped.
# Any other failure is an answer, not a glitch, and is returned at once.
# Only for idempotent steps — never wrap 'activate'.
#   CA_RETRIES      extra attempts (default 2)
#   CA_RETRY_DELAY  first pause in seconds, tripled each time (default 2)
retry_transient() {
  local tries="${CA_RETRIES:-2}" delay="${CA_RETRY_DELAY:-2}" n=0 rc=0
  while :; do
    if "$@"; then return 0; else rc=$?; fi
    (( rc == 255 && n < tries )) || return "$rc"
    n=$((n + 1))
    warn "ssh trouble (exit 255) — retry $n/$tries in ${delay}s"
    sleep "$delay"
    delay=$((delay * 3))
  done
}

# agent_push_trust <node> — stage the trust bundle ($CA_CHAIN) on the node; it goes
# live with the next activate (a renewal, or 'ca trust push')
agent_push_trust() { agent_call "$1" trust < "$CA_CHAIN" >/dev/null; }

# valid_agent_version <string> — it comes from the node and is stored in the registry
valid_agent_version() { [[ "$1" =~ ^[A-Za-z0-9._+-]{1,64}$ ]]; }

# agent_hello <node> — the agent's facts as JSON {version, epoch, time, distro, ...}
agent_hello() {
  local out
  out="$(agent_call "$1" hello)" || return 1
  grep '^AGENT|' <<< "$out" | jq -Rn '[inputs | split("|") | {(.[1]): .[2]}] | add'
}

# agent_template_files — the service templates that travel with the agent, one path per line:
# the shipped ones, each replaced by a control-plane override of the same name, plus
# override-only ones. (A node's own /etc/ca-agent/services/ still wins over all of them.)
agent_template_files() {
  local f name
  for f in "$CA_CODE_DIR"/templates/services/*.conf "$CA_TEMPLATE_DIR"/services/*.conf; do
    [[ -f "$f" ]] || continue
    name="$(basename "$f")"
    if [[ "$f" == "$CA_CODE_DIR"/* && -f "$CA_TEMPLATE_DIR/services/$name" ]]; then continue; fi
    printf '%s\n' "$f"
  done
}

# agent_release — what a node should run: the agent's own version (node/AGENT_VERSION, which
# is independent of the control plane's) and a short hash of everything in the bundle, so a
# changed template (shipped or overridden here) also shows as an update, and nothing else does.
agent_release() {
  if [[ -n "${_AGENT_RELEASE:-}" ]]; then printf '%s\n' "$_AGENT_RELEASE"; return 0; fi
  local base f hash
  base="$(tr -d '[:space:]' < "$CA_CODE_DIR/node/AGENT_VERSION" 2>/dev/null)"
  [[ -n "$base" ]] || base="$CA_VERSION"
  hash="$( { for f in "$CA_CODE_DIR/node/agent/ca-agent" "$CA_CODE_DIR/node/agent/ca-agent-priv" \
                      "$CA_CODE_DIR/node/agent/install-agent.sh" "$CA_CODE_DIR/lib/remote/activate.sh"; do
                printf '%s\n' "${f##*/}"; cat "$f"; done
              while IFS= read -r f; do printf '%s\n' "${f##*/}"; cat "$f"; done < <(agent_template_files)
            } | { sha256sum 2>/dev/null || cksum; } | cut -c1-8)"
  _AGENT_RELEASE="$base+$hash"
  printf '%s\n' "$_AGENT_RELEASE"
}

# agent_bundle — path to a self-installing agent bundle for this release
# (install-agent.sh with the agent files embedded as base64 tar.gz)
agent_bundle() {
  if [[ -n "${_AGENT_BUNDLE:-}" && -f "$_AGENT_BUNDLE" ]]; then printf '%s\n' "$_AGENT_BUNDLE"; return 0; fi
  local stage out rel f
  rel="$(agent_release)"
  mkdir -p "$CA_RUN_DIR"
  stage="$(mktemp -d "$CA_RUN_DIR/agent.XXXXXX")"
  out="$CA_RUN_DIR/agent-bundle-$rel.sh"
  mkdir -p "$stage/templates/services"
  cp "$CA_CODE_DIR/node/agent/ca-agent" "$CA_CODE_DIR/node/agent/ca-agent-priv" "$CA_CODE_DIR/lib/remote/activate.sh" "$stage/"
  while IFS= read -r f; do cp "$f" "$stage/templates/services/"; done < <(agent_template_files)
  printf '%s\n' "$rel" > "$stage/VERSION"
  {
    echo '#!/bin/bash'
    echo "# ca-agent $rel bundle — built by ca $CA_VERSION on $(now_utc)"
    echo "#   on the node, as root:  bash <this file>      (updates the agent; keys and config stay)"
    echo "_ca_payload() { base64 -d <<'__CA_AGENT_PAYLOAD__'"
    tar -czf - -C "$stage" . | base64
    echo '__CA_AGENT_PAYLOAD__'
    echo '}'
    cat "$CA_CODE_DIR/node/agent/install-agent.sh"
  } > "$out"
  rm -rf -- "${stage:?}"
  _AGENT_BUNDLE="$out"
  printf '%s\n' "$out"
}
