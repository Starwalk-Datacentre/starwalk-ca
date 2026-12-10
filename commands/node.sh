#!/bin/bash
# commands/node.sh — ca node add | rm | ls | show | pin | set | upgrade | bundle

node_usage() {
  cat <<USAGE_EOF

Usage:
  ca node add <name> --ip <ip> --port <bootstrap-port> --user <bootstrap-user> [flags]
  ca node rm <name> [--purge] [--with-routes]
  ca node ls
  ca node show <name>
  ca node pin <name> [--reset] [--host-key-fp <SHA256:...>]
  ca node pin --all
  ca node set <name> [--ip <ip>] [--ssh-port <port>]   the node moved (new address or ssh port)
  ca node upgrade <name> | --all
  ca node bundle > agent.sh      the agent as one script, for nodes that refuse self-update

Run 'ca node <verb> --help' for flags.

USAGE_EOF
}

# ── node add ────────────────────────────────────────────────────────────────
node_add() {
  local NAME IP PORT BUSER BPASS PASS_FILE SSH_PORT HOST_FP CERT_USER
  cli_begin "node add" "Enroll a node through the bootstrap window opened by the node installer." "json dry-run yes"
  cli_arg NAME
  cli_opt --name        name!  NAME      "Friendly name for the node (e.g. grafana-01)"
  cli_opt --ip          host!  IP        "IP address or hostname of the node"
  cli_opt --port        port!  PORT      "Bootstrap SSH port printed by the node installer"
  cli_opt --user        user!  BUSER     "Bootstrap username printed by the node installer"
  cli_opt --pass-file   str    PASS_FILE "File containing the bootstrap password"
  cli_opt --ssh-port    port   SSH_PORT  "Regular SSH port after bootstrap" 22
  cli_opt --host-key-fp str    HOST_FP   "Expected host key fingerprint (SHA256:...) — skips the prompt"
  cli_opt --cert-user   user   CERT_USER "Account the CA logs in as after enrollment" cert
  cli_opt --pass        str    BPASS     "Bootstrap password (deprecated: visible in ps and shell history)"
  cli_example "ca node add web-01 --ip 10.0.0.5 --port 2222 --user bootstrap-1a2b3c4d --pass-file ./pw"
  cli_example "SSHPASS='...' ca node add web-01 --ip 10.0.0.5 --port 2222 --user bootstrap-1a2b3c4d --yes"
  cli_parse "$@"

  require_cmd jq ssh ssh-keygen ssh-keyscan sshpass timeout
  registry_require

  node_exists "$NAME" && die "Node '$NAME' is already enrolled — re-enrolling? Run: ca node rm $NAME --purge"
  local NODE_KEY="$CA_KEYS_DIR/${NAME}_ed25519"
  [[ -e "$NODE_KEY" ]] && die "Key already exists at $NODE_KEY — re-enrolling? Run: ca node rm $NAME --purge"

  info "Checking $IP:$PORT ..."
  tcp_probe "$IP" "$PORT" || die "Cannot reach $IP:$PORT — has the node installer been run, and is the bootstrap window still open?"
  ok "Node reachable"

  if [[ "$CA_DRY_RUN" == true ]]; then
    local fps
    fps="$(ssh_scan "$IP" "$PORT" | ssh_fingerprints | paste -sd' ')"
    say "[dry-run] would pin host key ($fps), generate $NODE_KEY,"
    say "          install it for '$CERT_USER' on $IP, close the bootstrap window"
    say "          and register '$NAME' (ssh port $SSH_PORT). Nothing was changed."
    [[ "$CA_JSON" == true ]] && json_out '{ok: true, dry_run: true, node: $n, ip: $ip, host_key_fingerprints: ($fp | split(" "))}' \
      --arg n "$NAME" --arg ip "$IP" --arg fp "$fps"
    return 0
  fi

  # Bootstrap password — kept out of argv of every child process
  if [[ -n "$PASS_FILE" ]]; then
    BPASS="$(read_secret "$PASS_FILE")" || die "$EX_USAGE" "Cannot read --pass-file $PASS_FILE"
  elif [[ -n "${SSHPASS:-}" ]]; then
    BPASS="$SSHPASS"
  elif [[ -n "$BPASS" ]]; then
    warn "--pass is deprecated: the password is visible in 'ps' and shell history. Use --pass-file or SSHPASS."
  elif [[ -t 0 ]]; then
    read -rsp "  Bootstrap password for ${BUSER}@${IP}: " BPASS; echo ""
  fi
  [[ -n "$BPASS" ]] || die "$EX_USAGE" "No bootstrap password given (--pass-file, SSHPASS or prompt)"
  export SSHPASS="$BPASS"
  unset BPASS

  # Pin the host key before sending any secret to it. The bootstrap port and
  # the regular port are the same sshd, so one key is pinned for both.
  info "Verifying host key..."
  ssh_pin "$IP" "$PORT" "$HOST_FP" "$SSH_PORT" || exit "$EX_FAIL"
  local FINGERPRINT_HOST
  FINGERPRINT_HOST="$(ssh_pinned_keys "$IP" "$PORT" | ssh_fingerprints | paste -sd' ')"

  # Until the node accepts the new key a failure leaves nothing useful behind:
  # remove the keypair so a retry starts clean. Afterwards the node trusts the
  # key, so keep it and say how to finish.
  _NODE_ADD_STAGE="start" _NODE_ADD_KEY="$NODE_KEY"
  trap '_node_add_on_exit' EXIT

  info "Generating keypair for $NAME..."
  _NODE_ADD_STAGE="keygen"
  mkdir -p "$CA_KEYS_DIR"; chmod 700 "$CA_KEYS_DIR"
  ssh-keygen -q -t ed25519 -C "ca@${NAME}" -f "$NODE_KEY" -N ""
  chmod 600 "$NODE_KEY"; chmod 644 "${NODE_KEY}.pub"
  local PUBKEY
  PUBKEY="$(cat "${NODE_KEY}.pub")"
  ok "Keypair generated"

  info "Detecting node distro..."
  local raw result family ssh_svc
  raw="$(bootstrap_ssh "$IP" "$PORT" "$BUSER" bash < "$CA_CODE_DIR/lib/remote/detect.sh")" \
    || die "Bootstrap login failed (wrong password, or the window closed?)"
  result="$(grep '^RESULT:' <<< "$raw" | tail -1 || true)"
  [[ -n "$result" ]] || die "Could not detect node distro"
  IFS='|' read -r family ssh_svc <<< "${result#RESULT:}"
  # Remote-supplied values are spliced into a remote command below
  [[ "$family"  =~ ^(debian|rhel|arch|unknown)$ ]] || die "Unexpected distro family from node: $family"
  [[ "$ssh_svc" =~ ^(ssh|sshd)$ ]]                 || die "Unexpected ssh service from node: $ssh_svc"
  info "Node distro: $family (ssh service: $ssh_svc)"

  info "Installing the node agent for $CERT_USER..."
  _NODE_ADD_STAGE="pubkey"
  local bundle
  bundle="$(agent_bundle)"
  local inst
  inst="$(bootstrap_ssh "$IP" "$PORT" "$BUSER" "sudo -n bash -s -- $(ssh_q --cert-user "$CERT_USER" --pubkey "$PUBKEY")" < "$bundle" 2>&1)" \
    || die "Agent installation failed on the node: $(grep -v '^[[:space:]]*$' <<< "$inst" | tail -3 | paste -sd' ' -)"
  grep -E '^\[agent\]' <<< "$inst" | sed 's/^/    /' || true
  ok "Agent installed; the CA key can only run the agent on this node"

  info "Verifying the agent answers on the CA key..."
  local hello
  # through the node's regular ssh port, the way every later call will reach it (the bootstrap
  # port only serves the bootstrap user, by password)
  hello="$(key_ssh "$NODE_KEY" "$IP" "$((10#$SSH_PORT))" "$CERT_USER" "$(ca_epoch) hello")" || true
  grep -q '^OK$' <<< "$hello" \
    || die "The agent did not answer over the new key — is $IP:$SSH_PORT the node's regular ssh port (--ssh-port), and does its sshd allow key logins? $(tail -1 <<< "$hello")"
  local agent_version
  agent_version="$(sed -n 's/^AGENT|version|//p' <<< "$hello" | head -1)"
  valid_agent_version "$agent_version" || die "The node's agent reported an invalid version — not registering it"
  _NODE_ADD_STAGE="access_ok"
  ok "Agent $agent_version answering as $CERT_USER"

  info "Closing bootstrap window..."
  bootstrap_ssh "$IP" "$PORT" "$BUSER" "bash -s -- $(ssh_q "$ssh_svc" "$BUSER")" < "$CA_CODE_DIR/lib/remote/close-bootstrap.sh"
  # the window's sshd stops a moment after this session: confirm the port is really shut
  if [[ "$PORT" != "$((10#$SSH_PORT))" ]]; then
    local _t
    for _t in 1 2 3 4 5 6 7 8 9 10 11 12; do tcp_probe "$IP" "$PORT" 1 || break; sleep 1; done
    if tcp_probe "$IP" "$PORT" 1; then warn "Bootstrap port $PORT still answers — the node closes it by itself within 15 minutes"
    else ok "Bootstrap port $PORT closed"; fi
  fi

  info "Registering node..."
  local ts key_fp
  ts="$(now_utc)"
  key_fp="$(ssh-keygen -lf "${NODE_KEY}.pub" | awk '{print $2}')"
  registry_write '
    .nodes = ((.nodes // []) | map(select(.name != $name))) + [{
      name:          $name,
      ip:            $ip,
      ssh_port:      $ssh_port,
      cert_user:     $cert_user,
      key:           $key,
      fingerprint:   $fp,
      host_key_fp:   $host_fp,
      distro_family: $family,
      agent:         $agent,
      services:      [],
      enrolled_at:   $ts,
      status:        "enrolled"
    }]' \
    --arg name "$NAME" --arg ip "$IP" --argjson ssh_port "$((10#$SSH_PORT))" \
    --arg cert_user "$CERT_USER" --arg key "$NODE_KEY" --arg fp "$key_fp" \
    --arg host_fp "$FINGERPRINT_HOST" --arg family "$family" --arg ts "$ts" --arg agent "$agent_version"
  _NODE_ADD_STAGE="done"
  ok "Node registered"

  if [[ "$CA_JSON" == true ]]; then
    registry_query '.nodes[] | select(.name == $n) | {ok: true, node: .}' -c --arg n "$NAME" | json_print
    return 0
  fi
  [[ "$CA_QUIET" == true ]] && return 0
  cat <<SUMMARY

════════════════════════════════════════════════════════
  $NAME enrolled

  IP:          $IP
  SSH port:    $SSH_PORT
  Distro:      $family
  Key:         $NODE_KEY
  Fingerprint: $key_fp
  Host key:    $FINGERPRINT_HOST
  Enrolled:    $ts

  Next — add a service and a route:
  ca service add nginx --node $NAME
  ca route add <route> --domain <domain> --outreach <node> --app $NAME --app-ip $IP
════════════════════════════════════════════════════════
SUMMARY
}

_node_add_on_exit() {
  local rc=$?
  (( rc == 0 )) && return
  case "${_NODE_ADD_STAGE:-}" in
    keygen|pubkey)
      rm -f "$_NODE_ADD_KEY" "${_NODE_ADD_KEY}.pub"
      err "Enrollment failed — generated keypair removed, safe to retry"
      ;;
    access_ok)
      err "Enrollment failed after the node accepted the key."
      err "  Key kept at $_NODE_ADD_KEY — the node now trusts it."
      err "  Check the bootstrap cleanup on the node, then retry registration."
      ;;
  esac
}

# ── node rm ─────────────────────────────────────────────────────────────────
node_rm() {
  local NAME PURGE WITH_ROUTES
  cli_begin "node rm" "Remove a node from the registry. The node itself is not touched." "json dry-run yes"
  cli_arg NAME
  cli_opt --name        name! NAME        "Node to remove"
  cli_opt --purge       bool  PURGE       "Also shred the node's SSH keypair on this machine"
  cli_opt --with-routes bool  WITH_ROUTES "Also remove the routes and certs that use this node (otherwise refused)"
  cli_example "ca node rm web-01 --purge --yes"
  cli_parse "$@"

  registry_require
  registry_lock
  node_exists "$NAME" || die "Node '$NAME' not found"

  local key ip port routes=()
  IFS=$'\t' read -r key ip port < <(registry_query \
    '.nodes[] | select(.name == $n) | [(.key // ""), .ip, (.ssh_port // 22 | tostring)] | @tsv' --arg n "$NAME")
  local certs=()
  mapfile -t routes < <(routes_using_node "$NAME")
  mapfile -t certs < <(registry_query '.certs[]? | select(.node == $n) | .id' --arg n "$NAME")

  if (( ${#routes[@]} + ${#certs[@]} )) && [[ "$WITH_ROUTES" != true ]]; then
    (( ${#routes[@]} )) && err "Node '$NAME' is used by ${#routes[@]} route(s): ${routes[*]}"
    (( ${#certs[@]} ))  && err "Node '$NAME' has ${#certs[@]} cert(s): ${certs[*]}"
    err "  Removing it would leave those failing on every renewal."
    die "  Re-run with --with-routes to remove them too."
  fi

  say ""
  say "  Node to remove:   $NAME ($ip)"
  (( ${#routes[@]} )) && say "  Routes using it:  ${routes[*]} (removed if it is the only member of a pool, otherwise just left)"
  (( ${#certs[@]} ))  && say "  Certs to remove:  ${certs[*]}"
  [[ "$PURGE" == true ]] && say "  Keypair will be shredded: $key"
  say ""
  if [[ "$CA_DRY_RUN" != true ]]; then
    confirm "Remove node '$NAME'?" || { say "Aborted."; return 0; }
  fi

  # a route loses the node from its pools, and goes away only if that empties a pool
  registry_write "$REG_DEFS"'
    .nodes  |= map(select(.name != $n))
    | .routes = ((.routes // []) | map(
        if route_uses(.; $n) then
          route_materialize
          | .outreach_members |= map(select(.node != $n))
          | .app_members |= map(select(.node != $n))
          | select((.outreach_members | length) > 0 and (.app_members | length) > 0)
          | .outreach_node = .outreach_members[0].node | .outreach_cert = .outreach_members[0].cert
          | .app_node = .app_members[0].node | .app_ip = .app_members[0].ip
        else . end))
    | .certs  = ((.certs // []) | map(select(.node != $n)))' \
    --arg n "$NAME"
  [[ "$CA_DRY_RUN" == true ]] && { say "[dry-run] nothing removed"; return 0; }

  ok "'$NAME' removed from registry"
  (( ${#routes[@]} )) && ok "Routes updated or removed: ${routes[*]}"

  # Drop the host key pin unless another node still uses that address
  if ! registry_has 'any(.nodes[]?; .ip == $ip and ((.ssh_port // 22) | tostring) == $p)' --arg ip "$ip" --arg p "$port"; then
    ssh_unpin "$ip" "$port"
  fi

  if [[ "$PURGE" == true && -n "$key" && -f "$key" ]]; then
    shred -u "$key" "${key}.pub" 2>/dev/null || rm -f "$key" "${key}.pub"
    ok "Keypair shredded: $key"
  fi

  if [[ "$CA_JSON" == true ]]; then
    json_out '{ok: true, removed: $n, routes_removed: $r, purged: $p}' \
      --arg n "$NAME" --argjson r "$(printf '%s\n' "${routes[@]}" | jq -R . | jq -sc 'map(select(. != ""))')" \
      --argjson p "$PURGE"
    return 0
  fi
  say ""
  say "  The node itself is untouched — certs and the cert user stay"
  say "  on it until you clean them up there."
}

# ── node ls ─────────────────────────────────────────────────────────────────
node_ls() {
  cli_begin "node ls" "List enrolled nodes." "json"
  cli_parse "$@"
  registry_require

  if [[ "$CA_JSON" == true ]]; then
    registry_query "$REG_DEFS"'. as $r | [.nodes[]? as $n | $n + {routes: [$r.routes[]? | select(route_uses(.; $n.name)) | .name]}]' -c \
      | json_print
    return 0
  fi

  local rows
  rows="$(registry_query "$REG_DEFS"'
    . as $r | all_certs as $c | .nodes[]? | .name as $nn | [
      .name, .ip, ((.ssh_port // 22) | tostring), (.distro_family // "-"), (.agent // "legacy"),
      ((.services // []) | map(.name) | join(",") | if . == "" then "-" else . end),
      ([$r.routes[]? | select(route_uses(.; $nn))] | length | tostring),
      ([$c[] | select(.node == $nn)] | length | tostring),
      (.enrolled_at // "-")
    ] | @tsv')"
  if [[ -z "$rows" ]]; then say "  No nodes enrolled yet — see: ca node add --help"; return 0; fi
  { printf 'NAME\tIP\tSSH\tDISTRO\tAGENT\tSERVICES\tROUTES\tCERTS\tENROLLED\n'; printf '%s\n' "$rows"; } | column -t -s $'\t'
}

# ── node show ───────────────────────────────────────────────────────────────
node_show() {
  local NAME
  cli_begin "node show" "Show a node: services, certs, routes and pinned host key." "json"
  cli_arg NAME
  cli_opt --name name! NAME "Node name"
  cli_parse "$@"
  registry_require
  node_exists "$NAME" || die "Node '$NAME' not found"

  local ip port pinned
  IFS=$'\t' read -r ip port < <(registry_query '.nodes[] | select(.name == $n) | [.ip, (.ssh_port // 22 | tostring)] | @tsv' --arg n "$NAME")
  pinned="$(ssh_pinned_keys "$ip" "$port" | ssh_fingerprints | paste -sd' ')"

  local certs
  certs="$(registry_certs 'map(select(.node == $n))' -c --arg n "$NAME" \
           | jq -c --argjson st "$(state_query '.certs' -c)" 'map(. + {state: ($st[.id] // null)})')"
  if [[ "$CA_JSON" == true ]]; then
    registry_query "$REG_DEFS"'. as $r | .nodes[] | select(.name == $n)
      | . + {routes: [$r.routes[]? | select(route_uses(.; $n))],
             certs: $certs,
             pinned_host_keys: ($pinned | split(" ") | map(select(. != "")))}' \
      -c --arg n "$NAME" --arg pinned "$pinned" --argjson certs "$certs" | json_print
    return 0
  fi

  registry_query "$REG_DEFS"'. as $r | .nodes[] | select(.name == $n) |
    "  \(.name)  [\(.ip):\(.ssh_port // 22)]  distro: \(.distro_family // "-")",
    "  cert user:    \(.cert_user // "cert")",
    "  agent:        \(.agent // "none (legacy node: CA keys are made on the control plane) — run: ca node upgrade \(.name)")",
    "  key:          \(.key)  (\(.fingerprint // "-"))",
    "  enrolled:     \(.enrolled_at // "-")",
    "",
    "  services:",
    (if (.services // []) == [] then "    none" else
      (.services[] | "    \(.name)    template: \(.template // .name)" + (if .reload then "    reload: \(.reload)" else "" end))
    end),
    "",
    "  certs:",
    (if $certs == [] then "    none" else
      ($certs[] | "    \(.id)  \(.service)  \(.type)  profile=\(.profile)" + (if .route then "  route=\(.route)" else "" end)
                  + (if .enabled == false then "  (disabled)" else "" end)
                  + "  renewed: \(.state.last_success // "never")")
    end),
    "",
    "  routes:",
    ([$r.routes[]? | select(route_uses(.; $n))] as $rt |
      if $rt == [] then "    none" else
      ($rt[] | . as $x | "    \(.name)  \(.domain)  (\([(if (route_outreach($x) | map(.node) | index($n)) != null then "outreach" else empty end),
                                              (if (route_apps($x) | map(.node) | index($n)) != null then "app" else empty end)] | join(" + ")))") end)
  ' --arg n "$NAME" --argjson certs "$certs"
  say ""
  say "  pinned host key: ${pinned:-NOT PINNED (pinned on next contact, or run: ca node pin $NAME)}"
}

# ── node pin ────────────────────────────────────────────────────────────────
node_pin() {
  local NAME ALL RESET HOST_FP
  cli_begin "node pin" "Pin a node's SSH host key, or re-pin after a legitimate rebuild." "json yes"
  cli_arg NAME
  cli_opt --name        name NAME    "Node name"
  cli_opt --all         bool ALL     "Pin every node that is not pinned yet"
  cli_opt --reset       bool RESET   "Forget the current pin first (after a verified rebuild)"
  cli_opt --host-key-fp str  HOST_FP "Expected fingerprint (SHA256:...) — skips the prompt"
  cli_example "ca node pin web-01 --reset --host-key-fp SHA256:AbC..."
  cli_example "ca node pin --all --yes      # trust-on-first-use for every unpinned node"
  cli_parse "$@"
  registry_require

  local names=() n ip port failed=0 pinned_now=()
  if [[ "$ALL" == true ]]; then
    mapfile -t names < <(registry_query '.nodes[]?.name')
  else
    [[ -n "$NAME" ]] || die "$EX_USAGE" "Give a node name or --all"
    node_exists "$NAME" || die "Node '$NAME' not found"
    names=("$NAME")
  fi

  for n in "${names[@]}"; do
    IFS=$'\t' read -r ip port < <(registry_query '.nodes[] | select(.name == $n) | [.ip, (.ssh_port // 22 | tostring)] | @tsv' --arg n "$n")
    if [[ "$RESET" == true ]]; then
      confirm "Forget the pinned host key for $n ($ip:$port)?" || continue
      ssh_unpin "$ip" "$port"
    fi
    info "$n ($ip:$port)"
    if ssh_pin "$ip" "$port" "$HOST_FP"; then
      local fp
      fp="$(ssh_pinned_keys "$ip" "$port" | ssh_fingerprints | paste -sd' ')"
      registry_write '(.nodes[] | select(.name == $n) | .host_key_fp) = $fp' --arg n "$n" --arg fp "$fp"
      pinned_now+=("$n")
    else
      failed=$((failed + 1))
    fi
  done

  [[ "$CA_JSON" == true ]] && json_out '{ok: ($f == 0), pinned: $p, failed: $f}' \
    --argjson p "$(printf '%s\n' "${pinned_now[@]}" | jq -R . | jq -sc 'map(select(. != ""))')" --argjson f "$failed"
  (( failed == 0 ))
}

# ── node set ────────────────────────────────────────────────────────────────
# A node moved: a new DHCP lease, a renumbering, a new ssh port. The pinned host key
# moves with it only when the new address presents that same key; a different key is a
# different machine (or a rebuild) and takes --host-key-fp, checked on the node itself.
# Routes whose app address was the node's old address follow it; the server certs that
# name that address are listed for reissue (they are not reissued here).
node_set() {
  local NAME IP SSH_PORT HOST_FP
  cli_begin "node set" "Change a node's address or SSH port (after a renumbering or a new DHCP lease)." "json dry-run yes"
  cli_arg NAME
  cli_opt --name        name! NAME     "Node to change"
  cli_opt --ip          host  IP       "Its new IP address or hostname"
  cli_opt --ssh-port    port  SSH_PORT "Its new SSH port"
  cli_opt --host-key-fp str   HOST_FP  "Accept this host key (SHA256:...) if the node presents a different one than pinned (verified rebuild)"
  cli_example "ca node set app-01 --ip 192.168.1.26"
  cli_example "ca node set web-01 --ssh-port 2222"
  cli_parse "$@"
  [[ -n "$IP" || -n "$SSH_PORT" ]] || _cli_usage_error "Give --ip and/or --ssh-port"
  registry_require
  registry_lock
  node_exists "$NAME" || die "$EX_PRECOND" "Node '$NAME' not found"

  local old_ip old_port new_ip new_port
  IFS=$'\t' read -r old_ip old_port < <(registry_query \
    '.nodes[] | select(.name == $n) | [.ip, (.ssh_port // 22 | tostring)] | @tsv' --arg n "$NAME")
  new_ip="${IP:-$old_ip}"
  new_port="$((10#${SSH_PORT:-$old_port}))"
  if [[ "$new_ip" == "$old_ip" && "$new_port" == "$old_port" ]]; then
    ok "$NAME is already at $old_ip:$old_port"
    [[ "$CA_JSON" == true ]] && json_out '{ok: true, node: $n, changed: false}' --arg n "$NAME"
    return 0
  fi

  # what follows the old address: route app members on it, and the certs naming it
  local routes=() certs=()
  if [[ "$new_ip" != "$old_ip" ]]; then
    mapfile -t routes < <(registry_query "$REG_DEFS"'.routes[]? | . as $r
      | select(any(route_apps($r)[]; .node == $n and .ip == $old)) | .name' --arg n "$NAME" --arg old "$old_ip")
    mapfile -t certs < <(registry_certs '.[] | select(.node == $n and ((.sans // []) | index($old)) != null) | .id' \
      --arg n "$NAME" --arg old "$old_ip")
  fi

  # the host key: the one pinned for the old address, or the --host-key-fp one
  local pinned scanned fps key_state
  pinned="$(ssh_pinned_keys "$old_ip" "$old_port")"
  scanned="$(ssh_scan "$new_ip" "$new_port")"
  [[ -n "$scanned" ]] || die "$EX_PRECOND" "No SSH host key from $new_ip:$new_port — is $NAME there, and is sshd on that port?"
  fps="$(ssh_fingerprints <<< "$scanned")"
  if [[ -n "$pinned" ]] && grep -qxF -f <(printf '%s\n' "$scanned") <<< "$pinned"; then
    key_state=same
  elif [[ -n "$HOST_FP" ]] && grep -qxF "$HOST_FP" <<< "$fps"; then
    key_state=accepted
  else
    if [[ -n "$pinned" ]]; then
      err "$new_ip:$new_port presents a different host key than the one pinned for $NAME."
      err "  pinned:    $(ssh_fingerprints <<< "$pinned" | paste -sd' ')"
    else
      err "$NAME has no pinned host key to compare $new_ip:$new_port with."
    fi
    err "  presented: $(paste -sd' ' <<< "$fps")"
    [[ -n "$HOST_FP" ]] && err "  --host-key-fp $HOST_FP matches none of them."
    err "  A different key is a different machine, or a rebuilt one. Check on the node:"
    err "    ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub"
    die "$EX_PRECOND" "  and if it matches: ca node set $NAME${IP:+ --ip $IP}${SSH_PORT:+ --ssh-port $SSH_PORT} --host-key-fp <SHA256:...>"
  fi

  # a pin already at the new address must be this host's, unless nothing uses it any more
  local at_new stale_new=false other
  at_new="$(ssh_pinned_keys "$new_ip" "$new_port")"
  if [[ -n "$at_new" ]] && ! grep -qxF -f <(printf '%s\n' "$scanned") <<< "$at_new"; then
    other="$(registry_query '[.nodes[]? | select(.name != $n and .ip == $ip and ((.ssh_port // 22) | tostring) == $p) | .name] | join(", ")' \
      --arg n "$NAME" --arg ip "$new_ip" --arg p "$new_port")"
    [[ -z "$other" ]] || die "$EX_PRECOND" "$other is enrolled at $new_ip:$new_port with a different pinned host key — two machines cannot share one address"
    stale_new=true
  fi

  say ""
  say "  $NAME:  $old_ip:$old_port  →  $new_ip:$new_port"
  if [[ "$key_state" == same ]]; then say "  host key:  the pinned one ($(ssh_fingerprints <<< "$pinned" | paste -sd' '))"
  else say "  host key:  NEW, matches --host-key-fp $HOST_FP"; fi
  (( ${#routes[@]} )) && say "  routes whose app address moves with it: ${routes[*]}"
  (( ${#certs[@]} ))  && say "  certs naming the old address (reissue them after): ${certs[*]}"
  [[ "$stale_new" == true ]] && say "  a stale pin for $new_ip:$new_port (no node uses it) is replaced"
  say ""
  if [[ "$CA_DRY_RUN" == true ]]; then
    say "[dry-run] nothing changed"
    [[ "$CA_JSON" == true ]] && json_out '{dry_run: true, node: $n, from: {ip: $oi, ssh_port: $op}, to: {ip: $ni, ssh_port: $np},
        host_key: $k, routes: $r, reissue: $c}' --arg n "$NAME" --arg oi "$old_ip" --argjson op "$old_port" \
        --arg ni "$new_ip" --argjson np "$new_port" --arg k "$key_state" \
        --argjson r "$(printf '%s\n' ${routes[@]+"${routes[@]}"} | jq -R . | jq -sc 'map(select(. != ""))')" \
        --argjson c "$(printf '%s\n' ${certs[@]+"${certs[@]}"} | jq -R . | jq -sc 'map(select(. != ""))')"
    return 0
  fi
  confirm "Move $NAME to $new_ip:$new_port?" || { say "Aborted."; return 0; }

  node_close "$NAME"
  # pin first: an extra pin is harmless if the registry write fails, a missing one is not
  local keep line pat
  if [[ "$key_state" == same ]]; then keep="$pinned"; else keep="$scanned"; fi
  pat="$(_ssh_host_pattern "$new_ip" "$new_port")"
  [[ "$stale_new" == true ]] && ssh_unpin "$new_ip" "$new_port"
  while IFS= read -r line; do
    [[ -n "$line" ]] || continue
    grep -qxF "$pat $line" "$CA_KNOWN_HOSTS" 2>/dev/null || printf '%s %s\n' "$pat" "$line" >> "$CA_KNOWN_HOSTS"
  done <<< "$keep"
  local fp
  fp="$(ssh_pinned_keys "$new_ip" "$new_port" | ssh_fingerprints | paste -sd' ')"

  registry_write "$REG_DEFS"'
    (.nodes[] | select(.name == $n)) |= (.ip = $ip | .ssh_port = $port | .host_key_fp = $fp)
    | .routes = ((.routes // []) | map(
        (if .app_members then .app_members |= map(if .node == $n and .ip == $old then .ip = $ip else . end) else . end)
        | (if .app_node == $n and .app_ip == $old then .app_ip = $ip else . end)))' \
    --arg n "$NAME" --arg ip "$new_ip" --argjson port "$new_port" --arg fp "$fp" --arg old "$old_ip"
  _SSH_NODE_CACHE=()
  ok "$NAME is now at $new_ip:$new_port"

  # the old pin goes unless another node still uses that address
  if ! registry_has 'any(.nodes[]?; .ip == $ip and ((.ssh_port // 22) | tostring) == $p)' --arg ip "$old_ip" --arg p "$old_port"; then
    ssh_unpin "$old_ip" "$old_port"
  fi

  local reach=legacy
  if node_is_agent "$NAME"; then
    if agent_call "$NAME" hello >/dev/null 2>&1; then reach=ok; ok "The agent answers at the new address"
    else reach=unreachable; warn "The agent does not answer at $new_ip:$new_port yet — check: ca status --live"; fi
  fi

  if [[ "$CA_JSON" == true ]]; then
    json_out '{ok: true, node: $n, from: {ip: $oi, ssh_port: $op}, to: {ip: $ni, ssh_port: $np},
        host_key: $k, routes: $r, reissue: $c, agent: $a}' --arg n "$NAME" --arg oi "$old_ip" --argjson op "$old_port" \
        --arg ni "$new_ip" --argjson np "$new_port" --arg k "$key_state" --arg a "$reach" \
        --argjson r "$(printf '%s\n' ${routes[@]+"${routes[@]}"} | jq -R . | jq -sc 'map(select(. != ""))')" \
        --argjson c "$(printf '%s\n' ${certs[@]+"${certs[@]}"} | jq -R . | jq -sc 'map(select(. != ""))')"
    return 0
  fi
  if (( ${#certs[@]} + ${#routes[@]} )); then
    say ""
    say "  Next:"
    local r c
    for c in ${certs[@]+"${certs[@]}"}; do say "    ca renew --cert $c          # its SANs name the old address"; done
    for r in ${routes[@]+"${routes[@]}"}; do
      say "    ca route snippet $r --install   # the outreach side still proxies to $old_ip (or edit it by hand)"
    done
  fi
}

# ── node bundle ─────────────────────────────────────────────────────────────
# The agent as one self-installing script, for nodes that do not allow self-update.
node_bundle() {
  cli_begin "node bundle" "Print the node agent as a self-installing script (for nodes that refuse self-update)." ""
  cli_example "ca node bundle > agent.sh && scp agent.sh web-01: && ssh web-01 sudo bash agent.sh"
  cli_parse "$@"
  local b
  b="$(agent_bundle)"
  [[ -t 1 ]] && die "$EX_USAGE" "Redirect it to a file: ca node bundle > agent.sh"
  cat "$b"
  info "agent $(agent_release): copy it to the node and run 'sudo bash <file>' there; keys and config stay" >&2
}

# ── node upgrade ────────────────────────────────────────────────────────────
# Legacy node (pre-agent): uses the old broad sudo rules one last time to
# install the agent, force the CA key to it and delete those rules. Agent
# node: pushes the new agent version if the node allows self-update.
node_upgrade() {
  local NAME ALL
  cli_begin "node upgrade" "Install the node agent on legacy nodes (retiring their broad sudo rules), or update it." "json dry-run yes"
  cli_arg NAME
  cli_opt --name name NAME "Node to upgrade"
  cli_opt --all  bool ALL  "Every enrolled node"
  cli_example "ca node upgrade app-01"
  cli_example "ca node upgrade --all --yes"
  cli_parse "$@"
  [[ -n "$NAME" && "$ALL" == true ]] && _cli_usage_error "Give a node name or --all, not both"
  [[ -n "$NAME" || "$ALL" == true ]] || _cli_usage_error "Give a node name or --all"
  registry_require

  local nodes=()
  if [[ "$ALL" == true ]]; then mapfile -t nodes < <(registry_query '.nodes[]?.name')
  else node_exists "$NAME" || die "$EX_PRECOND" "Node '$NAME' not found"; nodes=("$NAME"); fi

  local plan=() n
  for n in ${nodes[@]+"${nodes[@]}"}; do
    if node_is_agent "$n"; then plan+=("$n|update|$(node_field "$n" .agent)")
    else plan+=("$n|install|legacy"); fi
  done
  say ""
  local p a b c
  for p in ${plan[@]+"${plan[@]}"}; do
    IFS='|' read -r a b c <<< "$p"
    if [[ "$b" == install ]]; then say "  $a: install agent $(agent_release), force the CA key to it, remove sudoers cert-ssh-mgmt + cert-nginx"
    else say "  $a: agent $c → $(agent_release) (if the node allows self-update)"; fi
  done
  say ""
  if [[ "$CA_DRY_RUN" == true ]]; then
    say "[dry-run] nothing changed"
    [[ "$CA_JSON" == true ]] && printf '%s\n' ${plan[@]+"${plan[@]}"} | jq -Rsc --arg v "$(agent_release)" \
      'split("\n") | map(select(. != "") | split("|") | {node: .[0], action: .[1], from: .[2], to: $v}) | {dry_run: true, nodes: .}' | json_print
    return 0
  fi
  (( ${#plan[@]} )) || { say "  No nodes"; return 0; }
  confirm "Upgrade ${#plan[@]} node(s)?" || { say "Aborted."; return 0; }

  local results=() rc ok_n=0 fail_n=0 errlog
  errlog="$(mktemp)"
  for p in "${plan[@]}"; do
    IFS='|' read -r a b c <<< "$p"
    : > "$errlog"
    set +e
    ( set -e; _node_upgrade_one "$a" "$b" ) 2> >(tee "$errlog" >&2)
    rc=$?
    [[ -n "${!:-}" ]] && { wait "$!" 2>/dev/null || true; }
    set -e
    if (( rc == 0 )); then
      ok_n=$((ok_n + 1))
      results+=("$(jq -nc --arg n "$a" --arg v "$(registry_query '.nodes[] | select(.name == $n) | .agent // ""' --arg n "$a")" '{node: $n, ok: true, agent: $v}')")
    else
      fail_n=$((fail_n + 1))
      results+=("$(jq -nc --arg n "$a" --arg e "$(_renew_last_err_file "$errlog")" '{node: $n, ok: false, error: $e}')")
      err "$a: upgrade failed — continuing with the remaining nodes"
    fi
  done
  rm -f -- "$errlog"
  say ""
  say "=== node upgrade: $ok_n ok, $fail_n failed ==="
  [[ "$CA_JSON" == true ]] && printf '%s\n' "${results[@]}" | jq -sc '{nodes: .}' | json_print
  (( fail_n == 0 )) || return "$(( ok_n ? EX_FAIL : EX_ALLFAIL ))"
}

_renew_last_err_file() {
  sed 's/\x1b\[[0-9;]*m//g; s/^\[✗\] //' "$1" | grep -v '^[[:space:]]*$' | tail -1 || true
}

# _node_upgrade_one <node> install|update
_node_upgrade_one() {
  local n="$1" action="$2" bundle out hello version ip port user key pub
  # an earlier node in this run may share the account and already have converted it
  _SSH_NODE_CACHE=()
  node_is_agent "$n" && action=update
  bundle="$(agent_bundle)"
  IFS=$'\t' read -r ip port user key < <(node_json "$n" | jq -r '[.ip, (.ssh_port // 22 | tostring), (.cert_user // "cert"), .key] | @tsv')
  info "$n: $action"
  if [[ "$action" == install ]]; then
    pub="$(cat "$key.pub")"
    # a multiplexed connection opened before the switch would keep a shell
    node_close "$n"
    out="$(node_ssh "$n" "sudo -n /usr/bin/bash -s -- $(ssh_q --cert-user "$user" --pubkey "$pub" --retire-legacy)" < "$bundle" 2>&1)" \
      || { err "$n: agent installation failed: $(grep -v '^[[:space:]]*$' <<< "$out" | tail -2 | paste -sd' ' -)"; return 1; }
    grep -E '^\[agent\]' <<< "$out" | sed 's/^/    /' || true
    node_close "$n"
  else
    hello="$(agent_hello "$n")" || return 1
    if [[ "$(jq -r .version <<< "$hello")" == "$(agent_release)" ]]; then
      # (updated by hand with 'ca node bundle', perhaps): record what runs there
      registry_write '(.nodes[] | select(.ip == $ip and ((.ssh_port // 22) | tostring) == $port and (.cert_user // "cert") == $user)).agent = $v' \
        --arg ip "$ip" --arg port "$port" --arg user "$user" --arg v "$(agent_release)"
      ok "$n: agent already at $(agent_release)"; return 0
    fi
    if [[ "$(jq -r '.self_update // "no"' <<< "$hello")" != yes ]]; then
      err "$n: self-update is disabled on the node. Update it by hand: 'ca node bundle > agent.sh', copy agent.sh to the node, run 'sudo bash agent.sh' there, then 'ca node upgrade $n' records it (or set allow_self_update = yes in /etc/ca-agent/agent.conf)"
      return 1
    fi
    agent_call "$n" self-update < "$bundle" >/dev/null || return 1
  fi

  hello="$(agent_hello "$n")" || { err "$n: the agent does not answer after the upgrade"; return 1; }
  version="$(jq -r .version <<< "$hello")"
  valid_agent_version "$version" || { err "$n: the agent reported an invalid version — not recording it"; return 1; }
  # every registry entry that logs in to the same account now talks to the agent
  registry_write '(.nodes[] | select(.ip == $ip and ((.ssh_port // 22) | tostring) == $port and (.cert_user // "cert") == $user)).agent = $v' \
    --arg ip "$ip" --arg port "$port" --arg user "$user" --arg v "$version"
  _SSH_NODE_CACHE=()
  ok "$n: agent $version (epoch $(jq -r .epoch <<< "$hello"))"
}
