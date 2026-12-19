# shellcheck shell=bash
# node/agent/install-agent.sh — installs the node agent. Runs as root on the
# node, as the body of the bundle the control plane builds (lib/agent.sh):
# the bundle defines _ca_payload, which prints the agent files as a tar.gz.
#
#   bash bundle.sh [--cert-user <u>] [--pubkey <key line>] [--retire-legacy] [--allow-self-update]
#                  [--root-pin sha256:<hex>]...
#   bash bundle.sh --self-update        (run by ca-agent-priv; keeps keys and config)
#
# What it does, in this order — nothing changes access until the new agent
# has answered a test request:
#   1. /usr/local/lib/ca-agent     agent, root helper, activate.sh, service templates (root-owned)
#   2. /etc/ca-agent/agent.conf    created once; cert_dir, allow_self_update
#      /etc/ca-agent/services/     node-local service files (override shipped templates)
#      /etc/ca-agent/root.pin      the root this node accepts a trust bundle under: the CA's root at
#                                  enrollment (--root-pin), else the root already on the node, once
#   3. /var/lib/ca-agent           agent state (epoch, staged keys), owned by the cert user
#   4. /etc/sudoers.d/ca-agent     the cert user may sudo the root helper, nothing else
#   5. self-test as the cert user
#   6. authorized_keys             the control plane key becomes command="ca-agent",restrict
#      ssh files                   the cert user's home, ~/.ssh and authorized_keys become root-owned
#   7. --retire-legacy             removes the broad sudo rules of the pre-agent installer
set -euo pipefail
umask 022

CERT_USER=cert PUBKEY="" RETIRE=false SELF_UPDATE=false ALLOW_SELF_UPDATE="" ROOT_PINS=()
while (( $# )); do
  case "$1" in
    --cert-user)         CERT_USER="$2"; shift 2 ;;
    --pubkey)            PUBKEY="$2"; shift 2 ;;
    --retire-legacy)     RETIRE=true; shift ;;
    --allow-self-update) ALLOW_SELF_UPDATE=yes; shift ;;
    --root-pin)          ROOT_PINS+=("$2"); shift 2 ;;
    --self-update)       SELF_UPDATE=true; shift ;;
    *) echo "[agent] unknown option $1" >&2; exit 64 ;;
  esac
done

[[ "$(id -u)" == 0 ]] || { echo "[agent] must run as root" >&2; exit 1; }
[[ "$CERT_USER" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] || { echo "[agent] bad cert user" >&2; exit 64; }
for p in ${ROOT_PINS[@]+"${ROOT_PINS[@]}"}; do
  [[ "$p" =~ ^sha256:[0-9a-f]{64}$ ]] || { echo "[agent] --root-pin is not sha256: and 64 hex digits" >&2; exit 64; }
done
id "$CERT_USER" >/dev/null 2>&1 || { echo "[agent] user $CERT_USER does not exist — run the node installer first" >&2; exit 1; }
for c in sudo visudo install base64 tar; do
  command -v "$c" >/dev/null 2>&1 || { echo "[agent] missing command: $c" >&2; exit 1; }
done

LIB=/usr/local/lib/ca-agent ETC=/etc/ca-agent STATE=/var/lib/ca-agent

# The cert user's home, ~/.ssh and authorized_keys belong to root. The control plane's key runs only
# the agent; these files are what keep code that runs as the cert user (a bug in the agent, say)
# from adding a key of its own with no forced command and keeping a shell on the node. sshd reads
# them as the cert user, so it must still be able to enter the home and read the file, and it
# refuses files others can write. Only an account made for this is touched: nothing in its home but
# what useradd put there, nothing in ~/.ssh but authorized_keys. If anything goes wrong the old
# owners and modes are put back, because a lockout needs a visit to the console.
harden_ssh_files() {
  local home ak extra f mode reason saved uid gid path
  home="$(getent passwd "$CERT_USER" | cut -d: -f6)"
  ak="$home/.ssh/authorized_keys"
  [[ -n "$home" && -d "$home" && ! -L "$home" && -d "$home/.ssh" && ! -L "$home/.ssh" && -f "$ak" && ! -L "$ak" ]] || return 0
  extra="$(find "$home" -mindepth 1 -maxdepth 1 ! -name .ssh ! -name .bashrc ! -name .profile ! -name .bash_profile ! -name .bash_logout ! -name .bash_history -print -quit)"
  [[ -n "$extra" ]] || extra="$(find "$home/.ssh" -mindepth 1 -maxdepth 1 ! -name authorized_keys -print -quit)"
  if [[ -n "$extra" ]]; then
    echo "[agent] the ssh files of $CERT_USER stay as they are: $extra is not something the installer made"
    return 0
  fi
  local -a paths=("$home" "$home/.ssh" "$ak")
  for f in .bashrc .profile .bash_profile .bash_logout; do
    [[ -f "$home/$f" && ! -L "$home/$f" ]] && paths+=("$home/$f")
  done
  saved="$(stat -c '%u %g %a %n' "${paths[@]}")"
  # already root's: nothing to do
  awk '$1 != 0 { found = 1 } END { exit !found }' <<< "$saved" || return 0
  reason=""
  if chown root:root "${paths[@]}" 2>/dev/null && chmod 0755 "$home" "$home/.ssh" 2>/dev/null && chmod 0644 "$ak" 2>/dev/null; then
    for path in "$home" "$home/.ssh" "$ak"; do
      mode="$(stat -c %a "$path")"
      (( (8#$mode & 8#022) == 0 )) || reason="$path can be written by others"
    done
    if [[ -z "$reason" ]]; then
      sudo -u "$CERT_USER" test -x "$home" && sudo -u "$CERT_USER" test -x "$home/.ssh" && sudo -u "$CERT_USER" test -r "$ak" \
        || reason="$CERT_USER could no longer reach its authorized_keys"
    fi
  else
    reason="the owners could not be changed"
  fi
  if [[ -n "$reason" ]]; then
    while read -r uid gid mode path; do
      chown "$uid:$gid" "$path" 2>/dev/null || true
      chmod "$mode" "$path" 2>/dev/null || true
    done <<< "$saved"
    echo "[agent] the ssh files of $CERT_USER are left as they were: $reason"
    return 0
  fi
  echo "[agent] the ssh files of $CERT_USER now belong to root"
}
tmp="$(mktemp -d)"
trap 'rm -rf -- "${tmp:?}"' EXIT
_ca_payload | tar -xzf - -C "$tmp"
# A 2.0 bundle carries the native agent for each architecture under bin/<arch>/
if [[ -d "$tmp/bin" ]]; then
  arch="$(uname -m)"
  [[ -f "$tmp/bin/$arch/ca-agent" && -f "$tmp/bin/$arch/ca-agent-priv" ]] \
    || { echo "[agent] this bundle has no agent for $arch (it has: $(ls "$tmp/bin" | paste -sd' ' -))" >&2; exit 1; }
  mv -f "$tmp/bin/$arch/ca-agent" "$tmp/bin/$arch/ca-agent-priv" "$tmp/"
  rm -rf -- "${tmp:?}/bin"
fi
# the shell agent (1.x) makes keys with openssl; the native one needs nothing
if [[ "$(head -c 2 "$tmp/ca-agent" 2>/dev/null)" == '#!' ]]; then
  command -v openssl >/dev/null 2>&1 || { echo "[agent] missing command: openssl" >&2; exit 1; }
fi
[[ -f "$tmp/ca-agent" && -f "$tmp/ca-agent-priv" && -f "$tmp/activate.sh" && -f "$tmp/VERSION" ]] \
  || { echo "[agent] bundle is incomplete" >&2; exit 1; }
version="$(cat "$tmp/VERSION")"

# ── 1. code (replaced as a whole; the previous copy is kept for rollback) ──
if [[ -d "$LIB" ]]; then
  rm -rf -- "${LIB:?}.prev"
  cp -a "$LIB" "$LIB.prev"
fi
install -d -o root -g root -m 0755 "$LIB" "$LIB/templates" "$LIB/templates/services"
install -o root -g root -m 0755 "$tmp/ca-agent" "$tmp/ca-agent-priv" "$LIB/"
install -o root -g root -m 0644 "$tmp/activate.sh" "$tmp/VERSION" "$LIB/"
rm -f -- "${LIB:?}"/templates/services/*.conf
for f in "$tmp"/templates/services/*.conf; do
  [[ -f "$f" ]] && install -o root -g root -m 0644 "$f" "$LIB/templates/services/"
done

# ── 2. node configuration ──
install -d -o root -g root -m 0755 "$ETC" "$ETC/services"
if [[ ! -f "$ETC/agent.conf" ]]; then
  cat > "$ETC/agent.conf" <<CONF
# ca-agent configuration (root-owned; the control plane cannot change it)
#   cert_dir           where certs are installed
#   allow_self_update  yes = the control plane may push new agent versions
#                      (that lets it run code as root here — leave 'no' unless you
#                      want hands-off upgrades); otherwise run 'ca node bundle' output here
#   allow_config       yes = 'ca route snippet --install' may write config files into a
#                      service's include_dir (e.g. /etc/nginx/ca) and reload it
cert_dir          = /etc/certs
allow_self_update = ${ALLOW_SELF_UPDATE:-no}
allow_config      = no
CONF
  chmod 0644 "$ETC/agent.conf"
elif [[ -n "$ALLOW_SELF_UPDATE" ]]; then
  sed -i -E 's/^([[:space:]]*allow_self_update[[:space:]]*=).*/\1 yes/' "$ETC/agent.conf"
fi
cert_dir="$(sed -nE 's/^[[:space:]]*cert_dir[[:space:]]*=[[:space:]]*([^[:space:]]+).*/\1/p' "$ETC/agent.conf" | head -1)"
[[ "$cert_dir" =~ ^/[A-Za-z0-9._/-]+$ ]] || cert_dir=/etc/certs
if [[ ! -d "$cert_dir" ]]; then
  install -d -o root -g root -m 0755 "$cert_dir"
  setfacl -m "u:$CERT_USER:rwx" -m "d:u:$CERT_USER:rwx" "$cert_dir" 2>/dev/null \
    || chown "$CERT_USER" "$cert_dir"
fi

# ── 2b. the root pin ──
# At enrollment the CA says which root it is (--root-pin) and that becomes the pin, replacing any
# older one: the person who ran the node installer just let this CA in. Otherwise a node that has no
# pin yet pins the root it already trusts. An existing pin is never changed here, so a self-update
# the control plane sends cannot move it.
pin="$ETC/root.pin"
if (( ${#ROOT_PINS[@]} )); then
  printf '%s\n' "# the root this node accepts a trust bundle under (written at enrollment)" "${ROOT_PINS[@]}" > "$tmp/root.pin"
  install -o root -g root -m 0644 "$tmp/root.pin" "$pin"
  echo "[agent] pinned the CA's root (${#ROOT_PINS[@]} key)"
elif [[ ! -e "$pin" && -s "$cert_dir/root_ca.crt" ]]; then
  if "$LIB/ca-agent" pin "$cert_dir/root_ca.crt" > "$tmp/root.pin.body" 2>/dev/null; then
    { echo "# the root this node trusted when the pin was introduced (written by the agent installer)"; cat "$tmp/root.pin.body"; } > "$tmp/root.pin"
    install -o root -g root -m 0644 "$tmp/root.pin" "$pin"
    echo "[agent] pinned the root already on this node: $(grep -c '^sha256:' "$pin") key(s), see $pin"
  else
    echo "[agent] no root to pin in $cert_dir/root_ca.crt yet; 'ca trust push' or the next renewal sends one" >&2
  fi
fi

# ── 3. state ──
install -d -o "$CERT_USER" -g "$(id -gn "$CERT_USER")" -m 0700 "$STATE"

# ── 4. sudo: the root helper only ──
sudo_tmp="$(mktemp)"
printf '%s ALL=(root) NOPASSWD: %s\n' "$CERT_USER" "$LIB/ca-agent-priv" > "$sudo_tmp"
visudo -cf "$sudo_tmp" >/dev/null || { echo "[agent] sudoers check failed" >&2; exit 1; }
install -o root -g root -m 0440 "$sudo_tmp" /etc/sudoers.d/ca-agent
rm -f -- "$sudo_tmp"

# ── 5. self-test before touching access ──
seen="$(cat "$STATE/epoch" 2>/dev/null || echo 0)"
[[ "$seen" =~ ^[0-9]+$ ]] || seen=0
out="$(cd / && sudo -u "$CERT_USER" env -i PATH=/usr/bin:/bin SSH_ORIGINAL_COMMAND="$seen hello" SSH_CONNECTION=selftest "$LIB/ca-agent" 2>&1 </dev/null)" || true
if ! grep -q '^OK$' <<< "$out"; then
  echo "[agent] self-test failed — access left unchanged:" >&2
  echo "$out" >&2
  [[ -d "$LIB.prev" ]] && { rm -rf -- "${LIB:?}"; mv "$LIB.prev" "$LIB"; }
  exit 1
fi
sudo -u "$CERT_USER" sudo -n -l "$LIB/ca-agent-priv" >/dev/null 2>&1 </dev/null \
  || { echo "[agent] sudo rule for the root helper is not effective" >&2; exit 1; }
if [[ -e "$pin" ]] && ! grep -q '^AGENT|root_pin|sha256:' <<< "$out"; then
  echo "[agent] the agent does not accept $pin (it would refuse every trust push); access left unchanged" >&2
  exit 1
fi

if [[ "$SELF_UPDATE" == true ]]; then
  harden_ssh_files
  echo "[agent] updated to $version"
  exit 0
fi

# ── 6. the control plane key becomes the agent's forced command ──
home="$(getent passwd "$CERT_USER" | cut -d: -f6)"
ak="$home/.ssh/authorized_keys"
install -d -o "$CERT_USER" -g "$(id -gn "$CERT_USER")" -m 0700 "$home/.ssh"
touch "$ak"
forced="command=\"$LIB/ca-agent\",restrict"
new="$(mktemp)"
# Every plain key of the cert user becomes the agent's forced command (other
# control-plane entries for this host share the account), then the given key
# is added if it is not there yet. Lines that already carry options are kept.
while IFS= read -r line || [[ -n "$line" ]]; do
  if [[ "$line" =~ ^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp[0-9]+)\  ]]; then
    printf '%s %s\n' "$forced" "$line"
  else
    printf '%s\n' "$line"
  fi
done < "$ak" > "$new"
if [[ -n "$PUBKEY" ]]; then
  [[ "$PUBKEY" =~ ^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp[0-9]+)\ [A-Za-z0-9+/=]+(\ .*)?$ ]] \
    || { echo "[agent] --pubkey is not a public key line" >&2; exit 64; }
  material="$(awk '{print $2}' <<< "$PUBKEY")"
  grep -qF -- "$material" "$new" || printf '%s %s\n' "$forced" "$PUBKEY" >> "$new"
fi
install -o "$CERT_USER" -g "$(id -gn "$CERT_USER")" -m 0600 "$new" "$ak"
rm -f -- "$new"
echo "[agent] control plane key restricted to the agent"
harden_ssh_files

# ── 7. retire the pre-agent sudo rules ──
if [[ "$RETIRE" == true ]]; then
  rm -f /etc/sudoers.d/cert-ssh-mgmt /etc/sudoers.d/cert-nginx
  echo "[agent] legacy sudo rules removed (cert-ssh-mgmt, cert-nginx)"
fi
echo "AGENT-INSTALLED|$version"
