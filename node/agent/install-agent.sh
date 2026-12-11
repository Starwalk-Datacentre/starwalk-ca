# shellcheck shell=bash
# node/agent/install-agent.sh — installs the node agent. Runs as root on the
# node, as the body of the bundle the control plane builds (lib/agent.sh):
# the bundle defines _ca_payload, which prints the agent files as a tar.gz.
#
#   bash bundle.sh [--cert-user <u>] [--pubkey <key line>] [--retire-legacy] [--allow-self-update]
#   bash bundle.sh --self-update        (run by ca-agent-priv; keeps keys and config)
#
# What it does, in this order — nothing changes access until the new agent
# has answered a test request:
#   1. /usr/local/lib/ca-agent     agent, root helper, activate.sh, service templates (root-owned)
#   2. /etc/ca-agent/agent.conf    created once; cert_dir, allow_self_update
#      /etc/ca-agent/services/     node-local service files (override shipped templates)
#   3. /var/lib/ca-agent           agent state (epoch, staged keys), owned by the cert user
#   4. /etc/sudoers.d/ca-agent     the cert user may sudo the root helper, nothing else
#   5. self-test as the cert user
#   6. authorized_keys             the control plane key becomes command="ca-agent",restrict
#   7. --retire-legacy             removes the broad sudo rules of the pre-agent installer
set -euo pipefail
umask 022

CERT_USER=cert PUBKEY="" RETIRE=false SELF_UPDATE=false ALLOW_SELF_UPDATE=""
while (( $# )); do
  case "$1" in
    --cert-user)         CERT_USER="$2"; shift 2 ;;
    --pubkey)            PUBKEY="$2"; shift 2 ;;
    --retire-legacy)     RETIRE=true; shift ;;
    --allow-self-update) ALLOW_SELF_UPDATE=yes; shift ;;
    --self-update)       SELF_UPDATE=true; shift ;;
    *) echo "[agent] unknown option $1" >&2; exit 64 ;;
  esac
done

[[ "$(id -u)" == 0 ]] || { echo "[agent] must run as root" >&2; exit 1; }
[[ "$CERT_USER" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] || { echo "[agent] bad cert user" >&2; exit 64; }
id "$CERT_USER" >/dev/null 2>&1 || { echo "[agent] user $CERT_USER does not exist — run the node installer first" >&2; exit 1; }
for c in sudo visudo install base64 tar; do
  command -v "$c" >/dev/null 2>&1 || { echo "[agent] missing command: $c" >&2; exit 1; }
done

LIB=/usr/local/lib/ca-agent ETC=/etc/ca-agent STATE=/var/lib/ca-agent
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

if [[ "$SELF_UPDATE" == true ]]; then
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

# ── 7. retire the pre-agent sudo rules ──
if [[ "$RETIRE" == true ]]; then
  rm -f /etc/sudoers.d/cert-ssh-mgmt /etc/sudoers.d/cert-nginx
  echo "[agent] legacy sudo rules removed (cert-ssh-mgmt, cert-nginx)"
fi
echo "AGENT-INSTALLED|$version"
