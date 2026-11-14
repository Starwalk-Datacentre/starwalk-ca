#!/bin/bash
# commands/add-node.sh

set -euo pipefail

SCRIPT_DIR="${CA_HOME:-/opt/ca}"
KEYS_DIR="$SCRIPT_DIR/keys"
CERT_USER="cert"
# shellcheck source=../lib/registry.sh
source "$SCRIPT_DIR/lib/registry.sh"

# Common SSH options — no host key checking during bootstrap (no known_hosts yet)
SSH_OPTS=(
  -o StrictHostKeyChecking=no
  -o UserKnownHostsFile=/dev/null
  -o ConnectTimeout=10
  -o BatchMode=no        # sshpass needs this off for password auth
  -o LogLevel=ERROR      # suppress "Warning: Permanently added..." noise
)

usage() {
  cat <<USAGE_EOF
Usage:
  ca add-node --name <name> --ip <ip> --port <port> --user <user> \\
              [--pass-file <file>] [--ssh-port <port>]

Flags:
  --name        Friendly name for the node (e.g. grafana-01)
  --ip          IP address or hostname of the node
  --port        Bootstrap SSH port printed by cert-node install
  --user        Bootstrap username printed by cert-node install
  --pass-file   File containing the bootstrap password
  --ssh-port    Regular SSH port the node uses after bootstrap (default: 22)
  --pass        Bootstrap password (deprecated: visible in 'ps' and shell history)

The bootstrap password is read from --pass-file, then the SSHPASS environment
variable, then --pass, and otherwise prompted for.
USAGE_EOF
  exit 0
}

NAME="" IP="" PORT="" BUSER="" BPASS="" PASS_FILE="" SSH_PORT="22"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --name)      NAME="$2";      shift 2 ;;
    --ip)        IP="$2";        shift 2 ;;
    --port)      PORT="$2";      shift 2 ;;
    --user)      BUSER="$2";     shift 2 ;;
    --pass)      BPASS="$2";     shift 2 ;;
    --pass-file) PASS_FILE="$2"; shift 2 ;;
    --ssh-port)  SSH_PORT="$2";  shift 2 ;;
    --help|-h) usage ;;
    *) echo "[✗] Unknown flag: $1"; usage ;;
  esac
done

[[ -z "$NAME"  ]] && echo "[✗] --name required"  && exit 1
[[ -z "$IP"    ]] && echo "[✗] --ip required"    && exit 1
[[ -z "$PORT"  ]] && echo "[✗] --port required"  && exit 1
[[ -z "$BUSER" ]] && echo "[✗] --user required"  && exit 1

# Values below end up in filenames, the registry and remote commands
[[ "$NAME"  =~ ^[A-Za-z0-9._-]+$ ]]  || { echo "[✗] --name: use letters, digits, '.', '_' or '-'"; exit 1; }
[[ "$IP"    =~ ^[A-Za-z0-9.:-]+$ ]]  || { echo "[✗] --ip: not a valid address or hostname"; exit 1; }
[[ "$BUSER" =~ ^[a-z_][a-z0-9_-]*$ ]] || { echo "[✗] --user: not a valid username"; exit 1; }
for p in "$PORT" "$SSH_PORT"; do
  if ! [[ "$p" =~ ^[0-9]+$ ]] || (( p < 1 || p > 65535 )); then
    echo "[✗] Invalid port: $p"; exit 1
  fi
done

# ── Bootstrap password (kept out of argv of every child process) ─────────────
if [[ -n "$PASS_FILE" ]]; then
  [[ -r "$PASS_FILE" ]] || { echo "[✗] Cannot read --pass-file $PASS_FILE"; exit 1; }
  BPASS="$(head -n1 "$PASS_FILE")"
elif [[ -n "${SSHPASS:-}" ]]; then
  BPASS="$SSHPASS"
elif [[ -n "$BPASS" ]]; then
  echo "[!] --pass is deprecated: the password is visible in 'ps' and shell history."
  echo "    Prefer --pass-file <file> or the SSHPASS environment variable."
elif [[ -t 0 ]]; then
  read -rsp "  Bootstrap password for ${BUSER}@${IP}: " BPASS; echo ""
fi
[[ -z "$BPASS" ]] && echo "[✗] No bootstrap password given (--pass-file, SSHPASS or prompt)" && exit 1
export SSHPASS="$BPASS"
unset BPASS

registry_require

if registry_has 'any(.nodes[]?; .name == $n)' --arg n "$NAME"; then
  echo "[✗] Node '$NAME' is already enrolled"
  echo "    Re-enrolling? Run: ca remove --name $NAME first"
  exit 1
fi

# ── Helper: run a command block on the node via bootstrap credentials ───────
# sshpass -e reads the password from $SSHPASS instead of the command line.
bootstrap_ssh() {
  sshpass -e ssh \
    "${SSH_OPTS[@]}" \
    -p "$PORT" \
    "${BUSER}@${IP}" \
    "$@"
}

# ── Reachability check (before anything is created) ─────────────────────────
echo "[*] Checking $IP:$PORT ..."

if ! timeout 5 bash -c 'exec 3<>"/dev/tcp/$1/$2"' _ "$IP" "$PORT" 2>/dev/null; then
  echo "[✗] Cannot reach $IP:$PORT"
  echo "    Has cert-node install been run on the node, and is the bootstrap window open?"
  exit 1
fi

echo "[✓] Node reachable"

# ── Keypair ─────────────────────────────────────────────────────────────────
NODE_KEY="$KEYS_DIR/${NAME}_ed25519"
mkdir -p "$KEYS_DIR"

if [[ -f "$NODE_KEY" ]]; then
  echo "[✗] Key already exists at $NODE_KEY"
  echo "    Re-enrolling? Run: ca remove --name $NAME --purge first"
  exit 1
fi

# Until permanent access is confirmed, a failure means the key is useless:
# delete it so a retry starts clean. After that point the node only accepts
# this key, so keep it and tell the operator how to finish by hand.
STAGE="start"
on_exit() {
  local rc=$?
  (( rc == 0 )) && return
  case "$STAGE" in
    keygen|pubkey)
      rm -f "$NODE_KEY" "${NODE_KEY}.pub"
      echo "[✗] Enrollment failed — generated keypair removed, safe to retry" >&2
      ;;
    access_ok)
      echo "[✗] Enrollment failed after the node accepted the key." >&2
      echo "    Key kept at $NODE_KEY — the node now trusts it." >&2
      echo "    Check the bootstrap cleanup on the node, then re-run registration." >&2
      ;;
  esac
}
trap on_exit EXIT

echo "[*] Generating keypair for $NAME..."
STAGE="keygen"
ssh-keygen -q -t ed25519 -C "ca@${NAME}" -f "$NODE_KEY" -N ""
chmod 600 "$NODE_KEY"
chmod 644 "${NODE_KEY}.pub"
PUBKEY="$(cat "${NODE_KEY}.pub")"
echo "[✓] Keypair generated"

# ── Distro detection ─────────────────────────────────────────────────────────
# Sentinel prefix "RESULT:" lets us grep past any stray ssh warnings that
# bleed through even with LogLevel=ERROR (banner messages, MOTDs, etc.)
echo "[*] Detecting node distro..."

RAW_DETECT="$(bootstrap_ssh bash << 'ENDSSH'
. /etc/os-release
DISTRO_ID="${ID,,}"
DISTRO_ID_LIKE="${ID_LIKE:-}"
DISTRO_ID_LIKE="${DISTRO_ID_LIKE,,}"

if [[ "$DISTRO_ID" =~ ^(ubuntu|debian|linuxmint|pop)$ ]] \
|| [[ "$DISTRO_ID_LIKE" =~ debian ]]; then
  FAMILY="debian"; SSH_SVC="ssh"
elif [[ "$DISTRO_ID" =~ ^(rhel|centos|almalinux|rocky|fedora|ol)$ ]] \
|| [[ "$DISTRO_ID_LIKE" =~ rhel|fedora ]]; then
  FAMILY="rhel"; SSH_SVC="sshd"
elif [[ "$DISTRO_ID" =~ ^(arch|manjaro|endeavouros|garuda)$ ]] \
|| [[ "$DISTRO_ID_LIKE" =~ arch ]]; then
  FAMILY="arch"; SSH_SVC="sshd"
else
  FAMILY="unknown"; SSH_SVC="sshd"
fi

echo "RESULT:${FAMILY}|${SSH_SVC}"
ENDSSH
)"

RESULT_LINE="$(grep '^RESULT:' <<< "$RAW_DETECT" | tail -1 || true)"
[[ -z "$RESULT_LINE" ]] && { echo "[✗] Could not detect node distro" >&2; exit 1; }

NODE_FAMILY="$(cut -d: -f2 <<< "$RESULT_LINE" | cut -d'|' -f1)"
NODE_SSH_SVC="$(cut -d: -f2 <<< "$RESULT_LINE" | cut -d'|' -f2)"
# These come from the remote side and are spliced into a remote command below
[[ "$NODE_FAMILY"  =~ ^(debian|rhel|arch|unknown)$ ]] || { echo "[✗] Unexpected distro family: $NODE_FAMILY" >&2; exit 1; }
[[ "$NODE_SSH_SVC" =~ ^(ssh|sshd)$ ]]                 || { echo "[✗] Unexpected ssh service: $NODE_SSH_SVC" >&2; exit 1; }
echo "[*] Node distro: $NODE_FAMILY (ssh service: $NODE_SSH_SVC)"

# ── Install pubkey for cert user ─────────────────────────────────────────────
# The bootstrap user has NOPASSWD:ALL sudo — just call sudo directly.
# We inject $PUBKEY and $CERT_USER via local heredoc expansion (unquoted).
echo "[*] Installing pubkey for $CERT_USER..."
STAGE="pubkey"

bootstrap_ssh bash << REMOTE_PUBKEY
set -euo pipefail

# .ssh dir was created by cert-node install, but ensure it exists
sudo mkdir -p /home/${CERT_USER}/.ssh
sudo chmod 700 /home/${CERT_USER}/.ssh

# Write pubkey — printf avoids any ambiguity with echo and special chars
printf '%s\n' '${PUBKEY}' | sudo tee -a /home/${CERT_USER}/.ssh/authorized_keys > /dev/null

sudo chmod 600 /home/${CERT_USER}/.ssh/authorized_keys
# chown to uid:gid of the cert user — avoids hardcoding group name
sudo chown \$(id -u ${CERT_USER}):\$(id -g ${CERT_USER}) \
  /home/${CERT_USER}/.ssh \
  /home/${CERT_USER}/.ssh/authorized_keys

echo "[node] pubkey installed for ${CERT_USER}"
REMOTE_PUBKEY

echo "[✓] Pubkey installed"

# ── Verify key-based access as cert user ─────────────────────────────────────
# BatchMode=yes: if key auth fails we want an immediate error, not a prompt.
# Checked on the bootstrap port, which is still open at this point.
echo "[*] Verifying key-based access as $CERT_USER ..."

if ! ssh \
  -i "$NODE_KEY" \
  -o StrictHostKeyChecking=no \
  -o UserKnownHostsFile=/dev/null \
  -o ConnectTimeout=10 \
  -o BatchMode=yes \
  -o LogLevel=ERROR \
  -p "$PORT" \
  "${CERT_USER}@${IP}" \
  "echo \"[node] auth ok as \$(whoami) on \$(uname -n)\""; then
  echo "[✗] Key-based auth failed — check sshd AuthorizedKeysFile config on the node"
  exit 1
fi

STAGE="access_ok"
echo "[✓] Permanent access confirmed"

echo "[*] Closing bootstrap window..."

bootstrap_ssh bash << REMOTE_CLEANUP
set -euo pipefail
sudo sed -i '/# Bootstrap window - temporary/,/PermitTTY yes/d' /etc/ssh/sshd_config
sudo sshd -t || { echo "[!] sshd config invalid after cleanup — NOT reloading" >&2; exit 1; }
sudo systemctl reload ${NODE_SSH_SVC}
sudo systemctl restart ${NODE_SSH_SVC}
echo "[node] bootstrap port closed"

# Retire the bootstrap account now instead of waiting for the node's TTL timer:
# lock its password, have the node's own cleanup unit delete it once this
# session has ended, and drop its NOPASSWD:ALL rule last (it is our last sudo).
sudo usermod -L ${BUSER}
if sudo systemctl cat bootstrap-cleanup.service >/dev/null 2>&1; then
  sudo systemd-run --quiet --on-active=15s --unit=ca-bootstrap-retire-${BUSER} \
    systemctl start bootstrap-cleanup.service || true
fi
sudo rm -f /etc/sudoers.d/bootstrap-window
echo "[node] bootstrap account locked and its sudo rule removed"
REMOTE_CLEANUP

echo "[*] Registering node..."

TIMESTAMP="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
FINGERPRINT="$(ssh-keygen -lf "${NODE_KEY}.pub" | awk '{print $2}')"

registry_write '
  .nodes = ((.nodes // []) | map(select(.name != $name))) + [{
    name:          $name,
    ip:            $ip,
    ssh_port:      $ssh_port,
    cert_user:     $cert_user,
    key:           $key,
    fingerprint:   $fp,
    distro_family: $family,
    services:      [],
    enrolled_at:   $ts,
    status:        "enrolled",
    last_renewed:  null
  }]' \
  --arg name "$NAME" --arg ip "$IP" --argjson ssh_port "$SSH_PORT" \
  --arg cert_user "$CERT_USER" --arg key "$NODE_KEY" --arg fp "$FINGERPRINT" \
  --arg family "$NODE_FAMILY" --arg ts "$TIMESTAMP"

STAGE="done"
echo "[✓] Node registered"

echo ""
echo "════════════════════════════════════════════════════════"
echo "  $NAME enrolled"
echo ""
echo "  IP:          $IP"
echo "  SSH port:    $SSH_PORT"
echo "  Distro:      $NODE_FAMILY"
echo "  Key:         $NODE_KEY"
echo "  Fingerprint: $FINGERPRINT"
echo "  Enrolled:    $TIMESTAMP"
echo ""
echo "  Next — add a route (issues an mTLS cert pair):"
echo "  ca add-route --name <route> --domain <domain> \\"
echo "               --outreach <outreach-node> --app $NAME --app-ip $IP"
echo "════════════════════════════════════════════════════════"
