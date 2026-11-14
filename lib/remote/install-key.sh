# shellcheck shell=bash
# lib/remote/install-key.sh — runs on a node as the bootstrap user.
# Usage: bash -s -- <cert-user> <public key line>
# Arguments arrive as positional parameters, never spliced into the script.
set -euo pipefail
cert_user="$1" pubkey="$2"
home="$(getent passwd "$cert_user" | cut -d: -f6)"
[[ -n "$home" ]] || { echo "[node] user $cert_user does not exist — run the node installer first" >&2; exit 1; }

sudo mkdir -p "$home/.ssh"
sudo chmod 700 "$home/.ssh"
sudo touch "$home/.ssh/authorized_keys"
# Idempotent: never add the same key twice
sudo grep -qxF "$pubkey" "$home/.ssh/authorized_keys" \
  || printf '%s\n' "$pubkey" | sudo tee -a "$home/.ssh/authorized_keys" > /dev/null
sudo chmod 600 "$home/.ssh/authorized_keys"
sudo chown "$(id -u "$cert_user"):$(id -g "$cert_user")" "$home/.ssh" "$home/.ssh/authorized_keys"
echo "[node] key installed for $cert_user"
