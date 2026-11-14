# shellcheck shell=bash
# lib/remote/close-bootstrap.sh — runs on a node as the bootstrap user, last.
# Usage: bash -s -- <ssh-service> <bootstrap-user>
set -euo pipefail
ssh_svc="$1" buser="$2"
[[ "$ssh_svc" =~ ^(ssh|sshd)$ ]] || { echo "[node] bad ssh service: $ssh_svc" >&2; exit 1; }

sudo sed -i '/# Bootstrap window - temporary/,/PermitTTY yes/d' /etc/ssh/sshd_config
sudo sshd -t || { echo "[node] sshd config invalid after cleanup — NOT reloading" >&2; exit 1; }
sudo systemctl reload "$ssh_svc"
sudo systemctl restart "$ssh_svc"
echo "[node] bootstrap port closed"

# Retire the bootstrap account now instead of waiting for the node's TTL timer:
# lock its password, let the node's own cleanup unit delete it once this
# session has ended, and drop its NOPASSWD:ALL rule last (our last sudo).
sudo usermod -L "$buser"
if sudo systemctl cat bootstrap-cleanup.service >/dev/null 2>&1; then
  sudo systemd-run --quiet --on-active=15s --unit="ca-bootstrap-retire-$buser" \
    systemctl start bootstrap-cleanup.service || true
fi
sudo rm -f /etc/sudoers.d/bootstrap-window
echo "[node] bootstrap account locked and its sudo rule removed"
