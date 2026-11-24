# shellcheck shell=bash
# lib/remote/close-bootstrap.sh — runs on a node as the bootstrap user, last.
# Usage: bash -s -- <ssh-service> <bootstrap-user>
set -euo pipefail
ssh_svc="$1" buser="$2"
[[ "$ssh_svc" =~ ^(ssh|sshd)$ ]] || { echo "[node] bad ssh service: $ssh_svc" >&2; exit 1; }
[[ "$buser" =~ ^bootstrap-[0-9a-f]{8}$ ]] || { echo "[node] bad bootstrap user: $buser" >&2; exit 1; }

# Nobody can log in with the bootstrap password from here on.
sudo usermod -L "$buser"

if sudo test -f /run/ca-bootstrap/cleanup.sh; then
  # The window is an sshd of its own (node/install.sh): a moment after this session ends, its
  # cleanup stops that sshd, removes the sudo rule and deletes the account. The host's own sshd
  # was never involved.
  # (run through bash: /run is mounted noexec on many hosts. Under systemd it starts as a unit of its
  # own: this session lives in the window sshd's cgroup, which the cleanup is about to stop.)
  if [[ -d /run/systemd/system ]] && command -v systemd-run >/dev/null 2>&1 \
     && sudo systemd-run --quiet --collect --on-active=2 --unit=ca-bootstrap-cleanup /bin/bash /run/ca-bootstrap/cleanup.sh >/dev/null 2>&1; then
    :
  else
    sudo bash -c 'setsid bash /run/ca-bootstrap/cleanup.sh --delay 2 </dev/null >/dev/null 2>&1 &'
  fi
  echo "[node] bootstrap account locked; its sshd and sudo rule go away in a moment"
  exit 0
fi

# A node prepared by an older installer: the window is a block in the host's own sshd_config.
sudo sed -i '/# Bootstrap window - temporary/,/PermitTTY yes/d' /etc/ssh/sshd_config
sudo sshd -t || { echo "[node] sshd config invalid after cleanup — NOT reloading" >&2; exit 1; }
sudo systemctl reload "$ssh_svc"
sudo systemctl restart "$ssh_svc"
echo "[node] bootstrap port closed"

# Let the node's own cleanup unit delete the account once this session has ended,
# and drop its NOPASSWD:ALL rule last (our last sudo).
if sudo systemctl cat bootstrap-cleanup.service >/dev/null 2>&1; then
  sudo systemd-run --quiet --on-active=15s --unit="ca-bootstrap-retire-$buser" \
    systemctl start bootstrap-cleanup.service || true
fi
sudo rm -f /etc/sudoers.d/bootstrap-window
echo "[node] bootstrap account locked and its sudo rule removed"
