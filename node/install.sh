#!/bin/bash
# node/install.sh — prepare a host for enrollment by a Starwalk CA control plane.
#
# Creates the 'cert' user and /etc/certs, then opens a temporary bootstrap SSH
# window (port 2222, one random user + password, closed automatically after
# BOOTSTRAP_TTL minutes). The window is a second sshd of its own, with its own config under
# /run/ca-bootstrap: this host's real sshd, its config and its ports are never touched, so
# enrolling can not lock you out. The control plane completes enrollment with:
#   ca node add <name> --ip <ip> --port 2222 --user bootstrap-xxxxxxxx --pass-file <file>
# and closes the window itself as soon as enrollment succeeds.
#
# The control plane installs the node agent (node/agent) during enrollment;
# this script only prepares the account, the cert directory and the window.

set -euo pipefail

# marks (docs/output.md): ✔ ▲ ✖ ●, or + ! x * where the locale is not UTF-8
case "${LC_ALL:-${LC_CTYPE:-${LANG:-}}}" in
  *[Uu][Tt][Ff]-8*|*[Uu][Tt][Ff]8*) M_WARN="▲" M_ERR="✖" M_INFO="●" ;;
  *) M_WARN="!" M_ERR="x" M_INFO="*" ;;
esac

CERTS_DIR="/etc/certs"
CERT_USER="cert"
BOOTSTRAP_PORT=2222
BOOTSTRAP_TTL="${CA_BOOTSTRAP_TTL:-15}"      # minutes; CA_BOOTSTRAP_TTL is for testing
[[ "$BOOTSTRAP_TTL" =~ ^[0-9]+$ && "$BOOTSTRAP_TTL" -ge 1 ]] || { echo "$M_ERR CA_BOOTSTRAP_TTL must be a number of minutes" >&2; exit 1; }

detect_distro() {
  [[ -f /etc/os-release ]] || { echo "$M_ERR /etc/os-release not found" >&2; exit 1; }
  local id=""
  id=$(. /etc/os-release && echo "${ID:-}")
  [[ -n "$id" ]] || { echo "$M_ERR Could not read ID from /etc/os-release" >&2; exit 1; }
  OS="$id"

  case "$OS" in
    ubuntu|debian)
      PKG_INSTALL="apt-get install -y -q"
      PKG_UPDATE="apt-get update -qq"
      SSH_SERVICE="ssh"
      SSH_PKG="openssh-server"
      ;;
    centos|rhel|almalinux|rocky)
      PKG_INSTALL="yum install -y -q"
      PKG_UPDATE="yum makecache -q"
      SSH_SERVICE="sshd"
      SSH_PKG="openssh-server"
      ;;
    fedora)
      PKG_INSTALL="dnf install -y -q"
      PKG_UPDATE="dnf makecache -q"
      SSH_SERVICE="sshd"
      SSH_PKG="openssh-server"
      ;;
    amzn)
      PKG_INSTALL="yum install -y -q"
      PKG_UPDATE="yum makecache -q"
      SSH_SERVICE="sshd"
      SSH_PKG="openssh-server"
      ;;
    alpine)
      PKG_INSTALL="apk add --no-cache"
      PKG_UPDATE="apk update"
      SSH_SERVICE="sshd"
      SSH_PKG="openssh"
      ;;
    arch|manjaro)
      PKG_INSTALL="pacman -S --noconfirm --needed"
      PKG_UPDATE="pacman -Sy --noconfirm"
      SSH_SERVICE="sshd"
      SSH_PKG="openssh"
      ;;
    *)
      echo "$M_ERR Unsupported distribution: $OS" >&2
      exit 1
      ;;
  esac

  echo "$M_INFO Detected OS: $OS  (ssh service: $SSH_SERVICE)"
}

check_requirements() {
  local cmd
  for cmd in sudo openssl useradd sed awk visudo setsid timeout; do
    command -v "$cmd" &>/dev/null || { echo "$M_ERR Required command not found: $cmd" >&2; exit 1; }
  done
}

get_primary_ip() {
  if command -v ip &>/dev/null; then
    ip route get 1.1.1.1 2>/dev/null | awk '/src/{for(i=1;i<=NF;i++) if($i=="src") print $(i+1); exit}'
  elif command -v hostname &>/dev/null; then
    hostname -I 2>/dev/null | awk '{print $1}'
  else
    echo "<unknown-ip>"
  fi
}

write_sudoers() {
  local file="$1"
  local content="$2"
  echo "$content" | sudo tee "$file" > /dev/null
  sudo chmod 440 "$file"
  sudo visudo -cf "$file" || { sudo rm -f "$file"; echo "$M_ERR sudoers syntax error in $file — aborted" >&2; exit 1; }
}

BOOTSTRAP_DIR=/run/ca-bootstrap
BOOTSTRAP_UNIT=ca-bootstrap-sshd

# find_sshd — the sshd binary (sbin is not on a plain user's PATH)
find_sshd() {
  local c
  for c in "$(command -v sshd 2>/dev/null || true)" /usr/sbin/sshd /usr/local/sbin/sshd /sbin/sshd; do
    [[ -n "$c" && -x "$c" ]] && { echo "$c"; return 0; }
  done
  return 1
}

cleanup_stale_bootstrap() {
  echo "$M_INFO Cleaning up any prior bootstrap window..."

  # this version's window: its cleanup script stops the sshd, deletes the account and the rule
  if sudo test -f "$BOOTSTRAP_DIR/cleanup.sh"; then sudo bash "$BOOTSTRAP_DIR/cleanup.sh" || true; fi
  sudo systemctl stop "$BOOTSTRAP_UNIT.service" 2>/dev/null || true
  sudo systemctl reset-failed "$BOOTSTRAP_UNIT.service" 2>/dev/null || true

  # an older version's window: a timer (stopped here, or the transient unit makes systemd-run
  # fail with "already loaded"), and a block in the real sshd_config
  sudo systemctl stop bootstrap-cleanup.timer bootstrap-cleanup.service 2>/dev/null || true
  sudo systemctl reset-failed bootstrap-cleanup.timer bootstrap-cleanup.service 2>/dev/null || true

  # Remove stale bootstrap users (bootstrap-xxxxxxxx)
  while IFS= read -r u; do
    [[ -n "$u" ]] && sudo userdel -r "$u" 2>/dev/null || true
  done < <(awk -F: '$1 ~ /^bootstrap-[0-9a-f]{8}$/ {print $1}' /etc/passwd 2>/dev/null || true)

  sudo rm -f /etc/sudoers.d/bootstrap-window

  if sudo grep -q "# Bootstrap window - temporary" /etc/ssh/sshd_config 2>/dev/null; then
    sudo sed -i '/# Bootstrap window - temporary/,/PermitTTY yes/d' /etc/ssh/sshd_config
    if sudo sshd -t 2>/dev/null; then
      sudo systemctl reload "$SSH_SERVICE" 2>/dev/null || true
      echo "$M_INFO Removed the bootstrap block an older installer left in /etc/ssh/sshd_config"
    else
      echo "$M_WARN sshd_config does not validate after removing the old bootstrap block — check it" >&2
    fi
  fi
}

# open_bootstrap_window — a second sshd on $BOOTSTRAP_PORT, only for $BOOTSTRAP_USER, by password,
# for $BOOTSTRAP_TTL minutes. Nothing about the host's own sshd changes.
open_bootstrap_window() {
  local sshd_bin cfg="$BOOTSTRAP_DIR/sshd_config" hk
  sshd_bin="$(find_sshd)" || { echo "$M_ERR sshd not found" >&2; exit 1; }

  if (exec 3<>"/dev/tcp/127.0.0.1/$BOOTSTRAP_PORT") 2>/dev/null; then
    echo "$M_ERR Port $BOOTSTRAP_PORT is already in use on this host — nothing was changed." >&2
    exit 1
  fi

  sudo install -d -m 700 -o root -g root "$BOOTSTRAP_DIR"
  sudo mkdir -p /run/sshd /var/empty/sshd 2>/dev/null || true     # privilege separation directory (Debian, RHEL)

  {
    echo "# ca node installer: temporary bootstrap sshd — nothing here touches the host's own sshd"
    echo "Port $BOOTSTRAP_PORT"
    for hk in /etc/ssh/ssh_host_*_key; do [[ -f "$hk" ]] && echo "HostKey $hk"; done
    echo "PidFile $BOOTSTRAP_DIR/sshd.pid"
    echo "AllowUsers $BOOTSTRAP_USER"
    echo "PasswordAuthentication yes"
    echo "PubkeyAuthentication no"
    echo "KbdInteractiveAuthentication no"
    echo "PermitRootLogin no"
    echo "AuthorizedKeysFile none"
    echo "AllowTcpForwarding no"
    echo "X11Forwarding no"
    echo "MaxAuthTries 3"
    echo "LoginGraceTime 30"
  } | sudo tee "$cfg" >/dev/null

  # closes the window: sshd, account, sudo rule. Safe to run twice; the control plane runs it
  # a moment after enrollment, and it runs when the TTL ends.
  sudo tee "$BOOTSTRAP_DIR/cleanup.sh" >/dev/null <<'CLEANUP_EOF'
#!/bin/bash
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
user="__USER__"
dir=/run/ca-bootstrap
[[ "${1:-}" == --delay ]] && sleep "${2:-2}"
rm -f /etc/sudoers.d/bootstrap-window
if [[ -d /run/systemd/system ]] && systemctl is-active --quiet ca-bootstrap-sshd.service 2>/dev/null; then
  systemctl stop ca-bootstrap-sshd.service 2>/dev/null
elif [[ -s "$dir/sshd.pid" ]]; then
  kill "$(cat "$dir/sshd.pid")" 2>/dev/null
fi
pkill -u "$user" 2>/dev/null
userdel -r "$user" 2>/dev/null
rm -rf "$dir"
exit 0
CLEANUP_EOF
  sudo sed -i "s/__USER__/$BOOTSTRAP_USER/" "$BOOTSTRAP_DIR/cleanup.sh"
  sudo chmod 700 "$BOOTSTRAP_DIR/cleanup.sh"

  if ! sudo "$sshd_bin" -t -f "$cfg"; then
    echo "$M_ERR The bootstrap sshd config does not validate — nothing was changed on this host's sshd." >&2
    sudo bash "$BOOTSTRAP_DIR/cleanup.sh" || true
    exit 1
  fi

  if [[ -d /run/systemd/system ]] && command -v systemd-run >/dev/null 2>&1; then
    sudo systemd-run --quiet --collect --unit="$BOOTSTRAP_UNIT" --description="CA node bootstrap sshd (temporary)" \
      -p "RuntimeMaxSec=$((BOOTSTRAP_TTL * 60))" -p "ExecStopPost=-/bin/bash $BOOTSTRAP_DIR/cleanup.sh" \
      "$sshd_bin" -D -e -f "$cfg"
  else
    # no systemd (a container, Alpine/OpenRC): a detached sshd with a timeout; its cleanup runs when it ends
    printf '#!/bin/bash\ntimeout %sm %q -D -e -f %q >/dev/null 2>&1\nexec bash %q\n' "$BOOTSTRAP_TTL" "$sshd_bin" "$cfg" "$BOOTSTRAP_DIR/cleanup.sh" \
      | sudo tee "$BOOTSTRAP_DIR/run.sh" >/dev/null
    sudo chmod 700 "$BOOTSTRAP_DIR/run.sh"
    sudo setsid bash "$BOOTSTRAP_DIR/run.sh" </dev/null >/dev/null 2>&1 &
  fi

  local _try
  for _try in 1 2 3 4 5 6 7 8 9 10; do
    (exec 3<>"/dev/tcp/127.0.0.1/$BOOTSTRAP_PORT") 2>/dev/null && return 0
    sleep 1
  done
  echo "$M_ERR The bootstrap sshd did not start on port $BOOTSTRAP_PORT. This host's own sshd was not touched." >&2
  sudo bash "$BOOTSTRAP_DIR/cleanup.sh" || true
  exit 1
}

BOOTSTRAP_USER="bootstrap-$(openssl rand -hex 4)"
BOOTSTRAP_PASS="$(openssl rand -base64 24)"

echo "$M_INFO Starting node preparation..."

detect_distro
check_requirements
cleanup_stale_bootstrap

# the package cache is only refreshed when something has to be installed (on Arch a bare
# `pacman -Sy` followed by nothing is a partial upgrade waiting to happen)
_pkg_refreshed=false
pkg_install() {
  if [[ "$_pkg_refreshed" == false ]]; then echo "$M_INFO Refreshing package cache..."; sudo $PKG_UPDATE; _pkg_refreshed=true; fi
  sudo $PKG_INSTALL "$@"
}

echo "$M_INFO Ensuring SSH server is installed..."
if ! command -v sshd &>/dev/null && ! command -v /usr/sbin/sshd &>/dev/null; then
  pkg_install "$SSH_PKG"
fi

if ! command -v setfacl &>/dev/null; then
  echo "$M_INFO Installing acl..."
  pkg_install acl
  command -v setfacl &>/dev/null || { echo "$M_ERR setfacl still missing after install" >&2; exit 1; }
fi

sudo mkdir -p "$CERTS_DIR"
sudo chown root:root "$CERTS_DIR"
sudo chmod 755 "$CERTS_DIR"
echo "$M_INFO Configured $CERTS_DIR"

if ! id "$CERT_USER" &>/dev/null; then
  sudo useradd -m -s /bin/bash "$CERT_USER"
  echo "$M_INFO Created user: $CERT_USER"
else
  echo "$M_INFO User already exists: $CERT_USER"
fi

sudo setfacl -R  -m  u:$CERT_USER:rwx "$CERTS_DIR"
sudo setfacl -R  -d -m u:$CERT_USER:rwx "$CERTS_DIR"
echo "$M_INFO ACL set on $CERTS_DIR for $CERT_USER"

sudo -u "$CERT_USER" bash -c '
  mkdir -p ~/.ssh
  chmod 700 ~/.ssh
  touch ~/.ssh/authorized_keys
  chmod 600 ~/.ssh/authorized_keys
'
echo "$M_INFO ~/.ssh configured for $CERT_USER"

# No sudo rules for the cert user here: 'ca node add' installs the node agent
# through the bootstrap window, and the agent's root helper is the only thing
# the cert user may sudo (/etc/sudoers.d/ca-agent).


# the account also expires by itself (a reboot would lose the timer that deletes it)
_exp="$(date -u -d "@$(( $(date +%s) + 172800 ))" +%F 2>/dev/null || true)"
if [[ -n "$_exp" ]]; then sudo useradd -m -s /bin/bash -e "$_exp" "$BOOTSTRAP_USER"
else sudo useradd -m -s /bin/bash "$BOOTSTRAP_USER"; fi
echo "$BOOTSTRAP_USER:$BOOTSTRAP_PASS" | sudo chpasswd
echo "$M_INFO Created bootstrap user: $BOOTSTRAP_USER"

write_sudoers /etc/sudoers.d/bootstrap-window \
  "$BOOTSTRAP_USER ALL=(ALL) NOPASSWD: ALL"

open_bootstrap_window
echo "$M_INFO Bootstrap sshd listening on port $BOOTSTRAP_PORT (this host's own sshd is untouched); closes by itself in ${BOOTSTRAP_TTL} minutes"

PRIMARY_IP="$(get_primary_ip)"

echo ""
echo "════════════════════════════════════════════════════════"
echo "  Node is ready. On the control plane, put the password in a file"
echo "  readable only by root, then enroll:"
echo ""
echo "    umask 077; printf '%s\\n' '$BOOTSTRAP_PASS' > /root/bootstrap.pass"
echo "    ca node add <name> --ip $PRIMARY_IP --port $BOOTSTRAP_PORT \\"
echo "      --user $BOOTSTRAP_USER --pass-file /root/bootstrap.pass"
echo ""
echo "  Host key to confirm when asked (ca shows some or all of these):"
for k in /etc/ssh/ssh_host_*_key.pub; do
  [[ -f "$k" ]] && echo "    $(ssh-keygen -lf "$k" | awk '{print $2, $NF}')"
done
echo ""
echo "  Replace <name> with a short node label (e.g. worker-01)."
echo "  Complete enrollment within $BOOTSTRAP_TTL minutes."
echo "════════════════════════════════════════════════════════"
