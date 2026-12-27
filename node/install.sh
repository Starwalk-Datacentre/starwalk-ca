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

# >>> installer output: the same block is in install.sh, packaging/get.sh, node/get.sh and
# node/install.sh (tests/unit/installer-ui.bats checks they match). docs/output.md has the rules.
# Steps are numbered ([2/5] ✔ Installing v2.1.0), with a spinner on a terminal and plain lines
# when piped or in CI. The output of system tools is kept (quiet) and shown only when one fails.
if [[ -t 1 && -z "${NO_COLOR:-}" ]]; then
  RED=$'\033[31m' GREEN=$'\033[32m' YELLOW=$'\033[33m' DIM=$'\033[2m' BOLD=$'\033[1m' RESET=$'\033[0m'
else
  RED="" GREEN="" YELLOW="" DIM="" BOLD="" RESET=""
fi
# marks: ✔ ▲ ✖ ●, or + ! x * where the locale is not UTF-8
case "${LC_ALL:-${LC_CTYPE:-${LANG:-}}}" in
  *[Uu][Tt][Ff]-8*|*[Uu][Tt][Ff]8*) M_OK="✔" M_WARN="▲" M_ERR="✖" M_INFO="●" UI_FRAMES="⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏" ;;
  *) M_OK="+" M_WARN="!" M_ERR="x" M_INFO="*" UI_FRAMES="|/-\\" ;;
esac
UI_SPIN=false
[[ -t 1 && "${TERM:-dumb}" != dumb && -z "${CI:-}" ]] && UI_SPIN=true
UI_STEP="${CA_UI_STEP:-0}" UI_TOTAL="${CA_UI_TOTAL:-0}" UI_TITLE="" UI_PID="" UI_LATER=()

ui_label() { if (( UI_TOTAL > 0 )); then printf '[%s/%s] ' "$UI_STEP" "$UI_TOTAL"; fi; }
ui_spin_stop() {
  [[ -n "$UI_PID" ]] || return 0
  kill "$UI_PID" 2>/dev/null || true
  { wait "$UI_PID"; } 2>/dev/null || true
  UI_PID=""
  printf '\r\033[K'
}
ui_spin_start() {
  [[ "$UI_SPIN" == true ]] || return 0
  ui_spin_stop
  (
    i=0
    while :; do
      printf '\r\033[K%s%s%s %s' "$(ui_label)" "${UI_FRAMES:i%${#UI_FRAMES}:1}" "${RESET}" "$UI_TITLE"
      i=$((i + 1)); sleep 0.1
    done
  ) &
  UI_PID=$!
}
# step <title>: a step begins (the spinner runs until stepdone)
step() { UI_STEP=$((UI_STEP + 1)); UI_TITLE="$1"; ui_spin_start; }
# stepdone [detail]: the step is over; the notes and warnings it collected follow its line
stepdone() {
  ui_spin_stop
  printf '%s%s%s%s %s' "$(ui_label)" "$GREEN" "$M_OK" "$RESET" "$UI_TITLE"
  [[ -z "${1:-}" ]] || printf '  %s%s%s' "$DIM" "$1" "$RESET"
  printf '\n'
  local i
  for (( i = 0; i < ${#UI_LATER[@]}; i++ )); do
    case "${UI_LATER[i]}" in
      W*) echo "    ${YELLOW}${M_WARN}${RESET} ${UI_LATER[i]#W}" >&2 ;;
      *)  echo "    ${DIM}${M_INFO}${RESET} ${UI_LATER[i]#N}" ;;
    esac
  done
  UI_LATER=()
}
# a line for what happened in the step, printed under its line
ui_note() { UI_LATER+=("N$*"); }
ui_warn() { UI_LATER+=("W$*"); }
# a heading, and a line that says it worked
ui_title() { echo "${BOLD}$*${RESET}"; }
ui_done()  { echo "${GREEN}${M_OK}${RESET} ${BOLD}$*${RESET}"; }
fail()    { ui_spin_stop; echo "${RED}${M_ERR}${RESET} $*" >&2; exit 1; }
# quiet <command...>: runs it with its output kept; shown, indented, only if it fails
quiet() {
  local out rc=0
  out="$("$@" 2>&1)" || rc=$?
  (( rc == 0 )) && return 0
  ui_spin_stop
  echo "${RED}${M_ERR}${RESET} ${UI_TITLE:+$UI_TITLE: }$1 failed (exit $rc)" >&2
  [[ -z "$out" ]] || printf '%s\n' "$out" | sed 's/^/    /' >&2
  exit 1
}
ui_cleanup() { ui_spin_stop; }
trap ui_cleanup EXIT
# <<< installer output

CERTS_DIR="/etc/certs"
CERT_USER="cert"
BOOTSTRAP_PORT=2222
BOOTSTRAP_TTL="${CA_BOOTSTRAP_TTL:-15}"      # minutes; CA_BOOTSTRAP_TTL is for testing
[[ "$BOOTSTRAP_TTL" =~ ^[0-9]+$ && "$BOOTSTRAP_TTL" -ge 1 ]] || fail "CA_BOOTSTRAP_TTL must be a number of minutes"
UI_TOTAL="${CA_UI_TOTAL:-4}"      # node/get.sh numbers its own steps first and passes on where it got to

detect_distro() {
  [[ -f /etc/os-release ]] || fail "/etc/os-release not found"
  local id=""
  id=$(. /etc/os-release && echo "${ID:-}")
  [[ -n "$id" ]] || fail "Could not read ID from /etc/os-release"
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
      fail "Unsupported distribution: $OS"
      ;;
  esac
}

check_requirements() {
  local cmd
  for cmd in sudo openssl useradd sed awk visudo setsid timeout; do
    command -v "$cmd" &>/dev/null || fail "Required command not found: $cmd"
  done
}

# This host's address, for the enrollment command the installer prints. A host with no default route
# (an isolated network, a lab) has none to find: under `set -e -o pipefail` a failing lookup would end
# the script before the sign-in details are shown, so every lookup may fail, and a placeholder is
# printed when nothing answers.
get_primary_ip() {
  local addr=""
  if command -v ip &>/dev/null; then
    addr="$(ip route get 1.1.1.1 2>/dev/null | awk '/src/{for(i=1;i<=NF;i++) if($i=="src") print $(i+1); exit}' || true)"
  fi
  if [[ -z "$addr" ]] && command -v hostname &>/dev/null; then
    addr="$(hostname -I 2>/dev/null | awk '{print $1}' || true)"
  fi
  echo "${addr:-<this-host-address>}"
}

write_sudoers() {
  local file="$1"
  local content="$2"
  echo "$content" | sudo tee "$file" > /dev/null
  sudo chmod 440 "$file"
  local out
  out="$(sudo visudo -cf "$file" 2>&1)" || { sudo rm -f "$file"; ui_spin_stop; echo "$out" >&2; fail "sudoers syntax error in $file: aborted"; }
}

BOOTSTRAP_DIR=/run/ca-bootstrap
BOOTSTRAP_SHELL=/run/ca-bootstrap-shell   # a link to bash: not in the directory above, which only root may enter
BOOTSTRAP_UNIT=ca-bootstrap-sshd
# what an administrator's own shell has on RHEL, Rocky, Alma and Fedora
BOOTSTRAP_SELINUX=unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023

# selinux_on: SELinux is loaded here, enforcing or only logging
selinux_on() { [[ -e /sys/fs/selinux/enforce ]]; }

# window_unit <sshd> <sshd_config>: what systemd-run gets, one argument per line. `ca-agent bootstrap`
# passes the same (a unit test compares the two).
window_unit() {
  printf '%s\n' --quiet --collect "--unit=$BOOTSTRAP_UNIT" "--description=CA node bootstrap sshd (temporary)" \
    -p "RuntimeMaxSec=$((BOOTSTRAP_TTL * 60))" -p "ExecStopPost=-/bin/bash $BOOTSTRAP_DIR/cleanup.sh"
  if selinux_on; then
    # started by systemd, an sshd gets the SELinux domain of the host's own one, which may use neither
    # this port nor settings in /run. Through bash it runs as if an administrator had started it.
    printf '%s\n' -p "SELinuxContext=$BOOTSTRAP_SELINUX" /bin/bash -c "exec $(printf '%q -D -e -f %q' "$1" "$2")"
  else
    printf '%s\n' "$1" -D -e -f "$2"
  fi
}

# window_log <since, unix time>: why the window's sshd ended, from the journal
window_log() {
  command -v journalctl >/dev/null 2>&1 || return 0
  sudo journalctl -q --no-pager -o cat -u "$BOOTSTRAP_UNIT.service" --since "@$1" 2>/dev/null \
    | grep -vE '^(delete user|removed (shadow )?group) ' | tail -n 5 | sed 's/^/    /' >&2 || true
}

# find_sshd — the sshd binary (sbin is not on a plain user's PATH)
find_sshd() {
  local c
  for c in "$(command -v sshd 2>/dev/null || true)" /usr/sbin/sshd /usr/local/sbin/sshd /sbin/sshd; do
    [[ -n "$c" && -x "$c" ]] && { echo "$c"; return 0; }
  done
  return 1
}

cleanup_stale_bootstrap() {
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

  sudo rm -f /etc/sudoers.d/bootstrap-window "$BOOTSTRAP_SHELL"

  if sudo grep -q "# Bootstrap window - temporary" /etc/ssh/sshd_config 2>/dev/null; then
    sudo sed -i '/# Bootstrap window - temporary/,/PermitTTY yes/d' /etc/ssh/sshd_config
    if sudo sshd -t 2>/dev/null; then
      sudo systemctl reload "$SSH_SERVICE" 2>/dev/null || true
      ui_note "Removed the bootstrap block an older installer left in /etc/ssh/sshd_config"
    else
      ui_warn "sshd_config does not validate after removing the old bootstrap block: check it"
    fi
  fi
}

# open_bootstrap_window — a second sshd on $BOOTSTRAP_PORT, only for $BOOTSTRAP_USER, by password,
# for $BOOTSTRAP_TTL minutes. Nothing about the host's own sshd changes.
open_bootstrap_window() {
  local sshd_bin cfg="$BOOTSTRAP_DIR/sshd_config" hk
  sshd_bin="$(find_sshd)" || fail "sshd not found"

  if (exec 3<>"/dev/tcp/127.0.0.1/$BOOTSTRAP_PORT") 2>/dev/null; then
    fail "Port $BOOTSTRAP_PORT is already in use on this host: nothing was changed."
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
rm -rf "$dir" /run/ca-bootstrap-shell
exit 0
CLEANUP_EOF
  sudo sed -i "s/__USER__/$BOOTSTRAP_USER/" "$BOOTSTRAP_DIR/cleanup.sh"
  sudo chmod 700 "$BOOTSTRAP_DIR/cleanup.sh"

  local test_out
  if ! test_out="$(sudo "$sshd_bin" -t -f "$cfg" 2>&1)"; then
    sudo bash "$BOOTSTRAP_DIR/cleanup.sh" || true
    ui_spin_stop; echo "$test_out" >&2
    fail "The bootstrap sshd config does not validate: nothing was changed on this host's sshd."
  fi

  local since; since="$(date +%s)"
  if [[ -d /run/systemd/system ]] && command -v systemd-run >/dev/null 2>&1; then
    local unit=()
    mapfile -t unit < <(window_unit "$sshd_bin" "$cfg")
    quiet sudo systemd-run "${unit[@]}"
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
  if sudo test -f "$BOOTSTRAP_DIR/cleanup.sh"; then sudo bash "$BOOTSTRAP_DIR/cleanup.sh" || true; fi
  ui_spin_stop; window_log "$since"
  fail "The bootstrap sshd did not start on port $BOOTSTRAP_PORT. This host's own sshd was not touched."
}

BOOTSTRAP_USER="bootstrap-$(openssl rand -hex 4)"
BOOTSTRAP_PASS="$(openssl rand -base64 24)"

if [[ -z "${CA_UI_STEP:-}" ]]; then
  echo ""
  ui_title "StarWalk CA node installer"
  echo ""
fi
# the steps ask for no password: sudo is asked for once, here, before the first one
if [[ "$EUID" -ne 0 ]]; then sudo -v || fail "This installer needs root: run it with sudo"; fi

step "Checking this host"
detect_distro
check_requirements
cleanup_stale_bootstrap
stepdone "$OS, ssh service: $SSH_SERVICE"

# the package cache is only refreshed when something has to be installed (on Arch a bare
# `pacman -Sy` followed by nothing is a partial upgrade waiting to happen)
_pkg_refreshed=false
pkg_install() {
  if [[ "$_pkg_refreshed" == false ]]; then quiet sudo $PKG_UPDATE; _pkg_refreshed=true; fi
  quiet sudo $PKG_INSTALL "$@"
}

step "Checking the SSH server and acl"
_installed=()
if ! command -v sshd &>/dev/null && ! command -v /usr/sbin/sshd &>/dev/null; then
  pkg_install "$SSH_PKG"
  _installed+=("$SSH_PKG")
fi
if ! command -v setfacl &>/dev/null; then
  pkg_install acl
  command -v setfacl &>/dev/null || fail "setfacl is still missing after installing acl"
  _installed+=(acl)
fi
if (( ${#_installed[@]} )); then stepdone "installed ${_installed[*]}"; else stepdone "already there"; fi

step "Preparing the node"
sudo mkdir -p "$CERTS_DIR"
sudo chown root:root "$CERTS_DIR"
sudo chmod 755 "$CERTS_DIR"

if ! id "$CERT_USER" &>/dev/null; then
  quiet sudo useradd -m -s /bin/bash "$CERT_USER"
  _user_note="created the '$CERT_USER' user"
else
  _user_note="the '$CERT_USER' user exists"
fi

sudo setfacl -R  -m  u:$CERT_USER:rwx "$CERTS_DIR"
sudo setfacl -R  -d -m u:$CERT_USER:rwx "$CERTS_DIR"

# (a node enrolled before has these files root-owned, the way the agent installer leaves them:
# nothing to prepare, and this user could not change them anyway)
_cert_home="$(getent passwd "$CERT_USER" | cut -d: -f6)"
if [[ "$(stat -c %u "$_cert_home/.ssh/authorized_keys" 2>/dev/null || echo x)" != 0 ]]; then
  sudo -u "$CERT_USER" bash -c '
    mkdir -p ~/.ssh
    chmod 700 ~/.ssh
    touch ~/.ssh/authorized_keys
    chmod 600 ~/.ssh/authorized_keys
  '
fi
stepdone "$CERTS_DIR, $_user_note"

# No sudo rules for the cert user here: 'ca node add' installs the node agent
# through the bootstrap window, and the agent's root helper is the only thing
# the cert user may sudo (/etc/sudoers.d/ca-agent).

step "Opening the bootstrap window"
# What lets this account log in and become root is in /run, which every restart empties, a power cut
# too: /etc only names a login shell and has a link to the sudo rule. After a restart both lead
# nowhere, also when nothing had the time to clean up.
sudo ln -sfn /bin/bash "$BOOTSTRAP_SHELL"
# the account also expires by itself
_exp="$(date -u -d "@$(( $(date +%s) + 172800 ))" +%F 2>/dev/null || true)"
if [[ -n "$_exp" ]]; then quiet sudo useradd -m -s "$BOOTSTRAP_SHELL" -e "$_exp" "$BOOTSTRAP_USER"
else quiet sudo useradd -m -s "$BOOTSTRAP_SHELL" "$BOOTSTRAP_USER"; fi
echo "$BOOTSTRAP_USER:$BOOTSTRAP_PASS" | sudo chpasswd

sudo install -d -m 700 -o root -g root "$BOOTSTRAP_DIR"
write_sudoers "$BOOTSTRAP_DIR/sudoers" \
  "$BOOTSTRAP_USER ALL=(ALL) NOPASSWD: ALL"
sudo ln -sfn "$BOOTSTRAP_DIR/sudoers" /etc/sudoers.d/bootstrap-window

open_bootstrap_window
stepdone "port $BOOTSTRAP_PORT, closes by itself in $BOOTSTRAP_TTL minutes; this host's own sshd is untouched"

PRIMARY_IP="$(get_primary_ip)"

echo ""
ui_done "The node is ready to enroll"
echo ""
echo "  On the control plane, put the password in a file only root can read, then enroll:"
echo ""
echo "    umask 077; printf '%s\\n' '$BOOTSTRAP_PASS' > /root/bootstrap.pass"
echo "    ca node add <name> --ip $PRIMARY_IP --port $BOOTSTRAP_PORT \\"
echo "      --user $BOOTSTRAP_USER --pass-file /root/bootstrap.pass"
echo ""
echo "  Replace <name> with a short label for this node (for example worker-01)."
echo "  Enroll within $BOOTSTRAP_TTL minutes: the window then closes by itself."
echo ""
ui_title "Host key to confirm when asked"
echo "  ${DIM}ca shows some or all of these${RESET}"
for k in /etc/ssh/ssh_host_*_key.pub; do
  [[ -f "$k" ]] && echo "    $(ssh-keygen -lf "$k" | awk '{print $2, $NF}')"
done
echo ""
